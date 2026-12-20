"""HTTP-level behaviour: headers, CSRF, sessions, uploads, XSS, admin pages."""
from __future__ import annotations

import io
import re
import time

from werkzeug.test import EnvironBuilder, run_wsgi_app

from app.core import audit, auth, crypto
from app.core import documents as D

from .helpers import PASSWORD, Env, make_web_user, test, watch_tempfiles


@test("web: every response carries CSP, nosniff, frame-deny, no-referrer and no-store")
def t_headers():
    with Env() as env:
        r = env.web().get("/login")
        h = r.headers
        assert "script-src 'self'" in h["Content-Security-Policy"] and "'unsafe-inline'" not in h["Content-Security-Policy"]
        assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
        assert h["Referrer-Policy"] == "no-referrer" and "no-store" in h["Cache-Control"]
        assert 'style="' not in r.get_data(as_text=True) and "<script>" not in r.get_data(as_text=True)


@test("web: session cookie is HttpOnly + SameSite=Strict; login/logout change server state")
def t_cookies():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        r = env.web().post("/login", {"username": "alice", "password": PASSWORD})
        flag = [c for c in r.headers.getlist("Set-Cookie") if c.startswith("dms_session")][0]
        assert "HttpOnly" in flag and "SameSite=Strict" in flag
        old = w.cookie()
        assert w.get("/docs").status_code == 200
        w.logout()
        w.c.set_cookie("dms_session", old)  # replay the old cookie after logout
        assert w.get("/docs").status_code == 302  # server forgot the session


@test("web: POST without a valid CSRF token is rejected and audited; a token from another session is useless")
def t_csrf():
    with Env() as env:
        a, _ = make_web_user(env, "alice")
        b, _ = make_web_user(env, "bob")
        doc = a.new_doc()
        assert a.post(f"/docs/{doc}/delete", csrf=False).status_code == 400
        assert a.post(f"/docs/{doc}/delete", {"csrf_token": b.token()}, csrf=False).status_code == 400
        assert a.get(f"/docs/{doc}").status_code == 200  # nothing was deleted
        assert env.web().post("/login", {"username": "alice", "password": PASSWORD}, csrf=False).status_code == 400  # login CSRF
        assert len(env.audit("CSRF_FAILURE", limit=20)) == 3


@test("web: open redirects after login are blocked")
def t_open_redirect():
    with Env() as env:
        env.user("alice")
        for target, expected in (("//evil.example/x", "/docs"), ("https://evil.example", "/docs"), ("/docs/abc", "/docs/abc")):
            w = env.web()
            assert w.login("alice", next_=target).headers["Location"] == expected, target


@test("web: stored XSS payloads in titles are escaped and file names are sanitised")
def t_xss():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        doc = w.new_doc("<img src=x onerror=alert(1)>.txt", b"x", title="<script>alert('xss')</script>")
        for page in (w.text("/docs"), w.text(f"/docs/{doc}")):
            assert "<script>alert" not in page and "<img" not in page and "&lt;script&gt;" in page


@test("web: upload validation - type allow-list, magic bytes, empty, oversize, browser-hash mismatch")
def t_uploads():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        cases = [("evil.exe", b"MZ....", "not accepted"), ("fake.pdf", b"just text", "does not look like"),
                 ("empty.txt", b"", "empty"), ("bin.txt", b"abc\x00def", "binary")]
        for name, data, expect in cases:
            assert w.upload(name, data).status_code == 302
            assert expect in w.text("/docs"), name
        assert w.upload("ok.txt", b"hello", client_sha256="00" * 32).status_code == 302
        assert "Upload integrity check failed" in w.text("/docs")
        import hashlib
        good = hashlib.sha256(b"hello").hexdigest()
        assert "/docs/" in w.upload("ok.txt", b"hello", client_sha256=good).headers["Location"]
        assert w.upload("big.txt", b"a" * (5 * 1024 * 1024)).status_code == 413  # limit is 4 MB in the test config
        assert len(env.blob_files()) == 1  # only the one valid upload exists


@test("web: plaintext never touches the disk during upload (no temp files, no marker in the data folder)")
def t_no_plaintext():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        marker = b"PLAINTEXT-MARKER-77d1c"
        body = marker + b"." * (1_300_000)  # above Werkzeug's 500 KB spool threshold
        token, cookie = w.token(), w.cookie()
        builder = EnvironBuilder(path="/docs/upload", method="POST", environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
                                 data={"csrf_token": token, "file": (io.BytesIO(body), "big.txt")})
        builder.headers["Cookie"] = f"dms_session={cookie}"
        environ = builder.get_environ()  # request body is built BEFORE we start watching
        calls = []
        with watch_tempfiles(calls):
            _, status, _ = run_wsgi_app(env.app.wsgi_app, environ)
        assert status.startswith("302"), status
        assert calls == [], f"temporary files were created: {calls}"
        for path in env.dir.rglob("*"):
            if path.is_file() and path.suffix != ".key":
                assert marker not in path.read_bytes(), f"plaintext found in {path}"


@test("web: downloads are attachments with the stored (not client-supplied) MIME type")
def t_download_headers():
    with Env() as env:
        w, _ = make_web_user(env, "alice")
        doc = w.new_doc("page.txt", b"<html><script>alert(1)</script></html>")
        r = w.download(doc)
        assert r.headers["Content-Disposition"].startswith("attachment;") and r.headers["Content-Type"].startswith("text/plain")
        assert r.headers["X-Content-Type-Options"] == "nosniff" and "no-store" in r.headers["Cache-Control"]
        assert r.get_data() == b"<html><script>alert(1)</script></html>"


@test("web: sharing flow end-to-end - viewer reads, cannot upload; revoke removes access and rotates the key")
def t_share_flow():
    with Env() as env:
        a, _ = make_web_user(env, "alice")
        b, _ = make_web_user(env, "bob")
        doc = a.new_doc("s.txt", b"shared body", "Quarterly Plan XJ-17")
        assert b.download(doc).status_code == 404
        assert a.share(doc, "bob", "viewer").status_code == 302
        assert b.download(doc).get_data() == b"shared body" and "Quarterly Plan XJ-17" in b.text("/docs")
        assert b.post(f"/docs/{doc}/update", files={"file": (io.BytesIO(b"hack"), "s.txt")}).status_code == 403
        assert a.revoke(doc, env.uid("bob")).status_code == 302
        assert b.download(doc).status_code == 404 and "Quarterly Plan XJ-17" not in b.text("/docs")
        assert a.download(doc).get_data() == b"shared body"
        assert env.audit("DOC_REVOKE")[0].find("rekeyed") > 0


@test("web: unknown users, self-sharing and bad roles are rejected without side effects")
def t_share_validation():
    with Env() as env:
        a, _ = make_web_user(env, "alice")
        make_web_user(env, "bob")
        doc = a.new_doc()
        for payload, expect in ((("ghost", "viewer"), "No active user"), (("alice", "viewer"), "already own"), (("bob", "root"), "viewer or editor")):
            a.share(doc, *payload)
            assert expect in a.text(f"/docs/{doc}"), payload
        assert env.db().execute("SELECT COUNT(*) FROM doc_access").fetchone()[0] == 1


@test("web: login throttling by address (429) without revealing which usernames exist")
def t_ip_throttle():
    with Env(ip_fail_limit=4) as env:
        env.user("alice")
        w = env.web("7.7.7.7")
        codes = [w.post("/login", {"username": u, "password": "nope-nope-nope"}).status_code for u in ("alice", "x1", "x2", "x3", "alice")]
        assert codes[:4] == [401] * 4 and codes[4] == 429, codes
        assert env.audit("LOGIN_THROTTLED")
        assert env.web("8.8.8.8").login("alice").status_code == 302  # other addresses are unaffected


@test("web: registration cannot set a role; admin pages are admin-only; admins cannot open user documents")
def t_privilege_surface():
    with Env() as env:
        w = env.web()
        w.post("/register", {"username": "mallory", "password": PASSWORD, "password2": PASSWORD, "role": "admin", "is_admin": "1"})
        assert env.db().execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0] == "user"
        w.login("mallory")
        for path in ("/admin/users", "/admin/audit", "/admin/documents", "/admin/security"):
            assert w.get(path).status_code == 403, path
        assert w.post("/admin/users/1/status", {"status": "disabled"}).status_code == 403
        env.user("root", role="admin")
        alice, _ = make_web_user(env, "alice")
        doc = alice.new_doc("payroll.txt", b"salary data", "Payroll 2026")
        root, _ = None, None
        root = env.web()
        assert root.login("root").status_code == 302
        assert root.download(doc).status_code == 404 and root.get(f"/docs/{doc}").status_code == 404
        page = root.text("/admin/documents")
        assert doc[:12] in page and "Payroll 2026" not in page and "payroll.txt" not in page


@test("web: administrators can verify the audit chain and scan storage without reading anything")
def t_admin_tools():
    with Env() as env:
        env.user("root", role="admin")
        alice, _ = make_web_user(env, "alice")
        alice.new_doc("a.txt", b"aaaa")
        root = env.web(); root.login("root")
        assert "Chain intact" in root.post("/admin/audit/verify").get_data(as_text=True)
        assert "0 failed" in root.post("/admin/security/scan").get_data(as_text=True)
        blob = env.blob_files()[0]
        blob.write_bytes(blob.read_bytes() + b"x")
        scan = root.post("/admin/security/scan").get_data(as_text=True)
        assert "1 failed" in scan and "storage_hash_mismatch" in scan
        assert "INTEGRITY_FAILURE" in root.text("/admin/audit?event=INTEGRITY_FAILURE")


# ------------------------------------------------------------------ v2 interface
@test("docs: rename changes only the encrypted title; content, version and signature stay valid")
def t_rename_service():
    from app.core import AccessDenied, ValidationError
    from .helpers import raises
    with Env() as env:
        for n in ("alice", "erin", "vic"):
            env.user(n)
        a, db = env.ctx("alice"); e, _ = env.ctx("erin"); v, _ = env.ctx("vic")
        doc = D.create_document(db, env.cfg, env.srv, a, "r.txt", b"body text", "Old name")
        D.share_document(db, env.cfg, env.srv, a, doc, "erin", "editor")
        D.share_document(db, env.cfg, env.srv, a, doc, "vic", "viewer")
        before = tuple(db.execute("SELECT version, signature, blob_name FROM documents").fetchone())
        D.rename_document(db, env.cfg, env.srv, e, doc, "  New <b>name</b>  ")
        assert tuple(db.execute("SELECT version, signature, blob_name FROM documents").fetchone()) == before
        detail = D.get_document_detail(db, env.cfg, env.srv, a, doc)
        assert detail["title"] == "New <b>name</b>" and detail["verified"]
        assert D.read_document(db, env.cfg, env.srv, v, doc).data == b"body text"
        assert raises(AccessDenied, D.rename_document, db, env.cfg, env.srv, v, doc, "Hacked").status == 403
        raises(ValidationError, D.rename_document, db, env.cfg, env.srv, a, doc, "   ")
        dump = " ".join(str(x) for row in db.execute("SELECT * FROM audit_log") for x in row)
        assert "New <b>name" not in dump and "DOC_RENAME" in dump  # the event is logged, the name is not


@test("web: rename works over HTTP for editors, is refused for viewers, and the new name is escaped")
def t_rename_web():
    with Env() as env:
        a, _ = make_web_user(env, "alice"); e, _ = make_web_user(env, "erin"); v, _ = make_web_user(env, "vic")
        doc = a.new_doc("x.txt", b"x", "Before")
        a.share(doc, "erin", "editor"); a.share(doc, "vic", "viewer")
        assert v.post(f"/docs/{doc}/rename", {"title": "Nope"}).status_code == 403
        assert e.post(f"/docs/{doc}/rename", {"title": "<script>alert(1)</script>"}).status_code == 302
        page = a.text("/docs")
        assert "&lt;script&gt;alert(1)" in page and "<script>alert" not in page and "Before" not in page


@test("web: the help page is public and the sign-in page points to it")
def t_help_public():
    with Env() as env:
        w = env.web()
        page = w.text("/help")
        assert "How Secure DMS works" in page and "Recovery key" in page and "<title>How it works" in page
        assert 'href="/help"' in w.text("/login")


@test("web: admin overview shows headline numbers to administrators only")
def t_admin_overview():
    with Env() as env:
        env.user("root", role="admin")
        alice, _ = make_web_user(env, "alice")
        alice.new_doc("a.txt", b"aaa")
        assert alice.get("/admin/").status_code == 403
        root = env.web(); root.login("root")
        page = root.text("/admin/")
        assert "Administration" in page and "Files stored" in page and 'data-count="1"' in page and "Never run" in page
        root.post("/admin/audit/verify")
        assert "All good" in root.text("/admin/")


@test("web: an expired session explains itself on the sign-in page instead of silently logging out")
def t_session_message():
    with Env(session_idle_seconds=1) as env:
        w, _ = make_web_user(env, "alice")
        time.sleep(1.3)
        r = w.get("/docs")
        assert r.status_code == 302 and "/login" in r.headers["Location"]
        assert "signed out to keep your account safe" in w.text("/login")
        assert "signed out to keep your account safe" not in w.text("/login")  # shown once


@test("web: every audit event has a plain-language label; time helpers read naturally")
def t_labels():
    from app.core import audit as audit_mod
    from app.web import common
    assert all(e in common.EVENT_LABELS for e in audit_mod.EVENTS), [e for e in audit_mod.EVENTS if e not in common.EVENT_LABELS]
    now = time.time()
    assert common.ago(now - 5) == "just now" and common.ago(now - 7300) == "2 hours ago" and common.ago(now - 86400 * 3) == "3 days ago"
    assert common.ends_in(now + 86400 * 2.2) == "ends in 2 days" and common.ends_in(None) == "no time limit" and common.ends_in(now - 5) == "has ended"
    assert 0 <= common.hue("alice") < 8


@test("web: templates are CSP-clean, POST forms carry CSRF tokens, icons exist, CSS classes exist")
def t_template_lint():
    from pathlib import Path
    app_dir = Path(__file__).resolve().parents[1] / "app"
    root, css = app_dir / "templates", (app_dir / "static" / "style.css").read_text(encoding="utf-8")
    js = (app_dir / "static" / "app.js").read_text(encoding="utf-8")
    defined = set(re.findall(r'<symbol id="i-([a-z-]+)"', (root / "_icons.html").read_text(encoding="utf-8")))
    css_classes = set(re.findall(r"\.([a-z][a-z0-9-]*)", css))
    used_icons, problems = set(), []
    for path in sorted(root.rglob("*.html")):
        text, rel = path.read_text(encoding="utf-8"), path.relative_to(root).as_posix()
        if re.search(r"\sstyle\s*=", text):
            problems.append(f"{rel}: inline style attribute")
        if re.search(r"<script(?![^>]*\bsrc=)", text):
            problems.append(f"{rel}: inline <script>")
        if re.search(r"\son[a-z]+\s*=", text) or "javascript:" in text.lower() or "<img" in text.lower():
            problems.append(f"{rel}: inline handler, javascript: URL or <img>")
        for form in re.finditer(r"<form\b[^>]*>(.*?)</form>", text, re.S | re.I):
            tag = form.group(0)[: form.group(0).index(">")]
            if "method=\"post\"" in tag.lower() and "csrf_input()" not in form.group(1):
                problems.append(f"{rel}: POST form without csrf_input()")
        used_icons |= set(re.findall(r"icon\(\s*'([a-z-]+)'", text)) | set(re.findall(r"nav_link\([^,]+,\s*'([a-z-]+)'", text))
        for pair in re.findall(r"icon\('([a-z-]+)' if [^']*? else '([a-z-]+)'", text):  # icon('a' if cond else 'b')
            used_icons |= set(pair)
        for line in text.splitlines():
            if "'ok': 'check'" in line or "'pdf': 'file'" in line:
                used_icons |= set(re.findall(r":\s*'([a-z-]+)'", line))
        for attr in re.finditer(r'class="([^"]*)"', text):
            raw = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", attr.group(1))
            for token in raw.split():
                if re.fullmatch(r"[a-z][a-z0-9-]*", token) and not token.endswith("-") and token not in css_classes:
                    problems.append(f"{rel}: class '{token}' has no CSS rule")
    used_icons |= set(re.findall(r'iconEl\("([a-z-]+)"\)', js)) | set(re.findall(r'"#i-([a-z-]+)"', js))
    missing = sorted(used_icons - defined)
    assert not missing, f"icons used but not defined in the sprite: {missing}"
    assert not problems, "\n".join(sorted(set(problems)))


@test("web: every page renders for every role and state, is mobile-ready, and shows a clear warning when a file fails its check")
def t_render_matrix():
    with Env() as env:
        env.user("root", role="admin")
        a, _ = make_web_user(env, "alice"); e, _ = make_web_user(env, "erin"); v, _ = make_web_user(env, "vic")
        empty, _ = make_web_user(env, "newbie")
        doc = a.new_doc("matrix.pdf", b"%PDF-1.4 test", "Matrix doc")
        a.share(doc, "erin", "editor"); a.share(doc, "vic", "viewer", expires="24")
        root = env.web(); root.login("root")
        pages = [(a, f"/docs/{doc}"), (e, f"/docs/{doc}"), (v, f"/docs/{doc}"), (a, "/docs"), (v, "/docs"), (empty, "/docs"), (a, "/account"), (a, "/help"),
                 (env.web(), "/login"), (env.web(), "/register"), (env.web(), "/recover"), (env.web(), "/help"),
                 (root, "/admin/"), (root, "/admin/users"), (root, "/admin/documents"), (root, "/admin/audit"), (root, "/admin/security")]
        for client, path in pages:
            r = client.get(path)
            html = r.get_data(as_text=True)
            assert r.status_code == 200, (path, r.status_code)
            assert 'name="viewport" content="width=device-width, initial-scale=1' in html and '<main id="main"' in html and "</html>" in html, path
            assert "Traceback" not in html and "UndefinedError" not in html, path
        assert "Getting started" in empty.text("/docs") and "Getting started" not in a.text("/docs")
        blob = env.blob_files()[0]
        blob.write_bytes(blob.read_bytes()[:-1] + b"\x00")
        bad = a.text(f"/docs/{doc}")
        assert "failed its safety check" in bad and "Download blocked" in bad and f"/docs/{doc}/download" not in bad
        assert "Needs attention" not in a.text("/docs")  # listing only decrypts metadata, which is intact
