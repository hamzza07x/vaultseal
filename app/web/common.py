"""Request helpers: client IP, CSRF tokens, login decorator, safe redirects, download headers."""
from __future__ import annotations

import functools
import hmac
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import quote

from flask import flash, g, redirect, request, url_for
from markupsafe import Markup, escape

from ..core import crypto

SESSION_COOKIE = "dms_session"
ANON_COOKIE = "dms_anon"
_ANON_RE = re.compile(r"^[0-9a-f]{32}$")


def client_ip() -> str:
    return request.remote_addr or "-"


# ------------------------------------------------------------------ CSRF
def anon_id() -> str:
    """Per-browser random id used to bind CSRF tokens before login (prevents login CSRF)."""
    if getattr(g, "anon", None):
        return g.anon
    cookie = request.cookies.get(ANON_COOKIE, "")
    if _ANON_RE.match(cookie):
        g.anon = cookie
    else:
        g.anon, g.set_anon_cookie = os.urandom(16).hex(), True
    return g.anon


def csrf_token() -> str:
    ctx = getattr(g, "ctx", None)
    seed = b"s|" + ctx.sid if ctx is not None else b"a|" + anon_id().encode()
    return crypto.hmac_sha256(g.srv.csrf, b"dms/csrf/v1|" + seed).hex()


def csrf_valid() -> bool:
    if g.ctx is None and not _ANON_RE.match(request.cookies.get(ANON_COOKIE, "")):
        return False
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    return hmac.compare_digest(supplied, csrf_token())


def csrf_input() -> Markup:
    return Markup('<input type="hidden" name="csrf_token" value="%s">') % csrf_token()


# ------------------------------------------------------------- decorators
def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if g.ctx is None:
            if getattr(g, "drop_session", False):  # a cookie was sent but the server no longer honours it
                flash("You were signed out to keep your account safe (inactive for a while, or ended elsewhere). Please sign in again.", "info")
            target = request.path if request.method == "GET" else None
            return redirect(url_for("auth.login", next=target) if target else url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapper


def safe_next(target):
    """Only same-site relative paths: blocks open redirects."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def set_session_cookie(resp, token: str) -> None:
    secure = g.cfg.cookie_secure if g.cfg.cookie_secure is not None else request.is_secure
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="Strict", secure=bool(secure), path="/")


def content_disposition(filename: str) -> str:
    fallback = re.sub(r"[^A-Za-z0-9._ -]", "_", filename) or "download"
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(filename, safe='')}"


# ------------------------------------------------------ template filters
def fmt_ts(value, empty="never"):
    if not value:
        return empty
    return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def fmt_ms(value):
    return datetime.fromtimestamp(value / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def fmt_size(value):
    if value is None:
        return "-"
    n = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def _span(secs: float) -> str:
    for limit, unit, size in ((3600, "minute", 60), (86400, "hour", 3600), (30 * 86400, "day", 86400), (365 * 86400, "month", 30 * 86400)):
        if secs < limit:
            n = max(1, round(secs / size))
            return f"{n} {unit}{'s' if n != 1 else ''}"
    n = max(1, round(secs / (365 * 86400)))
    return f"{n} year{'s' if n != 1 else ''}"


def ago(value, empty="never"):
    """'3 hours ago' - plain-language time since an event."""
    if not value:
        return empty
    secs = max(0.0, time.time() - float(value))
    return "just now" if secs < 45 else _span(secs) + " ago"


def ends_in(value, empty="no time limit"):
    """'ends in 2 days' for an access expiry."""
    if not value:
        return empty
    secs = float(value) - time.time()
    return "has ended" if secs <= 0 else "ends in " + _span(max(secs, 60))


def hue(name) -> int:
    """Stable colour slot (0-7) for an avatar."""
    return sum(str(name).encode("utf-8")) % 8


# Plain-language names for audit events, plus a tone used for the coloured dot.
EVENT_LABELS = {
    "REGISTER": ("Account created", "ok"), "LOGIN_SUCCESS": ("Signed in", "ok"), "LOGIN_FAIL": ("Failed sign-in attempt", "bad"),
    "LOGIN_THROTTLED": ("Sign-in blocked: too many attempts", "bad"), "ACCOUNT_LOCKED": ("Account temporarily locked", "bad"),
    "LOGOUT": ("Signed out", "info"), "SESSION_EXPIRED": ("Session expired", "info"), "PASSWORD_CHANGE": ("Password changed", "ok"),
    "RECOVERY_RESET": ("Password reset with a recovery key", "warn"), "RECOVERY_FAIL": ("Failed recovery attempt", "bad"),
    "KEY_ROTATE": ("Encryption keys replaced", "warn"), "DOC_UPLOAD": ("File uploaded", "ok"), "DOC_VIEW": ("File opened", "info"),
    "DOC_DOWNLOAD": ("File downloaded", "info"), "DOC_UPDATE": ("New version uploaded", "ok"), "DOC_RENAME": ("File renamed", "info"),
    "DOC_DELETE": ("File deleted", "warn"), "DOC_SHARE": ("Access granted", "ok"), "DOC_REVOKE": ("Access removed", "warn"),
    "DOC_REKEY": ("File re-locked with a new key", "info"), "GRANT_EXPIRED": ("Time-limited access ended", "info"),
    "ACCESS_DENIED": ("Access denied", "bad"), "INTEGRITY_FAILURE": ("Tampering or damage detected", "bad"),
    "CSRF_FAILURE": ("Forged request blocked", "bad"), "ADMIN_USER_STATUS": ("Admin changed an account status", "warn"),
    "ADMIN_USER_ROLE": ("Admin changed an account role", "warn"), "ADMIN_USER_UNLOCK": ("Admin unlocked an account", "info"),
    "ADMIN_SESSIONS_REVOKE": ("Admin ended a user's sessions", "warn"), "ADMIN_DOC_PURGE": ("Admin purged a file", "warn"),
    "ADMIN_STORAGE_SCAN": ("Admin scanned stored files", "info"), "ADMIN_AUDIT_VERIFY": ("Admin checked the activity log", "info"),
    "SESSIONS_REVOKED": ("Sessions ended", "info"),
}


def event_label(event) -> str:
    return EVENT_LABELS.get(event, (str(event).replace("_", " ").capitalize(), "info"))[0]


def event_tone(event) -> str:
    return EVENT_LABELS.get(event, ("", "info"))[1]
