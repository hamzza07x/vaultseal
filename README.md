# Secure Document Management System

CS3002 Information Security - semester project. Files are encrypted **inside the application** before they touch the disk, with keys that only the users can unlock. A stolen database, a stolen disk and a curious administrator all see only scrambled data.

## Start it

```bash
./run.sh
```
Open **http://127.0.0.1:5000**. Needs Python 3.9+ and internet access once (pip installs 4 packages).
On Windows run it from **Git Bash** or WSL (PowerShell cannot run `.sh` files). If the file is not executable: `bash run.sh`.

Demo accounts, all with the password `Demo-Pass-2026!` (a public demo password, never reuse it): `admin`, `alice`, `bob`, `carol`.

## Using the app in five minutes

1. **Create an account.** Choose a username and a long password. You then get a **recovery key**: it is shown once and is the only way back in if you forget your password. Copy it, download it or print it, tick the box and continue.
2. **Add a file.** On *Files*, drag a file into the box (or tap it to browse) and press *Encrypt and save*. A loading screen appears while it is encrypted.
3. **Open the file.** The page re-checks the file every time and shows a green **Safe and unchanged** banner. *Download* gives you the original back.
4. **Share it (optional).** On your file, use *Share this file*: type the other person's username, pick **Viewer** (open and download) or **Editor** (also upload new versions), pick how long the access lasts, press *Give access*. Remove anyone at any time with *Remove*: the file is locked again with a brand-new key.
5. **If something looks wrong.** A red **Warning** banner means the stored file was changed or damaged outside the app. Download is blocked and the administrators are alerted.
6. **Administrators** (`admin` in the demo) get *Overview*, *Users*, *Stored files*, *Activity log* and *Security alerts*. They manage accounts and watch for attacks, but they can never open anyone's files.

The in-app **Help** page explains the same things in plain language, including a glossary and common questions.

## Commands

| Command | What it does |
|---|---|
| `./run.sh` | install (first time), seed demo data (first time), start the server |
| `./run.sh test` | 46 supporting tests + 7 attack scenarios; regenerates `docs/08` and `docs/09` from the real run |
| `./run.sh audit` | verify the tamper-evident audit chain |
| `./run.sh admin NAME` | create an administrator (prompts for a password) |
| `./run.sh reset` | delete all data |

Environment: `DMS_PORT` (5000), `DMS_HOST` (127.0.0.1), `DMS_DEMO=0` (no demo accounts; a random admin password is printed once), `DMS_TLS=1` (self-signed HTTPS demo mode), `DMS_MAX_UPLOAD_MB` (10), `DMS_SESSION_IDLE_MIN` (15), `DMS_DATA_DIR`, `DMS_TRUST_PROXY=1` (behind a reverse proxy).

## What it does
- Accounts with Argon2id password hashing, lockout and throttling, server-side sessions, CSRF protection, one-time recovery key, password change, key rotation.
- Upload, store, download, update, rename and delete files; AES-256-GCM per-file keys; titles and file names are encrypted too.
- Per-file roles **owner / editor / viewer**, time-limited sharing, removal that **rotates the file key**; administrators cannot read files.
- Five-layer modification detection (storage hash, keyed MAC, GCM tag, content hash, Ed25519 signature).
- HMAC-chained audit log with append-only triggers and an external checkpoint, suspicious-activity rules, storage-integrity scan.
- Interface: plain-language wording, drag-and-drop upload with an in-browser fingerprint, password strength hint, confirmation dialogs that explain consequences, loading screens and page progress bar, search, and a mobile layout with a bottom tab bar (checked in headless Chrome at desktop, 390 px and 320 px widths).

## Layout (every directory holds at most 10 entries)
```
run.sh  requirements.txt  README.md  .gitignore
app/        __init__.py (factory, headers, CSRF)  __main__.py  cli.py
  core/       crypto  db  config  audit  access  auth  documents  admin   <- all security logic, no Flask
  web/        auth_routes  doc_routes  admin_routes  common
  templates/  base  error  _macros  _icons  auth/  docs/  admin/
  static/     style.css  app.js  favicon.svg
tests/      helpers  test_unit  test_web  scenarios  __main__
docs/       01..10 design, threat model, crypto, tests, demo script
data/       created at first run: dms.sqlite3, blobs/, secrets/, anchor/   (never commit)
```

## Documentation
Start with `docs/10_demo_and_submission.md` (deliverables map, demo script, viva questions), then `docs/01_research_and_design.md`. Design decisions: `docs/07_design_decisions.md`.

## Known limitations (read before you present)
The server performs the cryptography, so a compromised *running* server sees passwords and plaintext; there is no MFA; weak passwords fall to offline guessing if the database is stolen; downloaded copies cannot be recalled after access is removed; the audit log is tamper-evident, not tamper-proof (an insider with the audit key and checkpoint can forge it); metadata (sizes, who shares with whom, timestamps) is not hidden; no antivirus scanning; SQLite is single-node. All are discussed with evidence in `docs/`.

## Acknowledgements and references
Libraries: Flask, Werkzeug, Jinja2 (web), waitress (WSGI server), `cryptography` (AES-GCM, X25519, Ed25519, HKDF, HMAC), `argon2-cffi` (Argon2id). No cryptographic algorithm is implemented in this project. The interface uses hand-drawn inline SVG icons and system fonts; no external assets.
Standards and guidance consulted: NIST SP 800-38D (GCM), SP 800-57 (key management), SP 800-63B (authentication), SP 800-92 (log management); RFC 9106 (Argon2), RFC 5869 (HKDF), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 9180 (HPKE), RFC 2104 (HMAC); OWASP Top 10, ASVS and the Password Storage, Session Management, CSRF Prevention and Logging cheat sheets; Saltzer and Schroeder, *The Protection of Information in Computer Systems* (1975).
**AI assistance disclosure:** this code and documentation were produced with the help of an AI assistant (Claude, Anthropic). Replace this line with your team's disclosure in the form your course requires, and list your own contributions.
