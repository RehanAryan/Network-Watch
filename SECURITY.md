# Security & Privacy — Network Watch

## How data is stored

- Each visitor gets an isolated **workspace**: `database/users/<random-hex-id>/`
  containing their own SQLite database (`network_watch.db`), rules config,
  uploads, reports, mapping profile, audit log and IP-masking salt. The local
  single-user mode uses the legacy shared paths (`database/network_watch.db`)
  exactly as before.
- **Demo** workspaces live in a temporary folder, are deleted after 1 hour or
  when the session ends, and can never see anyone else's data.
- Login accounts live in a separate small file, `database/auth.db`, which
  contains **no flow data** — only emails and scrypt password hashes
  (`hashlib.scrypt`, random per-user salt, constant-time comparison).
- Only connection **metadata** is ever stored (IPs, ports, protocol, bytes,
  time). Packet payloads and message contents are never read or stored.
- Uploaded files are processed in memory; the original filename is never used
  as a path on disk. Folder-imported files are moved under a random name.

## What is protected

- **Isolation:** every query takes the current workspace's database path;
  user ids are validated random hex (path traversal such as `../x` rejected).
- **Auth (hosted mode):** login required on every page except the isolated
  demo; 5 failed attempts lock an account (and session) for 5 minutes;
  sessions use a random token in `st.session_state` with a 30-minute idle
  timeout (configurable). Passwords/tokens/user ids never go in URLs.
- **Limits:** max file size (200 MB local / 50 MB hosted), max rows
  (2M / 500k), max 20 files per zip, uncompressed-zip cap, zip-bomb and
  `../` entry protection, binary-content rejection.
- **Output safety:** all user-controlled values are HTML-escaped in reports;
  exported CSVs are protected against formula injection (`= + - @` leading
  cells are prefixed with `'`).
- **SQL:** parameterised queries only.
- **IP masking:** optional per-user masking (last part hidden, or stable
  salted hash pseudonyms) applied to dashboards, HTML/CSV/PDF reports and
  calendar views.
- **External lookups:** off by default for uploaded data. With consent, only
  public IPs are sent (private, loopback, reserved, documentation and
  internal-CIDR addresses are always skipped). In hosted mode API keys come
  only from the server secret store.
- **Audit log:** per-workspace `audit.jsonl` records event name, UTC time and
  user id only — never IPs, rows or file contents.
- **Errors:** user-facing messages are generic and friendly; details stay in
  server logs without sensitive data.

## Secrets

`.env`, `database/` and `uploads/` are git-ignored. **Never commit `.env`.**
In hosted mode the app refuses to start if a placeholder secret value is
still set. Keep dependencies updated (`pip check`, minimum versions pinned
in `requirements.txt`).

## Known limitations

- **No built-in HTTPS.** You must serve the app over HTTPS via the host or a
  reverse proxy (e.g. Caddy/nginx/Cloudflare Tunnel). Never expose a hosted
  instance over plain HTTP.
- Streamlit sessions are not a replacement for a full security audit.
- Streamlit Community Cloud may not provide persistent disk — use demo mode
  there, or an external storage plan.
- The privacy notice in `pages/privacy.py` is a template: have it reviewed by
  the college or a lawyer before public launch (DPDP Act 2023 / GDPR may
  apply since IP addresses can be personal data). This project does not claim
  legal compliance.
- There is no built-in password-reset email flow (manual admin reset), and
  no public upload API (see "Future work" in README).

## Reporting a problem

Tell the project maintainer privately (do not open a public issue with data
samples). Include what you did, what happened, and — if safe — a minimal
reproduction using synthetic data only. Never attach real flow files,
credentials or `.env` contents.
