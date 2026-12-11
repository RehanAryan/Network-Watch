"""Email + password authentication (enforced only when HOSTED_MODE=true).

Passwords are stored only as ``hashlib.scrypt`` hashes with a random per-user
salt; comparison is constant-time (``hmac.compare_digest``). Users live in a
separate small SQLite file (``database/auth.db``) containing no flow data.
Failed logins are rate-limited per account and per session (5 attempts, then
a 5-minute lock). Sessions live in ``st.session_state`` with a random token
and an idle timeout; tokens/passwords/user ids are never placed in URLs.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from config import DATABASE_DIR, hosted_mode
from workspace import (
    LOCAL_USER_ID,
    Workspace,
    append_audit,
    clear_current_workspace,
    delete_demo_workspace,
    get_current_workspace,
    get_workspace,
    new_user_id,
    set_current_workspace,
    validate_user_id,
)

AUTH_DB_PATH = DATABASE_DIR / "auth.db"
MIN_PASSWORD_LENGTH = 10
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 5
_SCRYPT_N = 2**14
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthError(ValueError):
    """User-safe authentication failure (generic message, no account probing)."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _parse_iso(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def session_idle_minutes() -> int:
    raw = str(os.getenv("NW_SESSION_IDLE_MINUTES", "")).strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return 30


def _db_path(db_path: Path | None) -> Path:
    return db_path if db_path is not None else AUTH_DB_PATH


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = _db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_auth_db(db_path: Path | None = None) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                salt_hex TEXT NOT NULL DEFAULT '',
                hash_hex TEXT NOT NULL DEFAULT '',
                scrypt_n INTEGER NOT NULL DEFAULT 16384,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )


def _scrypt(password: str, salt: bytes, n: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=int(n), r=8, p=1, dklen=32
    )


def hash_password(password: str, salt: bytes | None = None, n: int = _SCRYPT_N) -> tuple[str, str, int]:
    """Return (salt_hex, hash_hex, n) for a password. Never stores plaintext."""
    use_salt = salt if salt is not None else secrets.token_bytes(16)
    digest = _scrypt(password, use_salt, n)
    return use_salt.hex(), digest.hex(), int(n)


def check_password(password: str, salt_hex: str, hash_hex: str, n: int = _SCRYPT_N) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    candidate = _scrypt(password, salt, n).hex()
    return hmac.compare_digest(candidate, hash_hex or "")


def _normalize_email(email: str) -> str:
    cleaned = str(email or "").strip().lower()
    if not _EMAIL_RE.match(cleaned):
        raise AuthError("Please enter a valid email address.")
    return cleaned


def create_user(email: str, password: str, db_path: Path | None = None) -> str:
    """Create an account and return its random hex user id."""
    cleaned = _normalize_email(email)
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    init_auth_db(db_path)
    salt_hex, hash_hex, n = hash_password(password)
    user_id = new_user_id()
    try:
        with _connect(db_path) as conn:
            conn.execute(
                "INSERT INTO users (user_id, email, salt_hex, hash_hex, scrypt_n, failed_attempts, locked_until, created_at) "
                "VALUES (?, ?, ?, ?, ?, 0, '', ?)",
                (user_id, cleaned, salt_hex, hash_hex, n, _iso(_utc_now())),
            )
    except sqlite3.IntegrityError:
        raise AuthError("An account with this email already exists. Try logging in.") from None
    return user_id


def find_or_create_oidc_user(email: str, db_path: Path | None = None) -> str:
    """Map an OIDC identity (st.login, when configured) to a workspace user id."""
    cleaned = _normalize_email(email)
    init_auth_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT user_id FROM users WHERE email = ?", (cleaned,)).fetchone()
        if row is not None:
            return str(row["user_id"])
        user_id = new_user_id()
        conn.execute(
            "INSERT INTO users (user_id, email, salt_hex, hash_hex, scrypt_n, failed_attempts, locked_until, created_at) "
            "VALUES (?, ?, '', '', ?, 0, '', ?)",
            (user_id, cleaned, _SCRYPT_N, _iso(_utc_now())),
        )
        return user_id


def reset_password(email: str, new_password: str, db_path: Path | None = None) -> None:
    """Admin manual reset (no email flow): set a new password for an account."""
    cleaned = _normalize_email(email)
    if len(new_password or "") < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    init_auth_db(db_path)
    salt_hex, hash_hex, n = hash_password(new_password)
    with _connect(db_path) as conn:
        cur = conn.execute(
            "UPDATE users SET salt_hex = ?, hash_hex = ?, scrypt_n = ?, failed_attempts = 0, locked_until = '' WHERE email = ?",
            (salt_hex, hash_hex, n, cleaned),
        )
        if cur.rowcount == 0:
            raise AuthError("No account found for that email.")


def change_password(email: str, current_password: str, new_password: str, db_path: Path | None = None) -> None:
    """Verify the current password, then set a new one (hosted settings UI)."""
    user = authenticate(email, current_password, db_path=db_path)
    reset_password(user["email"], new_password, db_path=db_path)


def delete_auth_user(user_id: str, db_path: Path | None = None) -> bool:
    uid = validate_user_id(user_id)
    init_auth_db(db_path)
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM users WHERE user_id = ?", (uid,))
        return cur.rowcount > 0


def _record_failure(user_id: Any, row: Any, db_path: Path | None, now: datetime) -> None:
    attempts = int(row["failed_attempts"] or 0) + 1 if row is not None else 1
    locked_until = ""
    if attempts >= MAX_FAILED_ATTEMPTS:
        locked_until = _iso(now + timedelta(minutes=LOCK_MINUTES))
        attempts = 0
    if row is not None:
        with _connect(db_path) as conn:
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE user_id = ?",
                (attempts, locked_until, user_id),
            )


def authenticate(
    email: str,
    password: str,
    db_path: Path | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify credentials; enforce per-account lockout. Returns user record."""
    cleaned = _normalize_email(email)
    current = now or _utc_now()
    init_auth_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (cleaned,)).fetchone()

    if row is None:
        # Dummy scrypt so unknown-email and wrong-password timings look alike.
        _scrypt(password or "", b"\x00" * 16, _SCRYPT_N)
        raise AuthError("Email or password is incorrect.")

    locked_until = _parse_iso(row["locked_until"] or "")
    if locked_until is not None and locked_until > current:
        remaining = max(1, int((locked_until - current).total_seconds() // 60) + 1)
        raise AuthError(f"Too many failed attempts. Try again in about {remaining} minute(s).")

    if not row["hash_hex"] or not check_password(password or "", row["salt_hex"], row["hash_hex"], int(row["scrypt_n"] or _SCRYPT_N)):
        _record_failure(row["user_id"], row, db_path, current)
        raise AuthError("Email or password is incorrect.")

    with _connect(db_path) as conn:
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = '' WHERE user_id = ?",
            (row["user_id"],),
        )
    return {"user_id": str(row["user_id"]), "email": cleaned}


# ---------------------------------------------------------------------------
# Streamlit session helpers
# ---------------------------------------------------------------------------


def _session_state() -> Any:
    import streamlit as st

    return st.session_state


def get_session_user() -> dict[str, Any] | None:
    """Return the logged-in user for this session, honouring idle timeout."""
    try:
        state = _session_state()
        user_id = state.get("auth_user_id")
        token = state.get("auth_token")
        last_seen = state.get("auth_last_seen")
        if not user_id or not token or not isinstance(last_seen, (int, float)):
            return None
        if (time.time() - float(last_seen)) > session_idle_minutes() * 60:
            logout(clear_only=True)
            return None
        state["auth_last_seen"] = time.time()
        return {"user_id": str(user_id), "email": str(state.get("auth_email") or "")}
    except Exception:
        return None


def _oidc_user() -> dict[str, Any] | None:
    """Optional Streamlit OIDC login (st.login) when the host configured it."""
    try:
        import streamlit as st

        user = getattr(st, "user", None)
        if user is None or not getattr(user, "is_logged_in", False):
            return None
        email = str(getattr(user, "email", "") or "").strip()
        if not email:
            return None
        user_id = find_or_create_oidc_user(email)
        return {"user_id": user_id, "email": email.lower()}
    except Exception:
        return None


def _start_session(user: dict[str, Any]) -> Workspace:
    state = _session_state()
    ws = get_workspace(user["user_id"])
    state["auth_user_id"] = user["user_id"]
    state["auth_email"] = user.get("email", "")
    state["auth_token"] = secrets.token_urlsafe(32)
    state["auth_last_seen"] = time.time()
    state["auth_failed_count"] = 0
    state.pop("auth_locked_until", None)
    for key in ("export", "df", "diagnostics", "alerts", "config", "_ws_user_id", "last_uploaded_sig"):
        state.pop(key, None)
    set_current_workspace(ws)
    append_audit(ws, "login")
    return ws


def logout(*, clear_only: bool = False) -> None:
    """Log out: clear the session (and delete any demo workspace)."""
    try:
        state = _session_state()
        ws = state.get("workspace")
        user_id = state.get("auth_user_id")
        for key in (
            "auth_user_id", "auth_email", "auth_token", "auth_last_seen",
            "auth_failed_count", "auth_locked_until", "workspace", "user_id",
            "is_demo", "export", "df", "diagnostics", "alerts", "config",
            "_ws_user_id", "last_uploaded_sig",
        ):
            state.pop(key, None)
        if isinstance(ws, Workspace) and ws.is_demo:
            delete_demo_workspace(ws)
        if user_id and not clear_only:
            try:
                append_audit(get_workspace(str(user_id), create=False), "logout")
            except Exception:
                pass
    except Exception:
        pass


def _session_locked(state: Any) -> bool:
    locked_until = state.get("auth_locked_until")
    return isinstance(locked_until, (int, float)) and float(locked_until) > time.time()


def _record_session_failure(state: Any, ws: Workspace | None = None) -> None:
    count = int(state.get("auth_failed_count") or 0) + 1
    state["auth_failed_count"] = count
    if count >= MAX_FAILED_ATTEMPTS:
        state["auth_locked_until"] = time.time() + LOCK_MINUTES * 60
        state["auth_failed_count"] = 0


def render_login() -> None:
    """Render the hosted-mode login/signup screen (also offers the demo)."""
    import streamlit as st
    from workspace import create_demo_workspace

    _sp1, _main_col, _sp2 = st.columns([1, 2.2, 1])
    with _main_col:
        st.markdown(
            """
            <div style="text-align:center;padding:28px 10px 6px;">
                <div style="font-size:2rem;font-weight:800;letter-spacing:-0.02em;">Network Watch</div>
                <div style="font-size:0.95rem;opacity:0.78;margin-top:6px;">
                    Enterprise SOC monitoring platform
                </div>
                <div style="font-size:0.82rem;opacity:0.65;margin-top:4px;">
                    We only read connection metadata (IPs, ports, protocol, bytes, time). Never message contents.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    state = st.session_state
    if _session_locked(state):
        st.error("Too many failed attempts. Please wait about 5 minutes and try again.")

    tab_login, tab_signup = st.tabs(["Log in", "Sign up"])
    with tab_login:
        with st.form("login_form"):
            email = st.text_input("Email", key="login_email")
            password = st.text_input("Password", type="password", key="login_password")
            submitted = st.form_submit_button("Log in", type="primary", width="stretch")
        if submitted and not _session_locked(state):
            try:
                user = authenticate(email, password)
            except AuthError as exc:
                _record_session_failure(state)
                st.error(str(exc))
            else:
                _start_session(user)
                st.rerun()
    with tab_signup:
        with st.form("signup_form"):
            new_email = st.text_input("Email", key="signup_email")
            new_password = st.text_input(
                f"Password (at least {MIN_PASSWORD_LENGTH} characters)",
                type="password",
                key="signup_password",
            )
            submitted = st.form_submit_button("Create account", type="primary", width="stretch")
        if submitted:
            try:
                user_id = create_user(new_email, new_password)
            except AuthError as exc:
                st.error(str(exc))
            else:
                _start_session({"user_id": user_id, "email": new_email.strip().lower()})
                st.success("Account created. You are now logged in.")
                st.rerun()
    st.caption(
        "Forgot password? We do not send reset emails. Ask the server "
        "administrator to reset it manually (see README)."
    )
    st.divider()
    if st.button("Try with demo data", width="stretch"):
        ws = create_demo_workspace()
        state.pop("export", None)
        state.pop("config", None)
        set_current_workspace(ws)
        state["entered_app"] = True
        state["want_demo"] = True
        append_audit(ws, "demo_start")
        st.rerun()


def render_logout_button() -> None:
    import streamlit as st

    if st.button("Log out", key="auth_logout_btn", width="stretch"):
        logout()
        st.rerun()


def require_login() -> Workspace:
    """Shared guard called at the top of ``app.main`` and every page render.

    Local mode (HOSTED_MODE=false): returns the local/demo workspace, no login.
    Hosted mode: demo sessions and logged-in users proceed; everyone else sees
    the login screen and the script stops before any data page runs.
    """
    if not hosted_mode():
        return get_current_workspace()

    import streamlit as st

    state = st.session_state
    if state.get("is_demo"):
        ws = state.get("workspace")
        if isinstance(ws, Workspace):
            return ws
    user = _oidc_user() or get_session_user()
    if user is not None:
        if state.get("workspace") is None or state.get("user_id") != user["user_id"]:
            set_current_workspace(get_workspace(str(user["user_id"])))
        return get_current_workspace()
    render_login()
    st.stop()
    return get_local_workspace()  # unreachable; st.stop raises in Streamlit
