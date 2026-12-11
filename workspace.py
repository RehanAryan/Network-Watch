"""Per-user workspaces: isolated storage roots for each visitor's data.

Every user's database, config, uploads, reports, mapping profile, audit log and
masking salt live under ``database/users/<user_id>/`` where ``user_id`` is a
random hex identifier (never an email or display name). Demo workspaces live in
a temporary folder and are deleted after one hour or at session end.

The legacy *local* user keeps the original single-file layout
(``database/network_watch.db`` etc.) so existing tests and single-user local
mode keep working unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import secrets
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import (
    CONFIG_PATH,
    DATABASE_DIR,
    DEFAULT_DB_PATH,
    OUT_DIR,
    REPORTS_DIR,
    ROOT_DIR,
)

USERS_DIR = DATABASE_DIR / "users"
LOCAL_USER_ID = "local"
DEMO_TTL_SECONDS = 3600

_USER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_AUDIT_EVENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")


def validate_user_id(user_id: Any) -> str:
    """Return a safe workspace id or raise ValueError (path-traversal proof)."""
    if not isinstance(user_id, str):
        raise ValueError("Invalid workspace identifier.")
    cleaned = user_id.strip()
    if not _USER_ID_RE.match(cleaned) or cleaned in (".", ".."):
        raise ValueError("Invalid workspace identifier.")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise ValueError("Invalid workspace identifier.")
    return cleaned


def new_user_id() -> str:
    """Mint a random hex user/workspace id (never an email or name)."""
    return secrets.token_hex(16)


@dataclass(frozen=True)
class Workspace:
    """All on-disk locations belonging to one user's workspace."""

    user_id: str
    root: Path
    db_path: Path
    config_path: Path
    uploads_dir: Path
    reports_dir: Path
    out_dir: Path
    mapping_profile_path: Path
    audit_log_path: Path
    mask_salt_path: Path
    is_demo: bool = False
    created_at: float | None = None

    def ensure_dirs(self) -> "Workspace":
        for directory in (self.root, self.uploads_dir, self.reports_dir, self.out_dir):
            directory.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        return self


def _workspace(root: Path, user_id: str, *, is_demo: bool = False, created_at: float | None = None) -> Workspace:
    return Workspace(
        user_id=user_id,
        root=root,
        db_path=root / "network_watch.db",
        config_path=root / "rules_config.json",
        uploads_dir=root / "uploads",
        reports_dir=root / "reports",
        out_dir=root / "out",
        mapping_profile_path=root / "mapping_profile.json",
        audit_log_path=root / "audit.jsonl",
        mask_salt_path=root / "mask_salt.txt",
        is_demo=is_demo,
        created_at=created_at,
    )


def get_workspace(user_id: str, base_dir: Path | None = None, *, create: bool = True) -> Workspace:
    """Return the workspace for ``user_id`` under ``database/users/<user_id>/``."""
    uid = validate_user_id(user_id)
    base = (base_dir or USERS_DIR).resolve()
    root = (base / uid).resolve()
    # Defence in depth: the resolved root must stay inside the users base dir.
    try:
        root.relative_to(base)
    except ValueError:
        raise ValueError("Invalid workspace identifier.") from None
    ws = _workspace(root, uid)
    if create:
        ws.ensure_dirs()
    return ws


def get_local_workspace() -> Workspace:
    """Legacy single-user workspace: original paths, unchanged behaviour."""
    root = DATABASE_DIR
    return Workspace(
        user_id=LOCAL_USER_ID,
        root=root,
        db_path=DEFAULT_DB_PATH,
        config_path=CONFIG_PATH,
        uploads_dir=ROOT_DIR / "uploads",
        reports_dir=REPORTS_DIR,
        out_dir=OUT_DIR,
        mapping_profile_path=root / "mapping_profile.json",
        audit_log_path=root / "audit.jsonl",
        mask_salt_path=root / "mask_salt.txt",
    )


def create_demo_workspace() -> Workspace:
    """Create a temporary, session-only demo workspace (deleted after 1 hour)."""
    uid = "demo-" + secrets.token_hex(8)
    root = Path(tempfile.mkdtemp(prefix="nw-demo-"))
    ws = _workspace(root, uid, is_demo=True, created_at=time.time())
    ws.ensure_dirs()
    try:
        (root / "meta.json").write_text(
            json.dumps({"created_at": ws.created_at, "kind": "demo"}), encoding="utf-8"
        )
    except OSError:
        pass
    return ws


def delete_demo_workspace(ws: Workspace) -> bool:
    """Delete a demo workspace folder (only ever for demo workspaces)."""
    if not ws.is_demo:
        return False
    try:
        root = ws.root.resolve()
        tmp = Path(tempfile.gettempdir()).resolve()
        if root.parent != tmp and tmp not in root.parents:
            return False
        if root.exists():
            import gc

            for _attempt in range(5):
                gc.collect()
                shutil.rmtree(root, ignore_errors=True)
                if not root.exists():
                    break
                time.sleep(0.1)
        return not root.exists()
    except OSError:
        return False


def cleanup_expired_demos(max_age_seconds: int = DEMO_TTL_SECONDS, *, now: float | None = None) -> int:
    """Delete demo temp folders older than ``max_age_seconds``. Returns count."""
    current = now if now is not None else time.time()
    tmp = Path(tempfile.gettempdir())
    removed = 0
    try:
        candidates = list(tmp.glob("nw-demo-*"))
    except OSError:
        return 0
    for folder in candidates:
        try:
            if folder.is_dir() and (current - folder.stat().st_mtime) > max_age_seconds:
                shutil.rmtree(folder, ignore_errors=True)
                if not folder.exists():
                    removed += 1
        except OSError:
            continue
    return removed


def get_current_workspace() -> Workspace:
    """Return the workspace bound to this Streamlit session (local if none)."""
    try:
        import streamlit as st

        state = st.session_state
        ws = state.get("workspace") if hasattr(state, "get") else None
        if isinstance(ws, Workspace):
            return ws
        uid = state.get("user_id") if hasattr(state, "get") else None
        if isinstance(uid, str) and uid and uid != LOCAL_USER_ID:
            return get_workspace(uid)
    except Exception:
        pass
    return get_local_workspace()


def set_current_workspace(ws: Workspace) -> None:
    """Bind a workspace to the current Streamlit session."""
    try:
        import streamlit as st

        st.session_state["workspace"] = ws
        st.session_state["user_id"] = ws.user_id
        st.session_state["is_demo"] = bool(ws.is_demo)
    except Exception:
        pass


def clear_current_workspace() -> None:
    try:
        import streamlit as st

        for key in ("workspace", "user_id", "is_demo", "export", "df", "diagnostics", "alerts", "config", "dataset_source_type", "last_uploaded_sig"):
            st.session_state.pop(key, None)
    except Exception:
        pass


def workspace_db_path(default: Path | None = None) -> Path:
    """DB path for the session workspace; legacy default for the local user.

    Keeping ``default`` honoured for the local user preserves existing tests
    that patch a module-level ``DEFAULT_DB_PATH`` to a temporary database.
    """
    ws = get_current_workspace()
    if ws.user_id != LOCAL_USER_ID:
        return ws.db_path
    return default if default is not None else DEFAULT_DB_PATH


def workspace_config_path(default: Path | None = None) -> Path:
    ws = get_current_workspace()
    if ws.user_id != LOCAL_USER_ID:
        return ws.config_path
    return default if default is not None else CONFIG_PATH


def workspace_reports_dir(default: Path | None = None) -> Path:
    ws = get_current_workspace()
    if ws.user_id != LOCAL_USER_ID:
        return ws.reports_dir
    return default if default is not None else REPORTS_DIR


def workspace_out_dir(default: Path | None = None) -> Path:
    ws = get_current_workspace()
    if ws.user_id != LOCAL_USER_ID:
        return ws.out_dir
    return default if default is not None else OUT_DIR


def append_audit(ws: Workspace, event: str) -> None:
    """Append a privacy-safe audit line: UTC time, event name, user id only.

    No IP addresses, flow rows, file names or file contents are ever written.
    """
    safe_event = event if _AUDIT_EVENT_RE.match(event or "") else "unknown"
    record = {
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": safe_event,
        "user_id": ws.user_id[:64],
    }
    try:
        ws.root.mkdir(parents=True, exist_ok=True)
        ws.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with ws.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    except OSError:
        pass
