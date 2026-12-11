"""Delete / export / retention controls for a user's workspace (Part 4)."""

from __future__ import annotations

import gc
import io
import json
import shutil
import sqlite3
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import retention_days
from csv_safe import write_safe_csv
from database import get_alert_history, get_historical_summary, list_threat_intel_cache, load_setting, query_alerts
from workspace import (
    LOCAL_USER_ID,
    USERS_DIR,
    Workspace,
    append_audit,
    cleanup_expired_demos,
    delete_demo_workspace,
    validate_user_id,
)


def _remove_path(path: Path) -> bool:
    try:
        if path.is_dir():
            for _attempt in range(5):
                gc.collect()
                shutil.rmtree(path, ignore_errors=True)
                if not path.exists():
                    return True
                time.sleep(0.1)
            return not path.exists()
        if path.exists():
            path.unlink()
        return not path.exists()
    except OSError:
        return False


def _vacuum_and_remove_db(db_path: Path) -> None:
    try:
        if db_path.exists():
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("VACUUM")
                conn.commit()
            finally:
                conn.close()
    except sqlite3.Error:
        pass
    for candidate in (db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm"), Path(str(db_path) + "-journal")):
        _remove_path(candidate)


def workspace_inventory(ws: Workspace) -> dict[str, Any]:
    """Describe (without contents) what delete-my-data would remove."""
    def _count(directory: Path) -> int:
        try:
            return sum(1 for p in directory.rglob("*") if p.is_file()) if directory.exists() else 0
        except OSError:
            return 0

    items = [
        "alerts, triage history and settings database",
        "detection rules configuration",
        "uploaded files",
        "generated reports",
        "saved column-mapping profile",
        "cached threat-intelligence results",
        "privacy audit log",
    ]
    return {
        "labels": items,
        "uploads": _count(ws.uploads_dir),
        "reports": _count(ws.reports_dir),
        "has_db": ws.db_path.exists(),
        "has_mapping_profile": ws.mapping_profile_path.exists(),
    }


def delete_workspace_data(ws: Workspace, confirm_text: str) -> dict[str, Any]:
    """Permanently delete a workspace. Requires the typed word DELETE."""
    if (confirm_text or "") != "DELETE":
        raise ValueError("Please type DELETE to confirm.")
    append_audit(ws, "delete_data")
    removed: list[str] = []
    if ws.is_demo:
        if delete_demo_workspace(ws):
            removed.append("demo workspace folder")
        return {"removed": removed, "workspace_exists": ws.root.exists()}
    if ws.user_id == LOCAL_USER_ID:
        # Local legacy layout shares database/ with auth.db and other users:
        # remove only this workspace's own known files, never other folders.
        _vacuum_and_remove_db(ws.db_path)
        removed.append("database")
        for candidate, label in (
            (ws.config_path, "configuration"),
            (ws.mapping_profile_path, "mapping profile"),
            (ws.audit_log_path, "audit log"),
            (ws.mask_salt_path, "masking salt"),
        ):
            if _remove_path(candidate):
                removed.append(label)
        for directory, label in ((ws.uploads_dir, "uploads"), (ws.reports_dir, "reports"), (ws.out_dir, "outputs")):
            if directory.exists():
                for child in list(directory.iterdir()):
                    _remove_path(child)
                removed.append(label)
        return {"removed": removed, "workspace_exists": ws.db_path.exists()}
    # Regular hosted user: root must be that user's own folder (named by the
    # validated user id) — never the shared database/ or users/ directory.
    root = ws.root.resolve()
    validate_user_id(ws.user_id)
    if root.name != ws.user_id or root == USERS_DIR.resolve() or root == USERS_DIR.resolve().parent:
        raise ValueError("Refusing to delete a folder outside the user's own workspace.")
    _vacuum_and_remove_db(ws.db_path)
    gc.collect()
    if _remove_path(root):
        removed.append("workspace folder")
    return {"removed": removed, "workspace_exists": root.exists()}


def export_workspace_zip(ws: Workspace) -> bytes:
    """Build a ZIP of the user's alerts, history, settings and cache (CSV/JSON)."""
    buf = io.BytesIO()
    alerts = query_alerts(db_path=ws.db_path)
    historical = get_historical_summary(db_path=ws.db_path)
    alert_fields = [
        "alert_id", "timestamp", "severity", "status", "src_ip", "dst_ip",
        "protocol", "ports_summary", "traffic_volume", "detection_reason", "analyst_notes",
    ]
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "alerts.csv",
            write_safe_csv(alert_fields, [{k: a.get(k, "") for k in alert_fields} for a in alerts]),
        )
        history_rows: list[dict[str, Any]] = []
        for alert in alerts:
            for entry in get_alert_history(alert["alert_id"], db_path=ws.db_path):
                history_rows.append({k: entry.get(k, "") for k in ("alert_id", "old_status", "new_status", "note", "changed_at")})
        zf.writestr(
            "alert_history.csv",
            write_safe_csv(["alert_id", "old_status", "new_status", "note", "changed_at"], history_rows),
        )
        zf.writestr(
            "ingestions.csv",
            write_safe_csv(
                ["source_name", "source_type", "ingested_at", "total_records", "valid_records", "invalid_records", "duplicate_records", "alerts_generated"],
                [{k: r.get(k, "") for k in ("source_name", "source_type", "ingested_at", "total_records", "valid_records", "invalid_records", "duplicate_records", "alerts_generated")} for r in historical.get("ingestions", [])],
            ),
        )
        stored_cfg = load_setting("detection_config", default={}, db_path=ws.db_path)
        settings_payload = {"detection_config": stored_cfg if isinstance(stored_cfg, dict) else {}}
        if ws.mapping_profile_path.exists():
            try:
                settings_payload["mapping_profile"] = json.loads(ws.mapping_profile_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        zf.writestr("settings.json", json.dumps(settings_payload, indent=2).encode("utf-8"))
        cache = list_threat_intel_cache(db_path=ws.db_path)
        zf.writestr("threat_intel_cache.json", json.dumps(cache, indent=2).encode("utf-8"))
    return buf.getvalue()


def cleanup_old_workspaces(
    *,
    max_age_days: int | None = None,
    base_dir: Path | None = None,
    now_ts: float | None = None,
) -> list[str]:
    """Delete user workspace folders older than the retention period."""
    days = retention_days() if max_age_days is None else int(max_age_days)
    if days <= 0:
        return []
    cutoff = (now_ts if now_ts is not None else time.time()) - days * 86400
    base = base_dir or USERS_DIR
    removed: list[str] = []
    try:
        candidates = [p for p in base.iterdir() if p.is_dir()]
    except OSError:
        return []
    for folder in candidates:
        try:
            validate_user_id(folder.name)
        except ValueError:
            continue
        try:
            if folder.stat().st_mtime > cutoff:
                continue
        except OSError:
            continue
        if _remove_path(folder):
            removed.append(folder.name)
    return removed


def run_retention_cleanup() -> dict[str, Any]:
    """App-start retention: old user workspaces (hosted) + expired demos."""
    deleted_users = cleanup_old_workspaces()
    deleted_demos = cleanup_expired_demos()
    return {"users": deleted_users, "demos": deleted_demos, "retention_days": retention_days()}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
