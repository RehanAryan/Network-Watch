"""IP masking for screens and reports: off / mask last part / stable hash.

Hashing uses a per-user random salt stored in the user's workspace, so
pseudonyms are stable within one user's data but not linkable across users.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import replace
from ipaddress import ip_address
from pathlib import Path
from typing import Any

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MASK_LEVELS = ("off", "mask", "hash")


def normalize_mask_level(level: Any) -> str:
    cleaned = str(level or "off").strip().lower()
    return cleaned if cleaned in _MASK_LEVELS else "off"


def get_or_create_salt(salt_path: Path) -> str:
    """Load (or create) the per-user masking salt stored in the workspace."""
    try:
        if salt_path.exists():
            existing = salt_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
    except OSError:
        pass
    salt = secrets.token_hex(32)
    try:
        salt_path.parent.mkdir(parents=True, exist_ok=True)
        salt_path.write_text(salt, encoding="utf-8")
    except OSError:
        pass
    return salt


def mask_ip(ip: Any, level: str, salt: str = "") -> str:
    """Mask a single IP: mask -> last part hidden; hash -> host-<6 hex>."""
    text = str(ip or "").strip()
    if not text or normalize_mask_level(level) == "off":
        return text
    try:
        addr = ip_address(text)
    except ValueError:
        return mask_text(text, level, salt)
    if normalize_mask_level(level) == "hash":
        digest = hashlib.sha256(f"{salt}:{addr}".encode("utf-8")).hexdigest()[:6]
        return f"host-{digest}"
    # mask: hide the last part (IPv4) / last hextet group (IPv6)
    if addr.version == 4:
        parts = text.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3] + ["xxx"])
        return text
    packed = addr.exploded.split(":")
    return ":".join(packed[:-1] + ["xxxx"])


def mask_text(text: Any, level: str, salt: str = "") -> str:
    """Mask every IP-looking token inside free text (reasons, notes, ...)."""
    if normalize_mask_level(level) == "off" or text is None:
        return "" if text is None else str(text)

    def _sub(match: re.Match[str]) -> str:
        return mask_ip(match.group(0), level, salt)

    return _IPV4_RE.sub(_sub, str(text))


def mask_value(value: Any, level: str, salt: str) -> str:
    return mask_ip(value, level, salt) if value else str(value or "")


def mask_export(export: Any, level: str, salt: str) -> Any:
    """Return a copy of an Export with src/dst IPs masked (label unchanged)."""
    if normalize_mask_level(level) == "off" or export is None:
        return export
    try:
        from flows import Flow

        masked_flows = [
            replace(f, src=mask_ip(f.src, level, salt), dst=mask_ip(f.dst, level, salt))
            if isinstance(f, Flow)
            else f
            for f in export.flows
        ]
        return replace(export, flows=masked_flows)
    except Exception:
        return export


def mask_alerts(alerts: Any, level: str, salt: str) -> list[Any]:
    """Return copies of Alert objects with host/dst/reason IPs masked."""
    if normalize_mask_level(level) == "off" or not alerts:
        return list(alerts or [])
    out: list[Any] = []
    for alert in list(alerts):
        try:
            out.append(
                replace(
                    alert,
                    host=mask_ip(getattr(alert, "host", ""), level, salt),
                    dst_ip=mask_ip(getattr(alert, "dst_ip", ""), level, salt),
                    reason=mask_text(getattr(alert, "reason", ""), level, salt),
                    explanation=mask_text(getattr(alert, "explanation", "") or getattr(alert, "reason", ""), level, salt),
                )
            )
        except Exception:
            out.append(alert)
    return out


def mask_db_alerts(db_alerts: Any, level: str, salt: str) -> list[dict[str, Any]]:
    """Return copies of SQLite alert dicts with IP fields masked."""
    if normalize_mask_level(level) == "off" or not db_alerts:
        return [dict(a) for a in (db_alerts or [])]
    out: list[dict[str, Any]] = []
    for item in db_alerts or []:
        copied = dict(item)
        for key in ("src_ip", "dst_ip", "intel_indicator"):
            if copied.get(key):
                copied[key] = mask_ip(copied[key], level, salt)
        for key in ("detection_reason", "analyst_notes", "intel_summary"):
            if copied.get(key):
                copied[key] = mask_text(copied[key], level, salt)
        out.append(copied)
    return out
