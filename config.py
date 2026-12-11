"""Persistent configuration and rule thresholds for PS-05 Network Watch."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"
DATABASE_DIR = ROOT_DIR / "database"
REPORTS_DIR = ROOT_DIR / "reports"
OUT_DIR = ROOT_DIR / "out"

DEFAULT_DB_PATH = DATABASE_DIR / "network_watch.db"
CONFIG_PATH = DATABASE_DIR / "rules_config.json"
DEFAULT_FLOWS_CSV = DATA_DIR / "flows.csv"
SAMPLE_FLOWS_CSV = DATA_DIR / "sample_flows.csv"


def _env_true(name: str) -> bool:
    return str(os.getenv(name, "")).strip().lower() in ("1", "true", "yes", "on")


def hosted_mode() -> bool:
    """True when HOSTED_MODE=true (public/multi-user deployment).

    Read from the environment on every call so tests and operators can toggle
    it without re-importing. Local default is False (single-user experience).
    """
    return _env_true("HOSTED_MODE")


# Import-time snapshot kept for backwards-compatible imports.
HOSTED_MODE = hosted_mode()

# Values that must never reach a hosted deployment (checked at startup).
PLACEHOLDER_SECRETS = {
    "",
    "changeme",
    "change-me",
    "your_api_key_here",
    "your-api-key-here",
    "placeholder",
    "example",
    "xxx",
}


def placeholder_secret_names() -> list[str]:
    """Names (never values) of secret env vars still holding placeholders."""
    names = [
        "ABUSEIPDB_API_KEY",
        "VIRUSTOTAL_API_KEY",
        "IPINFO_TOKEN",
        "ALIENVAULT_OTX_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "NW_AUTH_SECRET",
    ]
    bad: list[str] = []
    for name in names:
        val = str(os.getenv(name, "")).strip()
        if val and val.lower() in PLACEHOLDER_SECRETS:
            bad.append(name)
    return bad


def max_upload_mb() -> int:
    """Maximum upload size in MiB: 200 local / 50 hosted, env-overridable."""
    raw = str(os.getenv("NW_MAX_UPLOAD_MB", "")).strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return 50 if hosted_mode() else 200


def max_rows_limit() -> int:
    """Maximum flow rows per upload: 2,000,000 local / 500,000 hosted."""
    raw = str(os.getenv("NW_MAX_ROWS", "")).strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return 500_000 if hosted_mode() else 2_000_000


def retention_days() -> int:
    """Workspace retention in days: 30 hosted by default, off (0) locally."""
    raw = str(os.getenv("NW_RETENTION_DAYS", "")).strip()
    if raw.lstrip("-").isdigit():
        return max(0, int(raw))
    return 30 if hosted_mode() else 0


def default_backup_exceptions() -> list[dict[str, Any]]:
    """Return default scheduled backup exceptions from campus desk notes."""
    return [
        {
            "name": "Campus Evening Backup",
            "src_ip": "10.42.8.17",
            "dst_ip": "198.51.100.40",
            "port": 443,
            "protocol": "TCP",
            "start_time_utc": "21:00",
            "end_time_utc": "22:00",
            "min_mb": 300.0,
            "max_mb": 600.0,
            "enabled": True,
        }
    ]


@dataclass
class DetectionConfig:
    """Configurable thresholds and exceptions for network security detection."""

    internal_cidr: str = "10.42.0.0/16"
    large_outbound_mb: float = 100.0
    high_severity_outbound_mb: float = 250.0
    repeated_outbound_count: int = 3
    repeated_outbound_mb: float = 25.0
    distinct_ports_threshold: int = 12
    high_severity_ports_threshold: int = 20
    port_scan_window_minutes: int = 240
    unusual_port_repeat_threshold: int = 5
    trusted_ips: list[str] = field(default_factory=list)
    trusted_ports: list[int] = field(default_factory=lambda: [53, 80, 123, 443, 631])
    excluded_devices: list[str] = field(default_factory=list)
    sensitive_ports: list[int] = field(
        default_factory=lambda: [
            21, 22, 23, 25, 111, 135, 139, 389, 445,
            1433, 1521, 3306, 3389, 4444, 5432, 5900, 6379,
        ]
    )
    backup_exceptions: list[dict[str, Any]] = field(default_factory=default_backup_exceptions)
    threat_intel_auto_enrich: bool = True
    enable_abuseipdb: bool = True
    enable_virustotal: bool = True
    enable_ipinfo: bool = True
    enable_otx: bool = True
    threat_intel_cache_ttl_minutes: int = 360
    threat_intel_timeout_seconds: float = 8.0
    threat_intel_rate_limit_rpm: int = 20
    executive_ai_wording: bool = False
    # Privacy controls (Part 4). Lookups stay OFF for uploaded data until the
    # user gives explicit consent; IP masking defaults to off.
    external_lookups_consent: bool = False
    ip_masking: str = "off"  # off | mask | hash

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration to a plain JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DetectionConfig":
        """Create a validated DetectionConfig from a dictionary."""
        defaults = cls()
        raw_backups = data.get("backup_exceptions", defaults.backup_exceptions)
        backups: list[dict[str, Any]] = []
        if isinstance(raw_backups, list):
            for entry in raw_backups:
                if isinstance(entry, dict):
                    backups.append(
                        {
                            "name": str(entry.get("name", "Scheduled Backup")),
                            "src_ip": str(entry.get("src_ip", "")).strip(),
                            "dst_ip": str(entry.get("dst_ip", "")).strip(),
                            "port": int(entry.get("port", 443)),
                            "protocol": str(entry.get("protocol", "TCP")).strip().upper(),
                            "start_time_utc": str(entry.get("start_time_utc", "21:00")).strip(),
                            "end_time_utc": str(entry.get("end_time_utc", "22:00")).strip(),
                            "min_mb": float(entry.get("min_mb", 0.0)),
                            "max_mb": float(entry.get("max_mb", 1024.0)),
                            "enabled": bool(entry.get("enabled", True)),
                        }
                    )

        def _clean_ip_list(val: Any) -> list[str]:
            if not isinstance(val, list):
                return []
            return [str(x).strip() for x in val if str(x).strip()]

        def _clean_port_list(val: Any, fallback: list[int]) -> list[int]:
            if not isinstance(val, list):
                return list(fallback)
            ports: list[int] = []
            for item in val:
                try:
                    p = int(item)
                except (TypeError, ValueError):
                    continue
                if 0 <= p <= 65535 and p not in ports:
                    ports.append(p)
            return ports

        return cls(
            internal_cidr=str(data.get("internal_cidr", defaults.internal_cidr)).strip() or defaults.internal_cidr,
            large_outbound_mb=max(1.0, float(data.get("large_outbound_mb", defaults.large_outbound_mb))),
            high_severity_outbound_mb=max(
                1.0,
                float(data.get("high_severity_outbound_mb", defaults.high_severity_outbound_mb)),
            ),
            repeated_outbound_count=max(2, int(data.get("repeated_outbound_count", defaults.repeated_outbound_count))),
            repeated_outbound_mb=max(1.0, float(data.get("repeated_outbound_mb", defaults.repeated_outbound_mb))),
            distinct_ports_threshold=max(2, int(data.get("distinct_ports_threshold", defaults.distinct_ports_threshold))),
            high_severity_ports_threshold=max(
                2,
                int(data.get("high_severity_ports_threshold", defaults.high_severity_ports_threshold)),
            ),
            port_scan_window_minutes=max(1, int(data.get("port_scan_window_minutes", defaults.port_scan_window_minutes))),
            unusual_port_repeat_threshold=max(
                2,
                int(data.get("unusual_port_repeat_threshold", defaults.unusual_port_repeat_threshold)),
            ),
            trusted_ips=_clean_ip_list(data.get("trusted_ips", defaults.trusted_ips)),
            trusted_ports=_clean_port_list(data.get("trusted_ports", defaults.trusted_ports), defaults.trusted_ports),
            excluded_devices=_clean_ip_list(data.get("excluded_devices", defaults.excluded_devices)),
            sensitive_ports=_clean_port_list(
                data.get("sensitive_ports", defaults.sensitive_ports),
                defaults.sensitive_ports,
            ),
            backup_exceptions=backups,
            threat_intel_auto_enrich=bool(data.get("threat_intel_auto_enrich", defaults.threat_intel_auto_enrich)),
            enable_abuseipdb=bool(data.get("enable_abuseipdb", defaults.enable_abuseipdb)),
            enable_virustotal=bool(data.get("enable_virustotal", defaults.enable_virustotal)),
            enable_ipinfo=bool(data.get("enable_ipinfo", defaults.enable_ipinfo)),
            enable_otx=bool(data.get("enable_otx", defaults.enable_otx)),
            threat_intel_cache_ttl_minutes=max(
                1,
                int(data.get("threat_intel_cache_ttl_minutes", defaults.threat_intel_cache_ttl_minutes)),
            ),
            threat_intel_timeout_seconds=max(
                1.0,
                float(data.get("threat_intel_timeout_seconds", defaults.threat_intel_timeout_seconds)),
            ),
            threat_intel_rate_limit_rpm=max(
                1,
                int(data.get("threat_intel_rate_limit_rpm", defaults.threat_intel_rate_limit_rpm)),
            ),
            executive_ai_wording=bool(data.get("executive_ai_wording", defaults.executive_ai_wording)),
            external_lookups_consent=bool(
                data.get("external_lookups_consent", defaults.external_lookups_consent)
            ),
            ip_masking=(
                str(data.get("ip_masking", defaults.ip_masking)).strip().lower()
                if str(data.get("ip_masking", defaults.ip_masking)).strip().lower() in ("off", "mask", "hash")
                else "off"
            ),
        )


def ensure_directories() -> None:
    """Create runtime directories if they do not already exist."""
    for directory in (DATA_DIR, DATABASE_DIR, REPORTS_DIR, OUT_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def save_config(
    config: DetectionConfig,
    config_path: Path = CONFIG_PATH,
    db_path: Path | None = DEFAULT_DB_PATH,
) -> None:
    """Persist DetectionConfig to JSON and optionally SQLite."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = config.to_dict()
    config_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if db_path is not None:
        from database import save_setting

        save_setting("detection_config", payload, db_path=db_path)


def load_config(
    config_path: Path = CONFIG_PATH,
    db_path: Path | None = DEFAULT_DB_PATH,
) -> DetectionConfig:
    """Load DetectionConfig from SQLite first, then JSON fallback, else defaults."""
    if db_path is not None and db_path.exists():
        from database import load_setting

        stored = load_setting("detection_config", db_path=db_path)
        if isinstance(stored, dict):
            return DetectionConfig.from_dict(stored)

    if config_path.exists():
        try:
            raw = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return DetectionConfig.from_dict(raw)
        except (OSError, json.JSONDecodeError):
            pass

    return DetectionConfig()
