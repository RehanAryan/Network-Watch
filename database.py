"""SQLite persistence layer for alerts, triage history, settings, and historical analytics."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable

from config import DEFAULT_DB_PATH

ALERT_STATUSES = ("Open", "Investigating", "Resolved", "False Positive")
SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_connection(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection with row dictionary access enabled."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    """Initialize all required SQLite tables and indexes if absent."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ingestions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                period_start TEXT,
                period_end TEXT,
                total_records INTEGER NOT NULL,
                valid_records INTEGER NOT NULL,
                skipped_records INTEGER NOT NULL,
                invalid_records INTEGER NOT NULL,
                duplicate_records INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                inbound_bytes INTEGER NOT NULL,
                outbound_bytes INTEGER NOT NULL,
                internal_bytes INTEGER NOT NULL,
                unique_devices INTEGER NOT NULL,
                alerts_generated INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_daily_stats (
                stat_date TEXT NOT NULL,
                source_name TEXT NOT NULL,
                flow_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                inbound_bytes INTEGER NOT NULL,
                outbound_bytes INTEGER NOT NULL,
                internal_bytes INTEGER NOT NULL,
                tcp_count INTEGER NOT NULL,
                udp_count INTEGER NOT NULL,
                icmp_count INTEGER NOT NULL,
                other_count INTEGER NOT NULL,
                unique_sources INTEGER NOT NULL,
                PRIMARY KEY (stat_date, source_name)
            );

            CREATE TABLE IF NOT EXISTS historical_port_stats (
                stat_date TEXT NOT NULL,
                source_name TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                flow_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                PRIMARY KEY (stat_date, source_name, port, protocol)
            );

            CREATE TABLE IF NOT EXISTS traffic_hourly_stats (
                stat_date TEXT NOT NULL,
                hour INTEGER NOT NULL,
                source_name TEXT NOT NULL,
                flow_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                outbound_bytes INTEGER NOT NULL,
                inbound_bytes INTEGER NOT NULL,
                internal_bytes INTEGER NOT NULL,
                PRIMARY KEY (stat_date, hour, source_name)
            );

            CREATE TABLE IF NOT EXISTS historical_host_stats (
                stat_date TEXT NOT NULL,
                source_name TEXT NOT NULL,
                ip TEXT NOT NULL,
                direction_role TEXT NOT NULL,
                flow_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                PRIMARY KEY (stat_date, source_name, ip, direction_role)
            );

            CREATE TABLE IF NOT EXISTS historical_day_quality (
                stat_date TEXT NOT NULL,
                source_name TEXT NOT NULL,
                total_records INTEGER NOT NULL,
                valid_records INTEGER NOT NULL,
                invalid_records INTEGER NOT NULL,
                duplicate_records INTEGER NOT NULL,
                unique_devices INTEGER NOT NULL,
                PRIMARY KEY (stat_date, source_name)
            );

            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                fingerprint TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                end_timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 0,
                ports_summary TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL DEFAULT 'TCP',
                traffic_volume INTEGER NOT NULL DEFAULT 0,
                packet_count INTEGER NOT NULL DEFAULT 0,
                alert_category TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'Medium',
                detection_reason TEXT NOT NULL,
                evidence_lines TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'Open',
                analyst_notes TEXT NOT NULL DEFAULT '',
                source_dataset TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alert_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                old_status TEXT,
                new_status TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                changed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS live_flows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_port INTEGER DEFAULT 0,
                dst_port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                bytes INTEGER NOT NULL,
                packets INTEGER NOT NULL DEFAULT 1,
                session_id TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_intel_cache (
                indicator TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                abuse_score INTEGER,
                vt_malicious INTEGER,
                vt_suspicious INTEGER,
                otx_pulses INTEGER,
                country TEXT DEFAULT '',
                city TEXT DEFAULT '',
                isp TEXT DEFAULT '',
                asn TEXT DEFAULT '',
                api_status TEXT DEFAULT '',
                last_checked TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_live_flows_session ON live_flows(session_id);
            """
        )

        # Safe column migration for existing SQLite databases created prior to threat intel add-on
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
        }
        migrations = {
            "assignee": "TEXT NOT NULL DEFAULT ''",
            "intel_indicator": "TEXT NOT NULL DEFAULT ''",
            "intel_summary": "TEXT NOT NULL DEFAULT ''",
            "intel_risk_score": "INTEGER NOT NULL DEFAULT 0",
            "priority_label": "TEXT NOT NULL DEFAULT ''",
            "intel_checked_at": "TEXT NOT NULL DEFAULT ''",
        }
        for col_name, col_def in migrations.items():
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_def}")


def save_setting(key: str, value: Any, db_path: Path = DEFAULT_DB_PATH) -> None:
    """Save a JSON-serializable setting in SQLite."""
    init_db(db_path)
    now = _utc_now_iso()
    encoded = json.dumps(value)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
            """,
            (key, encoded, now),
        )


def load_setting(key: str, default: Any = None, db_path: Path = DEFAULT_DB_PATH) -> Any:
    """Load a JSON-decoded setting from SQLite."""
    if not db_path.exists():
        return default
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except json.JSONDecodeError:
            return default


def alert_fingerprint(alert: Any) -> str:
    """Compute a deterministic fingerprint so identical alerts are never duplicated."""
    start_str = alert.start.strftime("%Y-%m-%d %H:%M:%S")
    end_str = alert.end.strftime("%Y-%m-%d %H:%M:%S")
    dst_ip = getattr(alert, "dst_ip", "")
    port = getattr(alert, "port", 0)
    protocol = getattr(alert, "protocol", "TCP")
    raw = f"{alert.kind}|{alert.host}|{dst_ip}|{port}|{protocol}|{start_str}|{end_str}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def upsert_alerts(
    alerts: Iterable[Any],
    source_dataset: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> tuple[int, int]:
    """
    Insert newly detected alerts into SQLite without duplicating existing ones.

    Existing alerts keep their current investigation status and analyst notes.
    Returns (inserted_count, skipped_existing_count).
    """
    init_db(db_path)
    now = _utc_now_iso()
    inserted = 0
    existing = 0

    with get_connection(db_path) as conn:
        for alert in alerts:
            fp = alert_fingerprint(alert)
            row = conn.execute(
                "SELECT alert_id FROM alerts WHERE fingerprint = ?",
                (fp,),
            ).fetchone()
            if row is not None:
                existing += 1
                continue

            alert_id = f"ALT-{fp[:10].upper()}"
            ts_start = alert.start.strftime("%Y-%m-%d %H:%M:%S")
            ts_end = alert.end.strftime("%Y-%m-%d %H:%M:%S")
            dst_ip = str(getattr(alert, "dst_ip", "") or "-")
            port = int(getattr(alert, "port", 0) or 0)
            ports_summary = str(getattr(alert, "ports_summary", "") or (str(port) if port else "-"))
            protocol = str(getattr(alert, "protocol", "TCP") or "TCP")
            traffic_volume = int(getattr(alert, "traffic_volume", 0) or 0)
            packet_count = int(getattr(alert, "packet_count", 0) or 0)
            severity = str(getattr(alert, "severity", "Medium") or "Medium")
            if severity not in SEVERITY_LEVELS:
                severity = "Medium"
            evidence_json = json.dumps(list(getattr(alert, "lines", ())))

            conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, fingerprint, timestamp, end_timestamp,
                    src_ip, dst_ip, port, ports_summary, protocol,
                    traffic_volume, packet_count, alert_category, severity,
                    detection_reason, evidence_lines, status, analyst_notes,
                    source_dataset, intel_indicator, intel_summary,
                    intel_risk_score, priority_label, intel_checked_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', '', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    fp,
                    ts_start,
                    ts_end,
                    alert.host,
                    dst_ip,
                    port,
                    ports_summary,
                    protocol,
                    traffic_volume,
                    packet_count,
                    alert.kind,
                    severity,
                    alert.reason,
                    evidence_json,
                    source_dataset,
                    str(getattr(alert, "intel_indicator", "") or ""),
                    str(getattr(alert, "intel_summary", "") or ""),
                    int(getattr(alert, "intel_risk_score", 0) or 0),
                    str(getattr(alert, "priority_label", "") or severity),
                    str(getattr(alert, "intel_checked_at", "") or ""),
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO alert_history (alert_id, old_status, new_status, note, changed_at)
                VALUES (?, NULL, 'Open', 'Alert automatically generated', ?)
                """,
                (alert_id, now),
            )
            inserted += 1

    return inserted, existing


def query_alerts(
    *,
    severity: str | None = None,
    category: str | None = None,
    status: str | None = None,
    ip_search: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> list[dict[str, Any]]:
    """Retrieve alerts from SQLite with optional filtering and IP search."""
    if not db_path.exists():
        return []
    init_db(db_path)

    clauses: list[str] = []
    params: list[Any] = []

    if severity and severity != "All":
        if severity == "Critical":
            clauses.append("(severity = 'Critical' OR priority_label = 'Critical')")
        else:
            clauses.append("severity = ?")
            params.append(severity)
    if category and category != "All":
        clauses.append("alert_category = ?")
        params.append(category)
    if status and status != "All":
        clauses.append("status = ?")
        params.append(status)
    if ip_search and ip_search.strip():
        needle = f"%{ip_search.strip()}%"
        clauses.append(
            "(src_ip LIKE ? OR dst_ip LIKE ? OR alert_id LIKE ? OR detection_reason LIKE ? OR ports_summary LIKE ? OR protocol LIKE ?)"
        )
        params.extend([needle, needle, needle, needle, needle, needle])
    if date_from:
        clauses.append("substr(timestamp, 1, 10) >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("substr(timestamp, 1, 10) <= ?")
        params.append(date_to)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT * FROM alerts
        {where_sql}
        ORDER BY
            CASE
                WHEN severity = 'Critical' OR priority_label = 'Critical' THEN 0
                WHEN severity = 'High' THEN 1
                WHEN severity = 'Medium' THEN 2
                ELSE 3
            END,
            timestamp DESC
    """
    with get_connection(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["evidence_list"] = json.loads(item.get("evidence_lines") or "[]")
            except json.JSONDecodeError:
                item["evidence_list"] = []
            results.append(item)
        return results


def update_alert_triage(
    alert_id: str,
    status: str,
    analyst_notes: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> bool:
    """Update an alert's investigation status and notes, recording an audit entry."""
    if status not in ALERT_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Must be one of {ALERT_STATUSES}")
    init_db(db_path)
    now = _utc_now_iso()

    with get_connection(db_path) as conn:
        current = conn.execute(
            "SELECT status, analyst_notes FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        if current is None:
            return False

        conn.execute(
            """
            UPDATE alerts
            SET status = ?, analyst_notes = ?, updated_at = ?
            WHERE alert_id = ?
            """,
            (status, analyst_notes.strip(), now, alert_id),
        )
        if current["status"] != status or current["analyst_notes"] != analyst_notes.strip():
            conn.execute(
                """
                INSERT INTO alert_history (alert_id, old_status, new_status, note, changed_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (alert_id, current["status"], status, analyst_notes.strip(), now),
            )
        return True


def bulk_update_alert_triage(
    alert_ids: Any,
    status: str,
    analyst_notes: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> tuple[int, int]:
    """Apply one triage status/note to many alerts. Returns (updated, skipped).

    Unknown alert ids are skipped (counted), never raised. An empty selection
    is a no-op. Existing per-alert notes are preserved when ``analyst_notes``
    is empty; otherwise the supplied note replaces them (audit history kept
    by :func:`update_alert_triage`).
    """
    if status not in ALERT_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Must be one of {ALERT_STATUSES}")
    ids = [str(a).strip() for a in (alert_ids or []) if str(a).strip()]
    # Deduplicate while preserving order.
    seen: set[str] = set()
    unique: list[str] = []
    for aid in ids:
        if aid not in seen:
            seen.add(aid)
            unique.append(aid)
    if not unique:
        return (0, 0)
    init_db(db_path)
    updated = 0
    skipped = 0
    for aid in unique:
        if str(analyst_notes or "").strip():
            ok = update_alert_triage(aid, status, analyst_notes, db_path=db_path)
        else:
            with get_connection(db_path) as conn:
                row = conn.execute("SELECT analyst_notes FROM alerts WHERE alert_id = ?", (aid,)).fetchone()
            ok = update_alert_triage(aid, status, (row["analyst_notes"] if row else ""), db_path=db_path) if row else False
        if ok:
            updated += 1
        else:
            skipped += 1
    return (updated, skipped)


def get_alert_history(alert_id: str, db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Fetch triage audit history for a given alert ID."""
    if not db_path.exists():
        return []
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM alert_history WHERE alert_id = ? ORDER BY id DESC",
            (alert_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def record_ingestion(
    export: Any,
    *,
    source_type: str = "csv",
    alerts_generated: int = 0,
    internal_fn: Any = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> None:
    """Record ingestion summary and daily/port traffic rollups into SQLite."""
    init_db(db_path)
    now = _utc_now_iso()

    total_bytes = 0
    inbound_bytes = 0
    outbound_bytes = 0
    internal_bytes = 0
    devices: set[str] = set()

    daily: dict[str, dict[str, Any]] = {}
    hourly: dict[tuple[str, int], dict[str, int]] = {}
    port_rollup: dict[tuple[str, int, str], dict[str, int]] = {}
    host_rollup: dict[tuple[str, str, str], dict[str, int]] = {}

    for flow in export.flows:
        devices.add(flow.src)
        devices.add(flow.dst)
        total_bytes += flow.size

        src_int = internal_fn(flow.src) if internal_fn else flow.is_internal_src()
        dst_int = internal_fn(flow.dst) if internal_fn else flow.is_internal_dst()
        if src_int and not dst_int:
            outbound_bytes += flow.size
            flow_out = flow.size
            flow_in = 0
            flow_internal = 0
        elif not src_int and dst_int:
            inbound_bytes += flow.size
            flow_out = 0
            flow_in = flow.size
            flow_internal = 0
        else:
            internal_bytes += flow.size
            flow_out = 0
            flow_in = 0
            flow_internal = flow.size

        day = flow.time.strftime("%Y-%m-%d")
        hour = flow.time.hour
        bucket = daily.setdefault(
            day,
            {
                "flow_count": 0,
                "total_bytes": 0,
                "inbound_bytes": 0,
                "outbound_bytes": 0,
                "internal_bytes": 0,
                "tcp_count": 0,
                "udp_count": 0,
                "icmp_count": 0,
                "other_count": 0,
                "sources": set(),
                "devices": set(),
            },
        )
        bucket["flow_count"] += 1
        bucket["total_bytes"] += flow.size
        bucket["inbound_bytes"] += flow_in
        bucket["outbound_bytes"] += flow_out
        bucket["internal_bytes"] += flow_internal
        bucket["sources"].add(flow.src)
        bucket["devices"].add(flow.src)
        bucket["devices"].add(flow.dst)
        if flow.protocol == "TCP":
            bucket["tcp_count"] += 1
        elif flow.protocol == "UDP":
            bucket["udp_count"] += 1
        elif flow.protocol == "ICMP":
            bucket["icmp_count"] += 1
        else:
            bucket["other_count"] += 1

        hbucket = hourly.setdefault(
            (day, hour),
            {
                "flow_count": 0,
                "total_bytes": 0,
                "outbound_bytes": 0,
                "inbound_bytes": 0,
                "internal_bytes": 0,
            },
        )
        hbucket["flow_count"] += 1
        hbucket["total_bytes"] += flow.size
        hbucket["outbound_bytes"] += flow_out
        hbucket["inbound_bytes"] += flow_in
        hbucket["internal_bytes"] += flow_internal

        pkey = (day, flow.port, flow.protocol)
        pentry = port_rollup.setdefault(pkey, {"flow_count": 0, "total_bytes": 0})
        pentry["flow_count"] += 1
        pentry["total_bytes"] += flow.size

        src_role = "internal_src" if src_int else "external_src"
        s_entry = host_rollup.setdefault((day, flow.src, src_role), {"flow_count": 0, "total_bytes": 0})
        s_entry["flow_count"] += 1
        s_entry["total_bytes"] += flow.size

        dst_role = "internal_dst" if dst_int else "external_dst"
        d_entry = host_rollup.setdefault((day, flow.dst, dst_role), {"flow_count": 0, "total_bytes": 0})
        d_entry["flow_count"] += 1
        d_entry["total_bytes"] += flow.size

    period_start = export.flows[0].time.strftime("%Y-%m-%d %H:%M:%S") if export.flows else None
    period_end = export.flows[-1].time.strftime("%Y-%m-%d %H:%M:%S") if export.flows else None

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO ingestions (
                source_name, source_type, ingested_at, period_start, period_end,
                total_records, valid_records, skipped_records, invalid_records, duplicate_records,
                total_bytes, inbound_bytes, outbound_bytes, internal_bytes,
                unique_devices, alerts_generated
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                export.label,
                source_type,
                now,
                period_start,
                period_end,
                export.records,
                len(export.flows),
                getattr(export, "skipped_count", len(export.issues)),
                getattr(export, "invalid_count", len(export.issues)),
                getattr(export, "duplicate_count", 0),
                total_bytes,
                inbound_bytes,
                outbound_bytes,
                internal_bytes,
                len(devices),
                alerts_generated,
            ),
        )

        for day, b in daily.items():
            conn.execute(
                """
                INSERT INTO traffic_daily_stats (
                    stat_date, source_name, flow_count, total_bytes,
                    inbound_bytes, outbound_bytes, internal_bytes,
                    tcp_count, udp_count, icmp_count, other_count, unique_sources
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(stat_date, source_name) DO UPDATE SET
                    flow_count = excluded.flow_count,
                    total_bytes = excluded.total_bytes,
                    inbound_bytes = excluded.inbound_bytes,
                    outbound_bytes = excluded.outbound_bytes,
                    internal_bytes = excluded.internal_bytes,
                    tcp_count = excluded.tcp_count,
                    udp_count = excluded.udp_count,
                    icmp_count = excluded.icmp_count,
                    other_count = excluded.other_count,
                    unique_sources = excluded.unique_sources
                """,
                (
                    day,
                    export.label,
                    b["flow_count"],
                    b["total_bytes"],
                    b["inbound_bytes"],
                    b["outbound_bytes"],
                    b["internal_bytes"],
                    b["tcp_count"],
                    b["udp_count"],
                    b["icmp_count"],
                    b["other_count"],
                    len(b["sources"]),
                ),
            )

        for (day, port, proto), pdata in port_rollup.items():
            conn.execute(
                """
                INSERT INTO historical_port_stats (
                    stat_date, source_name, port, protocol, flow_count, total_bytes
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(stat_date, source_name, port, protocol) DO UPDATE SET
                    flow_count = excluded.flow_count,
                    total_bytes = excluded.total_bytes
                """,
                (day, export.label, port, proto, pdata["flow_count"], pdata["total_bytes"]),
            )

        # Clear prior hourly & host rows for this source_name across the active days so re-ingestion stays strictly idempotent
        if daily:
            for day in daily:
                conn.execute(
                    "DELETE FROM traffic_hourly_stats WHERE stat_date = ? AND source_name = ?",
                    (day, export.label),
                )
                conn.execute(
                    "DELETE FROM historical_host_stats WHERE stat_date = ? AND source_name = ?",
                    (day, export.label),
                )

        conn.executemany(
            """
            INSERT INTO traffic_hourly_stats (
                stat_date, hour, source_name, flow_count, total_bytes,
                outbound_bytes, inbound_bytes, internal_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(stat_date, hour, source_name) DO UPDATE SET
                flow_count = excluded.flow_count,
                total_bytes = excluded.total_bytes,
                outbound_bytes = excluded.outbound_bytes,
                inbound_bytes = excluded.inbound_bytes,
                internal_bytes = excluded.internal_bytes
            """,
            [
                (
                    day,
                    hr,
                    export.label,
                    hb["flow_count"],
                    hb["total_bytes"],
                    hb["outbound_bytes"],
                    hb["inbound_bytes"],
                    hb["internal_bytes"],
                )
                for (day, hr), hb in hourly.items()
            ],
        )

        conn.executemany(
            """
            INSERT INTO historical_host_stats (
                stat_date, source_name, ip, direction_role, flow_count, total_bytes
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(stat_date, source_name, ip, direction_role) DO UPDATE SET
                flow_count = excluded.flow_count,
                total_bytes = excluded.total_bytes
            """,
            [
                (day, export.label, ip, role, hd["flow_count"], hd["total_bytes"])
                for (day, ip, role), hd in host_rollup.items()
            ],
        )

        num_days = max(1, len(daily))
        for day, b in daily.items():
            # Attribute file-level quality counts when single-day export; otherwise prorate/store valid flows for that day
            if num_days == 1:
                day_total = export.records
                day_inv = getattr(export, "invalid_count", len(export.issues))
                day_dup = getattr(export, "duplicate_count", 0)
            else:
                day_total = b["flow_count"]
                day_inv = 0
                day_dup = 0
            conn.execute(
                """
                INSERT INTO historical_day_quality (
                    stat_date, source_name, total_records, valid_records,
                    invalid_records, duplicate_records, unique_devices
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(stat_date, source_name) DO UPDATE SET
                    total_records = excluded.total_records,
                    valid_records = excluded.valid_records,
                    invalid_records = excluded.invalid_records,
                    duplicate_records = excluded.duplicate_records,
                    unique_devices = excluded.unique_devices
                """,
                (
                    day,
                    export.label,
                    day_total,
                    b["flow_count"],
                    day_inv,
                    day_dup,
                    len(b["devices"]),
                ),
            )


def get_historical_summary(db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Return historical traffic, alert, top IP, and top port analytics from SQLite."""
    if not db_path.exists():
        return {
            "daily_traffic": [],
            "daily_alerts": [],
            "top_suspicious_ips": [],
            "top_targeted_ports": [],
            "status_counts": {},
            "severity_counts": {},
            "ingestions": [],
        }
    init_db(db_path)

    with get_connection(db_path) as conn:
        daily_traffic = [
            dict(r)
            for r in conn.execute(
                """
                SELECT
                    stat_date,
                    SUM(flow_count) AS flow_count,
                    SUM(total_bytes) AS total_bytes,
                    SUM(inbound_bytes) AS inbound_bytes,
                    SUM(outbound_bytes) AS outbound_bytes,
                    SUM(internal_bytes) AS internal_bytes,
                    SUM(tcp_count) AS tcp_count,
                    SUM(udp_count) AS udp_count,
                    SUM(icmp_count) AS icmp_count,
                    SUM(other_count) AS other_count,
                    MAX(unique_sources) AS unique_sources
                FROM traffic_daily_stats
                GROUP BY stat_date
                ORDER BY stat_date ASC
                """
            ).fetchall()
        ]

        daily_alerts = [
            dict(r)
            for r in conn.execute(
                """
                SELECT
                    substr(timestamp, 1, 10) AS alert_date,
                    COUNT(*) AS total_alerts,
                    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) AS high_alerts,
                    SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) AS medium_alerts,
                    SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) AS low_alerts,
                    SUM(CASE WHEN status IN ('Resolved', 'False Positive') THEN 1 ELSE 0 END) AS resolved_alerts,
                    SUM(CASE WHEN status IN ('Open', 'Investigating') THEN 1 ELSE 0 END) AS unresolved_alerts
                FROM alerts
                GROUP BY substr(timestamp, 1, 10)
                ORDER BY alert_date ASC
                """
            ).fetchall()
        ]

        top_suspicious_ips = [
            dict(r)
            for r in conn.execute(
                """
                SELECT
                    src_ip,
                    COUNT(*) AS alert_count,
                    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) AS high_count,
                    SUM(traffic_volume) AS total_volume,
                    MAX(timestamp) AS last_seen
                FROM alerts
                GROUP BY src_ip
                ORDER BY alert_count DESC, high_count DESC, total_volume DESC
                LIMIT 15
                """
            ).fetchall()
        ]

        top_targeted_ports = [
            dict(r)
            for r in conn.execute(
                """
                SELECT
                    port,
                    protocol,
                    SUM(flow_count) AS flow_count,
                    SUM(total_bytes) AS total_bytes
                FROM historical_port_stats
                GROUP BY port, protocol
                ORDER BY flow_count DESC
                LIMIT 20
                """
            ).fetchall()
        ]

        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status"
        ).fetchall()
        status_counts = {r["status"]: r["cnt"] for r in status_rows}

        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
        ).fetchall()
        severity_counts = {r["severity"]: r["cnt"] for r in severity_rows}

        ingestions = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ingestions ORDER BY id DESC LIMIT 25"
            ).fetchall()
        ]

    return {
        "daily_traffic": daily_traffic,
        "daily_alerts": daily_alerts,
        "top_suspicious_ips": top_suspicious_ips,
        "top_targeted_ports": top_targeted_ports,
        "status_counts": status_counts,
        "severity_counts": severity_counts,
        "ingestions": ingestions,
    }


def insert_live_flows(rows: list[dict[str, Any]], session_id: str, db_path: Path = DEFAULT_DB_PATH) -> int:
    """Persist metadata-only live flow records to SQLite."""
    if not rows:
        return 0
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.executemany(
            """
            INSERT INTO live_flows (
                timestamp, src_ip, dst_ip, src_port, dst_port, protocol, bytes, packets, session_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    r["timestamp"],
                    r["src_ip"],
                    r["dst_ip"],
                    int(r.get("src_port", 0)),
                    int(r.get("dst_port", 0)),
                    str(r.get("protocol", "TCP")).upper(),
                    int(r.get("bytes", 0)),
                    int(r.get("packets", 1)),
                    session_id,
                )
                for r in rows
            ],
        )
    return len(rows)


def query_live_flows(limit: int = 500, db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Query recent live-captured flow metadata rows."""
    if not db_path.exists():
        return []
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM live_flows ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def clear_database(db_path: Path = DEFAULT_DB_PATH) -> None:
    """Clear operational tables (alerts, history, ingestions, stats, live_flows, threat_intel_cache) while preserving settings."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            DELETE FROM alert_history;
            DELETE FROM alerts;
            DELETE FROM ingestions;
            DELETE FROM traffic_daily_stats;
            DELETE FROM traffic_hourly_stats;
            DELETE FROM historical_port_stats;
            DELETE FROM historical_host_stats;
            DELETE FROM historical_day_quality;
            DELETE FROM live_flows;
            DELETE FROM threat_intel_cache;
            """
        )


def save_threat_intel_cache(entry: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> None:
    """Persist aggregated threat intelligence result for an IP or domain indicator."""
    init_db(db_path)
    payload = json.dumps(entry)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO threat_intel_cache (
                indicator, indicator_type, payload_json,
                abuse_score, vt_malicious, vt_suspicious, otx_pulses,
                country, city, isp, asn, api_status, last_checked
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(indicator) DO UPDATE SET
                indicator_type = excluded.indicator_type,
                payload_json = excluded.payload_json,
                abuse_score = excluded.abuse_score,
                vt_malicious = excluded.vt_malicious,
                vt_suspicious = excluded.vt_suspicious,
                otx_pulses = excluded.otx_pulses,
                country = excluded.country,
                city = excluded.city,
                isp = excluded.isp,
                asn = excluded.asn,
                api_status = excluded.api_status,
                last_checked = excluded.last_checked
            """,
            (
                entry["indicator"],
                entry.get("indicator_type", "ip"),
                payload,
                entry.get("abuse_score"),
                entry.get("vt_malicious"),
                entry.get("vt_suspicious"),
                entry.get("otx_pulses"),
                entry.get("country", "") or "",
                entry.get("city", "") or "",
                entry.get("isp", "") or "",
                entry.get("asn", "") or "",
                entry.get("api_status", "") or "",
                entry.get("last_checked") or _utc_now_iso(),
            ),
        )


def get_threat_intel_cache(indicator: str, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    """Fetch a cached threat intelligence entry from SQLite if present."""
    if not db_path.exists():
        return None
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM threat_intel_cache WHERE indicator = ?",
            (indicator.strip().lower(),),
        ).fetchone()
        if not row:
            # Also try exact case for IPs
            row = conn.execute(
                "SELECT * FROM threat_intel_cache WHERE indicator = ?",
                (indicator.strip(),),
            ).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row["payload_json"])
            return data
        except json.JSONDecodeError:
            return None


def list_threat_intel_cache(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Return all cached threat intelligence entries ordered by most recently checked."""
    if not db_path.exists():
        return []
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM threat_intel_cache ORDER BY last_checked DESC"
        ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                item = json.loads(row["payload_json"])
            except json.JSONDecodeError:
                item = dict(row)
            results.append(item)
        return results


def update_alert_intelligence(
    alert_id: str,
    *,
    intel_indicator: str,
    intel_summary: str,
    intel_risk_score: int,
    priority_label: str,
    intel_checked_at: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> bool:
    """Update external threat intelligence correlation fields on an existing alert without changing triage notes."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            UPDATE alerts
            SET intel_indicator = ?,
                intel_summary = ?,
                intel_risk_score = ?,
                priority_label = ?,
                intel_checked_at = ?
            WHERE alert_id = ?
            """,
            (
                intel_indicator,
                intel_summary,
                int(intel_risk_score),
                priority_label,
                intel_checked_at,
                alert_id,
            ),
        )
        return cur.rowcount > 0


def assign_alert(alert_id: str, assignee: str, db_path: Path = DEFAULT_DB_PATH) -> bool:
    """Assign an alert to an analyst (recorded in triage history)."""
    init_db(db_path)
    clean = str(assignee or "").strip()[:80]
    now = _utc_now_iso()
    with get_connection(db_path) as conn:
        cur = conn.execute(
            "UPDATE alerts SET assignee = ?, updated_at = ? WHERE alert_id = ?",
            (clean, now, alert_id),
        )
        if cur.rowcount > 0:
            conn.execute(
                """
                INSERT INTO alert_history (alert_id, old_status, new_status, note, changed_at)
                SELECT alert_id, status, status, ?, ? FROM alerts WHERE alert_id = ?
                """,
                (f"Assigned to {clean or 'unassigned'}", now, alert_id),
            )
        return cur.rowcount > 0


def update_alert_severity(
    alert_id: str,
    severity: str,
    note: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> bool:
    """Update an alert's severity/priority label and log an audit history entry."""
    if severity not in SEVERITY_LEVELS:
        raise ValueError(f"Invalid severity '{severity}'. Must be one of {SEVERITY_LEVELS}")
    init_db(db_path)
    now = _utc_now_iso()
    with get_connection(db_path) as conn:
        cur_row = conn.execute(
            "SELECT status, severity, priority_label FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        if cur_row is None:
            return False
        conn.execute(
            "UPDATE alerts SET severity = ?, priority_label = ?, updated_at = ? WHERE alert_id = ?",
            (severity, severity, now, alert_id),
        )
        msg = f"Severity changed {cur_row['severity']} -> {severity}"
        if note.strip():
            msg += f" ({note.strip()})"
        conn.execute(
            """
            INSERT INTO alert_history (alert_id, old_status, new_status, note, changed_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (alert_id, cur_row["status"], cur_row["status"], msg, now),
        )
        return True


def append_alert_note(
    alert_id: str,
    note: str,
    *,
    author: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> bool:
    """Append a timestamped investigation note to an alert and record it in history."""
    clean = str(note or "").strip()
    if not clean:
        return False
    init_db(db_path)
    now = _utc_now_iso()
    prefix = f"[{now} UTC" + (f" · {author.strip()}" if author.strip() else "") + "] "
    line = prefix + clean
    with get_connection(db_path) as conn:
        cur_row = conn.execute(
            "SELECT status, analyst_notes FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        if cur_row is None:
            return False
        existing = str(cur_row["analyst_notes"] or "").strip()
        updated = (existing + "\n" + line).strip() if existing else line
        conn.execute(
            "UPDATE alerts SET analyst_notes = ?, updated_at = ? WHERE alert_id = ?",
            (updated, now, alert_id),
        )
        conn.execute(
            """
            INSERT INTO alert_history (alert_id, old_status, new_status, note, changed_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (alert_id, cur_row["status"], cur_row["status"], f"Note added: {clean[:240]}", now),
        )
        return True


def get_historical_device_activity(
    db_path: Path = DEFAULT_DB_PATH,
    *,
    ip: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> dict[str, Any]:
    """Return daily unique device counts, top historical hosts, and per-host timeline from SQLite."""
    if not db_path.exists():
        return {"daily_devices": [], "top_hosts": [], "selected_series": []}
    init_db(db_path)

    clauses: list[str] = []
    params: list[Any] = []
    if date_from:
        clauses.append("stat_date >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("stat_date <= ?")
        params.append(date_to)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    day_sql = f"""
        SELECT stat_date, MAX(unique_devices) AS unique_devices, SUM(valid_records) AS valid_records
        FROM historical_day_quality
        {where_sql}
        GROUP BY stat_date
        ORDER BY stat_date ASC
    """
    host_sql = f"""
        SELECT ip, SUM(flow_count) AS flow_count, SUM(total_bytes) AS total_bytes,
               MIN(stat_date) AS first_date, MAX(stat_date) AS last_date, COUNT(DISTINCT stat_date) AS active_days
        FROM historical_host_stats
        {where_sql}
        GROUP BY ip
        ORDER BY total_bytes DESC, flow_count DESC
        LIMIT 25
    """
    with get_connection(db_path) as conn:
        daily_devices = [dict(r) for r in conn.execute(day_sql, params).fetchall()]
        top_hosts = [dict(r) for r in conn.execute(host_sql, params).fetchall()]
        selected_series: list[dict[str, Any]] = []
        if ip and ip.strip():
            sel_clauses = list(clauses) + ["ip = ?"]
            sel_params = list(params) + [ip.strip()]
            sel_where = f"WHERE {' AND '.join(sel_clauses)}"
            sel_sql = f"""
                SELECT stat_date, SUM(flow_count) AS flow_count, SUM(total_bytes) AS total_bytes
                FROM historical_host_stats
                {sel_where}
                GROUP BY stat_date
                ORDER BY stat_date ASC
            """
            selected_series = [dict(r) for r in conn.execute(sel_sql, sel_params).fetchall()]

    return {
        "daily_devices": daily_devices,
        "top_hosts": top_hosts,
        "selected_series": selected_series,
    }
