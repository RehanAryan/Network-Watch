"""Calendar-based Day, Week, Month, and full-history period analytics for Network Watch."""

from __future__ import annotations

import calendar
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from ipaddress import ip_network
import json
from pathlib import Path
from typing import Any

from config import DEFAULT_DB_PATH, DetectionConfig
from database import ALERT_STATUSES, SEVERITY_LEVELS, get_connection, init_db
from flows import Export, internal
from rules import Alert, KINDS, MIB, matches_backup_exception, scan_with_diagnostics
from traffic_views import donut_service_slices, infer_service, service_color, traffic_by_service

PeriodSource = Path | Export | dict[str, Any] | None


def _coerce_date(val: date | datetime | str) -> date:
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    return datetime.strptime(str(val).strip()[:10], "%Y-%m-%d").date()


def _resolve_source(source: PeriodSource) -> dict[str, Any]:
    """
    Resolve source into either SQLite DB mode or in-memory Export mode.

    If a dict supplies both db_path and export, uses SQLite when it contains daily stats
    unless prefer_export=True.
    """
    if isinstance(source, Export):
        cfg = DetectionConfig()
        return {"mode": "export", "export": source, "alerts": None, "config": cfg}

    if isinstance(source, dict):
        cfg = source.get("config") or DetectionConfig()
        db_path = source.get("db_path")
        exp = source.get("export")
        prefer_export = bool(source.get("prefer_export", False))
        if not prefer_export and isinstance(db_path, Path) and db_path.exists():
            init_db(db_path)
            with get_connection(db_path) as conn:
                cnt = conn.execute("SELECT COUNT(*) FROM traffic_daily_stats").fetchone()[0]
            if cnt > 0:
                return {"mode": "db", "db_path": db_path, "config": cfg}
        if isinstance(exp, Export):
            return {"mode": "export", "export": exp, "alerts": source.get("alerts"), "config": cfg}
        if isinstance(db_path, Path):
            return {"mode": "db", "db_path": db_path, "config": cfg}

    db_path = source if isinstance(source, Path) else DEFAULT_DB_PATH
    return {"mode": "db", "db_path": db_path, "config": DetectionConfig()}


def _export_alerts(resolved: dict[str, Any]) -> list[Alert]:
    if resolved["alerts"] is not None:
        return list(resolved["alerts"])
    return scan_with_diagnostics(resolved["export"], config=resolved["config"]).alerts


def _alert_to_dict(a: Alert) -> dict[str, Any]:
    return {
        "alert_id": f"MEM-{a.host}-{a.start:%Y%m%d%H%M%S}",
        "timestamp": a.start.strftime("%Y-%m-%d %H:%M:%S"),
        "end_timestamp": a.end.strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": a.host,
        "dst_ip": a.dst_ip,
        "port": a.port,
        "ports_summary": a.ports_summary,
        "protocol": a.protocol,
        "traffic_volume": a.traffic_volume,
        "alert_category": a.kind,
        "severity": a.severity,
        "detection_reason": a.reason,
        "status": "Open",
        "analyst_notes": "",
        "evidence_list": list(a.lines),
        "hour": a.start.hour,
    }


def available_dates(source: PeriodSource = None) -> dict[str, Any]:
    """Return sorted UTC dates that have flow data, plus min_date and max_date."""
    res = _resolve_source(source)
    date_set: set[date] = set()

    if res["mode"] == "export":
        for f in res["export"].flows:
            date_set.add(f.time.date())
    else:
        db_path: Path = res["db_path"]
        if db_path.exists():
            init_db(db_path)
            with get_connection(db_path) as conn:
                rows = conn.execute(
                    "SELECT DISTINCT stat_date FROM traffic_daily_stats ORDER BY stat_date ASC"
                ).fetchall()
            for r in rows:
                try:
                    date_set.add(_coerce_date(r["stat_date"]))
                except ValueError:
                    continue

    sorted_dates = sorted(date_set)
    return {
        "dates": sorted_dates,
        "date_strs": [d.strftime("%Y-%m-%d") for d in sorted_dates],
        "min_date": sorted_dates[0] if sorted_dates else None,
        "max_date": sorted_dates[-1] if sorted_dates else None,
        "count": len(sorted_dates),
    }


def hourly_profile(target_date: date | datetime | str, source: PeriodSource = None) -> dict[str, Any]:
    """Return 24 UTC hourly buckets (flows, bytes, directional splits) for target_date."""
    d = _coerce_date(target_date)
    d_str = d.strftime("%Y-%m-%d")
    res = _resolve_source(source)

    buckets = [
        {
            "hour": h,
            "label": f"{h:02d}:00",
            "flows": 0,
            "bytes": 0,
            "outbound_bytes": 0,
            "inbound_bytes": 0,
            "internal_bytes": 0,
        }
        for h in range(24)
    ]

    if res["mode"] == "export":
        export: Export = res["export"]
        cfg: DetectionConfig = res["config"]
        network = ip_network(cfg.internal_cidr, strict=False)
        day_flows = [f for f in export.flows if f.time.date() == d]
        for f in day_flows:
            hb = buckets[f.time.hour]
            hb["flows"] += 1
            hb["bytes"] += f.size
            direction = f.direction(network)
            if direction == "Outbound":
                hb["outbound_bytes"] += f.size
            elif direction == "Inbound":
                hb["inbound_bytes"] += f.size
            elif direction == "Internal":
                hb["internal_bytes"] += f.size
        return {
            "date": d,
            "date_str": d_str,
            "hourly_available": bool(day_flows),
            "note": "" if day_flows else "No data for this period",
            "hours": buckets,
        }

    db_path: Path = res["db_path"]
    if not db_path.exists():
        return {
            "date": d,
            "date_str": d_str,
            "hourly_available": False,
            "note": "No data for this period",
            "hours": buckets,
        }

    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT
                hour,
                SUM(flow_count) AS flows,
                SUM(total_bytes) AS total_bytes,
                SUM(outbound_bytes) AS outbound_bytes,
                SUM(inbound_bytes) AS inbound_bytes,
                SUM(internal_bytes) AS internal_bytes
            FROM traffic_hourly_stats
            WHERE stat_date = ?
            GROUP BY hour
            """,
            (d_str,),
        ).fetchall()
        daily_cnt = conn.execute(
            "SELECT COUNT(*) FROM traffic_daily_stats WHERE stat_date = ?",
            (d_str,),
        ).fetchone()[0]

    if not rows:
        note = (
            "Hourly detail not available for this day, re-load the file"
            if daily_cnt > 0
            else "No data for this period"
        )
        return {
            "date": d,
            "date_str": d_str,
            "hourly_available": False,
            "note": note,
            "hours": buckets,
        }

    for r in rows:
        hr = int(r["hour"])
        if 0 <= hr <= 23:
            buckets[hr]["flows"] = int(r["flows"] or 0)
            buckets[hr]["bytes"] = int(r["total_bytes"] or 0)
            buckets[hr]["outbound_bytes"] = int(r["outbound_bytes"] or 0)
            buckets[hr]["inbound_bytes"] = int(r["inbound_bytes"] or 0)
            buckets[hr]["internal_bytes"] = int(r["internal_bytes"] or 0)

    return {
        "date": d,
        "date_str": d_str,
        "hourly_available": True,
        "note": "",
        "hours": buckets,
    }


def _top_services_from_ports(port_rows: list[tuple[int, int, int]]) -> list[dict[str, Any]]:
    """Aggregate (port, flow_count, total_bytes) tuples into top 5 inferred services."""
    agg: dict[str, dict[str, Any]] = {}
    total_b = 0
    for port, flows, size in port_rows:
        svc, _, _ = infer_service(int(port))
        total_b += int(size)
        entry = agg.setdefault(
            svc,
            {"service": svc, "flows": 0, "bytes": 0, "color": service_color(svc)},
        )
        entry["flows"] += int(flows)
        entry["bytes"] += int(size)

    ranked = sorted(agg.values(), key=lambda x: (x["bytes"], x["flows"]), reverse=True)[:5]
    denom = float(total_b) or 1.0
    for item in ranked:
        item["share_pct"] = round(item["bytes"] / denom * 100.0, 2)
    return ranked


def _empty_day_summary(d: date, d_str: str) -> dict[str, Any]:
    return {
        "date": d,
        "date_str": d_str,
        "has_data": False,
        "flows": 0,
        "unique_devices": 0,
        "total_bytes": 0,
        "outbound_bytes": 0,
        "inbound_bytes": 0,
        "internal_bytes": 0,
        "total_alerts": 0,
        "by_severity": {s: 0 for s in SEVERITY_LEVELS},
        "by_kind": {k: 0 for k in KINDS},
        "by_status": {st: 0 for st in ALERT_STATUSES},
        "alerts": [],
        "top_services": [],
        "top_internal_hosts": [],
        "top_external_destinations": [],
        "routine_verified": [],
        "data_quality": {
            "total_records": 0,
            "valid_records": 0,
            "invalid_records": 0,
            "duplicate_records": 0,
        },
        "hourly_available": False,
        "hourly_note": "No data for this period",
    }


def day_summary(target_date: date | datetime | str, source: PeriodSource = None) -> dict[str, Any]:
    """Return full KPI, alert, top-service, top-host, and data-quality summary for one UTC date."""
    d = _coerce_date(target_date)
    d_str = d.strftime("%Y-%m-%d")
    res = _resolve_source(source)
    cfg: DetectionConfig = res["config"]

    if res["mode"] == "export":
        export: Export = res["export"]
        network = ip_network(cfg.internal_cidr, strict=False)
        day_flows = [f for f in export.flows if f.time.date() == d]
        if not day_flows:
            return _empty_day_summary(d, d_str)

        devices: set[str] = set()
        total_b = out_b = in_b = int_b = 0
        port_tuples: list[tuple[int, int, int]] = []
        int_hosts: dict[str, dict[str, int]] = {}
        ext_dsts: dict[str, dict[str, int]] = {}
        routine: list[str] = []

        for f in day_flows:
            devices.add(f.src)
            devices.add(f.dst)
            total_b += f.size
            direction = f.direction(network)
            if direction == "Outbound":
                out_b += f.size
            elif direction == "Inbound":
                in_b += f.size
            elif direction == "Internal":
                int_b += f.size

            port_tuples.append((f.port, 1, f.size))
            if internal(f.src, network):
                ih = int_hosts.setdefault(f.src, {"flows": 0, "bytes": 0})
                ih["flows"] += 1
                ih["bytes"] += f.size
            if not internal(f.dst, network):
                ed = ext_dsts.setdefault(f.dst, {"flows": 0, "bytes": 0})
                ed["flows"] += 1
                ed["bytes"] += f.size

            bname = matches_backup_exception(f, cfg)
            if bname:
                routine.append(
                    f"Routine, verified: {f.src} -> {f.dst} ({f.size / (1024 * 1024):.1f} MiB at {f.time:%H:%M} UTC) matched '{bname}'"
                )

        all_alerts = _export_alerts(res)
        active_day_hosts: set[tuple[str, str]] = {(d_str, f.src) for f in day_flows}
        day_alerts = [
            ad for a in all_alerts
            if (ad := _alert_to_dict(a)) and _alert_active_on_day(ad, d_str, active_day_hosts)
        ]
        by_sev = Counter(a["severity"] for a in day_alerts)
        by_kind = Counter(a["alert_category"] for a in day_alerts)
        by_status = Counter(a["status"] for a in day_alerts)

        denom = float(total_b) or 1.0
        top_int = [
            {"ip": ip, "flows": v["flows"], "bytes": v["bytes"], "share_pct": round(v["bytes"] / denom * 100.0, 2)}
            for ip, v in sorted(int_hosts.items(), key=lambda kv: (kv[1]["bytes"], kv[1]["flows"]), reverse=True)[:5]
        ]
        top_ext = [
            {"ip": ip, "flows": v["flows"], "bytes": v["bytes"], "share_pct": round(v["bytes"] / denom * 100.0, 2)}
            for ip, v in sorted(ext_dsts.items(), key=lambda kv: (kv[1]["bytes"], kv[1]["flows"]), reverse=True)[:5]
        ]

        days_in_exp = len({f.time.date() for f in export.flows})
        dq = {
            "total_records": export.records if days_in_exp == 1 else len(day_flows),
            "valid_records": len(day_flows),
            "invalid_records": export.invalid_count if days_in_exp == 1 else 0,
            "duplicate_records": export.duplicate_count if days_in_exp == 1 else 0,
        }

        return {
            "date": d,
            "date_str": d_str,
            "has_data": True,
            "flows": len(day_flows),
            "unique_devices": len(devices),
            "total_bytes": total_b,
            "outbound_bytes": out_b,
            "inbound_bytes": in_b,
            "internal_bytes": int_b,
            "total_alerts": len(day_alerts),
            "by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_LEVELS},
            "by_kind": {k: by_kind.get(k, 0) for k in KINDS},
            "by_status": {st: by_status.get(st, 0) for st in ALERT_STATUSES},
            "alerts": day_alerts,
            "top_services": _top_services_from_ports(port_tuples),
            "top_internal_hosts": top_int,
            "top_external_destinations": top_ext,
            "routine_verified": routine,
            "data_quality": dq,
            "hourly_available": True,
            "hourly_note": "",
        }

    # SQLite DB mode
    db_path: Path = res["db_path"]
    if not db_path.exists():
        return _empty_day_summary(d, d_str)

    init_db(db_path)
    with get_connection(db_path) as conn:
        daily_row = conn.execute(
            """
            SELECT
                SUM(flow_count) AS flows,
                SUM(total_bytes) AS total_bytes,
                SUM(inbound_bytes) AS inbound_bytes,
                SUM(outbound_bytes) AS outbound_bytes,
                SUM(internal_bytes) AS internal_bytes,
                MAX(unique_sources) AS unique_sources
            FROM traffic_daily_stats
            WHERE stat_date = ?
            """,
            (d_str,),
        ).fetchone()

        if not daily_row or not daily_row["flows"]:
            return _empty_day_summary(d, d_str)

        dq_row = conn.execute(
            """
            SELECT
                SUM(total_records) AS total_records,
                SUM(valid_records) AS valid_records,
                SUM(invalid_records) AS invalid_records,
                SUM(duplicate_records) AS duplicate_records,
                MAX(unique_devices) AS unique_devices
            FROM historical_day_quality
            WHERE stat_date = ?
            """,
            (d_str,),
        ).fetchone()

        port_rows = conn.execute(
            """
            SELECT port, SUM(flow_count) AS flow_count, SUM(total_bytes) AS total_bytes
            FROM historical_port_stats
            WHERE stat_date = ?
            GROUP BY port
            """,
            (d_str,),
        ).fetchall()

        int_rows = conn.execute(
            """
            SELECT ip, SUM(flow_count) AS flows, SUM(total_bytes) AS total_bytes
            FROM historical_host_stats
            WHERE stat_date = ? AND direction_role = 'internal_src'
            GROUP BY ip
            ORDER BY total_bytes DESC, flows DESC
            LIMIT 5
            """,
            (d_str,),
        ).fetchall()

        ext_rows = conn.execute(
            """
            SELECT ip, SUM(flow_count) AS flows, SUM(total_bytes) AS total_bytes
            FROM historical_host_stats
            WHERE stat_date = ? AND direction_role = 'external_dst'
            GROUP BY ip
            ORDER BY total_bytes DESC, flows DESC
            LIMIT 5
            """,
            (d_str,),
        ).fetchall()

        alert_rows = conn.execute(
            """
            SELECT * FROM alerts
            WHERE substr(timestamp, 1, 10) <= ? AND substr(end_timestamp, 1, 10) >= ?
            ORDER BY CASE severity WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, timestamp DESC
            """,
            (d_str, d_str),
        ).fetchall()

        active_src_rows = conn.execute(
            """
            SELECT DISTINCT stat_date, ip
            FROM historical_host_stats
            WHERE stat_date = ? AND direction_role IN ('internal_src', 'external_src')
            """,
            (d_str,),
        ).fetchall()
        active_day_hosts_db: set[tuple[str, str]] = {(str(r["stat_date"]), str(r["ip"])) for r in active_src_rows}

        hourly_cnt = conn.execute(
            "SELECT COUNT(*) FROM traffic_hourly_stats WHERE stat_date = ?",
            (d_str,),
        ).fetchone()[0]

        # Check routine backup activity from host stats on this day
        routine: list[str] = []
        for rule in cfg.backup_exceptions:
            if not rule.get("enabled", True):
                continue
            b_src = str(rule.get("src_ip", "")).strip()
            b_dst = str(rule.get("dst_ip", "")).strip()
            if not b_src:
                continue
            b_row = conn.execute(
                """
                SELECT SUM(flow_count) AS flows, SUM(total_bytes) AS total_bytes
                FROM historical_host_stats
                WHERE stat_date = ? AND ip = ? AND direction_role = 'internal_src'
                """,
                (d_str, b_src),
            ).fetchone()
            if b_row and b_row["flows"]:
                mb = (b_row["total_bytes"] or 0) / (1024 * 1024)
                routine.append(
                    f"Routine, verified ({rule.get('name', 'Backup')}): {b_src} -> {b_dst} ({mb:.1f} MiB across {b_row['flows']} flow(s))"
                )

    day_alerts: list[dict[str, Any]] = []
    for r in alert_rows:
        item = dict(r)
        try:
            item["evidence_list"] = json.loads(item.get("evidence_lines") or "[]")
        except json.JSONDecodeError:
            item["evidence_list"] = []
        try:
            item["hour"] = int(item["timestamp"][11:13])
        except (IndexError, ValueError):
            item["hour"] = 0
        if _alert_active_on_day(item, d_str, active_day_hosts_db):
            day_alerts.append(item)

    by_sev = Counter(a["severity"] for a in day_alerts)
    by_kind = Counter(a["alert_category"] for a in day_alerts)
    by_status = Counter(a["status"] for a in day_alerts)

    total_b = int(daily_row["total_bytes"] or 0)
    denom = float(total_b) or 1.0
    flows_cnt = int(daily_row["flows"] or 0)
    uniq_devs = int((dq_row["unique_devices"] if dq_row else None) or daily_row["unique_sources"] or 0)

    dq = {
        "total_records": int((dq_row["total_records"] if dq_row else None) or flows_cnt),
        "valid_records": int((dq_row["valid_records"] if dq_row else None) or flows_cnt),
        "invalid_records": int((dq_row["invalid_records"] if dq_row else None) or 0),
        "duplicate_records": int((dq_row["duplicate_records"] if dq_row else None) or 0),
    }

    return {
        "date": d,
        "date_str": d_str,
        "has_data": True,
        "flows": flows_cnt,
        "unique_devices": uniq_devs,
        "total_bytes": total_b,
        "outbound_bytes": int(daily_row["outbound_bytes"] or 0),
        "inbound_bytes": int(daily_row["inbound_bytes"] or 0),
        "internal_bytes": int(daily_row["internal_bytes"] or 0),
        "total_alerts": len(day_alerts),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_LEVELS},
        "by_kind": {k: by_kind.get(k, 0) for k in KINDS},
        "by_status": {st: by_status.get(st, 0) for st in ALERT_STATUSES},
        "alerts": day_alerts,
        "top_services": _top_services_from_ports([(r["port"], r["flow_count"], r["total_bytes"]) for r in port_rows]),
        "top_internal_hosts": [
            {"ip": r["ip"], "flows": int(r["flows"]), "bytes": int(r["total_bytes"]), "share_pct": round(r["total_bytes"] / denom * 100.0, 2)}
            for r in int_rows
        ],
        "top_external_destinations": [
            {"ip": r["ip"], "flows": int(r["flows"]), "bytes": int(r["total_bytes"]), "share_pct": round(r["total_bytes"] / denom * 100.0, 2)}
            for r in ext_rows
        ],
        "routine_verified": routine,
        "data_quality": dq,
        "hourly_available": hourly_cnt > 0,
        "hourly_note": "" if hourly_cnt > 0 else "Hourly detail not available for this day, re-load the file",
    }


def _aggregate_date_range(
    dates_in_period: list[date],
    label: str,
    source: PeriodSource,
    *,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate day summaries over a contiguous list of calendar dates."""
    day_items = [day_summary(d, source=source) for d in dates_in_period]
    active_days = [item for item in day_items if item["has_data"]]
    days_with_data = len(active_days)
    total_days = len(dates_in_period)

    flows = sum(item["flows"] for item in active_days)
    total_b = sum(item["total_bytes"] for item in active_days)
    out_b = sum(item["outbound_bytes"] for item in active_days)
    in_b = sum(item["inbound_bytes"] for item in active_days)
    int_b = sum(item["internal_bytes"] for item in active_days)
    uniq_devs = max((item["unique_devices"] for item in active_days), default=0)

    # Deduplicate alerts spanning multiple days within the same period
    seen_alerts: dict[str, dict[str, Any]] = {}
    for item in active_days:
        for al in item["alerts"]:
            seen_alerts.setdefault(al["alert_id"], al)
    period_alerts = sorted(
        seen_alerts.values(),
        key=lambda a: ({"High": 0, "Medium": 1, "Low": 2}.get(a["severity"], 3), a["timestamp"]),
    )

    by_sev = Counter(a["severity"] for a in period_alerts)
    by_kind = Counter(a["alert_category"] for a in period_alerts)
    by_status = Counter(a["status"] for a in period_alerts)

    svc_agg: dict[str, dict[str, Any]] = {}
    int_agg: dict[str, dict[str, int]] = {}
    ext_agg: dict[str, dict[str, int]] = {}
    for item in active_days:
        for s in item["top_services"]:
            cur = svc_agg.setdefault(
                s["service"],
                {"service": s["service"], "flows": 0, "bytes": 0, "color": s["color"]},
            )
            cur["flows"] += s["flows"]
            cur["bytes"] += s["bytes"]
        for h in item["top_internal_hosts"]:
            cur = int_agg.setdefault(h["ip"], {"flows": 0, "bytes": 0})
            cur["flows"] += h["flows"]
            cur["bytes"] += h["bytes"]
        for h in item["top_external_destinations"]:
            cur = ext_agg.setdefault(h["ip"], {"flows": 0, "bytes": 0})
            cur["flows"] += h["flows"]
            cur["bytes"] += h["bytes"]

    denom = float(total_b) or 1.0
    top_services = sorted(svc_agg.values(), key=lambda x: (x["bytes"], x["flows"]), reverse=True)[:5]
    for s in top_services:
        s["share_pct"] = round(s["bytes"] / denom * 100.0, 2)

    top_int = [
        {"ip": ip, "flows": v["flows"], "bytes": v["bytes"], "share_pct": round(v["bytes"] / denom * 100.0, 2)}
        for ip, v in sorted(int_agg.items(), key=lambda kv: (kv[1]["bytes"], kv[1]["flows"]), reverse=True)[:5]
    ]
    top_ext = [
        {"ip": ip, "flows": v["flows"], "bytes": v["bytes"], "share_pct": round(v["bytes"] / denom * 100.0, 2)}
        for ip, v in sorted(ext_agg.items(), key=lambda kv: (kv[1]["bytes"], kv[1]["flows"]), reverse=True)[:5]
    ]

    daily_series = [
        {
            "date": item["date"],
            "date_str": item["date_str"],
            "weekday": item["date"].strftime("%a"),
            "has_data": item["has_data"],
            "flows": item["flows"],
            "total_bytes": item["total_bytes"],
            "outbound_bytes": item["outbound_bytes"],
            "inbound_bytes": item["inbound_bytes"],
            "internal_bytes": item["internal_bytes"],
            "total_alerts": item["total_alerts"],
            "high_alerts": item["by_severity"]["High"],
            "medium_alerts": item["by_severity"]["Medium"],
            "low_alerts": item["by_severity"]["Low"],
        }
        for item in day_items
    ]

    # 7-day rolling average across the series
    running_vals: list[int] = []
    for idx, row in enumerate(daily_series):
        running_vals.append(row["total_bytes"])
        win = running_vals[max(0, idx - 6) : idx + 1]
        row["moving_avg_bytes"] = round(sum(win) / len(win), 2)

    busiest = max(active_days, key=lambda x: (x["total_bytes"], x["flows"])) if active_days else None
    quietest = min(active_days, key=lambda x: (x["total_bytes"], x["flows"])) if active_days else None

    dq = {
        "total_records": sum(item["data_quality"]["total_records"] for item in active_days),
        "valid_records": sum(item["data_quality"]["valid_records"] for item in active_days),
        "invalid_records": sum(item["data_quality"]["invalid_records"] for item in active_days),
        "duplicate_records": sum(item["data_quality"]["duplicate_records"] for item in active_days),
    }

    is_partial = 0 < days_with_data < total_days
    result: dict[str, Any] = {
        "label": label,
        "start_date": dates_in_period[0],
        "end_date": dates_in_period[-1],
        "has_data": days_with_data > 0,
        "days_with_data": days_with_data,
        "total_days": total_days,
        "is_partial": is_partial,
        "partial_note": f"{label}: {days_with_data} of {total_days} days have data" if is_partial else "",
        "flows": flows,
        "unique_devices": uniq_devs,
        "total_bytes": total_b,
        "outbound_bytes": out_b,
        "inbound_bytes": in_b,
        "internal_bytes": int_b,
        "total_alerts": len(period_alerts),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_LEVELS},
        "by_kind": {k: by_kind.get(k, 0) for k in KINDS},
        "by_status": {st: by_status.get(st, 0) for st in ALERT_STATUSES},
        "alerts": period_alerts,
        "top_services": top_services,
        "top_internal_hosts": top_int,
        "top_external_destinations": top_ext,
        "daily_series": daily_series,
        "busiest_day": {"date_str": busiest["date_str"], "total_bytes": busiest["total_bytes"], "flows": busiest["flows"]} if busiest else None,
        "quietest_day": {"date_str": quietest["date_str"], "total_bytes": quietest["total_bytes"], "flows": quietest["flows"]} if quietest else None,
        "data_quality": dq,
    }
    if extra:
        result.update(extra)
    return result


def week_summary(iso_year: int, iso_week: int, source: PeriodSource = None) -> dict[str, Any]:
    """Aggregate KPIs and 7-day Mon-Sun breakdown for an ISO week."""
    monday = date.fromisocalendar(iso_year, iso_week, 1)
    week_dates = [monday + timedelta(days=i) for i in range(7)]
    label = f"Week {iso_week:02d}"
    return _aggregate_date_range(
        week_dates,
        label,
        source,
        extra={"iso_year": iso_year, "iso_week": iso_week, "period_type": "week"},
    )


def month_summary(year: int, month: int, source: PeriodSource = None) -> dict[str, Any]:
    """Aggregate KPIs, daily trend, ISO weekly breakdown, and suspicious hosts for a calendar month."""
    _, last_day = calendar.monthrange(year, month)
    month_dates = [date(year, month, day) for day in range(1, last_day + 1)]
    month_name = calendar.month_name[month]
    label = f"{month_name} {year}"
    summary = _aggregate_date_range(
        month_dates,
        label,
        source,
        extra={"year": year, "month": month, "month_name": month_name, "period_type": "month"},
    )

    # ISO weekly breakdown overlapping this month (counted strictly by days inside this month)
    by_iso_week: dict[tuple[int, int], dict[str, Any]] = {}
    for row in summary["daily_series"]:
        iso_y, iso_w, _ = row["date"].isocalendar()
        wk = by_iso_week.setdefault(
            (iso_y, iso_w),
            {
                "iso_year": iso_y,
                "iso_week": iso_w,
                "week_label": f"{iso_y}-W{iso_w:02d}",
                "days_in_month": 0,
                "days_with_data": 0,
                "flows": 0,
                "total_bytes": 0,
                "alerts": 0,
            },
        )
        wk["days_in_month"] += 1
        if row["has_data"]:
            wk["days_with_data"] += 1
        wk["flows"] += row["flows"]
        wk["total_bytes"] += row["total_bytes"]
        wk["alerts"] += row["total_alerts"]

    summary["weekly_totals"] = list(by_iso_week.values())

    # Top suspicious hosts for the month (highlighting repeat offenders across multiple days)
    host_alerts: dict[str, dict[str, Any]] = {}
    for a in summary["alerts"]:
        src = a["src_ip"]
        entry = host_alerts.setdefault(
            src,
            {"src_ip": src, "alert_count": 0, "high_count": 0, "dates": set(), "kinds": set()},
        )
        entry["alert_count"] += 1
        if a["severity"] == "High":
            entry["high_count"] += 1
        entry["dates"].add(a["timestamp"][:10])
        entry["kinds"].add(a["alert_category"])

    suspicious = []
    for entry in host_alerts.values():
        days_cnt = len(entry["dates"])
        suspicious.append(
            {
                "src_ip": entry["src_ip"],
                "alert_count": entry["alert_count"],
                "high_count": entry["high_count"],
                "active_days": days_cnt,
                "repeat_offender": days_cnt >= 2 or entry["alert_count"] >= 2,
                "kinds": ", ".join(sorted(entry["kinds"])),
            }
        )
    suspicious.sort(key=lambda x: (x["active_days"], x["alert_count"], x["high_count"]), reverse=True)
    summary["top_suspicious_hosts"] = suspicious[:10]
    return summary


def compare_periods(
    current: dict[str, Any] | None,
    previous: dict[str, Any] | None,
) -> dict[str, Any]:
    """
    Compare numeric KPIs between current and previous periods.

    Returns None for deltas whenever previous period has no data (or current has no data).
    """
    metrics = (
        "flows",
        "unique_devices",
        "total_bytes",
        "outbound_bytes",
        "inbound_bytes",
        "total_alerts",
    )
    has_prev = bool(previous and previous.get("has_data"))
    has_curr = bool(current and current.get("has_data"))
    is_partial_comp = bool(
        (current and current.get("is_partial")) or (previous and previous.get("is_partial"))
    )

    out: dict[str, Any] = {
        "has_comparison": has_curr and has_prev,
        "is_partial_comparison": is_partial_comp,
        "metrics": {},
    }

    for key in metrics:
        c_val = int(current.get(key, 0)) if current else 0
        if not has_curr or not has_prev:
            out["metrics"][key] = {
                "current": c_val,
                "previous": None,
                "abs_delta": None,
                "pct_delta": None,
            }
            continue
        p_val = int(previous.get(key, 0))
        abs_d = c_val - p_val
        pct_d = round((abs_d / p_val) * 100.0, 1) if p_val > 0 else None
        out["metrics"][key] = {
            "current": c_val,
            "previous": p_val,
            "abs_delta": abs_d,
            "pct_delta": pct_d,
        }

    # Include high_alerts shortcut too
    c_high = int((current or {}).get("by_severity", {}).get("High", 0))
    if not has_curr or not has_prev:
        out["metrics"]["high_alerts"] = {"current": c_high, "previous": None, "abs_delta": None, "pct_delta": None}
    else:
        p_high = int((previous or {}).get("by_severity", {}).get("High", 0))
        abs_h = c_high - p_high
        pct_h = round((abs_h / p_high) * 100.0, 1) if p_high > 0 else None
        out["metrics"]["high_alerts"] = {"current": c_high, "previous": p_high, "abs_delta": abs_h, "pct_delta": pct_h}

    return out


def _quartile_intensity(val: int, sorted_active_bytes: list[int]) -> int:
    """Assign traffic intensity 0..4 using quartiles of non-zero daily bytes in the month."""
    if val <= 0 or not sorted_active_bytes:
        return 0
    n = len(sorted_active_bytes)
    if n == 1:
        return 4
    # Quartile cutpoints
    q1 = sorted_active_bytes[max(0, int(0.25 * (n - 1)))]
    q2 = sorted_active_bytes[max(0, int(0.50 * (n - 1)))]
    q3 = sorted_active_bytes[max(0, int(0.75 * (n - 1)))]
    if val <= q1:
        return 1
    if val <= q2:
        return 2
    if val <= q3:
        return 3
    return 4


def calendar_grid(year: int, month: int, source: PeriodSource = None) -> list[list[dict[str, Any]]]:
    """
    Build a 6x7 (42-cell, Mon-Sun) calendar grid for (year, month).

    Each cell includes date, in_month, has_data, flow_count, total_bytes, alert counts by severity,
    and intensity 0-4 based on quartiles of that month's active daily bytes.
    """
    cal = calendar.Calendar(firstweekday=0)
    weeks = cal.monthdatescalendar(year, month)
    while len(weeks) < 6:
        last_sunday = weeks[-1][-1]
        next_week = [last_sunday + timedelta(days=i + 1) for i in range(7)]
        weeks.append(next_week)
    weeks = weeks[:6]

    msum = month_summary(year, month, source=source)
    by_day = {row["date_str"]: row for row in msum["daily_series"]}
    active_bytes = sorted(row["total_bytes"] for row in msum["daily_series"] if row["has_data"] and row["total_bytes"] > 0)

    grid: list[list[dict[str, Any]]] = []
    for wk in weeks:
        row_cells: list[dict[str, Any]] = []
        for cell_date in wk:
            in_month = cell_date.month == month and cell_date.year == year
            d_str = cell_date.strftime("%Y-%m-%d")
            info = by_day.get(d_str) if in_month else None
            has_data = bool(info and info["has_data"])
            total_b = int(info["total_bytes"]) if has_data else 0
            flows_cnt = int(info["flows"]) if has_data else 0
            high_cnt = int(info["high_alerts"]) if has_data else 0
            med_cnt = int(info["medium_alerts"]) if has_data else 0
            low_cnt = int(info["low_alerts"]) if has_data else 0
            intensity = _quartile_intensity(total_b, active_bytes) if (in_month and has_data) else 0
            row_cells.append(
                {
                    "date": cell_date,
                    "date_str": d_str,
                    "day": cell_date.day,
                    "in_month": in_month,
                    "has_data": has_data,
                    "flow_count": flows_cnt,
                    "total_bytes": total_b,
                    "high_alerts": high_cnt,
                    "medium_alerts": med_cnt,
                    "low_alerts": low_cnt,
                    "total_alerts": high_cnt + med_cnt + low_cnt,
                    "intensity": intensity,
                }
            )
        grid.append(row_cells)
    return grid


def full_history_series(source: PeriodSource = None, granularity: str = "daily") -> dict[str, Any]:
    """Build Daily, Weekly, or Monthly traffic + alert series across all available dates, plus top 5 spikes."""
    avail = available_dates(source)
    dates = avail["dates"]
    if not dates:
        return {"granularity": granularity, "series": [], "top_spikes": []}

    day_items = [day_summary(d, source=source) for d in dates]
    gran = (granularity or "daily").lower()

    if gran == "daily":
        series = [
            {
                "period_key": item["date_str"],
                "label": item["date_str"],
                "start_date": item["date"],
                "end_date": item["date"],
                "flows": item["flows"],
                "total_bytes": item["total_bytes"],
                "outbound_bytes": item["outbound_bytes"],
                "inbound_bytes": item["inbound_bytes"],
                "internal_bytes": item["internal_bytes"],
                "alerts": item["total_alerts"],
            }
            for item in day_items
        ]
    elif gran == "weekly":
        grouped: dict[tuple[int, int], dict[str, Any]] = {}
        for item in day_items:
            iy, iw, _ = item["date"].isocalendar()
            key = (iy, iw)
            cur = grouped.setdefault(
                key,
                {
                    "period_key": f"{iy}-W{iw:02d}",
                    "label": f"{iy}-W{iw:02d}",
                    "start_date": item["date"],
                    "end_date": item["date"],
                    "flows": 0,
                    "total_bytes": 0,
                    "outbound_bytes": 0,
                    "inbound_bytes": 0,
                    "internal_bytes": 0,
                    "alerts": 0,
                },
            )
            cur["end_date"] = item["date"]
            cur["flows"] += item["flows"]
            cur["total_bytes"] += item["total_bytes"]
            cur["outbound_bytes"] += item["outbound_bytes"]
            cur["inbound_bytes"] += item["inbound_bytes"]
            cur["internal_bytes"] += item["internal_bytes"]
            cur["alerts"] += item["total_alerts"]
        series = list(grouped.values())
    else:
        grouped_m: dict[tuple[int, int], dict[str, Any]] = {}
        for item in day_items:
            key = (item["date"].year, item["date"].month)
            cur = grouped_m.setdefault(
                key,
                {
                    "period_key": item["date"].strftime("%Y-%m"),
                    "label": item["date"].strftime("%Y-%m"),
                    "start_date": item["date"],
                    "end_date": item["date"],
                    "flows": 0,
                    "total_bytes": 0,
                    "outbound_bytes": 0,
                    "inbound_bytes": 0,
                    "internal_bytes": 0,
                    "alerts": 0,
                },
            )
            cur["end_date"] = item["date"]
            cur["flows"] += item["flows"]
            cur["total_bytes"] += item["total_bytes"]
            cur["outbound_bytes"] += item["outbound_bytes"]
            cur["inbound_bytes"] += item["inbound_bytes"]
            cur["internal_bytes"] += item["internal_bytes"]
            cur["alerts"] += item["total_alerts"]
        series = list(grouped_m.values())

    spikes = sorted(
        [
            {
                "date": item["date"],
                "date_str": item["date_str"],
                "total_bytes": item["total_bytes"],
                "flows": item["flows"],
                "alerts": item["total_alerts"],
            }
            for item in day_items
        ],
        key=lambda x: (x["total_bytes"], x["flows"]),
        reverse=True,
    )[:5]

    return {"granularity": gran, "series": series, "top_spikes": spikes}


# ---------------------------------------------------------------------------
# Period Resolution, Period-Scoped Facts, and Period-Over-Period Comparisons
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Period:
    """Resolved UTC calendar period (day, ISO week, or calendar month)."""

    kind: str
    start: date
    end: date
    label: str
    slug: str
    spec: str
    days_in_period: int
    days_with_data: int
    is_partial: bool
    has_data: bool
    partial_note: str
    export_end_date: date | None = None
    iso_year: int | None = None
    iso_week: int | None = None
    year: int | None = None
    month: int | None = None


def _parse_anchor_date(kind_norm: str, anchor: Any) -> date:
    """Coerce date, datetime, Period, or ISO/week/month string into a UTC date anchor."""
    if isinstance(anchor, Period):
        return anchor.start
    if isinstance(anchor, datetime):
        return anchor.date()
    if isinstance(anchor, date):
        return anchor

    raw = str(anchor or "").strip()
    if ":" in raw and raw.split(":", 1)[0].strip().lower() in ("day", "week", "month"):
        raw = raw.split(":", 1)[1].strip()

    if kind_norm == "week" and len(raw) in (8, 9) and "-W" in raw.upper():
        yr_s, wk_s = raw.upper().split("-W", 1)
        return date.fromisocalendar(int(yr_s), int(wk_s), 1)
    if kind_norm == "month" and len(raw) == 7 and raw[4] == "-":
        yr_s, mo_s = raw.split("-", 1)
        mo_i = int(mo_s)
        if not 1 <= mo_i <= 12:
            raise ValueError(f"Month out of range in '{raw}'")
        return date(int(yr_s), mo_i, 1)

    return _coerce_date(raw)


def _format_week_label(iso_y: int, iso_w: int, start: date, end: date) -> str:
    if start.year == end.year and start.month == end.month:
        return f"Week {iso_w:02d}, {start.day} to {end.day} {end:%b %Y}"
    if start.year == end.year:
        return f"Week {iso_w:02d}, {start.day} {start:%b} to {end.day} {end:%b %Y}"
    return f"Week {iso_w:02d}, {start.day} {start:%b %Y} to {end.day} {end:%b %Y}"


def _select_source_for_range(start: date, end: date, source: PeriodSource) -> PeriodSource:
    """Prefer SQLite DB when it holds dates inside [start, end]; fall back to in-memory Export if covered."""
    if isinstance(source, dict):
        db_path = source.get("db_path")
        exp = source.get("export")
        prefer_exp = bool(source.get("prefer_export", False))
        db_covers = False
        if isinstance(db_path, Path) and db_path.exists():
            db_avail = available_dates(db_path)
            db_covers = any(start <= d <= end for d in db_avail["dates"])
        exp_covers = False
        if isinstance(exp, Export) and exp.flows:
            exp_covers = any(start <= f.time.date() <= end for f in exp.flows)
        if prefer_exp and exp_covers:
            return {"export": exp, "alerts": source.get("alerts"), "config": source.get("config"), "prefer_export": True}
        if db_covers:
            return {"db_path": db_path, "config": source.get("config")}
        if exp_covers:
            return {"export": exp, "alerts": source.get("alerts"), "config": source.get("config"), "prefer_export": True}
        if isinstance(db_path, Path) and db_path.exists():
            return {"db_path": db_path, "config": source.get("config")}
        if isinstance(exp, Export):
            return {"export": exp, "alerts": source.get("alerts"), "config": source.get("config"), "prefer_export": True}
    return source


def resolve_period(kind: str, anchor: Any, source: PeriodSource = None) -> Period:
    """Resolve a day, ISO week (Mon-Sun), or calendar month anchor into a UTC Period."""
    kind_norm = (kind or "").strip().lower()
    if kind_norm not in ("day", "week", "month"):
        raise ValueError(f"Unsupported period kind '{kind}'. Must be day, week, or month.")

    anchor_d = _parse_anchor_date(kind_norm, anchor)
    iso_year: int | None = None
    iso_week: int | None = None
    year_val: int | None = None
    month_val: int | None = None

    if kind_norm == "day":
        start = end = anchor_d
        days_in_period = 1
        label = f"{anchor_d:%A} {anchor_d.day} {anchor_d:%b %Y}"
        slug = f"day_{anchor_d:%Y-%m-%d}"
        spec = f"day:{anchor_d:%Y-%m-%d}"
    elif kind_norm == "week":
        iso_year, iso_week, _ = anchor_d.isocalendar()
        start = date.fromisocalendar(iso_year, iso_week, 1)
        end = start + timedelta(days=6)
        days_in_period = 7
        label = _format_week_label(iso_year, iso_week, start, end)
        slug = f"week_{iso_year:04d}-W{iso_week:02d}"
        spec = f"week:{iso_year:04d}-W{iso_week:02d}"
    else:
        year_val = anchor_d.year
        month_val = anchor_d.month
        _, last_d = calendar.monthrange(year_val, month_val)
        start = date(year_val, month_val, 1)
        end = date(year_val, month_val, last_d)
        days_in_period = last_d
        label = f"{calendar.month_name[month_val]} {year_val}"
        slug = f"month_{year_val:04d}-{month_val:02d}"
        spec = f"month:{year_val:04d}-{month_val:02d}"

    export_end_date: date | None = None
    if source is None:
        days_with_data = days_in_period
        has_data = True
        is_partial = False
        partial_note = ""
    else:
        eff_source = _select_source_for_range(start, end, source)
        avail = available_dates(eff_source)
        export_end_date = avail["max_date"]
        in_range = [d for d in avail["dates"] if start <= d <= end]
        days_with_data = len(in_range)
        has_data = days_with_data > 0
        is_partial = 0 < days_with_data < days_in_period
        partial_note = ""
        if is_partial:
            tail = (
                f" (export ends {export_end_date:%Y-%m-%d})"
                if export_end_date and export_end_date < end
                else ""
            )
            if kind_norm == "week":
                partial_note = f"Week {iso_week:02d}: {days_with_data} of 7 days have data{tail}"
            else:
                partial_note = f"Month {year_val:04d}-{month_val:02d}: {days_with_data} of {days_in_period} days have data{tail}"

    return Period(
        kind=kind_norm,
        start=start,
        end=end,
        label=label,
        slug=slug,
        spec=spec,
        days_in_period=days_in_period,
        days_with_data=days_with_data,
        is_partial=is_partial,
        has_data=has_data,
        partial_note=partial_note,
        export_end_date=export_end_date,
        iso_year=iso_year,
        iso_week=iso_week,
        year=year_val,
        month=month_val,
    )


def previous_period(period: Period, source: PeriodSource = None) -> Period:
    """Return the immediately preceding calendar Period of the same kind."""
    if period.kind == "day":
        return resolve_period("day", period.start - timedelta(days=1), source=source)
    if period.kind == "week":
        return resolve_period("week", period.start - timedelta(days=7), source=source)
    prev_last = period.start - timedelta(days=1)
    return resolve_period("month", date(prev_last.year, prev_last.month, 1), source=source)


def same_weekday_last_week(period: Period, source: PeriodSource = None) -> Period:
    """Return the Day Period exactly 7 calendar days prior to period.start."""
    return resolve_period("day", period.start - timedelta(days=7), source=source)


def _priority_key(alert_dict: dict[str, Any]) -> tuple[Any, ...]:
    sev_order = {"High": 0, "Medium": 1, "Low": 2}
    prio = alert_dict.get("priority_score")
    if prio is not None:
        return (0, -int(prio), sev_order.get(alert_dict["severity"], 3), -int(alert_dict.get("traffic_volume") or 0), alert_dict["timestamp"])
    return (1, sev_order.get(alert_dict["severity"], 3), -int(alert_dict.get("traffic_volume") or 0), alert_dict["timestamp"])


def _query_db_period_extras(
    db_path: Path,
    period: Period,
    cfg: DetectionConfig,
    period_alerts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Read period-strict port distributions, devices, source files, and history repeat dates from SQLite."""
    s_str = period.start.strftime("%Y-%m-%d")
    e_str = period.end.strftime("%Y-%m-%d")
    init_db(db_path)

    with get_connection(db_path) as conn:
        port_rows = conn.execute(
            """
            SELECT port, SUM(flow_count) AS flow_count, SUM(total_bytes) AS total_bytes
            FROM historical_port_stats
            WHERE stat_date BETWEEN ? AND ?
            GROUP BY port
            """,
            (s_str, e_str),
        ).fetchall()

        int_rows = conn.execute(
            """
            SELECT ip, SUM(flow_count) AS flows, SUM(total_bytes) AS total_bytes
            FROM historical_host_stats
            WHERE stat_date BETWEEN ? AND ? AND direction_role = 'internal_src'
            GROUP BY ip
            ORDER BY total_bytes DESC, flows DESC
            LIMIT 5
            """,
            (s_str, e_str),
        ).fetchall()

        ext_rows = conn.execute(
            """
            SELECT ip, SUM(flow_count) AS flows, SUM(total_bytes) AS total_bytes
            FROM historical_host_stats
            WHERE stat_date BETWEEN ? AND ? AND direction_role = 'external_dst'
            GROUP BY ip
            ORDER BY total_bytes DESC, flows DESC
            LIMIT 5
            """,
            (s_str, e_str),
        ).fetchall()

        device_row = conn.execute(
            """
            SELECT COUNT(DISTINCT ip) AS uniq_devs
            FROM historical_host_stats
            WHERE stat_date BETWEEN ? AND ?
            """,
            (s_str, e_str),
        ).fetchone()

        src_files_rows = conn.execute(
            """
            SELECT DISTINCT source_name
            FROM traffic_daily_stats
            WHERE stat_date BETWEEN ? AND ?
            ORDER BY source_name ASC
            """,
            (s_str, e_str),
        ).fetchall()

        backup_host_rows = conn.execute(
            """
            SELECT stat_date, ip, SUM(flow_count) AS flows, SUM(total_bytes) AS total_bytes
            FROM historical_host_stats
            WHERE stat_date BETWEEN ? AND ? AND direction_role = 'internal_src'
            GROUP BY stat_date, ip
            """,
            (s_str, e_str),
        ).fetchall()

        active_host_day_rows = conn.execute(
            """
            SELECT DISTINCT stat_date, ip
            FROM historical_host_stats
            WHERE stat_date BETWEEN ? AND ? AND direction_role IN ('internal_src', 'external_src')
            """,
            (s_str, e_str),
        ).fetchall()

        # Cross-history episode dates ONLY for suspicious hosts present inside this period
        period_hosts = sorted({a["src_ip"] for a in period_alerts})
        host_history_dates: dict[str, list[str]] = {}
        for h in period_hosts:
            drows = conn.execute(
                """
                SELECT DISTINCT substr(timestamp, 1, 10) AS d
                FROM alerts
                WHERE src_ip = ?
                ORDER BY d ASC
                """,
                (h,),
            ).fetchall()
            host_history_dates[h] = [str(r["d"]) for r in drows if r["d"]]

    return {
        "port_rows": [(int(r["port"]), int(r["flow_count"]), int(r["total_bytes"])) for r in port_rows],
        "top_internal": [(str(r["ip"]), int(r["flows"]), int(r["total_bytes"])) for r in int_rows],
        "top_external": [(str(r["ip"]), int(r["flows"]), int(r["total_bytes"])) for r in ext_rows],
        "unique_devices": int(device_row["uniq_devs"]) if device_row and device_row["uniq_devs"] else 0,
        "source_files": [str(r["source_name"]) for r in src_files_rows if r["source_name"]],
        "host_day_map": {(str(r["stat_date"]), str(r["ip"])): (int(r["flows"]), int(r["total_bytes"])) for r in backup_host_rows},
        "active_host_days": {(str(r["stat_date"]), str(r["ip"])) for r in active_host_day_rows},
        "host_history_dates": host_history_dates,
    }


def _alert_active_on_day(
    alert_dict: dict[str, Any],
    d_str: str,
    active_host_days: set[tuple[str, str]],
) -> bool:
    """Return True if alert actually occurred or had source-host activity on d_str (prevents multi-month bleed)."""
    s_d = str(alert_dict["timestamp"])[:10]
    e_d = str(alert_dict["end_timestamp"])[:10]
    if not (s_d <= d_str <= e_d):
        return False
    if s_d == e_d or s_d == d_str or e_d == d_str:
        return True
    return (d_str, str(alert_dict["src_ip"])) in active_host_days


def _build_service_slices_from_ports(port_rows: list[tuple[int, int, int]], total_bytes: int, top_n: int = 6) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (top_5_services, donut_slices_with_other) strictly sorted high-to-low with fixed service colors."""
    agg: dict[str, dict[str, Any]] = {}
    for port, flw, sz in port_rows:
        svc, _, _ = infer_service(int(port))
        item = agg.setdefault(svc, {"service": svc, "flows": 0, "bytes": 0, "color": service_color(svc)})
        item["flows"] += int(flw)
        item["bytes"] += int(sz)

    denom = float(total_bytes) or 1.0
    ordered = sorted(agg.values(), key=lambda x: (x["bytes"], x["flows"], x["service"]), reverse=True)
    for row in ordered:
        row["share_pct"] = round(row["bytes"] / denom * 100.0, 2)

    top5 = [dict(r) for r in ordered[:5]]
    non_other = [r for r in ordered if r["service"] != "Other"]
    existing_other = next((r for r in ordered if r["service"] == "Other"), None)
    head = [dict(r) for r in non_other[:top_n]]
    tail = non_other[top_n:]
    other_b = (existing_other["bytes"] if existing_other else 0) + sum(r["bytes"] for r in tail)
    other_f = (existing_other["flows"] if existing_other else 0) + sum(r["flows"] for r in tail)
    if other_f > 0 or other_b > 0:
        head.append(
            {
                "service": "Other",
                "flows": other_f,
                "bytes": other_b,
                "share_pct": round(other_b / denom * 100.0, 2),
                "color": service_color("Other"),
            }
        )
    head.sort(key=lambda x: (x["bytes"], x["flows"]), reverse=True)
    return top5, head


def _compute_backup_and_recurring(
    period: Period,
    active_dates: list[str],
    alerts: list[dict[str, Any]],
    cfg: DetectionConfig,
    *,
    host_day_map: dict[tuple[str, str], tuple[int, int]] | None = None,
    export_flows: list[Any] | None = None,
) -> dict[str, Any]:
    """Summarize backup schedule compliance (verified, deviated, missing) and recurring patterns inside period."""
    verified_days: list[str] = []
    deviation_days: list[str] = []
    missing_days: list[str] = []
    routine_lines: list[str] = []

    enabled_rules = [r for r in cfg.backup_exceptions if r.get("enabled", True)]
    if enabled_rules and active_dates:
        for rule in enabled_rules:
            b_name = str(rule.get("name", "Scheduled Backup"))
            b_src = str(rule.get("src_ip", "")).strip()
            b_dst = str(rule.get("dst_ip", "")).strip()
            min_mb = float(rule.get("min_mb", 0.0))
            max_mb = float(rule.get("max_mb", float("inf")))
            if not b_src:
                continue

            for d_str in active_dates:
                src_alerts = [
                    a for a in alerts
                    if a["src_ip"] == b_src and str(a["timestamp"])[:10] <= d_str <= str(a["end_timestamp"])[:10]
                ]
                if export_flows is not None:
                    matched_flows = [
                        f for f in export_flows
                        if f.time.strftime("%Y-%m-%d") == d_str and f.src == b_src and matches_backup_exception(f, cfg)
                    ]
                    any_src_flows = [
                        f for f in export_flows
                        if f.time.strftime("%Y-%m-%d") == d_str and f.src == b_src and f.dst == b_dst
                    ]
                    if matched_flows:
                        verified_days.append(d_str)
                        if period.kind == "day":
                            for f in matched_flows:
                                routine_lines.append(
                                    f"Verified backup '{b_name}': {f.src} -> {f.dst} transferred "
                                    f"{f.size / MIB:.1f} MiB at {f.time:%H:%M:%S} UTC (CSV line {f.line})."
                                )
                    elif src_alerts or any_src_flows:
                        deviation_days.append(d_str)
                        if period.kind == "day":
                            reason_txt = src_alerts[0]["detection_reason"] if src_alerts else "outside scheduled window/size"
                            routine_lines.append(
                                f"Backup deviation on {d_str}: {b_src} ({b_name}) did not match expected policy ({reason_txt})."
                            )
                    else:
                        missing_days.append(d_str)
                        if period.kind == "day":
                            routine_lines.append(
                                f"Nightly backup not seen on {d_str}: expected {b_src} -> {b_dst} "
                                f"({min_mb:.0f}-{max_mb:.0f} MiB between {rule.get('start_time_utc', '21:00')}-{rule.get('end_time_utc', '22:00')} UTC)."
                            )
                else:
                    # DB mode
                    stats = (host_day_map or {}).get((d_str, b_src))
                    if src_alerts:
                        deviation_days.append(d_str)
                        if period.kind == "day":
                            routine_lines.append(
                                f"Backup deviation on {d_str}: {b_src} ({b_name}) triggered an alert ({src_alerts[0]['detection_reason']})."
                            )
                    elif stats and stats[1] > 0:
                        mb = stats[1] / MIB
                        if min_mb <= mb <= max_mb * 1.1:
                            verified_days.append(d_str)
                            if period.kind == "day":
                                routine_lines.append(
                                    f"Verified backup '{b_name}': {b_src} -> {b_dst} ({mb:.1f} MiB across {stats[0]} flow(s))."
                                )
                        else:
                            deviation_days.append(d_str)
                            if period.kind == "day":
                                routine_lines.append(
                                    f"Backup volume outside schedule on {d_str}: {b_src} moved {mb:.1f} MiB "
                                    f"(expected {min_mb:.0f}-{max_mb:.0f} MiB)."
                                )
                    else:
                        missing_days.append(d_str)
                        if period.kind == "day":
                            routine_lines.append(
                                f"Nightly backup not seen on {d_str}: no traffic recorded from backup host {b_src}."
                            )

    if period.kind in ("week", "month") and active_dates:
        routine_lines.append(
            f"Backup schedule check: verified on {len(verified_days)} of {len(active_dates)} active day(s), "
            f"{len(deviation_days)} deviation(s), and {len(missing_days)} missing backup day(s)."
        )
        if missing_days:
            routine_lines.append(f"Missing nightly backup date(s): {', '.join(missing_days[:6])}.")
        if deviation_days:
            routine_lines.append(f"Backup deviation date(s): {', '.join(deviation_days[:6])}.")

    # Detect recurring outbound transfer candidates inside multi-day periods (same src->dst large uploads >=3 times in period)
    recurring: list[dict[str, Any]] = []
    if period.kind in ("week", "month"):
        grouped_up: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for a in alerts:
            if "outbound" in a["alert_category"].lower() and a.get("dst_ip") and a["dst_ip"] != "-":
                grouped_up[(a["src_ip"], a["dst_ip"])].append(a)
        for (src_ip, dst_ip), rows in grouped_up.items():
            distinct_d = sorted({str(r["timestamp"])[:10] for r in rows})
            if len(distinct_d) >= 3 or (period.kind == "month" and len(rows) >= 3):
                avg_mib = sum(r.get("traffic_volume", 0) for r in rows) / max(1, len(rows)) / MIB
                recurring.append(
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "count": len(rows),
                        "days": distinct_d,
                        "avg_mib": round(avg_mib, 1),
                        "confirmed": False,
                        "label": f"{src_ip} -> {dst_ip} ({len(rows)} transfers, ~{avg_mib:.1f} MiB avg; unconfirmed - please confirm)",
                    }
                )
        for rec in recurring:
            routine_lines.append(f"Recurring transfer candidate: {rec['label']}")

    return {
        "verified_days": verified_days,
        "deviation_days": deviation_days,
        "missing_days": missing_days,
        "recurring_patterns": recurring,
        "routine_lines": routine_lines,
    }


def _compute_repeat_offenders(
    alerts: list[dict[str, Any]],
    history_dates_map: dict[str, list[str]],
) -> list[dict[str, Any]]:
    """Build repeat offender records for suspicious hosts seen across >=2 distinct UTC dates."""
    period_days: dict[str, set[str]] = defaultdict(set)
    period_cnt: Counter[str] = Counter()
    period_high: Counter[str] = Counter()
    period_kinds: dict[str, set[str]] = defaultdict(set)
    for a in alerts:
        h = a["src_ip"]
        period_cnt[h] += 1
        if a["severity"] == "High":
            period_high[h] += 1
        period_days[h].add(str(a["timestamp"])[:10])
        period_kinds[h].add(a["alert_category"])

    results: list[dict[str, Any]] = []
    for h in sorted(period_cnt.keys(), key=lambda x: (-len(history_dates_map.get(x, period_days[x])), -period_cnt[x], x)):
        hist_ds = sorted(set(history_dates_map.get(h, [])) | period_days[h])
        if len(hist_ds) >= 2 or period_cnt[h] >= 2:
            results.append(
                {
                    "host": h,
                    "alerts_in_period": period_cnt[h],
                    "high_in_period": period_high[h],
                    "days_in_period": sorted(period_days[h]),
                    "history_days": hist_ds,
                    "history_episode_count": len(hist_ds),
                    "kinds": sorted(period_kinds[h]),
                    "is_multi_day_repeat": len(hist_ds) >= 2,
                }
            )
    return results


def period_facts(
    period: Period,
    source: PeriodSource = None,
    *,
    config: DetectionConfig | None = None,
    db_alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Build complete period-scoped KPIs, charts data, alerts, backups, and data quality
    using ONLY data within [period.start, period.end].
    """
    cfg = config or DetectionConfig()
    refreshed = resolve_period(period.kind, period.start, source=source)
    eff_source = _select_source_for_range(refreshed.start, refreshed.end, source)
    resolved = _resolve_source(eff_source)

    dates_list = [refreshed.start + timedelta(days=i) for i in range(refreshed.days_in_period)]
    empty_hours = [
        {
            "hour": h,
            "label": f"{h:02d}:00",
            "flows": 0,
            "bytes": 0,
            "outbound_bytes": 0,
            "inbound_bytes": 0,
            "internal_bytes": 0,
        }
        for h in range(24)
    ]

    if not refreshed.has_data:
        return {
            "period": refreshed,
            "has_data": False,
            "flows": 0,
            "devices": 0,
            "total_bytes": 0,
            "outbound_bytes": 0,
            "inbound_bytes": 0,
            "internal_bytes": 0,
            "total_mib": 0.0,
            "outbound_mib": 0.0,
            "inbound_mib": 0.0,
            "internal_mib": 0.0,
            "total_alerts": 0,
            "open_alerts": 0,
            "resolved_alerts": 0,
            "alerts_by_severity": {s: 0 for s in SEVERITY_LEVELS},
            "alerts_by_kind": {k: 0 for k in KINDS},
            "alerts_by_status": {st: 0 for st in ALERT_STATUSES},
            "all_alerts": [],
            "top_alerts": [],
            "top_services": [],
            "service_slices": [],
            "top_internal_hosts": [],
            "top_external_destinations": [],
            "top_suspicious_hosts": [],
            "busiest_day": None,
            "quietest_day": None,
            "busiest_hour": None,
            "hourly_buckets": empty_hours,
            "hourly_available": False,
            "hourly_note": "No data for this period",
            "daily_series": [],
            "weekly_totals": [],
            "top_spikes": [],
            "backup_reliability": {"verified_days": [], "deviation_days": [], "missing_days": [], "recurring_patterns": [], "routine_lines": []},
            "routine_items": [],
            "repeat_offenders": [],
            "data_quality": {"source_files": [], "total_records": 0, "valid_records": 0, "invalid_records": 0, "duplicate_records": 0},
        }

    # Build period-scoped alerts, daily series, ports, hosts, and hourly details
    if resolved["mode"] == "export":
        export: Export = resolved["export"]
        network = ip_network(cfg.internal_cidr, strict=False)
        period_flows = [f for f in export.flows if refreshed.start <= f.time.date() <= refreshed.end]
        all_raw_alerts = _export_alerts(resolved)
        active_host_days: set[tuple[str, str]] = {(f.time.strftime("%Y-%m-%d"), f.src) for f in period_flows}
        period_date_strs = [d.strftime("%Y-%m-%d") for d in dates_list]
        scoped_alerts = []
        for a in all_raw_alerts:
            if a.end.date() < refreshed.start or a.start.date() > refreshed.end:
                continue
            ad = _alert_to_dict(a)
            if any(_alert_active_on_day(ad, d_s, active_host_days) for d_s in period_date_strs):
                scoped_alerts.append(ad)
        # Build cross-history alert dates strictly for hosts appearing in this period
        history_dates_map: dict[str, list[str]] = defaultdict(list)
        period_hosts = {a["src_ip"] for a in scoped_alerts}
        for a in all_raw_alerts:
            if a.host in period_hosts:
                d_s = a.start.strftime("%Y-%m-%d")
                if d_s not in history_dates_map[a.host]:
                    history_dates_map[a.host].append(d_s)

        # Port & host aggregates strictly inside [start, end]
        port_agg: dict[int, list[int]] = defaultdict(lambda: [0, 0])
        int_agg: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        ext_agg: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        devices_set: set[str] = set()
        per_day_raw: dict[str, dict[str, int]] = defaultdict(lambda: {"flows": 0, "total": 0, "out": 0, "in": 0, "int": 0})
        hourly_buckets = [dict(b) for b in empty_hours]

        for f in period_flows:
            d_str = f.time.strftime("%Y-%m-%d")
            devices_set.add(f.src)
            devices_set.add(f.dst)
            port_agg[f.port][0] += 1
            port_agg[f.port][1] += f.size
            if internal(f.src, network):
                int_agg[f.src][0] += 1
                int_agg[f.src][1] += f.size
            if not internal(f.dst, network):
                ext_agg[f.dst][0] += 1
                ext_agg[f.dst][1] += f.size

            direction = f.direction(network)
            bucket = per_day_raw[d_str]
            bucket["flows"] += 1
            bucket["total"] += f.size
            hb = hourly_buckets[f.time.hour]
            hb["flows"] += 1
            hb["bytes"] += f.size
            if direction == "Outbound":
                bucket["out"] += f.size
                hb["outbound_bytes"] += f.size
            elif direction == "Inbound":
                bucket["in"] += f.size
                hb["inbound_bytes"] += f.size
            elif direction == "Internal":
                bucket["int"] += f.size
                hb["internal_bytes"] += f.size

        port_tuples = [(p, v[0], v[1]) for p, v in port_agg.items()]
        top_int_raw = [(ip, v[0], v[1]) for ip, v in sorted(int_agg.items(), key=lambda kv: (kv[1][1], kv[1][0]), reverse=True)[:5]]
        top_ext_raw = [(ip, v[0], v[1]) for ip, v in sorted(ext_agg.items(), key=lambda kv: (kv[1][1], kv[1][0]), reverse=True)[:5]]
        unique_devices = len(devices_set)
        hourly_avail = bool(period_flows)
        hourly_note = ""
        exp_dates = {f.time.date() for f in export.flows}
        covers_whole = bool(exp_dates) and all(refreshed.start <= d <= refreshed.end for d in exp_dates)
        dq = {
            "source_files": [export.label],
            "total_records": export.records if covers_whole else len(period_flows),
            "valid_records": len(period_flows),
            "invalid_records": export.invalid_count if covers_whole else 0,
            "duplicate_records": export.duplicate_count if covers_whole else 0,
        }
        host_day_map = None
        exp_flows_for_backup = period_flows
    else:
        db_path: Path = resolved["db_path"]
        s_str = refreshed.start.strftime("%Y-%m-%d")
        e_str = refreshed.end.strftime("%Y-%m-%d")
        init_db(db_path)
        with get_connection(db_path) as conn:
            d_rows = conn.execute(
                """
                SELECT
                    stat_date,
                    SUM(flow_count) AS flows,
                    SUM(total_bytes) AS total_bytes,
                    SUM(inbound_bytes) AS inbound_bytes,
                    SUM(outbound_bytes) AS outbound_bytes,
                    SUM(internal_bytes) AS internal_bytes
                FROM traffic_daily_stats
                WHERE stat_date BETWEEN ? AND ?
                GROUP BY stat_date
                """,
                (s_str, e_str),
            ).fetchall()

            a_rows = conn.execute(
                """
                SELECT * FROM alerts
                WHERE substr(timestamp, 1, 10) <= ? AND substr(end_timestamp, 1, 10) >= ?
                ORDER BY CASE severity WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, timestamp DESC
                """,
                (e_str, s_str),
            ).fetchall()

            dq_row = conn.execute(
                """
                SELECT
                    SUM(total_records) AS total_records,
                    SUM(valid_records) AS valid_records,
                    SUM(invalid_records) AS invalid_records,
                    SUM(duplicate_records) AS duplicate_records
                FROM historical_day_quality
                WHERE stat_date BETWEEN ? AND ?
                """,
                (s_str, e_str),
            ).fetchone()

            hr_rows = []
            if refreshed.kind == "day":
                hr_rows = conn.execute(
                    """
                    SELECT
                        hour,
                        SUM(flow_count) AS flows,
                        SUM(total_bytes) AS total_bytes,
                        SUM(outbound_bytes) AS outbound_bytes,
                        SUM(inbound_bytes) AS inbound_bytes,
                        SUM(internal_bytes) AS internal_bytes
                    FROM traffic_hourly_stats
                    WHERE stat_date = ?
                    GROUP BY hour
                    """,
                    (s_str,),
                ).fetchall()

        per_day_raw = {
            str(r["stat_date"]): {
                "flows": int(r["flows"] or 0),
                "total": int(r["total_bytes"] or 0),
                "out": int(r["outbound_bytes"] or 0),
                "in": int(r["inbound_bytes"] or 0),
                "int": int(r["internal_bytes"] or 0),
            }
            for r in d_rows
        }

        scoped_alerts = []
        raw_db_alerts = []
        for r in a_rows:
            item = dict(r)
            try:
                item["evidence_list"] = json.loads(item.get("evidence_lines") or "[]")
            except json.JSONDecodeError:
                item["evidence_list"] = []
            try:
                item["hour"] = int(str(item["timestamp"])[11:13])
            except (IndexError, ValueError):
                item["hour"] = 0
            raw_db_alerts.append(item)

        extras = _query_db_period_extras(db_path, refreshed, cfg, raw_db_alerts)
        active_host_days = extras["active_host_days"]
        period_date_strs = [d.strftime("%Y-%m-%d") for d in dates_list]
        scoped_alerts = [
            item for item in raw_db_alerts
            if any(_alert_active_on_day(item, d_s, active_host_days) for d_s in period_date_strs)
        ]
        # Re-scope history_dates_map strictly to kept scoped_alerts hosts
        kept_hosts = {a["src_ip"] for a in scoped_alerts}
        port_tuples = extras["port_rows"]
        top_int_raw = extras["top_internal"]
        top_ext_raw = extras["top_external"]
        unique_devices = extras["unique_devices"]
        history_dates_map = {h: extras["host_history_dates"].get(h, []) for h in kept_hosts}
        host_day_map = extras["host_day_map"]
        exp_flows_for_backup = None

        hourly_buckets = [dict(b) for b in empty_hours]
        if refreshed.kind == "day" and hr_rows:
            for hr_r in hr_rows:
                idx = int(hr_r["hour"])
                if 0 <= idx <= 23:
                    hourly_buckets[idx]["flows"] = int(hr_r["flows"] or 0)
                    hourly_buckets[idx]["bytes"] = int(hr_r["total_bytes"] or 0)
                    hourly_buckets[idx]["outbound_bytes"] = int(hr_r["outbound_bytes"] or 0)
                    hourly_buckets[idx]["inbound_bytes"] = int(hr_r["inbound_bytes"] or 0)
                    hourly_buckets[idx]["internal_bytes"] = int(hr_r["internal_bytes"] or 0)
            hourly_avail = True
            hourly_note = ""
        else:
            hourly_avail = False
            hourly_note = (
                "Hourly detail not available for this day, re-load the file"
                if refreshed.kind == "day"
                else ""
            )

        flows_sum = sum(v["flows"] for v in per_day_raw.values())
        dq = {
            "source_files": extras["source_files"],
            "total_records": int((dq_row["total_records"] if dq_row else None) or flows_sum),
            "valid_records": int((dq_row["valid_records"] if dq_row else None) or flows_sum),
            "invalid_records": int((dq_row["invalid_records"] if dq_row else None) or 0),
            "duplicate_records": int((dq_row["duplicate_records"] if dq_row else None) or 0),
        }

    # Optional priority lookup override from passed db_alerts
    if db_alerts:
        db_map = {a["alert_id"]: a for a in db_alerts if a.get("alert_id")}
        for a in scoped_alerts:
            if a["alert_id"] in db_map:
                a["status"] = db_map[a["alert_id"]].get("status", a["status"])
                a["priority_label"] = db_map[a["alert_id"]].get("priority_label") or a.get("priority_label", "")
                if db_map[a["alert_id"]].get("priority_score") is not None:
                    a["priority_score"] = db_map[a["alert_id"]]["priority_score"]

    scoped_alerts.sort(key=_priority_key)
    total_flows = sum(v["flows"] for v in per_day_raw.values())
    total_b = sum(v["total"] for v in per_day_raw.values())
    out_b = sum(v["out"] for v in per_day_raw.values())
    in_b = sum(v["in"] for v in per_day_raw.values())
    int_b = sum(v["int"] for v in per_day_raw.values())

    # Daily series across exact calendar dates [start .. end]
    daily_series: list[dict[str, Any]] = []
    active_bytes_sorted = sorted(v["total"] for v in per_day_raw.values() if v["total"] > 0)
    running_vals: list[int] = []
    for d in dates_list:
        d_str = d.strftime("%Y-%m-%d")
        vals = per_day_raw.get(d_str)
        has_day = bool(vals and vals["flows"] > 0)
        d_alerts = [a for a in scoped_alerts if _alert_active_on_day(a, d_str, active_host_days)]
        d_alerts.sort(key=_priority_key)
        sev_c = Counter(a["severity"] for a in d_alerts)
        tot_day_b = vals["total"] if vals else 0
        running_vals.append(tot_day_b)
        win = running_vals[max(0, len(running_vals) - 7) :]
        top_finding = (
            f"[{d_alerts[0]['severity']}] {d_alerts[0]['alert_category']}: {d_alerts[0]['src_ip']}"
            if d_alerts
            else ("No alerts" if has_day else "No data")
        )
        daily_series.append(
            {
                "date": d,
                "date_str": d_str,
                "weekday": d.strftime("%a"),
                "has_data": has_day,
                "flows": vals["flows"] if vals else 0,
                "total_bytes": tot_day_b,
                "outbound_bytes": vals["out"] if vals else 0,
                "inbound_bytes": vals["in"] if vals else 0,
                "internal_bytes": vals["int"] if vals else 0,
                "total_alerts": len(d_alerts),
                "high_alerts": sev_c.get("High", 0),
                "medium_alerts": sev_c.get("Medium", 0),
                "low_alerts": sev_c.get("Low", 0),
                "moving_avg_bytes": round(sum(win) / len(win), 2),
                "top_finding": top_finding,
                "intensity": _quartile_intensity(tot_day_b, active_bytes_sorted) if has_day else 0,
            }
        )

    active_day_rows = [r for r in daily_series if r["has_data"]]
    active_dates_strs = [r["date_str"] for r in active_day_rows]
    busiest_day = max(active_day_rows, key=lambda r: (r["total_bytes"], r["flows"])) if active_day_rows else None
    quietest_day = min(active_day_rows, key=lambda r: (r["total_bytes"], r["flows"])) if active_day_rows else None

    busiest_hour = None
    if hourly_avail:
        nz_hr = [h for h in hourly_buckets if h["flows"] > 0]
        if nz_hr:
            top_h = max(nz_hr, key=lambda h: (h["bytes"], h["flows"]))
            hr_i = int(top_h["hour"])
            busiest_hour = {
                "hour": hr_i,
                "label": f"{hr_i:02d}:00-{(hr_i + 1) % 24:02d}:00 UTC",
                "flows": top_h["flows"],
                "bytes": top_h["bytes"],
                "mib": round(top_h["bytes"] / MIB, 2),
            }

    top5_svcs, svc_slices = _build_service_slices_from_ports(port_tuples, total_b, top_n=6)

    backup_hosts = {str(r.get("src_ip", "")).strip() for r in cfg.backup_exceptions if r.get("enabled", True)}
    backup_dsts = {str(r.get("dst_ip", "")).strip() for r in cfg.backup_exceptions if r.get("enabled", True)}
    alert_src_set = {a["src_ip"] for a in scoped_alerts}
    alert_dst_set = {str(a["dst_ip"]).split(" ")[0] for a in scoped_alerts if a.get("dst_ip")}
    denom = float(total_b) or 1.0

    top_internal_hosts = [
        {
            "ip": ip,
            "flows": flw,
            "bytes": b,
            "share_pct": round(b / denom * 100.0, 2),
            "is_backup": ip in backup_hosts,
            "has_alert": ip in alert_src_set,
            "badges": [x for x in (("Backup" if ip in backup_hosts else ""), ("Alert" if ip in alert_src_set else "")) if x],
        }
        for ip, flw, b in top_int_raw
    ]
    top_external_destinations = [
        {
            "ip": ip,
            "flows": flw,
            "bytes": b,
            "share_pct": round(b / denom * 100.0, 2),
            "is_backup": ip in backup_dsts,
            "has_alert": ip in alert_dst_set,
            "badges": [x for x in (("Backup Target" if ip in backup_dsts else ""), ("Alert" if ip in alert_dst_set else "")) if x],
        }
        for ip, flw, b in top_ext_raw
    ]

    # Weekly summary inside months (counts each calendar day in [start, end] once)
    weekly_totals: list[dict[str, Any]] = []
    if refreshed.kind == "month":
        by_wk: dict[tuple[int, int], dict[str, Any]] = {}
        for row in daily_series:
            iy, iw, _ = row["date"].isocalendar()
            wk = by_wk.setdefault(
                (iy, iw),
                {
                    "iso_year": iy,
                    "iso_week": iw,
                    "week_label": f"{iy}-W{iw:02d}",
                    "days_in_month": 0,
                    "days_with_data": 0,
                    "flows": 0,
                    "total_bytes": 0,
                    "alerts": 0,
                },
            )
            wk["days_in_month"] += 1
            if row["has_data"]:
                wk["days_with_data"] += 1
            wk["flows"] += row["flows"]
            wk["total_bytes"] += row["total_bytes"]
            wk["alerts"] += row["total_alerts"]
        weekly_totals = list(by_wk.values())

    top_spikes = sorted(
        [
            {"date": r["date"], "date_str": r["date_str"], "total_bytes": r["total_bytes"], "flows": r["flows"], "alerts": r["total_alerts"]}
            for r in active_day_rows
        ],
        key=lambda x: (x["total_bytes"], x["flows"]),
        reverse=True,
    )[:5]

    backup_rel = _compute_backup_and_recurring(
        refreshed,
        active_dates_strs,
        scoped_alerts,
        cfg,
        host_day_map=host_day_map,
        export_flows=exp_flows_for_backup,
    )
    repeat_offenders = _compute_repeat_offenders(scoped_alerts, history_dates_map)

    by_sev = Counter(a["severity"] for a in scoped_alerts)
    by_kind = Counter(a["alert_category"] for a in scoped_alerts)
    by_status = Counter(a["status"] for a in scoped_alerts)
    open_cnt = int(by_status.get("Open", 0) + by_status.get("Investigating", 0))
    res_cnt = int(by_status.get("Resolved", 0) + by_status.get("False Positive", 0))

    host_susp_agg: dict[str, dict[str, Any]] = {}
    for a in scoped_alerts:
        src = a["src_ip"]
        h_e = host_susp_agg.setdefault(src, {"src_ip": src, "alerts": 0, "high": 0, "dates": set(), "kinds": set(), "bytes": 0})
        h_e["alerts"] += 1
        if a["severity"] == "High":
            h_e["high"] += 1
        h_e["dates"].add(str(a["timestamp"])[:10])
        h_e["kinds"].add(a["alert_category"])
        h_e["bytes"] += int(a.get("traffic_volume") or 0)
    top_suspicious = sorted(
        [
            {
                "src_ip": v["src_ip"],
                "alerts": v["alerts"],
                "high": v["high"],
                "days": len(v["dates"]),
                "history_days": len(set(history_dates_map.get(v["src_ip"], [])) | v["dates"]),
                "kinds": ", ".join(sorted(v["kinds"])),
                "bytes": v["bytes"],
            }
            for v in host_susp_agg.values()
        ],
        key=lambda x: (x["alerts"], x["high"], x["history_days"], x["bytes"]),
        reverse=True,
    )[:8]

    return {
        "period": refreshed,
        "has_data": refreshed.has_data and total_flows > 0,
        "flows": total_flows,
        "devices": unique_devices,
        "total_bytes": total_b,
        "outbound_bytes": out_b,
        "inbound_bytes": in_b,
        "internal_bytes": int_b,
        "total_mib": round(total_b / MIB, 2),
        "outbound_mib": round(out_b / MIB, 2),
        "inbound_mib": round(in_b / MIB, 2),
        "internal_mib": round(int_b / MIB, 2),
        "total_alerts": len(scoped_alerts),
        "open_alerts": open_cnt,
        "resolved_alerts": res_cnt,
        "alerts_by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_LEVELS},
        "alerts_by_kind": {k: by_kind.get(k, 0) for k in KINDS},
        "alerts_by_status": {st: by_status.get(st, 0) for st in ALERT_STATUSES},
        "all_alerts": scoped_alerts,
        "top_alerts": scoped_alerts[:3],
        "top_services": top5_svcs,
        "service_slices": svc_slices,
        "top_internal_hosts": top_internal_hosts,
        "top_external_destinations": top_external_destinations,
        "top_suspicious_hosts": top_suspicious,
        "busiest_day": {"date_str": busiest_day["date_str"], "total_bytes": busiest_day["total_bytes"], "flows": busiest_day["flows"]} if busiest_day else None,
        "quietest_day": {"date_str": quietest_day["date_str"], "total_bytes": quietest_day["total_bytes"], "flows": quietest_day["flows"]} if quietest_day else None,
        "busiest_hour": busiest_hour,
        "hourly_buckets": hourly_buckets,
        "hourly_available": hourly_avail,
        "hourly_note": hourly_note,
        "daily_series": daily_series,
        "weekly_totals": weekly_totals,
        "top_spikes": top_spikes,
        "backup_reliability": backup_rel,
        "routine_items": backup_rel["routine_lines"],
        "repeat_offenders": repeat_offenders,
        "data_quality": dq,
    }


def compare_facts(
    current: dict[str, Any] | None,
    previous: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compare numeric KPIs between two period_facts outputs; returns None deltas if previous has no data."""
    metrics_keys = (
        "flows",
        "devices",
        "total_bytes",
        "outbound_bytes",
        "inbound_bytes",
        "total_alerts",
    )
    has_curr = bool(current and current.get("has_data"))
    has_prev = bool(previous and previous.get("has_data"))
    cur_p = (current or {}).get("period")
    prev_p = (previous or {}).get("period")
    is_partial = bool((cur_p and getattr(cur_p, "is_partial", False)) or (prev_p and getattr(prev_p, "is_partial", False)))

    partial_notes = []
    if cur_p and getattr(cur_p, "partial_note", ""):
        partial_notes.append(cur_p.partial_note)
    if prev_p and getattr(prev_p, "partial_note", ""):
        partial_notes.append(prev_p.partial_note)

    out: dict[str, Any] = {
        "has_comparison": has_curr and has_prev,
        "is_partial_comparison": is_partial,
        "partial_reason": "; ".join(partial_notes) if partial_notes else "",
        "previous_label": getattr(prev_p, "label", "") if prev_p else "",
        "no_data_note": "" if (has_curr and has_prev) else "no previous period data",
        "metrics": {},
    }

    for k in metrics_keys:
        c_v = int((current or {}).get(k, 0))
        if not has_curr or not has_prev:
            out["metrics"][k] = {"current": c_v, "previous": None, "abs_delta": None, "pct_delta": None}
            continue
        p_v = int((previous or {}).get(k, 0))
        abs_d = c_v - p_v
        pct_d = round((abs_d / p_v) * 100.0, 1) if p_v > 0 else None
        out["metrics"][k] = {"current": c_v, "previous": p_v, "abs_delta": abs_d, "pct_delta": pct_d}

    c_high = int((current or {}).get("alerts_by_severity", {}).get("High", 0))
    if not has_curr or not has_prev:
        out["metrics"]["high_alerts"] = {"current": c_high, "previous": None, "abs_delta": None, "pct_delta": None}
    else:
        p_high = int((previous or {}).get("alerts_by_severity", {}).get("High", 0))
        abs_h = c_high - p_high
        pct_h = round((abs_h / p_high) * 100.0, 1) if p_high > 0 else None
        out["metrics"]["high_alerts"] = {"current": c_high, "previous": p_high, "abs_delta": abs_h, "pct_delta": pct_h}

    return out


def day_comparisons(
    day_facts: dict[str, Any],
    source: PeriodSource = None,
    *,
    config: DetectionConfig | None = None,
) -> dict[str, Any]:
    """Compute both previous-day and same-weekday-last-week comparisons for a Day period_facts."""
    p: Period = day_facts["period"]
    prev_d = previous_period(p, source=source)
    prev_wk_d = same_weekday_last_week(p, source=source)
    return {
        "previous_day": compare_facts(day_facts, period_facts(prev_d, source=source, config=config) if prev_d.has_data else None),
        "same_weekday_last_week": compare_facts(
            day_facts,
            period_facts(prev_wk_d, source=source, config=config) if prev_wk_d.has_data else None,
        ),
    }
