"""Pure data-preparation functions for Network Watch traffic charts, service breakdowns, and KPIs."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from ipaddress import ip_network
from typing import Any

import pandas as pd

from config import DetectionConfig
from flows import CAMPUS, Export, internal
from rules import (
    Alert,
    KINDS,
    LARGE_UPLOAD,
    MIB,
    PORT_ACTIVITY,
    REPEATED_UPLOAD,
    UNUSUAL_PORT,
)

# Port -> (Service Group Name, Category)
SERVICE_MAP: dict[int, tuple[str, str]] = {
    443: ("HTTPS / Web", "Web"),
    80: ("HTTP / Web", "Web"),
    53: ("DNS", "Infrastructure"),
    123: ("NTP", "Infrastructure"),
    631: ("Printing", "Infrastructure"),
    25: ("Mail (SMTP)", "Mail"),
    465: ("Mail (SMTP)", "Mail"),
    587: ("Mail (SMTP)", "Mail"),
    993: ("Mail (IMAP)", "Mail"),
    143: ("Mail (IMAP)", "Mail"),
    22: ("SSH", "Remote Access"),
    3389: ("RDP", "Remote Access"),
    445: ("File sharing (SMB)", "File Sharing"),
    139: ("File sharing (SMB)", "File Sharing"),
    389: ("Directory (LDAP)", "Directory"),
    636: ("Directory (LDAP)", "Directory"),
    1433: ("Databases", "Database"),
    3306: ("Databases", "Database"),
    5432: ("Databases", "Database"),
    8080: ("Alt-Web", "Web"),
    8443: ("Alt-Web", "Web"),
}

# Fixed color palette per service so every chart (HTML SVG & Plotly) stays visually consistent
SERVICE_COLORS: dict[str, str] = {
    "HTTPS / Web": "#38bdf8",
    "HTTP / Web": "#6366f1",
    "DNS": "#22c55e",
    "NTP": "#14b8a6",
    "Printing": "#a855f7",
    "Mail (SMTP)": "#f59e0b",
    "Mail (IMAP)": "#eab308",
    "SSH": "#ef4444",
    "RDP": "#f97316",
    "File sharing (SMB)": "#ec4899",
    "Directory (LDAP)": "#8b5cf6",
    "Databases": "#06b6d4",
    "Alt-Web": "#3b82f6",
    "Other": "#64748b",
}

DIRECTION_COLORS: dict[str, str] = {
    "Outbound": "#f59e0b",
    "Inbound": "#38bdf8",
    "Internal": "#6366f1",
    "External": "#64748b",
}

SEVERITY_COLORS: dict[str, str] = {
    "High": "#ef4444",
    "Medium": "#f59e0b",
    "Low": "#38bdf8",
}


def infer_service(port: int) -> tuple[str, str, str]:
    """
    Infer service group, detailed label, and category from a destination port number.

    Returns (service_group, detailed_label, category).
    """
    if port in SERVICE_MAP:
        name, cat = SERVICE_MAP[port]
        return name, name, cat
    return "Other", f"Other (port {port})", "Other"


def service_color(service_name: str) -> str:
    """Return the fixed hex color assigned to a service."""
    return SERVICE_COLORS.get(service_name, SERVICE_COLORS["Other"])


def format_bytes_auto(num_bytes: int | float) -> str:
    """Auto-scale bytes into B, KiB, MiB, or GiB with consistent formatting."""
    val = float(num_bytes)
    if val >= 1024 ** 3:
        return f"{val / (1024 ** 3):,.2f} GiB"
    if val >= MIB:
        return f"{val / MIB:,.2f} MiB"
    if val >= 1024:
        return f"{val / 1024:,.1f} KiB"
    return f"{int(round(val)):,} B"


def _export_to_df(export: Export, internal_cidr: str = str(CAMPUS)) -> pd.DataFrame:
    """Build a normalized DataFrame with inferred service columns from an Export."""
    df = export.to_dataframe(internal_cidr)
    if df.empty:
        df["service"] = pd.Series(dtype="object")
        df["service_detail"] = pd.Series(dtype="object")
        df["category"] = pd.Series(dtype="object")
        return df
    inferred = df["port"].map(infer_service)
    df["service"] = [item[0] for item in inferred]
    df["service_detail"] = [item[1] for item in inferred]
    df["category"] = [item[2] for item in inferred]
    return df


def alert_kind_counts(alerts: list[Alert] | None) -> dict[str, int]:
    """Return exact counts keyed by every official alert kind in rules.KINDS."""
    counts = {kind: 0 for kind in KINDS}
    for alert in alerts or []:
        counts[alert.kind] = counts.get(alert.kind, 0) + 1
    return counts


def traffic_by_service(
    export: Export,
    *,
    internal_cidr: str = str(CAMPUS),
) -> pd.DataFrame:
    """
    Aggregate flows and bytes per inferred service.

    Returns a DataFrame sorted by bytes descending with columns:
    service, category, flows, bytes, share_pct, inbound_bytes, outbound_bytes, internal_bytes, rank, color.
    """
    cols = [
        "service",
        "category",
        "flows",
        "bytes",
        "share_pct",
        "inbound_bytes",
        "outbound_bytes",
        "internal_bytes",
        "rank",
        "color",
    ]
    df = _export_to_df(export, internal_cidr=internal_cidr)
    if df.empty:
        return pd.DataFrame(columns=cols)

    df = df.copy()
    df["inbound_bytes"] = df["bytes"].where(df["direction"] == "Inbound", 0)
    df["outbound_bytes"] = df["bytes"].where(df["direction"] == "Outbound", 0)
    df["internal_bytes"] = df["bytes"].where(df["direction"] == "Internal", 0)

    grouped = (
        df.groupby(["service", "category"], as_index=False)
        .agg(
            flows=("bytes", "count"),
            bytes=("bytes", "sum"),
            inbound_bytes=("inbound_bytes", "sum"),
            outbound_bytes=("outbound_bytes", "sum"),
            internal_bytes=("internal_bytes", "sum"),
        )
        .sort_values(["bytes", "flows", "service"], ascending=[False, False, True])
        .reset_index(drop=True)
    )

    total_bytes = float(grouped["bytes"].sum())
    if total_bytes > 0:
        grouped["share_pct"] = (grouped["bytes"] / total_bytes * 100.0).round(2)
    else:
        total_flows = float(grouped["flows"].sum()) or 1.0
        grouped["share_pct"] = (grouped["flows"] / total_flows * 100.0).round(2)

    grouped["rank"] = range(1, len(grouped) + 1)
    grouped["color"] = grouped["service"].map(service_color)
    return grouped[cols]


def donut_service_slices(service_df: pd.DataFrame, top_n: int = 6) -> list[dict[str, Any]]:
    """Collapse service table to top_n services plus 'Other', sorted high to low."""
    if service_df.empty:
        return []

    non_other = service_df[service_df["service"] != "Other"].copy()
    other_rows = service_df[service_df["service"] == "Other"]
    existing_other_bytes = int(other_rows["bytes"].sum()) if not other_rows.empty else 0
    existing_other_flows = int(other_rows["flows"].sum()) if not other_rows.empty else 0

    head = non_other.head(top_n)
    tail = non_other.iloc[top_n:]
    tail_bytes = int(tail["bytes"].sum()) if not tail.empty else 0
    tail_flows = int(tail["flows"].sum()) if not tail.empty else 0

    total_bytes = float(service_df["bytes"].sum()) or 1.0
    slices: list[dict[str, Any]] = []
    for _, row in head.iterrows():
        b = int(row["bytes"])
        slices.append(
            {
                "service": str(row["service"]),
                "bytes": b,
                "flows": int(row["flows"]),
                "share_pct": round(b / total_bytes * 100.0, 2),
                "color": service_color(str(row["service"])),
            }
        )

    combined_other_bytes = existing_other_bytes + tail_bytes
    combined_other_flows = existing_other_flows + tail_flows
    if combined_other_flows > 0 or combined_other_bytes > 0:
        slices.append(
            {
                "service": "Other",
                "bytes": combined_other_bytes,
                "flows": combined_other_flows,
                "share_pct": round(combined_other_bytes / total_bytes * 100.0, 2),
                "color": service_color("Other"),
            }
        )

    slices.sort(key=lambda s: (s["bytes"], s["flows"]), reverse=True)
    return slices


def traffic_direction_summary(export: Export, *, internal_cidr: str = str(CAMPUS)) -> list[dict[str, Any]]:
    """Compute outbound, inbound, and internal traffic totals and percentages."""
    df = export.to_dataframe(internal_cidr)
    if df.empty:
        return []
    total_bytes = float(df["bytes"].sum()) or 1.0
    items: list[dict[str, Any]] = []
    for direction in ("Outbound", "Inbound", "Internal", "External"):
        sub = df[df["direction"] == direction]
        if sub.empty and direction == "External":
            continue
        b = int(sub["bytes"].sum())
        f = int(len(sub))
        if f == 0 and direction not in ("Outbound", "Inbound", "Internal"):
            continue
        items.append(
            {
                "direction": direction,
                "bytes": b,
                "flows": f,
                "share_pct": round(b / total_bytes * 100.0, 2),
                "color": DIRECTION_COLORS[direction],
            }
        )
    items.sort(key=lambda x: x["bytes"], reverse=True)
    return items


def choose_granularity(export: Export, requested: str = "auto") -> str:
    """Choose hourly (<=3d), daily (<=120d), or weekly (>120d) granularity."""
    req = (requested or "auto").strip().lower()
    if req in ("hourly", "daily", "weekly"):
        return req
    if len(export.flows) < 2:
        return "hourly"
    span_days = (export.flows[-1].time - export.flows[0].time).total_seconds() / 86400.0
    if span_days <= 3.0:
        return "hourly"
    if span_days <= 120.0:
        return "daily"
    return "weekly"


def traffic_trend(
    export: Export,
    alerts: list[Alert] | None = None,
    *,
    granularity: str = "auto",
    internal_cidr: str = str(CAMPUS),
) -> dict[str, Any]:
    """
    Build time-bucketed traffic series with outbound/inbound/internal splits, moving average, and alert markers.

    Granularity: 'hourly' (24h MA), 'daily' (7-day MA), or 'weekly' (4-week MA).
    """
    chosen = choose_granularity(export, requested=granularity)
    freq_map = {"hourly": "1h", "daily": "1D", "weekly": "W-MON"}
    ma_window_map = {"hourly": 24, "daily": 7, "weekly": 4}
    freq = freq_map[chosen]
    ma_window = ma_window_map[chosen]

    df = export.to_dataframe(internal_cidr)
    empty_cols = [
        "bucket",
        "label",
        "flows",
        "total_bytes",
        "outbound_bytes",
        "inbound_bytes",
        "internal_bytes",
        "moving_avg_bytes",
    ]
    if df.empty:
        return {
            "granularity": chosen,
            "ma_window": ma_window,
            "series": pd.DataFrame(columns=empty_cols),
            "alert_markers": [],
        }

    df = df.copy()
    df["outbound_bytes"] = df["bytes"].where(df["direction"] == "Outbound", 0)
    df["inbound_bytes"] = df["bytes"].where(df["direction"] == "Inbound", 0)
    df["internal_bytes"] = df["bytes"].where(df["direction"] == "Internal", 0)

    resampled = (
        df.set_index("time")
        .resample(freq)
        .agg(
            flows=("bytes", "count"),
            total_bytes=("bytes", "sum"),
            outbound_bytes=("outbound_bytes", "sum"),
            inbound_bytes=("inbound_bytes", "sum"),
            internal_bytes=("internal_bytes", "sum"),
        )
        .fillna(0)
        .reset_index()
        .rename(columns={"time": "bucket"})
    )

    for col in ("flows", "total_bytes", "outbound_bytes", "inbound_bytes", "internal_bytes"):
        resampled[col] = resampled[col].astype("int64")

    resampled["moving_avg_bytes"] = (
        resampled["total_bytes"].rolling(window=ma_window, min_periods=1).mean().round(2)
    )
    if chosen == "hourly":
        resampled["label"] = resampled["bucket"].dt.strftime("%m-%d %H:%M")
    else:
        resampled["label"] = resampled["bucket"].dt.strftime("%Y-%m-%d")

    markers: list[dict[str, Any]] = []
    if alerts and not resampled.empty:
        buckets = resampled["bucket"].tolist()
        totals = resampled["total_bytes"].tolist()
        for alert in alerts:
            ts = pd.Timestamp(alert.start)
            if ts.tzinfo is None:
                ts = ts.tz_localize("UTC")
            else:
                ts = ts.tz_convert("UTC")
            best_idx = min(range(len(buckets)), key=lambda i: abs((buckets[i] - ts).total_seconds()))
            markers.append(
                {
                    "bucket": buckets[best_idx],
                    "bucket_index": best_idx,
                    "y_bytes": int(totals[best_idx]),
                    "time_str": alert.start.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "severity": alert.severity,
                    "kind": alert.kind,
                    "host": alert.host,
                    "dst_ip": alert.dst_ip,
                    "reason": alert.reason,
                    "color": SEVERITY_COLORS.get(alert.severity, "#38bdf8"),
                }
            )

    return {
        "granularity": chosen,
        "ma_window": ma_window,
        "series": resampled[empty_cols],
        "alert_markers": markers,
    }


def top_talkers(
    export: Export,
    n: int = 8,
    *,
    alerts: list[Alert] | None = None,
    config: DetectionConfig | None = None,
    internal_cidr: str = str(CAMPUS),
) -> dict[str, list[dict[str, Any]]]:
    """Return top N internal source hosts and top N external destinations by bytes with badges."""
    df = export.to_dataframe(internal_cidr)
    if df.empty:
        return {"internal_hosts": [], "external_destinations": []}

    cfg = config or DetectionConfig(internal_cidr=internal_cidr)
    network = ip_network(internal_cidr, strict=False)
    backup_hosts = {str(r.get("src_ip", "")).strip() for r in cfg.backup_exceptions if r.get("enabled", True)}
    backup_dsts = {str(r.get("dst_ip", "")).strip() for r in cfg.backup_exceptions if r.get("enabled", True)}
    alert_hosts = {a.host for a in (alerts or [])}
    alert_dsts = {a.dst_ip.split(" ")[0] for a in (alerts or []) if a.dst_ip and a.dst_ip != "-"}

    total_bytes = float(df["bytes"].sum()) or 1.0

    # Top Internal Hosts (by bytes sent)
    src_mask = df["src_ip"].map(lambda ip: internal(ip, network))
    int_df = df[src_mask]
    internal_hosts: list[dict[str, Any]] = []
    if not int_df.empty:
        int_agg = (
            int_df.groupby("src_ip", as_index=False)
            .agg(bytes=("bytes", "sum"), flows=("bytes", "count"))
            .sort_values(["bytes", "flows"], ascending=[False, False])
            .head(n)
        )
        for _, r in int_agg.iterrows():
            ip = str(r["src_ip"])
            b = int(r["bytes"])
            badges = []
            if ip in backup_hosts:
                badges.append("Backup")
            if ip in alert_hosts:
                badges.append("Alert")
            internal_hosts.append(
                {
                    "ip": ip,
                    "bytes": b,
                    "flows": int(r["flows"]),
                    "share_pct": round(b / total_bytes * 100.0, 2),
                    "is_backup": ip in backup_hosts,
                    "has_alert": ip in alert_hosts,
                    "badges": badges,
                }
            )

    # Top External Destinations (by bytes received from campus)
    dst_mask = df["dst_ip"].map(lambda ip: not internal(ip, network))
    ext_df = df[dst_mask]
    external_destinations: list[dict[str, Any]] = []
    if not ext_df.empty:
        ext_agg = (
            ext_df.groupby("dst_ip", as_index=False)
            .agg(bytes=("bytes", "sum"), flows=("bytes", "count"))
            .sort_values(["bytes", "flows"], ascending=[False, False])
            .head(n)
        )
        for _, r in ext_agg.iterrows():
            ip = str(r["dst_ip"])
            b = int(r["bytes"])
            badges = []
            if ip in backup_dsts:
                badges.append("Backup Target")
            if ip in alert_dsts:
                badges.append("Alert")
            external_destinations.append(
                {
                    "ip": ip,
                    "bytes": b,
                    "flows": int(r["flows"]),
                    "share_pct": round(b / total_bytes * 100.0, 2),
                    "is_backup": ip in backup_dsts,
                    "has_alert": ip in alert_dsts,
                    "badges": badges,
                }
            )

    return {
        "internal_hosts": internal_hosts,
        "external_destinations": external_destinations,
    }


def hour_weekday_heatmap(export: Export) -> dict[str, Any]:
    """
    Build a 7x24 flow-count matrix (Mon..Sun x 00..23 UTC) if span >= 7 days,
    otherwise build a 24-hour bar strip.
    """
    weekdays = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    if not export.flows:
        return {"mode": "empty", "weekdays": weekdays, "hours": list(range(24)), "matrix": [], "hourly": []}

    span_days = (export.flows[-1].time - export.flows[0].time).total_seconds() / 86400.0
    if span_days >= 7.0:
        matrix = [[0 for _ in range(24)] for _ in range(7)]
        for f in export.flows:
            matrix[f.time.weekday()][f.time.hour] += 1
        return {
            "mode": "heatmap",
            "span_days": round(span_days, 1),
            "weekdays": weekdays,
            "hours": list(range(24)),
            "matrix": matrix,
            "hourly": [],
        }

    hour_flows = [0] * 24
    hour_bytes = [0] * 24
    for f in export.flows:
        hour_flows[f.time.hour] += 1
        hour_bytes[f.time.hour] += f.size
    hourly = [
        {"hour": h, "label": f"{h:02d}:00", "flows": hour_flows[h], "bytes": hour_bytes[h]}
        for h in range(24)
    ]
    return {
        "mode": "hourly_bar",
        "span_days": round(span_days, 1),
        "weekdays": weekdays,
        "hours": list(range(24)),
        "matrix": [],
        "hourly": hourly,
    }


def _pct_delta(curr: float, prev: float) -> float | None:
    if prev <= 0:
        return None
    return round((curr - prev) / prev * 100.0, 1)


def kpi_deltas(
    export: Export,
    alerts: list[Alert] | None = None,
    *,
    open_alerts_count: int | None = None,
    internal_cidr: str = str(CAMPUS),
) -> dict[str, Any]:
    """
    Compute KPI values, exact alert-kind counts, mini sparklines, and equal-period deltas.

    Deltas are computed by comparing the second half of the export's time span against the
    preceding equal-length half when the export spans at least 2 days (>= 48 hours).
    """
    active_alerts = alerts or []
    by_kind = alert_kind_counts(active_alerts)
    sev_counts = Counter(a.severity for a in active_alerts)

    df = export.to_dataframe(internal_cidr)
    total_flows = len(export.flows)
    unique_devices = export.devices
    outbound_bytes = int(df.loc[df["direction"] == "Outbound", "bytes"].sum()) if not df.empty else 0
    inbound_bytes = int(df.loc[df["direction"] == "Inbound", "bytes"].sum()) if not df.empty else 0
    internal_bytes = int(df.loc[df["direction"] == "Internal", "bytes"].sum()) if not df.empty else 0
    open_cnt = len(active_alerts) if open_alerts_count is None else int(open_alerts_count)

    # Sparklines (up to 12 time buckets)
    spark_flows: list[int] = []
    spark_outbound: list[float] = []
    spark_inbound: list[float] = []
    spark_devices: list[int] = []
    spark_alerts: list[int] = []
    if not df.empty:
        buckets = min(12, max(2, len(df) // 2))
        if export.flows[-1].time > export.flows[0].time:
            df_sorted = df.sort_values("time").copy()
            df_sorted["_bucket"] = pd.cut(df_sorted["time"], bins=buckets, labels=False)
            _t0 = export.flows[0].time
            _span = export.flows[-1].time - _t0
            for b_idx in range(buckets):
                sub = df_sorted[df_sorted["_bucket"] == b_idx]
                _b_start = _t0 + _span * (b_idx / buckets)
                _b_end = export.flows[-1].time if b_idx == buckets - 1 else _t0 + _span * ((b_idx + 1) / buckets)
                spark_alerts.append(
                    sum(1 for a in active_alerts if _b_start <= a.start < _b_end or (b_idx == buckets - 1 and a.start == _b_end))
                )
                spark_flows.append(int(len(sub)))
                spark_outbound.append(float(sub.loc[sub["direction"] == "Outbound", "bytes"].sum()))
                spark_inbound.append(float(sub.loc[sub["direction"] == "Inbound", "bytes"].sum()))
                devs = set(sub["src_ip"]).union(set(sub["dst_ip"]))
                spark_devices.append(len(devs))

    # Equal-length prior period comparison when export spans >= 2 days (48h)
    deltas: dict[str, float | None] = {
        "flows": None,
        "devices": None,
        "outbound_bytes": None,
        "inbound_bytes": None,
        "high_alerts": None,
        "open_alerts": None,
    }
    has_prior_period = False
    if len(export.flows) >= 2:
        t_start = export.flows[0].time
        t_end = export.flows[-1].time
        if (t_end - t_start) >= timedelta(hours=48):
            has_prior_period = True
            midpoint = t_start + (t_end - t_start) / 2
            prev_flows = [f for f in export.flows if f.time < midpoint]
            curr_flows = [f for f in export.flows if f.time >= midpoint]
            network = ip_network(internal_cidr, strict=False)

            prev_devs = len({f.src for f in prev_flows} | {f.dst for f in prev_flows})
            curr_devs = len({f.src for f in curr_flows} | {f.dst for f in curr_flows})

            prev_out = sum(f.size for f in prev_flows if internal(f.src, network) and not internal(f.dst, network))
            curr_out = sum(f.size for f in curr_flows if internal(f.src, network) and not internal(f.dst, network))
            prev_in = sum(f.size for f in prev_flows if not internal(f.src, network) and internal(f.dst, network))
            curr_in = sum(f.size for f in curr_flows if not internal(f.src, network) and internal(f.dst, network))

            prev_high = sum(1 for a in active_alerts if a.severity == "High" and a.start < midpoint)
            curr_high = sum(1 for a in active_alerts if a.severity == "High" and a.start >= midpoint)

            deltas["flows"] = _pct_delta(len(curr_flows), len(prev_flows))
            deltas["devices"] = _pct_delta(curr_devs, prev_devs)
            deltas["outbound_bytes"] = _pct_delta(curr_out, prev_out)
            deltas["inbound_bytes"] = _pct_delta(curr_in, prev_in)
            deltas["high_alerts"] = _pct_delta(curr_high, prev_high)
            deltas["open_alerts"] = _pct_delta(
                sum(1 for a in active_alerts if a.start >= midpoint),
                sum(1 for a in active_alerts if a.start < midpoint),
            )

    return {
        "flows": total_flows,
        "records": export.records,
        "valid_records": len(export.flows),
        "invalid_records": export.invalid_count,
        "duplicate_records": export.duplicate_count,
        "skipped_records": export.skipped_count,
        "devices": unique_devices,
        "sources": export.sources,
        "total_bytes": export.total_bytes,
        "outbound_bytes": outbound_bytes,
        "inbound_bytes": inbound_bytes,
        "internal_bytes": internal_bytes,
        "total_alerts": len(active_alerts),
        "open_alerts": open_cnt,
        "high_alerts": sev_counts.get("High", 0),
        "medium_alerts": sev_counts.get("Medium", 0),
        "low_alerts": sev_counts.get("Low", 0),
        "by_kind": by_kind,
        "port_activity_alerts": by_kind[PORT_ACTIVITY],
        "unusual_port_alerts": by_kind[UNUSUAL_PORT],
        "large_outbound_alerts": by_kind[LARGE_UPLOAD],
        "repeated_outbound_alerts": by_kind[REPEATED_UPLOAD],
        "has_prior_period": has_prior_period,
        "deltas": deltas,
        "sparklines": {
            "flows": spark_flows,
            "devices": spark_devices,
            "outbound_bytes": spark_outbound,
            "inbound_bytes": spark_inbound,
            "alerts": spark_alerts,
        },
    }
