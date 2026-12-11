"""Offline Executive PDF Summary generator with plain-English facts and matplotlib charts."""

from __future__ import annotations

import calendar
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from ipaddress import ip_network
import io
import os
from pathlib import Path
import re
import tempfile
from typing import Any

if not os.environ.get("MPLCONFIGDIR"):
    _mpl_dir = Path(tempfile.gettempdir()) / "network_watch_mplconfig"
    try:
        _mpl_dir.mkdir(parents=True, exist_ok=True)
        os.environ["MPLCONFIGDIR"] = str(_mpl_dir)
    except OSError:
        pass

from dotenv import load_dotenv
from fpdf import FPDF
import matplotlib

# Force non-interactive backend before pyplot import so PDF generation works headlessly
matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.ticker as mticker  # noqa: E402

from config import DetectionConfig
from flows import CAMPUS, Export, Flow, internal
from ip_masking import mask_alerts, mask_db_alerts, mask_export
from rules import (
    Alert,
    KINDS,
    LARGE_UPLOAD,
    MIB,
    PORT_ACTIVITY,
    REPEATED_UPLOAD,
    ScanDiagnostics,
    UNUSUAL_PORT,
    matches_backup_exception,
)
from traffic_views import (
    SERVICE_MAP,
    alert_kind_counts,
    donut_service_slices,
    format_bytes_auto,
    hour_weekday_heatmap,
    infer_service,
    service_color,
    top_talkers,
    traffic_by_service,
    traffic_trend,
)

try:
    from period_views import (
        Period,
        calendar_grid,
        compare_facts,
        day_comparisons,
        period_facts,
        previous_period,
        resolve_period,
    )

    HAS_PERIOD_VIEWS = True
except ImportError:
    Period = Any  # type: ignore[misc,assignment]
    HAS_PERIOD_VIEWS = False

# Colour-blind-safe palette (derived from Okabe-Ito & high-contrast SOC accents)
CB_NAVY = "#0B1220"
CB_SLATE = "#1E293B"
CB_MUTED = "#475569"
CB_GRID = "#E2E8F0"
CB_OUTBOUND = "#E69F00"  # Amber/Orange
CB_INBOUND = "#0072B2"   # Deep Blue
CB_INTERNAL = "#56B4E9"  # Sky Blue
CB_MA = "#0F172A"        # Dark slate Moving Avg
CB_HIGH = "#D55E00"      # Vermilion/Red-Orange
CB_MEDIUM = "#E69F00"    # Amber
CB_LOW = "#0072B2"       # Blue
CB_OK = "#009E73"        # Bluish-Green
CB_NEUTRAL = "#64748B"

CB_SERVICE_PALETTE = [
    "#0072B2",
    "#E69F00",
    "#009E73",
    "#CC79A7",
    "#56B4E9",
    "#D55E00",
    "#64748B",
]

SEV_RGB: dict[str, tuple[int, int, int]] = {
    "High": (213, 94, 0),
    "Medium": (217, 119, 6),
    "Low": (0, 114, 178),
}

STATUS_BADGE_STYLE: dict[str, tuple[tuple[int, int, int], str]] = {
    "Urgent": ((213, 94, 0), "red"),
    "Needs attention": ((217, 119, 6), "amber"),
    "Normal": ((0, 158, 115), "green"),
}

GLOSSARY_TERMS: list[tuple[str, str]] = [
    ("Flow", "A single summary record of one network conversation between two addresses."),
    ("Outbound", "Data leaving our campus or internal network out toward the public internet."),
    ("Port scan", "One computer knocking on many numbered network doors to see what is open."),
    ("UTC", "Coordinated Universal Time, the shared 24-hour clock used across all firewall logs."),
    ("Severity", "Urgency level (High, Medium, Low) based on how unusual or risky an event looks."),
    ("False positive", "An alert caused by harmless normal work that looked unusual at first glance."),
]

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
NUM_TOKEN_RE = re.compile(r"\d+(?:[.,]\d+)?")


def _pdf_safe(text: Any) -> str:
    """Normalize Unicode punctuation into Latin-1 safe text for built-in PDF core fonts."""
    s = str(text if text is not None else "")
    replacements = {
        "\u2013": "-",
        "\u2014": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2192": "->",
        "\u00b7": "|",
        "\u00d7": "x",
        "\u2265": ">=",
        "\u2264": "<=",
    }
    for old, new in replacements.items():
        s = s.replace(old, new)
    return s.encode("latin-1", errors="replace").decode("latin-1")


def _sanitize_text(text: Any) -> str:
    """Prevent accidental None/nan/{ tokens from ever appearing in executive prose."""
    raw = "" if text is None else str(text)
    cleaned = raw.replace("{", "(").replace("}", ")")
    cleaned = re.sub(r"\bNone\b", "unavailable", cleaned)
    cleaned = re.sub(r"\bnan\b", "0", cleaned, flags=re.IGNORECASE)
    return cleaned.strip()


def _fmt_mib(num_bytes: int | float) -> str:
    val = float(num_bytes or 0) / MIB
    if val >= 1000.0:
        return f"{val:,.1f} MiB ({val / 1024.0:,.2f} GiB)"
    if val >= 10.0:
        return f"{val:,.1f} MiB"
    if val >= 0.1:
        return f"{val:,.2f} MiB"
    return f"{int(round(float(num_bytes or 0))):,} bytes"


def _fmt_lines(lines: list[int] | tuple[int, ...]) -> str:
    nums = [int(x) for x in lines if x is not None]
    if not nums:
        return "no CSV line number recorded"
    if len(nums) == 1:
        return f"CSV line {nums[0]}"
    preview = ", ".join(str(x) for x in nums[:8])
    extra = f" (+{len(nums) - 8} more)" if len(nums) > 8 else ""
    return f"CSV lines {preview}{extra}"


def has_ai_wording_key() -> bool:
    """Return True only if an optional LLM API key exists in the environment/.env."""
    load_dotenv(override=False)
    for var in ("OPENAI_API_KEY", "GEMINI_API_KEY"):
        if str(os.getenv(var, "")).strip():
            return True
    return False


def _extract_number_tokens(text: str) -> Counter[str]:
    return Counter(NUM_TOKEN_RE.findall(text or ""))


def _validate_ai_preserved_numbers(original: str, candidate: str) -> bool:
    """Ensure every numeric token emitted by AI also existed in the template text."""
    orig_nums = _extract_number_tokens(original)
    cand_nums = _extract_number_tokens(candidate)
    for token, count in cand_nums.items():
        if orig_nums.get(token, 0) < count:
            return False
    return bool(candidate and candidate.strip())


def _polish_sections_with_ai(
    sections: dict[str, list[str]],
    *,
    enable_ai: bool = False,
) -> dict[str, list[str]]:
    """
    Optionally polish prose using an external API if explicitly enabled AND key exists.

    Default behavior (enable_ai=False or missing API key) performs zero network calls
    and returns the deterministic template sections untouched. Raw IPs are masked before
    sending, and any answer that modifies numbers is discarded.
    """
    if not enable_ai or not has_ai_wording_key():
        return sections

    import requests

    try:
        ip_map: dict[str, str] = {}

        def _mask_ips(s: str) -> str:
            def _sub(match: re.Match[str]) -> str:
                ip = match.group(0)
                if ip not in ip_map:
                    ip_map[ip] = f"[ADDR_{len(ip_map) + 1}]"
                return ip_map[ip]

            return IPV4_RE.sub(_sub, s)

        plain_blocks = []
        for sec_key in ("overall_status", "what_happened", "looks_routine", "recommend_next"):
            for item in sections.get(sec_key, []):
                plain_blocks.append(f"{sec_key}:: {_mask_ips(item)}")
        payload_text = "\n".join(plain_blocks)

        openai_key = str(os.getenv("OPENAI_API_KEY", "")).strip()
        gemini_key = str(os.getenv("GEMINI_API_KEY", "")).strip()
        candidate_text = ""

        if openai_key:
            resp = requests.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {openai_key}", "Content-Type": "application/json"},
                json={
                    "model": "gpt-4o-mini",
                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "Rewrite the security briefing lines into clear executive English at a Grade-9 level. "
                                "Keep every number, unit, placeholder token ([ADDR_N]), and 'key:: ' prefix identical."
                            ),
                        },
                        {"role": "user", "content": payload_text},
                    ],
                    "temperature": 0.2,
                },
                timeout=8.0,
            )
            if resp.ok:
                data = resp.json()
                candidate_text = data["choices"][0]["message"]["content"]
        elif gemini_key:
            resp = requests.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={gemini_key}",
                json={
                    "contents": [
                        {
                            "parts": [
                                {
                                    "text": (
                                        "Rewrite clearly at a Grade-9 reading level keeping every number, "
                                        "[ADDR_N] token, and 'key:: ' prefix identical:\n\n" + payload_text
                                    )
                                }
                            ]
                        }
                    ]
                },
                timeout=8.0,
            )
            if resp.ok:
                data = resp.json()
                candidate_text = data["candidates"][0]["content"]["parts"][0]["text"]

        if not candidate_text or not _validate_ai_preserved_numbers(payload_text, candidate_text):
            return sections

        inv_map = {token: ip for ip, token in ip_map.items()}
        updated = {k: list(v) for k, v in sections.items()}
        parsed: dict[str, list[str]] = defaultdict(list)
        for line in candidate_text.splitlines():
            if "::" not in line:
                continue
            k, msg = line.split("::", 1)
            k_clean = k.strip()
            if k_clean not in ("overall_status", "what_happened", "looks_routine", "recommend_next"):
                continue
            restored = msg.strip()
            for token, ip in inv_map.items():
                restored = restored.replace(token, ip)
            if restored:
                parsed[k_clean].append(_sanitize_text(restored))
        for k_clean, items in parsed.items():
            if len(items) == len(sections.get(k_clean, [])):
                updated[k_clean] = items
        return updated
    except Exception:
        return sections


def parse_period_spec(period: str | None) -> tuple[str, date | None, date | None, str]:
    """
    Parse --period values ('all', 'YYYY-MM-DD', 'week:YYYY-Www', 'month:YYYY-MM').

    Returns (mode, start_date, end_date, human_label).
    """
    raw = (period or "all").strip()
    if not raw or raw.lower() == "all":
        return "all", None, None, "All available data"

    if re.fullmatch(r"(?:day:)?\d{4}-\d{2}-\d{2}", raw, flags=re.IGNORECASE):
        d_raw = raw.split(":", 1)[1] if ":" in raw else raw
        try:
            d = datetime.strptime(d_raw, "%Y-%m-%d").date()
        except ValueError as exc:
            raise ValueError(f"Invalid date period '{raw}': {exc}") from exc
        return "day", d, d, f"{d:%Y-%m-%d} (UTC day)"

    if not HAS_PERIOD_VIEWS:
        raise ValueError(
            f"Unsupported period '{raw}'. Only 'all' or YYYY-MM-DD is available without period_views.py."
        )

    m_wk = re.fullmatch(r"week:(\d{4})-W(\d{2})", raw, flags=re.IGNORECASE)
    if m_wk:
        yr, wk = int(m_wk.group(1)), int(m_wk.group(2))
        try:
            mon = date.fromisocalendar(yr, wk, 1)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO week '{raw}': {exc}") from exc
        sun = mon + timedelta(days=6)
        return "week", mon, sun, f"Week {wk:02d}, {yr} ({mon:%Y-%m-%d} to {sun:%Y-%m-%d} UTC)"

    m_mo = re.fullmatch(r"month:(\d{4})-(\d{2})", raw, flags=re.IGNORECASE)
    if m_mo:
        yr, mo = int(m_mo.group(1)), int(m_mo.group(2))
        if not 1 <= mo <= 12:
            raise ValueError(f"Invalid calendar month '{raw}'")
        _, last_day = calendar.monthrange(yr, mo)
        start_d = date(yr, mo, 1)
        end_d = date(yr, mo, last_day)
        return "month", start_d, end_d, f"{calendar.month_name[mo]} {yr} ({start_d:%Y-%m-%d} to {end_d:%Y-%m-%d} UTC)"

    raise ValueError(
        f"Invalid --period '{raw}'. Use 'all', 'YYYY-MM-DD', 'week:YYYY-Www', or 'month:YYYY-MM'."
    )


def filter_export_by_period(
    export: Export,
    alerts: list[Alert] | None = None,
    *,
    period: str | None = None,
) -> tuple[Export, list[Alert], str]:
    """Slice an Export and alert list to the requested UTC period."""
    mode, start_d, end_d, label = parse_period_spec(period)
    if mode == "all" or start_d is None or end_d is None:
        return export, list(alerts or []), label

    kept_flows = [f for f in export.flows if start_d <= f.time.date() <= end_d]
    kept_alerts = [
        a for a in (alerts or [])
        if a.end.date() >= start_d and a.start.date() <= end_d
    ]

    all_dates = {f.time.date() for f in export.flows}
    covers_whole_export = bool(all_dates) and all(start_d <= d <= end_d for d in all_dates)
    filtered = Export(
        label=export.label,
        records=export.records if covers_whole_export else len(kept_flows),
        flows=kept_flows,
        issues=export.issues if covers_whole_export else [],
        invalid_count=export.invalid_count if covers_whole_export else 0,
        duplicate_count=export.duplicate_count if covers_whole_export else 0,
        skipped_count=export.skipped_count if covers_whole_export else 0,
        column_mapping=export.column_mapping,
        timestamp_formats=export.timestamp_formats,
    )
    return filtered, kept_alerts, label


def _normalize_alert_entry(
    item: Alert | dict[str, Any],
    *,
    priority_lookup: dict[tuple[str, str, str], int] | None = None,
) -> dict[str, Any]:
    """Convert an Alert dataclass or SQLite alert dict into a unified plain dictionary."""
    sev_score = {"High": 85, "Medium": 55, "Low": 25}
    if isinstance(item, dict):
        sev = str(item.get("severity") or "Medium")
        raw_lines = item.get("evidence_list") or []
        if isinstance(raw_lines, str):
            raw_lines = []
        vol = int(item.get("traffic_volume") or 0)
        prio = item.get("priority_score")
        if prio is None and item.get("intel_risk_score"):
            prio = int(item["intel_risk_score"])
        t_str = str(item.get("timestamp") or "")
        end_str = str(item.get("end_timestamp") or t_str)
        kind = str(item.get("alert_category") or item.get("kind") or "Security Alert")
        host = str(item.get("src_ip") or item.get("host") or "-")
        dst = str(item.get("dst_ip") or "-")
        reason = str(item.get("detection_reason") or item.get("reason") or "")
        return {
            "severity": sev,
            "kind": kind,
            "host": host,
            "dst_ip": dst,
            "port": int(item.get("port") or 0),
            "ports_summary": str(item.get("ports_summary") or item.get("port") or "-"),
            "protocol": str(item.get("protocol") or "TCP"),
            "volume_bytes": vol,
            "volume_mib": round(vol / MIB, 2),
            "time_str": f"{t_str} UTC" if t_str and "UTC" not in t_str else t_str,
            "start_str": t_str,
            "end_str": end_str,
            "reason": _sanitize_text(reason),
            "explanation": _sanitize_text(reason),
            "evidence_lines": [int(x) for x in raw_lines],
            "evidence_str": _fmt_lines(raw_lines),
            "priority_score": int(prio) if prio is not None else sev_score.get(sev, 50),
            "has_explicit_priority": prio is not None,
            "status": str(item.get("status") or "Open"),
        }

    sev = str(item.severity or "Medium")
    t_start = item.start.strftime("%Y-%m-%d %H:%M:%S")
    t_end = item.end.strftime("%Y-%m-%d %H:%M:%S")
    time_display = t_start if item.start == item.end else f"{t_start} to {item.end:%H:%M:%S}"
    explicit_prio = getattr(item, "priority_score", None)
    if explicit_prio is None and priority_lookup:
        explicit_prio = priority_lookup.get((item.kind, item.host, t_start))
    score = int(explicit_prio) if explicit_prio is not None else sev_score.get(sev, 50)
    plain_reason = _humanize_alert_reason(item)
    return {
        "severity": sev,
        "kind": item.kind,
        "host": item.host,
        "dst_ip": item.dst_ip or "-",
        "port": int(item.port or 0),
        "ports_summary": str(item.ports_summary or item.port or "-"),
        "protocol": str(item.protocol or "TCP"),
        "volume_bytes": int(item.traffic_volume or 0),
        "volume_mib": round(float(item.traffic_volume or 0) / MIB, 2),
        "time_str": f"{time_display} UTC",
        "start_str": t_start,
        "end_str": t_end,
        "reason": _sanitize_text(item.reason),
        "plain_reason": _sanitize_text(plain_reason),
        "explanation": _sanitize_text(item.explanation or item.reason),
        "evidence_lines": [int(x) for x in item.lines],
        "evidence_str": _fmt_lines(item.lines),
        "priority_score": score,
        "has_explicit_priority": explicit_prio is not None,
        "status": "Open",
    }


def _humanize_alert_reason(alert: Alert) -> str:
    """Turn an Alert dataclass into a clear one-line explanation free of unexplained jargon."""
    size_mib = float(alert.traffic_volume or 0) / MIB
    if alert.kind == LARGE_UPLOAD:
        return (
            f"Host {alert.host} sent {size_mib:.1f} MiB outbound (leaving our network) "
            f"to external address {alert.dst_ip} on {alert.protocol}/{alert.port}."
        )
    if alert.kind == REPEATED_UPLOAD:
        return (
            f"Host {alert.host} sent repeated outbound transfers totaling {size_mib:.1f} MiB "
            f"to {alert.dst_ip} on {alert.protocol}/{alert.port}."
        )
    if alert.kind == PORT_ACTIVITY:
        return (
            f"Host {alert.host} ran a slow or multi-port scan (probing many network doors) "
            f"against {alert.dst_ip}: {alert.reason}."
        )
    if alert.kind == UNUSUAL_PORT:
        return (
            f"Host {alert.host} repeatedly connected to uncommon port {alert.protocol}/{alert.port} "
            f"on {alert.dst_ip} ({alert.reason})."
        )
    return f"{alert.host} -> {alert.dst_ip}: {alert.reason}"


def _sort_top_alerts(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sev_order = {"High": 0, "Medium": 1, "Low": 2}
    use_priority = any(e.get("has_explicit_priority") for e in entries)
    if use_priority:
        return sorted(
            entries,
            key=lambda e: (-int(e["priority_score"]), sev_order.get(e["severity"], 3), -int(e["volume_bytes"]), e["start_str"]),
        )
    return sorted(
        entries,
        key=lambda e: (sev_order.get(e["severity"], 3), -int(e["volume_bytes"]), e["start_str"]),
    )


def _compute_routine_items(
    export: Export,
    diagnostics: ScanDiagnostics | None,
    config: DetectionConfig,
    network: Any,
) -> list[str]:
    """Build plain-English routine backup/verified descriptions with counts and targets."""
    if diagnostics is not None and diagnostics.backup_details:
        return [f"Scheduled backup matched policy: {_sanitize_text(d)}" for d in diagnostics.backup_details]

    matched_lines: list[str] = []
    for flow in export.flows:
        if internal(flow.src, network) and not internal(flow.dst, network):
            bname = matches_backup_exception(flow, config)
            if bname:
                matched_lines.append(
                    f"Scheduled backup '{bname}' verified as routine: {flow.src} -> {flow.dst} "
                    f"sent {flow.size / MIB:.1f} MiB at {flow.time:%Y-%m-%d %H:%M:%S} UTC on CSV line {flow.line}."
                )
    return matched_lines


def _detect_recurring_and_repeats(
    alerts: list[dict[str, Any]],
    historical: dict[str, Any] | None,
) -> dict[str, Any]:
    """Identify hosts appearing on 2+ distinct UTC dates across alerts or historical records."""
    days_by_host: dict[str, set[str]] = defaultdict(set)
    kinds_by_host: dict[str, set[str]] = defaultdict(set)
    for a in alerts:
        d_part = str(a.get("start_str") or "")[:10]
        if len(d_part) == 10:
            days_by_host[a["host"]].add(d_part)
            kinds_by_host[a["host"]].add(a["kind"])

    repeat_offenders = [
        {"host": h, "days": len(ds), "dates": sorted(ds), "kinds": sorted(kinds_by_host[h])}
        for h, ds in sorted(days_by_host.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(ds) >= 2
    ]

    hist_repeat_ips: list[dict[str, Any]] = []
    if historical and historical.get("top_suspicious_ips"):
        for row in historical["top_suspicious_ips"][:5]:
            if int(row.get("alert_count") or 0) >= 2:
                hist_repeat_ips.append(
                    {
                        "host": str(row["src_ip"]),
                        "alert_count": int(row["alert_count"]),
                        "high_count": int(row.get("high_count") or 0),
                    }
                )

    return {
        "repeat_offenders": repeat_offenders,
        "historical_repeats": hist_repeat_ips,
    }


def _facts_from_period_summary(
    period_summary: dict[str, Any],
    source_file: str,
    period_label: str,
    hourly_info: dict[str, Any] | None,
    historical: dict[str, Any] | None,
) -> dict[str, Any]:
    """Construct Executive Summary facts directly from a period_views summary dictionary."""
    by_sev = period_summary.get("by_severity", {"High": 0, "Medium": 0, "Low": 0})
    by_kind = period_summary.get("by_kind", {k: 0 for k in KINDS})
    by_status = period_summary.get("by_status", {})
    dq = period_summary.get("data_quality", {})
    raw_alerts = period_summary.get("alerts", [])
    norm_alerts = [_normalize_alert_entry(a) for a in raw_alerts]
    sorted_alerts = _sort_top_alerts(norm_alerts)

    total_b = int(period_summary.get("total_bytes") or 0)
    out_b = int(period_summary.get("outbound_bytes") or 0)
    in_b = int(period_summary.get("inbound_bytes") or 0)
    int_b = int(period_summary.get("internal_bytes") or 0)

    busiest_hour = None
    if hourly_info and hourly_info.get("hourly_available"):
        hrs = hourly_info.get("hours", [])
        nonzero = [h for h in hrs if h.get("flows", 0) > 0]
        if nonzero:
            top_h = max(nonzero, key=lambda h: (h["bytes"], h["flows"]))
            hr = int(top_h["hour"])
            next_hr = (hr + 1) % 24
            busiest_hour = {
                "hour": hr,
                "label": f"{hr:02d}:00-{next_hr:02d}:00 UTC",
                "flows": int(top_h["flows"]),
                "bytes": int(top_h["bytes"]),
                "mib": round(int(top_h["bytes"]) / MIB, 2),
            }
    elif period_summary.get("busiest_day"):
        bd = period_summary["busiest_day"]
        busiest_hour = {
            "hour": 0,
            "label": f"{bd['date_str']} (busiest day)",
            "flows": int(bd["flows"]),
            "bytes": int(bd["total_bytes"]),
            "mib": round(int(bd["total_bytes"]) / MIB, 2),
        }

    high_cnt = int(by_sev.get("High", 0))
    med_cnt = int(by_sev.get("Medium", 0))
    status_level = "Urgent" if high_cnt > 0 else ("Needs attention" if med_cnt > 0 else "Normal")
    open_cnt = int(by_status.get("Open", 0) + by_status.get("Investigating", 0))
    if open_cnt == 0 and norm_alerts and not any(a.get("status") in ("Resolved", "False Positive") for a in norm_alerts):
        open_cnt = len(norm_alerts)

    top_svcs = [
        {
            "service": s["service"],
            "flows": int(s["flows"]),
            "bytes": int(s["bytes"]),
            "mib": round(int(s["bytes"]) / MIB, 2),
            "share_pct": float(s["share_pct"]),
            "color": s.get("color", CB_NEUTRAL),
        }
        for s in period_summary.get("top_services", [])
    ]

    days_cnt = int(period_summary.get("days_with_data") or (1 if period_summary.get("has_data") else 0))
    start_d = period_summary.get("start_date") or period_summary.get("date")
    end_d = period_summary.get("end_date") or period_summary.get("date")
    date_range = (
        f"{start_d:%Y-%m-%d} UTC" if start_d == end_d and start_d is not None
        else f"{start_d:%Y-%m-%d} to {end_d:%Y-%m-%d} UTC" if start_d is not None and end_d is not None
        else "No flow timestamps"
    )
    repeats = _detect_recurring_and_repeats(norm_alerts, historical)
    routine_items = [str(x) for x in period_summary.get("routine_verified", [])]

    return {
        "source_file": source_file,
        "period_spec": period_label,
        "period_label": period_label,
        "period_covered": date_range,
        "date_range": date_range,
        "span_days": float(period_summary.get("total_days") or days_cnt),
        "days_with_data": days_cnt,
        "is_partial": bool(period_summary.get("is_partial", False)),
        "partial_note": str(period_summary.get("partial_note") or ""),
        "flows": int(period_summary.get("flows") or 0),
        "devices": int(period_summary.get("unique_devices") or 0),
        "sources": len(period_summary.get("top_internal_hosts", [])),
        "total_bytes": total_b,
        "outbound_bytes": out_b,
        "inbound_bytes": in_b,
        "internal_bytes": int_b,
        "total_mib": round(total_b / MIB, 2),
        "outbound_mib": round(out_b / MIB, 2),
        "inbound_mib": round(in_b / MIB, 2),
        "internal_mib": round(int_b / MIB, 2),
        "busiest_hour": busiest_hour,
        "top_services": top_svcs[:3],
        "service_slices": top_svcs,
        "quietest_service": top_svcs[-1] if len(top_svcs) > 1 else None,
        "all_services_count": len(top_svcs),
        "alert_count": len(norm_alerts),
        "open_alerts_count": open_cnt,
        "severity_counts": {"High": high_cnt, "Medium": med_cnt, "Low": int(by_sev.get("Low", 0))},
        "kind_counts": {k: int(by_kind.get(k, 0)) for k in KINDS},
        "top_alerts": sorted_alerts[:3],
        "all_alerts": sorted_alerts,
        "routine_items": routine_items,
        "repeat_offenders": repeats["repeat_offenders"],
        "historical_repeats": repeats["historical_repeats"],
        "data_quality": {
            "total_records": int(dq.get("total_records") or 0),
            "valid_records": int(dq.get("valid_records") or 0),
            "invalid_records": int(dq.get("invalid_records") or 0),
            "duplicate_records": int(dq.get("duplicate_records") or 0),
            "skipped_records": int(dq.get("invalid_records") or 0) + int(dq.get("duplicate_records") or 0),
            "has_valid_flows": int(period_summary.get("flows") or 0) > 0,
        },
        "status_level": status_level,
        "status_color_label": STATUS_BADGE_STYLE[status_level][1],
        "top_internal_hosts": list(period_summary.get("top_internal_hosts", [])),
        "top_external_destinations": list(period_summary.get("top_external_destinations", [])),
        "daily_series": list(period_summary.get("daily_series", [])),
        "hourly_buckets": list((hourly_info or {}).get("hours", [])),
    }


def build_summary_facts(
    export: Export,
    diagnostics_or_alerts: ScanDiagnostics | list[Alert] | None,
    db_alerts: list[dict[str, Any]] | None = None,
    historical: dict[str, Any] | None = None,
    period: str | None = None,
    *,
    config: DetectionConfig | None = None,
    period_summary: dict[str, Any] | None = None,
    hourly_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Build normalized factual inputs for the Executive Summary report and charts.

    Accepts either ScanDiagnostics or a raw list[Alert] so callers in tests, CLI,
    and Streamlit work uniformly.
    """
    cfg = config or DetectionConfig()
    if isinstance(diagnostics_or_alerts, ScanDiagnostics):
        diagnostics: ScanDiagnostics | None = diagnostics_or_alerts
        raw_alerts: list[Alert] = list(diagnostics_or_alerts.alerts)
    else:
        diagnostics = None
        raw_alerts = list(diagnostics_or_alerts or [])

    sliced_export, sliced_alerts, period_label = filter_export_by_period(
        export, raw_alerts, period=period
    )

    if period_summary is not None and not sliced_export.flows and period_summary.get("has_data"):
        return _facts_from_period_summary(period_summary, export.label, period_label, hourly_info, historical)

    network = ip_network(cfg.internal_cidr, strict=False)
    flows = sliced_export.flows

    total_b = sum(f.size for f in flows)
    out_b = sum(f.size for f in flows if internal(f.src, network) and not internal(f.dst, network))
    in_b = sum(f.size for f in flows if not internal(f.src, network) and internal(f.dst, network))
    int_b = sum(f.size for f in flows if internal(f.src, network) and internal(f.dst, network))

    hour_flows: Counter[int] = Counter()
    hour_bytes: Counter[int] = Counter()
    distinct_dates: set[date] = set()
    for f in flows:
        hour_flows[f.time.hour] += 1
        hour_bytes[f.time.hour] += f.size
        distinct_dates.add(f.time.date())

    busiest_hour = None
    if hour_flows:
        bh = max(hour_flows.keys(), key=lambda h: (hour_bytes[h], hour_flows[h], -h))
        next_hr = (bh + 1) % 24
        busiest_hour = {
            "hour": bh,
            "label": f"{bh:02d}:00-{next_hr:02d}:00 UTC",
            "flows": int(hour_flows[bh]),
            "bytes": int(hour_bytes[bh]),
            "mib": round(hour_bytes[bh] / MIB, 2),
        }

    svc_df = traffic_by_service(sliced_export, internal_cidr=cfg.internal_cidr)
    svc_slices = donut_service_slices(svc_df, top_n=6)
    top_svcs: list[dict[str, Any]] = []
    if not svc_df.empty:
        for _, row in svc_df.head(3).iterrows():
            top_svcs.append(
                {
                    "service": str(row["service"]),
                    "flows": int(row["flows"]),
                    "bytes": int(row["bytes"]),
                    "mib": round(int(row["bytes"]) / MIB, 2),
                    "share_pct": float(row["share_pct"]),
                    "color": str(row["color"]),
                }
            )
    quietest_svc = None
    if len(svc_df) > 1:
        non_zero = svc_df[svc_df["flows"] > 0]
        if not non_zero.empty:
            qrow = non_zero.sort_values(["bytes", "flows"], ascending=[True, True]).iloc[0]
            quietest_svc = {
                "service": str(qrow["service"]),
                "flows": int(qrow["flows"]),
                "bytes": int(qrow["bytes"]),
                "mib": round(int(qrow["bytes"]) / MIB, 2),
                "share_pct": float(qrow["share_pct"]),
            }

    priority_lookup: dict[tuple[str, str, str], int] = {}
    db_status_by_key: dict[tuple[str, str, str], str] = {}
    for row in db_alerts or []:
        key = (
            str(row.get("alert_category") or ""),
            str(row.get("src_ip") or ""),
            str(row.get("timestamp") or ""),
        )
        if row.get("intel_risk_score"):
            priority_lookup[key] = int(row["intel_risk_score"])
        db_status_by_key[key] = str(row.get("status") or "Open")

    norm_alerts = [_normalize_alert_entry(a, priority_lookup=priority_lookup) for a in sliced_alerts]
    for entry in norm_alerts:
        k = (entry["kind"], entry["host"], entry["start_str"])
        if k in db_status_by_key:
            entry["status"] = db_status_by_key[k]

    sorted_alerts = _sort_top_alerts(norm_alerts)
    sev_counts = Counter(a["severity"] for a in norm_alerts)
    high_cnt = int(sev_counts.get("High", 0))
    med_cnt = int(sev_counts.get("Medium", 0))
    low_cnt = int(sev_counts.get("Low", 0))

    kind_map = alert_kind_counts(sliced_alerts)
    for a in norm_alerts:
        kind_map.setdefault(a["kind"], 0)

    open_cnt = sum(1 for a in norm_alerts if a["status"] in ("Open", "Investigating"))
    status_level = "Urgent" if high_cnt > 0 else ("Needs attention" if med_cnt > 0 else "Normal")

    if flows:
        span_days = max(1.0, (flows[-1].time - flows[0].time).total_seconds() / 86400.0)
        d0, d1 = flows[0].time.date(), flows[-1].time.date()
        date_range = f"{d0:%Y-%m-%d} UTC" if d0 == d1 else f"{d0:%Y-%m-%d} to {d1:%Y-%m-%d} UTC"
        period_covered = sliced_export.period
    else:
        span_days = 0.0
        date_range = period_label if period and period != "all" else "No flow timestamps"
        period_covered = "No valid timestamps"

    diag_for_period = diagnostics if (not period or period == "all") else None
    routine_items = _compute_routine_items(sliced_export, diag_for_period, cfg, network)
    repeats = _detect_recurring_and_repeats(norm_alerts, historical)
    talkers = top_talkers(sliced_export, n=5, alerts=sliced_alerts, config=cfg, internal_cidr=cfg.internal_cidr)

    return {
        "source_file": sliced_export.label,
        "period_spec": (period or "all"),
        "period_label": period_label,
        "period_covered": period_covered,
        "date_range": date_range,
        "span_days": round(span_days, 2),
        "days_with_data": len(distinct_dates),
        "is_partial": False,
        "partial_note": "",
        "flows": len(flows),
        "devices": sliced_export.devices,
        "sources": sliced_export.sources,
        "total_bytes": total_b,
        "outbound_bytes": out_b,
        "inbound_bytes": in_b,
        "internal_bytes": int_b,
        "total_mib": round(total_b / MIB, 2),
        "outbound_mib": round(out_b / MIB, 2),
        "inbound_mib": round(in_b / MIB, 2),
        "internal_mib": round(int_b / MIB, 2),
        "busiest_hour": busiest_hour,
        "top_services": top_svcs,
        "service_slices": svc_slices,
        "quietest_service": quietest_svc,
        "all_services_count": len(svc_df),
        "alert_count": len(norm_alerts),
        "open_alerts_count": open_cnt,
        "severity_counts": {"High": high_cnt, "Medium": med_cnt, "Low": low_cnt},
        "kind_counts": kind_map,
        "top_alerts": sorted_alerts[:3],
        "all_alerts": sorted_alerts,
        "routine_items": routine_items,
        "repeat_offenders": repeats["repeat_offenders"],
        "historical_repeats": repeats["historical_repeats"],
        "data_quality": {
            "total_records": sliced_export.records,
            "valid_records": len(flows),
            "invalid_records": sliced_export.invalid_count,
            "duplicate_records": sliced_export.duplicate_count,
            "skipped_records": sliced_export.skipped_count,
            "has_valid_flows": len(flows) > 0,
        },
        "status_level": status_level,
        "status_color_label": STATUS_BADGE_STYLE[status_level][1],
        "top_internal_hosts": talkers["internal_hosts"],
        "top_external_destinations": talkers["external_destinations"],
        "daily_series": [],
        "hourly_buckets": [],
    }


def write_structured_summary(
    facts: dict[str, Any],
    *,
    enable_ai: bool = False,
) -> dict[str, list[str]]:
    """
    Build all 6 plain-English sections from facts at ~Grade-9 reading level.

    Optionally polishes text only if enable_ai=True AND an API key is configured.
    """
    dq = facts["data_quality"]
    sevs = facts["severity_counts"]
    status = facts["status_level"]
    badge_word = facts["status_color_label"]
    flows_cnt = int(facts["flows"])
    total_alerts = int(facts["alert_count"])

    # (1) Overall status: one sentence with colour label
    if flows_cnt == 0:
        if dq["invalid_records"] > 0:
            overall = (
                f"Overall status: {status} ({badge_word}) - No valid traffic flows could be checked because "
                f"all {dq['invalid_records']:,} rows in this file failed data validation."
            )
        else:
            overall = (
                f"Overall status: {status} ({badge_word}) - This period contains 0 valid network flows "
                f"and {total_alerts:,} alerts."
            )
    elif status == "Urgent":
        overall = (
            f"Overall status: {status} ({badge_word}) - {sevs['High']:,} High-severity alert(s) "
            f"out of {total_alerts:,} total alerts need prompt review by an analyst."
        )
    elif status == "Needs attention":
        overall = (
            f"Overall status: {status} ({badge_word}) - No High-severity alerts fired, but "
            f"{sevs['Medium']:,} Medium-severity alert(s) should be checked during normal review."
        )
    else:
        overall = (
            f"Overall status: {status} ({badge_word}) - Network activity across {flows_cnt:,} valid flows "
            f"stayed within expected rules with {total_alerts:,} High or Medium alerts."
        )

    # (2) What happened: 3-5 bullets with real numbers
    what_happened: list[str] = []
    if flows_cnt == 0:
        what_happened.append(
            f"The file recorded {dq['total_records']:,} total rows: {dq['valid_records']:,} valid, "
            f"{dq['invalid_records']:,} invalid (malformed or missing fields), and {dq['duplicate_records']:,} duplicates."
        )
        what_happened.append("No valid traffic volume or service breakdown was available for this selection.")
        what_happened.append(f"Alert checks found {total_alerts:,} security alerts.")
    else:
        span_note = f" across {facts['days_with_data']} day(s)" if facts["days_with_data"] > 1 else " on 1 UTC day"
        what_happened.append(
            f"Traffic summary{span_note}: {flows_cnt:,} valid network flows (connections between two addresses) "
            f"involved {facts['devices']:,} unique devices, moving {_fmt_mib(facts['total_bytes'])} in total."
        )
        what_happened.append(
            f"Direction split: {_fmt_mib(facts['outbound_bytes'])} moved outbound (leaving our network), "
            f"{_fmt_mib(facts['inbound_bytes'])} moved inbound (entering), and {_fmt_mib(facts['internal_bytes'])} stayed internal."
        )
        bh = facts.get("busiest_hour")
        if bh:
            what_happened.append(
                f"Peak window and main services: Busiest activity was {bh['label']} "
                f"({bh['flows']:,} flows, {_fmt_mib(bh['bytes'])}). "
                + (
                    "Top services (guessed from network port numbers): "
                    + ", ".join(f"{s['service']} ({s['share_pct']:.1f}%)" for s in facts["top_services"])
                    + "."
                    if facts["top_services"]
                    else "No service mix details were available."
                )
            )
        if total_alerts == 0:
            what_happened.append("Security checks raised 0 alerts during this period.")
        else:
            what_happened.append(
                f"Security checks raised {total_alerts:,} alert(s): {sevs['High']:,} High, "
                f"{sevs['Medium']:,} Medium, and {sevs['Low']:,} Low severity ({facts['open_alerts_count']:,} open)."
            )
        if facts.get("repeat_offenders"):
            rep = facts["repeat_offenders"][0]
            what_happened.append(
                f"Multi-day repeat pattern: host {rep['host']} triggered alerts on {rep['days']} separate days "
                f"({', '.join(rep['dates'][:4])})."
            )

    # (3) What needs attention first: top 3 alerts with one-line reason and CSV evidence lines
    attention_first: list[str] = []
    top_alerts = facts.get("top_alerts") or []
    if not top_alerts:
        attention_first.append("No alerts require immediate investigation right now.")
    else:
        for idx, al in enumerate(top_alerts, start=1):
            line_desc = al["plain_reason"] if "plain_reason" in al else al["reason"]
            attention_first.append(
                f"{idx}. [{al['severity']}] {al['kind']} at {al['time_str']} ({al['host']} -> {al['dst_ip']}): "
                f"{line_desc} Evidence: {al['evidence_str']}."
            )

    # (4) What looks routine and why
    looks_routine: list[str] = []
    routine = facts.get("routine_items") or []
    if routine:
        looks_routine.append(
            f"{len(routine):,} scheduled backup transfer(s) matched expected office rules and did not raise an alarm:"
        )
        for item in routine[:3]:
            looks_routine.append(item)
        if len(routine) > 3:
            looks_routine.append(f"...and {len(routine) - 3} more matching backup flow(s) on the same schedule.")
    elif flows_cnt == 0:
        looks_routine.append("No scheduled backups could be checked because there were 0 valid flows.")
    else:
        looks_routine.append("No flows matched a scheduled backup rule during this period.")

    # (5) What we recommend next: 3 clear actions
    recommend_next: list[str] = []
    if top_alerts:
        kinds_present = {a["kind"] for a in top_alerts}
        for a in top_alerts:
            if a["kind"] in (LARGE_UPLOAD, REPEATED_UPLOAD) and len(recommend_next) < 3:
                recommend_next.append(
                    f"Contact the owner of internal host {a['host']} to confirm whether sending "
                    f"{a['volume_mib']:.1f} MiB to {a['dst_ip']} was planned work."
                )
            elif a["kind"] == PORT_ACTIVITY and len(recommend_next) < 3:
                recommend_next.append(
                    f"Inspect host {a['host']} ({a['evidence_str']}) to verify whether its multi-port probe "
                    f"against {a['dst_ip']} was an approved IT scan or unauthorized activity."
                )
            elif a["kind"] == UNUSUAL_PORT and len(recommend_next) < 3:
                recommend_next.append(
                    f"Check the software running on {a['host']} to explain repeated connections to "
                    f"{a['dst_ip']} on {a['protocol']}/{a['port']}."
                )
        if len(recommend_next) < 3 and kinds_present:
            recommend_next.append(
                "Record findings and status updates (Investigating, Resolved, or False Positive) in the Alerts queue."
            )
    if dq["invalid_records"] > 0 and len(recommend_next) < 3:
        recommend_next.append(
            f"Check the firewall exporter settings because {dq['invalid_records']:,} row(s) had missing or unreadable fields."
        )
    while len(recommend_next) < 3:
        defaults = [
            "Keep monitoring scheduled backups so expected jobs continue arriving within their normal size and time window.",
            "Compare this period against the previous day or week on the Calendar page to spot new traffic spikes early.",
            "Archive or share this summary with team leads after updating any open alert notes.",
        ]
        candidate = defaults[len(recommend_next)]
        if candidate not in recommend_next:
            recommend_next.append(candidate)

    # (6) About this data: one honest line
    about_data = [
        f"Data note: Analyzed simulated or exported firewall metadata in UTC (Coordinated Universal Time) from "
        f"'{facts['source_file']}' covering {facts['date_range']}. "
        f"Rows checked: {dq['total_records']:,} total ({dq['valid_records']:,} valid, "
        f"{dq['invalid_records']:,} invalid, {dq['duplicate_records']:,} duplicates); no message contents or passwords are stored."
    ]
    if facts.get("is_partial") and facts.get("partial_note"):
        about_data.append(f"Coverage note: {facts['partial_note']} (comparisons reflect available days only).")

    sections = {
        "overall_status": [_sanitize_text(overall)],
        "what_happened": [_sanitize_text(x) for x in what_happened[:5]],
        "attention_first": [_sanitize_text(x) for x in attention_first],
        "looks_routine": [_sanitize_text(x) for x in looks_routine],
        "recommend_next": [_sanitize_text(x) for x in recommend_next[:3]],
        "about_data": [_sanitize_text(x) for x in about_data],
    }
    return _polish_sections_with_ai(sections, enable_ai=enable_ai)


def write_plain_summary(facts: dict[str, Any], *, enable_ai: bool = False) -> list[str]:
    """Return all 6 plain-English executive summary sections as a flat list of strings."""
    sec = write_structured_summary(facts, enable_ai=enable_ai)
    out: list[str] = []
    out.extend(sec["overall_status"])
    out.append("What happened:")
    out.extend(f"- {item}" for item in sec["what_happened"])
    out.append("What needs attention first:")
    out.extend(f"- {item}" for item in sec["attention_first"])
    out.append("What looks routine and why:")
    out.extend(f"- {item}" for item in sec["looks_routine"])
    out.append("What we recommend next:")
    out.extend(f"- {item}" for item in sec["recommend_next"])
    out.extend(sec["about_data"])
    return [_sanitize_text(line) for line in out]


# ---------------------------------------------------------------------------
# Matplotlib Charts (Agg backend -> 200 DPI PNG in BytesIO, zero chart junk)
# ---------------------------------------------------------------------------


def _style_clean_ax(ax: Any) -> None:
    ax.set_facecolor("#FFFFFF")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#CBD5E1")
    ax.spines["bottom"].set_color("#CBD5E1")
    ax.tick_params(colors=CB_SLATE, labelsize=9)
    ax.grid(True, axis="y", linestyle="--", linewidth=0.6, color=CB_GRID, alpha=0.85)
    ax.set_axisbelow(True)


def _fig_to_png_bytes(fig: Any) -> io.BytesIO:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=200, bbox_inches="tight", pad_inches=0.22, facecolor="#FFFFFF")
    buf.seek(0)
    return buf


def _placeholder_chart_png(title: str, message: str, figsize: tuple[float, float] = (8.2, 3.6)) -> io.BytesIO:
    fig, ax = plt.subplots(figsize=figsize, facecolor="#FFFFFF")
    try:
        ax.set_facecolor("#F8FAFC")
        for s in ax.spines.values():
            s.set_color("#E2E8F0")
        ax.set_xticks([])
        ax.set_yticks([])
        ax.set_title(title, fontsize=12, fontweight="bold", color=CB_NAVY, pad=10, loc="left")
        ax.text(
            0.5,
            0.5,
            message,
            ha="center",
            va="center",
            fontsize=11,
            color=CB_MUTED,
            transform=ax.transAxes,
        )
        return _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)


def render_chart_traffic_trend(
    export: Export,
    alerts: list[Alert],
    facts: dict[str, Any],
    *,
    internal_cidr: str = str(CAMPUS),
) -> tuple[io.BytesIO, str]:
    """Chart 1: Traffic volume over time (outbound/inbound/internal) with moving average & alert markers."""
    title = "Traffic Over Time (UTC)"
    if not facts["data_quality"]["has_valid_flows"]:
        buf = _placeholder_chart_png(title, "No data for this period")
        return buf, "How to read this: Traffic rises and falls across hours or days; colored dots mark alerts."

    if export.flows:
        trend = traffic_trend(export, alerts, granularity="auto", internal_cidr=internal_cidr)
        sdf = trend["series"]
        gran = trend["granularity"]
        ma_win = trend["ma_window"]
        markers = trend["alert_markers"]
        x_vals = list(sdf["bucket"])
        out_mib = [v / MIB for v in sdf["outbound_bytes"]]
        in_mib = [v / MIB for v in sdf["inbound_bytes"]]
        int_mib = [v / MIB for v in sdf["internal_bytes"]]
        ma_mib = [v / MIB for v in sdf["moving_avg_bytes"]]
        tot_mib = [v / MIB for v in sdf["total_bytes"]]
    elif facts.get("daily_series"):
        ds = facts["daily_series"]
        gran = "daily"
        ma_win = 7
        x_vals = [datetime.strptime(r["date_str"], "%Y-%m-%d") for r in ds]
        out_mib = [r["outbound_bytes"] / MIB for r in ds]
        in_mib = [r["inbound_bytes"] / MIB for r in ds]
        int_mib = [r["internal_bytes"] / MIB for r in ds]
        tot_mib = [r["total_bytes"] / MIB for r in ds]
        ma_mib = [r.get("moving_avg_bytes", r["total_bytes"]) / MIB for r in ds]
        markers = []
        for al in facts.get("all_alerts", []):
            try:
                dt = datetime.strptime(al["start_str"][:10], "%Y-%m-%d")
                idx = min(range(len(x_vals)), key=lambda i: abs((x_vals[i] - dt).total_seconds()))
                markers.append({"bucket": x_vals[idx], "y_bytes": tot_mib[idx] * MIB, "severity": al["severity"]})
            except ValueError:
                continue
    elif facts.get("hourly_buckets"):
        hb = facts["hourly_buckets"]
        gran = "hourly"
        ma_win = 24
        base_d = facts["date_range"][:10]
        x_vals = [datetime.strptime(f"{base_d} {h['hour']:02d}:00", "%Y-%m-%d %H:%M") for h in hb]
        out_mib = [h["outbound_bytes"] / MIB for h in hb]
        in_mib = [h["inbound_bytes"] / MIB for h in hb]
        int_mib = [h["internal_bytes"] / MIB for h in hb]
        tot_mib = [h["bytes"] / MIB for h in hb]
        ma_mib = tot_mib
        markers = []
    else:
        buf = _placeholder_chart_png(title, "No data for this period")
        return buf, "How to read this: Traffic over time could not be charted for this selection."

    if not x_vals:
        buf = _placeholder_chart_png(title, "No data for this period")
        return buf, "How to read this: No timestamp buckets available."

    unit_label = "MiB"
    scale = 1.0
    peak_mib = max(tot_mib) if tot_mib else 0.0
    if peak_mib >= 2048.0:
        unit_label = "GiB"
        scale = 1.0 / 1024.0
        out_mib = [v * scale for v in out_mib]
        in_mib = [v * scale for v in in_mib]
        int_mib = [v * scale for v in int_mib]
        ma_mib = [v * scale for v in ma_mib]
        tot_mib = [v * scale for v in tot_mib]

    fig, ax = plt.subplots(figsize=(8.6, 3.85), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        ax.plot(x_vals, in_mib, color=CB_INBOUND, linewidth=2.0, label="Inbound (entering)")
        ax.fill_between(x_vals, in_mib, color=CB_INBOUND, alpha=0.10)
        ax.plot(x_vals, out_mib, color=CB_OUTBOUND, linewidth=2.1, label="Outbound (leaving)")
        ax.fill_between(x_vals, out_mib, color=CB_OUTBOUND, alpha=0.12)
        ax.plot(x_vals, int_mib, color=CB_INTERNAL, linewidth=1.6, linestyle="-.", label="Internal")
        ax.plot(x_vals, ma_mib, color=CB_MA, linewidth=1.6, linestyle="--", label=f"Total Moving Avg ({ma_win})")

        for sev, col, sym in (("High", CB_HIGH, "o"), ("Medium", CB_MEDIUM, "^"), ("Low", CB_LOW, "s")):
            sub = [m for m in markers if m["severity"] == sev]
            if sub:
                ax.scatter(
                    [m["bucket"] for m in sub],
                    [(m["y_bytes"] / MIB) * scale for m in sub],
                    color=col,
                    marker=sym,
                    s=55,
                    zorder=5,
                    edgecolors="#FFFFFF",
                    linewidths=0.9,
                    label=f"{sev} Alert",
                )

        max_series = max(
            [max(out_mib or [0.0]), max(in_mib or [0.0]), max(int_mib or [0.0]), max(ma_mib or [0.0])]
        )
        ax.set_ylim(0, max(1.0, max_series * 1.22))

        if tot_mib:
            peak_idx = max(range(len(tot_mib)), key=lambda i: tot_mib[i])
            peak_y = max(out_mib[peak_idx], in_mib[peak_idx], int_mib[peak_idx])
            ax.annotate(
                f"Peak: {tot_mib[peak_idx]:.1f} {unit_label}",
                xy=(x_vals[peak_idx], peak_y),
                xytext=(0, 10),
                textcoords="offset points",
                ha="center",
                fontsize=8.5,
                fontweight="bold",
                color=CB_NAVY,
                bbox=dict(boxstyle="round,pad=0.25", fc="#F8FAFC", ec="#CBD5E1"),
            )

        if gran == "hourly":
            ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
            ax.set_xlabel("Time of Day (UTC hours)", fontsize=10, color=CB_SLATE, labelpad=6)
        else:
            ax.xaxis.set_major_formatter(mdates.DateFormatter("%m-%d"))
            ax.set_xlabel("Date (UTC)", fontsize=10, color=CB_SLATE, labelpad=6)
        fig.autofmt_xdate(rotation=25, ha="right")

        ax.set_ylabel(f"Traffic Volume ({unit_label})", fontsize=10, color=CB_SLATE, labelpad=6)
        ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda x, _: f"{x:,.0f}"))
        ax.legend(loc="lower left", bbox_to_anchor=(0, 1.01), frameon=False, ncol=3, fontsize=8.3)
        ax.set_title(
            f"Traffic Trend by Direction ({gran.capitalize()} Buckets, {unit_label})",
            fontsize=11.5,
            fontweight="bold",
            color=CB_NAVY,
            loc="left",
            pad=42,
        )
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    bh = facts.get("busiest_hour")
    peak_note = f" Traffic peaked at {bh['label']} ({_fmt_mib(bh['bytes'])})." if bh else ""
    caption = (
        f"How to read this: Solid lines show {gran} inbound, outbound, and internal volume in {unit_label}; "
        f"the dashed line smooths overall load and dots mark security alerts.{peak_note}"
    )
    return buf, _sanitize_text(caption)


def render_chart_service_share(
    export: Export,
    facts: dict[str, Any],
    *,
    internal_cidr: str = str(CAMPUS),
) -> tuple[io.BytesIO, str]:
    """Chart 2: Donut chart of traffic share by service inferred from destination port."""
    title = "Traffic Share by Service (inferred from destination port)"
    slices = facts.get("service_slices") or []
    if not slices and export.flows:
        svc_df = traffic_by_service(export, internal_cidr=internal_cidr)
        slices = donut_service_slices(svc_df, top_n=6)

    if not slices or int(facts["total_bytes"]) <= 0:
        buf = _placeholder_chart_png(title, "No data for this period")
        return buf, "How to read this: Services show what kinds of traffic (such as Web or Mail) used the network."

    fig, ax = plt.subplots(figsize=(8.6, 3.85), facecolor="#FFFFFF")
    try:
        values = [max(1, int(s["bytes"])) for s in slices]
        colors = [service_color(str(s["service"])) for s in slices]
        wedges, _ = ax.pie(
            values,
            colors=colors,
            startangle=90,
            counterclock=False,
            wedgeprops=dict(width=0.40, edgecolor="#FFFFFF", linewidth=2),
        )
        total_label = format_bytes_auto(facts["total_bytes"])
        ax.text(0, 0.08, "Total", ha="center", va="center", fontsize=9.5, color=CB_MUTED)
        ax.text(0, -0.10, total_label, ha="center", va="center", fontsize=11.5, fontweight="bold", color=CB_NAVY)

        legend_labels = [
            f"{s['service']}: {format_bytes_auto(s['bytes'])} ({s['share_pct']:.1f}%)"
            for s in slices
        ]
        ax.legend(
            wedges,
            legend_labels,
            title="Service (port-inferred)",
            title_fontsize=9.5,
            loc="center left",
            bbox_to_anchor=(0.95, 0.5),
            frameon=False,
            fontsize=8.8,
        )
        ax.set_title(title, fontsize=11.5, fontweight="bold", color=CB_NAVY, loc="left", pad=10)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    top_svc = slices[0]
    low_svc = slices[-1]
    caption = (
        f"How to read this: Each slice shows share of total bytes guessed from port numbers. "
        f"{top_svc['service']} carried the most ({top_svc['share_pct']:.1f}%), while "
        f"{low_svc['service']} carried the least shown ({low_svc['share_pct']:.1f}%)."
    )
    return buf, _sanitize_text(caption)


def render_chart_alerts_summary(facts: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Chart 3: Horizontal stacked bars of alert counts by category and severity."""
    title = "Security Alerts by Type and Severity"
    all_alerts = facts.get("all_alerts") or []
    if not all_alerts:
        buf = _placeholder_chart_png(
            title,
            "0 Security Alerts Detected (High: 0 | Medium: 0 | Low: 0)",
            figsize=(8.6, 2.5),
        )
        return buf, "How to read this: This chart counts alerts by category; 0 alerts fired during this period."

    categories = list(KINDS)
    norm_list = [_normalize_alert_entry(a) if ("kind" not in a) else a for a in all_alerts]
    for al in norm_list:
        if al["kind"] not in categories:
            categories.append(al["kind"])
    categories = [c for c in categories if any(a["kind"] == c for a in norm_list) or c in KINDS]

    counts_mat: dict[str, list[int]] = {sev: [] for sev in ("High", "Medium", "Low")}
    totals: list[int] = []
    for cat in categories:
        sub = [a for a in norm_list if a["kind"] == cat]
        for sev in ("High", "Medium", "Low"):
            counts_mat[sev].append(sum(1 for a in sub if a["severity"] == sev))
        totals.append(len(sub))

    fig, ax = plt.subplots(figsize=(8.6, 2.75), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        ax.grid(True, axis="x", linestyle="--", linewidth=0.6, color=CB_GRID)
        ax.grid(False, axis="y")
        y_pos = list(range(len(categories)))
        left_vals = [0] * len(categories)
        for sev, col in (("High", CB_HIGH), ("Medium", CB_MEDIUM), ("Low", CB_LOW)):
            vals = counts_mat[sev]
            if sum(vals) > 0:
                ax.barh(y_pos, vals, left=left_vals, color=col, height=0.55, label=sev)
                left_vals = [l + v for l, v in zip(left_vals, vals)]

        max_tot = max(totals) if totals else 1
        ax.set_xlim(0, max(2, max_tot * 1.25))
        for y, tot in zip(y_pos, totals):
            ax.text(tot + max(0.08, max_tot * 0.03), y, f"{tot:,}", va="center", fontsize=9.5, fontweight="bold", color=CB_NAVY)

        ax.set_yticks(y_pos)
        ax.set_yticklabels(categories, fontsize=9.5, color=CB_SLATE)
        ax.invert_yaxis()
        ax.set_xlabel("Alert Count (number of detections)", fontsize=9.5, color=CB_SLATE)
        ax.xaxis.set_major_locator(mticker.MaxNLocator(integer=True))
        ax.set_title(title, fontsize=11.5, fontweight="bold", color=CB_NAVY, loc="left", pad=8)
        ax.legend(loc="upper right", frameon=False, ncol=3, fontsize=8.8)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    caption = (
        f"How to read this: Bar lengths count security alerts by category; colors split each bar into "
        f"High ({facts['severity_counts']['High']}), Medium ({facts['severity_counts']['Medium']}), "
        f"and Low ({facts['severity_counts']['Low']}) urgency."
    )
    return buf, _sanitize_text(caption)


def render_chart_top_talkers(facts: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Chart 4: Two horizontal bar panels for Top 5 internal hosts & Top 5 external destinations."""
    int_hosts = (facts.get("top_internal_hosts") or [])[:5]
    ext_dsts = (facts.get("top_external_destinations") or [])[:5]
    if not int_hosts and not ext_dsts:
        buf = _placeholder_chart_png("Top Network Talkers (Traffic by Host)", "No data for this period", figsize=(8.6, 3.0))
        return buf, "How to read this: Bars rank the busiest inside computers and outside addresses."

    alert_hosts = {str(a.get("host") or a.get("src_ip") or "") for a in facts.get("all_alerts", [])}
    alert_dsts = {str(a.get("dst_ip") or "").split(" ")[0] for a in facts.get("all_alerts", []) if a.get("dst_ip")}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.8, 3.15), facecolor="#FFFFFF")
    try:
        def _draw_side(ax: Any, items: list[dict[str, Any]], heading: str, flagged_ips: set[str], base_col: str) -> None:
            _style_clean_ax(ax)
            ax.grid(True, axis="x", linestyle="--", linewidth=0.6, color=CB_GRID)
            ax.grid(False, axis="y")
            if not items:
                ax.text(0.5, 0.5, "No traffic recorded", ha="center", va="center", color=CB_MUTED, transform=ax.transAxes)
                ax.set_title(heading, fontsize=10.5, fontweight="bold", color=CB_NAVY, loc="left")
                return
            labels = []
            vals = []
            colors = []
            for row in items:
                ip = str(row["ip"])
                is_alert = bool(row.get("has_alert")) or (ip in flagged_ips)
                suffix = " [Alert]" if is_alert else (" [Backup]" if row.get("is_backup") else "")
                labels.append(f"{ip}{suffix}")
                lbl_bytes = float(row["bytes"])
                vals.append(lbl_bytes / MIB)
                colors.append(CB_HIGH if is_alert else (CB_OK if row.get("is_backup") else base_col))

            y_pos = list(range(len(labels)))
            ax.barh(y_pos, vals, color=colors, height=0.58)
            max_v = max(vals) if vals else 1.0
            ax.set_xlim(0, max(1.0, max_v * 1.42))
            for y, row, v in zip(y_pos, items, vals):
                raw_b = float(row["bytes"])
                val_txt = format_bytes_auto(raw_b) if raw_b < 0.1 * MIB else f"{v:,.1f} MiB"
                ax.text(v + max(0.03, max_v * 0.03), y, val_txt, va="center", fontsize=8.2, color=CB_NAVY, fontweight="bold")
            ax.set_yticks(y_pos)
            ax.set_yticklabels(labels, fontsize=8.5, color=CB_SLATE)
            ax.invert_yaxis()
            ax.set_xlabel("Volume (MiB)", fontsize=9, color=CB_SLATE)
            ax.set_title(heading, fontsize=10.5, fontweight="bold", color=CB_NAVY, loc="left", pad=8)

        _draw_side(ax1, int_hosts, "Top 5 Internal Hosts (MiB)", alert_hosts, CB_INBOUND)
        _draw_side(ax2, ext_dsts, "Top 5 External Destinations (MiB)", alert_dsts, CB_INTERNAL)
        fig.tight_layout(w_pad=2.2)
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    caption = (
        "How to read this: Bars rank the 5 busiest internal computers (left) and external destinations (right) in MiB; "
        "vermilion [Alert] bars had security alerts, and green [Backup] bars matched approved backup schedules."
    )
    return buf, caption


def render_chart_weekly_heatmap(export: Export, facts: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Optional Chart 5 for 7+ day exports: Weekday x UTC Hour flow density or weekly bars."""
    hm = hour_weekday_heatmap(export)
    if hm.get("mode") == "heatmap" and hm.get("matrix"):
        fig, ax = plt.subplots(figsize=(8.6, 3.0), facecolor="#FFFFFF")
        try:
            im = ax.imshow(hm["matrix"], aspect="auto", cmap="cividis")
            ax.set_yticks(range(7))
            ax.set_yticklabels(hm["weekdays"], fontsize=9, color=CB_SLATE)
            ax.set_xticks(range(0, 24, 3))
            ax.set_xticklabels([f"{h:02d}:00" for h in range(0, 24, 3)], fontsize=8.5, color=CB_SLATE)
            ax.set_xlabel("Hour of Day (UTC)", fontsize=9.5, color=CB_SLATE)
            ax.set_title("Weekly Traffic Rhythm (Weekday x UTC Hour Flows)", fontsize=11.5, fontweight="bold", color=CB_NAVY, loc="left", pad=8)
            cbar = fig.colorbar(im, ax=ax, pad=0.02)
            cbar.set_label("Flows", fontsize=9, color=CB_SLATE)
            fig.tight_layout()
            buf = _fig_to_png_bytes(fig)
        finally:
            plt.close(fig)
        return buf, (
            "How to read this: Brighter yellow squares show weekdays and UTC hours with heavier flow counts; "
            "dark blue squares are quiet off-hours."
        )

    # Weekly bar fallback when daily_series spans >=7 days from period_views without raw flows
    ds = facts.get("daily_series") or []
    fig, ax = plt.subplots(figsize=(8.6, 2.85), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        if not ds:
            return _placeholder_chart_png("Daily Traffic Across Period", "No daily breakdown available"), (
                "How to read this: Daily total volume in MiB across the selected multi-day period."
            )
        labels = [r["date_str"][5:] for r in ds]
        vals = [r["total_bytes"] / MIB for r in ds]
        ax.bar(range(len(labels)), vals, color=CB_INBOUND, width=0.72)
        step = max(1, len(labels) // 10)
        ax.set_xticks(range(0, len(labels), step))
        ax.set_xticklabels([labels[i] for i in range(0, len(labels), step)], fontsize=8.3, color=CB_SLATE)
        ax.set_ylabel("Volume (MiB)", fontsize=9.5, color=CB_SLATE)
        ax.set_xlabel("Date (MM-DD UTC)", fontsize=9.5, color=CB_SLATE)
        ax.set_title("Daily Traffic Pattern Across Period (MiB)", fontsize=11.5, fontweight="bold", color=CB_NAVY, loc="left", pad=8)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)
    return buf, "How to read this: Tall bars mark days with heavier overall network volume across the selected period."


# ---------------------------------------------------------------------------
# A4 PDF Document Builder (fpdf2)
# ---------------------------------------------------------------------------


class _ExecutivePDF(FPDF):
    """A4 Executive Summary PDF template with automatic footer and page numbering."""

    def footer(self) -> None:
        self.set_y(-13)
        self.set_draw_color(226, 232, 240)
        self.line(13, self.get_y(), 197, self.get_y())
        self.set_y(-11.5)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(100, 116, 139)
        self.cell(92, 6, _pdf_safe("Generated by Network Watch (offline analytics)"), align="L")
        self.cell(92, 6, _pdf_safe(f"Page {self.page_no()}/{{nb}}"), align="R")


def _draw_section_heading(pdf: _ExecutivePDF, title: str, accent_rgb: tuple[int, int, int] = (0, 114, 178)) -> None:
    pdf.set_fill_color(*accent_rgb)
    x = pdf.get_x()
    y = pdf.get_y()
    pdf.rect(13, y + 1.2, 2.5, 5.2, style="F")
    pdf.set_xy(17.5, y)
    pdf.set_font("Helvetica", "B", 11.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(180, 7.5, _pdf_safe(title), new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(13)


def _draw_kpi_tile(
    pdf: _ExecutivePDF,
    x: float,
    y: float,
    w: float,
    h: float,
    label: str,
    value: str,
    sub: str,
    accent: tuple[int, int, int],
) -> None:
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(226, 232, 240)
    pdf.rect(x, y, w, h, style="DF")
    pdf.set_fill_color(*accent)
    pdf.rect(x, y, w, 1.5, style="F")

    pdf.set_xy(x + 3, y + 3.2)
    pdf.set_font("Helvetica", "B", 7.5)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(w - 6, 4, _pdf_safe(label.upper()))

    pdf.set_xy(x + 3, y + 8.5)
    pdf.set_font("Helvetica", "B", 13.5)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(w - 6, 6.5, _pdf_safe(value))

    pdf.set_xy(x + 3, y + 16.2)
    pdf.set_font("Helvetica", "", 7.8)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(w - 6, 4, _pdf_safe(sub))


def _embed_chart_with_caption(
    pdf: _ExecutivePDF,
    img_buf: io.BytesIO,
    caption: str,
    *,
    width_mm: float = 182.0,
    max_height_mm: float = 86.0,
) -> None:
    # Inspect PNG aspect ratio cleanly using Pillow if available, else default 16:7
    try:
        from PIL import Image

        img_buf.seek(0)
        with Image.open(img_buf) as im:
            iw, ih = im.size
        img_buf.seek(0)
        draw_h = min(max_height_mm, width_mm * (ih / max(1, iw)))
        draw_w = min(width_mm, draw_h * (iw / max(1, ih)))
    except Exception:
        draw_w = width_mm
        draw_h = min(max_height_mm, 75.0)

    x_left = 13.0 + max(0.0, (184.0 - draw_w) / 2.0)
    y_cur = pdf.get_y()
    pdf.image(img_buf, x=x_left, y=y_cur, w=draw_w, h=draw_h)
    pdf.set_y(y_cur + draw_h + 1.5)
    pdf.set_x(14)
    pdf.set_font("Helvetica", "I", 8.8)
    pdf.set_text_color(71, 85, 105)
    pdf.multi_cell(182, 4.4, _pdf_safe(caption), new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(13)


def render_executive_pdf_bytes(
    export: Export,
    diagnostics_or_alerts: ScanDiagnostics | list[Alert] | None,
    *,
    db_alerts: list[dict[str, Any]] | None = None,
    historical: dict[str, Any] | None = None,
    period: str | None = None,
    config: DetectionConfig | None = None,
    enable_ai: bool = False,
    period_summary: dict[str, Any] | None = None,
    hourly_info: dict[str, Any] | None = None,
    allow_empty_period: bool = True,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> bytes:
    """Build an offline 3-to-4-page A4 Executive PDF Summary with matplotlib visuals."""
    cfg = config or DetectionConfig()
    if ip_masking and ip_masking != "off":
        from dataclasses import replace as _dc_replace

        export = mask_export(export, ip_masking, mask_salt)
        db_alerts = mask_db_alerts(db_alerts, ip_masking, mask_salt)
        if isinstance(diagnostics_or_alerts, ScanDiagnostics):
            diagnostics_or_alerts = _dc_replace(
                diagnostics_or_alerts, alerts=mask_alerts(diagnostics_or_alerts.alerts, ip_masking, mask_salt)
            )
        elif isinstance(diagnostics_or_alerts, list):
            diagnostics_or_alerts = mask_alerts(diagnostics_or_alerts, ip_masking, mask_salt)
    if period and period.strip().lower() != "all" and HAS_PERIOD_VIEWS:
        mode, start_d, _, _ = parse_period_spec(period)
        if mode in ("day", "week", "month") and start_d is not None:
            p_src = (
                {"export": export, "alerts": diagnostics_or_alerts.alerts if isinstance(diagnostics_or_alerts, ScanDiagnostics) else diagnostics_or_alerts, "config": cfg, "prefer_export": True}
                if export.flows
                else None
            )
            p_obj = resolve_period(mode, start_d, source=p_src)
            if p_obj.has_data or not allow_empty_period:
                return render_period_pdf_bytes(
                    p_obj,
                    source=p_src,
                    config=cfg,
                    db_alerts=db_alerts,
                    allow_empty=allow_empty_period,
                )

    if isinstance(diagnostics_or_alerts, ScanDiagnostics):
        raw_alerts = diagnostics_or_alerts.alerts
    else:
        raw_alerts = list(diagnostics_or_alerts or [])

    sliced_export, sliced_alerts, _ = filter_export_by_period(export, raw_alerts, period=period)
    facts = build_summary_facts(
        export,
        diagnostics_or_alerts,
        db_alerts=db_alerts,
        historical=historical,
        period=period,
        config=cfg,
        period_summary=period_summary,
        hourly_info=hourly_info,
    )
    sections = write_structured_summary(facts, enable_ai=enable_ai)

    # Generate embedded charts cleanly into memory
    c1_buf, c1_cap = render_chart_traffic_trend(sliced_export, sliced_alerts, facts, internal_cidr=cfg.internal_cidr)
    c2_buf, c2_cap = render_chart_service_share(sliced_export, facts, internal_cidr=cfg.internal_cidr)
    c3_buf, c3_cap = render_chart_alerts_summary(facts)
    c4_buf, c4_cap = render_chart_top_talkers(facts)
    include_c5 = facts["span_days"] >= 7.0 or facts["days_with_data"] >= 7
    c5_pair = render_chart_weekly_heatmap(sliced_export, facts) if include_c5 else None

    pdf = _ExecutivePDF(orientation="P", unit="mm", format="A4")
    pdf.alias_nb_pages()
    pdf.set_margins(13, 13, 13)
    pdf.set_auto_page_break(auto=True, margin=16)

    # ------------------------------------------------------------------
    # PAGE 1: Header Band + Status Badge + 4 KPI Tiles + Overall & What Happened
    # ------------------------------------------------------------------
    pdf.add_page()
    pdf.set_fill_color(11, 18, 32)
    pdf.rect(0, 0, 210, 35, style="F")

    pdf.set_xy(13, 7)
    pdf.set_font("Helvetica", "B", 16.5)
    pdf.set_text_color(248, 250, 252)
    pdf.cell(132, 8, _pdf_safe("Network Watch: Executive Summary"))

    pdf.set_xy(13, 16)
    pdf.set_font("Helvetica", "", 8.8)
    pdf.set_text_color(186, 200, 219)
    pdf.cell(132, 5, _pdf_safe(f"Period Covered: {facts['date_range']} | Scope: {facts['period_label']}"))

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pdf.set_xy(13, 21.5)
    pdf.cell(132, 5, _pdf_safe(f"Source File: {facts['source_file']} | Report Generated: {generated_at}"))

    # Colored status badge pill on top right
    badge_rgb, _ = STATUS_BADGE_STYLE[facts["status_level"]]
    pdf.set_fill_color(*badge_rgb)
    pdf.rect(152, 10, 45, 13, style="F")
    pdf.set_xy(152, 12.2)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(45, 8.5, _pdf_safe(facts["status_level"].upper()), align="C")

    # 4 KPI Tiles
    tile_y = 41.0
    tile_w = 43.75
    tile_gap = 3.0
    outbound_lbl = format_bytes_auto(facts["outbound_bytes"])
    inbound_lbl = format_bytes_auto(facts["inbound_bytes"])
    sevs = facts["severity_counts"]
    kpi_specs = [
        (
            "Valid Flows",
            f"{facts['flows']:,}",
            f"of {facts['data_quality']['total_records']:,} rows",
            (0, 114, 178),
        ),
        (
            "Unique Devices",
            f"{facts['devices']:,}",
            f"{facts['days_with_data']} day(s) observed",
            (99, 102, 241),
        ),
        (
            "Outbound Traffic",
            outbound_lbl,
            f"Inbound: {inbound_lbl}",
            (217, 119, 6),
        ),
        (
            "Open Alerts",
            f"{facts['open_alerts_count']:,}",
            f"H:{sevs['High']}  M:{sevs['Medium']}  L:{sevs['Low']}",
            (213, 94, 0) if sevs["High"] else (0, 158, 115),
        ),
    ]
    for i, (lbl, val, sub, acc) in enumerate(kpi_specs):
        _draw_kpi_tile(pdf, 13 + i * (tile_w + tile_gap), tile_y, tile_w, 23, lbl, val, sub, acc)

    # Overall Status Box
    pdf.set_y(71)
    _draw_section_heading(pdf, "Overall Status", badge_rgb)
    box_y = pdf.get_y() + 1
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(226, 232, 240)
    pdf.set_xy(17, box_y + 2.5)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(15, 23, 42)
    overall_txt = sections["overall_status"][0]
    line_count = max(2, (len(overall_txt) // 85) + 1)
    box_h = max(16.0, line_count * 5.2 + 5.0)
    pdf.rect(13, box_y, 184, box_h, style="DF")
    pdf.set_fill_color(*badge_rgb)
    pdf.rect(13, box_y, 3.0, box_h, style="F")
    pdf.set_xy(18.5, box_y + 3)
    pdf.multi_cell(175, 5.2, _pdf_safe(overall_txt), new_x="LMARGIN", new_y="NEXT")

    # What Happened bullets
    pdf.set_y(box_y + box_h + 7)
    _draw_section_heading(pdf, "What Happened", (0, 114, 178))
    pdf.ln(1.5)
    for bullet in sections["what_happened"]:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(0, 114, 178)
        pdf.cell(4.5, 5.5, "*")
        pdf.set_font("Helvetica", "", 9.8)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(174, 5.4, _pdf_safe(bullet), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2.2)

    # Routine quick highlight on Page 1 if space permits
    pdf.ln(2)
    _draw_section_heading(pdf, "Executive Reading Guide", (0, 158, 115))
    pdf.ln(1)
    pdf.set_x(14)
    pdf.set_font("Helvetica", "", 9.2)
    pdf.set_text_color(71, 85, 105)
    pdf.multi_cell(
        182,
        5.0,
        _pdf_safe(
            "Page 2 presents traffic volume and service graphs. Page 3 highlights the top security alerts "
            "to inspect first, host rankings, routine activity, and recommended next actions. The final "
            "page covers data honesty notes and plain-English term definitions."
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    # ------------------------------------------------------------------
    # PAGE 2: Charts 1 & 2 (Traffic Trend + Service Share Donut)
    # ------------------------------------------------------------------
    pdf.add_page()
    _draw_section_heading(pdf, "Traffic Patterns & Service Breakdown", (0, 114, 178))
    pdf.ln(2)
    _embed_chart_with_caption(pdf, c1_buf, c1_cap, width_mm=182.0, max_height_mm=92.0)
    pdf.ln(6)
    _embed_chart_with_caption(pdf, c2_buf, c2_cap, width_mm=182.0, max_height_mm=92.0)

    # ------------------------------------------------------------------
    # PAGE 3: Top 3 Alert Cards + Charts 3 & 4 + Routine + Recommendations
    # ------------------------------------------------------------------
    pdf.add_page()
    _draw_section_heading(pdf, "What Needs Attention First", (213, 94, 0))
    pdf.ln(1.5)

    top_alerts = facts.get("top_alerts") or []
    if not top_alerts:
        y_ok = pdf.get_y()
        pdf.set_fill_color(240, 253, 244)
        pdf.set_draw_color(187, 247, 208)
        pdf.rect(13, y_ok, 184, 14, style="DF")
        pdf.set_fill_color(0, 158, 115)
        pdf.rect(13, y_ok, 3, 14, style="F")
        pdf.set_xy(19, y_ok + 4)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.set_text_color(22, 101, 52)
        pdf.cell(174, 6, _pdf_safe("No suspicious alerts triggered during this period."))
        pdf.set_y(y_ok + 17)
    else:
        for idx, al in enumerate(top_alerts, start=1):
            sev = al["severity"]
            s_rgb = SEV_RGB.get(sev, (217, 119, 6))
            reason_line = al.get("plain_reason") or al.get("reason") or ""
            ev_line = f"Evidence: {al['evidence_str']}"
            card_h = 19.5 if len(reason_line) < 92 else 23.5
            y_c = pdf.get_y()
            pdf.set_fill_color(248, 250, 252)
            pdf.set_draw_color(226, 232, 240)
            pdf.rect(13, y_c, 184, card_h, style="DF")
            pdf.set_fill_color(*s_rgb)
            pdf.rect(13, y_c, 3.2, card_h, style="F")

            pdf.set_xy(18.5, y_c + 2)
            pdf.set_font("Helvetica", "B", 8.8)
            pdf.set_text_color(*s_rgb)
            pdf.cell(18, 4.5, _pdf_safe(f"[{sev}]"))
            pdf.set_text_color(15, 23, 42)
            pdf.cell(156, 4.5, _pdf_safe(f"{idx}. {al['kind']}  |  {al['host']} -> {al['dst_ip']}  |  {al['time_str']}"))

            pdf.set_xy(18.5, y_c + 7.2)
            pdf.set_font("Helvetica", "", 8.6)
            pdf.set_text_color(51, 65, 85)
            pdf.multi_cell(175, 4.0, _pdf_safe(reason_line), new_x="LMARGIN", new_y="NEXT")

            pdf.set_xy(18.5, y_c + card_h - 5.2)
            pdf.set_font("Helvetica", "I", 8.0)
            pdf.set_text_color(100, 116, 139)
            pdf.cell(175, 4.0, _pdf_safe(ev_line))
            pdf.set_y(y_c + card_h + 2.5)

    pdf.ln(1.5)
    _embed_chart_with_caption(pdf, c3_buf, c3_cap, width_mm=182.0, max_height_mm=56.0)
    pdf.ln(3)
    _embed_chart_with_caption(pdf, c4_buf, c4_cap, width_mm=182.0, max_height_mm=66.0)

    # Start Page 4 cleanly for optional Chart 5 + Routine + Recommendations + About + Glossary
    pdf.add_page()
    if c5_pair is not None:
        _draw_section_heading(pdf, "Multi-Day Activity Rhythm", (0, 114, 178))
        pdf.ln(1)
        _embed_chart_with_caption(pdf, c5_pair[0], c5_pair[1], width_mm=182.0, max_height_mm=62.0)
        pdf.ln(3)

    _draw_section_heading(pdf, "What Looks Routine and Why", (0, 158, 115))
    pdf.ln(1)
    for line in sections["looks_routine"]:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 9.2)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178, 4.8, _pdf_safe(f"* {line}"), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(0.8)

    pdf.ln(3)
    _draw_section_heading(pdf, "What We Recommend Next", (0, 114, 178))
    pdf.ln(1)
    for idx, act in enumerate(sections["recommend_next"], start=1):
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 9.2)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178, 4.8, _pdf_safe(f"{idx}. {act}"), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.0)

    pdf.ln(3)
    _draw_section_heading(pdf, "About This Data", (100, 116, 139))
    pdf.ln(1)
    for line in sections["about_data"]:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 9.0)
        pdf.set_text_color(71, 85, 105)
        pdf.multi_cell(178, 4.6, _pdf_safe(line), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.0)

    pdf.ln(3)
    _draw_section_heading(pdf, "Plain-English Glossary", (99, 102, 241))
    pdf.ln(1.5)
    for term, definition in GLOSSARY_TERMS:
        y_g = pdf.get_y()
        if y_g > 272:
            pdf.add_page()
            y_g = pdf.get_y()
        pdf.set_xy(15, y_g)
        pdf.set_font("Helvetica", "B", 9.0)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(32, 4.8, _pdf_safe(f"{term}:"))
        pdf.set_font("Helvetica", "", 8.9)
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(148, 4.8, _pdf_safe(definition), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(0.8)

    raw_pdf = pdf.output()
    return bytes(raw_pdf)


def write_executive_pdf(
    path: Path,
    export: Export,
    diagnostics_or_alerts: ScanDiagnostics | list[Alert] | None,
    *,
    db_alerts: list[dict[str, Any]] | None = None,
    historical: dict[str, Any] | None = None,
    period: str | None = None,
    config: DetectionConfig | None = None,
    enable_ai: bool = False,
    period_summary: dict[str, Any] | None = None,
    hourly_info: dict[str, Any] | None = None,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> bytes:
    """Render and write the Executive Summary PDF to disk, returning the generated bytes."""
    pdf_bytes = render_executive_pdf_bytes(
        export,
        diagnostics_or_alerts,
        db_alerts=db_alerts,
        historical=historical,
        period=period,
        config=config,
        enable_ai=enable_ai,
        period_summary=period_summary,
        hourly_info=hourly_info,
        allow_empty_period=False,
        ip_masking=ip_masking,
        mask_salt=mask_salt,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pdf_bytes)
    return pdf_bytes


# ---------------------------------------------------------------------------
# Period-Specific Charts (Day / Week / Month) — Consistent Service Colors
# ---------------------------------------------------------------------------


def _render_donut_from_slices(slices: list[dict[str, Any]], total_bytes: int, title: str) -> tuple[io.BytesIO, str]:
    """Render a service-share donut using the shared fixed service_color palette."""
    if not slices or total_bytes <= 0:
        buf = _placeholder_chart_png(title, "No service traffic in this period")
        return buf, "How to read this: Slices show traffic split across port-inferred network services."

    fig, ax = plt.subplots(figsize=(8.6, 3.6), facecolor="#FFFFFF")
    try:
        values = [max(1, int(s["bytes"])) for s in slices]
        colors = [service_color(str(s["service"])) for s in slices]
        wedges, _ = ax.pie(
            values,
            colors=colors,
            startangle=90,
            counterclock=False,
            wedgeprops=dict(width=0.40, edgecolor="#FFFFFF", linewidth=2),
        )
        ax.text(0, 0.08, "Total", ha="center", va="center", fontsize=9.5, color=CB_MUTED)
        ax.text(0, -0.10, format_bytes_auto(total_bytes), ha="center", va="center", fontsize=11.0, fontweight="bold", color=CB_NAVY)

        legend_labels = [
            f"{s['service']}: {format_bytes_auto(s['bytes'])} ({s['share_pct']:.1f}%)"
            for s in slices
        ]
        ax.legend(
            wedges,
            legend_labels,
            title="Service (port-inferred)",
            title_fontsize=9.2,
            loc="center left",
            bbox_to_anchor=(0.95, 0.5),
            frameon=False,
            fontsize=8.6,
        )
        ax.set_title(title, fontsize=11.5, fontweight="bold", color=CB_NAVY, loc="left", pad=10)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    top_s = slices[0]
    low_s = slices[-1]
    cap = (
        f"How to read this: Each colored ring piece shows traffic share by service inferred from port number. "
        f"{top_s['service']} led at {top_s['share_pct']:.1f}% while {low_s['service']} carried {low_s['share_pct']:.1f}%."
    )
    return buf, _sanitize_text(cap)


def render_chart_day_hourly(pf: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Day chart (a): 24 UTC hours stacked by direction with alert markers at exact hours."""
    hb = pf.get("hourly_buckets") or []
    title = f"24-Hour Traffic Profile (UTC) - {pf['period'].start:%Y-%m-%d}"
    if not pf.get("hourly_available") or not hb:
        return _placeholder_chart_png(title, "Hourly detail unavailable for this day"), (
            "How to read this: Shows hourly traffic across 00:00-23:00 UTC."
        )

    hours = [int(h["hour"]) for h in hb]
    out_m = [h["outbound_bytes"] / MIB for h in hb]
    in_m = [h["inbound_bytes"] / MIB for h in hb]
    int_m = [h["internal_bytes"] / MIB for h in hb]
    tot_m = [o + i + n for o, i, n in zip(out_m, in_m, int_m)]

    unit = "MiB"
    scale = 1.0
    if max(tot_m or [0.0]) >= 2048.0:
        unit = "GiB"
        scale = 1.0 / 1024.0
        out_m = [x * scale for x in out_m]
        in_m = [x * scale for x in in_m]
        int_m = [x * scale for x in int_m]
        tot_m = [x * scale for x in tot_m]

    fig, ax = plt.subplots(figsize=(8.6, 3.65), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        ax.bar(hours, in_m, color=CB_INBOUND, width=0.72, label="Inbound")
        ax.bar(hours, out_m, bottom=in_m, color=CB_OUTBOUND, width=0.72, label="Outbound")
        bottom_2 = [a + b for a, b in zip(in_m, out_m)]
        ax.bar(hours, int_m, bottom=bottom_2, color=CB_INTERNAL, width=0.72, label="Internal")

        # Value labels on peak bars
        max_tot = max(tot_m or [0.0])
        ax.set_ylim(0, max(1.0, max_tot * 1.30))
        for h_i, val in zip(hours, tot_m):
            if val >= max_tot * 0.25 and val > 0:
                ax.text(h_i, val + max(0.2, max_tot * 0.025), f"{val:.0f}", ha="center", va="bottom", fontsize=7.2, color=CB_NAVY, fontweight="bold")

        # Alert markers placed cleanly ABOVE bar value labels
        for sev, col, sym in (("High", CB_HIGH, "D"), ("Medium", CB_MEDIUM, "^"), ("Low", CB_LOW, "o")):
            sub = [a for a in pf.get("all_alerts", []) if a["severity"] == sev]
            if sub:
                xs = [int(a.get("hour", 0)) for a in sub]
                ys = [tot_m[x] + max(1.2, max_tot * 0.13) for x in xs]
                ax.scatter(xs, ys, color=col, marker=sym, s=52, zorder=6, edgecolors="#FFFFFF", linewidths=0.8, label=f"{sev} Alert")

        ax.set_xticks(range(0, 24, 2))
        ax.set_xticklabels([f"{h:02d}:00" for h in range(0, 24, 2)], fontsize=8.5, color=CB_SLATE)
        ax.set_xlabel("Hour of Day (UTC)", fontsize=9.5, color=CB_SLATE)
        ax.set_ylabel(f"Volume ({unit})", fontsize=9.5, color=CB_SLATE)
        ax.legend(loc="lower left", bbox_to_anchor=(0, 1.01), frameon=False, ncol=5, fontsize=8.0)
        ax.set_title(f"{title} ({unit})", fontsize=11.3, fontweight="bold", color=CB_NAVY, loc="left", pad=28)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    bh = pf.get("busiest_hour")
    peak_txt = f" Peak hour was {bh['label']} ({_fmt_mib(bh['bytes'])})." if bh else ""
    return buf, _sanitize_text(
        f"How to read this: Each vertical bar shows one UTC hour in {unit}, split by direction; "
        f"markers above bars mark the exact UTC hours where alerts fired.{peak_txt}"
    )


def render_chart_week_daily_bars(pf: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Week chart (a): Mon-Sun stacked daily bytes (MiB) with alert count overlay."""
    ds = pf.get("daily_series") or []
    title = f"Daily Traffic Mon-Sun (UTC) - {pf['period'].label}"
    if not ds:
        return _placeholder_chart_png(title, "No daily breakdown available"), "How to read this: Mon-Sun traffic volume and daily alerts."

    labels = [f"{r['weekday']}\n{r['date_str'][5:]}" for r in ds]
    x = list(range(len(ds)))
    out_m = [r["outbound_bytes"] / MIB for r in ds]
    in_m = [r["inbound_bytes"] / MIB for r in ds]
    int_m = [r["internal_bytes"] / MIB for r in ds]
    tot_m = [o + i + n for o, i, n in zip(out_m, in_m, int_m)]
    alerts_cnt = [r["total_alerts"] for r in ds]

    fig, ax1 = plt.subplots(figsize=(8.6, 3.65), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax1)
        ax1.bar(x, in_m, color=CB_INBOUND, width=0.56, label="Inbound (MiB)")
        ax1.bar(x, out_m, bottom=in_m, color=CB_OUTBOUND, width=0.56, label="Outbound (MiB)")
        ax1.bar(x, int_m, bottom=[a + b for a, b in zip(in_m, out_m)], color=CB_INTERNAL, width=0.56, label="Internal (MiB)")

        max_m = max(tot_m or [1.0])
        ax1.set_ylim(0, max(1.0, max_m * 1.25))
        for xi, val in zip(x, tot_m):
            lbl_v = f"{val:.0f}" if val >= 1.0 else ("0" if val == 0 else f"{val:.1f}")
            ax1.text(xi, val + max(0.3, max_m * 0.025), lbl_v, ha="center", va="bottom", fontsize=8.0, fontweight="bold", color=CB_NAVY)

        ax2 = ax1.twinx()
        ax2.spines["top"].set_visible(False)
        ax2.spines["left"].set_visible(False)
        ax2.spines["right"].set_color("#CBD5E1")
        ax2.plot(x, alerts_cnt, color=CB_HIGH, marker="o", linewidth=2.0, markersize=6, label="Alerts (count)")
        max_a = max(alerts_cnt or [1])
        ax2.set_ylim(0, max(2, int(max_a * 1.35) + 1))
        ax2.yaxis.set_major_locator(mticker.MaxNLocator(integer=True))
        ax2.set_ylabel("Alerts (count)", fontsize=9.5, color=CB_HIGH)
        ax2.tick_params(axis="y", colors=CB_HIGH, labelsize=8.5)

        ax1.set_xticks(x)
        ax1.set_xticklabels(labels, fontsize=8.5, color=CB_SLATE)
        ax1.set_ylabel("Volume (MiB)", fontsize=9.5, color=CB_SLATE)
        h1, l1 = ax1.get_legend_handles_labels()
        h2, l2 = ax2.get_legend_handles_labels()
        ax1.legend(h1 + h2, l1 + l2, loc="lower left", bbox_to_anchor=(0, 1.01), frameon=False, ncol=4, fontsize=8.0)
        ax1.set_title(f"{title} (MiB)", fontsize=11.3, fontweight="bold", color=CB_NAVY, loc="left", pad=28)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    return buf, "How to read this: Stacked bars compare daily traffic volume in MiB (left axis), while the vermilion line tracks alert count per day (right axis)."


def render_chart_week_calendar_strip(pf: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Week chart (e): 7-day Monday-to-Sunday calendar intensity strip with alert indicators."""
    ds = pf.get("daily_series") or []
    fig, ax = plt.subplots(figsize=(8.6, 1.95), facecolor="#FFFFFF")
    int_fills = {0: "#F1F5F9", 1: "#E0F2FE", 2: "#BAE6FD", 3: "#818CF8", 4: "#FDE68A"}
    try:
        ax.set_xlim(0, 7)
        ax.set_ylim(0, 1.2)
        ax.axis("off")
        for idx, row in enumerate(ds[:7]):
            fill = int_fills.get(int(row["intensity"]), "#F1F5F9")
            edge = "#94A3B8" if row["has_data"] else "#CBD5E1"
            rect = plt.Rectangle((idx + 0.06, 0.08), 0.88, 0.94, facecolor=fill, edgecolor=edge, linewidth=1.3)
            ax.add_patch(rect)
            ax.text(idx + 0.5, 0.84, f"{row['weekday']} {row['date'].day}", ha="center", va="center", fontsize=9.5, fontweight="bold", color=CB_NAVY)
            vol_s = format_bytes_auto(row["total_bytes"]) if row["has_data"] else "No data"
            ax.text(idx + 0.5, 0.56, vol_s, ha="center", va="center", fontsize=8.2, color=CB_SLATE)
            al_txt = f"H:{row['high_alerts']} M:{row['medium_alerts']} L:{row['low_alerts']}" if row["has_data"] else "-"
            al_col = CB_HIGH if row["high_alerts"] else (CB_MEDIUM if row["medium_alerts"] else CB_MUTED)
            ax.text(idx + 0.5, 0.28, al_txt, ha="center", va="center", fontsize=7.6, fontweight="bold", color=al_col)
        ax.set_title("7-Day Intensity Strip (Monday to Sunday UTC)", fontsize=11.0, fontweight="bold", color=CB_NAVY, loc="left", pad=6)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    return buf, "How to read this: Darker blue or amber tiles represent busier days of the week; H/M/L numbers show High, Medium, and Low alert counts."


def render_chart_alerts_per_day(pf: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Week chart (c): Daily stacked alert counts by severity (High/Medium/Low)."""
    ds = pf.get("daily_series") or []
    title = "Alerts by Severity per Day (Mon-Sun UTC)"
    if not ds or pf["total_alerts"] == 0:
        return _placeholder_chart_png(title, "0 Security Alerts Recorded This Week", figsize=(8.6, 2.5)), (
            "How to read this: Daily bars split alerts by urgency; 0 alerts fired this week."
        )

    x = list(range(len(ds)))
    labels = [f"{r['weekday']} {r['date'].day}" for r in ds]
    highs = [r["high_alerts"] for r in ds]
    meds = [r["medium_alerts"] for r in ds]
    lows = [r["low_alerts"] for r in ds]
    tots = [h + m + l for h, m, l in zip(highs, meds, lows)]

    fig, ax = plt.subplots(figsize=(8.6, 2.8), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        ax.bar(x, highs, color=CB_HIGH, width=0.52, label="High")
        ax.bar(x, meds, bottom=highs, color=CB_MEDIUM, width=0.52, label="Medium")
        ax.bar(x, lows, bottom=[h + m for h, m in zip(highs, meds)], color=CB_LOW, width=0.52, label="Low")
        max_t = max(tots or [1])
        ax.set_ylim(0, max(2, max_t * 1.28))
        for xi, t in zip(x, tots):
            ax.text(xi, t + max(0.05, max_t * 0.04), str(t), ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=CB_NAVY)
        ax.set_xticks(x)
        ax.set_xticklabels(labels, fontsize=8.5, color=CB_SLATE)
        ax.yaxis.set_major_locator(mticker.MaxNLocator(integer=True))
        ax.set_ylabel("Alerts (count)", fontsize=9.5, color=CB_SLATE)
        ax.legend(loc="upper right", frameon=False, ncol=3, fontsize=8.5)
        ax.set_title(title, fontsize=11.3, fontweight="bold", color=CB_NAVY, loc="left", pad=8)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    return buf, "How to read this: Vertical bars count alerts each day stacked by High, Medium, and Low urgency."


def render_chart_month_daily_trend(pf: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Month chart (a): Daily traffic trend + 7-day moving average + alert severity markers."""
    ds = pf.get("daily_series") or []
    title = f"Daily Traffic & 7-Day Moving Average - {pf['period'].label} (UTC)"
    if not ds or not pf["has_data"]:
        return _placeholder_chart_png(title, "No traffic data for this month"), "How to read this: Daily total volume in MiB with a 7-day trend average."

    dates_x = [r["date"] for r in ds]
    tot_m = [r["total_bytes"] / MIB for r in ds]
    ma_m = [r["moving_avg_bytes"] / MIB for r in ds]
    unit = "GiB" if max(tot_m or [0.0]) >= 2048.0 else "MiB"
    scale = (1.0 / 1024.0) if unit == "GiB" else 1.0
    tot_v = [v * scale for v in tot_m]
    ma_v = [v * scale for v in ma_m]

    fig, ax = plt.subplots(figsize=(8.6, 3.6), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        ax.bar(dates_x, tot_v, color=CB_INBOUND, alpha=0.45, width=0.72, label=f"Daily Total ({unit})")
        ax.plot(dates_x, ma_v, color=CB_OUTBOUND, linewidth=2.2, label="7-Day Moving Avg")

        for sev, col, sym in (("High", CB_HIGH, "o"), ("Medium", CB_MEDIUM, "^"), ("Low", CB_LOW, "s")):
            key = f"{sev.lower()}_alerts"
            pts = [(r["date"], r["total_bytes"] / MIB * scale) for r in ds if r.get(key, 0) > 0]
            if pts:
                ax.scatter([p[0] for p in pts], [p[1] for p in pts], color=col, marker=sym, s=48, zorder=5, edgecolors="#FFFFFF", linewidths=0.8, label=f"{sev} Alert Day")

        max_y = max(max(tot_v or [1.0]), max(ma_v or [1.0]))
        ax.set_ylim(0, max(1.0, max_y * 1.24))
        if tot_v:
            p_idx = max(range(len(tot_v)), key=lambda i: tot_v[i])
            ax.annotate(
                f"Peak {dates_x[p_idx]:%b %d}: {tot_v[p_idx]:.1f} {unit}",
                xy=(dates_x[p_idx], tot_v[p_idx]),
                xytext=(0, 9),
                textcoords="offset points",
                ha="center",
                fontsize=8.2,
                fontweight="bold",
                color=CB_NAVY,
                bbox=dict(boxstyle="round,pad=0.22", fc="#F8FAFC", ec="#CBD5E1"),
            )

        ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %d"))
        fig.autofmt_xdate(rotation=25, ha="right")
        ax.set_ylabel(f"Volume ({unit})", fontsize=9.5, color=CB_SLATE)
        ax.legend(loc="lower left", bbox_to_anchor=(0, 1.01), frameon=False, ncol=3, fontsize=8.0)
        ax.set_title(f"{title} ({unit})", fontsize=11.3, fontweight="bold", color=CB_NAVY, loc="left", pad=42)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    return buf, f"How to read this: Bars show daily network load in {unit}, the amber line shows the 7-day average, and dots mark days with security alerts."


def render_chart_month_calendar_heatmap(pf: dict[str, Any], source: Any = None) -> tuple[io.BytesIO, str]:
    """Month chart (b): 6x7 Mon-Sun calendar heatmap colored by intensity with alert dots."""
    p: Period = pf["period"]
    title = f"Monthly Activity Calendar Heatmap - {p.label} (UTC)"
    by_d = {r["date"]: r for r in pf.get("daily_series", [])}
    if not by_d and source is not None and HAS_PERIOD_VIEWS and p.year and p.month:
        grid = calendar_grid(p.year, p.month, source=source)
    else:
        # Build directly from pf daily_series
        by_d = {r["date"]: r for r in pf.get("daily_series", [])}
        cal = calendar.Calendar(firstweekday=0)
        weeks = cal.monthdatescalendar(p.start.year, p.start.month)
        while len(weeks) < 6:
            nxt = weeks[-1][-1]
            weeks.append([nxt + timedelta(days=i + 1) for i in range(7)])
        grid = []
        for wk in weeks[:6]:
            row_cells = []
            for cd in wk:
                in_m = cd.month == p.start.month and cd.year == p.start.year
                info = by_d.get(cd) if in_m else None
                row_cells.append(
                    {
                        "date": cd,
                        "day": cd.day,
                        "in_month": in_m,
                        "has_data": bool(info and info["has_data"]),
                        "total_bytes": info["total_bytes"] if info else 0,
                        "intensity": info["intensity"] if info else 0,
                        "high_alerts": info["high_alerts"] if info else 0,
                        "medium_alerts": info["medium_alerts"] if info else 0,
                        "low_alerts": info["low_alerts"] if info else 0,
                    }
                )
            grid.append(row_cells)

    int_fills = {0: "#F1F5F9", 1: "#E0F2FE", 2: "#BAE6FD", 3: "#818CF8", 4: "#FCD34D"}
    fig, ax = plt.subplots(figsize=(8.6, 3.85), facecolor="#FFFFFF")
    try:
        ax.set_xlim(0, 7)
        ax.set_ylim(0, 6.5)
        ax.axis("off")
        for col_i, dname in enumerate(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]):
            ax.text(col_i + 0.5, 6.22, dname, ha="center", va="center", fontsize=8.8, fontweight="bold", color=CB_SLATE)

        for r_i, week_row in enumerate(grid[:6]):
            y_bot = 5 - r_i + 0.08
            for c_i, cell in enumerate(week_row):
                in_m = cell["in_month"]
                has_d = cell["has_data"]
                fill = "#F8FAFC" if not in_m else int_fills.get(int(cell["intensity"]), "#F1F5F9")
                edge = "#CBD5E1" if has_d else "#E2E8F0"
                rect = plt.Rectangle((c_i + 0.05, y_bot), 0.90, 0.86, facecolor=fill, edgecolor=edge, linewidth=1.0)
                ax.add_patch(rect)
                if not in_m:
                    continue
                ax.text(c_i + 0.14, y_bot + 0.68, str(cell["day"]), ha="left", va="center", fontsize=8.2, fontweight="bold", color=CB_NAVY if has_d else "#94A3B8")
                vol_lbl = f"{cell['total_bytes'] / MIB:.0f}M" if has_d else "-"
                ax.text(c_i + 0.50, y_bot + 0.25, vol_lbl, ha="center", va="center", fontsize=7.2, color=CB_SLATE if has_d else "#94A3B8")
                # Alert severity dots top-right
                dot_x = c_i + 0.84
                for key, dot_c in (("high_alerts", CB_HIGH), ("medium_alerts", CB_MEDIUM), ("low_alerts", CB_LOW)):
                    if cell.get(key, 0) > 0:
                        ax.scatter([dot_x], [y_bot + 0.68], color=dot_c, s=26, zorder=4)
                        dot_x -= 0.14

        ax.set_title(title, fontsize=11.3, fontweight="bold", color=CB_NAVY, loc="left", pad=8)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    return buf, "How to read this: Each cell shows a calendar day (UTC) shaded from quiet grey/light blue to amber peak load, with red/amber/blue dots for alerts."


def render_chart_month_weekly_bars(pf: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Month chart (c): Weekly totals bar chart (MiB) with day/alert count printed on bars."""
    wt = pf.get("weekly_totals") or []
    title = f"Weekly Traffic Totals (ISO Weeks) - {pf['period'].label}"
    if not wt:
        return _placeholder_chart_png(title, "No weekly totals available"), "How to read this: Compares traffic volume across each ISO week overlapping the month."

    labels = [f"{w['week_label']}\n({w['days_with_data']}/{w['days_in_month']}d)" for w in wt]
    vals = [w["total_bytes"] / MIB for w in wt]
    unit = "GiB" if max(vals or [0.0]) >= 2048.0 else "MiB"
    scale = (1.0 / 1024.0) if unit == "GiB" else 1.0
    disp_vals = [v * scale for v in vals]

    fig, ax = plt.subplots(figsize=(8.6, 3.2), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        bars = ax.bar(range(len(labels)), disp_vals, color=CB_INBOUND, width=0.52)
        max_v = max(disp_vals or [1.0])
        ax.set_ylim(0, max(1.0, max_v * 1.25))
        for bar, w, val in zip(bars, wt, disp_vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                val + max(0.05, max_v * 0.03),
                f"{val:.1f} {unit}\n({w['alerts']} alerts)",
                ha="center",
                va="bottom",
                fontsize=8.0,
                fontweight="bold",
                color=CB_NAVY,
            )
        ax.set_xticks(range(len(labels)))
        ax.set_xticklabels(labels, fontsize=8.5, color=CB_SLATE)
        ax.set_ylabel(f"Volume ({unit})", fontsize=9.5, color=CB_SLATE)
        ax.set_title(f"{title} ({unit})", fontsize=11.3, fontweight="bold", color=CB_NAVY, loc="left", pad=10)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    return buf, f"How to read this: Bars sum traffic strictly within the month per ISO week in {unit}; parentheses list active days and alerts."


def render_chart_month_suspicious_hosts(pf: dict[str, Any]) -> tuple[io.BytesIO, str]:
    """Month chart (f): Top suspicious hosts ranked by alerts in the month."""
    hosts = pf.get("top_suspicious_hosts") or []
    title = f"Top Suspicious Hosts - {pf['period'].label}"
    if not hosts:
        return _placeholder_chart_png(title, "No suspicious hosts flagged during this month", figsize=(8.6, 2.7)), (
            "How to read this: Hosts generating security alerts appear here ranked by alert count."
        )

    sub = hosts[:6]
    labels = [
        f"{h['src_ip']} ({h['days']}d" + (f", repeat:{h['history_days']}d" if h.get("history_days", 0) >= 2 else "") + ")"
        for h in sub
    ]
    counts_v = [int(h["alerts"]) for h in sub]
    colors = [CB_HIGH if h["high"] > 0 else CB_MEDIUM for h in sub]

    fig, ax = plt.subplots(figsize=(8.6, 2.95), facecolor="#FFFFFF")
    try:
        _style_clean_ax(ax)
        ax.grid(True, axis="x", linestyle="--", linewidth=0.6, color=CB_GRID)
        ax.grid(False, axis="y")
        y_pos = list(range(len(labels)))
        ax.barh(y_pos, counts_v, color=colors, height=0.55)
        max_c = max(counts_v or [1])
        ax.set_xlim(0, max(3, max_c * 2.15))
        for y, c, h in zip(y_pos, counts_v, sub):
            kinds_txt = h["kinds"] if len(h["kinds"]) <= 34 else h["kinds"][:31] + "..."
            ax.text(c + max(0.08, max_c * 0.03), y, f"{c} alert(s) | {kinds_txt}", va="center", fontsize=8.0, fontweight="bold", color=CB_NAVY)
        ax.set_yticks(y_pos)
        ax.set_yticklabels(labels, fontsize=8.3, color=CB_SLATE)
        ax.invert_yaxis()
        ax.xaxis.set_major_locator(mticker.MaxNLocator(integer=True))
        ax.set_xlabel("Alerts in Month (count)", fontsize=9.2, color=CB_SLATE)
        ax.set_title(title, fontsize=11.3, fontweight="bold", color=CB_NAVY, loc="left", pad=8)
        fig.tight_layout()
        buf = _fig_to_png_bytes(fig)
    finally:
        plt.close(fig)

    return buf, "How to read this: Bars rank internal hosts by alerts triggered this month; labels note multi-day repeat activity."


# ---------------------------------------------------------------------------
# Period PDF Builders (Day <=6p, Week <=6p, Month <=8p)
# ---------------------------------------------------------------------------


class _PeriodPDF(FPDF):
    """A4 PDF template displaying period label, UTC notice, and generation time in every footer."""

    def __init__(self, period_label: str, generated_at: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.period_label = period_label
        self.generated_at = generated_at

    def footer(self) -> None:
        self.set_y(-13)
        self.set_draw_color(226, 232, 240)
        self.line(13, self.get_y(), 197, self.get_y())
        self.set_y(-11.5)
        self.set_font("Helvetica", "", 7.8)
        self.set_text_color(100, 116, 139)
        self.cell(88, 6, _pdf_safe(f"{self.period_label} | All times UTC"), align="L")
        self.cell(96, 6, _pdf_safe(f"Generated by Network Watch on {self.generated_at} | Page {self.page_no()}/{{nb}}"), align="R")


def _fit_cell_text(pdf: _PeriodPDF, text: str, max_width_mm: float) -> str:
    """Trim text cleanly at word boundaries to fit inside a PDF table cell."""
    safe = _pdf_safe(_sanitize_text(str(text)))
    limit = max(6.0, max_width_mm - 2.4)
    if pdf.get_string_width(safe) <= limit:
        return safe
    words = safe.split(" ")
    cur = ""
    for w in words:
        cand = f"{cur} {w}".strip() if cur else w
        if pdf.get_string_width(cand + "...") <= limit:
            cur = cand
        else:
            break
    if cur:
        return cur.rstrip(",;:") + "..."
    out = safe
    while len(out) > 1 and pdf.get_string_width(out + "...") > limit:
        out = out[:-1]
    return out + "..."


def _pdf_header_banner(
    pdf: _PeriodPDF,
    title: str,
    subtitle: str,
    source_line: str,
    status_level: str,
    partial_note: str = "",
) -> None:
    pdf.set_fill_color(11, 18, 32)
    h = 37.0 if partial_note else 34.0
    pdf.rect(0, 0, 210, h, style="F")

    safe_title = _pdf_safe(title)
    title_fs = 15.0
    pdf.set_font("Helvetica", "B", title_fs)
    while pdf.get_string_width(safe_title) > 136.0 and title_fs > 10.2:
        title_fs -= 0.4
        pdf.set_font("Helvetica", "B", title_fs)
    pdf.set_xy(13, 6.5)
    pdf.set_text_color(248, 250, 252)
    pdf.cell(138, 7.5, safe_title)

    pdf.set_xy(13, 15.0)
    pdf.set_font("Helvetica", "", 8.6)
    pdf.set_text_color(186, 200, 219)
    pdf.cell(138, 4.8, _pdf_safe(subtitle))

    pdf.set_xy(13, 20.2)
    pdf.cell(138, 4.8, _pdf_safe(source_line))

    if partial_note:
        pdf.set_xy(13, 25.8)
        pdf.set_font("Helvetica", "B", 8.2)
        pdf.set_text_color(251, 191, 36)
        pdf.cell(184, 5.0, _pdf_safe(f"Partial Coverage: {partial_note}"))

    badge_rgb, _ = STATUS_BADGE_STYLE[status_level]
    pdf.set_fill_color(*badge_rgb)
    pdf.rect(155, 8.5, 42, 13, style="F")
    pdf.set_xy(155, 10.7)
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(42, 8.5, _pdf_safe(status_level.upper()), align="C")


def _draw_alert_cards(pdf: _PeriodPDF, raw_alerts: list[dict[str, Any]], heading: str = "What Needs Attention First") -> None:
    _draw_section_heading(pdf, heading, (213, 94, 0))
    pdf.ln(1.2)
    if not raw_alerts:
        y_ok = pdf.get_y()
        pdf.set_fill_color(240, 253, 244)
        pdf.set_draw_color(187, 247, 208)
        pdf.rect(13, y_ok, 184, 13, style="DF")
        pdf.set_fill_color(0, 158, 115)
        pdf.rect(13, y_ok, 3, 13, style="F")
        pdf.set_xy(19, y_ok + 3.5)
        pdf.set_font("Helvetica", "B", 9.2)
        pdf.set_text_color(22, 101, 52)
        pdf.cell(174, 6, _pdf_safe("No suspicious alerts triggered during this period."))
        pdf.set_y(y_ok + 16)
        return

    for idx, item in enumerate(raw_alerts[:3], start=1):
        al = _normalize_alert_entry(item)
        sev = al["severity"]
        s_rgb = SEV_RGB.get(sev, (217, 119, 6))
        reason = _sanitize_text(al.get("reason") or "")
        ev = f"Evidence: {al['evidence_str']}"
        card_h = 19.0 if len(reason) < 88 else 22.5
        if pdf.get_y() + card_h > 272:
            pdf.add_page()
        y_c = pdf.get_y()
        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(226, 232, 240)
        pdf.rect(13, y_c, 184, card_h, style="DF")
        pdf.set_fill_color(*s_rgb)
        pdf.rect(13, y_c, 3.2, card_h, style="F")

        pdf.set_xy(18.5, y_c + 2)
        pdf.set_font("Helvetica", "B", 8.6)
        pdf.set_text_color(*s_rgb)
        pdf.cell(17, 4.4, _pdf_safe(f"[{sev}]"))
        pdf.set_text_color(15, 23, 42)
        pdf.cell(157, 4.4, _pdf_safe(f"{idx}. {al['kind']}  |  {al['host']} -> {al['dst_ip']}  |  {al['time_str']}"))

        pdf.set_xy(18.5, y_c + 7.0)
        pdf.set_font("Helvetica", "", 8.4)
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(175, 3.9, _pdf_safe(reason), new_x="LMARGIN", new_y="NEXT")

        pdf.set_xy(18.5, y_c + card_h - 5.0)
        pdf.set_font("Helvetica", "I", 7.8)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(175, 3.8, _pdf_safe(ev))
        pdf.set_y(y_c + card_h + 2.2)


def _draw_comparison_table(pdf: _PeriodPDF, title: str, comp: dict[str, Any], prev_col_label: str) -> None:
    _draw_section_heading(pdf, title, (0, 114, 178))
    pdf.ln(1)
    if not comp.get("has_comparison"):
        pdf.set_x(15)
        pdf.set_font("Helvetica", "I", 9.0)
        pdf.set_text_color(71, 85, 105)
        pdf.multi_cell(180, 5.0, _pdf_safe(f"Comparison unavailable: no previous period data ({prev_col_label})."), new_x="LMARGIN", new_y="NEXT")
        return

    if comp.get("is_partial_comparison"):
        pdf.set_x(15)
        pdf.set_font("Helvetica", "B", 8.3)
        pdf.set_text_color(180, 83, 9)
        pdf.multi_cell(180, 4.5, _pdf_safe(f"Note: Partial period comparison ({comp.get('partial_reason') or 'incomplete days'}). Compare totals cautiously."), new_x="LMARGIN", new_y="NEXT")

    rows = [
        ("Valid Flows", "flows", False),
        ("Unique Devices", "devices", False),
        ("Total Volume", "total_bytes", True),
        ("Outbound Volume", "outbound_bytes", True),
        ("Inbound Volume", "inbound_bytes", True),
        ("Security Alerts", "total_alerts", False),
    ]
    col_w = [40, 34, 58, 52]
    y_h = pdf.get_y() + 0.5
    pdf.set_fill_color(241, 245, 249)
    pdf.set_xy(13, y_h)
    pdf.set_font("Helvetica", "B", 8.2)
    pdf.set_text_color(15, 23, 42)
    prev_hdr = _fit_cell_text(pdf, prev_col_label, col_w[2])
    for w, hdr in zip(col_w, ["Metric", "This Period", prev_hdr, "Change"]):
        pdf.cell(w, 6.2, _pdf_safe(hdr), border=1, fill=True)
    pdf.ln()

    pdf.set_font("Helvetica", "", 8.2)
    for lbl, key, is_bytes in rows:
        m = comp["metrics"][key]
        cur_s = format_bytes_auto(m["current"]) if is_bytes else f"{m['current']:,}"
        prev_s = "-" if m["previous"] is None else (format_bytes_auto(m["previous"]) if is_bytes else f"{m['previous']:,}")
        if m["pct_delta"] is not None:
            sign = "+" if m["pct_delta"] > 0 else ""
            d_val = format_bytes_auto(abs(m["abs_delta"])) if is_bytes else f"{abs(m['abs_delta']):,}"
            d_sign = "+" if m["abs_delta"] > 0 else ("-" if m["abs_delta"] < 0 else "")
            chg_s = f"{d_sign}{d_val} ({sign}{m['pct_delta']:.1f}%)"
        elif m["abs_delta"] is not None:
            chg_s = f"{m['abs_delta']:+,}"
        else:
            chg_s = "n/a"

        pdf.set_x(13)
        for w, val in zip(col_w, [lbl, cur_s, prev_s, chg_s]):
            pdf.cell(w, 5.5, _pdf_safe(val), border=1)
        pdf.ln()


def _draw_about_and_glossary(pdf: _PeriodPDF, pf: dict[str, Any]) -> None:
    dq = pf["data_quality"]
    p: Period = pf["period"]
    srcs = ", ".join(dq.get("source_files") or []) or "database history"
    _draw_section_heading(pdf, "About This Data", (100, 116, 139))
    pdf.ln(0.8)
    pdf.set_x(15)
    pdf.set_font("Helvetica", "", 8.8)
    pdf.set_text_color(71, 85, 105)
    about_txt = (
        f"Scope: {p.label} ({p.start:%Y-%m-%d} to {p.end:%Y-%m-%d} UTC). Source(s): {srcs}. "
        f"Records counted for this period: {dq['total_records']:,} raw ({dq['valid_records']:,} valid, "
        f"{dq['invalid_records']:,} invalid, {dq['duplicate_records']:,} duplicates). All timestamps are in UTC; no payloads are stored."
    )
    pdf.multi_cell(178, 4.5, _pdf_safe(_sanitize_text(about_txt)), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(2.5)
    _draw_section_heading(pdf, "Plain-English Glossary", (99, 102, 241))
    pdf.ln(1.0)
    for term, defn in GLOSSARY_TERMS:
        if pdf.get_y() > 272:
            pdf.add_page()
        y_g = pdf.get_y()
        pdf.set_xy(15, y_g)
        pdf.set_font("Helvetica", "B", 8.6)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(30, 4.5, _pdf_safe(f"{term}:"))
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(150, 4.5, _pdf_safe(defn), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(0.5)


def _format_delta_sub(lbl: str, comp: dict[str, Any], key: str) -> str:
    if not comp.get("has_comparison"):
        return f"{lbl}: no previous data"
    m = comp["metrics"][key]
    if m["pct_delta"] is None:
        return f"{lbl}: {m['abs_delta']:+,}"
    sign = "+" if m["pct_delta"] > 0 else ""
    return f"{lbl}: {sign}{m['pct_delta']:.1f}%"


def _build_day_pdf(pf: dict[str, Any], source: Any, cfg: DetectionConfig, generated_at: str) -> bytes:
    """Build 4-page A4 Daily Network Report PDF."""
    p: Period = pf["period"]
    cmps = day_comparisons(pf, source=source, config=cfg) if pf["has_data"] else {"previous_day": {"has_comparison": False}, "same_weekday_last_week": {"has_comparison": False}}
    sevs = pf["alerts_by_severity"]
    status = "Urgent" if sevs["High"] > 0 else ("Needs attention" if sevs["Medium"] > 0 else "Normal")
    badge_word = STATUS_BADGE_STYLE[status][1]
    srcs = ", ".join(pf["data_quality"]["source_files"]) or "database"

    # Build period-scoped charts
    c_hr_pair = render_chart_day_hourly(pf) if pf["hourly_available"] else None
    c_svc_buf, c_svc_cap = _render_donut_from_slices(pf["service_slices"], pf["total_bytes"], f"Traffic Share by Service - {p.label}")
    c_al_buf, c_al_cap = render_chart_alerts_summary({"all_alerts": pf["all_alerts"], "severity_counts": sevs})
    c_talk_buf, c_talk_cap = render_chart_top_talkers(pf)

    pdf = _PeriodPDF(p.label, generated_at)
    pdf.alias_nb_pages()
    pdf.set_margins(13, 13, 13)
    pdf.set_auto_page_break(auto=True, margin=16)

    # PAGE 1
    pdf.add_page()
    _pdf_header_banner(
        pdf,
        f"Daily Network Report: {p.label}",
        f"UTC Date: {p.start:%Y-%m-%d} (00:00 to 23:59 UTC)",
        f"Source: {srcs} | Generated: {generated_at}",
        status,
    )

    tile_w, tile_gap = 43.75, 3.0
    kpis = [
        ("Day Flows", f"{pf['flows']:,}", _format_delta_sub("Prev day", cmps["previous_day"], "flows"), (0, 114, 178)),
        ("Unique Devices", f"{pf['devices']:,}", _format_delta_sub("vs -7d", cmps["same_weekday_last_week"], "devices"), (99, 102, 241)),
        ("Outbound Traffic", format_bytes_auto(pf["outbound_bytes"]), _format_delta_sub("Prev day", cmps["previous_day"], "outbound_bytes"), (217, 119, 6)),
        ("Day Alerts", f"{pf['total_alerts']:,}", f"H:{sevs['High']} M:{sevs['Medium']} L:{sevs['Low']} ({_format_delta_sub('-1d', cmps['previous_day'], 'total_alerts')})", (213, 94, 0) if sevs["High"] else (0, 158, 115)),
    ]
    for idx, (lbl, val, sub, acc) in enumerate(kpis):
        _draw_kpi_tile(pdf, 13 + idx * (tile_w + tile_gap), 40.0, tile_w, 24.0, lbl, val, sub[:30], acc)

    pdf.set_y(69)
    badge_rgb = STATUS_BADGE_STYLE[status][0]
    _draw_section_heading(pdf, "Overall Status", badge_rgb)
    overall_txt = (
        f"Overall status: {status} ({badge_word}) - On {p.label} (UTC), {pf['flows']:,} valid flows moved "
        f"{_fmt_mib(pf['total_bytes'])} across {pf['devices']:,} devices, triggering {pf['total_alerts']:,} alert(s) "
        f"({sevs['High']} High, {sevs['Medium']} Medium, {sevs['Low']} Low)."
    )
    box_y = pdf.get_y() + 1
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(226, 232, 240)
    pdf.rect(13, box_y, 184, 18, style="DF")
    pdf.set_fill_color(*badge_rgb)
    pdf.rect(13, box_y, 3, 18, style="F")
    pdf.set_xy(18.5, box_y + 3)
    pdf.set_font("Helvetica", "B", 9.6)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(175, 5.0, _pdf_safe(_sanitize_text(overall_txt)), new_x="LMARGIN", new_y="NEXT")

    pdf.set_y(box_y + 23)
    _draw_section_heading(pdf, "What Happened That Day", (0, 114, 178))
    pdf.ln(1)
    bh = pf.get("busiest_hour")
    top_svc = pf["top_services"][0] if pf["top_services"] else None
    day_bullets = [
        f"Traffic volume: {pf['flows']:,} valid flows across {pf['devices']:,} devices moved {_fmt_mib(pf['total_bytes'])} total ({_fmt_mib(pf['outbound_bytes'])} outbound leaving our network, {_fmt_mib(pf['inbound_bytes'])} inbound entering).",
        f"Busiest UTC hour: {bh['label']} recorded {bh['flows']:,} flows ({_fmt_mib(bh['bytes'])})." if bh else "Hourly peak breakdown is unavailable for this legacy database day.",
        f"Main network service: {top_svc['service']} accounted for {top_svc['share_pct']:.1f}% of volume ({_fmt_mib(top_svc['bytes'])})." if top_svc else "No port-inferred service share data recorded.",
        f"Comparisons (UTC): Flows {_format_delta_sub('vs previous day', cmps['previous_day'], 'flows')}; {_format_delta_sub('vs same weekday last week', cmps['same_weekday_last_week'], 'flows')}.",
    ]
    for b in day_bullets:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.set_text_color(0, 114, 178)
        pdf.cell(4.5, 5.2, "*")
        pdf.set_font("Helvetica", "", 9.4)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(174, 5.0, _pdf_safe(_sanitize_text(b)), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.5)

    _draw_comparison_table(pdf, "Day Comparison (vs Previous Day)", cmps["previous_day"], cmps["previous_day"].get("previous_label") or "Previous Day")

    # PAGE 2: Hourly chart (if available) + Service Donut
    pdf.add_page()
    _draw_section_heading(pdf, "Hourly Activity & Services (UTC)", (0, 114, 178))
    pdf.ln(1.5)
    if c_hr_pair is not None:
        _embed_chart_with_caption(pdf, c_hr_pair[0], c_hr_pair[1], width_mm=182.0, max_height_mm=90.0)
    else:
        pdf.set_fill_color(255, 251, 235)
        pdf.set_draw_color(253, 230, 138)
        y_n = pdf.get_y()
        pdf.rect(13, y_n, 184, 16, style="DF")
        pdf.set_xy(17, y_n + 4)
        pdf.set_font("Helvetica", "I", 9.2)
        pdf.set_text_color(146, 64, 14)
        pdf.multi_cell(176, 4.8, _pdf_safe("Footnote: Hourly detail is not available for this day in SQLite history; re-load the daily export file to display the 24-hour chart."), new_x="LMARGIN", new_y="NEXT")
        pdf.set_y(y_n + 20)
    pdf.ln(5)
    _embed_chart_with_caption(pdf, c_svc_buf, c_svc_cap, width_mm=182.0, max_height_mm=90.0)

    # PAGE 3: Top 3 Alert Cards + Alerts Chart + Top 5 Talkers
    pdf.add_page()
    _draw_alert_cards(pdf, pf["top_alerts"])
    pdf.ln(1)
    _embed_chart_with_caption(pdf, c_al_buf, c_al_cap, width_mm=182.0, max_height_mm=54.0)
    pdf.ln(2.5)
    _embed_chart_with_caption(pdf, c_talk_buf, c_talk_cap, width_mm=182.0, max_height_mm=68.0)

    # PAGE 4: Routine / Backup Check + Next Steps + Data Quality + About + Glossary
    pdf.add_page()
    _draw_section_heading(pdf, "What Looks Routine and Why", (0, 158, 115))
    pdf.ln(1)
    routine_lines = pf["routine_items"] or ["No scheduled backup activity rules configured or observed on this day."]
    for line in routine_lines:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 9.1)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178, 4.8, _pdf_safe(_sanitize_text(f"* {line}")), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(0.8)

    pdf.ln(2.5)
    _draw_section_heading(pdf, "Recommended Next Steps", (0, 114, 178))
    pdf.ln(1)
    steps: list[str] = []
    for a in pf["top_alerts"]:
        na = _normalize_alert_entry(a)
        if len(steps) < 2:
            steps.append(f"Review {na['kind']} from {na['host']} -> {na['dst_ip']} ({na['evidence_str']}) and update triage status.")
    if pf["backup_reliability"]["missing_days"]:
        steps.append(f"Verify backup job status on host {', '.join(str(r.get('src_ip')) for r in cfg.backup_exceptions[:1])} since nightly backup was not seen.")
    while len(steps) < 3:
        fallback_steps = [
            "Confirm expected traffic patterns against neighboring UTC days on the Calendar view.",
            "Document analyst notes on any open alerts before shift handoff.",
            "Keep monitoring scheduled backups for missing jobs or size deviations.",
        ]
        cand = fallback_steps[len(steps)]
        if cand not in steps:
            steps.append(cand)
    for idx, st_line in enumerate(steps[:3], start=1):
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 9.1)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178, 4.8, _pdf_safe(_sanitize_text(f"{idx}. {st_line}")), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(0.8)

    pdf.ln(2.5)
    _draw_about_and_glossary(pdf, pf)
    return bytes(pdf.output())


def _build_week_pdf(pf: dict[str, Any], source: Any, cfg: DetectionConfig, generated_at: str) -> bytes:
    """Build <=6-page A4 Weekly Network Report PDF."""
    p: Period = pf["period"]
    prev_p = previous_period(p, source=source)
    prev_f = period_facts(prev_p, source=source, config=cfg) if prev_p.has_data else None
    comp = compare_facts(pf, prev_f)
    sevs = pf["alerts_by_severity"]
    status = "Urgent" if sevs["High"] > 0 else ("Needs attention" if sevs["Medium"] > 0 else "Normal")
    srcs = ", ".join(pf["data_quality"]["source_files"]) or "database"

    c_bars_buf, c_bars_cap = render_chart_week_daily_bars(pf)
    c_strip_buf, c_strip_cap = render_chart_week_calendar_strip(pf)
    c_svc_buf, c_svc_cap = _render_donut_from_slices(pf["service_slices"], pf["total_bytes"], f"Traffic Share by Service - {p.label}")
    c_alday_buf, c_alday_cap = render_chart_alerts_per_day(pf)
    c_talk_buf, c_talk_cap = render_chart_top_talkers(pf)

    pdf = _PeriodPDF(p.label, generated_at)
    pdf.alias_nb_pages()
    pdf.set_margins(13, 13, 13)
    pdf.set_auto_page_break(auto=True, margin=16)

    # PAGE 1
    pdf.add_page()
    _pdf_header_banner(
        pdf,
        f"Weekly Network Report: {p.label}",
        f"ISO Week (Mon-Sun UTC): {p.start:%Y-%m-%d} to {p.end:%Y-%m-%d} | {p.days_with_data}/7 days with data",
        f"Source: {srcs} | Generated: {generated_at}",
        status,
        partial_note=p.partial_note,
    )

    tile_y = 43.0 if p.partial_note else 40.0
    tile_w, tile_gap = 43.75, 3.0
    kpis = [
        ("Week Flows", f"{pf['flows']:,}", f"{p.days_with_data} of 7 UTC days", (0, 114, 178)),
        ("Unique Devices", f"{pf['devices']:,}", _format_delta_sub("vs prev wk", comp, "devices"), (99, 102, 241)),
        ("Outbound Traffic", format_bytes_auto(pf["outbound_bytes"]), _format_delta_sub("vs prev wk", comp, "outbound_bytes"), (217, 119, 6)),
        ("Week Alerts", f"{pf['total_alerts']:,}", f"Open:{pf['open_alerts']} Res:{pf['resolved_alerts']}", (213, 94, 0) if sevs["High"] else (0, 158, 115)),
    ]
    for idx, (lbl, val, sub, acc) in enumerate(kpis):
        _draw_kpi_tile(pdf, 13 + idx * (tile_w + tile_gap), tile_y, tile_w, 23.0, lbl, val, sub[:30], acc)

    pdf.set_y(tile_y + 29)
    _draw_section_heading(pdf, "Overall Status", STATUS_BADGE_STYLE[status][0])
    pdf.ln(1)
    pdf.set_x(15)
    pdf.set_font("Helvetica", "", 9.4)
    pdf.set_text_color(30, 41, 59)
    b_txt = f"{pf['busiest_day']['date_str']} ({_fmt_mib(pf['busiest_day']['total_bytes'])})" if pf.get("busiest_day") else "n/a"
    q_txt = f"{pf['quietest_day']['date_str']} ({_fmt_mib(pf['quietest_day']['total_bytes'])})" if pf.get("quietest_day") else "n/a"
    ov_line = (
        f"Overall status: {status} ({STATUS_BADGE_STYLE[status][1]}) - Across {p.days_with_data} active day(s) of "
        f"{p.label}, Network Watch observed {pf['flows']:,} valid flows ({_fmt_mib(pf['total_bytes'])}) and "
        f"{pf['total_alerts']:,} alert(s) ({sevs['High']} High, {sevs['Medium']} Medium, {sevs['Low']} Low). "
        f"Busiest day: {b_txt}; quietest day: {q_txt}."
    )
    pdf.multi_cell(180, 5.0, _pdf_safe(_sanitize_text(ov_line)), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)
    _draw_comparison_table(pdf, "Week vs Previous Week Comparison (UTC)", comp, prev_p.label)

    # PAGE 2: Daily Mon-Sun Bars + Mini Calendar Strip
    pdf.add_page()
    _draw_section_heading(pdf, "Daily Volume & Weekly Intensity Strip (UTC)", (0, 114, 178))
    pdf.ln(1.5)
    _embed_chart_with_caption(pdf, c_bars_buf, c_bars_cap, width_mm=182.0, max_height_mm=90.0)
    pdf.ln(6)
    _embed_chart_with_caption(pdf, c_strip_buf, c_strip_cap, width_mm=182.0, max_height_mm=56.0)

    # PAGE 3: Service Donut + Alerts per Day Stacked
    pdf.add_page()
    _draw_section_heading(pdf, "Services & Daily Alert Distribution", (99, 102, 241))
    pdf.ln(1.5)
    _embed_chart_with_caption(pdf, c_svc_buf, c_svc_cap, width_mm=182.0, max_height_mm=86.0)
    pdf.ln(6)
    _embed_chart_with_caption(pdf, c_alday_buf, c_alday_cap, width_mm=182.0, max_height_mm=78.0)

    # PAGE 4: Top 5 Talkers + 7-row Day-by-Day Table
    pdf.add_page()
    _embed_chart_with_caption(pdf, c_talk_buf, c_talk_cap, width_mm=182.0, max_height_mm=72.0)
    pdf.ln(4)
    _draw_section_heading(pdf, "Day-by-Day Table (Monday to Sunday UTC)", (0, 114, 178))
    pdf.ln(1)
    d_cols = [29, 16, 22, 14, 103]
    pdf.set_fill_color(241, 245, 249)
    pdf.set_x(13)
    pdf.set_font("Helvetica", "B", 8.1)
    pdf.set_text_color(15, 23, 42)
    for w, hdr in zip(d_cols, ["Date (UTC)", "Flows", "Volume", "Alerts", "Top Finding"]):
        pdf.cell(w, 6.0, _pdf_safe(hdr), border=1, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 7.8)
    for row in pf["daily_series"]:
        pdf.set_x(13)
        vol_s = format_bytes_auto(row["total_bytes"]) if row["has_data"] else "-"
        finding_s = _fit_cell_text(pdf, row["top_finding"], d_cols[4])
        vals = [f"{row['weekday']} {row['date_str']}", f"{row['flows']:,}", vol_s, f"{row['total_alerts']}", finding_s]
        for w, v in zip(d_cols, vals):
            pdf.cell(w, 5.4, _pdf_safe(v), border=1)
        pdf.ln()

    # PAGE 5: Top Alerts + Repeat Offenders + Routine/Backups + Next Steps + About + Glossary
    pdf.add_page()
    _draw_alert_cards(pdf, pf["top_alerts"])
    pdf.ln(1.5)
    _draw_section_heading(pdf, "Repeat Offenders & Backup Schedule Check", (0, 158, 115))
    pdf.ln(0.8)
    for r_item in pf["routine_items"][:4]:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178, 4.5, _pdf_safe(_sanitize_text(f"* {r_item}")), new_x="LMARGIN", new_y="NEXT")
    if pf["repeat_offenders"]:
        for rep in pf["repeat_offenders"][:3]:
            pdf.set_x(15)
            pdf.set_font("Helvetica", "", 8.8)
            pdf.multi_cell(178, 4.5, _pdf_safe(f"* Repeat host {rep['host']}: {rep['alerts_in_period']} alerts this week ({rep['history_episode_count']} day(s) in history: {', '.join(rep['history_days'][:4])})."), new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.multi_cell(178, 4.5, _pdf_safe("* No multi-day repeat offenders detected inside this week."), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(2.0)
    _draw_section_heading(pdf, "Recommended Next Steps", (0, 114, 178))
    pdf.ln(0.8)
    wk_steps = [
        f"Prioritize the top {min(3, pf['total_alerts'])} alert(s) listed above and confirm whether any outbound spikes were approved."
        if pf["total_alerts"] > 0
        else "Continue routine monitoring; zero security alerts fired during this week.",
        "Investigate any missing or deviated nightly backup days noted above.",
        "Review repeat offenders across consecutive days to separate legitimate scripts from policy risks.",
    ]
    for idx, ws in enumerate(wk_steps, start=1):
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178, 4.5, _pdf_safe(f"{idx}. {ws}"), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(2.0)
    _draw_about_and_glossary(pdf, pf)
    return bytes(pdf.output())


def _build_month_pdf(pf: dict[str, Any], source: Any, cfg: DetectionConfig, generated_at: str) -> bytes:
    """Build <=8-page A4 Monthly Network Report PDF."""
    p: Period = pf["period"]
    prev_p = previous_period(p, source=source)
    prev_f = period_facts(prev_p, source=source, config=cfg) if prev_p.has_data else None
    comp = compare_facts(pf, prev_f)
    sevs = pf["alerts_by_severity"]
    status = "Urgent" if sevs["High"] > 0 else ("Needs attention" if sevs["Medium"] > 0 else "Normal")
    srcs = ", ".join(pf["data_quality"]["source_files"]) or "database"

    c_trend_buf, c_trend_cap = render_chart_month_daily_trend(pf)
    c_cal_buf, c_cal_cap = render_chart_month_calendar_heatmap(pf, source=source)
    c_wk_buf, c_wk_cap = render_chart_month_weekly_bars(pf)
    c_svc_buf, c_svc_cap = _render_donut_from_slices(pf["service_slices"], pf["total_bytes"], f"Traffic Share by Service - {p.label}")
    c_al_buf, c_al_cap = render_chart_alerts_summary({"all_alerts": pf["all_alerts"], "severity_counts": sevs})
    c_susp_buf, c_susp_cap = render_chart_month_suspicious_hosts(pf)

    pdf = _PeriodPDF(p.label, generated_at)
    pdf.alias_nb_pages()
    pdf.set_margins(13, 13, 13)
    pdf.set_auto_page_break(auto=True, margin=16)

    # PAGE 1: Header + Status + KPIs + Takeaways + Comparison Table
    pdf.add_page()
    _pdf_header_banner(
        pdf,
        f"Monthly Network Report: {p.label}",
        f"Calendar Month (UTC): {p.start:%Y-%m-%d} to {p.end:%Y-%m-%d} | {p.days_with_data} of {p.days_in_period} days",
        f"Source: {srcs} | Generated: {generated_at}",
        status,
        partial_note=p.partial_note,
    )

    tile_y = 43.0 if p.partial_note else 40.0
    tile_w, tile_gap = 43.75, 3.0
    kpis = [
        ("Month Flows", f"{pf['flows']:,}", f"{p.days_with_data}/{p.days_in_period} UTC days", (0, 114, 178)),
        ("Unique Devices", f"{pf['devices']:,}", _format_delta_sub("vs prev mo", comp, "devices"), (99, 102, 241)),
        ("Outbound Traffic", format_bytes_auto(pf["outbound_bytes"]), _format_delta_sub("vs prev mo", comp, "outbound_bytes"), (217, 119, 6)),
        ("Month Alerts", f"{pf['total_alerts']:,}", f"H:{sevs['High']} M:{sevs['Medium']} L:{sevs['Low']}", (213, 94, 0) if sevs["High"] else (0, 158, 115)),
    ]
    for idx, (lbl, val, sub, acc) in enumerate(kpis):
        _draw_kpi_tile(pdf, 13 + idx * (tile_w + tile_gap), tile_y, tile_w, 23.0, lbl, val, sub[:30], acc)

    pdf.set_y(tile_y + 28)
    _draw_section_heading(pdf, "Key Takeaways", STATUS_BADGE_STYLE[status][0])
    pdf.ln(0.8)
    b_rel = pf["backup_reliability"]
    st_map = pf["alerts_by_status"]
    takeaways = [
        f"Overall status: {status} ({STATUS_BADGE_STYLE[status][1]}) - {pf['flows']:,} valid flows moved {_fmt_mib(pf['total_bytes'])} with {pf['total_alerts']:,} alert(s) ({sevs['High']} High, {sevs['Medium']} Medium, {sevs['Low']} Low).",
        f"Alert triage status: {st_map.get('Open', 0)} Open, {st_map.get('Investigating', 0)} Investigating, {st_map.get('Resolved', 0)} Resolved, {st_map.get('False Positive', 0)} False Positive.",
        f"Backup reliability: {len(b_rel['verified_days'])} verified day(s), {len(b_rel['deviation_days'])} deviation(s), {len(b_rel['missing_days'])} missing backup day(s).",
    ]
    if p.partial_note:
        takeaways.append(f"Partial month notice: {p.partial_note}. Comparisons against previous months reflect incomplete data.")
    if pf["repeat_offenders"]:
        rep = pf["repeat_offenders"][0]
        takeaways.append(f"Top repeat offender: {rep['host']} triggered alerts across {rep['history_episode_count']} separate days ({', '.join(rep['history_days'][:5])}).")
    for tk in takeaways[:5]:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "B", 9.0)
        pdf.set_text_color(0, 114, 178)
        pdf.cell(4.2, 4.8, "*")
        pdf.set_font("Helvetica", "", 8.9)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(174, 4.7, _pdf_safe(_sanitize_text(tk)), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.0)

    pdf.ln(2)
    _draw_comparison_table(pdf, "Month vs Previous Month Comparison (UTC)", comp, prev_p.label)

    # PAGE 2: Daily Trend + Calendar Heatmap
    pdf.add_page()
    _draw_section_heading(pdf, "Monthly Daily Trend & Activity Calendar (UTC)", (0, 114, 178))
    pdf.ln(1.5)
    _embed_chart_with_caption(pdf, c_trend_buf, c_trend_cap, width_mm=182.0, max_height_mm=84.0)
    pdf.ln(5)
    _embed_chart_with_caption(pdf, c_cal_buf, c_cal_cap, width_mm=182.0, max_height_mm=92.0)

    # PAGE 3: Weekly Totals + Service Donut
    pdf.add_page()
    _draw_section_heading(pdf, "Weekly Breakdown & Services", (99, 102, 241))
    pdf.ln(1.5)
    _embed_chart_with_caption(pdf, c_wk_buf, c_wk_cap, width_mm=182.0, max_height_mm=80.0)
    pdf.ln(6)
    _embed_chart_with_caption(pdf, c_svc_buf, c_svc_cap, width_mm=182.0, max_height_mm=88.0)

    # PAGE 4: Alerts by Severity/Kind + Top Suspicious Hosts
    pdf.add_page()
    _draw_section_heading(pdf, "Monthly Alert Mix & Top Suspicious Hosts", (213, 94, 0))
    pdf.ln(1.5)
    _embed_chart_with_caption(pdf, c_al_buf, c_al_cap, width_mm=182.0, max_height_mm=72.0)
    pdf.ln(6)
    _embed_chart_with_caption(pdf, c_susp_buf, c_susp_cap, width_mm=182.0, max_height_mm=82.0)

    # PAGE 5: Weekly Table + Top 5 Spikes + Backup Reliability
    pdf.add_page()
    _draw_section_heading(pdf, "Weekly Summary Table (Days Strictly Within Month)", (0, 114, 178))
    pdf.ln(1)
    w_cols = [38, 28, 30, 26, 38, 24]
    pdf.set_fill_color(241, 245, 249)
    pdf.set_x(13)
    pdf.set_font("Helvetica", "B", 8.2)
    pdf.set_text_color(15, 23, 42)
    for w, hdr in zip(w_cols, ["ISO Week", "Month Days", "Active Days", "Flows", "Volume", "Alerts"]):
        pdf.cell(w, 5.8, _pdf_safe(hdr), border=1, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 8.1)
    for wk in pf["weekly_totals"]:
        pdf.set_x(13)
        for w, v in zip(w_cols, [wk["week_label"], str(wk["days_in_month"]), str(wk["days_with_data"]), f"{wk['flows']:,}", format_bytes_auto(wk["total_bytes"]), str(wk["alerts"])]):
            pdf.cell(w, 5.3, _pdf_safe(v), border=1)
        pdf.ln()

    pdf.ln(4)
    _draw_section_heading(pdf, "Top 5 Traffic Spikes (UTC)", (217, 119, 6))
    pdf.ln(1)
    s_cols = [42, 40, 56, 46]
    pdf.set_fill_color(241, 245, 249)
    pdf.set_x(13)
    pdf.set_font("Helvetica", "B", 8.2)
    for w, hdr in zip(s_cols, ["Date (UTC)", "Flows", "Volume", "Alerts"]):
        pdf.cell(w, 5.8, _pdf_safe(hdr), border=1, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 8.1)
    for sp in pf["top_spikes"]:
        pdf.set_x(13)
        for w, v in zip(s_cols, [sp["date_str"], f"{sp['flows']:,}", format_bytes_auto(sp["total_bytes"]), str(sp["alerts"])]):
            pdf.cell(w, 5.3, _pdf_safe(v), border=1)
        pdf.ln()

    pdf.ln(4)
    _draw_section_heading(pdf, "Backup Reliability & Recurring Routines", (0, 158, 115))
    pdf.ln(1)
    for r_line in pf["routine_items"] or ["No scheduled backup checks matched this month."]:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(178, 4.6, _pdf_safe(_sanitize_text(f"* {r_line}")), new_x="LMARGIN", new_y="NEXT")

    # PAGE 6: Top 3 Alert Cards + Monthly Alerts Table + Repeat Offenders + Recommended Next Steps + About + Glossary
    pdf.add_page()
    _draw_alert_cards(pdf, pf["top_alerts"])

    if pf["all_alerts"]:
        pdf.ln(1.5)
        _draw_section_heading(pdf, "Monthly Incidents Summary (UTC)", (0, 114, 178))
        pdf.ln(0.8)
        m_cols = [21, 16, 38, 46, 63]
        pdf.set_fill_color(241, 245, 249)
        pdf.set_x(13)
        pdf.set_font("Helvetica", "B", 7.8)
        pdf.set_text_color(15, 23, 42)
        for w, hdr in zip(m_cols, ["Date", "Severity", "Kind", "Host -> Dest", "Detail"]):
            pdf.cell(w, 5.4, _pdf_safe(hdr), border=1, fill=True)
        pdf.ln()
        pdf.set_font("Helvetica", "", 7.4)
        for item in pf["all_alerts"][:12]:
            al = _normalize_alert_entry(item)
            if pdf.get_y() > 268:
                pdf.add_page()
                pdf.set_font("Helvetica", "", 7.4)
            pdf.set_x(13)
            vals = [
                al["start_str"][:10],
                al["severity"],
                _fit_cell_text(pdf, al["kind"], m_cols[2]),
                _fit_cell_text(pdf, f"{al['host']} -> {al['dst_ip']}", m_cols[3]),
                _fit_cell_text(pdf, al["reason"], m_cols[4]),
            ]
            for w, v in zip(m_cols, vals):
                pdf.cell(w, 4.9, _pdf_safe(v), border=1)
            pdf.ln()

    if pf["repeat_offenders"]:
        pdf.ln(2.0)
        _draw_section_heading(pdf, "Repeat Offenders Seen in This Month", (213, 94, 0))
        pdf.ln(0.8)
        for rep in pf["repeat_offenders"][:6]:
            pdf.set_x(15)
            pdf.set_font("Helvetica", "", 8.8)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(
                178,
                4.6,
                _pdf_safe(
                    f"* {rep['host']}: {rep['alerts_in_period']} alert(s) this month; "
                    f"{rep['history_episode_count']} episode day(s) across history ({', '.join(rep['history_days'][:6])})."
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )
    pdf.ln(2.0)
    _draw_section_heading(pdf, "Alert Status Breakdown & Recommended Next Steps", (0, 114, 178))
    pdf.ln(0.8)
    pdf.set_x(15)
    pdf.set_font("Helvetica", "", 8.7)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(
        178,
        4.5,
        _pdf_safe(
            f"Triage counts (UTC): Open={st_map.get('Open', 0)}, Investigating={st_map.get('Investigating', 0)}, "
            f"Resolved={st_map.get('Resolved', 0)}, False Positive={st_map.get('False Positive', 0)}."
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    mo_steps = [
        "Close or investigate remaining open High-severity alerts (using line-level evidence above) before month closeout.",
        "Follow up with backup owners on any deviation or missing nightly backup dates.",
        "Confirm recurring multi-week upload destinations so authorized jobs can be separated from unusual uploads.",
    ]
    for idx, ms in enumerate(mo_steps, start=1):
        pdf.set_x(15)
        pdf.set_font("Helvetica", "", 8.7)
        pdf.multi_cell(178, 4.5, _pdf_safe(f"{idx}. {ms}"), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(2.0)
    _draw_about_and_glossary(pdf, pf)
    return bytes(pdf.output())


def render_period_pdf_bytes(
    period_or_kind: Any,
    anchor: Any = None,
    source: Any = None,
    *,
    config: DetectionConfig | None = None,
    db_alerts: list[dict[str, Any]] | None = None,
    allow_empty: bool = False,
) -> bytes:
    """Render a tailored Day (<=6p), Week (<=6p), or Month (<=8p) Executive PDF for a single Period."""
    if not HAS_PERIOD_VIEWS:
        raise RuntimeError("period_views module is required to build period-specific PDFs.")

    cfg = config or DetectionConfig()
    if isinstance(period_or_kind, Period):
        period_obj = resolve_period(period_or_kind.kind, period_or_kind.start, source=source) if source is not None else period_or_kind
    else:
        period_obj = resolve_period(str(period_or_kind), anchor, source=source)

    pf = period_facts(period_obj, source=source, config=cfg, db_alerts=db_alerts)
    if not pf["has_data"] and not allow_empty:
        raise ValueError(f"No data for this period ({period_obj.label}).")

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if period_obj.kind == "day":
        return _build_day_pdf(pf, source, cfg, generated_at)
    if period_obj.kind == "week":
        return _build_week_pdf(pf, source, cfg, generated_at)
    return _build_month_pdf(pf, source, cfg, generated_at)


def write_period_pdf(
    path: Path,
    period_or_kind: Any,
    anchor: Any = None,
    source: Any = None,
    *,
    config: DetectionConfig | None = None,
    db_alerts: list[dict[str, Any]] | None = None,
) -> bytes:
    """Render and write a period-specific Executive PDF to disk, refusing empty periods."""
    pdf_bytes = render_period_pdf_bytes(
        period_or_kind,
        anchor=anchor,
        source=source,
        config=config,
        db_alerts=db_alerts,
        allow_empty=False,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pdf_bytes)
    return pdf_bytes


def batch_export_period_pdfs(
    month_spec: str,
    out_dir: Path,
    source: Any = None,
    *,
    config: DetectionConfig | None = None,
    db_alerts: list[dict[str, Any]] | None = None,
    progress_cb: Any = None,
) -> list[Path]:
    """
    Generate daily, overlapping ISO weekly, and monthly PDFs for a calendar month.

    Skips days/weeks without data. Raises ValueError if the month itself has no data.
    """
    if not HAS_PERIOD_VIEWS:
        raise RuntimeError("period_views module is required for batch period PDF export.")

    mode, start_d, _, _ = parse_period_spec(month_spec)
    if mode != "month" or start_d is None:
        raise ValueError(f"Batch export expects a month specifier like 'month:2026-11', got '{month_spec}'.")

    cfg = config or DetectionConfig()
    month_p = resolve_period("month", start_d, source=source)
    if not month_p.has_data:
        raise ValueError(f"No data for batch period {month_p.label}.")

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    # 1. All active days in the month
    cur = month_p.start
    seen_weeks: list[tuple[int, int]] = []
    while cur <= month_p.end:
        iy, iw, _ = cur.isocalendar()
        if (iy, iw) not in seen_weeks:
            seen_weeks.append((iy, iw))
        day_p = resolve_period("day", cur, source=source)
        if day_p.has_data:
            dest = out_dir / f"network-watch_{day_p.slug}.pdf"
            write_period_pdf(dest, day_p, source=source, config=cfg, db_alerts=db_alerts)
            written.append(dest)
            if progress_cb:
                progress_cb(f"Created {dest.name} ({day_p.label})")
        cur += timedelta(days=1)

    # 2. All active ISO weeks overlapping the month
    for iy, iw in seen_weeks:
        wk_p = resolve_period("week", f"{iy:04d}-W{iw:02d}", source=source)
        if wk_p.has_data:
            dest = out_dir / f"network-watch_{wk_p.slug}.pdf"
            write_period_pdf(dest, wk_p, source=source, config=cfg, db_alerts=db_alerts)
            written.append(dest)
            if progress_cb:
                progress_cb(f"Created {dest.name} ({wk_p.label})")

    # 3. Month PDF itself
    m_dest = out_dir / f"network-watch_{month_p.slug}.pdf"
    write_period_pdf(m_dest, month_p, source=source, config=cfg, db_alerts=db_alerts)
    written.append(m_dest)
    if progress_cb:
        progress_cb(f"Created {m_dest.name} ({month_p.label})")

    return written
