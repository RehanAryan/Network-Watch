"""Enterprise SOC design system, Lucide SVG icons, global command bar, Plotly theme, and state helpers."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from html import escape
from ipaddress import ip_network
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from config import CONFIG_PATH, DATA_DIR, DEFAULT_DB_PATH, DEFAULT_FLOWS_CSV, DetectionConfig, load_config
from database import init_db, query_alerts, record_ingestion, upsert_alerts
from flows import Export, internal, read, read_bytes
from live_monitor import LiveMonitor
from rules import MIB, ScanDiagnostics, scan_with_diagnostics
from threat_intelligence import ThreatIntelligenceService, credential_status_summary
from workspace import append_audit, get_current_workspace, workspace_config_path, workspace_db_path

# Shared SOC design tokens matching report.css
DESIGN_TOKENS: dict[str, str] = {
    "bg_main": "#0b1220",
    "bg_sidebar": "#0e1628",
    "bg_card": "#111a2e",
    "bg_elevated": "#16213a",
    "bg_hover": "#1d2b4a",
    "bg_input": "#0f172a",
    "border_subtle": "rgba(255, 255, 255, 0.08)",
    "border_strong": "rgba(148, 163, 184, 0.22)",
    "cyan": "#38bdf8",
    "indigo": "#6366f1",
    "green": "#22c55e",
    "amber": "#f59e0b",
    "red": "#ef4444",
    "text_main": "#e2e8f0",
    "text_muted": "#94a3b8",
    "shadow_card": "0 8px 24px rgba(2, 6, 23, 0.34)",
    "grid_color": "rgba(255, 255, 255, 0.06)",
    "legend_bg": "rgba(17, 26, 46, 0.78)",
    "delta_up_fg": "#fcd34d",
    "delta_up_bg": "rgba(245, 158, 11, 0.16)",
    "delta_down_fg": "#86efac",
    "delta_down_bg": "rgba(34, 197, 94, 0.16)",
    "badge_crit_fg": "#fecaca",
    "badge_crit_bg": "rgba(239, 68, 68, 0.24)",
    "badge_high_fg": "#fca5a5",
    "badge_high_bg": "rgba(239, 68, 68, 0.16)",
    "badge_med_fg": "#fcd34d",
    "badge_med_bg": "rgba(245, 158, 11, 0.16)",
    "badge_low_fg": "#7dd3fc",
    "badge_low_bg": "rgba(56, 189, 248, 0.16)",
    "badge_ok_fg": "#86efac",
    "badge_ok_bg": "rgba(34, 197, 94, 0.16)",
    "badge_muted_fg": "#cbd5e1",
    "badge_muted_bg": "rgba(148, 163, 184, 0.14)",
    "font_family": 'Inter, "Segoe UI", system-ui, -apple-system, sans-serif',
}

LIGHT_TOKENS: dict[str, str] = {
    "bg_main": "#f1f5f9",
    "bg_sidebar": "#ffffff",
    "bg_card": "#ffffff",
    "bg_elevated": "#f8fafc",
    "bg_hover": "#e0f2fe",
    "bg_input": "#ffffff",
    "border_subtle": "rgba(15, 23, 42, 0.10)",
    "border_strong": "rgba(15, 23, 42, 0.20)",
    "cyan": "#0284c7",
    "indigo": "#4f46e5",
    "green": "#15803d",
    "amber": "#b45309",
    "red": "#dc2626",
    "text_main": "#0f172a",
    "text_muted": "#475569",
    "shadow_card": "0 4px 16px rgba(15, 23, 42, 0.08)",
    "grid_color": "rgba(15, 23, 42, 0.08)",
    "legend_bg": "rgba(255, 255, 255, 0.90)",
    "delta_up_fg": "#b45309",
    "delta_up_bg": "rgba(217, 119, 6, 0.12)",
    "delta_down_fg": "#15803d",
    "delta_down_bg": "rgba(22, 163, 74, 0.12)",
    "badge_crit_fg": "#991b1b",
    "badge_crit_bg": "rgba(220, 38, 38, 0.14)",
    "badge_high_fg": "#b91c1c",
    "badge_high_bg": "rgba(220, 38, 38, 0.10)",
    "badge_med_fg": "#92400e",
    "badge_med_bg": "rgba(217, 119, 6, 0.12)",
    "badge_low_fg": "#0369a1",
    "badge_low_bg": "rgba(2, 132, 199, 0.12)",
    "badge_ok_fg": "#166534",
    "badge_ok_bg": "rgba(22, 163, 74, 0.12)",
    "badge_muted_fg": "#475569",
    "badge_muted_bg": "rgba(100, 116, 139, 0.12)",
    "font_family": 'Inter, "Segoe UI", system-ui, -apple-system, sans-serif',
}


def theme_tokens(mode: str | None = None) -> dict[str, str]:
    """Active design tokens for the session theme (dark default, light optional)."""
    active = str(mode or st.session_state.get("ui_theme_mode") or "dark").lower()
    return LIGHT_TOKENS if active == "light" else DESIGN_TOKENS


def load_user_preferences() -> dict[str, Any]:
    """Load persisted UI preferences for the current workspace ({} if none)."""
    try:
        from database import load_setting

        prefs = load_setting("ui_preferences", default={}, db_path=workspace_db_path(DEFAULT_DB_PATH))
        return prefs if isinstance(prefs, dict) else {}
    except Exception:
        return {}


def save_user_preferences(prefs: dict[str, Any]) -> None:
    """Persist UI preferences (theme, timezone, density, range, refresh, notifications)."""
    try:
        from database import save_setting

        merged = {**load_user_preferences(), **prefs}
        save_setting("ui_preferences", merged, db_path=workspace_db_path(DEFAULT_DB_PATH))
        st.session_state["ui_prefs"] = merged
    except Exception:
        pass


def get_user_preferences() -> dict[str, Any]:
    cached = st.session_state.get("ui_prefs")
    if isinstance(cached, dict):
        return cached
    prefs = load_user_preferences()
    st.session_state["ui_prefs"] = prefs
    return prefs


def _pref_tz_name() -> str:
    tz_name = str(get_user_preferences().get("timezone") or "UTC").strip()
    return tz_name or "UTC"


def format_now_in_pref_tz() -> str:
    """Current time in the user's preferred display timezone (default UTC)."""
    from zoneinfo import ZoneInfo

    tz_name = _pref_tz_name()
    try:
        zone = ZoneInfo(tz_name)
    except Exception:
        zone = timezone.utc
        tz_name = "UTC"
    return datetime.now(zone).strftime(f"%Y-%m-%d %H:%M:%S {tz_name}")


def format_ts_in_pref_tz(value: Any) -> str:
    """Format a UTC timestamp string or datetime into the user's preferred timezone."""
    from zoneinfo import ZoneInfo

    if not value:
        return "—"
    tz_name = _pref_tz_name()
    try:
        zone = ZoneInfo(tz_name)
    except Exception:
        zone = timezone.utc
        tz_name = "UTC"
    try:
        if isinstance(value, datetime):
            dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        else:
            raw = str(value).strip().replace("Z", "+00:00")
            try:
                dt = datetime.fromisoformat(raw)
            except ValueError:
                dt = datetime.strptime(raw[:19], "%Y-%m-%d %H:%M:%S")
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(zone).strftime(f"%Y-%m-%d %H:%M:%S {tz_name}")
    except Exception:
        return str(value)[:19]


def skeleton_placeholder(bars: int = 3):
    """Render skeleton loading bars; caller clears via ``placeholder.empty()``."""
    placeholder = st.empty()
    widths = [92, 70, 84, 55, 78]
    bars_html = "".join(
        f'<div class="skeleton-bar" style="width:{widths[i % len(widths)]}%;"></div>' for i in range(max(1, bars))
    )
    placeholder.markdown(
        f'<div class="soc-card" aria-label="Loading">{bars_html}</div>',
        unsafe_allow_html=True,
    )
    return placeholder


def skeleton_cards(count: int = 4):
    """Render skeleton KPI cards placeholder; caller clears via ``placeholder.empty()``."""
    placeholder = st.empty()
    cards = "".join(
        '<div class="kpi-card" style="flex:1;min-width:160px;">'
        '<div class="skeleton-bar" style="width:45%;height:10px;margin:0 0 12px 0;"></div>'
        '<div class="skeleton-bar" style="width:65%;height:22px;margin:0 0 10px 0;"></div>'
        '<div class="skeleton-bar" style="width:80%;height:10px;margin:0;"></div>'
        "</div>"
        for _ in range(max(1, count))
    )
    placeholder.markdown(
        f'<div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px;" aria-label="Loading metrics">{cards}</div>',
        unsafe_allow_html=True,
    )
    return placeholder


def empty_state(
    title: str,
    message: str,
    *,
    icon: str = "database",
    action_label: str | None = None,
    action_nav: str | None = None,
    action_key: str | None = None,
) -> None:
    """Consistent empty state with icon, helpful message, and optional navigation CTA (never blank)."""
    t = theme_tokens()
    st.markdown(
        f"""
        <div class="soc-card" style="text-align:center;padding:30px 20px;">
            <div class="ds-icon" style="margin:0 auto 10px;">{lucide_svg(icon, size=24, color=t["cyan"])}</div>
            <div style="font-weight:700;font-size:1.02rem;color:{t['text_main']};">{escape(title)}</div>
            <div style="color:{t['text_muted']};font-size:0.86rem;margin-top:5px;max-width:560px;margin-left:auto;margin-right:auto;">{escape(message)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if action_label and action_nav:
        _, mid, _ = st.columns([1.4, 1.2, 1.4])
        with mid:
            if st.button(action_label, key=action_key or f"empty_cta_{action_nav}", type="primary", width="stretch"):
                st.session_state["nav_jump"] = action_nav
                st.rerun()


def error_state(title: str, message: str, *, retry_key: str = "retry_btn") -> None:
    """Render a non-blank friendly error card with working Retry action."""
    t = theme_tokens()
    st.markdown(
        f"""
        <div class="soc-card" style="border-left:3px solid {t['red']};padding:18px 20px;">
            <div style="display:flex;align-items:center;gap:10px;">
                {lucide_svg("alert-circle", size=20, color=t["red"])}
                <div>
                    <div style="font-weight:700;color:{t['text_main']};">{escape(title)}</div>
                    <div style="font-size:0.85rem;color:{t['text_muted']};margin-top:3px;">{escape(message)}</div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if st.button("Retry", key=retry_key):
        st.rerun()


def render_active_filters(active_items: list[str], *, clear_key: str) -> bool:
    """Display active filter pills and a Clear Filters button. Returns True if cleared."""
    t = theme_tokens()
    c_pills, c_btn = st.columns([4.2, 0.9])
    with c_pills:
        if active_items:
            pills = "".join(
                f'<span class="meta-chip" style="border-color:{t["cyan"]};">{escape(item)}</span>'
                for item in active_items
            )
            st.markdown(
                f'<div style="display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:4px 0 8px;">'
                f'<span style="font-size:0.78rem;font-weight:600;color:{t["text_muted"]};">Active filters:</span>'
                f'{pills}</div>',
                unsafe_allow_html=True,
            )
        else:
            st.caption("Active filters: none (showing all records in scope)")
    with c_btn:
        return bool(st.button("Clear Filters", key=clear_key, width="stretch", disabled=not active_items))


def build_notifications(
    alerts: list[dict[str, Any]],
    sources: list[dict[str, Any]],
    *,
    export: Any = None,
    prefs: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Derive in-app notifications from real data (alerts, source failures, ingestion).

    Pure helper (testable): respects notification preferences when supplied.
    """
    prefs = prefs or {}
    notes: list[dict[str, Any]] = []
    if prefs.get("notify_critical_alerts", True):
        for a in alerts or []:
            sev = str(a.get("severity") or "")
            prio = str(a.get("priority_label") or "")
            if (sev in ("Critical", "High") or prio == "Critical") and a.get("status") in ("Open", "Investigating"):
                tag = "Critical" if (sev == "Critical" or prio == "Critical") else "High"
                notes.append(
                    {
                        "id": f"alert:{a.get('alert_id')}",
                        "kind": "critical_alert",
                        "title": f"{tag} alert {a.get('alert_id')}",
                        "detail": f"{a.get('alert_category', '')} — {a.get('src_ip', '')} -> {a.get('dst_ip', '')}",
                        "time": str(a.get("timestamp") or ""),
                        "alert_id": a.get("alert_id"),
                    }
                )
    if prefs.get("notify_connection_failures", True):
        for s in sources or []:
            if s.get("status") == "failed":
                err_txt = str(s.get("last_error") or "").strip()
                host_port = f"{s.get('host', '')}:{s.get('port', '')}".strip(":")
                detail = f"{host_port} — {err_txt}" if err_txt else host_port
                notes.append(
                    {
                        "id": f"source:{s.get('id')}",
                        "kind": "connection_failure",
                        "title": f"Connection failed: {s.get('name') or s.get('source_type', 'source')}",
                        "detail": detail,
                        "time": str(s.get("updated_at") or ""),
                    }
                )
    if prefs.get("notify_ingestion_warnings", True) and export is not None:
        invalid = int(getattr(export, "invalid_count", 0) or 0)
        records = int(getattr(export, "records", 0) or 0)
        if records and invalid / max(1, records) > 0.05:
            notes.append(
                {
                    "id": "ingestion:data_quality",
                    "kind": "ingestion_warning",
                    "title": "Data ingestion warning",
                    "detail": f"{invalid:,} invalid rows out of {records:,} in the current dataset.",
                    "time": "",
                }
            )
    return notes


def global_search(
    term: str,
    *,
    alerts: list[dict[str, Any]],
    ips: list[str],
    sources: list[dict[str, Any]],
    limit: int = 8,
) -> dict[str, list[Any]]:
    """Search alerts, devices/IPs and network sources by a single term."""
    needle = str(term or "").strip().lower()
    if not needle:
        return {"alerts": [], "devices": [], "sources": []}
    matched_alerts = [
        a
        for a in (alerts or [])
        if needle in str(a.get("alert_id", "")).lower()
        or needle in str(a.get("src_ip", "")).lower()
        or needle in str(a.get("dst_ip", "")).lower()
        or needle in str(a.get("detection_reason", "")).lower()
        or needle in str(a.get("protocol", "")).lower()
        or needle in str(a.get("ports_summary", "")).lower()
        or needle in str(a.get("alert_category", "")).lower()
        or needle in str(a.get("assignee", "")).lower()
    ][:limit]
    matched_devices = [ip for ip in dict.fromkeys(ips or []) if needle in str(ip).lower()][:limit]
    matched_sources = [
        s
        for s in (sources or [])
        if needle in str(s.get("name", "")).lower()
        or needle in str(s.get("host", "")).lower()
        or needle in str(s.get("source_type", "")).lower()
        or needle in str(s.get("port", "")).lower()
    ][:limit]
    return {"alerts": matched_alerts, "devices": matched_devices, "sources": matched_sources}


def global_search_extended(
    term: str,
    *,
    alerts: list[dict[str, Any]],
    ips: list[str],
    sources: list[dict[str, Any]],
    flows: list[Any] | None = None,
    device_records: list[dict[str, Any]] | None = None,
    limit: int = 8,
) -> dict[str, list[Any]]:
    """Extended global search covering IPs, Devices, Ports, Protocols, Alerts, and Network Sources."""
    base = global_search(term, alerts=alerts, ips=ips, sources=sources, limit=limit)
    needle = str(term or "").strip().lower()
    if not needle:
        return {**base, "ports": [], "protocols": [], "named_devices": []}

    from traffic_views import infer_service

    ports_seen: dict[int, int] = {}
    protos_seen: dict[str, int] = {}
    for f in flows or []:
        port_str = str(getattr(f, "port", ""))
        src_port_str = str(getattr(f, "src_port", ""))
        svc_name = infer_service(int(getattr(f, "port", 0) or 0))[0].lower()
        if needle in port_str or needle in src_port_str or needle in svc_name:
            p = int(getattr(f, "port", 0) or 0)
            ports_seen[p] = ports_seen.get(p, 0) + 1
        proto = str(getattr(f, "protocol", "") or "")
        if needle in proto.lower() or (needle == "dns" and int(getattr(f, "port", 0) or 0) == 53):
            label = "DNS (UDP/53)" if (needle == "dns" and int(getattr(f, "port", 0) or 0) == 53) else proto
            protos_seen[label] = protos_seen.get(label, 0) + 1

    for a in alerts or []:
        ps = str(a.get("ports_summary", "") or a.get("port", ""))
        if needle in ps.lower():
            try:
                p_int = int(a.get("port") or 0)
                if p_int > 0:
                    ports_seen.setdefault(p_int, 1)
            except (TypeError, ValueError):
                pass
        ap = str(a.get("protocol", "") or "")
        if needle in ap.lower():
            protos_seen.setdefault(ap, 1)

    matched_named_devices: list[dict[str, Any]] = []
    seen_dev_ips: set[str] = set()
    for d in device_records or []:
        ip_s = str(d.get("ip", ""))
        nm_s = str(d.get("name", ""))
        dt_s = str(d.get("device_type", ""))
        if needle in ip_s.lower() or needle in nm_s.lower() or needle in dt_s.lower():
            if ip_s not in seen_dev_ips:
                seen_dev_ips.add(ip_s)
                matched_named_devices.append(d)
                if len(matched_named_devices) >= limit:
                    break

    matched_ports = [
        {"port": p, "service": infer_service(p)[0], "flows": cnt}
        for p, cnt in sorted(ports_seen.items(), key=lambda kv: -kv[1])[:limit]
    ]
    matched_protocols = [
        {"protocol": pr, "flows": cnt}
        for pr, cnt in sorted(protos_seen.items(), key=lambda kv: -kv[1])[:limit]
    ]
    return {
        **base,
        "ports": matched_ports,
        "protocols": matched_protocols,
        "named_devices": matched_named_devices,
    }


# Lucide SVG inner paths (24x24 viewBox, stroke-width 1.8)
LUCIDE_PATHS: dict[str, str] = {
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    "shield-alert": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    "layout-dashboard": '<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>',
    "activity": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "bar-chart-2": '<line x1="18" x2="18" y1="20" y2="10"/><line x1="12" x2="12" y1="20" y2="4"/><line x1="6" x2="6" y1="20" y2="14"/>',
    "trending-up": '<polyline points="22 7 13.5 15.5 8.5 10.5 2 17"/><polyline points="16 7 22 7 22 13"/>',
    "network": '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>',
    "upload-cloud": '<path d="M4 14.899A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.5 8.242"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/>',
    "globe": '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
    "alert-triangle": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    "alert-circle": '<circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/>',
    "check-circle": '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>',
    "x-circle": '<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "search-check": '<path d="m8 11 2 2 4-4"/><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "history": '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
    "sliders": '<line x1="4" x2="4" y1="21" y2="14"/><line x1="4" x2="4" y1="10" y2="3"/><line x1="12" x2="12" y1="21" y2="12"/><line x1="12" x2="12" y1="8" y2="3"/><line x1="20" x2="20" y1="21" y2="16"/><line x1="20" x2="20" y1="12" y2="3"/><line x1="2" x2="6" y1="14" y2="14"/><line x1="10" x2="14" y1="8" y2="8"/><line x1="18" x2="22" y1="16" y2="16"/>',
    "settings": '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
    "server": '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>',
    "radio": '<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/>',
    "user-check": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><polyline points="16 11 18 13 22 9"/>',
    "user": '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
    "calendar": '<rect width="18" height="18" x="3" y="4" rx="2" ry="2"/><line x1="16" x2="16" y1="2" y2="6"/><line x1="8" x2="8" y1="2" y2="6"/><line x1="3" x2="21" y1="10" y2="10"/>',
    "database": '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/>',
    "file-text": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/>',
    "bell": '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    "filter": '<polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/>',
    "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>',
    "refresh-cw": '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
    "lock": '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "cpu": '<rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>',
    "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    "arrow-up-right": '<path d="M7 7h10v10"/><path d="M7 17 17 7"/>',
    "radar": '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/><path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/><path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/><path d="M12 18h.01"/><path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/>',
    "command": '<path d="M15 6v12a3 3 0 1 0 3-3H6a3 3 0 1 1-3-3V6a3 3 0 1 0 3-3h12a3 3 0 1 1 3 3"/>',
    "compass": '<circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/>',
    "bookmark": '<path d="m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z"/>',
    "list-checks": '<path d="m3 17 2 2 4-4"/><path d="m3 7 2 2 4-4"/><path d="M13 6h8"/><path d="M13 12h8"/><path d="M13 18h8"/>',
    "keyboard": '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="M6 8h.01"/><path d="M10 8h.01"/><path d="M14 8h.01"/><path d="M18 8h.01"/><path d="M6 12h.01"/><path d="M18 12h.01"/><path d="M7 16h10"/>',
    "printer": '<polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect width="12" height="8" x="6" y="14"/>',
    "gauge": '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>',
    "link": '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
    "mail": '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>',
}

# Exact 10 Enterprise SOC sidebar navigation items (internal keys keep Calendar/Overview compatibility)
NAV_ICONS: list[tuple[str, str]] = [
    ("Overview", "layout-dashboard"),
    ("Calendar", "calendar"),
    ("Network Analytics", "bar-chart-2"),
    ("Detected Alerts", "shield-alert"),
    ("Triage Summary", "search-check"),
    ("Historical Trends", "history"),
    ("Devices & Assets", "server"),
    ("Network Sources", "network"),
    ("Reports", "file-text"),
    ("Settings", "settings"),
]

NAV_LABELS: dict[str, str] = {
    "Overview": "Overview",
    "Calendar": "Calendar (UTC)",
    "Network Analytics": "Network Analytics",
    "Detected Alerts": "Detected Alerts",
    "Triage Summary": "Triage Summary",
    "Historical Trends": "Historical Trends",
    "Devices & Assets": "Devices & Assets",
    "Network Sources": "Network Sources",
    "Reports": "Reports",
    "Settings": "Settings",
}


def lucide_svg(name: str, size: int = 16, color: str = "currentColor") -> str:
    """Return an inline Lucide SVG icon string."""
    inner = LUCIDE_PATHS.get(name, LUCIDE_PATHS["shield"])
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.8" '
        f'stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;">{inner}</svg>'
    )


def _sidebar_icon_css(collapsed: bool = False) -> str:
    """Generate CSS ::before Lucide SVG mask rules + collapsed hover tooltips for sidebar nav items."""
    t = theme_tokens()
    rules: list[str] = []
    for idx, (nav_key, icon_name) in enumerate(NAV_ICONS, start=1):
        inner = LUCIDE_PATHS.get(icon_name, LUCIDE_PATHS["shield"])
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" '
            f'viewBox="0 0 24 24" fill="none" stroke="#94A3B8" stroke-width="1.9" '
            f'stroke-linecap="round" stroke-linejoin="round">{inner}</svg>'
        )
        encoded = quote(svg)
        display_label = NAV_LABELS.get(nav_key, nav_key).replace('"', "'")
        margin_right = "0" if collapsed else "10px"
        icon_dim = "19px" if collapsed else "16px"
        rules.append(
            f"""
            section[data-testid="stSidebar"] div[role="radiogroup"] > label:nth-of-type({idx}) p::before {{
                content: "";
                display: inline-block;
                width: {icon_dim};
                height: {icon_dim};
                margin-right: {margin_right};
                vertical-align: -3px;
                background-color: currentColor;
                -webkit-mask: url("data:image/svg+xml,{encoded}") no-repeat center / contain;
                mask: url("data:image/svg+xml,{encoded}") no-repeat center / contain;
            }}
            """
        )
        if collapsed:
            rules.append(
                f"""
                section[data-testid="stSidebar"] div[role="radiogroup"] > label:nth-of-type({idx}):hover::after {{
                    content: "{display_label}";
                    position: fixed;
                    left: 74px;
                    transform: translateY(-2px);
                    z-index: 99999;
                    background: {t['bg_card']};
                    color: {t['text_main']};
                    border: 1px solid {t['cyan']};
                    border-radius: 8px;
                    padding: 5px 11px;
                    font-size: 0.78rem;
                    font-weight: 600;
                    white-space: nowrap;
                    box-shadow: {t['shadow_card']};
                    pointer-events: none;
                }}
                """
            )
    return "\n".join(rules)


def inject_soc_theme() -> None:
    """Apply enterprise SOC styling (dark default / light optional), collapsible sidebar & responsive rules."""
    collapsed = bool(st.session_state.get("sidebar_collapsed", False))
    sidebar_icons_css = _sidebar_icon_css(collapsed=collapsed)
    t = theme_tokens()
    _density = str(get_user_preferences().get("density") or st.session_state.get("ui_density") or "comfortable")
    _density_css = (
        ".block-container { padding-top: 0.6rem !important; } .soc-card, .kpi-card { padding: 13px 15px !important; }"
        if _density == "compact"
        else ""
    )
    _prefs_now = get_user_preferences()
    _font_css = "html { font-size: 17.5px !important; }" if str(_prefs_now.get("font_size") or "standard") == "large" else ""
    _motion_css = (
        ".kpi-card, .soc-card, .stButton > button, .stDownloadButton > button, "
        "section[data-testid=\"stSidebar\"] { transition: none !important; } "
        ".kpi-card:hover, .soc-card:hover { transform: none !important; } "
        ".skeleton-bar { animation: none !important; }"
        if bool(_prefs_now.get("reduce_motion"))
        else ""
    )
    _is_light = t is LIGHT_TOKENS
    _bg_glow = "rgba(2, 132, 199, 0.08)" if _is_light else "rgba(56, 189, 248, 0.11)"
    _collapsed_css = (
        f"""
        @media (min-width: 769px) {{
            section[data-testid="stSidebar"] {{
                width: 76px !important;
                min-width: 76px !important;
                max-width: 76px !important;
            }}
            section[data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {{
                padding-left: 0.45rem !important;
                padding-right: 0.45rem !important;
            }}
            section[data-testid="stSidebar"] .nw-hide-collapsed {{
                display: none !important;
            }}
            section[data-testid="stSidebar"] .brand-box {{
                justify-content: center;
                padding: 0.5rem 0.25rem;
            }}
            section[data-testid="stSidebar"] div[role="radiogroup"] > label {{
                justify-content: center;
                padding: 0.55rem 0.35rem !important;
            }}
            section[data-testid="stSidebar"] div[role="radiogroup"] > label p {{
                font-size: 0 !important;
                line-height: 0 !important;
                display: flex;
                align-items: center;
                justify-content: center;
            }}
            section[data-testid="stSidebar"] .profile-card {{
                justify-content: center;
                padding: 8px 6px;
            }}
        }}
        """
        if collapsed
        else ""
    )
    _light_override_css = (
        f"""
        /* Full Streamlit widget contrast overrides for Light Theme */
        [data-testid="stHeader"], [data-testid="stToolbar"] {{
            background: rgba(241, 245, 249, 0.88) !important;
            color: {t['text_main']} !important;
        }}
        section[data-testid="stSidebar"] button {{
            background-color: {t['bg_elevated']} !important;
            color: {t['text_main']} !important;
        }}
        div[data-baseweb="input"] > div,
        div[data-baseweb="base-input"] > input,
        div[data-baseweb="select"] > div,
        textarea {{
            background-color: {t['bg_input']} !important;
            color: {t['text_main']} !important;
            border-color: {t['border_strong']} !important;
        }}
        div[data-baseweb="popover"], ul[role="listbox"], div[data-testid="stPopoverBody"] {{
            background-color: {t['bg_card']} !important;
            color: {t['text_main']} !important;
            border-color: {t['border_strong']} !important;
        }}
        ul[role="listbox"] li:hover {{
            background-color: {t['bg_hover']} !important;
        }}
        [data-testid="stMetricValue"], [data-testid="stMetricLabel"], label, .stMarkdown p, .stCaption {{
            color: {t['text_main']} !important;
        }}
        .stCaption, [data-testid="stCaptionContainer"] p {{
            color: {t['text_muted']} !important;
        }}
        button[data-baseweb="tab"] {{
            color: {t['text_muted']} !important;
        }}
        button[data-baseweb="tab"][aria-selected="true"] {{
            color: {t['cyan']} !important;
        }}
        """
        if _is_light
        else ""
    )

    st.markdown(
        f"""
        <style>
        :root {{
            --bg-main: {t['bg_main']};
            --bg-sidebar: {t['bg_sidebar']};
            --bg-card: {t['bg_card']};
            --bg-elevated: {t['bg_elevated']};
            --bg-hover: {t['bg_hover']};
            --accent-primary: {t['cyan']};
            --accent-secondary: {t['indigo']};
            --status-success: {t['green']};
            --status-warning: {t['amber']};
            --status-critical: {t['red']};
            --text-primary: {t['text_main']};
            --text-secondary: {t['text_muted']};
            --border-subtle: {t['border_subtle']};
            --border-strong: {t['border_strong']};
        }}

        html, body, [class*="css"] {{
            font-family: {t['font_family']};
            color: var(--text-primary);
        }}

        code, pre, .mono {{
            font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
            font-variant-numeric: tabular-nums;
        }}

        .stApp {{
            background-color: {t['bg_main']};
            background-image: radial-gradient(circle at 20% 0%, {_bg_glow}, transparent 48%);
            background-repeat: no-repeat;
            color: {t['text_main']};
        }}

        .block-container {{
            padding-top: 0.9rem;
            padding-bottom: 2.2rem;
            max-width: 1520px;
        }}

        /* Sidebar Styling */
        section[data-testid="stSidebar"] {{
            background-color: {t['bg_sidebar']};
            border-right: 1px solid {t['border_subtle']};
            transition: width 180ms ease;
        }}

        .brand-box {{
            display: flex;
            align-items: center;
            gap: 11px;
            padding: 0.65rem 0.75rem;
            margin-bottom: 0.55rem;
            background: {t['bg_card']};
            border: 1px solid {t['border_subtle']};
            border-radius: 14px;
            box-shadow: {t['shadow_card']};
        }}
        .brand-icon {{
            width: 34px;
            height: 34px;
            border-radius: 10px;
            background: rgba(56, 189, 248, 0.14);
            border: 1px solid rgba(56, 189, 248, 0.30);
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }}
        .brand-title {{
            font-size: 0.95rem;
            font-weight: 700;
            color: {t['text_main']};
            line-height: 1.2;
        }}
        .brand-sub {{
            font-size: 0.72rem;
            color: {t['text_muted']};
        }}

        /* Clean Radio Navigation inside Sidebar */
        section[data-testid="stSidebar"] div[role="radiogroup"] {{
            gap: 3px;
        }}
        section[data-testid="stSidebar"] div[role="radiogroup"] > label {{
            background: transparent;
            border: 1px solid transparent;
            border-radius: 10px;
            padding: 0.46rem 0.7rem;
            margin: 0;
            transition: background-color 150ms ease, border-color 150ms ease, color 150ms ease;
            cursor: pointer;
            position: relative;
        }}
        section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover {{
            background: {t['bg_hover']};
            border-color: {t['border_subtle']};
        }}
        section[data-testid="stSidebar"] div[role="radiogroup"] > label > div:first-child {{
            display: none;
        }}
        section[data-testid="stSidebar"] div[role="radiogroup"] > label p {{
            font-size: 0.86rem;
            font-weight: 500;
            color: {t['text_muted']};
            margin: 0;
        }}
        section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {{
            background: {t['bg_elevated']};
            border-color: rgba(56, 189, 248, 0.35);
            box-shadow: inset 3px 0 0 {t['cyan']};
        }}
        section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) p {{
            color: {t['text_main']};
            font-weight: 600;
        }}
        {sidebar_icons_css}
        {_collapsed_css}

        /* Top Navigation Bar */
        .top-navbar {{
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            background: {t['bg_card']};
            border: 1px solid {t['border_subtle']};
            border-radius: 14px;
            padding: 0.65rem 1.05rem;
            margin-bottom: 0.65rem;
            box-shadow: {t['shadow_card']};
        }}
        .top-nav-left {{
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }}
        .top-nav-title {{
            font-size: 0.98rem;
            font-weight: 700;
            color: {t['text_main']};
            letter-spacing: -0.01em;
        }}
        .top-nav-meta {{
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 7px;
            font-size: 0.78rem;
            color: {t['text_muted']};
        }}
        .meta-chip {{
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 0.24rem 0.62rem;
            background: {t['bg_elevated']};
            border: 1px solid {t['border_subtle']};
            border-radius: 999px;
            color: {t['text_main']};
            font-size: 0.75rem;
            font-weight: 500;
        }}
        .status-dot {{
            width: 7px;
            height: 7px;
            border-radius: 999px;
            display: inline-block;
        }}

        /* Page Section Header */
        .soc-header {{
            background: {t['bg_card']};
            border: 1px solid {t['border_subtle']};
            border-left: 3px solid {t['cyan']};
            border-radius: 14px;
            padding: 0.95rem 1.2rem;
            margin-bottom: 0.95rem;
            box-shadow: {t['shadow_card']};
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            gap: 16px;
            flex-wrap: wrap;
        }}
        .soc-header h1 {{
            margin: 0;
            font-size: 1.28rem;
            font-weight: 700;
            color: {t['text_main']};
            letter-spacing: -0.02em;
        }}
        .soc-header p {{
            margin: 0.22rem 0 0 0;
            color: {t['text_muted']};
            font-size: 0.84rem;
        }}
        .soc-header-meta {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
        .header-chip {{
            display: inline-flex; align-items: center; gap: 6px;
            padding: 0.26rem 0.65rem; border-radius: 999px;
            border: 1px solid {t['border_subtle']};
            background: {t['bg_elevated']};
            color: {t['text_main']};
            font-size: 0.74rem; font-weight: 600; white-space: nowrap;
        }}

        /* KPI Cards & Elevated Containers */
        .kpi-card {{
            background: {t['bg_card']};
            border: 1px solid {t['border_subtle']};
            border-radius: 14px;
            padding: 18px;
            box-shadow: {t['shadow_card']};
            transition: transform 150ms ease, border-color 150ms ease, box-shadow 150ms ease;
            height: 100%;
        }}
        .kpi-card:hover {{
            transform: translateY(-2px);
            border-color: {t['cyan']};
        }}
        .kpi-top {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 8px;
        }}
        .kpi-label {{
            font-size: 11.5px;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: {t['text_muted']};
        }}
        .kpi-icon-wrap {{
            width: 28px;
            height: 28px;
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            background: {t['bg_elevated']};
        }}
        .kpi-value {{
            font-size: 26px;
            font-weight: 600;
            color: {t['text_main']};
            font-variant-numeric: tabular-nums;
            line-height: 1.15;
        }}
        .kpi-sub {{
            margin-top: 6px;
            font-size: 0.77rem;
            color: {t['text_muted']};
        }}
        .kpi-delta {{
            display: inline-block;
            padding: 2px 7px;
            border-radius: 999px;
            font-size: 0.72rem;
            font-weight: 600;
        }}
        .delta-up {{ color: {t['delta_up_fg']}; background: {t['delta_up_bg']}; }}
        .delta-down {{ color: {t['delta_down_fg']}; background: {t['delta_down_bg']}; }}
        .delta-flat {{ color: {t['text_muted']}; background: {t['bg_elevated']}; }}

        .soc-card {{
            background: {t['bg_card']};
            border: 1px solid {t['border_subtle']};
            border-radius: 14px;
            padding: 18px 20px;
            box-shadow: {t['shadow_card']};
            margin-bottom: 12px;
            transition: box-shadow 150ms ease, border-color 150ms ease;
        }}
        .soc-card-head {{
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 0.96rem;
            font-weight: 600;
            color: {t['text_main']};
            margin-bottom: 2px;
        }}
        .soc-card-desc {{
            font-size: 0.78rem;
            color: {t['text_muted']};
            margin-bottom: 10px;
        }}

        /* Section Titles & Badges */
        .section-title {{
            font-size: 0.98rem;
            font-weight: 600;
            color: {t['text_main']};
            margin: 0.95rem 0 0.55rem 0;
            border-bottom: 1px solid {t['border_subtle']};
            padding-bottom: 0.35rem;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .badge {{
            display: inline-block;
            padding: 0.16rem 0.55rem;
            border-radius: 999px;
            font-size: 0.71rem;
            font-weight: 700;
            letter-spacing: 0.03em;
            text-transform: uppercase;
        }}
        .badge-critical {{ background: {t['badge_crit_bg']}; color: {t['badge_crit_fg']}; border: 1px solid {t['red']}; }}
        .badge-high, .badge-open {{ background: {t['badge_high_bg']}; color: {t['badge_high_fg']}; border: 1px solid {t['red']}; }}
        .badge-medium, .badge-investigating {{ background: {t['badge_med_bg']}; color: {t['badge_med_fg']}; border: 1px solid {t['amber']}; }}
        .badge-low, .badge-highest {{ background: {t['badge_low_bg']}; color: {t['badge_low_fg']}; border: 1px solid {t['cyan']}; }}
        .badge-resolved {{ background: {t['badge_ok_bg']}; color: {t['badge_ok_fg']}; border: 1px solid {t['green']}; }}
        .badge-false {{ background: {t['badge_muted_bg']}; color: {t['badge_muted_fg']}; border: 1px solid {t['border_strong']}; }}
        .badge-lowest {{ background: rgba(99,102,241,0.14); color: {t['indigo']}; border: 1px solid {t['indigo']}; }}

        /* Theme-aware Tables */
        .nw-table-wrap {{
            overflow-x: auto;
            background: {t['bg_card']};
            border: 1px solid {t['border_subtle']};
            border-radius: 14px;
            margin-bottom: 0.85rem;
            box-shadow: {t['shadow_card']};
        }}
        .nw-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.83rem;
            color: {t['text_main']};
        }}
        .nw-table thead tr {{
            background: {t['bg_elevated']};
            color: {t['text_muted']};
            text-align: left;
            border-bottom: 1px solid {t['border_strong']};
        }}
        .nw-table th {{
            padding: 10px 12px;
            font-size: 0.74rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            font-weight: 600;
        }}
        .nw-table td {{
            padding: 9px 12px;
            border-bottom: 1px solid {t['border_subtle']};
            color: {t['text_main']};
            vertical-align: top;
        }}
        .nw-table tbody tr:hover {{
            background: {t['bg_hover']};
        }}

        .stButton > button, .stDownloadButton > button {{
            border-radius: 10px;
            border: 1px solid {t['border_strong']};
            background-color: {t['bg_elevated']};
            color: {t['text_main']};
            font-weight: 500;
            transition: border-color 150ms ease, background-color 150ms ease;
        }}
        .stButton > button:hover, .stDownloadButton > button:hover {{
            border-color: {t['cyan']};
            background-color: {t['bg_hover']};
        }}
        .stButton > button[kind="primary"] {{
            background-color: #0284c7 !important;
            border-color: {t['cyan']} !important;
            color: #ffffff !important;
        }}
        .ds-card {{
            border: 1px solid {t['border_subtle']};
            background: {t['bg_card']};
            border-radius: 16px;
            padding: 18px 16px 14px;
            height: 100%;
            box-shadow: {t['shadow_card']};
        }}
        .ds-icon {{
            width: 40px; height: 40px; border-radius: 11px;
            display: inline-flex; align-items: center; justify-content: center;
            background: rgba(56,189,248,0.14); border: 1px solid {t['border_subtle']};
        }}
        .ds-title {{ font-size: 0.98rem; font-weight: 700; margin-top: 10px; color: {t['text_main']}; }}
        .ds-desc {{ font-size: 0.81rem; color: {t['text_muted']}; margin-top: 5px; line-height: 1.45; min-height: 3.0em; }}
        .profile-card {{
            display: flex; align-items: center; gap: 10px;
            border: 1px solid {t['border_subtle']}; background: {t['bg_card']};
            border-radius: 14px; padding: 9px 11px; margin-bottom: 8px;
        }}
        .avatar {{
            width: 34px; height: 34px; border-radius: 999px; flex: 0 0 auto;
            display: inline-flex; align-items: center; justify-content: center;
            background: {t['cyan']}; color: #ffffff; font-weight: 800; font-size: 0.78rem;
        }}
        button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {{
            outline: 2px solid {t['cyan']} !important; outline-offset: 2px;
        }}
        ::-webkit-scrollbar {{ width: 9px; height: 9px; }}
        ::-webkit-scrollbar-thumb {{ background: {t['border_strong']}; border-radius: 999px; }}
        ::-webkit-scrollbar-track {{ background: transparent; }}
        .skeleton-bar {{
            height: 13px; border-radius: 8px; margin: 9px 0;
            background: linear-gradient(90deg, {t['bg_elevated']} 25%, {t['bg_card']} 50%, {t['bg_elevated']} 75%);
            background-size: 200% 100%;
            animation: nw-skeleton 1.4s ease-in-out infinite;
        }}
        @keyframes nw-skeleton {{ 0% {{ background-position: 200% 0; }} 100% {{ background-position: -200% 0; }} }}
        @media (prefers-reduced-motion: reduce) {{
            .kpi-card, .soc-card, .stButton > button, .stDownloadButton > button {{ transition: none !important; }}
            .kpi-card:hover, .soc-card:hover {{ transform: none !important; }}
            .skeleton-bar {{ animation: none !important; }}
        }}

        /* Responsive layout: stack gracefully on laptop/tablet/mobile */
        @media (max-width: 1024px) {{
            .block-container {{ padding-left: 1rem !important; padding-right: 1rem !important; }}
            .kpi-value {{ font-size: 22px !important; }}
        }}
        @media (max-width: 640px) {{
            .top-navbar {{ flex-direction: column; align-items: flex-start; }}
            .kpi-value {{ font-size: 19px !important; }}
            .soc-header {{ padding: 0.75rem 0.9rem; }}
        }}

        div[data-testid="stExpander"] {{
            background: {t['bg_card']};
            border: 1px solid {t['border_subtle']};
            border-radius: 14px;
        }}
        div[data-testid="stDataFrame"] {{
            border: 1px solid {t['border_subtle']};
            border-radius: 14px;
            overflow: hidden;
        }}

        /* ---- Frontend polish: sticky command bar, gradients, print, footer ---- */
        :root {{ color-scheme: {'light' if t is LIGHT_TOKENS else 'dark'}; }}
        ::selection {{ background: rgba(56,189,248,0.35); }}
        .stApp {{
            background-image:
                radial-gradient(circle at 20% 0%, {_bg_glow}, transparent 48%),
                radial-gradient(circle at 92% 8%, rgba(99,102,241,{'0.07' if t is LIGHT_TOKENS else '0.13'}), transparent 42%);
        }}
        .top-navbar {{
            position: sticky; top: 0.4rem; z-index: 900;
            backdrop-filter: blur(8px);
        }}
        .brand-icon {{
            background: linear-gradient(135deg, rgba(56,189,248,0.28), rgba(99,102,241,0.28));
        }}
        .soc-header {{
            background: linear-gradient(135deg, {t['bg_card']} 55%, {t['bg_elevated']});
        }}
        .stButton > button[kind="primary"] {{
            background: linear-gradient(135deg, #0284c7, #4f46e5) !important;
        }}
        .app-footer {{
            margin-top: 1.4rem; padding: 0.85rem 1.05rem;
            border: 1px solid {t['border_subtle']}; border-radius: 14px;
            background: {t['bg_card']}; color: {t['text_muted']};
            font-size: 0.76rem; display: flex; flex-wrap: wrap; gap: 6px 18px; align-items: center;
        }}
        .posture-score {{ font-size: 2rem; font-weight: 800; line-height: 1; color: {t['text_main']}; }}
        .nw-table tbody tr {{ transition: background-color 120ms ease; }}
        @media print {{
            section[data-testid="stSidebar"], [data-testid="stHeader"], [data-testid="stToolbar"],
            .stButton, .stDownloadButton, .stTextInput, .stSelectbox, .stMultiSelect,
            div[data-testid="stExpander"] {{
                display: none !important;
            }}
            .block-container {{ max-width: none !important; padding: 0 !important; }}
            .kpi-card, .soc-card, .soc-header, .top-navbar {{ box-shadow: none !important; break-inside: avoid; }}
        }}
        {_font_css}
        {_motion_css}
        {_density_css}
        {_light_override_css}
        </style>
        """,
        unsafe_allow_html=True,
    )


def backend_sources_flat() -> list[dict[str, Any]]:
    """All backend data-source dicts for the current user's organizations."""
    try:
        from backend import service as _bs

        session = get_backend_session()
        try:
            uid = get_current_workspace().user_id
            out: list[dict[str, Any]] = []
            for org in _bs.list_organizations(session, uid):
                out.extend(_bs.source_to_dict(s) for s in _bs.list_data_sources(session, org.id, uid))
            return out
        finally:
            session.close()
    except Exception:
        return []


def backend_orgs_list() -> list[dict[str, Any]]:
    """List current user's organizations as plain dicts."""
    try:
        from backend import service as _bs

        session = get_backend_session()
        try:
            uid = get_current_workspace().user_id
            return [_bs.organization_to_dict(o) for o in _bs.list_organizations(session, uid)]
        finally:
            session.close()
    except Exception:
        return []


def resolve_global_date_range(preset: str, export: Export | None = None) -> tuple[str, str]:
    """Resolve a global date-range preset into (start_iso, end_iso) UTC strings."""
    if preset == "All data":
        return "", ""
    anchor = date.today()
    mode = str(st.session_state.get("data_mode") or "sample")
    if mode != "live" and export is not None and getattr(export, "flows", None):
        anchor = export.flows[-1].time.date()
    days = {"Last 24 hours": 1, "Last 7 days": 7, "Last 30 days": 30, "Last 90 days": 90}.get(preset)
    if days is None:
        return "", ""
    return (anchor - timedelta(days=days - 1)).isoformat(), anchor.isoformat()


def _execute_command_item(item: dict[str, Any]) -> None:
    """Apply a command-palette selection: navigate, or run a named command."""
    action = item.get("action") or {}
    kind = action.get("type")
    if kind == "nav" and action.get("page"):
        st.session_state["nav_jump"] = action["page"]
    elif kind == "command":
        cmd = action.get("command")
        if cmd == "critical_alerts":
            st.session_state["alerts_force_severity"] = "Critical"
            st.session_state["nav_jump"] = "Detected Alerts"
        elif cmd == "open_alerts":
            st.session_state["alerts_status"] = "Open"
            st.session_state["nav_jump"] = "Detected Alerts"
        elif cmd == "refresh":
            with st.spinner("Refreshing SOC telemetry..."):
                reanalyze_active_dataset()
            st.toast("Telemetry refreshed.")
        elif cmd == "toggle_theme":
            theme_now = str(st.session_state.get("ui_theme_mode") or get_user_preferences().get("theme") or "dark")
            next_theme = "light" if theme_now == "dark" else "dark"
            st.session_state["ui_theme_mode"] = next_theme
            save_user_preferences({"theme": next_theme})
        elif cmd == "shortcuts":
            st.session_state["_open_shortcuts"] = True
        elif cmd == "privacy":
            st.session_state["settings_active_tab"] = "Privacy"
            st.session_state["nav_jump"] = "Settings"
    st.rerun()


@st.dialog("Command palette", width="large")
def _command_palette_dialog() -> None:
    """Keyboard-friendly jump menu: filter, then click (or tab + Enter) an item."""
    from frontend_features import filter_command_items

    query = st.text_input(
        "Jump to a page or run an action",
        placeholder="e.g. alerts, reports, critical, refresh, theme…",
        key="cmdk_query",
        help="Tip: type to filter. Recently visited pages are listed first.",
    )
    recent = list(st.session_state.get("_recent_pages") or [])
    items = filter_command_items(query, recent_pages=recent, limit=10)
    if not items:
        st.caption("No matching pages or actions. Try “alerts”, “reports” or “refresh”.")
        return
    for item in items:
        label = f"{item['label']}  ·  {item['category']}"
        if st.button(label, key=f"cmdk_{item['id']}", width="stretch"):
            _execute_command_item(item)


@st.dialog("Keyboard shortcuts & tips", width="large")
def _shortcuts_dialog() -> None:
    """In-app help: Streamlit captures clicks/keyboard in widgets, so shortcuts are button-driven."""
    st.markdown(
        """
        | Action | How |
        | --- | --- |
        | Open command palette | Click **⌘ Commands** in the top bar (or sidebar on small screens) |
        | Jump to any page | Command palette → type to filter → click / Tab + Enter |
        | Search everything | Global Search box in the top bar (IPs, ports, protocols, alerts, sources) |
        | Filter alerts in bulk | Detected Alerts → tick alerts → bulk bar (Acknowledge / Resolve / False Positive) |
        | Save a filter set | Detected Alerts → **Saved views** → name it → Save; re-apply any time |
        | Share a view | Append `?view=alerts` (or `reports`, `devices`, …) to the URL — see footer |
        | Print / save a page | Browser Print (Ctrl+P) — sidebar & controls are hidden in print |
        | Accessibility | Settings → Appearance → Large text / Reduce motion |
        """
    )
    st.caption(
        "Note: browsers reserve Ctrl+K / Cmd+K for the address bar, and Streamlit renders "
        "widgets in a sandboxed frame, so the palette is opened from the top-bar button "
        "rather than a global hotkey."
    )
    if st.button("Open command palette", key="shortcuts_open_palette", width="stretch"):
        st.session_state["_open_command_palette"] = True
        st.rerun()


def render_app_footer(current_page: str | None = None) -> None:
    """Persistent footer: shareable deep link for the current view plus session context."""
    from frontend_features import slug_for_page

    t = theme_tokens()
    slug = slug_for_page(current_page) if current_page else ""
    page_chip = (
        f'<span>{lucide_svg("compass", 13, t["cyan"])} {escape(current_page)}</span>' if current_page else ""
    )
    slug_chip = (
        f'<span>{lucide_svg("link", 13, t["text_muted"])} Share this view: <code>?view={escape(slug)}</code></span>'
        if slug
        else ""
    )
    prefs = get_user_preferences()
    mode = str(st.session_state.get("data_mode") or "local")
    st.markdown(
        f"""
        <div class="app-footer">
            <span>{lucide_svg("shield", 13, t["cyan"])} <b style="color:{t['text_main']};">Network Watch SOC</b></span>
            {page_chip}
            {slug_chip}
            <span>Mode: {escape(mode)}</span>
            <span>Updated: {escape(str(st.session_state.get('_last_updated') or '—'))}</span>
            <span>Tip: use <b>⌘ Commands</b> (top bar) to jump anywhere; Ctrl+P prints cleanly.</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    _ = prefs  # preferences are read by inject_soc_theme / top bar; kept for future footer toggles


def render_top_navbar(export: Export, active_alerts: list[Any], monitor: LiveMonitor, current_page: str | None = None) -> None:
    """Render the persistent enterprise SOC Global Command Bar: status, search, time range, notifications, quick actions."""
    from database import load_setting as _load_setting
    from database import save_setting as _save_setting
    from report import render_csv_bytes as _csv_bytes

    # Dialogs are opened via session flags so any widget (top bar, palette,
    # shortcuts help) can trigger them on the next run.
    if st.session_state.pop("_open_command_palette", False):
        _command_palette_dialog()
    if st.session_state.pop("_open_shortcuts", False):
        _shortcuts_dialog()

    t = theme_tokens()
    prefs = get_user_preferences()
    now_str = format_now_in_pref_tz()
    is_live = monitor.is_running
    status_color = t["green"] if is_live else t["cyan"]
    status_text = "Live Metadata Capture Active" if is_live else "Offline Flow Monitoring"

    _mode = str(st.session_state.get("data_mode") or "sample")
    _is_demo_mode = _mode in ("sample", "historical") or st.session_state.get("dataset_source_type") in ("demo", "historical_synthetic", "csv")
    demo_chip = (
        f'<span class="meta-chip" style="border-color:{t["amber"]};color:{t["badge_med_fg"]};">DEMO MODE</span>'
        if _is_demo_mode
        else ""
    )
    _mode_labels = {
        "sample": "Sample Data",
        "historical": "Historical Demo · 90d (SYNTHETIC)",
        "live": "Organization · Live",
    }
    _mode_chip = f'<span class="meta-chip">{escape(_mode_labels[_mode])}</span>' if _mode in _mode_labels else ""
    _profile_name = str(st.session_state.get("auth_email") or "").split("@")[0].strip()
    _profile_text = escape(_profile_name) if _profile_name else "SOC Analyst"
    _gr_preset = str(st.session_state.get("global_range_preset") or "All data")
    _range_chip = (
        f'<span class="meta-chip">{lucide_svg("calendar", size=12, color=t["cyan"])} {escape(_gr_preset)}</span>'
        if _gr_preset and _gr_preset != "All data"
        else ""
    )

    all_db_alerts = query_alerts(db_path=workspace_db_path(DEFAULT_DB_PATH))
    sources = backend_sources_flat()
    read_ids = set(_load_setting("read_notifications", default=[], db_path=workspace_db_path(DEFAULT_DB_PATH)) or [])
    notes = build_notifications(all_db_alerts, sources, export=export, prefs=prefs)
    unread = [n for n in notes if n["id"] not in read_ids]

    _page_chip = (
        f'<span class="meta-chip">{lucide_svg("compass", size=12, color=t["cyan"])} {escape(current_page)}</span>'
        if current_page
        else ""
    )

    # Row 1: Persistent Status Ribbon + Commands / Notifications / Quick Actions / Theme / Refresh
    col_bar, col_cmd, col_notif, col_qa, col_theme, col_refresh = st.columns([3.35, 0.95, 0.72, 0.72, 0.55, 0.62])
    with col_cmd:
        if st.button("⌘ Commands", key="open_command_palette_btn", width="stretch", help="Open the command palette: jump to any page or run an action"):
            st.session_state["_open_command_palette"] = True
            st.rerun()
    with col_bar:
        st.markdown(
            f"""
            <div class="top-navbar">
                <div class="top-nav-left">
                    {lucide_svg("shield", size=19, color=t["cyan"])}
                    <div class="top-nav-title">Network Watch SOC</div>
                    <span class="meta-chip">
                        <span class="status-dot" style="background:{status_color};"></span>
                        {status_text}
                    </span>
                </div>
                <div class="top-nav-meta">
                    {_page_chip}{demo_chip}{_mode_chip}{_range_chip}
                    <span class="meta-chip">{lucide_svg("database", size=12, color=t["cyan"])} {escape(export.label)} ({len(export.flows):,} flows)</span>
                    <span class="meta-chip">{lucide_svg("clock", size=12, color=t["text_muted"])} {escape(now_str)}</span>
                    <span class="meta-chip">{lucide_svg("user-check", size=12, color=t["green"])} {_profile_text}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_notif:
        notif_lbl = f"Alerts ({len(unread)})" if unread else "Alerts (0)"
        try:
            with st.popover(notif_lbl, width="stretch"):
                st.markdown("**Notification Center**")
                if not notes:
                    st.caption("All clear — critical alerts, connection failures, and ingestion warnings appear here.")
                for note in notes[:12]:
                    is_unread = note["id"] not in read_ids
                    prefix = "🔵 " if is_unread else ""
                    st.markdown(f"**{prefix}{note['title']}**")
                    st.caption(note["detail"] + (f" · {note['time']}" if note.get("time") else ""))
                    if note.get("alert_id"):
                        if st.button("Investigate", key=f"notif_inv_{note['id']}", width="stretch"):
                            st.session_state["selected_investigation_alert"] = note["alert_id"]
                            st.session_state["nav_jump"] = "Triage Summary"
                            st.rerun()
                if unread:
                    if st.button("Mark all as read", key="notif_mark_read", type="primary", width="stretch"):
                        _save_setting("read_notifications", sorted(read_ids | {n["id"] for n in unread}), db_path=workspace_db_path(DEFAULT_DB_PATH))
                        st.toast("All notifications marked as read.")
                        st.rerun()
        except Exception:
            st.caption(f"Alerts ({len(unread)})")

    with col_qa:
        try:
            with st.popover("Actions", width="stretch"):
                st.markdown("**Quick Actions**")
                if st.button("View Critical Alerts", key="qa_critical", width="stretch"):
                    st.session_state["alerts_force_severity"] = "Critical"
                    st.session_state["nav_jump"] = "Detected Alerts"
                    st.rerun()
                if st.button("Generate Report", key="qa_report", width="stretch"):
                    st.session_state["nav_jump"] = "Reports"
                    st.rerun()
                if st.button("Add Network Source", key="qa_add_source", width="stretch"):
                    st.session_state["ns_active_tab"] = "Sources"
                    st.session_state["nav_jump"] = "Network Sources"
                    st.rerun()
                if st.button("Refresh Dashboard", key="qa_refresh", width="stretch"):
                    reanalyze_active_dataset()
                    st.toast("Dashboard telemetry refreshed.")
                    st.rerun()
                if st.button("⌘ Command Palette", key="qa_palette", width="stretch"):
                    st.session_state["_open_command_palette"] = True
                    st.rerun()
                if st.button("Keyboard Shortcuts & Tips", key="qa_shortcuts", width="stretch"):
                    st.session_state["_open_shortcuts"] = True
                    st.rerun()
                st.download_button(
                    "Export CSV (alerts)",
                    data=_csv_bytes(
                        active_alerts,
                        db_alerts=all_db_alerts,
                        ip_masking=current_mask_level(),
                        mask_salt=current_mask_salt(),
                    ),
                    file_name="network_watch_alerts.csv",
                    mime="text/csv",
                    key="qa_export_csv",
                    width="stretch",
                )
        except Exception:
            pass

    with col_theme:
        theme_now = str(st.session_state.get("ui_theme_mode") or prefs.get("theme") or "dark")
        toggle_lbl = "Light" if theme_now == "dark" else "Dark"
        if st.button(toggle_lbl, key="top_theme_toggle", width="stretch", help="Switch between Dark and Light SOC themes"):
            next_theme = "light" if theme_now == "dark" else "dark"
            st.session_state["ui_theme_mode"] = next_theme
            save_user_preferences({"theme": next_theme})
            st.rerun()

    with col_refresh:
        if st.button("Refresh", key="top_nav_refresh_btn", width="stretch", help="Re-analyze active dataset and reload SQLite state"):
            with st.spinner("Refreshing SOC telemetry..."):
                reanalyze_active_dataset()
            st.toast("Telemetry refreshed.")
            st.rerun()

    # Row 2: Global Search + Global Time Range + Auto-Refresh + Last Updated
    sc1, sc2, sc3, sc4 = st.columns([2.25, 1.35, 0.95, 1.05])
    with sc1:
        term = st.text_input(
            "Global Search",
            placeholder="Search IP, device, port, protocol, alert ID, or network source…",
            key="global_search_term",
            label_visibility="collapsed",
        )
    with sc2:
        preset_options = ["All data", "Last 24 hours", "Last 7 days", "Last 30 days", "Last 90 days", "Custom"]
        current_preset = str(st.session_state.get("global_range_preset") or prefs.get("default_range") or "All data")
        preset = st.selectbox(
            "Global Time Range",
            options=preset_options,
            index=preset_options.index(current_preset) if current_preset in preset_options else 0,
            key="global_range_select",
            label_visibility="collapsed",
        )
        if preset == "Custom":
            default_end = export.flows[-1].time.date() if export.flows else date.today()
            default_start = export.flows[0].time.date() if export.flows else (default_end - timedelta(days=29))
            c_gs, c_ge = st.columns(2)
            with c_gs:
                gs = st.date_input("Start (UTC)", value=default_start, key="global_range_start_picker")
            with c_ge:
                ge = st.date_input("End (UTC)", value=default_end, key="global_range_end_picker")
            new_range = (preset, gs.isoformat(), ge.isoformat())
        else:
            r_start, r_end = resolve_global_date_range(preset, export=export)
            new_range = (preset, r_start, r_end)

        if st.session_state.get("_global_range_value") != new_range:
            st.session_state["_global_range_value"] = new_range
            st.session_state["global_range_preset"] = new_range[0]
            st.session_state["global_range_start"] = new_range[1]
            st.session_state["global_range_end"] = new_range[2]
            st.session_state["global_range_version"] = int(st.session_state.get("global_range_version") or 0) + 1
    with sc3:
        refresh_options = {"Auto-refresh: Off": 0, "Every 30s": 30, "Every 60s": 60}
        pref_ref = str(prefs.get("refresh_interval") or "Off")
        ref_map_rev = {"Off": "Auto-refresh: Off", "30 seconds": "Every 30s", "60 seconds": "Every 60s"}
        cur_ref_lbl = ref_map_rev.get(pref_ref, "Auto-refresh: Off")
        chosen_refresh = st.selectbox(
            "Auto-refresh",
            options=list(refresh_options),
            index=list(refresh_options).index(cur_ref_lbl) if cur_ref_lbl in refresh_options else 0,
            key="auto_refresh_select",
            label_visibility="collapsed",
        )
        save_label_map = {"Auto-refresh: Off": "Off", "Every 30s": "30 seconds", "Every 60s": "60 seconds"}
        if save_label_map[chosen_refresh] != pref_ref:
            save_user_preferences({"refresh_interval": save_label_map[chosen_refresh]})
            st.rerun()
        interval = refresh_options.get(chosen_refresh, 0)
        if interval:
            try:
                @st.fragment(run_every=interval)
                def _auto_refresh_tick() -> None:
                    st.rerun(scope="app")

                _auto_refresh_tick()
            except Exception:
                pass
    with sc4:
        st.caption(f"Last updated: {st.session_state.get('_last_updated') or '—'}")

    # Interactive Global Search Results Panel when user enters a term
    if term and term.strip():
        ips = sorted({f.src for f in export.flows} | {f.dst for f in export.flows})
        hits = global_search_extended(term, alerts=all_db_alerts, ips=ips, sources=sources, flows=export.flows)
        total_hits = sum(len(v) for v in hits.values())
        with st.container():
            st.markdown(
                f'<div class="soc-card" style="padding:12px 16px;border-left:3px solid {t["cyan"]};">'
                f'<div style="font-weight:700;font-size:0.88rem;">Global Search Results for “{escape(term.strip())}” ({total_hits} matches)</div></div>',
                unsafe_allow_html=True,
            )
            if total_hits == 0:
                st.caption("No matching alerts, devices, IPs, ports, protocols, or network sources.")
            else:
                g1, g2, g3, g4 = st.columns(4)
                with g1:
                    st.markdown(f"**Alerts ({len(hits['alerts'])})**")
                    for a in hits["alerts"][:4]:
                        aid = a.get("alert_id")
                        if st.button(f"{aid} ({a.get('severity')})", key=f"gs_al_{aid}", width="stretch"):
                            st.session_state["selected_investigation_alert"] = aid
                            st.session_state["nav_jump"] = "Triage Summary"
                            st.rerun()
                    if not hits["alerts"]:
                        st.caption("No alert matches")
                with g2:
                    st.markdown(f"**Devices / IPs ({len(hits['devices'])})**")
                    for ip in hits["devices"][:4]:
                        if st.button(mask_ip_for_display(ip), key=f"gs_ip_{ip}", width="stretch"):
                            st.session_state["device_search"] = ip
                            st.session_state["device_detail_ip"] = ip
                            st.session_state["nav_jump"] = "Devices & Assets"
                            st.rerun()
                    if not hits["devices"]:
                        st.caption("No IP/device matches")
                with g3:
                    st.markdown(f"**Ports & Protocols ({len(hits['ports']) + len(hits['protocols'])})**")
                    for p in hits["ports"][:3]:
                        if st.button(f"Port {p['port']} ({p['service']}) · {p['flows']:,}", key=f"gs_pt_{p['port']}", width="stretch"):
                            st.session_state["ta_port_prefill"] = str(p["port"])
                            st.session_state["nav_jump"] = "Network Analytics"
                            st.rerun()
                    for pr in hits["protocols"][:2]:
                        if st.button(f"Proto {pr['protocol']} · {pr['flows']:,}", key=f"gs_pr_{pr['protocol']}", width="stretch"):
                            st.session_state["nav_jump"] = "Network Analytics"
                            st.rerun()
                    if not hits["ports"] and not hits["protocols"]:
                        st.caption("No port/protocol matches")
                with g4:
                    st.markdown(f"**Network Sources ({len(hits['sources'])})**")
                    for s in hits["sources"][:4]:
                        lbl = str(s.get("name") or s.get("host") or s.get("source_type"))
                        if st.button(f"{lbl} [{s.get('status')}]", key=f"gs_src_{s.get('id') or lbl}", width="stretch"):
                            st.session_state["nav_jump"] = "Network Sources"
                            st.rerun()
                    if not hits["sources"]:
                        st.caption("No source matches")


_HEADER_ICONS: tuple[tuple[str, str], ...] = (
    ("overview", "layout-dashboard"),
    ("calendar", "calendar"),
    ("network analytics", "bar-chart-2"),
    ("traffic", "activity"),
    ("port", "radar"),
    ("outbound", "upload-cloud"),
    ("threat", "globe"),
    ("triage", "search-check"),
    ("alert", "shield-alert"),
    ("investigat", "search-check"),
    ("historical", "history"),
    ("device", "server"),
    ("source", "network"),
    ("report", "file-text"),
    ("connect", "upload-cloud"),
    ("data source", "database"),
    ("privacy", "lock"),
    ("setting", "settings"),
    ("detection", "sliders"),
)


def render_page_header(title: str, subtitle: str, icon: str | None = None) -> None:
    """Render a consistent SOC page header (icon, escaped text, mode/last-updated meta)."""
    t = theme_tokens()
    icon_name = icon
    if icon_name is None:
        lowered = title.lower()
        icon_name = next((name for key, name in _HEADER_ICONS if key in lowered), "shield")
    mode = str(st.session_state.get("data_mode") or "")
    mode_label = {"sample": "Sample Data (DEMO)", "historical": "Historical Demo · 90d (SYNTHETIC)", "live": "Organization / Live"}.get(mode, "")
    last_updated = str(st.session_state.get("_last_updated") or "")
    meta_parts = []
    if mode_label:
        meta_parts.append(f'<span class="header-chip">{escape(mode_label)}</span>')
    if last_updated:
        meta_parts.append(f'<span class="header-chip">Updated {escape(last_updated)}</span>')
    meta_html = f'<div class="soc-header-meta">{"".join(meta_parts)}</div>' if meta_parts else ""
    st.markdown(
        f'<div class="soc-header"><div style="display:flex;gap:12px;align-items:flex-start;">'
        f'<span class="ds-icon">{lucide_svg(icon_name, size=20, color=t["cyan"])}</span>'
        f'<div><h1 style="margin:0;">{escape(title)}</h1><p style="margin:4px 0 0;">{subtitle}</p></div></div>{meta_html}</div>',
        unsafe_allow_html=True,
    )


def current_mask_level() -> str:
    """IP masking level from the session config ('off' outside a session)."""
    try:
        cfg = st.session_state.get("config")
        level = str(getattr(cfg, "ip_masking", "off") or "off").lower()
        return level if level in ("mask", "hash") else "off"
    except Exception:
        return "off"


def current_mask_salt() -> str:
    """Per-user masking salt (created in the workspace) when masking is on."""
    if current_mask_level() == "off":
        return ""
    from ip_masking import get_or_create_salt

    return get_or_create_salt(get_current_workspace().mask_salt_path)


def mask_ip_for_display(value: Any) -> str:
    """Mask an IP for a dashboard table according to the user's setting."""
    from ip_masking import mask_ip

    level = current_mask_level()
    return mask_ip(value, level, current_mask_salt()) if level != "off" else str(value or "")


def mask_text_for_display(value: Any) -> str:
    """Mask IPs inside free text for dashboard display."""
    from ip_masking import mask_text

    level = current_mask_level()
    return mask_text(value, level, current_mask_salt()) if level != "off" else str(value or "")


def render_kpi_card(
    label: str,
    value: str,
    subtext: str = "",
    accent: str = "#38bdf8",
    icon: str = "activity",
    delta_pct: float | None = None,
    sparkline_vals: list[float | int] | None = None,
) -> None:
    """Render a styled SOC metric card with Lucide icon, optional delta pill, and mini SVG sparkline."""
    icon_html = lucide_svg(icon, size=15, color=accent)
    delta_html = ""
    if delta_pct is not None:
        if delta_pct > 0:
            delta_html = f'<span class="kpi-delta delta-up">&#9650; +{delta_pct:.1f}%</span>'
        elif delta_pct < 0:
            delta_html = f'<span class="kpi-delta delta-down">&#9660; {delta_pct:.1f}%</span>'
        else:
            delta_html = '<span class="kpi-delta delta-flat">0.0%</span>'

    spark_html = ""
    if sparkline_vals and len(sparkline_vals) >= 2:
        w, h = 76, 22
        vmin, vmax = min(sparkline_vals), max(sparkline_vals)
        span = (vmax - vmin) or 1.0
        pts = []
        for idx, val in enumerate(sparkline_vals):
            x = idx / (len(sparkline_vals) - 1) * (w - 4) + 2
            y = h - 3 - ((val - vmin) / span) * (h - 6)
            pts.append(f"{x:.1f},{y:.1f}")
        spark_html = (
            f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="Trend sparkline">'
            f'<polyline fill="none" stroke="{accent}" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" points="{" ".join(pts)}" /></svg>'
        )

    st.markdown(
        f"""
        <div class="kpi-card" style="border-top: 2px solid {accent};">
            <div class="kpi-top">
                <div class="kpi-label">{escape(label)}</div>
                <div class="kpi-icon-wrap">{icon_html}</div>
            </div>
            <div style="display:flex;align-items:baseline;justify-content:space-between;gap:8px;">
                <div class="kpi-value">{escape(value)}</div>
                {delta_html}
            </div>
            <div style="margin-top:8px;display:flex;align-items:center;justify-content:space-between;gap:8px;">
                <div class="kpi-sub" style="margin-top:0;">{escape(subtext)}</div>
                {spark_html}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def format_bytes(num_bytes: int | float) -> str:
    """Format byte counts into readable B / KiB / MiB / GiB strings."""
    from traffic_views import format_bytes_auto

    return format_bytes_auto(num_bytes)


def render_card_header(title: str, subtitle: str, icon: str = "activity", color: str | None = None) -> None:
    """Render a consistent chart/section card header with icon and explanatory subtitle."""
    t = theme_tokens()
    c = color or t["cyan"]
    st.markdown(
        f"""
        <div class="soc-card-head">{lucide_svg(icon, 16, c)} <span>{escape(title)}</span></div>
        <div class="soc-card-desc">{escape(subtitle)}</div>
        """,
        unsafe_allow_html=True,
    )


def apply_plotly_theme(fig: go.Figure, height: int = 340, title: str = "") -> go.Figure:
    """Apply shared SOC transparent-surface Plotly template adapting cleanly to Dark & Light themes."""
    t = theme_tokens()
    fig.update_layout(
        title=dict(text=title, font=dict(size=14, color=t["text_main"]), x=0.01) if title else None,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=t["text_main"], family=t["font_family"], size=12),
        height=height,
        margin=dict(l=45, r=18, t=42 if title else 20, b=40),
        hoverlabel=dict(
            bgcolor=t["bg_elevated"],
            bordercolor=t["cyan"],
            font=dict(color=t["text_main"], size=12),
        ),
        legend=dict(
            bgcolor=t["legend_bg"],
            bordercolor=t["border_subtle"],
            borderwidth=1,
            font=dict(size=11, color=t["text_muted"]),
        ),
        xaxis=dict(
            gridcolor=t["grid_color"],
            zerolinecolor=t["border_subtle"],
            tickfont=dict(color=t["text_muted"]),
            title_font=dict(color=t["text_muted"]),
        ),
        yaxis=dict(
            gridcolor=t["grid_color"],
            zerolinecolor=t["border_subtle"],
            tickfont=dict(color=t["text_muted"]),
            title_font=dict(color=t["text_muted"]),
        ),
    )
    return fig


def get_backend_session_factory(ws: Any = None):
    """Return a cached SQLAlchemy session factory for the workspace backend DB."""
    from backend.database import init_backend_db, make_engine, make_session_factory

    workspace = ws or get_current_workspace()
    workspace.ensure_dirs()
    cache: dict[str, Any] = st.session_state.setdefault("_backend_factories", {})
    key = str(workspace.root / "backend.db")
    if key not in cache:
        engine = make_engine(sqlite_path=workspace.root / "backend.db")
        init_backend_db(engine)
        cache[key] = make_session_factory(engine)
    return cache[key]


def get_backend_session(ws: Any = None):
    """Open a new backend session for the current workspace (caller closes)."""
    return get_backend_session_factory(ws)()


def _reset_range_widgets() -> None:
    st.session_state.pop("ov_date_range", None)
    st.session_state.pop("_ov_range_version", None)


def activate_sample_mode() -> None:
    """Data mode A: existing sample flows.csv dashboard."""
    _reset_range_widgets()
    path = DEFAULT_FLOWS_CSV if DEFAULT_FLOWS_CSV.exists() else DATA_DIR / "sample_flows.csv"
    if path.exists():
        load_csv_path_into_session(path, source_type="csv")
    st.session_state["data_mode"] = "sample"
    st.session_state["backend_org_id"] = None


def activate_historical_mode(target_flows: int = 120_000) -> None:
    """Data mode B: seeded synthetic 90-day historical dataset (backend DB)."""
    _reset_range_widgets()
    from backend import service as backend_service

    ws = get_current_workspace()
    ws.ensure_dirs()
    session = get_backend_session(ws)
    try:
        org = backend_service.ensure_demo_organization(session, ws.user_id)
        backend_service.ensure_demo_dataset(session, org.id, ws.user_id, target_flows=target_flows, days=90)
        export = backend_service.get_demo_export(session, org.id, ws.user_id)
        org_id = org.id
    finally:
        session.close()
    config = load_config(config_path=workspace_config_path(CONFIG_PATH), db_path=workspace_db_path(DEFAULT_DB_PATH))
    _analyze_and_persist(export, config, source_type="historical_synthetic")
    st.session_state["data_mode"] = "historical"
    st.session_state["backend_org_id"] = org_id


def activate_org_mode(organization_id: str) -> None:
    """Data mode C: organization (live/uploaded) data from the backend DB."""
    _reset_range_widgets()
    from backend import service as backend_service

    ws = get_current_workspace()
    session = get_backend_session(ws)
    try:
        export = backend_service.get_org_export(session, organization_id, ws.user_id)
    finally:
        session.close()
    config = load_config(config_path=workspace_config_path(CONFIG_PATH), db_path=workspace_db_path(DEFAULT_DB_PATH))
    _analyze_and_persist(export, config, source_type="live" if export.flows else "upload")
    st.session_state["data_mode"] = "live"
    st.session_state["backend_org_id"] = organization_id


def get_live_monitor() -> LiveMonitor:
    """Retrieve or initialize the singleton LiveMonitor instance in session_state."""
    org_id = st.session_state.get("backend_org_id") if st.session_state.get("data_mode") == "live" else None
    monitor = st.session_state.get("live_monitor")
    if monitor is None or getattr(monitor, "backend_org_id", None) != org_id:
        factory = (lambda: get_backend_session()) if org_id else None
        monitor = LiveMonitor(db_path=workspace_db_path(DEFAULT_DB_PATH), backend_org_id=org_id, backend_session_factory=factory)
        st.session_state["live_monitor"] = monitor
    return monitor


def _analyze_and_persist(export: Export, config: DetectionConfig, source_type: str) -> None:
    """Run detection rules on Export, upsert alerts to SQLite, and cache in session_state."""
    network = ip_network(config.internal_cidr, strict=False)
    diagnostics: ScanDiagnostics = scan_with_diagnostics(export, config=config)
    df: pd.DataFrame = export.to_dataframe(config.internal_cidr)

    upsert_alerts(diagnostics.alerts, source_dataset=export.label, db_path=workspace_db_path(DEFAULT_DB_PATH))
    if config.threat_intel_auto_enrich and config.external_lookups_consent:
        creds = credential_status_summary(config)
        if any(v["enabled"] and v["configured"] for v in creds.values()):
            pending = [
                a for a in query_alerts(db_path=workspace_db_path(DEFAULT_DB_PATH))
                if not a.get("intel_checked_at")
            ]
            if pending:
                ThreatIntelligenceService(config=config, db_path=workspace_db_path(DEFAULT_DB_PATH)).enrich_db_alerts(pending)

    record_ingestion(
        export,
        source_type=source_type,
        alerts_generated=len(diagnostics.alerts),
        internal_fn=lambda ip: internal(ip, network),
        db_path=workspace_db_path(DEFAULT_DB_PATH),
    )

    cache_export_in_session(export, config, source_type=source_type, diagnostics=diagnostics, df=df)


def cache_export_in_session(
    export: Export,
    config: DetectionConfig,
    *,
    source_type: str = "upload",
    diagnostics: Any = None,
    df: Any = None,
) -> None:
    """Store an already-analyzed export in the session (no re-persisting)."""
    if diagnostics is None:
        diagnostics = scan_with_diagnostics(export, config=config)
    if df is None:
        df = export.to_dataframe(config.internal_cidr)
    st.session_state["export"] = export
    st.session_state["df"] = df
    st.session_state["diagnostics"] = diagnostics
    st.session_state["alerts"] = diagnostics.alerts
    st.session_state["config"] = config
    st.session_state["dataset_source_type"] = source_type
    st.session_state["_ws_user_id"] = get_current_workspace().user_id
    st.session_state["_last_updated"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    append_audit(get_current_workspace(), "analysis_run")


def load_demo_dataset() -> None:
    """Load sample/demo flows into the current (demo) workspace session."""
    candidates = [
        DATA_DIR / "sample_flows.csv",
        DATA_DIR / "demo" / "flows_100days.csv",
        DEFAULT_FLOWS_CSV,
    ]
    for candidate in candidates:
        if candidate.exists():
            load_csv_path_into_session(candidate, source_type="demo")
            return
    empty_export = Export("empty.csv", 0, [], [])
    _analyze_and_persist(empty_export, DetectionConfig(), source_type="demo")


def activate_demo_workspace() -> None:
    """Create a fresh temporary demo workspace and load demo data into it."""
    from workspace import create_demo_workspace, set_current_workspace

    for key in ("export", "df", "diagnostics", "alerts", "config", "_ws_user_id", "last_uploaded_sig", "live_monitor"):
        st.session_state.pop(key, None)
    ws = create_demo_workspace()
    set_current_workspace(ws)
    st.session_state["entered_app"] = True
    load_demo_dataset()


def load_csv_path_into_session(path: Path, source_type: str = "csv") -> None:
    """Load a CSV file from disk into session_state and analyze it."""
    init_db(workspace_db_path(DEFAULT_DB_PATH))
    config = load_config(config_path=workspace_config_path(CONFIG_PATH), db_path=workspace_db_path(DEFAULT_DB_PATH))
    export = read(path)
    _analyze_and_persist(export, config, source_type=source_type)


def load_uploaded_csv_into_session(file_bytes: bytes, filename: str) -> None:
    """Load uploaded CSV bytes into session_state and analyze them."""
    init_db(workspace_db_path(DEFAULT_DB_PATH))
    config = load_config(config_path=workspace_config_path(CONFIG_PATH), db_path=workspace_db_path(DEFAULT_DB_PATH))
    export = read_bytes(file_bytes, label=filename)
    _analyze_and_persist(export, config, source_type="upload")


def reanalyze_active_dataset(config: DetectionConfig | None = None) -> None:
    """Re-run detection rules against the active dataset using updated configuration."""
    export: Export | None = st.session_state.get("export")
    if export is None:
        return
    active_cfg = config or load_config(config_path=workspace_config_path(CONFIG_PATH), db_path=workspace_db_path(DEFAULT_DB_PATH))
    source_type = st.session_state.get("dataset_source_type", "csv")
    _analyze_and_persist(export, active_cfg, source_type=source_type)


def ensure_session_initialized() -> dict[str, Any]:
    """Ensure DB, configuration, and initial dataset are loaded in session_state."""
    if st.session_state.get("_prefs_ws") != get_current_workspace().user_id:
        _prefs = load_user_preferences()
        st.session_state["ui_prefs"] = _prefs
        if _prefs.get("theme") in ("dark", "light"):
            st.session_state["ui_theme_mode"] = _prefs["theme"]
        if _prefs.get("density"):
            st.session_state["ui_density"] = _prefs["density"]
        st.session_state["_prefs_ws"] = get_current_workspace().user_id
    _ws = get_current_workspace()
    import time as _time

    if _ws.is_demo and _ws.created_at and (_time.time() - _ws.created_at) > 3600:
        from workspace import clear_current_workspace, delete_demo_workspace

        delete_demo_workspace(_ws)
        clear_current_workspace()
        _ws = get_current_workspace()
    if st.session_state.get("_ws_user_id") not in (None, _ws.user_id):
        for _key in ("export", "df", "diagnostics", "alerts", "config", "dataset_source_type", "last_uploaded_sig", "live_monitor"):
            st.session_state.pop(_key, None)
    init_db(workspace_db_path(DEFAULT_DB_PATH))
    if "config" not in st.session_state:
        st.session_state["config"] = load_config(config_path=workspace_config_path(CONFIG_PATH), db_path=workspace_db_path(DEFAULT_DB_PATH))

    if "export" not in st.session_state:
        st.session_state.setdefault("data_mode", "sample")
        if DEFAULT_FLOWS_CSV.exists():
            load_csv_path_into_session(DEFAULT_FLOWS_CSV, source_type="csv")
        else:
            empty_export = Export("empty.csv", 0, [], [])
            _analyze_and_persist(empty_export, st.session_state["config"], source_type="csv")

    return {
        "export": st.session_state["export"],
        "df": st.session_state["df"],
        "diagnostics": st.session_state["diagnostics"],
        "alerts": st.session_state["alerts"],
        "config": st.session_state["config"],
    }


@st.cache_data(show_spinner=False)
def get_cached_period_pdf_bytes(
    kind: str,
    start_str: str,
    end_str: str,
    data_version: tuple[Any, ...],
    _source: Any,
    _config_dict: dict[str, Any],
    _db_alerts: tuple[dict[str, Any], ...],
    _mask_salt: str = "",
) -> bytes:
    """Shared Streamlit-cached builder for Day, Week, and Month Executive PDFs."""
    from executive_report import render_period_pdf_bytes

    cfg = DetectionConfig.from_dict(_config_dict)
    level = str(getattr(cfg, "ip_masking", "off") or "off")
    source = _source
    db_alerts = list(_db_alerts)
    if level != "off":
        from ip_masking import mask_db_alerts, mask_export

        db_alerts = mask_db_alerts(db_alerts, level, _mask_salt)
        if isinstance(source, dict) and source.get("export") is not None:
            source = {**source, "export": mask_export(source["export"], level, _mask_salt)}
    return render_period_pdf_bytes(
        kind,
        start_str,
        source=source,
        config=cfg,
        db_alerts=db_alerts,
        allow_empty=False,
    )


@st.cache_data(show_spinner=False)
def get_cached_html_report(
    data_version: tuple[Any, ...],
    _export: Export,
    _alerts: tuple[Any, ...],
    _db_alerts: tuple[dict[str, Any], ...],
    _historical: dict[str, Any] | None,
    _diagnostics: ScanDiagnostics | None,
    _config_dict: dict[str, Any],
    mask_level: str = "off",
    _mask_salt: str = "",
) -> str:
    """Cached HTML report generator to avoid redundant re-renders across UI interactions."""
    from report import render_html_string

    cfg = DetectionConfig.from_dict(_config_dict)
    return render_html_string(
        _export,
        list(_alerts),
        db_alerts=list(_db_alerts),
        historical=_historical,
        diagnostics=_diagnostics,
        config=cfg,
        ip_masking=mask_level,
        mask_salt=_mask_salt,
    )


@st.cache_data(show_spinner=False)
def get_cached_pdf_report(
    data_version: tuple[Any, ...],
    _export: Export,
    _alerts: tuple[Any, ...],
    _db_alerts: tuple[dict[str, Any], ...],
    _historical: dict[str, Any] | None,
    _diagnostics: ScanDiagnostics | None,
    mask_level: str = "off",
    _mask_salt: str = "",
) -> bytes:
    """Cached Technical PDF report generator."""
    from report import render_pdf_bytes

    return render_pdf_bytes(
        _export,
        list(_alerts),
        db_alerts=list(_db_alerts),
        historical=_historical,
        diagnostics=_diagnostics,
        ip_masking=mask_level,
        mask_salt=_mask_salt,
    )
