"""PS-05 Network Watch — Enterprise SOC Dashboard Entrypoint."""

from __future__ import annotations

from html import escape

import streamlit as st

st.set_page_config(
    page_title="Network Watch | Enterprise SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

from auth import get_session_user, logout, require_login
from config import DEFAULT_DB_PATH, hosted_mode, placeholder_secret_names
from database import query_alerts
from pages import (
    alert_investigation,
    alerts,
    calendar_view,
    devices,
    historical_analytics,
    network_sources,
    overview,
    reports_center,
    settings,
    traffic_analytics,
)
from frontend_features import page_for_slug, push_recent
from ui_theme import (
    NAV_LABELS,
    activate_historical_mode,
    activate_sample_mode,
    ensure_session_initialized,
    get_live_monitor,
    get_user_preferences,
    inject_soc_theme,
    load_demo_dataset,
    lucide_svg,
    render_app_footer,
    render_top_navbar,
    save_user_preferences,
    theme_tokens,
)
from workspace import workspace_db_path

PAGES = {
    "Overview": overview.render,
    "Calendar": calendar_view.render,
    "Network Analytics": traffic_analytics.render,
    "Detected Alerts": alerts.render,
    "Triage Summary": alert_investigation.render,
    "Historical Trends": historical_analytics.render,
    "Devices & Assets": devices.render,
    "Network Sources": network_sources.render,
    "Reports": reports_center.render,
    "Settings": settings.render,
}

# Preserve compatibility with internal/legacy page names by routing to the unified page & sub-tab.
NAV_ALIASES: dict[str, tuple[str, tuple[str, str] | None]] = {
    "Security Alerts": ("Detected Alerts", None),
    "Alert Investigation": ("Triage Summary", None),
    "Data Source": ("Network Sources", ("ns_active_tab", "Sources")),
    "Connect Data": ("Network Sources", ("ns_active_tab", "Upload")),
    "Live Monitoring": ("Network Sources", ("ns_active_tab", "Live")),
    "Historical (90d)": ("Historical Trends", ("ht_source_tab", "Backend 90d")),
    "Historical Analytics": ("Historical Trends", None),
    "Traffic Analytics": ("Network Analytics", ("na_active_tab", "Traffic & Flows")),
    "Port Activity": ("Network Analytics", ("na_active_tab", "Port Activity")),
    "Outbound Traffic": ("Network Analytics", ("na_active_tab", "Outbound & Exfil")),
    "Threat Intelligence": ("Network Analytics", ("na_active_tab", "Threat Intel")),
    "Detection Rules": ("Settings", ("settings_active_tab", "Rules")),
    "Privacy": ("Settings", ("settings_active_tab", "Privacy")),
}


def _resolve_nav_target(target: str | None) -> str | None:
    if not target:
        return None
    if target in PAGES:
        return target
    alias = NAV_ALIASES.get(target)
    if alias:
        page_key, subtab = alias
        if subtab:
            st.session_state[subtab[0]] = subtab[1]
        return page_key
    return None


def _dismiss_landing() -> None:
    """Dismiss the onboarding banner for this session and remember it per user."""
    st.session_state["landing_dismissed"] = True
    try:
        save_user_preferences({"landing_dismissed": True})
    except Exception:
        pass


def _render_landing_banner() -> None:
    """Compact Data Source Selection banner shown on initial open until dismissed."""
    if st.session_state.get("landing_dismissed"):
        return
    try:
        if get_user_preferences().get("landing_dismissed"):
            _dismiss_landing()
            return
    except Exception:
        pass
    t = theme_tokens()
    st.markdown(
        f"""
        <div class="soc-card" style="padding:16px 20px;border-left:3px solid {t['cyan']};">
            <div style="display:flex;align-items:center;gap:12px;">
                <span class="ds-icon">{lucide_svg("database", size=20, color=t["cyan"])}</span>
                <div>
                    <div style="font-size:1.1rem;font-weight:700;line-height:1.2;color:{t['text_main']};">Choose Your Data Mode</div>
                    <div style="font-size:0.83rem;color:{t['text_muted']};margin-top:2px;">
                        Network Watch reads connection metadata only (IPs, ports, protocol, bytes, time) — never message contents.
                    </div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    col_sample, col_hist, col_org, col_dismiss = st.columns(4)
    with col_sample:
        st.markdown(
            f'<div class="ds-card"><span class="ds-icon">{lucide_svg("layout-dashboard", size=19, color=t["cyan"])}</span>'
            '<div class="ds-title">Sample Data (Demo)</div>'
            '<div class="ds-desc">Campus firewall flows with alerts, analytics and reports. Clearly marked DEMO MODE.</div></div>',
            unsafe_allow_html=True,
        )
        if st.button("Use Sample Data", key="ds_sample_btn", width="stretch"):
            with st.spinner("Loading sample data..."):
                activate_sample_mode()
            _dismiss_landing()
            st.session_state["nav_jump"] = "Overview"
            st.rerun()
    with col_hist:
        st.markdown(
            f'<div class="ds-card"><span class="ds-icon">{lucide_svg("history", size=19, color=t["cyan"])}</span>'
            '<div class="ds-title">Historical Demo (90d)</div>'
            '<div class="ds-desc">~120k SYNTHETIC DEMO flows over 90 days in the backend DB with long-term trends.</div></div>',
            unsafe_allow_html=True,
        )
        if st.button("Load Historical Demo", key="ds_hist_btn", width="stretch"):
            with st.spinner("Seeding 90-day synthetic demo dataset..."):
                try:
                    activate_historical_mode()
                except Exception:
                    st.error("Historical demo data could not be prepared. Please try Network Sources.")
                else:
                    _dismiss_landing()
                    st.session_state["nav_jump"] = "Overview"
                    st.rerun()
    with col_org:
        st.markdown(
            f'<div class="ds-card"><span class="ds-icon">{lucide_svg("network", size=19, color=t["cyan"])}</span>'
            '<div class="ds-title">Connect Organization</div>'
            '<div class="ds-desc">Upload CSVs or configure authorized NetFlow, sFlow, Syslog, or live collectors.</div></div>',
            unsafe_allow_html=True,
        )
        if st.button("Connect Organization", key="ds_org_btn", width="stretch"):
            _dismiss_landing()
            st.session_state["ns_active_tab"] = "Sources"
            st.session_state["nav_jump"] = "Network Sources"
            st.rerun()
    with col_dismiss:
        st.markdown(
            f'<div class="ds-card"><span class="ds-icon">{lucide_svg("shield", size=19, color=t["cyan"])}</span>'
            '<div class="ds-title">Continue to SOC</div>'
            '<div class="ds-desc">Keep the currently loaded telemetry and hide this quick-start banner.</div></div>',
            unsafe_allow_html=True,
        )
        if st.button("Continue to Dashboard", key="landing_continue_btn", type="primary", width="stretch"):
            _dismiss_landing()
            st.rerun()


def main() -> None:
    require_login()
    if hosted_mode():
        bad_secrets = placeholder_secret_names()
        if bad_secrets:
            st.error(
                "Server configuration error: placeholder secret(s) detected ("
                + ", ".join(bad_secrets)
                + "). Set real values in the host secret store and restart."
            )
            st.stop()
        try:
            from data_controls import run_retention_cleanup

            run_retention_cleanup()
        except Exception:
            pass

    if st.session_state.pop("want_demo", False):
        load_demo_dataset()
    inject_soc_theme()
    state = ensure_session_initialized()
    export = state["export"]
    active_alerts = state["alerts"]
    monitor = get_live_monitor()
    t = theme_tokens()

    with st.sidebar:
        collapsed = bool(st.session_state.get("sidebar_collapsed", False))
        # Brand Header + Collapse Toggle
        b_col1, b_col2 = st.columns([4.0, 1.1]) if not collapsed else (st.container(), None)
        if not collapsed:
            with b_col1:
                st.markdown(
                    f"""
                    <div class="brand-box" style="margin-bottom:0;">
                        <div class="brand-icon">{lucide_svg("shield", size=18, color=t["cyan"])}</div>
                        <div class="nw-hide-collapsed">
                            <div class="brand-title">Network Watch</div>
                            <div class="brand-sub">Enterprise SOC</div>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            with b_col2:
                if st.button("◀", key="sb_collapse_btn", help="Collapse sidebar to icon rail", width="stretch"):
                    st.session_state["sidebar_collapsed"] = True
                    st.rerun()
        else:
            st.markdown(
                f"""
                <div class="brand-box" title="Network Watch — Enterprise SOC">
                    <div class="brand-icon">{lucide_svg("shield", size=18, color=t["cyan"])}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button("▶", key="sb_expand_btn", help="Expand sidebar", width="stretch"):
                st.session_state["sidebar_collapsed"] = False
                st.rerun()

        st.markdown("<div style='height:0.35rem'></div>", unsafe_allow_html=True)

        # Resolve programmatic jumps & URL query params cleanly
        jump_target = _resolve_nav_target(st.session_state.pop("nav_jump", None))
        if jump_target:
            st.session_state["sidebar_nav_radio"] = jump_target
        elif st.session_state.get("sidebar_nav_radio") not in PAGES:
            mapped = _resolve_nav_target(st.session_state.get("sidebar_nav_radio"))
            # Deep links: ?view=alerts / ?page=reports (see footer slug hint).
            _qp_slug_raw = str(st.query_params.get("view") or st.query_params.get("page") or "")
            _qp_slug_page = page_for_slug(_qp_slug_raw) if _qp_slug_raw and st.session_state.get("_qp_applied") != _qp_slug_raw else None
            if mapped:
                st.session_state["sidebar_nav_radio"] = mapped
            elif _qp_slug_page:
                st.session_state["sidebar_nav_radio"] = _qp_slug_page
                st.session_state["_qp_applied"] = _qp_slug_raw
            else:
                qp_view = str(st.query_params.get("view", "")).strip().lower()
                if qp_view in ("day", "week", "month") and st.query_params.get("date"):
                    st.session_state["sidebar_nav_radio"] = "Calendar"
                else:
                    st.session_state["sidebar_nav_radio"] = "Overview"

        nav_choice = st.radio(
            "SOC Navigation",
            options=list(PAGES.keys()),
            format_func=lambda k: NAV_LABELS.get(k, k),
            key="sidebar_nav_radio",
            label_visibility="collapsed",
        )
        st.session_state["_recent_pages"] = push_recent(list(st.session_state.get("_recent_pages") or []), nav_choice)

        if st.button("⌘ Commands", key="sidebar_command_palette_btn", width="stretch", help="Jump to any page or run an action"):
            st.session_state["_open_command_palette"] = True
            st.rerun()
        if not collapsed:
            st.caption("Tip: append `?view=alerts` (or `reports`, `devices`, …) to the URL to deep-link a page.")

        # Compact Workspace Status & Profile Footer at the bottom of the sidebar
        st.markdown("<div style='height:1.0rem'></div>", unsafe_allow_html=True)
        if not collapsed:
            st.divider()
            open_count = len(query_alerts(status="Open", db_path=workspace_db_path(DEFAULT_DB_PATH)))
            live_badge = "Live Capture Active" if monitor.is_running else "Offline Flow Mode"
            st.caption(f"Source: `{export.label}`")
            st.caption(f"Flows: **{len(export.flows):,}** · Open Alerts: **{open_count}**")
            st.caption(f"Engine: **{live_badge}**")

        _profile_email = (get_session_user() or {}).get("email") if hosted_mode() else ""
        _profile_label = _profile_email or ("Demo Analyst" if st.session_state.get("is_demo") else "Local Analyst")
        _initials = "".join(part[0] for part in _profile_label.replace("@", " ").replace(".", " ").split()[:2]).upper() or "NW"
        st.markdown(
            f"""
            <div class="profile-card" title="{escape(_profile_label)} — SOC Analyst">
                <span class="avatar">{escape(_initials)}</span>
                <div class="nw-hide-collapsed" style="min-width:0;">
                    <div style="font-weight:700;font-size:0.84rem;color:{t['text_main']};white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">{escape(_profile_label)}</div>
                    <div style="font-size:0.72rem;color:{t['text_muted']};">SOC Analyst</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if not collapsed:
            if st.button("Privacy & my data", key="sidebar_privacy_btn", width="stretch"):
                st.session_state["settings_active_tab"] = "Privacy"
                st.session_state["nav_jump"] = "Settings"
                st.rerun()
            if hosted_mode() and (get_session_user() is not None or st.session_state.get("is_demo")):
                if st.button("Log out" if get_session_user() else "Exit demo", key="sidebar_logout_btn", width="stretch"):
                    logout()
                    st.rerun()

    # Global Command Bar + Optional Initial Onboarding Banner + Active Page
    render_top_navbar(export, active_alerts, monitor, current_page=nav_choice)
    _render_landing_banner()
    PAGES[nav_choice]()
    render_app_footer(nav_choice)


if __name__ == "__main__":
    main()
