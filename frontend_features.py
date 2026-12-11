"""Pure helpers for frontend enhancements: deep-link slugs, SOC posture, command palette, saved views.

This module deliberately avoids Streamlit imports so every helper is unit-testable
without a running session. UI code in ``ui_theme`` / ``app`` / ``pages`` wires
these helpers to widgets and the SQLite settings store.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

# --------------------------------------------------------------------------
# Deep-link page slugs (?view=alerts, ?page=reports, ...)
# --------------------------------------------------------------------------

PAGE_SLUGS: dict[str, str] = {
    "overview": "Overview",
    "calendar": "Calendar",
    "analytics": "Network Analytics",
    "network-analytics": "Network Analytics",
    "alerts": "Detected Alerts",
    "detected-alerts": "Detected Alerts",
    "triage": "Triage Summary",
    "historical": "Historical Trends",
    "historical-trends": "Historical Trends",
    "devices": "Devices & Assets",
    "devices-assets": "Devices & Assets",
    "sources": "Network Sources",
    "network-sources": "Network Sources",
    "reports": "Reports",
    "settings": "Settings",
}

# Canonical (shortest) slug used when rendering shareable links.
CANONICAL_SLUGS: dict[str, str] = {
    "Overview": "overview",
    "Calendar": "calendar",
    "Network Analytics": "analytics",
    "Detected Alerts": "alerts",
    "Triage Summary": "triage",
    "Historical Trends": "historical",
    "Devices & Assets": "devices",
    "Network Sources": "sources",
    "Reports": "reports",
    "Settings": "settings",
}


def page_for_slug(slug: Any) -> str | None:
    """Resolve a URL slug (``?view=`` / ``?page=``) to a sidebar page name."""
    if slug is None:
        return None
    normalized = str(slug).strip().lower().replace("_", "-").replace(" ", "-")
    if not normalized:
        return None
    return PAGE_SLUGS.get(normalized)


def slug_for_page(page: Any) -> str:
    """Canonical URL slug for a sidebar page name (empty string if unknown)."""
    return CANONICAL_SLUGS.get(str(page or ""), "")


def push_recent(recent: list[str], page: str, *, limit: int = 5) -> list[str]:
    """Return a new most-recent-first list with ``page`` first (deduplicated)."""
    clean = str(page or "").strip()
    if not clean:
        return list(recent or [])
    out = [clean]
    for item in recent or []:
        if item != clean and item not in out:
            out.append(item)
    return out[: max(1, limit)]


# --------------------------------------------------------------------------
# SOC posture score (Overview at-a-glance health)
# --------------------------------------------------------------------------


def compute_soc_posture(
    *,
    open_alerts: int = 0,
    critical_open: int = 0,
    high_open: int = 0,
    investigating: int = 0,
    valid_pct: float = 100.0,
    total_alerts: int = 0,
) -> dict[str, Any]:
    """Compute a 0-100 SOC posture score from real alert / data-quality counts.

    100 is best. Critical and high open alerts weigh most; poor data quality
    also drags the score down because triage decisions get unreliable.
    """
    open_n = max(0, int(open_alerts or 0))
    crit_n = max(0, int(critical_open or 0))
    high_n = max(0, int(high_open or 0))
    inv_n = max(0, int(investigating or 0))
    total_n = max(0, int(total_alerts or 0))

    penalty = 0.0
    penalty += min(48.0, crit_n * 12.0)
    penalty += min(30.0, high_n * 6.0)
    penalty += min(12.0, max(0, open_n - crit_n - high_n) * 1.5)
    try:
        valid = float(valid_pct)
    except (TypeError, ValueError):
        valid = 100.0
    valid = max(0.0, min(100.0, valid))
    if valid < 95.0:
        penalty += min(10.0, (95.0 - valid) * 1.0)

    score = int(round(max(0.0, min(100.0, 100.0 - penalty))))
    if score >= 85:
        label, level = "Excellent", "ok"
    elif score >= 70:
        label, level = "Good", "ok"
    elif score >= 50:
        label, level = "Watch", "warn"
    else:
        label, level = "Needs attention", "critical"

    reasons: list[str] = []
    if crit_n:
        reasons.append(f"{crit_n} critical alert(s) open")
    if high_n:
        reasons.append(f"{high_n} high-severity alert(s) open")
    other_open = open_n - crit_n - high_n
    if other_open > 0:
        reasons.append(f"{other_open} other open alert(s)")
    if inv_n:
        reasons.append(f"{inv_n} under investigation")
    if valid < 95.0:
        reasons.append(f"Data quality {valid:.1f}% valid")
    if not reasons:
        reasons.append("No open alerts" if total_n else "No alerts recorded yet")
        if valid >= 95.0:
            reasons.append("Data quality healthy")
    return {"score": score, "label": label, "level": level, "reasons": reasons}


# --------------------------------------------------------------------------
# Command palette catalog
# --------------------------------------------------------------------------

# Each item: id, label, category, keywords, action
# action = {"type": "nav", "page": <sidebar page>} | {"type": "command", "command": <name>}
COMMAND_ITEMS: list[dict[str, Any]] = [
    {"id": "nav_overview", "label": "Go to Overview", "category": "Pages", "keywords": "home dashboard overview kpi", "action": {"type": "nav", "page": "Overview"}},
    {"id": "nav_calendar", "label": "Go to Calendar (UTC)", "category": "Pages", "keywords": "calendar day week month", "action": {"type": "nav", "page": "Calendar"}},
    {"id": "nav_analytics", "label": "Go to Network Analytics", "category": "Pages", "keywords": "traffic flows ports outbound threat intel analytics", "action": {"type": "nav", "page": "Network Analytics"}},
    {"id": "nav_alerts", "label": "Go to Detected Alerts", "category": "Pages", "keywords": "alerts queue security alerts list", "action": {"type": "nav", "page": "Detected Alerts"}},
    {"id": "nav_triage", "label": "Go to Triage Summary", "category": "Pages", "keywords": "triage investigation workbench case", "action": {"type": "nav", "page": "Triage Summary"}},
    {"id": "nav_historical", "label": "Go to Historical Trends", "category": "Pages", "keywords": "historical trends 90d long term", "action": {"type": "nav", "page": "Historical Trends"}},
    {"id": "nav_devices", "label": "Go to Devices & Assets", "category": "Pages", "keywords": "devices assets hosts inventory", "action": {"type": "nav", "page": "Devices & Assets"}},
    {"id": "nav_sources", "label": "Go to Network Sources", "category": "Pages", "keywords": "sources upload connect netflow live collector data source", "action": {"type": "nav", "page": "Network Sources"}},
    {"id": "nav_reports", "label": "Go to Reports", "category": "Pages", "keywords": "reports export pdf html csv download", "action": {"type": "nav", "page": "Reports"}},
    {"id": "nav_settings", "label": "Go to Settings", "category": "Pages", "keywords": "settings rules preferences appearance privacy", "action": {"type": "nav", "page": "Settings"}},
    {"id": "act_critical", "label": "View critical alerts only", "category": "Actions", "keywords": "critical high severity urgent open alerts", "action": {"type": "command", "command": "critical_alerts"}},
    {"id": "act_open", "label": "View open alerts queue", "category": "Actions", "keywords": "open awaiting investigation queue", "action": {"type": "command", "command": "open_alerts"}},
    {"id": "act_refresh", "label": "Refresh dashboard telemetry", "category": "Actions", "keywords": "refresh reload reanalyze rescan", "action": {"type": "command", "command": "refresh"}},
    {"id": "act_theme", "label": "Toggle dark / light theme", "category": "Actions", "keywords": "theme dark light appearance toggle", "action": {"type": "command", "command": "toggle_theme"}},
    {"id": "act_shortcuts", "label": "Keyboard shortcuts & tips", "category": "Help", "keywords": "help shortcuts tips keyboard keys", "action": {"type": "command", "command": "shortcuts"}},
    {"id": "act_privacy", "label": "Open Privacy & my data", "category": "Help", "keywords": "privacy masking export my data delete consent", "action": {"type": "command", "command": "privacy"}},
]


def filter_command_items(query: str | None, *, recent_pages: list[str] | None = None, limit: int = 8) -> list[dict[str, Any]]:
    """Filter the command catalog by a free-text query (recents first when empty)."""
    needle = str(query or "").strip().lower()
    if not needle:
        items = list(COMMAND_ITEMS)
        recents = [str(p) for p in (recent_pages or [])]
        if recents:
            def _rank(item: dict[str, Any]) -> tuple[int, int]:
                action = item.get("action") or {}
                page = action.get("page") if action.get("type") == "nav" else None
                return (0, recents.index(page)) if page in recents else (1, COMMAND_ITEMS.index(item))

            items.sort(key=_rank)
        return items[: max(1, limit)]
    tokens = needle.split()
    scored: list[tuple[int, dict[str, Any]]] = []
    for idx, item in enumerate(COMMAND_ITEMS):
        haystack = f"{item['label']} {item['category']} {item['keywords']}".lower()
        if all(tok in haystack for tok in tokens):
            # Prefer label hits, then earlier catalog position for stability.
            label_hits = sum(1 for tok in tokens if tok in str(item["label"]).lower())
            scored.append((-label_hits * 100 + idx, item))
    scored.sort(key=lambda pair: pair[0])
    return [item for _, item in scored[: max(1, limit)]]


# --------------------------------------------------------------------------
# Saved alert views (persisted via database.load_setting / save_setting)
# --------------------------------------------------------------------------

ALERT_VIEW_FILTER_KEYS: tuple[str, ...] = (
    "alerts_q",
    "alerts_sev",
    "alerts_cat",
    "alerts_status",
    "alerts_use_date",
    "alerts_proto_filter",
    "alerts_dir_filter",
    "alerts_use_global",
)


def normalize_saved_views(raw: Any) -> list[dict[str, Any]]:
    """Coerce arbitrary persisted JSON into a clean saved-views list."""
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()[:60]
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        filters = entry.get("filters") if isinstance(entry.get("filters"), dict) else {}
        clean_filters = {k: filters[k] for k in ALERT_VIEW_FILTER_KEYS if k in filters}
        out.append(
            {
                "name": name,
                "page": str(entry.get("page") or "Detected Alerts"),
                "filters": clean_filters,
                "created_at": str(entry.get("created_at") or ""),
            }
        )
    return out


def add_saved_view(views: list[dict[str, Any]], name: str, filters: dict[str, Any], *, page: str = "Detected Alerts") -> list[dict[str, Any]]:
    """Add (or replace, case-insensitively) a saved view. Returns the new list."""
    clean_name = str(name or "").strip()[:60]
    if not clean_name:
        return normalize_saved_views(views)
    clean_filters = {k: filters[k] for k in ALERT_VIEW_FILTER_KEYS if k in (filters or {})}
    rest = [v for v in normalize_saved_views(views) if v["name"].lower() != clean_name.lower()]
    rest.append(
        {
            "name": clean_name,
            "page": str(page or "Detected Alerts"),
            "filters": clean_filters,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
    )
    return rest


def delete_saved_view(views: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    """Remove a saved view by name (case-insensitive)."""
    target = str(name or "").strip().lower()
    return [v for v in normalize_saved_views(views) if v["name"].lower() != target]


def sanitize_alert_view_filters(
    filters: dict[str, Any] | None,
    *,
    valid_categories: list[str] | None = None,
    valid_severities: tuple[str, ...] = ("All", "Critical", "High", "Medium", "Low"),
    valid_statuses: tuple[str, ...] = ("All", "Open", "Investigating", "Resolved", "False Positive"),
    valid_protocols: list[str] | None = None,
    valid_directions: tuple[str, ...] = ("All", "Outbound", "Inbound", "Internal", "External"),
) -> dict[str, Any]:
    """Validate a saved view's filters against currently available options.

    Values that no longer exist (e.g. a category from a previous dataset)
    fall back to ``"All"`` so applying a stale view never crashes a widget.
    """
    raw = filters or {}
    out: dict[str, Any] = {}
    out["alerts_q"] = str(raw.get("alerts_q") or "")
    out["alerts_sev"] = raw.get("alerts_sev") if raw.get("alerts_sev") in valid_severities else "All"
    cats = list(valid_categories or [])
    out["alerts_cat"] = raw.get("alerts_cat") if (not cats or raw.get("alerts_cat") in cats or raw.get("alerts_cat") == "All") else "All"
    out["alerts_status"] = raw.get("alerts_status") if raw.get("alerts_status") in valid_statuses else "All"
    out["alerts_use_date"] = bool(raw.get("alerts_use_date"))
    protos = list(valid_protocols or [])
    out["alerts_proto_filter"] = raw.get("alerts_proto_filter") if (not protos or raw.get("alerts_proto_filter") in protos or raw.get("alerts_proto_filter") == "All") else "All"
    out["alerts_dir_filter"] = raw.get("alerts_dir_filter") if raw.get("alerts_dir_filter") in valid_directions else "All"
    out["alerts_use_global"] = bool(raw.get("alerts_use_global"))
    return out
