"""Report generation in CLI text, offline self-contained HTML, CSV, and PDF formats."""

from __future__ import annotations

from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from html import escape
import io
from ipaddress import ip_network
import json
import math
from pathlib import Path
from typing import Any

from fpdf import FPDF

from config import DetectionConfig
from csv_safe import sanitize_csv_row
from flows import Export, internal
from ip_masking import mask_alerts, mask_db_alerts, mask_export, mask_ip
from rules import (
    Alert,
    KINDS,
    LARGE_UPLOAD,
    MIB,
    PORT_ACTIVITY,
    REPEATED_UPLOAD,
    ScanDiagnostics,
    UNUSUAL_PORT,
)
from traffic_views import (
    SERVICE_MAP,
    alert_kind_counts,
    donut_service_slices,
    format_bytes_auto,
    hour_weekday_heatmap,
    infer_service,
    kpi_deltas,
    service_color,
    top_talkers,
    traffic_by_service,
    traffic_direction_summary,
    traffic_trend,
)


def _svg_icon(kind: str, color: str = "#38bdf8") -> str:
    """Return an inline HTML5 Lucide-style SVG icon with no external namespaces or URLs."""
    paths = {
        "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
        "activity": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
        "server": '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>',
        "alert": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
        "radar": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 12 18 6"/>',
        "upload": '<path d="M4 14.9A7 7 0 1 1 15.7 8h1.8a4.5 4.5 0 0 1 2.5 8.2"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/>',
        "history": '<path d="M3 12a9 9 0 1 0 9-9"/><polyline points="12 7 12 12 15 14"/>',
        "pie": '<path d="M21.21 15.89A10 10 0 1 1 8 2.83"/><path d="M22 12A10 10 0 0 0 12 2v10z"/>',
        "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
        "calendar": '<rect width="18" height="18" x="3" y="4" rx="2" ry="2"/><line x1="16" x2="16" y1="2" y2="6"/><line x1="8" x2="8" y1="2" y2="6"/><line x1="3" x2="21" y1="10" y2="10"/>',
    }
    inner = paths.get(kind, paths["shield"])
    return (
        f'<svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true" '
        f'fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{inner}</svg>'
    )


def window(alert: Alert) -> str:
    """Format an alert's UTC timestamp or time window."""
    start = alert.start.strftime("%Y-%m-%d %H:%M:%S")
    if alert.start == alert.end:
        return start
    ending = "%H:%M:%S" if alert.start.date() == alert.end.date() else "%Y-%m-%d %H:%M:%S"
    return start + " to " + alert.end.strftime(ending)


def counts(alerts: list[Alert]) -> list[tuple[str, int]]:
    """Return ordered (kind, count) pairs for all alert categories."""
    by_kind = Counter(alert.kind for alert in alerts)
    return [(kind, by_kind[kind]) for kind in KINDS]


def severity_counts(alerts: list[Alert]) -> dict[str, int]:
    """Return counts of High, Medium, and Low severity alerts."""
    by_sev = Counter(getattr(alert, "severity", "Medium") for alert in alerts)
    return {sev: by_sev.get(sev, 0) for sev in ("High", "Medium", "Low")}


def console(export: Export, alerts: list[Alert], limit: int) -> str:
    """Render concise CLI summary text for watch.py."""
    lines = [
        f"{export.label} | Read {len(export.flows):,} of {export.records:,} flow records "
        f"(invalid: {export.invalid_count:,}, duplicates: {export.duplicate_count:,})",
        f"{export.sources:,} sources | {export.devices:,} devices | {export.period}",
        f"{len(export.issues):,} row warnings | {len(alerts):,} alerts in this selection",
        " | ".join(f"{kind}: {count:,}" for kind, count in counts(alerts)),
    ]
    lines.extend(
        f"[{a.severity}] {window(a)} | {a.kind} | {a.host} -> {a.dst_ip} | {a.reason}"
        for a in alerts[:limit]
    )
    if not alerts:
        lines.append("No alerts in this selection.")
    elif len(alerts) > limit:
        lines.append(f"{len(alerts) - limit:,} more in the report.")
    return "\n".join(lines)


def _svg_sparkline(vals: list[float | int], color: str = "#38bdf8") -> str:
    if not vals or len(vals) < 2:
        return ""
    w, h = 84, 24
    vmin, vmax = min(vals), max(vals)
    span = (vmax - vmin) or 1.0
    pts = []
    for idx, val in enumerate(vals):
        x = idx / (len(vals) - 1) * (w - 4) + 2
        y = h - 3 - ((val - vmin) / span) * (h - 6)
        pts.append(f"{x:.1f},{y:.1f}")
    return (
        f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="KPI sparkline">'
        f'<title>Trend sparkline</title>'
        f'<polyline fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" '
        f'stroke-linejoin="round" points="{" ".join(pts)}"/></svg>'
    )


def _delta_pill(delta_pct: float | None) -> str:
    if delta_pct is None:
        return '<span class="kpi-delta delta-flat">No prior period</span>'
    if delta_pct > 0:
        return f'<span class="kpi-delta delta-up">&#9650; +{delta_pct:.1f}%</span>'
    if delta_pct < 0:
        return f'<span class="kpi-delta delta-down">&#9660; {delta_pct:.1f}%</span>'
    return '<span class="kpi-delta delta-flat">0.0%</span>'


def card(
    label: str,
    count_text: str | int,
    subtext: str = "",
    accent: str = "#38bdf8",
    icon: str = "activity",
    delta_pct: float | None = None,
    sparkline_vals: list[float | int] | None = None,
    show_delta: bool = False,
) -> str:
    """Render an upgraded SOC KPI card with optional delta pill and SVG sparkline."""
    display = f"{count_text:,}" if isinstance(count_text, int) else escape(str(count_text))
    delta_html = _delta_pill(delta_pct) if show_delta else ""
    spark_html = _svg_sparkline(sparkline_vals or [], color=accent)
    return (
        f'<div class="kpi-card" style="border-top-color:{accent};">'
        f'<div class="kpi-head"><span class="kpi-label">{escape(label)}</span>{_svg_icon(icon, accent)}</div>'
        f'<div class="kpi-val-row"><div class="kpi-value">{display}</div>{delta_html}</div>'
        f'<div class="kpi-foot"><div class="kpi-sub">{escape(subtext)}</div>{spark_html}</div>'
        "</div>"
    )


def _severity_merged_card(kpis: dict[str, Any]) -> str:
    """Render a merged stacked-bar severity card when Medium/Low alerts are zero."""
    high = kpis["high_alerts"]
    med = kpis["medium_alerts"]
    low = kpis["low_alerts"]
    total = max(1, high + med + low)
    hp = high / total * 100.0
    mp = med / total * 100.0
    lp = low / total * 100.0
    return (
        '<div class="kpi-card" style="border-top-color:#ef4444;">'
        f'<div class="kpi-head"><span class="kpi-label">Alerts by Severity</span>{_svg_icon("alert", "#ef4444")}</div>'
        f'<div class="kpi-value">{kpis["total_alerts"]:,}</div>'
        '<div class="sev-stack" role="img" aria-label="Severity distribution bar">'
        f'<div style="width:{hp:.1f}%;background:#ef4444;" title="High: {high}"></div>'
        f'<div style="width:{mp:.1f}%;background:#f59e0b;" title="Medium: {med}"></div>'
        f'<div style="width:{lp:.1f}%;background:#38bdf8;" title="Low: {low}"></div>'
        "</div>"
        '<div class="sev-legend">'
        f'<span><strong style="color:#ef4444;">High: {high}</strong></span>'
        f'<span>Med: {med}</span>'
        f'<span>Low: {low}</span>'
        "</div></div>"
    )


def _svg_trend_chart(trend_data: dict[str, Any]) -> str:
    """Build an inline offline SVG area/line trend chart with moving average and alert markers."""
    series = trend_data["series"]
    if series.empty:
        return '<div class="empty-state">No flow timestamps available to plot a traffic trend.</div>'

    w, h = 980, 290
    pad_l, pad_r, pad_t, pad_b = 72, 24, 28, 44
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    n = len(series)
    max_val = max(
        float(series["total_bytes"].max()),
        float(series["outbound_bytes"].max()),
        float(series["inbound_bytes"].max()),
        float(series["internal_bytes"].max()),
        float(series["moving_avg_bytes"].max()),
        1.0,
    )

    def _x(idx: int) -> float:
        if n <= 1:
            return pad_l + plot_w / 2.0
        return pad_l + (idx / (n - 1)) * plot_w

    def _y(val: float) -> float:
        return pad_t + plot_h - (max(0.0, val) / max_val) * plot_h

    # Horizontal gridlines (4 steps)
    grid_parts: list[str] = []
    for step in range(5):
        frac = step / 4.0
        yv = pad_t + plot_h - frac * plot_h
        val_lbl = format_bytes_auto(max_val * frac)
        grid_parts.append(
            f'<line x1="{pad_l}" y1="{yv:.1f}" x2="{w - pad_r}" y2="{yv:.1f}" '
            'stroke="rgba(148,163,184,0.22)" stroke-dasharray="3,3"/>'
            f'<text x="{pad_l - 8}" y="{yv + 4:.1f}" text-anchor="end" fill="var(--text-muted)" font-size="11">{escape(val_lbl)}</text>'
        )

    # X-axis ticks (up to 7 labels)
    labels = series["label"].tolist()
    tick_step = max(1, n // 6)
    x_ticks: list[str] = []
    for idx in range(0, n, tick_step):
        xv = _x(idx)
        x_ticks.append(
            f'<text x="{xv:.1f}" y="{h - 14}" text-anchor="middle" fill="var(--text-muted)" font-size="11">{escape(labels[idx])}</text>'
        )
    if (n - 1) % tick_step != 0 and n > 1:
        x_ticks.append(
            f'<text x="{_x(n - 1):.1f}" y="{h - 14}" text-anchor="end" fill="var(--text-muted)" font-size="11">{escape(labels[-1])}</text>'
        )

    def _poly_points(col: str) -> str:
        vals = series[col].tolist()
        return " ".join(f"{_x(i):.1f},{_y(float(v)):.1f}" for i, v in enumerate(vals))

    def _area_path(col: str) -> str:
        vals = series[col].tolist()
        if not vals:
            return ""
        pts = [f"{_x(i):.1f},{_y(float(v)):.1f}" for i, v in enumerate(vals)]
        base_y = pad_t + plot_h
        return f"M {_x(0):.1f},{base_y:.1f} L " + " L ".join(pts) + f" L {_x(len(vals) - 1):.1f},{base_y:.1f} Z"

    # Min and Max labels on total_bytes
    totals = [float(v) for v in series["total_bytes"].tolist()]
    max_idx = max(range(len(totals)), key=lambda i: totals[i])
    min_idx = min(range(len(totals)), key=lambda i: totals[i])
    peak_x, peak_y = _x(max_idx), _y(totals[max_idx])
    min_x, min_y = _x(min_idx), _y(totals[min_idx])
    extrema_svg = (
        f'<circle cx="{peak_x:.1f}" cy="{peak_y:.1f}" r="4" fill="var(--text-main)"/>'
        f'<text x="{min(w - 110, max(pad_l + 40, peak_x)):.1f}" y="{max(16, peak_y - 9):.1f}" '
        f'text-anchor="middle" fill="var(--text-main)" font-size="11" font-weight="600">Max: {escape(format_bytes_auto(totals[max_idx]))}</text>'
    )
    if min_idx != max_idx:
        extrema_svg += (
            f'<circle cx="{min_x:.1f}" cy="{min_y:.1f}" r="3.5" fill="var(--text-muted)"/>'
            f'<text x="{min(w - 90, max(pad_l + 40, min_x)):.1f}" y="{min(h - 48, min_y + 15):.1f}" '
            f'text-anchor="middle" fill="var(--text-muted)" font-size="10">Min: {escape(format_bytes_auto(totals[min_idx]))}</text>'
        )

    # Alert markers
    markers_svg: list[str] = []
    for m in trend_data["alert_markers"]:
        mx = _x(m["bucket_index"])
        my = _y(float(m["y_bytes"]))
        tip = f"{m['severity']} | {m['kind']} | {m['host']} -> {m['dst_ip']} ({m['time_str']})"
        markers_svg.append(
            f'<g><title>{escape(tip)}</title>'
            f'<circle cx="{mx:.1f}" cy="{my:.1f}" r="5.5" fill="{m["color"]}" stroke="#0b1220" stroke-width="1.5"/>'
            "</g>"
        )

    gran = trend_data["granularity"].capitalize()
    ma_w = trend_data["ma_window"]
    ma_unit = "h" if trend_data["granularity"] == "hourly" else ("d" if trend_data["granularity"] == "daily" else "w")

    svg = (
        f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Network traffic trend over time">'
        f'<title>Network Traffic Over Time ({gran})</title>'
        f'<desc>Traffic volume in bytes across outbound, inbound, and internal directions with {ma_w}{ma_unit} moving average and alert markers.</desc>'
        + "".join(grid_parts)
        + "".join(x_ticks)
        + f'<path d="{_area_path("inbound_bytes")}" fill="rgba(56,189,248,0.12)"/>'
        + f'<path d="{_area_path("outbound_bytes")}" fill="rgba(245,158,11,0.12)"/>'
        + f'<polyline fill="none" stroke="#6366f1" stroke-width="1.8" points="{_poly_points("internal_bytes")}"/>'
        + f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.1" points="{_poly_points("inbound_bytes")}"/>'
        + f'<polyline fill="none" stroke="#f59e0b" stroke-width="2.1" points="{_poly_points("outbound_bytes")}"/>'
        + f'<polyline fill="none" stroke="var(--text-main)" stroke-width="1.8" stroke-dasharray="5,4" points="{_poly_points("moving_avg_bytes")}"/>'
        + extrema_svg
        + "".join(markers_svg)
        + "</svg>"
    )

    legend = (
        '<div class="sev-legend" style="margin-top:8px;">'
        '<span><span class="legend-swatch" style="display:inline-block;background:#f59e0b;"></span> Outbound</span>'
        '<span><span class="legend-swatch" style="display:inline-block;background:#38bdf8;"></span> Inbound</span>'
        '<span><span class="legend-swatch" style="display:inline-block;background:#6366f1;"></span> Internal</span>'
        f'<span><span class="legend-swatch" style="display:inline-block;border-bottom:2px dashed var(--text-main);background:transparent;"></span> {ma_w}{ma_unit} Moving Avg</span>'
        '<span><span class="legend-swatch" style="display:inline-block;border-radius:50%;background:#ef4444;"></span> High Alert</span>'
        '<span><span class="legend-swatch" style="display:inline-block;border-radius:50%;background:#f59e0b;"></span> Medium Alert</span>'
        '<span><span class="legend-swatch" style="display:inline-block;border-radius:50%;background:#38bdf8;"></span> Low Alert</span>'
        "</div>"
    )
    return svg + legend


def _svg_donut_chart(
    slices: list[dict[str, Any]],
    *,
    label_key: str,
    center_title: str,
    center_value: str,
    aria_title: str,
) -> str:
    """Build an inline offline SVG donut chart with center total and text legend."""
    if not slices:
        return '<div class="empty-state">No traffic records to display.</div>'

    total = float(sum(s["bytes"] for s in slices)) or 1.0
    r = 64.0
    circ = 2.0 * math.pi * r
    offset = 0.0
    circles: list[str] = []

    for s in slices:
        frac = max(0.0, float(s["bytes"]) / total)
        dash = frac * circ
        gap = max(0.0, circ - dash)
        tip = f"{s[label_key]}: {format_bytes_auto(s['bytes'])} ({s['share_pct']:.1f}%)"
        circles.append(
            f'<circle cx="90" cy="90" r="{r}" fill="transparent" stroke="{s["color"]}" '
            f'stroke-width="24" stroke-dasharray="{dash:.2f} {gap:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 90 90)">'
            f'<title>{escape(tip)}</title></circle>'
        )
        offset += dash

    svg = (
        '<svg width="180" height="180" viewBox="0 0 180 180" role="img" '
        f'aria-label="{escape(aria_title)}">'
        f'<title>{escape(aria_title)}</title>'
        f'<desc>Circular chart totaling {escape(center_value)}</desc>'
        '<circle cx="90" cy="90" r="64" fill="transparent" stroke="rgba(148,163,184,0.12)" stroke-width="24"/>'
        + "".join(circles)
        + f'<text x="90" y="84" text-anchor="middle" fill="var(--text-muted)" font-size="10" font-weight="600">{escape(center_title.upper())}</text>'
        + f'<text x="90" y="103" text-anchor="middle" fill="var(--text-main)" font-size="15" font-weight="700">{escape(center_value)}</text>'
        + "</svg>"
    )

    legend_items = []
    for s in slices:
        legend_items.append(
            '<div class="legend-item">'
            f'<div class="legend-left"><span class="legend-swatch" style="background:{s["color"]};"></span>'
            f'<span class="legend-name">{escape(str(s[label_key]))}</span></div>'
            f'<div class="legend-val mono">{escape(format_bytes_auto(s["bytes"]))} ({s["share_pct"]:.1f}%)</div>'
            "</div>"
        )

    return f'<div class="donut-wrap">{svg}<div class="legend-list">{"".join(legend_items)}</div></div>'


def _busiest_quietest_html(service_df: Any) -> str:
    """Render Top 5 Highest vs Bottom 5 Lowest non-zero services with mini progress bars."""
    if service_df.empty:
        return '<div class="empty-state">No service activity recorded.</div>'

    non_zero = service_df[service_df["flows"] > 0]
    highest = non_zero.head(5)
    lowest = non_zero.sort_values(["bytes", "flows"], ascending=[True, True]).head(5)
    max_b = float(non_zero["bytes"].max()) or 1.0

    def _rows_block(sub_df: Any) -> str:
        items = []
        for _, r in sub_df.iterrows():
            pct = max(3.0, min(100.0, float(r["bytes"]) / max_b * 100.0))
            items.append(
                '<div class="rank-row">'
                '<div class="rank-meta">'
                f'<span><span class="legend-swatch" style="display:inline-block;margin-right:6px;background:{r["color"]};"></span>'
                f'<strong>{escape(str(r["service"]))}</strong></span>'
                f'<span class="mono">{escape(format_bytes_auto(int(r["bytes"])))} &middot; {int(r["flows"]):,} flows ({r["share_pct"]:.1f}%)</span>'
                "</div>"
                f'<div class="rank-track"><div class="rank-fill" style="width:{pct:.1f}%;background:{r["color"]};"></div></div>'
                "</div>"
            )
        return f'<div class="rank-list">{"".join(items)}</div>'

    return (
        '<div class="rank-split">'
        '<div><div class="rank-box-head"><strong style="font-size:0.84rem;">Top 5 Traffic Services</strong>'
        '<span class="badge badge-highest">Highest</span></div>'
        f'{_rows_block(highest)}</div>'
        '<div><div class="rank-box-head"><strong style="font-size:0.84rem;">Bottom 5 Active Services</strong>'
        '<span class="badge badge-lowest">Lowest</span></div>'
        f'{_rows_block(lowest)}</div>'
        "</div>"
    )


def _top_talkers_html(items: list[dict[str, Any]], bar_color: str) -> str:
    """Render top internal or external host bars with Backup / Alert badges."""
    if not items:
        return '<div class="empty-state">No hosts observed in this direction.</div>'
    max_b = max((float(i["bytes"]) for i in items), default=1.0) or 1.0
    rows = []
    for item in items:
        pct = max(2.5, min(100.0, float(item["bytes"]) / max_b * 100.0))
        badges_html = ""
        for b in item["badges"]:
            cls = "badge-high" if b == "Alert" else "badge-low"
            badges_html += f' <span class="badge {cls}">{escape(b)}</span>'
        rows.append(
            '<div class="bar-row">'
            f'<div class="bar-label mono">{escape(item["ip"])}{badges_html}</div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:{bar_color};"></div></div>'
            f'<div class="bar-val mono">{escape(format_bytes_auto(item["bytes"]))} ({item["share_pct"]:.1f}%)</div>'
            "</div>"
        )
    return f'<div class="bar-list">{"".join(rows)}</div>'


def _svg_heatmap_or_hourly(hm_data: dict[str, Any]) -> str:
    """Render 7x24 Hour x Weekday SVG heatmap (>=7d) or 24-hour bar strip (<7d)."""
    mode = hm_data["mode"]
    if mode == "empty":
        return '<div class="empty-state">No temporal data available.</div>'

    if mode == "heatmap":
        matrix = hm_data["matrix"]
        weekdays = hm_data["weekdays"]
        max_val = max((max(row_vals) for row_vals in matrix), default=1) or 1
        w, h = 960, 240
        pad_l, pad_t = 54, 24
        cell_w = (w - pad_l - 20) / 24.0
        cell_h = (h - pad_t - 34) / 7.0

        cells: list[str] = []
        for r_idx, day in enumerate(weekdays):
            y = pad_t + r_idx * cell_h
            cells.append(
                f'<text x="{pad_l - 8}" y="{y + cell_h * 0.65:.1f}" text-anchor="end" fill="var(--text-muted)" font-size="11">{day}</text>'
            )
            for c_idx in range(24):
                x = pad_l + c_idx * cell_w
                val = matrix[r_idx][c_idx]
                ratio = val / max_val
                if val == 0:
                    fill = "rgba(148,163,184,0.08)"
                elif ratio < 0.25:
                    fill = "rgba(56,189,248,0.28)"
                elif ratio < 0.5:
                    fill = "rgba(56,189,248,0.55)"
                elif ratio < 0.75:
                    fill = "rgba(99,102,241,0.75)"
                else:
                    fill = "#f59e0b"
                cells.append(
                    f'<rect x="{x + 1.5:.1f}" y="{y + 1.5:.1f}" width="{cell_w - 3:.1f}" height="{cell_h - 3:.1f}" '
                    f'rx="4" fill="{fill}"><title>{day} {c_idx:02d}:00 UTC — {val:,} flows</title></rect>'
                )
        for hr in range(0, 24, 2):
            x = pad_l + (hr + 0.5) * cell_w
            cells.append(
                f'<text x="{x:.1f}" y="{h - 10}" text-anchor="middle" fill="var(--text-muted)" font-size="10">{hr:02d}h</text>'
            )
        return (
            f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Flow count heatmap by weekday and UTC hour">'
            '<title>Hourly Activity Heatmap (UTC)</title>'
            f'<desc>7 by 24 matrix of flow counts across {hm_data["span_days"]} days; max cell {max_val:,} flows.</desc>'
            + "".join(cells)
            + "</svg>"
            f'<p class="inference-note">Peak hour bucket: <strong>{max_val:,}</strong> flows &middot; Darker/cyan = moderate, indigo = busy, amber = peak.</p>'
        )

    # Hourly bar strip (<7 days)
    hourly = hm_data["hourly"]
    max_f = max((item["flows"] for item in hourly), default=1) or 1
    w, h = 960, 210
    pad_l, pad_r, pad_t, pad_b = 54, 16, 24, 34
    bar_slot = (w - pad_l - pad_r) / 24.0
    bars: list[str] = []
    for item in hourly:
        hr = item["hour"]
        cnt = item["flows"]
        bh = (cnt / max_f) * (h - pad_t - pad_b)
        bx = pad_l + hr * bar_slot + 4
        bw = max(6.0, bar_slot - 8)
        by = (h - pad_b) - bh
        color = "#f59e0b" if cnt >= max_f * 0.85 else "#38bdf8"
        bars.append(
            f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw:.1f}" height="{max(2.0, bh):.1f}" rx="4" fill="{color}">'
            f'<title>{hr:02d}:00 UTC — {cnt:,} flows ({format_bytes_auto(item["bytes"])})</title></rect>'
        )
        if cnt == max_f or hr % 4 == 0:
            bars.append(
                f'<text x="{bx + bw / 2:.1f}" y="{max(14, by - 5):.1f}" text-anchor="middle" fill="var(--text-main)" font-size="10">{cnt:,}</text>'
            )
        if hr % 2 == 0:
            bars.append(
                f'<text x="{bx + bw / 2:.1f}" y="{h - 12}" text-anchor="middle" fill="var(--text-muted)" font-size="10">{hr:02d}:00</text>'
            )
    return (
        f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Hourly traffic bar chart (UTC)">'
        '<title>Hourly Flow Distribution (UTC)</title>'
        f'<desc>24-hour flow distribution for export spanning {hm_data["span_days"]} days; peak {max_f:,} flows.</desc>'
        + "".join(bars)
        + "</svg>"
    )


def row(alert: Alert) -> str:
    """Render a single alert table row for HTML reports."""
    sev = getattr(alert, "severity", "Medium")
    sev_badge = f'<span class="badge badge-{escape(sev.lower())}">{escape(sev)}</span>'
    cells = [
        window(alert),
        alert.kind,
        alert.host,
        getattr(alert, "dst_ip", "-"),
        f"{getattr(alert, 'protocol', 'TCP')}/{getattr(alert, 'ports_summary', alert.port)}",
        format_bytes_auto(getattr(alert, "traffic_volume", 0)),
        alert.reason,
    ]
    columns = "".join(f"<td>{escape(str(cell))}</td>" for cell in cells)
    lines = ", ".join(str(line) for line in alert.lines)
    explanation = escape(getattr(alert, "explanation", "") or alert.reason)
    return (
        f'<tr data-sev="{escape(sev)}" data-kind="{escape(alert.kind)}">'
        f"<td>{sev_badge}</td>{columns}<td><details><summary>{len(alert.lines)} record(s)</summary>"
        f'<p class="explain">{explanation}</p><p class="lines">Lines: {lines}</p></details></td></tr>'
    )


def alert_table(alerts: list[Alert]) -> str:
    """Render the searchable, sortable HTML alert table."""
    if not alerts:
        return '<div class="empty-state">No security alerts detected in this selection.</div>'
    headers = ("Severity", "Time (UTC)", "Type", "Source", "Destination", "Proto/Port", "Volume", "Reason", "Evidence")
    head = "".join(f'<th scope="col" onclick="sortAlertsTable({idx})">{column}</th>' for idx, column in enumerate(headers))
    body = "\n".join(row(alert) for alert in alerts)
    kinds_opts = "".join(f'<option value="{escape(k)}">{escape(k)}</option>' for k in sorted({a.kind for a in alerts}))
    toolbar = (
        '<div class="toolbar">'
        '<input type="search" id="alertSearch" placeholder="Search source IP, destination IP, port, or reason..." oninput="filterAlertsTable()">'
        '<select id="sevFilter" onchange="filterAlertsTable()"><option value="">All Severities</option>'
        '<option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option></select>'
        f'<select id="kindFilter" onchange="filterAlertsTable()"><option value="">All Alert Types</option>{kinds_opts}</select>'
        "</div>"
    )
    return (
        toolbar
        + '<div class="table-scroll" role="region" tabindex="0" aria-label="Alert table">'
        + f'<table id="alertsTable"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'
    )


def warnings(export: Export) -> str:
    """Render data ingestion warnings section for HTML reports."""
    if not export.issues:
        return ""
    items = "\n".join(f"<li>CSV line {line}: {escape(reason)}</li>" for line, reason in export.issues[:50])
    extra = len(export.issues) - 50
    remainder = f'<p class="range">{extra:,} additional warnings.</p>' if extra > 0 else ""
    return (
        f'<section class="panel" id="quality"><h2>{_svg_icon("alert", "#f59e0b")} Data Quality &amp; Skipped Records ({len(export.issues):,})</h2>'
        f"<ul>{items}</ul>{remainder}</section>"
    )


def _triage_section_html(db_alerts: list[dict[str, Any]] | None) -> str:
    if not db_alerts:
        return (
            '<section class="panel" id="triage">'
            f'<div class="sec-head"><div><h2 class="sec-title">{_svg_icon("shield", "#22c55e")} Investigation Status &amp; Triage Summary</h2>'
            '<p class="sec-desc">SQLite alert triage status and analyst handoff notes.</p></div></div>'
            '<div class="empty-state">No triage records loaded in this report snapshot (run without <code>--no-db</code> or open the Streamlit Alert Investigation page to triage alerts).</div>'
            "</section>"
        )
    status_counts = Counter(item.get("status", "Open") for item in db_alerts)
    summary = " | ".join(
        f"{escape(st)}: <strong>{status_counts.get(st, 0)}</strong>"
        for st in ("Open", "Investigating", "Resolved", "False Positive")
    )
    status_badge_map = {
        "Open": "badge-open",
        "Investigating": "badge-investigating",
        "Resolved": "badge-resolved",
        "False Positive": "badge-false",
    }
    rows_html = []
    for item in db_alerts[:40]:
        notes = escape(item.get("analyst_notes") or "-")
        intel = escape(item.get("intel_summary") or "-")
        prio = escape(item.get("priority_label") or item.get("severity", ""))
        st_val = item.get("status", "Open")
        st_cls = status_badge_map.get(st_val, "badge-open")
        rows_html.append(
            "<tr>"
            f'<td class="mono">{escape(item.get("alert_id", ""))}</td>'
            f"<td>{escape(item.get('severity', ''))} / {prio}</td>"
            f'<td><span class="badge {st_cls}">{escape(st_val)}</span></td>'
            f'<td class="mono">{escape(item.get("src_ip", ""))}</td>'
            f"<td>{escape(item.get('alert_category', ''))}</td>"
            f"<td>{intel}</td>"
            f"<td>{notes}</td>"
            "</tr>"
        )
    return (
        '<section class="panel" id="triage">'
        f'<div class="sec-head"><div><h2 class="sec-title">{_svg_icon("shield", "#22c55e")} Investigation Status &amp; Triage Summary</h2>'
        f'<p class="sec-desc">{summary}</p></div></div>'
        '<div class="table-scroll"><table><thead><tr>'
        "<th>Alert ID</th><th>Severity / Priority</th><th>Status</th><th>Source IP</th><th>Category</th><th>Threat Intel</th><th>Analyst Notes</th>"
        f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div>"
        "</section>"
    )


def _historical_section_html(historical: dict[str, Any] | None) -> str:
    if not historical or not historical.get("daily_traffic"):
        return (
            '<section class="panel" id="historical">'
            f'<div class="sec-head"><div><h2 class="sec-title">{_svg_icon("history", "#6366f1")} Historical Traffic Trends</h2>'
            '<p class="sec-desc">Daily rollups retained in SQLite across ingested exports.</p></div></div>'
            '<div class="empty-state">No historical daily rollups attached to this snapshot yet.</div>'
            "</section>"
        )
    rows_html = []
    for day in historical["daily_traffic"][-14:]:
        rows_html.append(
            "<tr>"
            f'<td class="mono">{escape(day["stat_date"])}</td>'
            f'<td class="mono">{day["flow_count"]:,}</td>'
            f'<td class="mono">{escape(format_bytes_auto(day["total_bytes"]))}</td>'
            f'<td class="mono">{escape(format_bytes_auto(day["inbound_bytes"]))}</td>'
            f'<td class="mono">{escape(format_bytes_auto(day["outbound_bytes"]))}</td>'
            "</tr>"
        )
    return (
        '<section class="panel" id="historical">'
        f'<div class="sec-head"><div><h2 class="sec-title">{_svg_icon("history", "#6366f1")} Historical Traffic Trends</h2>'
        '<p class="sec-desc">Recent daily rollups retained in SQLite across ingested exports.</p></div></div>'
        '<div class="table-scroll"><table><thead><tr>'
        "<th>Date (UTC)</th><th>Flows</th><th>Total Volume</th><th>Inbound</th><th>Outbound</th>"
        f"</tr></thead><tbody>{''.join(rows_html)}</tbody></table></div>"
        "</section>"
    )


def _service_inference_note() -> str:
    grouped: dict[str, list[int]] = {}
    for port, (svc, _) in sorted(SERVICE_MAP.items()):
        grouped.setdefault(svc, []).append(port)
    parts = [f"{svc}: {', '.join(str(p) for p in ports)}" for svc, ports in grouped.items()]
    return (
        '<p class="inference-note"><strong>How services are inferred:</strong> '
        "Flow exports contain destination port numbers rather than application names. "
        + " | ".join(escape(p) for p in parts)
        + " | All unmapped ports are shown as <code>Other (port N)</code> grouped into <code>Other</code>.</p>"
    )


def _build_calendar_payload(
    export: Export,
    alerts: list[Alert],
    config: DetectionConfig,
) -> dict[str, Any]:
    """
    Build a compact per-day JSON payload for the offline HTML Calendar view.

    Caps alert/host detail lists if payload size approaches 1.2 MB so 100-day reports stay under 1.5 MB.
    """
    if not export.flows:
        return {"days": {}, "dates": [], "truncated": False}

    network = ip_network(config.internal_cidr, strict=False)
    per_day: dict[str, dict[str, Any]] = {}
    day_devices: dict[str, set[str]] = defaultdict(set)
    day_svcs: dict[str, dict[str, list[int]]] = defaultdict(dict)
    day_int: dict[str, dict[str, list[int]]] = defaultdict(dict)
    day_ext: dict[str, dict[str, list[int]]] = defaultdict(dict)

    for f in export.flows:
        d_str = f.time.strftime("%Y-%m-%d")
        entry = per_day.get(d_str)
        if entry is None:
            entry = {
                "flows": 0,
                "devices": 0,
                "total_bytes": 0,
                "outbound_bytes": 0,
                "inbound_bytes": 0,
                "internal_bytes": 0,
                "sev": {"High": 0, "Medium": 0, "Low": 0},
                "hourly": [[0, 0] for _ in range(24)],
                "top_services": [],
                "top_internal": [],
                "top_external": [],
                "alerts": [],
            }
            per_day[d_str] = entry

        entry["flows"] += 1
        entry["total_bytes"] += f.size
        hr = f.time.hour
        entry["hourly"][hr][0] += 1
        entry["hourly"][hr][1] += f.size

        src_in = internal(f.src, network)
        dst_in = internal(f.dst, network)
        if src_in and not dst_in:
            entry["outbound_bytes"] += f.size
        elif not src_in and dst_in:
            entry["inbound_bytes"] += f.size
        elif src_in and dst_in:
            entry["internal_bytes"] += f.size

        day_devices[d_str].add(f.src)
        day_devices[d_str].add(f.dst)

        svc_name = infer_service(f.port)[0]
        sv_slot = day_svcs[d_str].setdefault(svc_name, [0, 0])
        sv_slot[0] += f.size
        sv_slot[1] += 1

        if src_in:
            ih = day_int[d_str].setdefault(f.src, [0, 0])
            ih[0] += f.size
            ih[1] += 1
        if not dst_in:
            eh = day_ext[d_str].setdefault(f.dst, [0, 0])
            eh[0] += f.size
            eh[1] += 1

    for d_str, entry in per_day.items():
        entry["devices"] = len(day_devices[d_str])
        entry["top_services"] = [
            [svc, vals[0], vals[1], service_color(svc)]
            for svc, vals in sorted(day_svcs[d_str].items(), key=lambda kv: (kv[1][0], kv[1][1]), reverse=True)[:5]
        ]
        entry["top_internal"] = [
            [ip, vals[0], vals[1]]
            for ip, vals in sorted(day_int[d_str].items(), key=lambda kv: (kv[1][0], kv[1][1]), reverse=True)[:5]
        ]
        entry["top_external"] = [
            [ip, vals[0], vals[1]]
            for ip, vals in sorted(day_ext[d_str].items(), key=lambda kv: (kv[1][0], kv[1][1]), reverse=True)[:5]
        ]

    for a in alerts:
        d_str = a.start.strftime("%Y-%m-%d")
        if d_str not in per_day:
            continue
        entry = per_day[d_str]
        entry["sev"][a.severity] = entry["sev"].get(a.severity, 0) + 1
        if len(entry["alerts"]) < 15:
            entry["alerts"].append(
                {
                    "time": a.start.strftime("%H:%M:%S"),
                    "sev": a.severity,
                    "kind": a.kind,
                    "src": a.host,
                    "dst": a.dst_ip,
                    "reason": a.reason,
                }
            )

    dates_sorted = sorted(per_day.keys())
    payload: dict[str, Any] = {"days": per_day, "dates": dates_sorted, "truncated": False}
    raw_len = len(json.dumps(payload, separators=(",", ":")))
    if raw_len > 1_100_000:
        payload["truncated"] = True
        for entry in per_day.values():
            entry["alerts"] = entry["alerts"][:5]
            entry["top_internal"] = entry["top_internal"][:3]
            entry["top_external"] = entry["top_external"][:3]
    return payload


def _calendar_noscript_fallback(payload: dict[str, Any]) -> str:
    """Render static latest-day fallback inside <noscript> when JavaScript is disabled."""
    if not payload["dates"]:
        return "<noscript><p class=\"range\">No calendar data available.</p></noscript>"
    latest = payload["dates"][-1]
    d = payload["days"][latest]
    return (
        "<noscript>"
        '<div class="panel" style="margin-top:12px;">'
        f"<h3>JavaScript Disabled — Latest Day Snapshot ({escape(latest)} UTC)</h3>"
        "<table><thead><tr><th>Date (UTC)</th><th>Flows</th><th>Devices</th><th>Total Volume</th><th>Outbound</th><th>Alerts (H/M/L)</th></tr></thead>"
        f'<tbody><tr><td class="mono">{escape(latest)}</td><td class="mono">{d["flows"]:,}</td>'
        f'<td class="mono">{d["devices"]:,}</td><td class="mono">{escape(format_bytes_auto(d["total_bytes"]))}</td>'
        f'<td class="mono">{escape(format_bytes_auto(d["outbound_bytes"]))}</td>'
        f'<td class="mono">{d["sev"]["High"]}/{d["sev"]["Medium"]}/{d["sev"]["Low"]}</td></tr></tbody></table>'
        '<p class="inference-note">Enable JavaScript to use the interactive Month Calendar and Day/Week/Month switcher.</p>'
        "</div></noscript>"
    )


def _masked_historical(historical: dict[str, Any] | None, level: str, salt: str) -> dict[str, Any] | None:
    if not historical or level == "off":
        return historical
    copied = dict(historical)
    copied["top_suspicious_ips"] = [
        {**row, "src_ip": mask_ip(row.get("src_ip", ""), level, salt)} for row in historical.get("top_suspicious_ips", [])
    ]
    return copied


def render_html_string(
    export: Export,
    alerts: list[Alert],
    *,
    db_alerts: list[dict[str, Any]] | None = None,
    historical: dict[str, Any] | None = None,
    diagnostics: ScanDiagnostics | None = None,
    config: DetectionConfig | None = None,
    pre_generated_pdfs: list[str] | None = None,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> str:
    """Build a complete offline, self-contained enterprise SOC HTML security report."""
    cfg = config or DetectionConfig()
    if ip_masking and ip_masking != "off":
        export = mask_export(export, ip_masking, mask_salt)
        alerts = mask_alerts(alerts, ip_masking, mask_salt)
        db_alerts = mask_db_alerts(db_alerts, ip_masking, mask_salt)
        historical = _masked_historical(historical, ip_masking, mask_salt)
    kpis = kpi_deltas(export, alerts, internal_cidr=cfg.internal_cidr)
    svc_df = traffic_by_service(export, internal_cidr=cfg.internal_cidr)
    svc_slices = donut_service_slices(svc_df, top_n=6)
    dir_slices = traffic_direction_summary(export, internal_cidr=cfg.internal_cidr)
    trend_data = traffic_trend(export, alerts, granularity="auto", internal_cidr=cfg.internal_cidr)
    talkers = top_talkers(export, n=8, alerts=alerts, config=cfg, internal_cidr=cfg.internal_cidr)
    hm_data = hour_weekday_heatmap(export)

    # KPI Cards
    kpi_cards: list[str] = [
        card(
            "Flows Loaded",
            kpis["flows"],
            f"of {kpis['records']:,} raw records",
            "#38bdf8",
            "activity",
            delta_pct=kpis["deltas"]["flows"],
            sparkline_vals=kpis["sparklines"]["flows"],
            show_delta=True,
        ),
        card(
            "Unique Devices",
            kpis["devices"],
            f"{kpis['sources']:,} internal/external sources",
            "#6366f1",
            "server",
            delta_pct=kpis["deltas"]["devices"],
            sparkline_vals=kpis["sparklines"]["devices"],
            show_delta=True,
        ),
        card(
            "Total Outbound",
            format_bytes_auto(kpis["outbound_bytes"]),
            f"Inbound: {format_bytes_auto(kpis['inbound_bytes'])}",
            "#f59e0b",
            "upload",
            delta_pct=kpis["deltas"]["outbound_bytes"],
            sparkline_vals=kpis["sparklines"]["outbound_bytes"],
            show_delta=True,
        ),
        card(
            "Data Quality",
            f"{kpis['valid_records']:,} valid",
            f"Invalid: {kpis['invalid_records']:,} · Dupes: {kpis['duplicate_records']:,}",
            "#22c55e" if kpis["skipped_records"] == 0 else "#f59e0b",
            "shield",
        ),
        card(
            "Open Alerts",
            kpis["open_alerts"],
            f"Port: {kpis['port_activity_alerts']} · Unusual port: {kpis['unusual_port_alerts']}",
            "#ef4444" if kpis["open_alerts"] else "#22c55e",
            "alert",
        ),
    ]

    if kpis["medium_alerts"] == 0 and kpis["low_alerts"] == 0:
        kpi_cards.append(_severity_merged_card(kpis))
    else:
        kpi_cards.append(
            card(
                "High Severity",
                kpis["high_alerts"],
                f"Medium: {kpis['medium_alerts']} · Low: {kpis['low_alerts']}",
                "#ef4444" if kpis["high_alerts"] else "#22c55e",
                "alert",
                delta_pct=kpis["deltas"]["high_alerts"],
                show_delta=True,
            )
        )

    kpi_cards.append(
        card(
            "Port Activity",
            kpis["port_activity_alerts"],
            f"Unusual port alerts: {kpis['unusual_port_alerts']:,}",
            "#f59e0b" if kpis["port_activity_alerts"] else "#22c55e",
            "radar",
        )
    )
    kpi_cards.append(
        card(
            "Large Outbound Flow",
            kpis["large_outbound_alerts"],
            f"Repeated: {kpis['repeated_outbound_alerts']:,} · Backups ok: {diagnostics.exempted_backup_flows if diagnostics else 0}",
            "#ef4444" if kpis["large_outbound_alerts"] else "#22c55e",
            "upload",
        )
    )

    # Top 3 Alert Strip (clicking switches to Detected Alerts page)
    strip_html = ""
    if alerts:
        strip_cards = []
        for a in alerts[:3]:
            sev = a.severity
            border_c = {"High": "#ef4444", "Medium": "#f59e0b", "Low": "#38bdf8"}.get(sev, "#f59e0b")
            strip_cards.append(
                f'<a class="alert-pill-card" href="#alerts" onclick="showPage(\'view-alerts\'); return false;" style="border-left-color:{border_c};">'
                f'<div class="alert-pill-top"><span class="badge badge-{escape(sev.lower())}">{escape(sev)}</span>'
                f'<span class="mono" style="color:var(--text-muted);">{a.start:%Y-%m-%d %H:%M}</span></div>'
                f'<div class="alert-pill-hosts mono">{escape(a.kind)}: {escape(a.host)} &rarr; {escape(a.dst_ip)}</div>'
                f'<div class="alert-pill-reason">{escape(a.reason)}</div>'
                "</a>"
            )
        strip_html = f'<div class="alert-strip">{"".join(strip_cards)}</div>'

    diag_html = ""
    if diagnostics and (diagnostics.exempted_backup_flows or diagnostics.exempted_trusted_flows or diagnostics.exempted_device_flows):
        diag_html = (
            '<section class="panel"><div class="sec-head"><div><h2 class="sec-title">Rule Exemptions Applied</h2>'
            f'<p class="sec-desc">Scheduled backups exempted: <strong>{diagnostics.exempted_backup_flows}</strong> | '
            f'Trusted IP flows exempted: <strong>{diagnostics.exempted_trusted_flows}</strong> | '
            f'Excluded device flows: <strong>{diagnostics.exempted_device_flows}</strong></p></div></div></section>'
        )

    style = Path(__file__).with_name("report.css").read_text(encoding="utf-8")
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_vol_str = format_bytes_auto(export.total_bytes)
    cal_payload = _build_calendar_payload(export, alerts, cfg)
    cal_json = json.dumps(cal_payload, separators=(",", ":")).replace("</", "<\\/")
    cal_noscript = _calendar_noscript_fallback(cal_payload)
    cal_trunc_note = (
        '<p class="inference-note">Note: Per-day alert/host detail lists were truncated to keep this offline file compact.</p>'
        if cal_payload.get("truncated")
        else ""
    )
    pdf_names = [Path(p).name for p in (pre_generated_pdfs or []) if str(p).strip()]
    if len(pdf_names) == 1:
        pdf_ctrl_html = (
            f'<a class="cal-nav-btn" href="{escape(pdf_names[0])}" download '
            f'style="text-decoration:none;display:inline-flex;align-items:center;">Download PDF ({escape(pdf_names[0])})</a>'
        )
    elif len(pdf_names) > 1:
        opts = "".join(f'<option value="{escape(name)}">{escape(name)}</option>' for name in pdf_names)
        pdf_ctrl_html = (
            f'<div style="display:flex;gap:6px;align-items:center;">'
            f'<select id="calPdfSelect" class="cal-nav-btn">{opts}</select>'
            f'<button type="button" class="cal-nav-btn" onclick="openCalPdf()">Download PDF</button>'
            f"</div>"
        )
    else:
        pdf_ctrl_html = ""

    if not export.flows:
        overview_trend_html = (
            '<section class="panel"><div class="empty-state">'
            '<strong>No valid flow records in this export.</strong><br>'
            "Check the Detected Alerts &amp; Data Quality view or supply a CSV with valid flow timestamps and IP addresses."
            "</div></section>"
        )
        analytics_view_html = overview_trend_html
    else:
        overview_trend_html = f"""
        <section class="panel" id="trend">
          <div class="sec-head">
            <div>
              <h2 class="sec-title">{_svg_icon("activity", "#38bdf8")} Network Traffic Trend ({trend_data['granularity'].capitalize()})</h2>
              <p class="sec-desc">Answers when outbound, inbound, and internal traffic spiked relative to the {trend_data['ma_window']}-bucket moving average and alerts.</p>
            </div>
          </div>
          {_svg_trend_chart(trend_data)}
        </section>
        """
        analytics_view_html = f"""
        <div class="three-col" id="services">
          <section class="panel">
            <div class="sec-head">
              <div>
                <h2 class="sec-title">{_svg_icon("pie", "#38bdf8")} Traffic Share by Service (inferred from port)</h2>
                <p class="sec-desc">Top 6 inferred services plus Other sorted by traffic volume.</p>
              </div>
            </div>
            {_svg_donut_chart(svc_slices, label_key="service", center_title="Total Volume", center_value=total_vol_str, aria_title="Traffic share by service (inferred from port)")}
          </section>

          <section class="panel">
            <div class="sec-head">
              <div>
                <h2 class="sec-title">{_svg_icon("upload", "#f59e0b")} Traffic Direction</h2>
                <p class="sec-desc">Comparison of outbound egress, inbound ingress, and internal campus flows.</p>
              </div>
            </div>
            {_svg_donut_chart(dir_slices, label_key="direction", center_title="Total Volume", center_value=total_vol_str, aria_title="Traffic direction donut")}
          </section>

          <section class="panel">
            <div class="sec-head">
              <div>
                <h2 class="sec-title">{_svg_icon("radar", "#6366f1")} Busiest vs Quietest Services (inferred from port)</h2>
                <p class="sec-desc">Highest and lowest active services by bytes transferred.</p>
              </div>
            </div>
            {_busiest_quietest_html(svc_df)}
          </section>
        </div>

        <div class="two-col" id="talkers">
          <section class="panel">
            <div class="sec-head">
              <div>
                <h2 class="sec-title">{_svg_icon("server", "#38bdf8")} Top 8 Internal Hosts</h2>
                <p class="sec-desc">Campus hosts generating the highest total traffic volume (with backup/alert badges).</p>
              </div>
            </div>
            {_top_talkers_html(talkers["internal_hosts"], "#38bdf8")}
          </section>

          <section class="panel">
            <div class="sec-head">
              <div>
                <h2 class="sec-title">{_svg_icon("upload", "#f59e0b")} Top 8 External Destinations</h2>
                <p class="sec-desc">External addresses receiving or sending the highest byte volume.</p>
              </div>
            </div>
            {_top_talkers_html(talkers["external_destinations"], "#f59e0b")}
          </section>
        </div>

        <section class="panel" id="heatmap">
          <div class="sec-head">
            <div>
              <h2 class="sec-title">{_svg_icon("clock", "#6366f1")} {"Activity Heatmap (Weekday x UTC Hour)" if hm_data["mode"] == "heatmap" else "Hourly Activity Strip (UTC)"}</h2>
              <p class="sec-desc">{"Shows recurring business-hour vs off-hour connection patterns across 7x24 buckets." if hm_data["mode"] == "heatmap" else "Hourly flow distribution across the 24-hour UTC window."}</p>
            </div>
          </div>
          {_svg_heatmap_or_hourly(hm_data)}
          {_service_inference_note()}
        </section>
        """

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watch — SOC Security Report</title>
<style>{style}</style>
</head>
<body>
<div class="soc-shell">
  <aside class="soc-sidebar" id="socSidebar">
    <div class="brand">
      <div class="brand-left">
        <div class="brand-icon">{_svg_icon("shield", "#38bdf8")}</div>
        <div class="hide-collapsed">
          <div class="brand-name">Network Watch</div>
          <div class="brand-sub">PS-05 SOC Report</div>
        </div>
      </div>
      <button class="collapse-btn" type="button" onclick="document.getElementById('socSidebar').classList.toggle('collapsed')" aria-label="Toggle sidebar">&#9776;</button>
    </div>
    <nav class="side-nav" aria-label="Report views">
      <button type="button" class="side-link active" data-view="view-overview" onclick="showPage('view-overview')">{_svg_icon("activity", "#38bdf8")}<span class="hide-collapsed">Overview</span></button>
      <button type="button" class="side-link" data-view="view-calendar" onclick="showPage('view-calendar')">{_svg_icon("calendar", "#38bdf8")}<span class="hide-collapsed">Calendar (UTC)</span></button>
      <button type="button" class="side-link" data-view="view-analytics" onclick="showPage('view-analytics')">{_svg_icon("pie", "#6366f1")}<span class="hide-collapsed">Network Analytics</span></button>
      <button type="button" class="side-link" data-view="view-alerts" onclick="showPage('view-alerts')">{_svg_icon("alert", "#f59e0b")}<span class="hide-collapsed">Detected Alerts ({len(alerts):,})</span></button>
      <button type="button" class="side-link" data-view="view-triage" onclick="showPage('view-triage')">{_svg_icon("shield", "#22c55e")}<span class="hide-collapsed">Triage Summary</span></button>
      <button type="button" class="side-link" data-view="view-historical" onclick="showPage('view-historical')">{_svg_icon("history", "#38bdf8")}<span class="hide-collapsed">Historical Trends</span></button>
      <button type="button" class="side-link" data-view="all" onclick="showPage('all')">{_svg_icon("server", "#94a3b8")}<span class="hide-collapsed">Full Report (All)</span></button>
    </nav>
    <div class="side-footer hide-collapsed">
      <div><strong>Source:</strong> {escape(export.label)}</div>
      <div><strong>Valid Flows:</strong> {len(export.flows):,}</div>
      <div><strong>Skipped:</strong> {export.skipped_count:,}</div>
    </div>
  </aside>

  <main class="soc-main">
    <header class="topbar">
      <div class="topbar-title">
        {_svg_icon("shield", "#38bdf8")}
        <h1 id="activePageHeading">Network Watch — Overview</h1>
      </div>
      <div class="topbar-chips">
        <span class="chip"><span class="dot"></span> Offline Self-Contained</span>
        <span class="chip">{escape(export.label)}</span>
        <span class="chip">{escape(export.period)}</span>
        <span class="chip">Generated {generated_at}</span>
        <button class="theme-btn" id="themeToggleBtn" type="button" onclick="toggleReportTheme()">Light Theme</button>
      </div>
    </header>

    <div id="view-overview" class="page-view active">
      <div id="overview" class="kpi-grid">{"".join(kpi_cards)}</div>
      {strip_html}
      {overview_trend_html}
      {diag_html}
    </div>

    <div id="view-calendar" class="page-view">
      <section class="panel" id="calendar-section">
        <div class="sec-head">
          <div>
            <h2 class="sec-title">{_svg_icon("calendar", "#38bdf8")} Calendar Time Navigation (UTC)</h2>
            <p class="sec-desc">Click any highlighted day to inspect hourly activity and alerts, or switch between Day, Week (Mon–Sun), and Month summaries.</p>
          </div>
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
            {pdf_ctrl_html}
            <div class="cal-btn-group" id="calModeSwitch">
              <button type="button" class="cal-mode-btn active" data-mode="day" onclick="setCalMode('day')">Day</button>
              <button type="button" class="cal-mode-btn" data-mode="week" onclick="setCalMode('week')">Week</button>
              <button type="button" class="cal-mode-btn" data-mode="month" onclick="setCalMode('month')">Month</button>
            </div>
          </div>
        </div>
        <div class="cal-toolbar" id="calMonthToolbar">
          <div style="display:flex;gap:8px;align-items:center;">
            <button type="button" class="cal-nav-btn" id="calPrevMonthBtn" onclick="shiftCalMonth(-1)">&larr; Prev Month</button>
            <strong id="calMonthTitle" style="min-width:160px;text-align:center;"></strong>
            <button type="button" class="cal-nav-btn" id="calNextMonthBtn" onclick="shiftCalMonth(1)">Next Month &rarr;</button>
          </div>
          <div class="sev-legend">
            <span>Less</span>
            <span class="legend-swatch" style="background:var(--bg-sidebar);border:1px solid var(--border-subtle);"></span>
            <span class="legend-swatch" style="background:rgba(56,189,248,0.16);"></span>
            <span class="legend-swatch" style="background:rgba(56,189,248,0.34);"></span>
            <span class="legend-swatch" style="background:rgba(99,102,241,0.45);"></span>
            <span class="legend-swatch" style="background:rgba(245,158,11,0.52);"></span>
            <span>More traffic</span>
            <span style="margin-left:8px;"><span class="cal-dot" style="background:#ef4444;"></span> High</span>
            <span><span class="cal-dot" style="background:#f59e0b;"></span> Medium</span>
            <span><span class="cal-dot" style="background:#38bdf8;"></span> Low</span>
          </div>
        </div>
        <div class="cal-grid-hdr"><div>Mon</div><div>Tue</div><div>Wed</div><div>Thu</div><div>Fri</div><div>Sat</div><div>Sun</div></div>
        <div class="cal-grid-body" id="calGridBody"></div>
        {cal_trunc_note}
        {cal_noscript}
      </section>
      <div id="calDetailContainer"></div>
    </div>

    <div id="view-analytics" class="page-view">
      {analytics_view_html}
    </div>

    <div id="view-alerts" class="page-view">
      <section class="panel" id="alerts">
        <div class="sec-head">
          <div>
            <h2 class="sec-title">{_svg_icon("alert", "#ef4444")} Detected Alerts &amp; Evidence ({len(alerts):,})</h2>
            <p class="sec-desc">Search, filter by severity or type, click headers to sort, and expand line-level CSV evidence.</p>
          </div>
        </div>
        {alert_table(alerts)}
      </section>
      {warnings(export)}
    </div>

    <div id="view-triage" class="page-view">
      {_triage_section_html(db_alerts)}
    </div>

    <div id="view-historical" class="page-view">
      {_historical_section_html(historical)}
    </div>
  </main>
</div>

<script>
const CAL_DATA = {cal_json};
const VIEW_TITLES = {{
  'view-overview': 'Network Watch — Overview',
  'view-calendar': 'Network Watch — Calendar (UTC)',
  'view-analytics': 'Network Watch — Network Analytics',
  'view-alerts': 'Network Watch — Detected Alerts',
  'view-triage': 'Network Watch — Triage Summary',
  'view-historical': 'Network Watch — Historical Trends',
  'all': 'Network Watch — Full Security Report'
}};
function showPage(viewId) {{
  const views = document.querySelectorAll('.page-view');
  const buttons = document.querySelectorAll('.side-link[data-view]');
  if (viewId === 'all') {{
    document.body.classList.add('show-all-views');
    views.forEach(v => v.classList.add('active'));
  }} else {{
    document.body.classList.remove('show-all-views');
    views.forEach(v => v.classList.toggle('active', v.id === viewId));
  }}
  buttons.forEach(btn => {{
    const isMatch = btn.dataset.view === viewId;
    btn.classList.toggle('active', isMatch);
    btn.setAttribute('aria-current', isMatch ? 'page' : 'false');
  }});
  const heading = document.getElementById('activePageHeading');
  if (heading && VIEW_TITLES[viewId]) {{
    heading.textContent = VIEW_TITLES[viewId];
  }}
  window.scrollTo({{ top: 0, behavior: 'smooth' }});
}}
function toggleReportTheme() {{
  const isLight = document.body.classList.toggle('theme-light');
  const btn = document.getElementById('themeToggleBtn');
  if (btn) btn.textContent = isLight ? 'Dark Theme' : 'Light Theme';
}}
function openCalPdf() {{
  const sel = document.getElementById('calPdfSelect');
  if (sel && sel.value) {{
    window.open(sel.value, '_blank');
  }}
}}
function filterAlertsTable() {{
  const q = (document.getElementById('alertSearch')?.value || '').toLowerCase();
  const sev = document.getElementById('sevFilter')?.value || '';
  const kind = document.getElementById('kindFilter')?.value || '';
  const rows = document.querySelectorAll('#alertsTable tbody tr');
  rows.forEach(tr => {{
    const text = tr.innerText.toLowerCase();
    const okQ = !q || text.includes(q);
    const okSev = !sev || tr.dataset.sev === sev;
    const okKind = !kind || tr.dataset.kind === kind;
    tr.style.display = (okQ && okSev && okKind) ? '' : 'none';
  }});
}}
let sortAsc = true;
function sortAlertsTable(colIdx) {{
  const tbody = document.querySelector('#alertsTable tbody');
  if (!tbody) return;
  const rows = Array.from(tbody.querySelectorAll('tr'));
  sortAsc = !sortAsc;
  rows.sort((a, b) => {{
    const av = a.children[colIdx]?.innerText.trim() || '';
    const bv = b.children[colIdx]?.innerText.trim() || '';
    return sortAsc ? av.localeCompare(bv, undefined, {{numeric:true}}) : bv.localeCompare(av, undefined, {{numeric:true}});
  }});
  rows.forEach(r => tbody.appendChild(r));
}}

// --- Offline Calendar Widget ---
let calMode = 'day';
let calSelectedDate = (CAL_DATA.dates && CAL_DATA.dates.length) ? CAL_DATA.dates[CAL_DATA.dates.length - 1] : '';
let calYear = calSelectedDate ? parseInt(calSelectedDate.slice(0, 4), 10) : 2026;
let calMonth = calSelectedDate ? parseInt(calSelectedDate.slice(5, 7), 10) : 12;

function fmtBytes(b) {{
  const v = Number(b) || 0;
  if (v >= 1073741824) return (v / 1073741824).toFixed(2) + ' GiB';
  if (v >= 1048576) return (v / 1048576).toFixed(2) + ' MiB';
  if (v >= 1024) return (v / 1024).toFixed(1) + ' KiB';
  return v.toLocaleString() + ' B';
}}
function escHtml(s) {{
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}
function pad2(n) {{ return n < 10 ? '0' + n : '' + n; }}
function dateKeyUTC(d) {{ return d.getUTCFullYear() + '-' + pad2(d.getUTCMonth() + 1) + '-' + pad2(d.getUTCDate()); }}
function parseDateUTC(s) {{
  const p = s.split('-');
  return new Date(Date.UTC(parseInt(p[0],10), parseInt(p[1],10) - 1, parseInt(p[2],10)));
}}
function shiftCalMonth(delta) {{
  const idx = calYear * 12 + (calMonth - 1) + delta;
  calYear = Math.floor(idx / 12);
  calMonth = (idx % 12) + 1;
  renderCalendar();
}}
function setCalMode(m) {{
  calMode = m;
  document.querySelectorAll('.cal-mode-btn').forEach(b => b.classList.toggle('active', b.dataset.mode === m));
  renderCalDetail();
}}
function selectCalDate(dStr) {{
  calSelectedDate = dStr;
  calYear = parseInt(dStr.slice(0, 4), 10);
  calMonth = parseInt(dStr.slice(5, 7), 10);
  renderCalendar();
  renderCalDetail();
}}
function renderHourlySvg(hourly) {{
  const w = 920, h = 210, padL = 58, padR = 16, padT = 20, padB = 30;
  const maxB = Math.max(1, ...hourly.map(x => x[1]));
  const maxF = Math.max(1, ...hourly.map(x => x[0]));
  const slot = (w - padL - padR) / 24;
  let bars = '', pts = [];
  for (let hr = 0; hr < 24; hr++) {{
    const fl = hourly[hr][0], by = hourly[hr][1];
    const bh = (by / maxB) * (h - padT - padB);
    const bx = padL + hr * slot + 3;
    const bw = Math.max(6, slot - 6);
    const yPos = (h - padB) - bh;
    bars += `<rect x="${{bx.toFixed(1)}}" y="${{yPos.toFixed(1)}}" width="${{bw.toFixed(1)}}" height="${{Math.max(2, bh).toFixed(1)}}" rx="4" fill="#38bdf8" opacity="0.82"><title>${{pad2(hr)}}:00 UTC — ${{fl.toLocaleString()}} flows (${{fmtBytes(by)}})</title></rect>`;
    const fx = bx + bw / 2;
    const fy = (h - padB) - (fl / maxF) * (h - padT - padB);
    pts.push(`${{fx.toFixed(1)}},${{fy.toFixed(1)}}`);
    if (hr % 2 === 0) bars += `<text x="${{fx.toFixed(1)}}" y="${{h - 10}}" text-anchor="middle" fill="var(--text-muted)" font-size="10">${{pad2(hr)}}:00</text>`;
  }}
  bars += `<polyline fill="none" stroke="#f59e0b" stroke-width="2" points="${{pts.join(' ')}}"/>`;
  return `<svg viewBox="0 0 ${{w}} ${{h}}" role="img" aria-label="Hourly traffic profile UTC"><title>Hourly Traffic (UTC)</title>${{bars}}</svg>` +
    `<div class="sev-legend" style="margin-top:6px;"><span><span class="legend-swatch" style="display:inline-block;background:#38bdf8;"></span> Bytes (peak ${{fmtBytes(maxB)}})</span><span><span class="legend-swatch" style="display:inline-block;background:#f59e0b;"></span> Flow Count (peak ${{maxF.toLocaleString()}})</span></div>`;
}}
function renderPeriodBarsSvg(rows) {{
  if (!rows.length) return '<div class="empty-state">No data for this period.</div>';
  const w = 920, h = 210, padL = 58, padR = 16, padT = 20, padB = 34;
  const maxB = Math.max(1, ...rows.map(r => r.total_bytes));
  const slot = (w - padL - padR) / rows.length;
  let svg = '';
  rows.forEach((r, i) => {{
    const bh = (r.total_bytes / maxB) * (h - padT - padB);
    const bx = padL + i * slot + 3;
    const bw = Math.max(6, slot - 6);
    const yPos = (h - padB) - bh;
    const fill = r.has_data ? (r.alerts > 0 ? '#f59e0b' : '#38bdf8') : 'rgba(148,163,184,0.12)';
    svg += `<rect x="${{bx.toFixed(1)}}" y="${{yPos.toFixed(1)}}" width="${{bw.toFixed(1)}}" height="${{Math.max(2, bh).toFixed(1)}}" rx="4" fill="${{fill}}"><title>${{r.date}} UTC — ${{r.flows.toLocaleString()}} flows (${{fmtBytes(r.total_bytes)}}), ${{r.alerts}} alerts</title></rect>`;
    if (rows.length <= 10 || i % Math.ceil(rows.length / 8) === 0) {{
      svg += `<text x="${{(bx + bw / 2).toFixed(1)}}" y="${{h - 10}}" text-anchor="middle" fill="var(--text-muted)" font-size="10">${{r.date.slice(5)}}</text>`;
    }}
  }});
  return `<svg viewBox="0 0 ${{w}} ${{h}}" role="img" aria-label="Period daily volume chart"><title>Daily Traffic in Period</title>${{svg}}</svg>`;
}}
function renderCalendar() {{
  const grid = document.getElementById('calGridBody');
  const titleEl = document.getElementById('calMonthTitle');
  const modeSwitch = document.getElementById('calModeSwitch');
  if (!grid || !titleEl) return;
  if (!CAL_DATA.dates || CAL_DATA.dates.length === 0) {{
    titleEl.textContent = 'No Data';
    grid.innerHTML = '';
    document.getElementById('calDetailContainer').innerHTML = '<section class="panel"><div class="empty-state">No flow dates available in this export.</div></section>';
    return;
  }}
  if (modeSwitch && CAL_DATA.dates.length <= 1) {{
    modeSwitch.style.display = 'none';
    calMode = 'day';
  }}
  const monthNames = ['January','February','March','April','May','June','July','August','September','October','November','December'];
  titleEl.textContent = monthNames[calMonth - 1] + ' ' + calYear + ' (UTC)';

  const firstOfMonth = new Date(Date.UTC(calYear, calMonth - 1, 1));
  const lastOfMonth = new Date(Date.UTC(calYear, calMonth, 0));
  const activeVals = [];
  for (let day = 1; day <= lastOfMonth.getUTCDate(); day++) {{
    const k = calYear + '-' + pad2(calMonth) + '-' + pad2(day);
    if (CAL_DATA.days[k] && CAL_DATA.days[k].total_bytes > 0) activeVals.push(CAL_DATA.days[k].total_bytes);
  }}
  activeVals.sort((a, b) => a - b);
  function intensityFor(val) {{
    if (!val || activeVals.length === 0) return 0;
    if (activeVals.length === 1) return 4;
    const q1 = activeVals[Math.floor(0.25 * (activeVals.length - 1))];
    const q2 = activeVals[Math.floor(0.50 * (activeVals.length - 1))];
    const q3 = activeVals[Math.floor(0.75 * (activeVals.length - 1))];
    if (val <= q1) return 1;
    if (val <= q2) return 2;
    if (val <= q3) return 3;
    return 4;
  }}

  const startOffset = (firstOfMonth.getUTCDay() + 6) % 7; // Monday = 0
  const startCell = new Date(Date.UTC(calYear, calMonth - 1, 1 - startOffset));
  let cellsHtml = '';
  for (let i = 0; i < 42; i++) {{
    const d = new Date(startCell.getTime() + i * 86400000);
    const inMonth = (d.getUTCFullYear() === calYear && (d.getUTCMonth() + 1) === calMonth);
    const k = dateKeyUTC(d);
    const info = inMonth ? CAL_DATA.days[k] : null;
    const hasData = !!info;
    const lvl = hasData ? intensityFor(info.total_bytes) : 0;
    let dots = '';
    if (hasData) {{
      if (info.sev.High) dots += `<span class="cal-dot" style="background:#ef4444;" title="${{info.sev.High}} High"></span>`;
      if (info.sev.Medium) dots += `<span class="cal-dot" style="background:#f59e0b;" title="${{info.sev.Medium}} Medium"></span>`;
      if (info.sev.Low) dots += `<span class="cal-dot" style="background:#38bdf8;" title="${{info.sev.Low}} Low"></span>`;
    }}
    const cls = ['cal-cell', 'int-' + lvl, inMonth ? '' : 'out-month', k === calSelectedDate ? 'selected' : ''].filter(Boolean).join(' ');
    cellsHtml += `<button type="button" class="${{cls}}" ${{hasData ? '' : 'disabled'}} onclick="selectCalDate('${{k}}')">` +
      `<div class="cal-cell-top"><span>${{d.getUTCDate()}}</span><span class="cal-dots">${{dots}}</span></div>` +
      `<div class="cal-cell-vol">${{hasData ? fmtBytes(info.total_bytes) : (inMonth ? 'No data' : '')}}</div>` +
      `</button>`;
  }}
  grid.innerHTML = cellsHtml;
}}
function renderCalDetail() {{
  const box = document.getElementById('calDetailContainer');
  if (!box || !calSelectedDate) return;
  if (calMode === 'day') {{
    const info = CAL_DATA.days[calSelectedDate];
    if (!info) {{
      box.innerHTML = `<section class="panel"><div class="empty-state">No data for ${{escHtml(calSelectedDate)}} (UTC).</div></section>`;
      return;
    }}
    const alertsRows = info.alerts.length
      ? info.alerts.map(a => `<tr><td><span class="badge badge-${{escHtml(a.sev.toLowerCase())}}">${{escHtml(a.sev)}}</span></td><td class="mono">${{escHtml(a.time)}}</td><td>${{escHtml(a.kind)}}</td><td class="mono">${{escHtml(a.src)}} &rarr; ${{escHtml(a.dst)}}</td><td>${{escHtml(a.reason)}}</td></tr>`).join('')
      : '<tr><td colspan="5" style="color:var(--text-muted);">No alerts on this date.</td></tr>';
    const svcHtml = info.top_services.map(s => `<div class="legend-item"><span class="legend-left"><span class="legend-swatch" style="background:${{s[3]}};"></span><span>${{escHtml(s[0])}}</span></span><span class="legend-val mono">${{fmtBytes(s[1])}} (${{s[2].toLocaleString()}})</span></div>`).join('') || '<p class="range">None</p>';
    const hostHtml = info.top_internal.map(h => `<div class="legend-item"><span class="mono">${{escHtml(h[0])}}</span><span class="mono legend-val">${{fmtBytes(h[1])}}</span></div>`).join('') || '<p class="range">None</p>';
    box.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card"><div class="kpi-head"><span class="kpi-label">Day Flows (${{escHtml(calSelectedDate)}} UTC)</span></div><div class="kpi-value">${{info.flows.toLocaleString()}}</div><div class="kpi-sub">${{info.devices.toLocaleString()}} unique devices</div></div>
        <div class="kpi-card" style="border-top-color:#f59e0b;"><div class="kpi-head"><span class="kpi-label">Total Traffic</span></div><div class="kpi-value">${{fmtBytes(info.total_bytes)}}</div><div class="kpi-sub">Out: ${{fmtBytes(info.outbound_bytes)}} · In: ${{fmtBytes(info.inbound_bytes)}}</div></div>
        <div class="kpi-card" style="border-top-color:#6366f1;"><div class="kpi-head"><span class="kpi-label">Top Service</span></div><div class="kpi-value" style="font-size:1.3rem;">${{info.top_services[0] ? escHtml(info.top_services[0][0]) : '-'}}</div><div class="kpi-sub">${{info.top_services[0] ? fmtBytes(info.top_services[0][1]) : ''}}</div></div>
        <div class="kpi-card" style="border-top-color:#ef4444;"><div class="kpi-head"><span class="kpi-label">Day Alerts</span></div><div class="kpi-value">${{info.sev.High + info.sev.Medium + info.sev.Low}}</div><div class="kpi-sub">High: ${{info.sev.High}} · Med: ${{info.sev.Medium}} · Low: ${{info.sev.Low}}</div></div>
      </div>
      <section class="panel"><div class="sec-head"><div><h2 class="sec-title">Hourly Traffic Profile — ${{escHtml(calSelectedDate)}} (UTC)</h2><p class="sec-desc">24 hourly byte bars and flow count curve.</p></div></div>${{renderHourlySvg(info.hourly)}}</section>
      <div class="two-col">
        <section class="panel"><div class="sec-head"><div><h2 class="sec-title">Top Services (inferred from port)</h2></div></div><div class="legend-list">${{svcHtml}}</div></section>
        <section class="panel"><div class="sec-head"><div><h2 class="sec-title">Top Internal Hosts</h2></div></div><div class="legend-list">${{hostHtml}}</div></section>
      </div>
      <section class="panel"><div class="sec-head"><div><h2 class="sec-title">Alerts on ${{escHtml(calSelectedDate)}} (UTC)</h2></div></div>
        <div class="table-scroll"><table><thead><tr><th>Severity</th><th>Time (UTC)</th><th>Type</th><th>Source &rarr; Dest</th><th>Reason</th></tr></thead><tbody>${{alertsRows}}</tbody></table></div>
      </section>`;
    return;
  }}

  // Week or Month Aggregation
  let datesList = [];
  let titleText = '';
  if (calMode === 'week') {{
    const sel = parseDateUTC(calSelectedDate);
    const monOffset = (sel.getUTCDay() + 6) % 7;
    const monday = new Date(sel.getTime() - monOffset * 86400000);
    for (let i = 0; i < 7; i++) datesList.push(dateKeyUTC(new Date(monday.getTime() + i * 86400000)));
    titleText = `ISO Week (${{datesList[0]}} to ${{datesList[6]}} UTC)`;
  }} else {{
    const lastDay = new Date(Date.UTC(calYear, calMonth, 0)).getUTCDate();
    for (let day = 1; day <= lastDay; day++) datesList.push(calYear + '-' + pad2(calMonth) + '-' + pad2(day));
    titleText = `Calendar Month ${{calYear}}-${{pad2(calMonth)}} (UTC)`;
  }}

  let flows = 0, totalB = 0, outB = 0, inB = 0, daysWithData = 0, hi = 0, med = 0, lo = 0;
  const rows = [];
  const periodAlerts = [];
  datesList.forEach(k => {{
    const d = CAL_DATA.days[k];
    if (d) {{
      daysWithData++;
      flows += d.flows;
      totalB += d.total_bytes;
      outB += d.outbound_bytes;
      inB += d.inbound_bytes;
      hi += d.sev.High; med += d.sev.Medium; lo += d.sev.Low;
      const aCnt = d.sev.High + d.sev.Medium + d.sev.Low;
      rows.push({{date: k, has_data: true, flows: d.flows, total_bytes: d.total_bytes, alerts: aCnt}});
      d.alerts.forEach(a => periodAlerts.push({{...a, date: k}}));
    }} else {{
      rows.push({{date: k, has_data: false, flows: 0, total_bytes: 0, alerts: 0}});
    }}
  }});
  const partialBanner = (daysWithData > 0 && daysWithData < datesList.length)
    ? `<p class="range" style="color:var(--status-amber);">Partial period: ${{daysWithData}} of ${{datesList.length}} days have data.</p>`
    : '';
  const alertBody = periodAlerts.length
    ? periodAlerts.slice(0, 30).map(a => `<tr><td><span class="badge badge-${{escHtml(a.sev.toLowerCase())}}">${{escHtml(a.sev)}}</span></td><td class="mono">${{escHtml(a.date)}} ${{escHtml(a.time)}}</td><td>${{escHtml(a.kind)}}</td><td class="mono">${{escHtml(a.src)}} &rarr; ${{escHtml(a.dst)}}</td><td>${{escHtml(a.reason)}}</td></tr>`).join('')
    : '<tr><td colspan="5" style="color:var(--text-muted);">No alerts in this period.</td></tr>';

  box.innerHTML = `
    ${{partialBanner}}
    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-head"><span class="kpi-label">${{escHtml(titleText)}}</span></div><div class="kpi-value">${{flows.toLocaleString()}}</div><div class="kpi-sub">${{daysWithData}} of ${{datesList.length}} days with data</div></div>
      <div class="kpi-card" style="border-top-color:#f59e0b;"><div class="kpi-head"><span class="kpi-label">Total Traffic</span></div><div class="kpi-value">${{fmtBytes(totalB)}}</div><div class="kpi-sub">Out: ${{fmtBytes(outB)}} · In: ${{fmtBytes(inB)}}</div></div>
      <div class="kpi-card" style="border-top-color:#ef4444;"><div class="kpi-head"><span class="kpi-label">Period Alerts</span></div><div class="kpi-value">${{hi + med + lo}}</div><div class="kpi-sub">High: ${{hi}} · Med: ${{med}} · Low: ${{lo}}</div></div>
      <div class="kpi-card" style="border-top-color:#6366f1;"><div class="kpi-head"><span class="kpi-label">Daily Average</span></div><div class="kpi-value">${{daysWithData ? fmtBytes(totalB / daysWithData) : '0 B'}}</div><div class="kpi-sub">Across active days</div></div>
    </div>
    <section class="panel"><div class="sec-head"><div><h2 class="sec-title">Daily Traffic — ${{escHtml(titleText)}}</h2></div></div>${{renderPeriodBarsSvg(rows)}}</section>
    <section class="panel"><div class="sec-head"><div><h2 class="sec-title">Alerts in Period (${{periodAlerts.length}})</h2></div></div>
      <div class="table-scroll"><table><thead><tr><th>Severity</th><th>Time (UTC)</th><th>Type</th><th>Source &rarr; Dest</th><th>Reason</th></tr></thead><tbody>${{alertBody}}</tbody></table></div>
    </section>`;
}}
renderCalendar();
renderCalDetail();
</script>
</body>
</html>
"""


def write_html(
    path: Path,
    export: Export,
    alerts: list[Alert],
    *,
    db_alerts: list[dict[str, Any]] | None = None,
    historical: dict[str, Any] | None = None,
    diagnostics: ScanDiagnostics | None = None,
    config: DetectionConfig | None = None,
    pre_generated_pdfs: list[str] | None = None,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> None:
    """Write the offline HTML security report to disk."""
    page = render_html_string(
        export,
        alerts,
        db_alerts=db_alerts,
        historical=historical,
        diagnostics=diagnostics,
        config=config,
        pre_generated_pdfs=pre_generated_pdfs,
        ip_masking=ip_masking,
        mask_salt=mask_salt,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page, encoding="utf-8")


def render_csv_bytes(
    alerts: list[Alert],
    db_alerts: list[dict[str, Any]] | None = None,
    *,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> bytes:
    """Render detected alerts (and optional triage state) as downloadable UTF-8 CSV bytes.

    Every cell passes through CSV formula-injection protection, and IPs are
    masked when ``ip_masking`` is enabled.
    """
    if ip_masking and ip_masking != "off":
        alerts = mask_alerts(alerts, ip_masking, mask_salt)
        db_alerts = mask_db_alerts(db_alerts, ip_masking, mask_salt)
    buf = io.StringIO()
    writer = csv.writer(buf)
    if db_alerts:
        writer.writerow(
            [
                "alert_id",
                "timestamp_utc",
                "end_timestamp_utc",
                "severity",
                "category",
                "status",
                "src_ip",
                "dst_ip",
                "ports",
                "protocol",
                "traffic_volume_bytes",
                "traffic_volume_mib",
                "detection_reason",
                "analyst_notes",
                "evidence_lines",
            ]
        )
        for item in db_alerts:
            vol = int(item.get("traffic_volume", 0) or 0)
            writer.writerow(sanitize_csv_row([
                    item.get("alert_id", ""),
                    item.get("timestamp", ""),
                    item.get("end_timestamp", ""),
                    item.get("severity", ""),
                    item.get("alert_category", ""),
                    item.get("status", "Open"),
                    item.get("src_ip", ""),
                    item.get("dst_ip", ""),
                    item.get("ports_summary", item.get("port", "")),
                    item.get("protocol", ""),
                    vol,
                    f"{vol / MIB:.2f}",
                    item.get("detection_reason", ""),
                    item.get("analyst_notes", ""),
                    item.get("evidence_lines", ""),
                ]))
    else:
        writer.writerow(
            [
                "start_utc",
                "end_utc",
                "severity",
                "category",
                "src_ip",
                "dst_ip",
                "ports",
                "protocol",
                "traffic_volume_bytes",
                "traffic_volume_mib",
                "reason",
                "explanation",
                "evidence_lines",
            ]
        )
        for a in alerts:
            writer.writerow(sanitize_csv_row([
                    a.start.strftime("%Y-%m-%d %H:%M:%S"),
                    a.end.strftime("%Y-%m-%d %H:%M:%S"),
                    a.severity,
                    a.kind,
                    a.host,
                    a.dst_ip,
                    a.ports_summary,
                    a.protocol,
                    a.traffic_volume,
                    f"{a.traffic_volume / MIB:.2f}",
                    a.reason,
                    a.explanation,
                    ",".join(str(x) for x in a.lines),
                ]))
    return buf.getvalue().encode("utf-8-sig")


def write_csv(
    path: Path,
    alerts: list[Alert],
    db_alerts: list[dict[str, Any]] | None = None,
    *,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> None:
    """Write the CSV alert report to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(render_csv_bytes(alerts, db_alerts=db_alerts, ip_masking=ip_masking, mask_salt=mask_salt))


def _pdf_safe(text: Any) -> str:
    """Normalize text for built-in PDF core fonts (latin-1 safe)."""
    s = str(text or "")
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
    }
    for old, new in replacements.items():
        s = s.replace(old, new)
    return s.encode("latin-1", errors="replace").decode("latin-1")


def render_pdf_bytes(
    export: Export,
    alerts: list[Alert],
    *,
    db_alerts: list[dict[str, Any]] | None = None,
    historical: dict[str, Any] | None = None,
    diagnostics: ScanDiagnostics | None = None,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> bytes:
    """Generate a structured SOC PDF incident & traffic report using fpdf2."""
    if ip_masking and ip_masking != "off":
        export = mask_export(export, ip_masking, mask_salt)
        alerts = mask_alerts(alerts, ip_masking, mask_salt)
        db_alerts = mask_db_alerts(db_alerts, ip_masking, mask_salt)
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_fill_color(11, 18, 32)
    pdf.rect(0, 0, 210, 28, style="F")
    pdf.set_text_color(226, 232, 240)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(12, 7)
    pdf.cell(0, 8, _pdf_safe("Network Watch - Security & Traffic Report"))
    pdf.set_font("Helvetica", "", 9)
    pdf.set_xy(12, 16)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    pdf.cell(0, 6, _pdf_safe(f"Dataset: {export.label} | Generated: {generated_at}"))

    pdf.set_y(34)
    pdf.set_text_color(30, 41, 59)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "1. Traffic & Ingestion Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    inbound_bytes = sum(f.size for f in export.flows if f.inbound)
    outbound_bytes = sum(f.size for f in export.flows if f.outbound)
    sevs = severity_counts(alerts)
    by_kind = alert_kind_counts(alerts)
    summary_lines = [
        f"Capture Period: {export.period}",
        f"Records Processed: {export.records:,} | Valid Flows: {len(export.flows):,} | Invalid: {export.invalid_count:,} | Duplicates: {export.duplicate_count:,}",
        f"Unique Sources: {export.sources:,} | Unique Devices: {export.devices:,}",
        f"Total Volume: {format_bytes_auto(export.total_bytes)} | Inbound: {format_bytes_auto(inbound_bytes)} | Outbound: {format_bytes_auto(outbound_bytes)}",
        f"Alerts: {len(alerts):,} total (High: {sevs['High']}, Medium: {sevs['Medium']}, Low: {sevs['Low']})",
        f"By Kind: Port activity={by_kind[PORT_ACTIVITY]}, Unusual port={by_kind[UNUSUAL_PORT]}, Large outbound={by_kind[LARGE_UPLOAD]}, Repeated outbound={by_kind[REPEATED_UPLOAD]}",
    ]
    if diagnostics:
        summary_lines.append(
            f"Rule Exemptions: {diagnostics.exempted_backup_flows} scheduled backup(s), "
            f"{diagnostics.exempted_trusted_flows} trusted-IP flow(s), {diagnostics.exempted_device_flows} excluded device flow(s)"
        )
    for line in summary_lines:
        pdf.multi_cell(0, 5, _pdf_safe(line), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "2. Suspicious Activities & Detection Explanations", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    if not alerts:
        pdf.cell(0, 6, "No suspicious activity alerts detected for the active rules.", new_x="LMARGIN", new_y="NEXT")
    else:
        for idx, alert in enumerate(alerts[:40], start=1):
            header_line = (
                f"{idx}. [{alert.severity}] {alert.kind} | {window(alert)} | "
                f"{alert.host} -> {alert.dst_ip} ({alert.protocol}/{alert.ports_summary}) | "
                f"{format_bytes_auto(alert.traffic_volume)}"
            )
            pdf.set_font("Helvetica", "B", 9)
            pdf.multi_cell(0, 5, _pdf_safe(header_line), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 8)
            detail = alert.explanation or alert.reason
            lines_preview = ", ".join(str(x) for x in alert.lines[:12])
            if len(alert.lines) > 12:
                lines_preview += f" (+{len(alert.lines) - 12} more)"
            pdf.multi_cell(0, 4.5, _pdf_safe(f"   Reason: {detail}"), new_x="LMARGIN", new_y="NEXT")
            pdf.multi_cell(0, 4.5, _pdf_safe(f"   Evidence Lines: {lines_preview}"), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)

    if db_alerts:
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "3. Alert Investigation Status (SQLite Triage History)", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        st_counts = Counter(item.get("status", "Open") for item in db_alerts)
        pdf.multi_cell(
            0,
            5,
            _pdf_safe(
                f"Open: {st_counts.get('Open', 0)} | Investigating: {st_counts.get('Investigating', 0)} | "
                f"Resolved: {st_counts.get('Resolved', 0)} | False Positive: {st_counts.get('False Positive', 0)}"
            ),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        for item in db_alerts[:20]:
            note_txt = f" | Note: {item['analyst_notes']}" if item.get("analyst_notes") else ""
            intel_txt = f" | Intel: {item['intel_summary']}" if item.get("intel_summary") else ""
            prio = item.get("priority_label") or item.get("severity")
            pdf.multi_cell(
                0,
                4.5,
                _pdf_safe(
                    f"- {item.get('alert_id')} [{item.get('status')}] {item.get('severity')} (Priority: {prio}) "
                    f"{item.get('src_ip')} ({item.get('alert_category')}){intel_txt}{note_txt}"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )

    if historical and historical.get("daily_traffic"):
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "4. Historical Traffic Trends", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 8)
        for day in historical["daily_traffic"][-10:]:
            pdf.multi_cell(
                0,
                4.5,
                _pdf_safe(
                    f"- {day['stat_date']}: {day['flow_count']:,} flows | "
                    f"Total {format_bytes_auto(day['total_bytes'])} | "
                    f"Inbound {format_bytes_auto(day['inbound_bytes'])} | Outbound {format_bytes_auto(day['outbound_bytes'])}"
                ),
                new_x="LMARGIN",
                new_y="NEXT",
            )

    raw_pdf = pdf.output()
    return bytes(raw_pdf)


def write_pdf(
    path: Path,
    export: Export,
    alerts: list[Alert],
    *,
    db_alerts: list[dict[str, Any]] | None = None,
    historical: dict[str, Any] | None = None,
    diagnostics: ScanDiagnostics | None = None,
    ip_masking: str = "off",
    mask_salt: str = "",
) -> None:
    """Write the PDF security report to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        render_pdf_bytes(
            export,
            alerts,
            db_alerts=db_alerts,
            historical=historical,
            diagnostics=diagnostics,
            ip_masking=ip_masking,
            mask_salt=mask_salt,
        )
    )
