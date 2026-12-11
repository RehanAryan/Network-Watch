"""Security detection rules: rolling-window port scans, unusual ports, and outbound transfers."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_network
from typing import Any

from config import DetectionConfig
from flows import CAMPUS, Export, Flow, internal

MIB = 1024 * 1024
UPLOAD_LIMIT = 100 * MIB
PORT_LIMIT = 12

PORT_ACTIVITY = "Port activity"
UNUSUAL_PORT = "Unusual port activity"
LARGE_UPLOAD = "Large outbound flow"
REPEATED_UPLOAD = "Repeated large outbound transfers"
KINDS = (PORT_ACTIVITY, UNUSUAL_PORT, LARGE_UPLOAD, REPEATED_UPLOAD)


@dataclass(frozen=True)
class Alert:
    """Detected security alert with full triage metadata and supporting evidence."""

    kind: str
    host: str
    start: datetime
    end: datetime
    reason: str
    lines: tuple[int, ...]
    dst_ip: str = "-"
    port: int = 0
    ports_summary: str = "-"
    protocol: str = "TCP"
    traffic_volume: int = 0
    packet_count: int = 0
    severity: str = "Medium"
    explanation: str = ""


@dataclass(frozen=True)
class ScanDiagnostics:
    """Summary of rule exemptions and detection counts from a scan pass."""

    alerts: list[Alert]
    exempted_backup_flows: int = 0
    exempted_trusted_flows: int = 0
    exempted_device_flows: int = 0
    backup_details: list[str] = field(default_factory=list)


def inside_window(flow: Flow) -> datetime:
    """Legacy 15-minute floor helper preserved for compatibility."""
    return flow.time.replace(minute=flow.time.minute // 15 * 15, second=0, microsecond=0)


def _is_in_time_window(flow_time: datetime, start_hhmm: str, end_hhmm: str) -> bool:
    """Check if UTC flow_time falls within [start_hhmm, end_hhmm] inclusive."""
    try:
        sh, sm = (int(x) for x in start_hhmm.split(":"))
        eh, em = (int(x) for x in end_hhmm.split(":"))
    except ValueError:
        return False
    cur_min = flow_time.hour * 60 + flow_time.minute
    start_min = sh * 60 + sm
    end_min = eh * 60 + em
    if start_min <= end_min:
        return start_min <= cur_min <= end_min
    return cur_min >= start_min or cur_min <= end_min


def matches_backup_exception(flow: Flow, config: DetectionConfig) -> str | None:
    """Return matching backup exception name if flow matches an enabled scheduled backup rule."""
    flow_mb = flow.size / MIB
    for rule in config.backup_exceptions:
        if not rule.get("enabled", True):
            continue
        src_rule = rule.get("src_ip", "").strip()
        dst_rule = rule.get("dst_ip", "").strip()
        port_rule = int(rule.get("port", 0) or 0)
        proto_rule = str(rule.get("protocol", "")).strip().upper()
        min_mb = float(rule.get("min_mb", 0.0))
        max_mb = float(rule.get("max_mb", float("inf")))

        if src_rule and flow.src != src_rule:
            continue
        if dst_rule and flow.dst != dst_rule:
            continue
        if port_rule and flow.port != port_rule:
            continue
        if proto_rule and flow.protocol != proto_rule:
            continue
        if not (min_mb <= flow_mb <= max_mb):
            continue
        if not _is_in_time_window(flow.time, rule.get("start_time_utc", "00:00"), rule.get("end_time_utc", "23:59")):
            continue
        return str(rule.get("name", "Scheduled Backup"))
    return None


def is_large_outbound(flow: Flow, config: DetectionConfig | None = None, network: Any = CAMPUS) -> bool:
    """Return True if flow exceeds the configured outbound transfer threshold."""
    cfg = config or DetectionConfig()
    return internal(flow.src, network) and not internal(flow.dst, network) and flow.size >= cfg.large_outbound_mb * MIB


def upload_alert(flow: Flow, config: DetectionConfig | None = None) -> Alert:
    """Create a Large Outbound Flow alert with severity and analyst explanation."""
    cfg = config or DetectionConfig()
    size_mb = flow.size / MIB
    severity = "High" if size_mb >= cfg.high_severity_outbound_mb else "Medium"
    rate_mbps = (size_mb / flow.duration) if flow.duration > 0 else size_mb
    reason = f"{size_mb:.1f} MiB to {flow.dst} on {flow.protocol}/{flow.port}"
    explanation = (
        f"Internal host {flow.src} transferred {size_mb:.1f} MiB ({flow.size:,} bytes) "
        f"to external destination {flow.dst} over {flow.protocol}/{flow.port} "
        f"in {flow.duration:.1f}s (~{rate_mbps:.2f} MiB/s), exceeding the "
        f"{cfg.large_outbound_mb:.0f} MiB threshold and not matching any enabled backup exception."
    )
    return Alert(
        kind=LARGE_UPLOAD,
        host=flow.src,
        start=flow.time,
        end=flow.time,
        reason=reason,
        lines=(flow.line,),
        dst_ip=flow.dst,
        port=flow.port,
        ports_summary=str(flow.port),
        protocol=flow.protocol,
        traffic_volume=flow.size,
        packet_count=flow.packets,
        severity=severity,
        explanation=explanation,
    )


def _detect_rolling_port_scans(
    host: str,
    rows: list[Flow],
    config: DetectionConfig,
) -> tuple[list[Alert], set[int]]:
    """
    Detect distinct-port scanning using a sliding rolling time window.

    Merges overlapping qualifying windows for the same host into cohesive alerts
    so spread-out multi-window port scans are caught without duplicate alert spam.
    Returns (alerts, flagged_ports_set).
    """
    if not rows:
        return [], set()

    window_delta = timedelta(minutes=config.port_scan_window_minutes)
    threshold = config.distinct_ports_threshold
    sensitive_set = set(config.sensitive_ports)

    active: deque[Flow] = deque()
    port_counts: Counter[int] = Counter()
    qualifying_episodes: list[list[Flow]] = []

    for flow in rows:
        active.append(flow)
        port_counts[flow.port] += 1
        while active and (flow.time - active[0].time) > window_delta:
            removed = active.popleft()
            port_counts[removed.port] -= 1
            if port_counts[removed.port] <= 0:
                del port_counts[removed.port]

        if len(port_counts) >= threshold:
            snapshot = list(active)
            if qualifying_episodes and snapshot[0].time <= qualifying_episodes[-1][-1].time:
                # Merge overlapping episodes
                existing_lines = {f.line for f in qualifying_episodes[-1]}
                for item in snapshot:
                    if item.line not in existing_lines:
                        qualifying_episodes[-1].append(item)
                        existing_lines.add(item.line)
            else:
                qualifying_episodes.append(snapshot)

    alerts: list[Alert] = []
    flagged_ports: set[int] = set()

    for episode in qualifying_episodes:
        episode.sort(key=lambda f: (f.time, f.line))
        first_by_port: dict[int, Flow] = {}
        for f in episode:
            first_by_port.setdefault(f.port, f)

        distinct_ports = sorted(first_by_port.keys())
        flagged_ports.update(distinct_ports)
        destinations = sorted({f.dst for f in episode})
        protocols = sorted({f.protocol for f in episode})
        buckets_15m = {inside_window(f) for f in episode}
        total_bytes = sum(f.size for f in episode)
        total_packets = sum(f.packets for f in episode)
        sensitive_hits = [p for p in distinct_ports if p in sensitive_set]

        if len(distinct_ports) >= config.high_severity_ports_threshold or len(sensitive_hits) >= 3:
            severity = "High"
        else:
            severity = "Medium"

        spread_note = (
            f" spread across {len(buckets_15m)} 15-min intervals"
            if len(buckets_15m) > 1
            else ""
        )
        dst_label = destinations[0] if len(destinations) == 1 else f"{destinations[0]} (+{len(destinations) - 1} more)"
        ports_preview = ", ".join(str(p) for p in distinct_ports[:12])
        if len(distinct_ports) > 12:
            ports_preview += f", ... (+{len(distinct_ports) - 12})"

        reason = (
            f"{len(distinct_ports)} distinct ports across {len(destinations)} destination(s)"
            f"{spread_note}"
        )
        duration_mins = max(0.0, (episode[-1].time - episode[0].time).total_seconds() / 60.0)
        sensitive_note = (
            f" Targeted sensitive ports: {', '.join(str(p) for p in sensitive_hits)}."
            if sensitive_hits
            else ""
        )
        explanation = (
            f"Host {host} contacted {len(distinct_ports)} distinct ports ({ports_preview}) "
            f"on {dst_label} over {duration_mins:.0f} minutes within a {config.port_scan_window_minutes}-min "
            f"rolling window (threshold: {threshold} ports).{sensitive_note}"
        )

        witness_lines = tuple(f.line for f in first_by_port.values())
        alerts.append(
            Alert(
                kind=PORT_ACTIVITY,
                host=host,
                start=episode[0].time,
                end=episode[-1].time,
                reason=reason,
                lines=witness_lines,
                dst_ip=dst_label,
                port=distinct_ports[0],
                ports_summary=ports_preview,
                protocol="/".join(protocols),
                traffic_volume=total_bytes,
                packet_count=total_packets,
                severity=severity,
                explanation=explanation,
            )
        )

    return alerts, flagged_ports


def _detect_unusual_ports(
    flows: list[Flow],
    config: DetectionConfig,
    network: Any,
    already_scanned: dict[str, set[int]],
) -> list[Alert]:
    """
    Detect repeated or high-risk connections to non-trusted ports.

    Avoids flagging isolated benign traffic on uncommon ports by requiring either
    repeated connections (>= unusual_port_repeat_threshold) or sensitive port activity
    (outbound to sensitive port, or repeated internal access to sensitive ports).
    """
    trusted_ports = set(config.trusted_ports)
    sensitive_ports = set(config.sensitive_ports)
    trusted_ips = set(config.trusted_ips)
    excluded = set(config.excluded_devices)

    grouped: dict[tuple[str, str, int, str], list[Flow]] = defaultdict(list)
    for flow in flows:
        if flow.port <= 0 or flow.port in trusted_ports:
            continue
        if flow.src in excluded or flow.src in trusted_ips or flow.dst in trusted_ips:
            continue
        if flow.port in already_scanned.get(flow.src, set()):
            continue
        grouped[(flow.src, flow.dst, flow.port, flow.protocol)].append(flow)

    alerts: list[Alert] = []
    for (src, dst, port, proto), rows in grouped.items():
        is_sensitive = port in sensitive_ports
        is_outbound_flow = internal(src, network) and not internal(dst, network)
        count = len(rows)

        # Require repeated activity or sensitive outbound/repeated sensitive internal access
        if count >= config.unusual_port_repeat_threshold:
            trigger = f"repeated port activity ({count} connections to non-trusted port {proto}/{port})"
            severity = "High" if is_sensitive and is_outbound_flow else "Medium"
        elif is_sensitive and is_outbound_flow:
            trigger = f"outbound connection to sensitive port {proto}/{port}"
            severity = "High" if count >= 2 else "Medium"
        elif is_sensitive and count >= 2:
            trigger = f"repeated access ({count}x) to sensitive port {proto}/{port}"
            severity = "Low" if internal(src, network) and internal(dst, network) else "Medium"
        else:
            continue

        total_bytes = sum(r.size for r in rows)
        total_packets = sum(r.packets for r in rows)
        explanation = (
            f"{src} initiated {count} flow(s) to {dst} on non-trusted port {proto}/{port} "
            f"({total_bytes / MIB:.2f} MiB total). Flagged due to {trigger}."
        )
        alerts.append(
            Alert(
                kind=UNUSUAL_PORT,
                host=src,
                start=rows[0].time,
                end=rows[-1].time,
                reason=f"{trigger} -> {dst}",
                lines=tuple(r.line for r in rows[:25]),
                dst_ip=dst,
                port=port,
                ports_summary=str(port),
                protocol=proto,
                traffic_volume=total_bytes,
                packet_count=total_packets,
                severity=severity,
                explanation=explanation,
            )
        )

    return alerts


def scan_with_diagnostics(
    export: Export,
    config: DetectionConfig | None = None,
) -> ScanDiagnostics:
    """Run all configured security rules and return alerts plus rule exemption diagnostics."""
    cfg = config or DetectionConfig()
    network = ip_network(cfg.internal_cidr, strict=False)
    trusted_ips = set(cfg.trusted_ips)
    excluded = set(cfg.excluded_devices)

    alerts: list[Alert] = []
    port_groups: dict[str, list[Flow]] = defaultdict(list)
    outbound_groups: dict[tuple[str, str, int, str], list[Flow]] = defaultdict(list)
    single_upload_lines: set[int] = set()

    exempted_backups = 0
    exempted_trusted = 0
    exempted_devices = 0
    backup_details: list[str] = []

    for flow in export.flows:
        if flow.src in excluded:
            exempted_devices += 1
            continue
        if flow.src in trusted_ips or flow.dst in trusted_ips:
            exempted_trusted += 1
            continue

        # Port scan candidate collection (TCP/UDP with port > 0)
        if flow.protocol in ("TCP", "UDP") and flow.port > 0:
            port_groups[flow.src].append(flow)

        # Outbound transfer checks
        if internal(flow.src, network) and not internal(flow.dst, network):
            backup_name = matches_backup_exception(flow, cfg)
            if backup_name is not None:
                exempted_backups += 1
                backup_details.append(
                    f"{flow.time:%Y-%m-%d %H:%M:%S} {flow.src} -> {flow.dst} "
                    f"({flow.size / MIB:.1f} MiB) matched '{backup_name}'"
                )
                continue

            if flow.size >= cfg.large_outbound_mb * MIB:
                alerts.append(upload_alert(flow, cfg))
                single_upload_lines.add(flow.line)

            if flow.size >= cfg.repeated_outbound_mb * MIB:
                outbound_groups[(flow.src, flow.dst, flow.port, flow.protocol)].append(flow)

    # Repeated outbound transfers (catches bursts / split exfiltration)
    for (src, dst, port, proto), rows in outbound_groups.items():
        if len(rows) < cfg.repeated_outbound_count:
            continue
        # Only emit if either aggregate is large or not every single flow already raised an individual alert
        total_bytes = sum(r.size for r in rows)
        if total_bytes < cfg.large_outbound_mb * MIB:
            continue
        if all(r.line in single_upload_lines for r in rows) and len(rows) < cfg.repeated_outbound_count:
            continue
        total_mb = total_bytes / MIB
        severity = "High" if total_mb >= cfg.high_severity_outbound_mb else "Medium"
        reason = f"{len(rows)} repeated outbound transfers totaling {total_mb:.1f} MiB to {dst} on {proto}/{port}"
        explanation = (
            f"Host {src} made {len(rows)} outbound transfers (>= {cfg.repeated_outbound_mb:.0f} MiB each) "
            f"to external destination {dst} over {proto}/{port}, totaling {total_mb:.1f} MiB between "
            f"{rows[0].time:%H:%M:%S} and {rows[-1].time:%H:%M:%S} UTC."
        )
        alerts.append(
            Alert(
                kind=REPEATED_UPLOAD,
                host=src,
                start=rows[0].time,
                end=rows[-1].time,
                reason=reason,
                lines=tuple(r.line for r in rows[:25]),
                dst_ip=dst,
                port=port,
                ports_summary=str(port),
                protocol=proto,
                traffic_volume=total_bytes,
                packet_count=sum(r.packets for r in rows),
                severity=severity,
                explanation=explanation,
            )
        )

    # Rolling window port scans
    already_scanned: dict[str, set[int]] = {}
    for host, rows in port_groups.items():
        rows_sorted = sorted(rows, key=lambda f: (f.time, f.line))
        scan_alerts, scanned_ports = _detect_rolling_port_scans(host, rows_sorted, cfg)
        if scan_alerts:
            alerts.extend(scan_alerts)
            already_scanned[host] = scanned_ports

    # Unusual / repeated port activity
    alerts.extend(_detect_unusual_ports(export.flows, cfg, network, already_scanned))

    alerts.sort(
        key=lambda item: (
            {"High": 0, "Medium": 1, "Low": 2}.get(item.severity, 3),
            item.start,
            item.host,
            item.kind,
        )
    )
    return ScanDiagnostics(
        alerts=alerts,
        exempted_backup_flows=exempted_backups,
        exempted_trusted_flows=exempted_trusted,
        exempted_device_flows=exempted_devices,
        backup_details=backup_details,
    )


def scan(export: Export, config: DetectionConfig | None = None) -> list[Alert]:
    """Scan an Export for suspicious network activity and return sorted Alerts."""
    return scan_with_diagnostics(export, config=config).alerts


def select(
    alerts: list[Alert],
    *,
    kind: str | None = None,
    host: str | None = None,
    severity: str | None = None,
) -> list[Alert]:
    """Filter alerts by category, source host, or severity."""
    return [
        alert
        for alert in alerts
        if (kind is None or kind == alert.kind)
        and (host is None or host == alert.host)
        and (severity is None or severity == alert.severity)
    ]
