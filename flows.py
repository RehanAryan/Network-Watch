"""Network flow CSV/DataFrame ingestion, validation, normalization, and diagnostics."""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import io
from ipaddress import ip_address, ip_network
from math import isfinite
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

CAMPUS = ip_network("10.42.0.0/16")
COLUMNS = ("time", "src_ip", "dst_ip", "port", "protocol", "bytes", "duration")

COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "time": ("time", "timestamp", "ts", "datetime", "date_time", "start_time", "first_seen"),
    "src_ip": ("src_ip", "source_ip", "src", "source", "srcaddr", "sip", "source_address"),
    "dst_ip": ("dst_ip", "dest_ip", "destination_ip", "dst", "destination", "dstaddr", "dip", "destination_address"),
    "port": ("port", "dst_port", "dest_port", "destination_port", "dport", "service_port"),
    "src_port": ("src_port", "source_port", "sport"),
    "protocol": ("protocol", "proto", "ip_proto", "l4_proto"),
    "bytes": ("bytes", "byte_count", "bytes_sent", "total_bytes", "size", "octets"),
    "packets": ("packets", "packet_count", "pkts", "total_packets"),
    "duration": ("duration", "dur", "duration_sec", "elapsed"),
}

PROTOCOL_NUMBERS = {
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "47": "GRE",
    "58": "ICMPV6",
    "132": "SCTP",
}

ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6", "GRE", "SCTP"}

TIMESTAMP_FORMATS = (
    ("%Y-%m-%d %H:%M:%S", "space_utc"),
    ("%Y-%m-%d %H:%M:%S.%f", "space_utc_ms"),
    ("%Y-%m-%dT%H:%M:%SZ", "iso_utc"),
    ("%Y-%m-%dT%H:%M:%S.%fZ", "iso_utc_ms"),
    ("%Y/%m/%d %H:%M:%S", "slash_utc"),
    ("%d-%m-%Y %H:%M:%S", "dmy_utc"),
    ("%m/%d/%Y %H:%M:%S", "mdy_utc"),
)


@dataclass(frozen=True)
class Flow:
    """Normalized network flow record."""

    time: datetime
    src: str
    dst: str
    port: int
    protocol: str
    size: int
    duration: float
    line: int
    src_port: int = 0
    packets: int = 1

    @property
    def outbound(self) -> bool:
        """True when traffic originates inside the campus network and leaves it."""
        return internal(self.src) and not internal(self.dst)

    @property
    def inbound(self) -> bool:
        """True when traffic originates outside the campus network and enters it."""
        return not internal(self.src) and internal(self.dst)

    def direction(self, network: Any = CAMPUS) -> str:
        """Return 'Outbound', 'Inbound', 'Internal', or 'External' relative to network."""
        src_in = internal(self.src, network)
        dst_in = internal(self.dst, network)
        if src_in and not dst_in:
            return "Outbound"
        if not src_in and dst_in:
            return "Inbound"
        if src_in and dst_in:
            return "Internal"
        return "External"

    def is_internal_src(self, network: Any = CAMPUS) -> bool:
        return internal(self.src, network)

    def is_internal_dst(self, network: Any = CAMPUS) -> bool:
        return internal(self.dst, network)

    def dedup_key(self) -> tuple[Any, ...]:
        """Key used to detect exact duplicate flow records."""
        return (
            self.time,
            self.src,
            self.dst,
            self.src_port,
            self.port,
            self.protocol,
            self.size,
            self.packets,
            self.duration,
        )


@dataclass(frozen=True)
class Export:
    """Parsed network flow export along with ingestion diagnostics."""

    label: str
    records: int
    flows: list[Flow]
    issues: list[tuple[int, str]]
    invalid_count: int = 0
    duplicate_count: int = 0
    skipped_count: int = 0
    column_mapping: dict[str, str] = field(default_factory=dict)
    timestamp_formats: dict[str, int] = field(default_factory=dict)

    @property
    def sources(self) -> int:
        return len({row.src for row in self.flows})

    @property
    def devices(self) -> int:
        all_ips = {row.src for row in self.flows} | {row.dst for row in self.flows}
        return len(all_ips)

    @property
    def period(self) -> str:
        if not self.flows:
            return "No flow timestamps"
        start, end = self.flows[0].time, self.flows[-1].time
        return f"{start:%Y-%m-%d %H:%M:%S} to {end:%Y-%m-%d %H:%M:%S} UTC"

    @property
    def total_bytes(self) -> int:
        return sum(row.size for row in self.flows)

    def to_dataframe(self, internal_cidr: str = str(CAMPUS)) -> pd.DataFrame:
        """Convert parsed flows into a Pandas DataFrame for analytics and plotting."""
        if not self.flows:
            return pd.DataFrame(
                columns=[
                    "time",
                    "src_ip",
                    "dst_ip",
                    "src_port",
                    "port",
                    "protocol",
                    "bytes",
                    "packets",
                    "duration",
                    "direction",
                    "line",
                ]
            )
        network = ip_network(internal_cidr, strict=False)
        rows = [
            {
                "time": f.time,
                "src_ip": f.src,
                "dst_ip": f.dst,
                "src_port": f.src_port,
                "port": f.port,
                "protocol": f.protocol,
                "bytes": f.size,
                "packets": f.packets,
                "duration": f.duration,
                "direction": f.direction(network),
                "line": f.line,
            }
            for f in self.flows
        ]
        df = pd.DataFrame(rows)
        df["time"] = pd.to_datetime(df["time"], utc=True)
        return df


def internal(host: str, network: Any = CAMPUS) -> bool:
    """Return True if host IP falls within the configured internal CIDR.

    Unparseable hosts (e.g. masked pseudonyms like ``host-7f3a`` or
    ``10.42.8.xxx`` produced by IP masking) are treated as not internal
    instead of raising, so masked copies can flow through reporting safely.
    """
    try:
        return ip_address(host) in network
    except ValueError:
        return False


def _tzinfo(tz_name: str):
    """Resolve a ZoneInfo name, falling back to UTC for unknown names."""
    if not tz_name or tz_name.strip().upper() in ("UTC", "Z", "GMT"):
        return timezone.utc
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(tz_name.strip())
    except Exception:
        return timezone.utc


def _timestamp_formats(day_first: bool | None) -> tuple[tuple[str, str], ...]:
    extra_dmy = (
        ("%d/%m/%Y %H:%M:%S", "dmy_slash_utc"),
        ("%d/%m/%Y %H:%M", "dmy_slash_utc"),
        ("%d-%m-%Y %H:%M", "dmy_utc"),
    )
    extra_mdy = (
        ("%m/%d/%Y %H:%M", "mdy_utc"),
        ("%Y-%m-%d %H:%M", "space_utc"),
        ("%Y-%m-%dT%H:%M:%S", "iso_naive"),
        ("%Y-%m-%dT%H:%M:%S.%f", "iso_naive_ms"),
    )
    base = tuple(TIMESTAMP_FORMATS)
    if day_first is True:
        return extra_dmy + base + extra_mdy
    return base + extra_mdy


def parse_timestamp_with_format(
    value: str, *, day_first: bool | None = None, tz_name: str = "UTC"
) -> tuple[datetime, str]:
    """Parse common UTC/ISO/epoch timestamps and return (datetime_utc, format_tag).

    Naive timestamps are interpreted in ``tz_name`` (default UTC) and converted
    to UTC. When the numeric date order is ambiguous (e.g. 03/04/2026),
    ``day_first`` selects day-first vs month-first parsing.
    """
    text = value.strip()
    if not text:
        raise ValueError("missing timestamp")

    zone = _tzinfo(tz_name)
    for fmt, tag in _timestamp_formats(day_first):
        try:
            naive = datetime.strptime(text, fmt)
        except ValueError:
            continue
        dt = naive.replace(tzinfo=zone).astimezone(timezone.utc)
        return dt, tag

    # ISO-8601 with explicit offset (e.g. 2026-12-17T00:08:29+00:00)
    try:
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt, "iso_offset"
    except ValueError:
        pass

    # Epoch seconds (or milliseconds if > 1e12)
    try:
        epoch = float(text)
        if isfinite(epoch) and epoch > 0:
            if epoch > 1e12:
                epoch /= 1000.0
            return datetime.fromtimestamp(epoch, tz=timezone.utc), "epoch"
    except ValueError:
        pass

    raise ValueError(f"unrecognized timestamp format '{text}'")


def time_utc(value: str) -> datetime:
    """Parse a timestamp string into a UTC-aware datetime."""
    dt, _ = parse_timestamp_with_format(value)
    return dt


def _normalize_protocol(raw: str) -> str:
    proto = raw.strip().upper()
    if not proto:
        raise ValueError("missing protocol")
    proto = PROTOCOL_NUMBERS.get(proto, proto)
    if proto not in ALLOWED_PROTOCOLS:
        raise ValueError(f"protocol '{raw}' must be TCP, UDP, ICMP, ICMPV6, GRE or SCTP")
    return proto


def _parse_int(raw: str, field_name: str, *, default: int | None = None, min_val: int = 0, max_val: int | None = None) -> int:
    text = raw.strip()
    if not text:
        if default is not None:
            return default
        raise ValueError(f"missing {field_name}")
    try:
        # Handle floats like '443.0' cleanly if exported from Excel/Pandas
        val = int(text) if text.lstrip("+-").isdigit() else int(float(text))
    except ValueError as exc:
        raise ValueError(f"invalid {field_name} '{text}'") from exc
    if val < min_val or (max_val is not None and val > max_val):
        bound = f"{min_val}–{max_val}" if max_val is not None else f">= {min_val}"
        raise ValueError(f"{field_name} must be within {bound}")
    return val


def _parse_float(raw: str, field_name: str, *, default: float | None = None) -> float:
    text = raw.strip()
    if not text:
        if default is not None:
            return default
        raise ValueError(f"missing {field_name}")
    try:
        val = float(text)
    except ValueError as exc:
        raise ValueError(f"invalid {field_name} '{text}'") from exc
    if val < 0 or not isfinite(val):
        raise ValueError(f"{field_name} must be nonnegative and finite")
    return val


def parse_row(fields: dict[str, str], time: datetime, line: int) -> Flow:
    """Validate and convert normalized CSV fields into a Flow object."""
    src_raw = fields.get("src_ip", "").strip()
    dst_raw = fields.get("dst_ip", "").strip()
    if not src_raw or not dst_raw:
        raise ValueError("missing source or destination IP")
    try:
        src = str(ip_address(src_raw))
        dst = str(ip_address(dst_raw))
    except ValueError as exc:
        raise ValueError(f"invalid IP address ({exc})") from exc

    port = _parse_int(fields.get("port", ""), "port", min_val=0, max_val=65535)
    src_port = _parse_int(fields.get("src_port", ""), "src_port", default=0, min_val=0, max_val=65535)
    size = _parse_int(fields.get("bytes", ""), "bytes", default=0, min_val=0)
    packets = _parse_int(fields.get("packets", ""), "packets", default=1, min_val=0)
    duration = _parse_float(fields.get("duration", ""), "duration", default=0.0)
    protocol = _normalize_protocol(fields.get("protocol", ""))

    return Flow(
        time=time,
        src=src,
        dst=dst,
        port=port,
        protocol=protocol,
        size=size,
        duration=duration,
        line=line,
        src_port=src_port,
        packets=packets,
    )


def _normalize_header(name: str) -> str:
    return str(name).strip().lower().replace(" ", "_").replace("-", "_")


def _resolve_columns(fieldnames: list[str]) -> dict[str, str]:
    """Map canonical field names to normalized CSV header names."""
    cleaned = [_normalize_header(name) for name in fieldnames]
    if len(set(cleaned)) != len(cleaned):
        raise ValueError("Duplicate column names")

    header_set = set(cleaned)
    mapping: dict[str, str] = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in header_set:
                mapping[canonical] = alias
                break

    required = ("time", "src_ip", "dst_ip", "port", "protocol")
    missing = [col for col in required if col not in mapping]
    if missing:
        raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
    return mapping


DURATION_UNIT_FACTORS = {
    "s": 1.0,
    "sec": 1.0,
    "seconds": 1.0,
    "second": 1.0,
    "ms": 1000.0,
    "millisecond": 1000.0,
    "milliseconds": 1000.0,
    "us": 1_000_000.0,
    "microsecond": 1_000_000.0,
    "microseconds": 1_000_000.0,
    "µs": 1_000_000.0,
}


def read_stream(
    stream: Iterable[str],
    label: str,
    *,
    column_mapping: dict[str, str] | None = None,
    delimiter: str | None = None,
    tz_name: str = "UTC",
    day_first: bool | None = None,
    duration_unit: str = "s",
    max_rows: int | None = None,
    invalid_rows: list[dict[str, Any]] | None = None,
) -> Export:
    """Read and validate flow records from any text stream (line by line).

    ``column_mapping`` maps canonical field names to the file's (lower-cased)
    column names and overrides alias auto-detection when supplied.
    ``invalid_rows``, when given, collects ``{line, reason, row}`` dicts for
    every rejected row so the UI can offer them as a CSV download. Nothing is
    silently dropped: every row is counted in records/valid/invalid/duplicate.
    """
    flows: list[Flow] = []
    issues: list[tuple[int, str]] = []
    records = 0
    invalid_count = 0
    duplicate_count = 0
    timestamp_formats: dict[str, int] = {}
    seen_keys: set[tuple[Any, ...]] = set()
    duration_factor = DURATION_UNIT_FACTORS.get(str(duration_unit or "s").strip().lower(), 1.0)

    reader = csv.DictReader(stream, strict=True, delimiter=delimiter) if delimiter else csv.DictReader(stream, strict=True)
    if reader.fieldnames is None:
        return Export(label, 0, flows, issues)

    reader.fieldnames = [_normalize_header(name) for name in reader.fieldnames]
    if column_mapping:
        mapping = {str(k).strip().lower(): _normalize_header(str(v)) for k, v in column_mapping.items() if v}
        required = ("time", "src_ip", "dst_ip", "port", "protocol")
        missing = [col for col in required if col not in mapping or mapping[col] not in reader.fieldnames]
        if missing:
            raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
    else:
        mapping = _resolve_columns(reader.fieldnames)
    optional_keys = ("src_port", "bytes", "packets", "duration")

    def _collect_invalid(line_no: int, reason: str, raw_row: Any) -> None:
        if invalid_rows is not None and len(invalid_rows) < 50_000:
            try:
                safe_row = {str(k): ("" if v is None else str(v)) for k, v in dict(raw_row).items()}
            except Exception:
                safe_row = {}
            invalid_rows.append({"line": line_no, "reason": reason, "row": safe_row})

    for row in reader:
        records += 1
        if max_rows is not None and records > max_rows:
            raise ValueError(f"File has more than {max_rows:,} rows (limit exceeded). Please split the file.")
        # Ignore completely blank lines only after counting? Keep explicit issue so nothing disappears silently.
        if None in row:
            invalid_count += 1
            issues.append((reader.line_num, "column count does not match the header"))
            _collect_invalid(reader.line_num, "column count does not match the header", row)
            continue

        missing_req_cell = any(row.get(mapping[key]) is None for key in ("time", "src_ip", "dst_ip", "port", "protocol"))
        if missing_req_cell:
            invalid_count += 1
            issues.append((reader.line_num, "row has fewer columns than header"))
            _collect_invalid(reader.line_num, "row has fewer columns than header", row)
            continue

        fields: dict[str, str] = {
            canonical: (row[col_name] or "").strip()
            for canonical, col_name in mapping.items()
        }
        for opt in optional_keys:
            fields.setdefault(opt, "")

        try:
            stamp, fmt_tag = parse_timestamp_with_format(fields["time"], day_first=day_first, tz_name=tz_name)
        except ValueError as error:
            invalid_count += 1
            issues.append((reader.line_num, str(error)))
            _collect_invalid(reader.line_num, str(error), row)
            continue

        try:
            flow = parse_row(fields, stamp, reader.line_num)
            if duration_factor != 1.0:
                from dataclasses import replace as _replace

                flow = _replace(flow, duration=flow.duration / duration_factor)
        except ValueError as error:
            invalid_count += 1
            issues.append((reader.line_num, str(error)))
            _collect_invalid(reader.line_num, str(error), row)
            continue

        timestamp_formats[fmt_tag] = timestamp_formats.get(fmt_tag, 0) + 1
        dkey = flow.dedup_key()
        if dkey in seen_keys:
            duplicate_count += 1
            issues.append((reader.line_num, "duplicate flow record skipped"))
            _collect_invalid(reader.line_num, "duplicate flow record skipped", row)
            continue
        seen_keys.add(dkey)
        flows.append(flow)

    flows.sort(key=lambda row: (row.time, row.line))
    return Export(
        label=label,
        records=records,
        flows=flows,
        issues=issues,
        invalid_count=invalid_count,
        duplicate_count=duplicate_count,
        skipped_count=invalid_count + duplicate_count,
        column_mapping=mapping,
        timestamp_formats=timestamp_formats,
    )


def read_bytes(content: bytes, label: str = "uploaded_flows.csv", **kwargs: Any) -> Export:
    """Parse uploaded CSV bytes into an Export object."""
    text = content.decode("utf-8-sig", errors="replace")
    return read_stream(io.StringIO(text, newline=""), label, **kwargs)


def read(path: Path, **kwargs: Any) -> Export:
    """Read and validate a CSV flow export from disk."""
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return read_stream(stream, path.name, **kwargs)


_AMBIGUOUS_RE = __import__("re").compile(r"^(\d{1,2})[/-](\d{1,2})[/-](\d{4})\b")


def detect_ambiguous_date(samples: Iterable[str]) -> bool:
    """True if any sampled ``a/b/yyyy`` date could be day/month or month/day."""
    for sample in samples or []:
        m = _AMBIGUOUS_RE.match(str(sample).strip())
        if m:
            first, second = int(m.group(1)), int(m.group(2))
            if 1 <= first <= 12 and 1 <= second <= 12 and first != second:
                return True
    return False


def suggest_duration_unit(values: Iterable[Any]) -> str:
    """Sample-based duration unit guess: huge values suggest ms/us, else seconds.

    This is only a suggestion for the wizard confirmation UI; the user decides.
    """
    nums: list[float] = []
    for value in values or []:
        try:
            nums.append(float(str(value).strip()))
        except (TypeError, ValueError):
            continue
    if not nums:
        return "s"
    peak = max(nums)
    if peak >= 100_000_000:
        return "us"
    if peak >= 100_000:
        return "ms"
    return "s"
