"""Upload pipeline for the Connect Your Data wizard (Part 3).

Pure, Streamlit-free helpers so the whole pipeline is unit-testable:
size/extension/binary checks, safe zip & gzip handling (zip-bomb and
path-traversal protection), column auto-detection, delimiter detection,
CSV/TSV/gzip/zip/xlsx parsing via ``flows.py``, mapping profiles, CIDR
suggestions, and idempotent persistence into a user's workspace.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import gzip
import hashlib
import io
import json
from ipaddress import ip_address, ip_network
from pathlib import Path, PurePosixPath
from typing import Any, Iterable
import zipfile

from config import DetectionConfig, hosted_mode, max_rows_limit, max_upload_mb
from csv_safe import write_safe_csv
from flows import COLUMN_ALIASES, CAMPUS, Export, detect_ambiguous_date, read_stream, suggest_duration_unit
from workspace import Workspace

MAX_ZIP_FILES = 20
ALLOWED_SUFFIXES = (".csv", ".tsv", ".csv.gz", ".tsv.gz", ".gz", ".zip", ".xlsx")
REQUIRED_FIELDS = ("time", "src_ip", "dst_ip", "port", "protocol", "bytes")
OPTIONAL_FIELDS = ("src_port", "packets", "duration")
ALL_FIELDS = REQUIRED_FIELDS + OPTIONAL_FIELDS

TEMPLATE_CSV = (
    "time,src_ip,dst_ip,src_port,port,protocol,bytes,packets,duration\n"
    "2026-01-01 10:00:00,192.0.2.10,198.51.100.5,54321,443,TCP,4096,12,0.85\n"
    "2026-01-01 10:01:00,192.0.2.11,198.51.100.6,54322,53,UDP,320,1,0.05\n"
)


class UploadError(ValueError):
    """Friendly, user-safe upload failure (never echoes file contents)."""


@dataclass
class IngestResult:
    export: Export
    invalid_rows: list[dict[str, Any]] = field(default_factory=list)
    file_hash: str = ""
    source_files: list[str] = field(default_factory=list)
    already_ingested: bool = False


def get_limits() -> dict[str, int]:
    max_bytes = max_upload_mb() * 1024 * 1024
    return {
        "max_upload_bytes": max_bytes,
        "max_upload_mb": max_upload_mb(),
        "max_rows": max_rows_limit(),
        "max_zip_files": MAX_ZIP_FILES,
        "max_uncompressed_bytes": min(3 * max_bytes, 500 * 1024 * 1024),
    }


def _suffix_kind(filename: str) -> str:
    name = str(filename or "").lower()
    if name.endswith(".csv.gz") or name.endswith(".tsv.gz"):
        return "gz"
    if name.endswith(".zip"):
        return "zip"
    if name.endswith(".xlsx"):
        return "xlsx"
    if name.endswith(".tsv"):
        return "tsv"
    if name.endswith(".csv"):
        return "csv"
    if name.endswith(".gz"):
        return "gz"
    return ""


def validate_upload(filename: str, size: int) -> str:
    """Validate extension + size. Returns the kind ('csv'/'tsv'/'gz'/'zip'/'xlsx')."""
    kind = _suffix_kind(filename)
    if not kind:
        raise UploadError(
            "That file type is not supported. Please upload a .csv, .tsv, .csv.gz, "
            ".zip or .xlsx file."
        )
    limit = get_limits()["max_upload_bytes"]
    if size > limit:
        raise UploadError(
            f"This file is too large (limit {get_limits()['max_upload_mb']} MB here). "
            "Please split it and upload the parts separately."
        )
    return kind


def check_not_binary(data: bytes, kind: str) -> None:
    if kind in ("csv", "tsv") and b"\x00" in (data or b"")[:8192]:
        raise UploadError(
            "This file looks like binary data, not a text CSV. "
            "Please export it again as CSV and try again."
        )


def _read_capped(stream: Any, cap: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(1024 * 64)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise UploadError(
                "The uncompressed data is larger than the limit allowed here "
                f"({cap // (1024 * 1024)} MB). Please upload a smaller file."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _gunzip(data: bytes) -> bytes:
    cap = get_limits()["max_uncompressed_bytes"]
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
            return _read_capped(fh, cap)
    except UploadError:
        raise
    except Exception:
        raise UploadError("This .gz file could not be read. Please re-export it and try again.") from None


def _is_unsafe_zip_entry(name: str) -> bool:
    if not name or name.endswith("/"):
        return True
    posix = PurePosixPath(name.replace("\\", "/"))
    if posix.is_absolute():
        return True
    if ".." in posix.parts:
        return True
    first = posix.parts[0] if posix.parts else ""
    if ":" in first:  # Windows drive like C:
        return True
    return False


def unzip_flow_files(data: bytes) -> list[tuple[str, bytes]]:
    """Safely extract CSV/TSV entries from a zip (bombs & traversal rejected)."""
    limits = get_limits()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise UploadError("This zip file could not be read. Please create it again and try again.") from None
    infos = [info for info in zf.infolist() if not info.is_dir()]
    if len(infos) > limits["max_zip_files"]:
        raise UploadError(
            f"This zip contains {len(infos)} files (limit {limits['max_zip_files']}). "
            "Please upload a smaller zip."
        )
    total_size = sum(info.file_size for info in infos)
    if total_size > limits["max_uncompressed_bytes"]:
        raise UploadError(
            "This zip expands to more data than the limit allowed here. "
            "Please upload a smaller file."
        )
    out: list[tuple[str, bytes]] = []
    for info in infos:
        if _is_unsafe_zip_entry(info.filename):
            continue  # path traversal entries are ignored, never written to disk
        # Skip symlinks inside the archive.
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            continue
        entry_kind = _suffix_kind(info.filename)
        if entry_kind not in ("csv", "tsv", "gz"):
            continue
        try:
            with zf.open(info) as fh:
                raw = _read_capped(fh, limits["max_uncompressed_bytes"])
        except UploadError:
            raise
        except Exception:
            raise UploadError("One file inside the zip could not be read. Please try again.") from None
        if entry_kind == "gz":
            raw = _gunzip(raw)
        out.append((Path(info.filename).name or "flows.csv", raw))
    if not out:
        raise UploadError("No readable CSV files were found in this zip.")
    return out


def _detect_delimiter(text_sample: str, kind: str) -> str | None:
    if kind == "tsv":
        return "\t"
    first_line = (text_sample or "").splitlines()[0] if text_sample else ""
    if first_line.count("\t") > first_line.count(","):
        return "\t"
    return ","


def _norm_col(name: str) -> str:
    return str(name).strip().lower().replace(" ", "_").replace("-", "_")


def autodetect_mapping(columns: Iterable[str]) -> dict[str, str]:
    """Map canonical fields to file columns using flows.COLUMN_ALIASES.

    Returns the file's original column names (header spacing/case normalised
    only for matching), so wizard dropdowns can use them directly.
    """
    original_by_norm: dict[str, str] = {}
    for col in columns:
        original_by_norm.setdefault(_norm_col(str(col)), str(col))
    mapping: dict[str, str] = {}
    for canonical in ALL_FIELDS:
        for alias in COLUMN_ALIASES.get(canonical, ()):
            if alias in original_by_norm:
                mapping[canonical] = original_by_norm[alias]
                break
    return mapping


def peek_columns_and_samples(
    data: bytes, filename: str
) -> tuple[list[str], list[dict[str, str]], str]:
    """Return (columns, first sample rows, kind) without full parsing."""
    kind = validate_upload(filename, len(data))
    parts = _parts_for(data, filename, kind)
    if not parts:
        raise UploadError("No readable data was found in this upload.")
    _label, raw, part_kind = parts[0]
    text = raw.decode("utf-8-sig", errors="replace")
    delimiter = _detect_delimiter(text[:4096], part_kind if part_kind != "xlsx" else "csv")
    import csv as _csv

    reader = _csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
    if reader.fieldnames is None:
        raise UploadError("This file appears to be empty. Please choose a file with flow rows.")
    columns = [str(c).strip() for c in reader.fieldnames if c is not None]
    samples: list[dict[str, str]] = []
    for row in reader:
        samples.append({str(k): ("" if v is None else str(v)) for k, v in row.items() if k is not None})
        if len(samples) >= 20:
            break
    return columns, samples, kind


def _xlsx_to_csv_bytes(data: bytes) -> bytes:
    try:
        import pandas as pd  # local import: optional dependency path only
    except Exception:
        raise UploadError("Spreadsheet files need pandas, which is unavailable here.") from None
    try:
        frame = pd.read_excel(io.BytesIO(data), sheet_name=0)
    except ImportError:
        raise UploadError(
            "This server cannot read .xlsx files (the openpyxl reader is not installed). "
            "Please save the file as CSV and upload that instead."
        ) from None
    except Exception:
        raise UploadError("This spreadsheet could not be read. Please save it as CSV and try again.") from None
    return frame.to_csv(index=False).encode("utf-8")


def _parts_for(data: bytes, filename: str, kind: str) -> list[tuple[str, bytes, str]]:
    if kind == "zip":
        return [(label, raw, "csv") for label, raw in unzip_flow_files(data)]
    if kind == "gz":
        return [(filename, _gunzip(data), "csv")]
    if kind == "xlsx":
        return [(filename, _xlsx_to_csv_bytes(data), "csv")]
    check_not_binary(data, kind)
    return [(filename, data, kind)]


def merge_exports(label: str, exports: list[Export]) -> Export:
    """Merge parsed exports, de-duplicating flows across files."""
    seen: set = set()
    flows = []
    records = invalid = duplicate = 0
    issues: list[tuple[int, str]] = []
    formats: dict[str, int] = {}
    mapping: dict[str, str] = {}
    for exp in exports:
        records += exp.records
        invalid += exp.invalid_count
        duplicate += exp.duplicate_count
        issues.extend(exp.issues)
        for key, val in (exp.timestamp_formats or {}).items():
            formats[key] = formats.get(key, 0) + val
        if not mapping and exp.column_mapping:
            mapping = dict(exp.column_mapping)
        for flow in exp.flows:
            dkey = flow.dedup_key()
            if dkey in seen:
                duplicate += 1
                continue
            seen.add(dkey)
            flows.append(flow)
    flows.sort(key=lambda r: (r.time, r.line))
    skipped = invalid + duplicate
    return Export(
        label=label,
        records=records,
        flows=flows,
        issues=issues,
        invalid_count=invalid,
        duplicate_count=duplicate,
        skipped_count=skipped,
        column_mapping=mapping,
        timestamp_formats=formats,
    )


def parse_upload_bytes(
    data: bytes,
    filename: str,
    *,
    mapping: dict[str, str] | None = None,
    tz_name: str = "UTC",
    day_first: bool | None = None,
    duration_unit: str = "s",
    max_rows: int | None = None,
) -> IngestResult:
    """Parse an uploaded file (csv/tsv/gz/zip/xlsx) into a combined Export."""
    if not data:
        raise UploadError("This file is empty. Please choose a file with flow rows.")
    kind = validate_upload(filename, len(data))
    limits = get_limits()
    row_cap = max_rows if max_rows is not None else limits["max_rows"]
    file_hash = hashlib.sha256(data).hexdigest()
    parts = _parts_for(data, filename, kind)
    exports: list[Export] = []
    invalid_rows: list[dict[str, Any]] = []
    source_files: list[str] = []
    display_name = Path(filename).name or "uploaded_flows.csv"
    for label, raw, part_kind in parts:
        source_files.append(label)
        text = raw.decode("utf-8-sig", errors="replace")
        delimiter = _detect_delimiter(text[:4096], part_kind)
        try:
            exp = read_stream(
                io.StringIO(text, newline=""),
                label=label,
                column_mapping=mapping,
                delimiter=delimiter,
                tz_name=tz_name,
                day_first=day_first,
                duration_unit=duration_unit,
                max_rows=row_cap,
                invalid_rows=invalid_rows,
            )
        except UploadError:
            raise
        except ValueError as exc:
            # Friendly parse errors never echo row contents.
            msg = str(exc)
            if "Missing columns" in msg:
                missing = msg.split(":", 1)[-1].strip()
                raise UploadError(
                    f"Required column(s) not found: {missing}. "
                    "Required: time, source IP, destination IP, destination port, protocol, bytes. "
                    "Please map the columns in the next step."
                ) from None
            raise UploadError("This file could not be read. Please check its format and try again.") from None
        exports.append(exp)
    combined = merge_exports(display_name, exports)
    return IngestResult(
        export=combined,
        invalid_rows=invalid_rows,
        file_hash=file_hash,
        source_files=source_files,
    )


def validation_summary(result: IngestResult) -> dict[str, int]:
    exp = result.export
    return {
        "rows_in_file": exp.records,
        "valid": len(exp.flows),
        "invalid": exp.invalid_count,
        "duplicate": exp.duplicate_count,
        "skipped": exp.skipped_count,
    }


def invalid_rows_csv_bytes(invalid_rows: list[dict[str, Any]]) -> bytes:
    rows: list[dict[str, Any]] = []
    fieldnames: list[str] = ["line", "reason"]
    for item in invalid_rows or []:
        row = dict(item.get("row") or {})
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
        rows.append({"line": item.get("line", ""), "reason": item.get("reason", ""), **row})
    return write_safe_csv(fieldnames, rows)


def suggest_internal_cidr(ips: Iterable[str]) -> str:
    """Suggest an internal CIDR from the most common private IPv4 /16 prefix."""
    counter: Counter[str] = Counter()
    for ip in ips or []:
        try:
            addr = ip_address(str(ip).strip())
        except ValueError:
            continue
        if addr.version == 4 and addr.is_private:
            parts = str(addr).split(".")
            counter[f"{parts[0]}.{parts[1]}.0.0/16"] += 1
    if counter:
        return counter.most_common(1)[0][0]
    return str(CAMPUS)


def validate_cidr(value: str) -> str:
    try:
        return str(ip_network(str(value).strip(), strict=False))
    except ValueError:
        raise UploadError("That internal network range is not valid. Example: 10.42.0.0/16") from None


# ---------------------------------------------------------------------------
# Mapping profiles (per user, stored in the workspace)
# ---------------------------------------------------------------------------


def save_mapping_profile(ws: Workspace, profile: dict[str, Any]) -> None:
    ws.root.mkdir(parents=True, exist_ok=True)
    ws.mapping_profile_path.write_text(json.dumps(profile, indent=2), encoding="utf-8")


def load_mapping_profile(ws: Workspace) -> dict[str, Any] | None:
    try:
        if ws.mapping_profile_path.exists():
            data = json.loads(ws.mapping_profile_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        pass
    return None


def delete_mapping_profile(ws: Workspace) -> bool:
    try:
        if ws.mapping_profile_path.exists():
            ws.mapping_profile_path.unlink()
            return True
    except OSError:
        pass
    return False


# ---------------------------------------------------------------------------
# Persistence into a workspace (idempotent per file hash)
# ---------------------------------------------------------------------------


def _seen_hashes(db_path: Path) -> list[str]:
    try:
        from database import load_setting

        stored = load_setting("ingested_file_hashes", default=[], db_path=db_path)
        return [str(x) for x in stored] if isinstance(stored, list) else []
    except Exception:
        return []


def process_and_persist(
    ws: Workspace,
    data: bytes,
    filename: str,
    *,
    mapping: dict[str, str] | None = None,
    tz_name: str = "UTC",
    day_first: bool | None = None,
    duration_unit: str = "s",
    config: DetectionConfig | None = None,
    existing_export: Export | None = None,
    profile: dict[str, Any] | None = None,
) -> IngestResult:
    """Parse + analyze + persist into the workspace. Idempotent per file hash."""
    from database import init_db, load_setting, record_ingestion, save_setting, upsert_alerts
    from flows import internal as flow_internal
    from rules import scan_with_diagnostics

    result = parse_upload_bytes(
        data,
        filename,
        mapping=mapping,
        tz_name=tz_name,
        day_first=day_first,
        duration_unit=duration_unit,
    )
    ws.ensure_dirs()
    init_db(ws.db_path)
    cfg = config or DetectionConfig()
    if profile:
        try:
            save_mapping_profile(ws, profile)
        except OSError:
            pass

    seen = _seen_hashes(ws.db_path)
    if result.file_hash in seen:
        result.already_ingested = True
        result.export = existing_export if existing_export is not None else result.export
        return result

    combined = result.export
    if existing_export is not None and existing_export.flows:
        combined = merge_exports(existing_export.label, [existing_export, result.export])
    result.export = combined

    diagnostics = scan_with_diagnostics(combined, config=cfg)
    upsert_alerts(diagnostics.alerts, source_dataset=combined.label, db_path=ws.db_path)
    network = ip_network(cfg.internal_cidr, strict=False)
    record_ingestion(
        combined,
        source_type="upload",
        alerts_generated=len(diagnostics.alerts),
        internal_fn=lambda ip: flow_internal(ip, network),
        db_path=ws.db_path,
    )
    seen.append(result.file_hash)
    save_setting("ingested_file_hashes", seen[-500:], db_path=ws.db_path)
    return result


__all__ = [
    "ALLOWED_SUFFIXES",
    "ALL_FIELDS",
    "IngestResult",
    "OPTIONAL_FIELDS",
    "REQUIRED_FIELDS",
    "TEMPLATE_CSV",
    "UploadError",
    "autodetect_mapping",
    "detect_ambiguous_date",
    "get_limits",
    "invalid_rows_csv_bytes",
    "load_mapping_profile",
    "merge_exports",
    "parse_upload_bytes",
    "peek_columns_and_samples",
    "process_and_persist",
    "save_mapping_profile",
    "delete_mapping_profile",
    "suggest_duration_unit",
    "suggest_internal_cidr",
    "validate_cidr",
    "validate_upload",
    "validation_summary",
    "unzip_flow_files",
]
