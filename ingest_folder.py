"""Folder watch import (local, optional): process new flow files from a folder.

Usage:
    python ingest_folder.py --watch-dir <folder> --user <user_id>
    python ingest_folder.py --watch-dir <folder>            (local user)
    python ingest_folder.py --watch-dir <folder> --loop-seconds 60

Uses the user's saved mapping profile when present, moves processed files
into ``<folder>/processed/`` under a random name, and prints only counts
(never IP addresses or row contents).
"""

from __future__ import annotations

import argparse
import secrets
import time
from pathlib import Path

from config import CONFIG_PATH, DEFAULT_DB_PATH, load_config
from ingest import (
    UploadError,
    autodetect_mapping,
    load_mapping_profile,
    peek_columns_and_samples,
    process_and_persist,
    validate_upload,
    validation_summary,
)
from workspace import append_audit, get_local_workspace, get_workspace, validate_user_id

_ALLOWED = (".csv", ".tsv", ".csv.gz", ".tsv.gz", ".gz", ".zip", ".xlsx")


def _random_name(original: Path) -> str:
    name = original.name.lower()
    for suffix in (".csv.gz", ".tsv.gz", ".csv", ".tsv", ".zip", ".xlsx", ".gz"):
        if name.endswith(suffix):
            return secrets.token_hex(8) + suffix
    return secrets.token_hex(8) + original.suffix.lower()


def process_once(watch_dir: Path, ws) -> dict[str, int]:
    from flows import Export

    watch_dir.mkdir(parents=True, exist_ok=True)
    processed_dir = watch_dir / "processed"
    files = sorted(
        p
        for p in watch_dir.iterdir()
        if p.is_file() and p.name.lower().endswith(_ALLOWED) and not p.name.startswith(".")
    )
    totals = {"files": 0, "valid": 0, "invalid": 0, "duplicates": 0, "failed": 0}
    existing: Export | None = None
    profile = load_mapping_profile(ws)
    for path in files:
        try:
            data = path.read_bytes()
            validate_upload(path.name, len(data))
            mapping = dict(profile.get("mapping") or {}) if profile else None
            if not mapping:
                columns, _samples, _kind = peek_columns_and_samples(data, path.name)
                mapping = autodetect_mapping(columns)
            cfg = load_config(config_path=ws.config_path, db_path=ws.db_path)
            result = process_and_persist(
                ws,
                data,
                path.name,
                mapping=mapping or None,
                tz_name=str((profile or {}).get("tz_name") or "UTC"),
                day_first=(profile or {}).get("day_first"),
                duration_unit=str((profile or {}).get("duration_unit") or "s"),
                config=cfg,
                existing_export=existing,
            )
            existing = result.export
            summary = validation_summary(result)
            totals["files"] += 1
            totals["valid"] += summary["valid"]
            totals["invalid"] += summary["invalid"]
            totals["duplicates"] += summary["duplicate"]
            append_audit(ws, "upload")
            processed_dir.mkdir(parents=True, exist_ok=True)
            path.rename(processed_dir / _random_name(path))
            print(
                f"processed: valid={summary['valid']} invalid={summary['invalid']} "
                f"duplicates={summary['duplicate']}" + (" (already ingested)" if result.already_ingested else "")
            )
        except UploadError:
            totals["failed"] += 1
            print("skipped: file could not be read (left in place)")
        except Exception:
            totals["failed"] += 1
            print("failed: unexpected error (file left in place)")
    return totals


def main() -> int:
    parser = argparse.ArgumentParser(description="Ingest flow files dropped in a folder into a workspace.")
    parser.add_argument("--watch-dir", required=True, type=Path)
    parser.add_argument("--user", type=str, default=None, help="Workspace user id (omit for the local user)")
    parser.add_argument("--loop-seconds", type=int, default=0, help="Repeat every N seconds (0 = process once)")
    args = parser.parse_args()
    ws = get_workspace(validate_user_id(args.user)) if args.user else get_local_workspace()
    while True:
        totals = process_once(args.watch_dir, ws)
        print(
            f"summary: files={totals['files']} valid={totals['valid']} "
            f"invalid={totals['invalid']} duplicates={totals['duplicates']} failed={totals['failed']}"
        )
        if args.loop_seconds <= 0:
            return 0
        time.sleep(args.loop_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
