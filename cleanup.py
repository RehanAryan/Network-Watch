"""Retention cleanup CLI: delete old workspaces and expired demo folders.

Usage:
    python cleanup.py              # uses the configured retention (30d hosted, off locally)
    python cleanup.py --days 30
    python cleanup.py --days 30 --dry-run
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from config import retention_days
from data_controls import cleanup_old_workspaces
from workspace import USERS_DIR, cleanup_expired_demos, validate_user_id


def main() -> int:
    parser = argparse.ArgumentParser(description="Delete workspaces older than the retention period.")
    parser.add_argument("--days", type=int, default=None, help="Retention in days (default: configured)")
    parser.add_argument("--dry-run", action="store_true", help="Report counts without deleting")
    args = parser.parse_args()
    days = retention_days() if args.days is None else max(0, args.days)
    if days <= 0:
        print("Retention is off (0 days) in this configuration; nothing to do.")
        return 0
    cutoff = time.time() - days * 86400
    if args.dry_run:
        count = 0
        try:
            for folder in USERS_DIR.iterdir():
                if folder.is_dir():
                    try:
                        validate_user_id(folder.name)
                        if folder.stat().st_mtime <= cutoff:
                            count += 1
                    except (ValueError, OSError):
                        continue
        except OSError:
            pass
        print(f"dry-run: {count} workspace(s) older than {days} day(s) would be deleted")
        return 0
    removed = cleanup_old_workspaces(max_age_days=days)
    demos = cleanup_expired_demos()
    print(f"deleted {len(removed)} workspace(s) older than {days} day(s); removed {demos} expired demo workspace(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
