"""CLI entrypoint for PS-05 Network Watch flow inspection and reporting."""

from __future__ import annotations

import argparse
import csv
from ipaddress import ip_address, ip_network
from pathlib import Path
import sys

from config import DEFAULT_DB_PATH, load_config
from database import get_historical_summary, query_alerts, record_ingestion, upsert_alerts
from executive_report import (
    batch_export_period_pdfs,
    parse_period_spec,
    write_executive_pdf,
    write_period_pdf,
)
from flows import internal, read
from report import console, write_csv, write_html, write_pdf
from rules import KINDS, scan_with_diagnostics, select

ROOT = Path(__file__).resolve().parent


def line_limit(value: str) -> int:
    count = int(value)
    if count < 0:
        raise argparse.ArgumentTypeError("expected zero or more")
    return count


def host_arg(value: str) -> str:
    try:
        return str(ip_address(value))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected an IP address") from error


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read a firewall flow export and generate security reports.")
    parser.add_argument("csv", nargs="?", type=Path, default=None, help="Input flow CSV export (defaults to data/flows.csv)")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("out/network.html"),
        help="HTML report path, defaults to out/network.html",
    )
    parser.add_argument("--csv-report", type=Path, help="Optional CSV alerts output path")
    parser.add_argument("--pdf-report", type=Path, help="Optional technical PDF report output path")
    parser.add_argument(
        "--executive-pdf",
        type=Path,
        help="Optional non-technical Executive Summary PDF output path",
    )
    parser.add_argument(
        "--period",
        type=str,
        default="all",
        help="Period for --executive-pdf: all (default), day:YYYY-MM-DD (or YYYY-MM-DD), week:YYYY-Www, or month:YYYY-MM",
    )
    parser.add_argument(
        "--period-from-db",
        action="store_true",
        help="Read period/batch report data from SQLite history instead of parsing a CSV file",
    )
    parser.add_argument(
        "--batch-pdf",
        type=str,
        help="Batch generate daily, weekly, and monthly PDFs for a month (e.g., month:2026-11)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("reports"),
        help="Output folder for --batch-pdf mode (default: reports/)",
    )
    parser.add_argument("--kind", choices=KINDS, help="show one type of alert")
    parser.add_argument("--severity", choices=("High", "Medium", "Low"), help="filter by severity")
    parser.add_argument("--host", type=host_arg, help="show alerts for one source address")
    parser.add_argument(
        "--limit",
        type=line_limit,
        default=30,
        help="maximum alerts to show in the terminal, default 30",
    )
    parser.add_argument(
        "--no-db",
        action="store_true",
        help="do not persist alerts or ingestion trends to SQLite",
    )
    return parser.parse_args()


def main() -> int:
    args = arguments()
    try:
        period_mode, period_start, _, _ = parse_period_spec(args.period)
        config = load_config()

        if args.batch_pdf:
            parse_period_spec(args.batch_pdf)
            if args.period_from_db or args.csv is None:
                batch_src: object = DEFAULT_DB_PATH
                db_alerts_for_batch = query_alerts(db_path=DEFAULT_DB_PATH)
            else:
                batch_exp = read(args.csv)
                batch_diag = scan_with_diagnostics(batch_exp, config=config)
                batch_src = {"export": batch_exp, "alerts": batch_diag.alerts, "config": config, "prefer_export": True}
                db_alerts_for_batch = None if args.no_db else query_alerts(db_path=DEFAULT_DB_PATH)

            files = batch_export_period_pdfs(
                args.batch_pdf,
                args.out_dir,
                source=batch_src,
                config=config,
                db_alerts=db_alerts_for_batch,
                progress_cb=print,
            )
            print(f"Batch complete: {len(files)} PDF file(s) saved to {args.out_dir}")
            return 0

        if args.period_from_db:
            if period_mode not in ("day", "week", "month") or period_start is None:
                raise ValueError("Specify --period day:YYYY-MM-DD, week:YYYY-Www, or month:YYYY-MM when using --period-from-db.")
            if not args.executive_pdf:
                raise ValueError("Specify --executive-pdf <path> when using --period-from-db.")
            db_alerts = query_alerts(db_path=DEFAULT_DB_PATH)
            write_period_pdf(
                args.executive_pdf,
                period_mode,
                period_start,
                source=DEFAULT_DB_PATH,
                config=config,
                db_alerts=db_alerts,
            )
            print(f"Executive PDF (from DB): {args.executive_pdf}")
            return 0

        csv_path = args.csv if args.csv is not None else (ROOT / "data" / "flows.csv")
        if csv_path.resolve() == args.output.resolve():
            raise ValueError("choose an output path different from the input")
        export = read(csv_path)
        diagnostics = scan_with_diagnostics(export, config=config)
        alerts = select(
            diagnostics.alerts,
            kind=args.kind,
            host=args.host,
            severity=args.severity,
        )

        db_alerts = None
        historical = None
        if not args.no_db:
            network = ip_network(config.internal_cidr, strict=False)
            upsert_alerts(diagnostics.alerts, source_dataset=export.label, db_path=DEFAULT_DB_PATH)
            record_ingestion(
                export,
                source_type="cli",
                alerts_generated=len(diagnostics.alerts),
                internal_fn=lambda ip: internal(ip, network),
                db_path=DEFAULT_DB_PATH,
            )
            db_alerts = query_alerts(db_path=DEFAULT_DB_PATH)
            historical = get_historical_summary(db_path=DEFAULT_DB_PATH)

        pre_generated_pdfs: list[str] = []
        html_dir = args.output.resolve().parent
        if args.csv_report:
            write_csv(args.csv_report, alerts, db_alerts=db_alerts)
        if args.pdf_report:
            write_pdf(
                args.pdf_report,
                export,
                alerts,
                db_alerts=db_alerts,
                historical=historical,
                diagnostics=diagnostics,
            )
            if args.pdf_report.resolve().parent == html_dir:
                pre_generated_pdfs.append(args.pdf_report.name)
        if args.executive_pdf:
            write_executive_pdf(
                args.executive_pdf,
                export,
                diagnostics if (args.kind is None and args.severity is None and args.host is None) else alerts,
                db_alerts=db_alerts,
                historical=historical,
                period=args.period,
                config=config,
                enable_ai=config.executive_ai_wording,
            )
            if args.executive_pdf.resolve().parent == html_dir:
                pre_generated_pdfs.append(args.executive_pdf.name)

        write_html(
            args.output,
            export,
            alerts,
            db_alerts=db_alerts,
            historical=historical,
            diagnostics=diagnostics,
            config=config,
            pre_generated_pdfs=pre_generated_pdfs,
        )
    except (OSError, ValueError, csv.Error) as error:
        print(f"Could not finish the report: {error}", file=sys.stderr)
        return 1

    print(console(export, alerts, args.limit))
    if diagnostics.exempted_backup_flows:
        print(f"Scheduled backup exemptions applied: {diagnostics.exempted_backup_flows}")
    if args.executive_pdf:
        print(f"Executive PDF: {args.executive_pdf}")
    print(f"Report: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
