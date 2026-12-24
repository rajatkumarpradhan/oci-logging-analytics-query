"""Command line entry point: lint a catalogue of Log Analytics queries."""

from __future__ import annotations

import argparse
import json
import sys

from .query import QueryError
from .rules import SEVERITIES, Ingest, lint, load_entries, parse_window

EXIT_CLEAN = 0
EXIT_INPUT_ERROR = 1
EXIT_FINDINGS = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lqa",
        description="Lint OCI Log Analytics queries and estimate what they read.",
    )
    parser.add_argument("catalogue", help="JSON file with the queries to lint")
    parser.add_argument(
        "--ingest",
        help="JSON file with gigabytes per day per log source",
    )
    parser.add_argument(
        "--budget-gb",
        type=float,
        default=250.0,
        help="scan budget per query in GB (default 250)",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="exit 2 when a finding at or above this severity exists",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    return parser


def render(report, entries, ingest: Ingest | None) -> str:
    header = f"{'NAME':32} {'WINDOW':8} {'EST GB':>8}  FINDINGS"
    lines = [
        f"queries {report.entries}  budget {report.budget_gb:.1f} GB"
        + (
            f"  default ingest {ingest.default_gb_per_day:.1f} GB/day"
            if ingest is not None
            else ""
        ),
        "",
        header,
        "-" * len(header),
    ]
    grouped = report.by_query()
    for entry in entries:
        estimate = report.estimates.get(entry.name)
        shown = f"{estimate:8.1f}" if estimate is not None else f"{'-':>8}"
        codes = " ".join(sorted({finding.code for finding in grouped.get(entry.name, [])})) or "ok"
        lines.append(f"{entry.name:32} {entry.time_range:8} {shown}  {codes}")
    counts = report.counts
    lines.append("")
    if not report.findings:
        lines.append("no findings: every query names its source, bounds its window and aggregates")
        return "\n".join(lines)
    lines.append(
        f"{len(report.findings)} finding(s): "
        f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low"
    )
    for finding in report.findings:
        lines.append(f"  {finding.severity:6} {finding.code}  {finding.query:31} {finding.message}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with open(args.catalogue, encoding="utf-8") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict):
            payload = payload.get("queries", [])
        entries = load_entries(payload)
        ingest = Ingest.from_file(args.ingest) if args.ingest else Ingest(default_gb_per_day=1.0)
        for entry in entries:
            parse_window(entry.time_range)
        report = lint(entries, ingest=ingest, budget_gb=args.budget_gb)
    except (OSError, ValueError, QueryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    if args.json:
        print(json.dumps(report.as_dict(), indent=2))
    else:
        print(render(report, entries, ingest if args.ingest else None))

    if args.fail_on and report.at_or_above(args.fail_on):
        return EXIT_FINDINGS
    return EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
