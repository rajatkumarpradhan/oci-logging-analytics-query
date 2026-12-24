"""Lint OCI Log Analytics queries before they reach a dashboard.

The package parses the query language, applies the rules in :mod:`lqa.rules`
and estimates how much log volume a query reads. It never calls the Log
Analytics API; the input is a catalogue file of queries you already run.
"""

from .query import Command, Query, QueryError, parse
from .rules import (
    KNOWN_COMMANDS,
    Entry,
    Finding,
    Ingest,
    LintReport,
    estimate_scan_gb,
    lint,
    lint_entry,
    parse_window,
)

__all__ = [
    "Command",
    "Entry",
    "Finding",
    "Ingest",
    "KNOWN_COMMANDS",
    "LintReport",
    "Query",
    "QueryError",
    "estimate_scan_gb",
    "lint",
    "lint_entry",
    "parse",
    "parse_window",
]
