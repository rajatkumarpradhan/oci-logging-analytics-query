"""Rules for a Log Analytics query catalogue, plus a scan estimate."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from .query import Query, parse

SEVERITIES = ("low", "medium", "high")
_RANK = {name: position for position, name in enumerate(SEVERITIES)}

# Commands this linter knows. A name outside the set is either a typo or a
# command the rules have not been taught, and both are worth a finding.
KNOWN_COMMANDS = frozenset(
    {
        "addfields",
        "bottom",
        "cluster",
        "dedup",
        "distinct",
        "eval",
        "eventstats",
        "fields",
        "geo",
        "head",
        "highlight",
        "link",
        "lookup",
        "rare",
        "rename",
        "sort",
        "stats",
        "tail",
        "timecluster",
        "timestats",
        "top",
        "where",
    }
)

# Fields whose values are free text. Grouping a count by one of these makes a
# result table with one row per message, which is rarely what the author wanted.
HIGH_CARDINALITY = frozenset({"message", "trace id", "log file path", "stack trace"})

AGGREGATES = frozenset({"stats", "timestats", "top", "bottom", "distinct", "rare"})

RULES: dict[str, tuple[str, str]] = {
    "LQA001": ("no log source filter", "medium"),
    "LQA002": ("unbounded time range", "high"),
    "LQA003": ("select all with no command", "high"),
    "LQA004": ("head without a sort", "medium"),
    "LQA005": ("unknown command", "high"),
    "LQA006": ("wide window without aggregation", "low"),
    "LQA007": ("grouped by a free-text field", "low"),
    "LQA008": ("scan estimate over budget", "high"),
    "LQA009": ("duplicate query text", "low"),
}

_WINDOW = re.compile(r"^(\d+)\s*([mhd])$", re.IGNORECASE)
_BY_CLAUSE = re.compile(r"\bby\b", re.IGNORECASE)


@dataclass(frozen=True)
class Ingest:
    """Daily volume per log source, in gigabytes."""

    default_gb_per_day: float
    sources: dict[str, float] = field(default_factory=dict)

    @classmethod
    def from_file(cls, path: str) -> "Ingest":
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
        default = float(payload.get("default_gb_per_day", 1.0))
        sources = {name: float(rate) for name, rate in payload.get("sources", {}).items()}
        if default <= 0:
            raise ValueError("default_gb_per_day must be greater than zero")
        for name, rate in sources.items():
            if rate < 0:
                raise ValueError(f"the rate for {name} is negative")
        return cls(default_gb_per_day=default, sources=sources)

    def rate_for(self, source: str) -> float:
        return self.sources.get(source, self.default_gb_per_day)


@dataclass(frozen=True)
class Entry:
    name: str
    query: Query
    time_range: str
    purpose: str = ""

    @classmethod
    def from_dict(cls, payload: dict) -> "Entry":
        for key in ("name", "query", "time_range"):
            if not payload.get(key):
                raise ValueError(f"a catalogue entry is missing {key}")
        return cls(
            name=str(payload["name"]),
            query=parse(str(payload["query"])),
            time_range=str(payload["time_range"]),
            purpose=str(payload.get("purpose", "")),
        )


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    query: str
    message: str

    def as_row(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "query": self.query,
            "message": self.message,
        }


@dataclass(frozen=True)
class LintReport:
    entries: int
    budget_gb: float
    findings: tuple[Finding, ...]
    estimates: dict[str, float | None]

    @property
    def counts(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def at_or_above(self, severity: str) -> list[Finding]:
        floor = _RANK[severity]
        return [item for item in self.findings if _RANK[item.severity] >= floor]

    def by_query(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = {name: [] for name in self.estimates}
        for finding in self.findings:
            grouped.setdefault(finding.query, []).append(finding)
        return grouped

    def as_dict(self) -> dict:
        return {
            "entries": self.entries,
            "budget_gb": self.budget_gb,
            "counts": self.counts,
            "estimates": {name: value for name, value in self.estimates.items()},
            "findings": [finding.as_row() for finding in self.findings],
        }


def parse_window(text: str) -> float | None:
    """Hours in a time range such as ``24h``, ``90m`` or ``7d``.

    ``all`` and an empty string mean the query is not bounded, which is
    reported as ``None`` rather than guessed at.
    """

    if text is None:
        return None
    cleaned = str(text).strip().lower()
    if cleaned in ("", "all", "any"):
        return None
    match = _WINDOW.match(cleaned)
    if not match:
        raise ValueError(f"time range {text!r} is not <number><m|h|d> or 'all'")
    amount, unit = int(match.group(1)), match.group(2)
    if amount <= 0:
        raise ValueError(f"time range {text!r} must be greater than zero")
    return {"m": amount / 60.0, "h": float(amount), "d": amount * 24.0}[unit]


def estimate_scan_gb(query: Query, hours: float | None, ingest: Ingest) -> float | None:
    """Gigabytes a query reads, from the sources it names and its window."""

    if hours is None:
        return None
    sources = query.log_sources()
    if sources:
        rate = sum(ingest.rate_for(source) for source in sources)
    else:
        rate = ingest.default_gb_per_day
    return round(rate * hours / 24.0, 3)


def _finding(code: str, entry_name: str, message: str) -> Finding:
    return Finding(
        code=code,
        severity=RULES[code][1],
        query=entry_name,
        message=message,
    )


def lint_entry(
    entry: Entry,
    ingest: Ingest,
    budget_gb: float,
    seen: dict[str, str] | None = None,
) -> list[Finding]:
    """Every rule that applies to one catalogue entry."""

    query = entry.query
    window = parse_window(entry.time_range)
    names = query.command_names()
    fields = {name.lower() for name in query.fields()}
    findings: list[Finding] = []

    if "log source" not in fields:
        findings.append(
            _finding("LQA001", entry.name, "the query does not filter on 'Log Source'")
        )

    if window is None:
        findings.append(
            _finding(
                "LQA002",
                entry.name,
                f"time range {entry.time_range!r} is unbounded, so the scan has no ceiling",
            )
        )

    if query.is_select_all and not query.commands:
        findings.append(
            _finding("LQA003", entry.name, "the query selects everything and does nothing with it")
        )

    unknown = [name for name in names if name not in KNOWN_COMMANDS]
    for name in unknown:
        findings.append(
            _finding("LQA005", entry.name, f"unknown command {name!r}")
        )

    if "head" in names:
        first_head = names.index("head")
        if "sort" not in names[:first_head]:
            findings.append(
                _finding(
                    "LQA004",
                    entry.name,
                    "head runs before any sort, so the rows kept are arbitrary",
                )
            )

    if window is not None and window > 24 and not (AGGREGATES & set(names)):
        findings.append(
            _finding(
                "LQA006",
                entry.name,
                f"{entry.time_range} of raw rows with no aggregation: add a stats or timestats",
            )
        )

    stats = query.command("stats")
    if stats is not None:
        parts = _BY_CLAUSE.split(stats.body, maxsplit=1)
        if len(parts) == 2:
            grouped = [piece.strip().strip("'").lower() for piece in parts[1].split(",")]
            for name in grouped:
                if name in HIGH_CARDINALITY:
                    findings.append(
                        _finding(
                            "LQA007",
                            entry.name,
                            f"stats groups by {name!r}, which is free text",
                        )
                    )

    estimate = estimate_scan_gb(query, window, ingest)
    if estimate is not None and estimate > budget_gb:
        findings.append(
            _finding(
                "LQA008",
                entry.name,
                f"the window reads about {estimate:.1f} GB against a {budget_gb:.1f} GB budget",
            )
        )

    if seen is not None:
        normalised = " ".join(query.text.split())
        if normalised in seen:
            findings.append(
                _finding(
                    "LQA009",
                    entry.name,
                    f"same query text as {seen[normalised]!r}",
                )
            )
        else:
            seen[normalised] = entry.name

    return findings


def load_entries(payload: Sequence[dict]) -> list[Entry]:
    if not payload:
        raise ValueError("the catalogue has no queries")
    entries = [Entry.from_dict(item) for item in payload]
    names = [entry.name for entry in entries]
    duplicates = {name for name in names if names.count(name) > 1}
    if duplicates:
        raise ValueError("duplicate query names: " + ", ".join(sorted(duplicates)))
    return entries


def lint(
    entries: Iterable[Entry],
    ingest: Ingest,
    budget_gb: float = 250.0,
) -> LintReport:
    """Lint a whole catalogue and estimate the scan for every entry."""

    if budget_gb <= 0:
        raise ValueError("the budget must be greater than zero")
    entries = list(entries)
    if not entries:
        raise ValueError("there are no queries to lint")
    findings: list[Finding] = []
    estimates: dict[str, float | None] = {}
    seen: dict[str, str] = {}
    for entry in entries:
        window = parse_window(entry.time_range)
        estimates[entry.name] = estimate_scan_gb(entry.query, window, ingest)
        findings.extend(lint_entry(entry, ingest, budget_gb, seen=seen))
    findings.sort(key=lambda finding: (-_RANK[finding.severity], finding.query, finding.code))
    return LintReport(
        entries=len(entries),
        budget_gb=budget_gb,
        findings=tuple(findings),
        estimates=estimates,
    )
