"""Parse the parts of a Log Analytics query that a linter can judge.

A Log Analytics query is a filter expression followed by pipe commands, for
example::

    'Log Source' = 'OCI VCN Flow Logs' and 'Action' = 'REJECT'
      | stats count() as hits by 'Destination IP'
      | sort -hits
      | head 20

The parser keeps the filter text, splits the commands on top-level pipes, and
refuses anything a reader could not be sure about: an unclosed quote, an
unclosed parenthesis, a leading pipe or an empty command.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["Command", "Query", "QueryError", "parse"]


class QueryError(ValueError):
    """Raised when a query cannot be split into a filter and commands."""

    def __init__(self, message: str, position: int = 0) -> None:
        super().__init__(f"{message} (at character {position})")
        self.position = position
        self.reason = message


@dataclass(frozen=True)
class Command:
    """One pipe command, with its name separated from its body."""

    name: str
    body: str
    position: int


@dataclass(frozen=True)
class Query:
    text: str
    filter_text: str
    commands: tuple[Command, ...]

    @property
    def is_select_all(self) -> bool:
        return self.filter_text.strip() in ("", "*")

    def command_names(self) -> tuple[str, ...]:
        return tuple(command.name for command in self.commands)

    def command(self, name: str) -> Command | None:
        wanted = name.lower()
        for command in self.commands:
            if command.name == wanted:
                return command
        return None

    def fields(self) -> frozenset[str]:
        """Field names used on the left of a comparison, unquoted."""

        names: set[str] = set()
        for match in _COMPARISON.finditer(self.text):
            raw = match.group(1)
            names.add(raw[1:-1] if raw.startswith("'") else raw)
        return frozenset(names)

    def log_sources(self) -> tuple[str, ...]:
        """Every log source named in an equality on the Log Source field."""

        return tuple(match.group(1) for match in _LOG_SOURCE.finditer(self.text))


_COMPARISON = re.compile(
    r"('(?:[^']+)'|[A-Za-z_][A-Za-z0-9_.]*)\s*(?:=|!=|>=|<=|>|<|~|\bin\b)",
    re.IGNORECASE,
)
_LOG_SOURCE = re.compile(r"'Log Source'\s*=\s*'([^']+)'", re.IGNORECASE)


def _segments(text: str) -> list[tuple[int, str]]:
    """Split on pipes that sit outside quotes and parentheses."""

    parts: list[tuple[int, str]] = []
    buffer: list[str] = []
    start = 0
    in_quotes = False
    depth = 0
    quote_start = 0
    for position, character in enumerate(text):
        if character == "'":
            in_quotes = not in_quotes
            if in_quotes:
                quote_start = position
            buffer.append(character)
            continue
        if in_quotes:
            buffer.append(character)
            continue
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth < 0:
                raise QueryError("a closing parenthesis has no opening one", position)
        if character == "|" and depth == 0:
            parts.append((start, "".join(buffer)))
            buffer = []
            start = position + 1
            continue
        buffer.append(character)
    if in_quotes:
        raise QueryError("a single quote is never closed", quote_start)
    if depth != 0:
        raise QueryError("a parenthesis is never closed", len(text) - 1)
    parts.append((start, "".join(buffer)))
    return parts


def parse(text: str) -> Query:
    """Turn query text into a :class:`Query`, or raise :class:`QueryError`."""

    if not isinstance(text, str) or not text.strip():
        raise QueryError("the query is empty", 0)
    parts = _segments(text)
    filter_offset, filter_text = parts[0]
    if not filter_text.strip():
        raise QueryError("the query starts with a pipe", filter_offset)
    commands: list[Command] = []
    for offset, segment in parts[1:]:
        body = segment.strip()
        if not body:
            raise QueryError("a pipe is followed by nothing", offset)
        pieces = body.split(None, 1)
        name = pieces[0].lower()
        rest = pieces[1].strip() if len(pieces) > 1 else ""
        commands.append(Command(name=name, body=rest, position=len(commands)))
    return Query(text=text.strip(), filter_text=filter_text.strip(), commands=tuple(commands))
