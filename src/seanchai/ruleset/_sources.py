"""The registry (`sources.toml`): what the compiler is told of flag tables
that no table states in a form the parser reads, each entry citing its text.
Closed: a mark column it does not name leaves its rows undecided."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Literal

from ..errors import SeanchaiError
from ._ir import Bit, Cell

SOURCES = Path(__file__).with_name("sources.toml")


class RegistryError(SeanchaiError, ValueError):
    """`sources.toml` says something the compiler cannot read."""


@dataclass(frozen=True)
class Column:
    document: str
    column: str
    meaning: Literal["uses", "below", "reference-points", "none"]
    # (code, request); None: any command.
    command: tuple[int, bool] | None
    below: str | None
    source: str

    @property
    def name(self) -> str:
        return f"column {self.document} {self.column}"


@dataclass(frozen=True)
class Tables:
    document: str
    tables: frozenset[str]
    source: str

    @property
    def name(self) -> str:
        return f"tables {self.document}"


@dataclass(frozen=True)
class ReferencePoints:
    document: str
    clause: str
    points: frozenset[str]
    source: str

    @property
    def name(self) -> str:
        return f"reference points {self.document} {self.clause}"


@dataclass(frozen=True)
class Prose:
    name: str
    kind: Literal["override", "adoption"]
    document: str
    # An interface clause; None: every print of the document.
    clause: str | None
    # ("defined_in", document, section) or ("tabled_in", document, None).
    identities: tuple[str, str, str | None]
    position: Literal["any", "uses"]
    cells: tuple[tuple[Bit, Cell], ...]
    origin: str | None
    source: str


@dataclass(frozen=True)
class Registry:
    columns: dict[tuple[str, str], Column]
    tables: dict[str, Tables]
    reference_points: dict[tuple[str, str], ReferencePoints]
    prose: tuple[Prose, ...]


def _text(entry: dict, key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise RegistryError(f"{entry!r}: {key} must be a non-empty string")
    return value


def _cited(entry: dict) -> str:
    return _text(entry, "source")


def _command(entry: dict) -> tuple[int, bool] | None:
    found = entry.get("command")
    if found is None:
        return None
    code, request = found
    if not isinstance(code, int) or not isinstance(request, bool):
        raise RegistryError(f"{entry!r}: command is [code, request]")
    return code, request


def _identities(entry: dict) -> tuple[str, str, str | None]:
    found = entry.get("identities", {})
    if set(found) == {"defined_in", "section"}:
        return ("defined_in", found["defined_in"], found["section"])
    if set(found) == {"tabled_in"}:
        return ("tabled_in", found["tabled_in"], None)
    raise RegistryError(f"{entry!r}: identities names no class the compiler reads")


def parse(text: str) -> Registry:
    """The registry `text` states."""
    data = tomllib.loads(text)
    unknown = set(data) - {"column", "tables", "reference_points", "prose"}
    if unknown:
        raise RegistryError(f"unknown sections {sorted(unknown)}")
    columns: dict[tuple[str, str], Column] = {}
    for entry in data.get("column", []):
        meaning = _text(entry, "meaning")
        if meaning not in ("uses", "below", "reference-points", "none"):
            raise RegistryError(f"{entry!r}: meaning {meaning!r}")
        column = Column(
            _text(entry, "document"),
            _text(entry, "column"),
            meaning,
            _command(entry),
            entry.get("below"),
            _cited(entry),
        )
        if meaning == "uses" and column.command is None:
            raise RegistryError(f"{entry!r}: a uses column names its command")
        if (meaning == "below") != (column.below is not None):
            raise RegistryError(f"{entry!r}: below names an AVP for a below column")
        key = (column.document, column.column)
        if key in columns:
            raise RegistryError(f"column {key} twice")
        columns[key] = column
    tables = {}
    for entry in data.get("tables", []):
        if entry.get("prints") != "document":
            raise RegistryError(f"{entry!r}: prints must be 'document'")
        each = Tables(
            _text(entry, "document"), frozenset(entry["tables"]), _cited(entry)
        )
        tables[each.document] = each
    points = {}
    for entry in data.get("reference_points", []):
        each = ReferencePoints(
            _text(entry, "document"),
            _text(entry, "clause"),
            frozenset(entry["points"]),
            _cited(entry),
        )
        points[each.document, each.clause] = each
    prose = []
    for entry in data.get("prose", []):
        kind = _text(entry, "kind")
        if kind not in ("override", "adoption"):
            raise RegistryError(f"{entry!r}: kind {kind!r}")
        position = _text(entry, "position")
        if position not in ("any", "uses"):
            raise RegistryError(f"{entry!r}: position {position!r}")
        cells = tuple(
            (Bit(bit), Cell(cell)) for bit, cell in entry.get("cells", {}).items()
        )
        origin = entry.get("origin")
        if (kind == "override") != bool(cells) or (kind == "adoption") != bool(origin):
            raise RegistryError(
                f"{entry!r}: an override states cells, an adoption an origin"
            )
        prose.append(
            Prose(
                _text(entry, "name"),
                kind,
                _text(entry, "document"),
                entry.get("clause"),
                _identities(entry),
                position,
                cells,
                origin,
                _cited(entry),
            )
        )
    return Registry(columns, tables, points, tuple(prose))


@cache
def registry() -> Registry:
    """The shipped registry."""
    return parse(SOURCES.read_text("utf-8"))
