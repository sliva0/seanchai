"""The registry (`sources.toml`): what the compiler is told of flag tables
that no table states in a form the parser reads, each entry citing its text
and the edition it was read in. Closed: a mark column it does not name, or a
mark it does not list, leaves its rows undecided."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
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
    edition: str = ""
    # For a `uses` or `below` column: the marks that say the AVP is used; a
    # cell with another is undecided.
    marks: frozenset[str] = frozenset()

    @property
    def name(self) -> str:
        return f"column {self.document} {self.column}"


@dataclass(frozen=True)
class Tables:
    document: str
    tables: frozenset[str]
    source: str
    edition: str = ""

    @property
    def name(self) -> str:
        return f"tables {self.document}"


@dataclass(frozen=True)
class ReferencePoints:
    document: str
    clause: str
    points: frozenset[str]
    source: str
    edition: str = ""

    @property
    def name(self) -> str:
        return f"reference points {self.document} {self.clause}"


@dataclass(frozen=True)
class Row:
    """Flag cells a table prints of its rows that the corpus file does not
    hold as cells: an ETSI table of imported AVPs' own columns ("in the
    context of the present document"), a 3GPP re-used table's description
    ("This AVP shall have the 'M' bit cleared"). `complete`: the cells are
    the row's whole flag statement, a bit they do not name silent; else a
    bit they do not name keeps the row's own stance."""

    name: str
    document: str
    edition: str
    table: str
    names: tuple[str, ...]
    cells: tuple[tuple[Bit, Cell], ...]
    complete: bool
    source: str


@dataclass(frozen=True)
class Prose:
    """A flag statement of prose. `override` wins over the rows of the
    document that re-use the identities, where they hold; `default` ("unless
    otherwise stated") stands in for those rows' delegations, a cell the
    document states winning over it; `adoption` is a row, at `position` in
    the prints of `clause`, where the document prints none, delegating to
    `origin`."""

    name: str
    kind: Literal["override", "default", "adoption"]
    document: str
    edition: str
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
    # (document, table, row name) -> the entry stating its cells.
    rows: dict[tuple[str, str, str], Row] = field(default_factory=dict)

    def entries(self) -> list[Column | Tables | ReferencePoints | Row | Prose]:
        return [
            *self.columns.values(),
            *self.tables.values(),
            *self.reference_points.values(),
            *dict.fromkeys(self.rows.values()),
            *self.prose,
        ]


def _text(entry: dict, key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise RegistryError(f"{entry!r}: {key} must be a non-empty string")
    return value


def _cited(entry: dict) -> str:
    return _text(entry, "source")


def _cells(entry: dict) -> tuple[tuple[Bit, Cell], ...]:
    try:
        return tuple(
            (Bit(bit), Cell(cell)) for bit, cell in entry.get("cells", {}).items()
        )
    except ValueError as error:
        raise RegistryError(f"{entry!r}: {error}") from None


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
    unknown = set(data) - {"column", "tables", "reference_points", "row", "prose"}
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
            _text(entry, "edition"),
            frozenset(entry.get("marks", ())),
        )
        if meaning == "uses" and column.command is None:
            raise RegistryError(f"{entry!r}: a uses column names its command")
        if (meaning == "below") != (column.below is not None):
            raise RegistryError(f"{entry!r}: below names an AVP for a below column")
        if (meaning in ("uses", "below")) != bool(column.marks):
            raise RegistryError(
                f"{entry!r}: a uses or below column lists the marks of a use"
            )
        key = (column.document, column.column)
        if key in columns:
            raise RegistryError(f"column {key} twice")
        columns[key] = column
    tables = {}
    for entry in data.get("tables", []):
        if entry.get("prints") != "document":
            raise RegistryError(f"{entry!r}: prints must be 'document'")
        each = Tables(
            _text(entry, "document"),
            frozenset(entry["tables"]),
            _cited(entry),
            _text(entry, "edition"),
        )
        tables[each.document] = each
    points = {}
    for entry in data.get("reference_points", []):
        each = ReferencePoints(
            _text(entry, "document"),
            _text(entry, "clause"),
            frozenset(entry["points"]),
            _cited(entry),
            _text(entry, "edition"),
        )
        points[each.document, each.clause] = each
    rows: dict[tuple[str, str, str], Row] = {}
    for entry in data.get("row", []):
        names = entry.get("names")
        if not isinstance(names, list) or not names:
            raise RegistryError(f"{entry!r}: names lists the rows")
        complete = entry.get("complete")
        if not isinstance(complete, bool):
            raise RegistryError(f"{entry!r}: complete is true or false")
        row = Row(
            _text(entry, "name"),
            _text(entry, "document"),
            _text(entry, "edition"),
            _text(entry, "table"),
            tuple(names),
            _cells(entry),
            complete,
            _cited(entry),
        )
        if not row.cells and not row.complete:
            raise RegistryError(f"{entry!r}: a row states cells or is complete")
        for name in row.names:
            key = (row.document, row.table, name)
            if key in rows:
                raise RegistryError(f"row {key} twice")
            rows[key] = row
    prose = []
    for entry in data.get("prose", []):
        kind = _text(entry, "kind")
        if kind not in ("override", "default", "adoption"):
            raise RegistryError(f"{entry!r}: kind {kind!r}")
        position = _text(entry, "position")
        if position not in ("any", "uses"):
            raise RegistryError(f"{entry!r}: position {position!r}")
        cells = _cells(entry)
        origin = entry.get("origin")
        if (kind != "adoption") != bool(cells) or (kind == "adoption") != bool(origin):
            raise RegistryError(
                f"{entry!r}: an override or default states cells, an adoption an origin"
            )
        prose.append(
            Prose(
                _text(entry, "name"),
                kind,
                _text(entry, "document"),
                _text(entry, "edition"),
                entry.get("clause"),
                _identities(entry),
                position,
                cells,
                origin,
                _cited(entry),
            )
        )
    names = [each.name for each in prose] + [
        each.name for each in dict.fromkeys(rows.values())
    ]
    if len(names) != len(set(names)):
        raise RegistryError("a prose or row entry's name twice")
    return Registry(columns, tables, points, tuple(prose), rows)


@cache
def registry() -> Registry:
    """The shipped registry."""
    return parse(SOURCES.read_text("utf-8"))
