"""The registry (`sources.toml`): what the compiler is told of flag tables
that no table states in a form the parser reads, each entry citing its text
and the edition it was read in. Closed: a mark column it does not name, or a
mark it does not list, leaves its rows undecided."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from types import MappingProxyType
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
    """The prints tables of `document` state flags for: every print of the
    document, at the uses their columns mark (`clauses` None: tables apart
    from their commands' clause); or the prints of the interface clauses
    `clauses`, at every occurrence, as a table sitting in each (the text
    `cites` names giving one interface the information elements of
    another's tables)."""

    document: str
    tables: frozenset[str]
    source: str
    edition: str = ""
    clauses: frozenset[str] | None = None
    cites: str | None = None

    @property
    def name(self) -> str:
        if self.clauses is None:
            return f"tables {self.document}"
        return f"tables {self.document} {', '.join(sorted(self.tables))}"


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
    `origin`. `cites` is the clause `source` quotes, which a finding resting
    on the entry cites."""

    name: str
    kind: Literal["override", "default", "adoption"]
    document: str
    edition: str
    # An interface clause; None: every print of the document.
    clause: str | None
    cites: str
    # ("defined_in", document, section) or ("tabled_in", document, None).
    identities: tuple[str, str, str | None]
    # An adoption's; an override or a default holds at the positions of the
    # rows it is read over.
    position: Literal["any", "uses"] | None
    cells: tuple[tuple[Bit, Cell], ...]
    origin: str | None
    source: str
    # A default's: the tables of other documents, (document, table), whose
    # statements are the "otherwise stated" it yields to where it reaches a
    # print the document's tables do not cover, besides those of its own
    # clause (TS 29.215's S9 re-uses Gx's AVPs "as specified in clauses 5.4.0
    # and 5a.4.0 of 3GPP TS 29.212": tables 5.4.0.1 and 5a.4.0.1).
    otherwise: frozenset[tuple[str, str]] = frozenset()
    # Per grouped AVP the clause's interface re-uses, by name, the members
    # the text names applicable there (TS 29.215 table A.7.4.1.1's "Only
    # QoS-Rule-Definition, ... are applicable"). The interface re-uses no
    # other member: no entry reaches one by naming, and where a cell of one
    # would rest on the group's document's default, which speaks of that
    # document's interface, or on the AVP's definition alone, it is
    # undecided.
    members: tuple[tuple[str, frozenset[str]], ...] = ()


@dataclass(frozen=True)
class Precedence:
    """A document's statement that the flag cells its re-used rows of
    `tables` state for `bits` govern those of the specifications the rows
    reference (TS 29.272 table 7.3.1/2 NOTE 1: "The M-bit settings for
    re-used AVPs override those of the defining specifications that are
    referenced"). Inside a grouped AVP another document defines, where such
    a row states the bit and the group's document states it as the
    referenced specification does, the row decides; read alone the two
    would differ and leave the bit undecided. `cites` is the clause
    `source` quotes."""

    name: str
    document: str
    edition: str
    tables: frozenset[str]
    bits: frozenset[Bit]
    cites: str
    source: str


@dataclass(frozen=True)
class Values:
    """The values of the Enumerated AVP `avp` that `document` defines, as
    the texts state them (BUILD-D ruling 4): the definition's own, plus those
    the documents `extended_by` add to it, which a reading of the definition
    lacks; `open` where the text leaves the enumeration open (new values
    assigned in a registry), so a value none of them lists is no finding.
    `cites` is the clause stating so. An RFC has one edition: `edition` is
    None for it."""

    name: str
    document: str
    edition: str | None
    avp: str
    extended_by: tuple[str, ...]
    open: bool
    cites: str
    source: str


@dataclass(frozen=True)
class Registry:
    """The registry, read-only: the cached one is shared."""

    columns: Mapping[tuple[str, str], Column]
    # (document, table) -> the entry naming the prints the table covers.
    tables: Mapping[tuple[str, str], Tables]
    reference_points: Mapping[tuple[str, str], ReferencePoints]
    prose: tuple[Prose, ...]
    # (document, table, row name) -> the entry stating its cells.
    rows: Mapping[tuple[str, str, str], Row] = field(
        default_factory=lambda: MappingProxyType({})
    )
    values: tuple[Values, ...] = ()
    # (document, table) -> the entry saying its re-used rows' cells govern.
    precedence: Mapping[tuple[str, str], Precedence] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def entries(
        self,
    ) -> list[Column | Tables | ReferencePoints | Row | Prose | Values | Precedence]:
        return [
            *self.columns.values(),
            *dict.fromkeys(self.tables.values()),
            *self.reference_points.values(),
            *dict.fromkeys(self.rows.values()),
            *self.prose,
            *self.values,
            *dict.fromkeys(self.precedence.values()),
        ]


def _text(entry: dict, key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise RegistryError(f"{entry!r}: {key} must be a non-empty string")
    return value


def _texts(entry: dict, key: str) -> tuple[str, ...]:
    """A list of non-empty strings, at least one."""
    value = entry.get(key)
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(each, str) and each for each in value)
    ):
        raise RegistryError(f"{entry!r}: {key} lists non-empty strings")
    return tuple(value)


def _keys(entry: object, section: str, allowed: frozenset[str]) -> dict:
    """`entry`, a table holding no key but those its section reads (a typo
    would silently widen what an entry holds)."""
    if not isinstance(entry, dict):
        raise RegistryError(f"[[{section}]] entry {entry!r} is no table")
    unknown = set(entry) - allowed
    if unknown:
        raise RegistryError(f"{entry!r}: [[{section}]] reads no {sorted(unknown)}")
    return entry


def _cited(entry: dict) -> str:
    return _text(entry, "source")


def _cells(entry: dict) -> tuple[tuple[Bit, Cell], ...]:
    found = entry.get("cells", {})
    if not isinstance(found, dict):
        raise RegistryError(f"{entry!r}: cells maps bits to cells")
    try:
        return tuple((Bit(bit), Cell(cell)) for bit, cell in found.items())
    except ValueError as error:
        raise RegistryError(f"{entry!r}: {error}") from None


def _command(entry: dict) -> tuple[int, bool] | None:
    found = entry.get("command")
    if found is None:
        return None
    if (
        not isinstance(found, list)
        or len(found) != 2
        or type(found[0]) is not int
        or type(found[1]) is not bool
    ):
        raise RegistryError(f"{entry!r}: command is [code, request]")
    return found[0], found[1]


def _identities(entry: dict) -> tuple[str, str, str | None]:
    found = entry.get("identities", {})
    if not isinstance(found, dict) or not all(
        isinstance(each, str) and each for each in found.values()
    ):
        raise RegistryError(f"{entry!r}: identities names no class the compiler reads")
    if set(found) == {"defined_in", "section"}:
        return ("defined_in", found["defined_in"], found["section"])
    if set(found) == {"tabled_in"}:
        return ("tabled_in", found["tabled_in"], None)
    raise RegistryError(f"{entry!r}: identities names no class the compiler reads")


_COLUMN = frozenset(
    {"document", "edition", "column", "meaning", "marks", "command", "below", "source"}
)
_TABLES = frozenset({"document", "edition", "tables", "prints", "source"})
_TABLES_CLAUSES = _TABLES | {"clauses", "cites"}
_POINTS = frozenset({"document", "edition", "clause", "points", "source"})
_ROW = frozenset(
    {"name", "document", "edition", "table", "names", "cells", "complete", "source"}
)
_PROSE = frozenset(
    {
        "name",
        "kind",
        "document",
        "edition",
        "clause",
        "cites",
        "identities",
        "position",
        "cells",
        "origin",
        "otherwise",
        "members",
        "source",
    }
)
_VALUES = frozenset(
    {"name", "document", "edition", "avp", "extended_by", "open", "cites", "source"}
)
_PRECEDENCE = frozenset(
    {"name", "document", "edition", "tables", "bits", "cites", "source"}
)


def parse(text: str) -> Registry:
    """The registry `text` states; `RegistryError` for anything else."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise RegistryError(f"not TOML: {error}") from None
    unknown = set(data) - {
        "column",
        "tables",
        "reference_points",
        "row",
        "prose",
        "values",
        "precedence",
    }
    if unknown:
        raise RegistryError(f"unknown sections {sorted(unknown)}")
    for section, entries in data.items():
        if not isinstance(entries, list):
            raise RegistryError(f"{section} is an array of tables, [[{section}]]")
    columns: dict[tuple[str, str], Column] = {}
    for entry in data.get("column", []):
        entry = _keys(entry, "column", _COLUMN)
        meaning = _text(entry, "meaning")
        if meaning not in ("uses", "below", "reference-points", "none"):
            raise RegistryError(f"{entry!r}: meaning {meaning!r}")
        below = entry.get("below")
        if below is not None and (not isinstance(below, str) or not below):
            raise RegistryError(f"{entry!r}: below names an AVP")
        column = Column(
            _text(entry, "document"),
            _text(entry, "column"),
            meaning,
            _command(entry),
            below,
            _cited(entry),
            _text(entry, "edition"),
            frozenset(_texts(entry, "marks")) if "marks" in entry else frozenset(),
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
    tables: dict[tuple[str, str], Tables] = {}
    for entry in data.get("tables", []):
        prints = entry.get("prints") if isinstance(entry, dict) else None
        if prints == "clauses":
            entry = _keys(entry, "tables", _TABLES_CLAUSES)
            clauses: frozenset[str] | None = frozenset(_texts(entry, "clauses"))
            cites: str | None = _text(entry, "cites")
        else:
            entry = _keys(entry, "tables", _TABLES)
            if prints != "document":
                raise RegistryError(
                    f"{entry!r}: prints must be 'document' or 'clauses'"
                )
            clauses = cites = None
        each = Tables(
            _text(entry, "document"),
            frozenset(_texts(entry, "tables")),
            _cited(entry),
            _text(entry, "edition"),
            clauses,
            cites,
        )
        for table in sorted(each.tables):
            if (each.document, table) in tables:
                raise RegistryError(f"tables {each.document} {table} twice")
            tables[each.document, table] = each
    points: dict[tuple[str, str], ReferencePoints] = {}
    for entry in data.get("reference_points", []):
        entry = _keys(entry, "reference_points", _POINTS)
        found = ReferencePoints(
            _text(entry, "document"),
            _text(entry, "clause"),
            frozenset(_texts(entry, "points")),
            _cited(entry),
            _text(entry, "edition"),
        )
        if (found.document, found.clause) in points:
            raise RegistryError(
                f"reference points {found.document} {found.clause} twice"
            )
        points[found.document, found.clause] = found
    rows: dict[tuple[str, str, str], Row] = {}
    for entry in data.get("row", []):
        entry = _keys(entry, "row", _ROW)
        complete = entry.get("complete")
        if not isinstance(complete, bool):
            raise RegistryError(f"{entry!r}: complete is true or false")
        row = Row(
            _text(entry, "name"),
            _text(entry, "document"),
            _text(entry, "edition"),
            _text(entry, "table"),
            _texts(entry, "names"),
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
        entry = _keys(entry, "prose", _PROSE)
        kind = _text(entry, "kind")
        if kind not in ("override", "default", "adoption"):
            raise RegistryError(f"{entry!r}: kind {kind!r}")
        # An override or a default holds where the document's own rows do,
        # at their positions (REVIEW-B S3); an adoption is a row of its own.
        position = None
        if kind == "adoption":
            position = _text(entry, "position")
            if position not in ("any", "uses"):
                raise RegistryError(f"{entry!r}: position {position!r}")
        elif "position" in entry:
            raise RegistryError(
                f"{entry!r}: an {kind} holds at the positions of the rows it is"
                " read over, and names none"
            )
        clause = entry.get("clause")
        if clause is not None and (not isinstance(clause, str) or not clause):
            raise RegistryError(f"{entry!r}: clause names an interface clause")
        cells = _cells(entry)
        origin = entry.get("origin")
        if origin is not None and (not isinstance(origin, str) or not origin):
            raise RegistryError(f"{entry!r}: origin names a document")
        if (kind != "adoption") != bool(cells) or (kind == "adoption") != bool(origin):
            raise RegistryError(
                f"{entry!r}: an override or default states cells, an adoption an origin"
            )
        named = _texts(entry, "otherwise") if "otherwise" in entry else ()
        if any(len(each.split()) != 2 for each in named):
            raise RegistryError(
                f"{entry!r}: otherwise names tables, each its document and label"
                ' ("TS29.212 5.4.0.1")'
            )
        otherwise = frozenset(
            (document, table) for document, table in (each.split() for each in named)
        )
        if otherwise and kind != "default":
            raise RegistryError(f"{entry!r}: only a default yields to otherwise")
        members = entry.get("members", {})
        if not isinstance(members, dict) or any(
            not isinstance(each, list)
            or not each
            or not all(isinstance(name, str) and name for name in each)
            for each in members.values()
        ):
            raise RegistryError(
                f"{entry!r}: members names, per grouped AVP, the members applicable"
            )
        if members and clause is None:
            raise RegistryError(
                f"{entry!r}: members are an interface's, and name its clause"
            )
        prose.append(
            Prose(
                _text(entry, "name"),
                kind,
                _text(entry, "document"),
                _text(entry, "edition"),
                clause,
                _text(entry, "cites"),
                _identities(entry),
                position,
                cells,
                origin,
                _cited(entry),
                otherwise,
                tuple(
                    (group, frozenset(names))
                    for group, names in sorted(members.items())
                ),
            )
        )
    values = []
    for entry in data.get("values", []):
        entry = _keys(entry, "values", _VALUES)
        is_open = entry.get("open")
        if not isinstance(is_open, bool):
            raise RegistryError(f"{entry!r}: open is true or false")
        edition = entry.get("edition")
        if edition is not None and (not isinstance(edition, str) or not edition):
            raise RegistryError(f"{entry!r}: edition names an edition")
        extended_by = _texts(entry, "extended_by") if "extended_by" in entry else ()
        values.append(
            Values(
                _text(entry, "name"),
                _text(entry, "document"),
                edition,
                _text(entry, "avp"),
                extended_by,
                is_open,
                _text(entry, "cites"),
                _cited(entry),
            )
        )
    precedence: dict[tuple[str, str], Precedence] = {}
    for entry in data.get("precedence", []):
        entry = _keys(entry, "precedence", _PRECEDENCE)
        try:
            bits = frozenset(Bit(each) for each in _texts(entry, "bits"))
        except ValueError as error:
            raise RegistryError(f"{entry!r}: {error}") from None
        found_precedence = Precedence(
            _text(entry, "name"),
            _text(entry, "document"),
            _text(entry, "edition"),
            frozenset(_texts(entry, "tables")),
            bits,
            _text(entry, "cites"),
            _cited(entry),
        )
        for table in sorted(found_precedence.tables):
            key = (found_precedence.document, table)
            if key in precedence:
                raise RegistryError(f"precedence {key} twice")
            precedence[key] = found_precedence
    names = (
        [each.name for each in prose]
        + [each.name for each in dict.fromkeys(rows.values())]
        + [each.name for each in values]
        + [each.name for each in dict.fromkeys(precedence.values())]
    )
    if len(names) != len(set(names)):
        raise RegistryError("a prose, row, values or precedence entry's name twice")
    return Registry(
        MappingProxyType(columns),
        MappingProxyType(tables),
        MappingProxyType(points),
        tuple(prose),
        MappingProxyType(rows),
        tuple(values),
        MappingProxyType(precedence),
    )


@cache
def registry() -> Registry:
    """The shipped registry."""
    return parse(SOURCES.read_text("utf-8"))
