"""Flag cells as evidence per bit and per position (APPLICABILITY-2 2.3).

Rows are read from the AST with their provenance: which table, which
section, which edition, what each says of each bit (`Stance`), and where
in which prints it holds (`Scope`), the registry (`_sources`) telling what
mark columns mean. A bit of an occurrence is held to a cell only where a
row of its print's document, or a row such a row hands the bit to, holds at
the occurrence's position; a permission for P needs a row covering the
command anywhere in it."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Literal

from .. import corpus, model
from ..dad import ast
from . import _sources
from ._ir import (
    ANY,
    NOTHING_M,
    NOTHING_P,
    USES,
    Bit,
    Cell,
    FlagEntry,
    FlagFact,
    FlagRow,
    Identity,
    Position,
    Requirement,
    RowRef,
    Scope,
    Stance,
    Undecided,
)

_CELLS = {
    "must": Cell.MUST,
    "may": Cell.MAY,
    "should_not": Cell.SHOULD_NOT,
    "must_not": Cell.MUST_NOT,
}
_FLAG_COLUMNS = {
    ast.AvpColumn.MUST,
    ast.AvpColumn.MAY,
    ast.AvpColumn.SHOULD_NOT,
    ast.AvpColumn.MUST_NOT,
}
_BITS = {Bit.M: ast.AvpFlag.MANDATORY, Bit.P: ast.AvpFlag.PROTECTED}
# A correction's insertion, as it stands after a row of a `.dad` file.
_INSERTED = re.compile(r";; inserted:")


@dataclass(frozen=True)
class PrintPlace:
    """What flag resolution needs of a print."""

    id: int
    document: str
    section: str
    code: int
    request: bool
    # Every listed identity, with the positions its listed paths give it:
    # `uses`, or `below j` for each registry anchor j on the path.
    listed: Mapping[Identity, frozenset[Position]]


def contains(case: Position, occurrence: Position) -> bool:
    """Whether a row's case covers an occurrence at `occurrence`: `any`
    covers every occurrence, `uses` every listed one, `below j` the listed
    ones below j."""
    if case.kind == "any":
        return True
    if case.kind == "uses":
        return occurrence.kind in ("uses", "below")
    return occurrence == case


def editorial_rows(entry: corpus.Entry) -> frozenset[tuple[str, str | None, str]]:
    """The re-used rows a correction inserted in `entry`'s file, by
    (section, table, name): an `;; inserted:` comment on the row's line.
    The AST keeps no comments, so the file's lines are read."""
    found = set()
    kind = section = table = None
    for line in entry.path.read_text("utf-8").splitlines():
        if line.startswith("; Type:"):
            kind = line.removeprefix("; Type:").split(";;")[0].strip()
            section = table = None
        elif line.startswith("; Section:"):
            section = line.removeprefix("; Section:").split(";;")[0].strip()
        elif line.startswith("; Table:"):
            table = line.removeprefix("; Table:").split(";;")[0].strip()
        elif (
            kind == "Reused AVPs"
            and line
            and not line.startswith(";")
            and _INSERTED.search(line)
            and section is not None
        ):
            found.add((section, table, line.split()[0]))
    return frozenset(found)


@dataclass
class _Table:
    """One flag-bearing table of one document copy."""

    document: str
    version: str | None
    section: ast.AvpTable | ast.ReusedAvps
    marks: tuple[str, ...]
    # For a re-used table printing no mark column that is the other half of
    # an AVP table with them (TS 32.299 table 7.2.0.1, whose rows' "refer"
    # cells the file holds as re-used rows): that table's marks, by name.
    twin: dict[str, ast.Marks] | None = None

    def marks_of(self, row: ast.AvpTableRow | ast.ReusedAvpRow) -> ast.Marks:
        if self.twin is not None:
            return self.twin.get(row.name, {})
        return row.marks

    @property
    def label(self) -> str | None:
        return self.section.table

    @property
    def clause(self) -> str:
        return self.section.source.section

    @property
    def states_flags(self) -> bool:
        if isinstance(self.section, ast.AvpTable):
            return bool(_FLAG_COLUMNS & set(self.section.columns))
        return True


def _tables(entry: corpus.Entry, reference: str | None = None) -> list[_Table]:
    found = [
        _Table(
            reference or entry.reference,
            entry.spec.version,
            section,
            tuple(
                marked
                for column in section.columns
                if (marked := ast.mark_column(column)) is not None
            ),
        )
        for section in entry.spec.sections
        if isinstance(section, ast.AvpTable | ast.ReusedAvps)
    ]
    marked = {
        (each.clause, each.label): each
        for each in found
        if isinstance(each.section, ast.AvpTable) and each.marks
    }
    for each in found:
        twin = marked.get((each.clause, each.label))
        if isinstance(each.section, ast.ReusedAvps) and not each.marks and twin:
            each.marks = twin.marks
            each.twin = {row.name: row.marks for row in twin.section.rows}
    return found


def _avp_stance(
    row: ast.AvpTableRow, table: _Table, reuses: bool
) -> tuple[dict[Bit, Stance], dict[Bit, Cell]]:
    stance: dict[Bit, Stance] = {}
    cells: dict[Bit, Cell] = {}
    if not table.states_flags:
        return dict.fromkeys(Bit, Stance.NONE), cells
    rules = row.flag_rules
    stated = rules.must | rules.may | rules.should_not | rules.must_not
    for bit, flag in _BITS.items():
        for name, cell in _CELLS.items():
            if flag in getattr(rules, name):
                stance[bit], cells[bit] = Stance.STATED, cell
        if bit in stance:
            continue
        # A row setting no flag cell hands every bit to the AVP's origin
        # where its document re-uses it ("refer [n]"); else it says nothing.
        if not stated and reuses:
            stance[bit] = Stance.DELEGATED
        else:
            stance[bit] = Stance.SILENT
    return stance, cells


def _reused_stance(
    row: ast.ReusedAvpRow, table: _Table
) -> tuple[dict[Bit, Stance], dict[Bit, Cell]]:
    cells: dict[Bit, Cell] = {}
    stance = {Bit.M: Stance.DELEGATED, Bit.P: Stance.DELEGATED}
    if row.m_bit is ast.MBitOverride.MUST:
        stance[Bit.M], cells[Bit.M] = Stance.STATED, Cell.MUST
    elif row.m_bit is ast.MBitOverride.MUST_NOT:
        stance[Bit.M], cells[Bit.M] = Stance.STATED, Cell.MUST_NOT
    del table
    return stance, cells


@dataclass
class _Covered:
    """The prints a table covers, or why it can place its rows in none."""

    prints: tuple[PrintPlace, ...]
    undecided: str | None
    via: str | None = None


@dataclass
class Rows:
    """Every flag row the corpus's newest copies print, with its scope in
    the prints given, and the registry entries that placed or stated
    something."""

    by: dict[tuple[str, Identity], list[FlagRow]] = field(
        default_factory=lambda: defaultdict(list)
    )
    used: set[str] = field(default_factory=set)
    # The (document, identity) pairs a reference re-used row names, with its
    # origin: the origin every delegation of the document's rows follows.
    reused_origin: dict[tuple[str, Identity], str] = field(default_factory=dict)
    # The document each (document, identity)'s reading takes the AVP from,
    # where it is another: the reading's `read_through`, else `defined_in`.
    reading_origin: dict[tuple[str, Identity], str] = field(default_factory=dict)

    def all(self) -> Iterator[FlagRow]:
        for found in self.by.values():
            yield from found


class _Reader:
    def __init__(
        self,
        books: corpus.Corpus,
        resolved: model.Model,
        prints: Iterable[PrintPlace],
        registry: _sources.Registry,
    ) -> None:
        self.books = books
        self.model = resolved
        self.registry = registry
        self.prints: dict[str, list[PrintPlace]] = defaultdict(list)
        for each in prints:
            self.prints[each.document].append(each)
        self.rows = Rows()
        self._identities: dict[tuple[str, str], Identity | None] = {}

    def identity(self, document: str, name: str) -> Identity | None:
        key = (document, name)
        if key not in self._identities:
            avp = self.model.resolve(document, name)
            self._identities[key] = None if avp is None else avp.identity
        return self._identities[key]

    def _spelled(self, reference: str) -> str | None:
        try:
            return self.model.canonical(reference)
        except model.ModelError:
            return None

    def newest(self) -> Iterator[tuple[str, corpus.Entry]]:
        """Each document's newest copy, with its reference as the model
        spells it."""
        for entry in self.books:
            try:
                reference = self.model.canonical(entry.reference)
            except model.ModelError:
                continue
            if entry.spec.version == self.model.version(reference):
                yield reference, entry

    def covered(self, table: _Table, tables: list[_Table]) -> _Covered:
        prints = self.prints.get(table.document, [])
        listed = self.registry.tables.get(table.document)
        if listed is not None and table.label in listed.tables:
            self.rows.used.add(listed.name)
            return _Covered(tuple(prints), None, listed.name)
        clause = ast.interface_clause(table.clause)
        here = tuple(
            each for each in prints if ast.interface_clause(each.section) == clause
        )
        if here:
            return _Covered(here, None)
        clauses = {ast.interface_clause(each.section) for each in prints}
        if not any(
            ast.interface_clause(each.clause) in clauses
            for each in tables
            if each.states_flags
        ):
            # No flag table of the document sits with its commands: its
            # tables are the document's, as an RFC's are (RFC 6733 4.5).
            return _Covered(tuple(prints), None)
        return _Covered(tuple(prints), "no print in the table's clause")

    def scope(
        self,
        table: _Table,
        covered: _Covered,
        marks: Mapping[str, tuple[str, ...]],
    ) -> Scope:
        cases: set[tuple[int, Position]] = set()
        undecided: set[tuple[int, Position, str]] = set()
        if covered.undecided is not None:
            for place in covered.prints:
                undecided.add((place.id, ANY, covered.undecided))
            return Scope(frozenset(), frozenset(undecided))
        columns = []
        for column in table.marks:
            meaning = self.registry.columns.get((table.document, column))
            if meaning is None:
                for place in covered.prints:
                    undecided.add((place.id, ANY, f"no meaning for column {column}"))
                continue
            columns.append(meaning)
        uses = [each for each in columns if each.meaning in ("uses", "below")]
        points = [each for each in columns if each.meaning == "reference-points"]
        for each in columns:
            if each.meaning != "none" or each in uses or each in points:
                continue
            self.rows.used.add(each.name)
        for place in covered.prints:
            if uses:
                for column in uses:
                    self.rows.used.add(column.name)
                    if column.command not in (None, (place.code, place.request)):
                        continue
                    position = USES
                    if column.meaning == "below":
                        assert column.below is not None
                        anchor = self.identity(table.document, column.below)
                        if anchor is None:
                            undecided.add(
                                (place.id, USES, f"{column.below} not resolved")
                            )
                            continue
                        position = Position("below", anchor)
                    cell = marks.get(column.column)
                    if cell is None:
                        undecided.add(
                            (place.id, position, f"blank {column.column} cell")
                        )
                    elif cell:
                        cases.add((place.id, position))
            elif points:
                for column in points:
                    self.rows.used.add(column.name)
                    cell = marks.get(column.column)
                    mapped = self.registry.reference_points.get(
                        (table.document, ast.interface_clause(place.section))
                    )
                    if cell is None:
                        undecided.add((place.id, ANY, f"blank {column.column} cell"))
                    elif mapped is None:
                        undecided.add(
                            (place.id, ANY, "no reference points for the print")
                        )
                    else:
                        self.rows.used.add(mapped.name)
                        marked = {each.casefold() for each in cell}
                        on = {each.casefold() for each in mapped.points}
                        if on <= marked:
                            cases.add((place.id, ANY))
                        elif on & marked:
                            undecided.add(
                                (place.id, ANY, "a reference point of several")
                            )
            else:
                cases.add((place.id, ANY))
        return Scope(frozenset(cases), frozenset(undecided))

    def read(self) -> Rows:
        for reference, entry in self.newest():
            tables = _tables(entry, reference)
            if not tables:
                continue
            editorial = editorial_rows(entry)
            for table in tables:
                covered = self.covered(table, tables)
                for index, row in enumerate(table.section.rows):
                    identity = self.identity(reference, row.name)
                    if identity is None:
                        continue
                    ref = RowRef(
                        reference,
                        entry.spec.version,
                        "avp-table"
                        if isinstance(table.section, ast.AvpTable)
                        else "reused",
                        table.label,
                        table.clause,
                        index,
                    )
                    origin: str | None = None
                    kind: Literal["reference", "editorial"] | None = None
                    if isinstance(row, ast.ReusedAvpRow):
                        stance, cells = _reused_stance(row, table)
                        origin = str(row.origin)
                        kind = (
                            "editorial"
                            if (table.clause, table.label, row.name) in editorial
                            else "reference"
                        )
                        if self._spelled(origin) == reference:
                            # A table citing its own document (TS 29.212's
                            # Gxx tables) re-uses nothing: it hands no bit on.
                            origin = None
                            stance = {
                                bit: Stance.NONE if said is Stance.DELEGATED else said
                                for bit, said in stance.items()
                            }
                        elif kind == "reference":
                            self.rows.reused_origin.setdefault(
                                (reference, identity), origin
                            )
                    else:
                        avp = self.model.resolve(reference, row.name)
                        taken = None
                        if avp is not None:
                            taken = next(
                                (
                                    each
                                    for each in (
                                        avp.read_through.partition(" V")[0],
                                        avp.defined_in,
                                    )
                                    if each and each != reference
                                ),
                                None,
                            )
                        if taken is not None:
                            self.rows.reading_origin[reference, identity] = taken
                        stance, cells = _avp_stance(row, table, taken is not None)
                    self.rows.by[reference, identity].append(
                        FlagRow(
                            ref,
                            identity,
                            stance,
                            cells,
                            origin,
                            kind,
                            self.scope(table, covered, table.marks_of(row)),
                        )
                    )
        self.prose()
        return self.rows

    def prose(self) -> None:
        for index, entry in enumerate(self.registry.prose):
            prints = [
                each
                for each in self.prints.get(entry.document, [])
                if entry.clause is None
                or ast.interface_clause(each.section) == entry.clause
            ]
            if not prints:
                continue
            position = ANY if entry.position == "any" else USES
            scope = Scope(frozenset((each.id, position) for each in prints))
            ref = RowRef(
                entry.document,
                self.model.version(entry.document),
                "prose",
                None,
                entry.clause or "",
                index,
            )
            for identity in self.class_of(entry):
                local = self.rows.by.get((entry.document, identity), [])
                if entry.kind == "adoption":
                    # A row where the document prints none.
                    if any(each.ref.kind != "prose" for each in local):
                        continue
                    row = FlagRow(
                        ref,
                        identity,
                        dict.fromkeys(Bit, Stance.DELEGATED),
                        {},
                        entry.origin,
                        "adoption",
                        scope,
                    )
                else:
                    cells = dict(entry.cells)
                    row = FlagRow(
                        ref,
                        identity,
                        {
                            bit: Stance.STATED if bit in cells else Stance.NONE
                            for bit in Bit
                        },
                        cells,
                        None,
                        "override",
                        scope,
                    )
                self.rows.used.add(entry.name)
                self.rows.by[entry.document, identity].append(row)

    def class_of(self, entry: _sources.Prose) -> list[Identity]:
        kind, document, section = entry.identities
        if kind == "defined_in":
            return sorted(
                {
                    avp.identity
                    for avp in self.model.avps(document)
                    if avp.defined_in == document and avp.section == section
                }
            )
        found = set()
        for reference, copy in self.newest():
            if reference != document:
                continue
            for table in _tables(copy, reference):
                if isinstance(table.section, ast.AvpTable):
                    for row in table.section.rows:
                        if (identity := self.identity(document, row.name)) is not None:
                            found.add(identity)
        return sorted(found)


def read_rows(
    books: corpus.Corpus,
    resolved: model.Model,
    prints: Iterable[PrintPlace],
    registry: _sources.Registry | None = None,
) -> Rows:
    """Every flag row of the corpus's newest copies, with its scope in
    `prints`, and the registry's prose entries as rows."""
    return _Reader(books, resolved, prints, registry or _sources.registry()).read()


# What a bit comes to: a cell with the rows it rests on, nothing, or open.
type _Said = tuple[Cell, tuple[RowRef, ...]] | Undecided | None


def _combined(found: list[_Said]) -> _Said:
    cells: list[tuple[Cell, tuple[RowRef, ...]]] = []
    for each in found:
        if isinstance(each, Undecided):
            return each
        if each is not None:
            cells.append(each)
    if not cells:
        return None
    distinct = {cell for cell, _ in cells}
    if len(distinct) > 1:
        return Undecided(
            "rows differ: " + ", ".join(sorted(str(each) for each in distinct))
        )
    via = tuple(dict.fromkeys(ref for _, refs in cells for ref in refs))
    return (distinct.pop(), via)


class Resolver:
    """`fact(print, identity, position, bit)` over the rows read."""

    def __init__(self, rows: Rows, resolved: model.Model) -> None:
        self.rows = rows
        self.model = resolved
        self._origins: dict[tuple[str, Identity], str | Undecided | None] = {}
        # The identities each print has a row of its document for, placed or
        # undecided there.
        self.placed: dict[int, set[Identity]] = defaultdict(set)
        for row in rows.all():
            if row.origin_kind == "editorial":
                continue
            for place, _ in row.scope.cases:
                self.placed[place].add(row.identity)
            for place, _, _ in row.scope.undecided:
                self.placed[place].add(row.identity)

    def local(self, document: str, identity: Identity) -> list[FlagRow]:
        return [
            each
            for each in self.rows.by.get((document, identity), [])
            if each.origin_kind != "editorial"
        ]

    def origin(self, row: FlagRow, document: str) -> str | Undecided | None:
        """The document `row`, of `document`, hands a bit to: its own origin,
        else the one the document's re-used row for the AVP names, else the
        document its reading takes the AVP from. None where the document
        defines the AVP itself."""
        if row.origin is not None:
            return self.canonical(row.origin)
        key = (document, row.identity)
        if key not in self._origins:
            named = self.rows.reused_origin.get(key) or self.rows.reading_origin.get(
                key
            )
            self._origins[key] = None if named is None else self.canonical(named)
        return self._origins[key]

    def canonical(self, reference: str) -> str | Undecided:
        try:
            return self.model.canonical(reference)
        except model.ModelError:
            return Undecided(f"origin {reference} is not in the corpus")

    def said(
        self, row: FlagRow, document: str, bit: Bit, seen: tuple[str, ...]
    ) -> _Said:
        stance = row.stance.get(bit, Stance.NONE)
        if stance is Stance.STATED:
            return (row.cells[bit], (row.ref,))
        if stance is not Stance.DELEGATED:
            return None
        origin = self.origin(row, document)
        if origin is None or isinstance(origin, Undecided):
            return origin
        found = self.follow(origin, row.identity, bit, (*seen, document))
        if isinstance(found, tuple):
            return (found[0], (row.ref, *found[1]))
        return found

    def follow(
        self, document: str, identity: Identity, bit: Bit, seen: tuple[str, ...]
    ) -> _Said:
        """What `document`'s rows say of `bit` of `identity`, whatever
        commands their columns name."""
        if document in seen:
            return Undecided(f"a cycle of origins through {document}")
        return _combined(
            [
                self.said(each, document, bit, seen)
                for each in self.local(document, identity)
                if each.ref.kind != "prose"
            ]
        )

    def requirement(
        self, print_id: int, document: str, identity: Identity, at: Position, bit: Bit
    ) -> Requirement | Undecided | None:
        local = self.local(document, identity)
        holding = [
            each
            for each in local
            if any(
                place == print_id and contains(case, at)
                for place, case in each.scope.cases
            )
        ]
        overrides = [
            self.said(each, document, bit, ())
            for each in holding
            if each.origin_kind == "override" and each.stance.get(bit) is Stance.STATED
        ]
        found = _combined(overrides) if overrides else None
        if found is None:
            for each in local:
                if each.stance.get(bit) not in (Stance.STATED, Stance.DELEGATED):
                    continue
                for place, case, why in each.scope.undecided:
                    if place == print_id and contains(case, at):
                        return Undecided(why)
            found = _combined(
                [
                    self.said(each, document, bit, ())
                    for each in holding
                    if each.origin_kind != "override"
                ]
            )
        if found is None or isinstance(found, Undecided):
            return found
        cell, via = found
        return None if cell is Cell.MAY else Requirement(cell, via)

    def permitted(
        self, print_id: int, document: str, identity: Identity
    ) -> tuple[bool | Undecided, tuple[RowRef, ...]]:
        """Whether a row covering the command at any position says P may."""
        local = self.local(document, identity)
        open_: Undecided | None = None
        for each in local:
            if not any(place == print_id for place, _ in each.scope.cases):
                if any(place == print_id for place, _, _ in each.scope.undecided) and (
                    each.stance.get(Bit.P) in (Stance.STATED, Stance.DELEGATED)
                ):
                    open_ = open_ or Undecided("a row that may permit P is undecided")
                continue
            said = self.said(each, document, Bit.P, ())
            if isinstance(said, Undecided):
                open_ = open_ or said
            elif said is not None and said[0] is Cell.MAY:
                return True, said[1]
        return (open_ if open_ is not None else False), ()

    def facts(
        self, print_id: int, document: str, identity: Identity, at: Position
    ) -> tuple[FlagFact, FlagFact]:
        m = FlagFact(self.requirement(print_id, document, identity, at, Bit.M))
        p_required = self.requirement(print_id, document, identity, at, Bit.P)
        permitted, via = self.permitted(print_id, document, identity)
        p = FlagFact(
            p_required,
            permitted,
            p_required is None and permitted is False,
            via,
        )
        return m, p


def entries(
    resolver: Resolver, place: PrintPlace
) -> dict[Identity, tuple[FlagEntry, ...]]:
    """The flag entries of one print, by identity: an `any` entry, and for a
    listed identity `uses` and `below` ones, each kept only where it differs
    from what the core would fall back to."""
    found: dict[Identity, tuple[FlagEntry, ...]] = {}
    for identity in sorted(resolver.placed.get(place.id, ())):
        kept: list[FlagEntry] = []
        m, p = resolver.facts(place.id, place.document, identity, ANY)
        fallback = (NOTHING_M, NOTHING_P)
        if (m, p) != fallback:
            kept.append(FlagEntry(ANY, m, p))
            fallback = (m, p)
        positions = place.listed.get(identity, frozenset())
        if positions:
            m, p = resolver.facts(place.id, place.document, identity, USES)
            if (m, p) != fallback:
                kept.append(FlagEntry(USES, m, p))
                fallback = (m, p)
            for at in sorted(each for each in positions if each.kind == "below"):
                m, p = resolver.facts(place.id, place.document, identity, at)
                if (m, p) != fallback:
                    kept.append(FlagEntry(at, m, p))
        if kept:
            found[identity] = tuple(kept)
    return found


def anchors(
    resolved: model.Model, registry: _sources.Registry, document: str
) -> frozenset[Identity]:
    """The identities `document`'s `below` columns name."""
    found = set()
    for (reference, _), column in registry.columns.items():
        if reference == document and column.below is not None:
            avp = resolved.resolve(document, column.below)
            if avp is not None:
                found.add(avp.identity)
    return frozenset(found)


def listed(
    members: Iterable[model.Member], below: frozenset[Identity]
) -> dict[Identity, frozenset[Position]]:
    """Every identity a body lists at any depth, with the positions its
    listed paths give it."""
    found: dict[Identity, set[Position]] = defaultdict(set)
    seen: set[tuple[int, frozenset[Identity]]] = set()

    def walk(body: Iterable[model.Member], above: frozenset[Identity]) -> None:
        for member in body:
            avp = member.avp
            if avp is None:
                continue
            if above:
                found[avp.identity].update(Position("below", each) for each in above)
            else:
                found[avp.identity].add(USES)
            if isinstance(avp, model.Grouped):
                inner = above | ({avp.identity} & below)
                key = (id(avp), inner)
                if key not in seen:
                    seen.add(key)
                    walk(avp.members, inner)

    walk(members, frozenset())
    return {identity: frozenset(each) for identity, each in found.items()}
