"""Flag cells as evidence per bit and per position (APPLICABILITY-2 2.3).

Rows are read from the AST with their provenance: which table, which
section, which edition, what each says of each bit (`Stance`), and where
in which prints it holds (`Scope`), the registry (`_sources`) telling what
mark columns mean and what a table prints that its file keeps in prose. A
bit of an occurrence is held to a cell only where a row of its print's
document, or a row such a row hands the bit to, holds at the occurrence's
position; a permission for P needs a row covering the command anywhere in
it. Of a document's rows the first of these that holds decides: a prose
override, the document's own statements (a cell, or a complete row silent
on the bit), a prose default, delegations to the copy each cites."""

from __future__ import annotations

import dataclasses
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
    Preferred,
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
    # `uses`, or `below j` for each registry anchor j on the path, and
    # `inside g` where the grouped AVP g holding it has a body another
    # document defines.
    listed: Mapping[Identity, frozenset[Position]]
    # Per listed identity, the documents defining the readings listed for
    # it: the last tier of a listed occurrence (BUILD-D ruling 1).
    defining: Mapping[Identity, frozenset[str]] = field(default_factory=dict)
    # Per grouped AVP of an `inside` position, the documents defining the
    # bodies it is listed in (BUILD-D ruling 6).
    bodies: Mapping[Identity, frozenset[str]] = field(default_factory=dict)
    # Per grouped AVP of an `inside` position, the interface clauses of the
    # clauses defining it (`5` of TS 29.212's 5.3.30): where a prose default
    # of its document holds of its members.
    clauses: Mapping[Identity, frozenset[str]] = field(default_factory=dict)
    # The positions an identity is listed at only through a member the
    # print's interface does not re-use (`Prose.members`), each with the
    # registry entry naming the members it does.
    unadopted: Mapping[Identity, Mapping[Position, str]] = field(default_factory=dict)


# The causes FLAGPREC leaves undecided for the notes a preference would draw
# on valid traffic, by the print's document and the identity: TS 29.273
# defines a Visited-Network-Identifier of its own, M set (9.2.3.1.2), where
# TS 29.272's APN-Configuration and Specific-APN-Info hold TS 29.229's, "Must
# not set" (table 7.3.1/2); held to TS 29.273, every valid vector of its
# prints carrying APN-Configuration, its member flagged as the dictionary
# reads it in TS 29.272's group, drew a note.
_UNPREFERRED: frozenset[tuple[str, Identity]] = frozenset({("TS29.273", (10415, 600))})


def contains(case: Position, occurrence: Position) -> bool:
    """Whether a row's case covers an occurrence at `occurrence`: `any`
    covers every occurrence, `uses` every listed one, `below j` the listed
    ones below j."""
    if case.kind == "any":
        return True
    if case.kind == "uses":
        return occurrence.kind in ("uses", "below", "inside")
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


def _reused_stance(row: ast.ReusedAvpRow) -> tuple[dict[Bit, Stance], dict[Bit, Cell]]:
    cells: dict[Bit, Cell] = {}
    stance = {Bit.M: Stance.DELEGATED, Bit.P: Stance.DELEGATED}
    if row.m_bit is ast.MBitOverride.MUST:
        stance[Bit.M], cells[Bit.M] = Stance.STATED, Cell.MUST
    elif row.m_bit is ast.MBitOverride.MUST_NOT:
        stance[Bit.M], cells[Bit.M] = Stance.STATED, Cell.MUST_NOT
    return stance, cells


def _transcribed(
    stance: dict[Bit, Stance], cells: dict[Bit, Cell], entry: _sources.Row
) -> tuple[dict[Bit, Stance], dict[Bit, Cell]]:
    """A row's stance once a `[[row]]` entry says what its table prints."""
    stance, cells = dict(stance), dict(cells)
    named = dict(entry.cells)
    for bit in Bit:
        if bit in named:
            stance[bit], cells[bit] = Stance.STATED, named[bit]
        elif entry.complete:
            stance[bit] = Stance.SILENT
            cells.pop(bit, None)
    return stance, cells


@dataclass
class _Covered:
    """The prints a table covers, and at which position: every occurrence
    for a table in its commands' interface clause, the uses elsewhere."""

    prints: tuple[PrintPlace, ...]
    position: Position


# One copy of a document: (reference, version).
type Copy = tuple[str, str | None]


@dataclass
class Rows:
    """Every flag row the corpus's copies print: the newest copies' with
    their scope in the prints given, every copy's for a delegation citing
    it; the registry entries that placed or stated something; the tables
    covering no print."""

    by: dict[tuple[str, Identity], list[FlagRow]] = field(
        default_factory=lambda: defaultdict(list)
    )
    copies: dict[tuple[str, str | None, Identity], list[FlagRow]] = field(
        default_factory=lambda: defaultdict(list)
    )
    entries: dict[Copy, corpus.Entry] = field(default_factory=dict)
    used: set[str] = field(default_factory=set)
    # Per (document, version, identity), the origin a reference re-used row
    # names: the origin every delegation of the copy's rows follows.
    reused_origin: dict[tuple[str, str | None, Identity], str] = field(
        default_factory=dict
    )
    # Per (document, version, identity), the document its reading takes the
    # AVP from, where it is another: `read_through`, else `defined_in`.
    reading_origin: dict[tuple[str, str | None, Identity], str] = field(
        default_factory=dict
    )
    # (document, table, clause) of the newest copies' flag tables whose
    # interface clause holds no print while other flag tables of the
    # document sit with its commands: they rule on no print here.
    untargeted: set[tuple[str, str | None, str]] = field(default_factory=set)
    # Per (document, identity), the prints a table of the document's newest
    # copy covers with a row of the identity, whatever its marks say there:
    # where a prose override or default is placed by the rows alone.
    tabled: dict[tuple[str, Identity], set[int]] = field(
        default_factory=lambda: defaultdict(set)
    )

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
        self._identities: dict[tuple[str, str | None, str], Identity | None] = {}

    def avp(self, document: str, version: str | None, name: str) -> model.Avp | None:
        try:
            return self.model.resolve(document, name, version=version)
        except model.ModelError:
            return None

    def identity(
        self, document: str, version: str | None, name: str
    ) -> Identity | None:
        key = (document, version, name)
        if key not in self._identities:
            avp = self.avp(document, version, name)
            self._identities[key] = None if avp is None else avp.identity
        return self._identities[key]

    def _spelled(self, reference: str) -> str | None:
        try:
            return self.model.canonical(reference)
        except model.ModelError:
            return None

    def copies(self) -> Iterator[tuple[str, corpus.Entry, bool]]:
        """Each copy, with its reference as the model spells it and whether
        it is the newest."""
        for entry in self.books:
            reference = self._spelled(entry.reference)
            if reference is None:
                continue
            yield reference, entry, entry.spec.version == self.model.version(reference)

    def covered(self, table: _Table, tables: list[_Table]) -> _Covered:
        prints = self.prints.get(table.document, [])
        listed = (
            None
            if table.label is None
            else self.registry.tables.get((table.document, table.label))
        )
        if listed is not None and listed.edition == table.version:
            self.rows.used.add(listed.name)
            if listed.clauses is None:
                return _Covered(tuple(prints), USES)
            # The interface clauses the text gives the table's information
            # elements: a table sitting in each, every occurrence.
            return _Covered(
                tuple(
                    each
                    for each in prints
                    if ast.interface_clause(each.section) in listed.clauses
                ),
                ANY,
            )
        clause = ast.interface_clause(table.clause)
        here = tuple(
            each for each in prints if ast.interface_clause(each.section) == clause
        )
        if here:
            return _Covered(here, ANY)
        clauses = {ast.interface_clause(each.section) for each in prints}
        if not any(
            ast.interface_clause(each.clause) in clauses
            for each in tables
            if each.states_flags
        ):
            # No flag table of the document sits with its commands: its
            # tables are the document's, as an RFC's are (RFC 6733 4.5), and
            # rule on the AVPs its commands list, not on what `* [ AVP ]`
            # admits (RFC 6733 2.3).
            return _Covered(tuple(prints), USES)
        if table.states_flags:
            self.rows.untargeted.add((table.document, table.label, table.clause))
        return _Covered((), ANY)

    def scope(
        self,
        table: _Table,
        covered: _Covered,
        marks: Mapping[str, tuple[str, ...]],
    ) -> Scope:
        cases: set[tuple[int, Position]] = set()
        undecided: set[tuple[int, Position, str]] = set()
        columns = []
        for column in table.marks:
            meaning = self.registry.columns.get((table.document, column))
            if meaning is not None and meaning.edition != table.version:
                # Read in another edition: not applied (REVIEW-B S4).
                meaning = None
            if meaning is None:
                for place in covered.prints:
                    undecided.add(
                        (place.id, covered.position, f"no meaning for column {column}")
                    )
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
                        anchor = self.identity(
                            table.document, table.version, column.below
                        )
                        if anchor is None:
                            undecided.add(
                                (place.id, USES, f"{column.below} not resolved")
                            )
                            continue
                        if anchor not in place.listed:
                            # The print lists no use below the anchor: the
                            # column says nothing of it (REVIEW-B S6).
                            continue
                        position = Position("below", anchor)
                    cell = marks.get(column.column)
                    if cell is None:
                        undecided.add(
                            (place.id, position, f"blank {column.column} cell")
                        )
                    elif not set(cell) <= column.marks:
                        undecided.add(
                            (
                                place.id,
                                position,
                                f"{column.column} marks {', '.join(cell)}",
                            )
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
                    if mapped is not None and mapped.edition != table.version:
                        mapped = None
                    if cell is None:
                        undecided.add(
                            (place.id, covered.position, f"blank {column.column} cell")
                        )
                    elif mapped is None:
                        undecided.add(
                            (
                                place.id,
                                covered.position,
                                "no reference points for the print",
                            )
                        )
                    else:
                        self.rows.used.add(mapped.name)
                        marked = {each.casefold() for each in cell}
                        on = {each.casefold() for each in mapped.points}
                        if on <= marked:
                            cases.add((place.id, covered.position))
                        elif on & marked:
                            undecided.add(
                                (
                                    place.id,
                                    covered.position,
                                    "a reference point of several",
                                )
                            )
            else:
                cases.add((place.id, covered.position))
        return Scope(frozenset(cases), frozenset(undecided))

    def read(self) -> Rows:
        for reference, entry, newest in self.copies():
            tables = _tables(entry, reference)
            if not tables:
                continue
            version = entry.spec.version
            self.rows.entries[reference, version] = entry
            editorial = editorial_rows(entry)
            for table in tables:
                covered = self.covered(table, tables) if newest else None
                for index, row in enumerate(table.section.rows):
                    identity = self.identity(reference, version, row.name)
                    if identity is None:
                        continue
                    self.row(
                        reference,
                        version,
                        table,
                        index,
                        row,
                        identity,
                        editorial,
                        covered,
                    )
        self.prose()
        return self.rows

    def row(
        self,
        reference: str,
        version: str | None,
        table: _Table,
        index: int,
        row: ast.AvpTableRow | ast.ReusedAvpRow,
        identity: Identity,
        editorial: frozenset[tuple[str, str | None, str]],
        covered: _Covered | None,
    ) -> None:
        ref = RowRef(
            reference,
            version,
            "avp-table" if isinstance(table.section, ast.AvpTable) else "reused",
            table.label,
            table.clause,
            index,
        )
        origin: str | None = None
        kind: Literal["reference", "self", "editorial"] | None = None
        if isinstance(row, ast.ReusedAvpRow):
            stance, cells = _reused_stance(row)
            origin = str(row.origin)
            kind = (
                "editorial"
                if (table.clause, table.label, row.name) in editorial
                else "reference"
            )
            if kind == "reference" and self._spelled(origin) == reference:
                # A table citing its own document (TS 29.212's Gxx and Sd
                # tables citing its Gx clauses) hands its bits to the
                # document's own AVP tables.
                kind = "self"
            elif kind == "reference":
                self.rows.reused_origin.setdefault(
                    (reference, version, identity), origin
                )
        else:
            avp = self.avp(reference, version, row.name)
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
                self.rows.reading_origin[reference, version, identity] = taken
            stance, cells = _avp_stance(row, table, taken is not None)
        stated = (
            None
            if table.label is None or kind == "editorial"
            else self.registry.rows.get((reference, table.label, row.name))
        )
        if stated is not None and stated.edition == version:
            stance, cells = _transcribed(stance, cells, stated)
            ref = dataclasses.replace(ref, cited=stated.name)
            self.rows.used.add(stated.name)
        flag = FlagRow(
            ref,
            identity,
            stance,
            cells,
            origin,
            kind,
            Scope()
            if covered is None
            else self.scope(table, covered, table.marks_of(row)),
        )
        self.rows.copies[reference, version, identity].append(flag)
        if covered is not None:
            self.rows.by[reference, identity].append(flag)
            if kind != "editorial":
                self.rows.tabled[reference, identity].update(
                    place.id for place in covered.prints
                )

    def version(self, document: str) -> str | None:
        """The newest version of `document`; None where the corpus holds no
        copy (a corpus of a consumer's own documents)."""
        try:
            return self.model.version(document)
        except model.ModelError:
            return None

    def stated_otherwise(
        self, entry: _sources.Prose, identity: Identity
    ) -> tuple[frozenset[Bit], dict[Bit, str]]:
        """Of a default's bits, where it reaches a print by naming alone,
        those its "unless otherwise stated" holds of for `identity`: a row of
        the newest copy of its document in a table of its clause, or of a
        table it names `otherwise`, states the bit (TS 29.212's Gx table
        clears the M bit of 3GPP-GGSN-Address, which S9 re-uses from it);
        and those a row of another table of those documents states, for
        another interface, which leave the bit undecided there, each with
        why (REVIEW-J: TS 29.212's Gxx default and its Gx and Sd tables). An
        override yields to no statement."""
        if entry.kind != "default":
            return frozenset(), {}
        bits = {bit for bit, _ in entry.cells}
        matching: set[Bit] = set()
        other: dict[Bit, str] = {}
        for document in sorted({entry.document, *(d for d, _ in entry.otherwise)}):
            version = self.version(document)
            for each in self.rows.by.get((document, identity), []):
                if (
                    each.ref.kind == "prose"
                    or each.origin_kind == "editorial"
                    or each.ref.version != version
                ):
                    continue
                stated = {bit for bit in bits if each.stance.get(bit) is Stance.STATED}
                if (document, each.ref.table) in entry.otherwise or (
                    document == entry.document
                    and (
                        entry.clause is None
                        or ast.interface_clause(each.ref.section) == entry.clause
                    )
                ):
                    matching |= stated
                else:
                    for bit in sorted(stated - set(other)):
                        other[bit] = (
                            f"{document} table {each.ref.table} states the {bit}"
                            f" bit for another interface [{entry.name}]"
                        )
        return frozenset(matching), {
            bit: why for bit, why in other.items() if bit not in matching
        }

    def prose(self) -> None:
        for index, entry in enumerate(self.registry.prose):
            if entry.edition != self.version(entry.document):
                continue
            prints = {
                each.id
                for each in self.prints.get(entry.document, [])
                if entry.clause is None
                or ast.interface_clause(each.section) == entry.clause
            }
            if not prints:
                continue
            ref = RowRef(
                entry.document,
                entry.edition,
                "prose",
                None,
                entry.cites,
                index,
                entry.name,
            )
            for identity in self.class_of(entry):
                local = [
                    each
                    for each in self.rows.by.get((entry.document, identity), [])
                    if each.ref.kind != "prose" and each.origin_kind != "editorial"
                ]
                if entry.kind == "adoption":
                    # A row where the document prints none for the print.
                    placed = {place for each in local for place, _ in each.scope.cases}
                    placed |= {
                        place for each in local for place, _, _ in each.scope.undecided
                    }
                    position = ANY if entry.position == "any" else USES
                    cases = frozenset(
                        (place, position) for place in prints if place not in placed
                    )
                    if not cases:
                        continue
                    row = FlagRow(
                        ref,
                        identity,
                        dict.fromkeys(Bit, Stance.DELEGATED),
                        {},
                        entry.origin,
                        "adoption",
                        Scope(cases),
                    )
                else:
                    # Where the document re-uses the AVP: where its rows hold,
                    # and where a print lists it and no table of the document
                    # covers the print with a row of it (TS 29.215's S9, which
                    # prints no table of re-used AVPs): the document re-uses
                    # it by naming it in a command. A row whose marks leave
                    # the print out keeps the entry from it (TS 32.299's CCA,
                    # REVIEW-A S1).
                    tabled = self.rows.tabled.get((entry.document, identity), set())
                    listed = frozenset(
                        (place.id, USES)
                        for place in self.prints.get(entry.document, [])
                        if place.id in prints
                        and place.id not in tabled
                        and identity in place.listed
                        and USES not in place.unadopted.get(identity, {})
                    )
                    held = frozenset(
                        case
                        for each in local
                        for case in each.scope.cases
                        if case[0] in prints
                    )
                    open_ = frozenset(
                        case
                        for each in local
                        for case in each.scope.undecided
                        if case[0] in prints
                    )
                    matching, other = self.stated_otherwise(entry, identity)
                    cells = dict(entry.cells)
                    reach = set(cells) - matching - set(other)
                    # Where its rows hold, every bit; where it reaches a print
                    # by naming alone, the bits nothing states otherwise, and
                    # those another interface's table states open.
                    parts = [(set(cells), Scope(held, open_))]
                    if listed:
                        parts.append((reach, Scope(listed)))
                        for bit, why in sorted(other.items()):
                            parts.append(
                                (
                                    {bit},
                                    Scope(
                                        frozenset(),
                                        frozenset(
                                            (place, at, why) for place, at in listed
                                        ),
                                    ),
                                )
                            )
                    found = [
                        FlagRow(
                            ref,
                            identity,
                            {
                                bit: Stance.STATED if bit in kept else Stance.NONE
                                for bit in Bit
                            },
                            {bit: cells[bit] for bit in kept},
                            None,
                            entry.kind,
                            scope,
                        )
                        for kept, scope in parts
                        if kept and (scope.cases or scope.undecided)
                    ]
                    if not found:
                        continue
                    self.rows.used.add(entry.name)
                    self.rows.by[entry.document, identity].extend(found)
                    continue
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
        for reference, copy, newest in self.copies():
            if reference != document or not newest:
                continue
            for table in _tables(copy, reference):
                if isinstance(table.section, ast.AvpTable):
                    for row in table.section.rows:
                        identity = self.identity(document, copy.spec.version, row.name)
                        if identity is not None:
                            found.add(identity)
        return sorted(found)


def read_rows(
    books: corpus.Corpus,
    resolved: model.Model,
    prints: Iterable[PrintPlace],
    registry: _sources.Registry | None = None,
) -> Rows:
    """Every flag row of the corpus's copies, the newest with its scope in
    `prints`, and the registry's prose entries as rows."""
    return _Reader(books, resolved, prints, registry or _sources.registry()).read()


# What a bit comes to: a cell with the rows it rests on, a complete row's
# silence on it (`None` with the rows), nothing (`None`), or open.
type _Said = tuple[Cell | None, tuple[RowRef, ...]] | Undecided | None


@dataclass(frozen=True)
class _Open:
    """A row of the print's document the registry cannot place at the
    occurrence (a blank mark cell, a reference point of several): what
    holds is decided where it comes to the same whether the row holds or
    not, else left undecided for `why`."""

    why: str
    row: FlagRow


def _combined(found: list[_Said]) -> _Said:
    """What rows of one tier say together: their cell where they agree,
    undecided where one states a cell and another another or is silent on
    the bit (REVIEW-B B1), nothing where every one is silent or says
    nothing."""
    cells: list[tuple[Cell | None, tuple[RowRef, ...]]] = []
    for each in found:
        if isinstance(each, Undecided):
            return each
        if each is not None:
            cells.append(each)
    distinct = {cell for cell, _ in cells}
    via = tuple(dict.fromkeys(ref for _, refs in cells for ref in refs))
    if len(distinct) > 1:
        return Undecided(
            "rows differ: "
            + ", ".join(
                sorted("silent" if each is None else str(each) for each in distinct)
            ),
            via,
        )
    if not distinct or None in distinct:
        return None
    (cell,) = distinct
    return (cell, via)


def _tiers(rows: list[FlagRow], bit: Bit) -> list[list[FlagRow]]:
    """A document's rows for one bit, by precedence: a prose override; the
    document's own statements, a cell or a complete row silent on the bit;
    a prose default ("unless otherwise stated"); delegations to an origin,
    an adoption's among them."""
    said = [(each, each.stance.get(bit, Stance.NONE)) for each in rows]
    return [
        [
            each
            for each, stance in said
            if each.origin_kind == "override" and stance is Stance.STATED
        ],
        [
            each
            for each, stance in said
            if each.ref.kind != "prose" and stance in (Stance.STATED, Stance.SILENT)
        ],
        [
            each
            for each, stance in said
            if each.origin_kind == "default" and stance is Stance.STATED
        ],
        [
            each
            for each, stance in said
            if (each.ref.kind != "prose" or each.origin_kind == "adoption")
            and stance is Stance.DELEGATED
        ],
    ]


class Resolver:
    """`facts(print, document, identity, position)` over the rows read."""

    def __init__(
        self,
        rows: Rows,
        resolved: model.Model,
        books: corpus.Corpus,
        registry: _sources.Registry | None = None,
    ) -> None:
        self.rows = rows
        self.model = resolved
        self.books = books
        self.registry = registry or _sources.registry()
        self._cited: dict[tuple[RowRef, Identity], Copy | Undecided | None] = {}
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

    def cited(self, row: FlagRow) -> Copy | Undecided | None:
        """The copy a row hands a bit to: its origin, else the one the
        copy's re-used row for the AVP names, else the document its reading
        takes the AVP from, each as the copy cites it (its edition). None
        where the document defines the AVP itself."""
        key = (row.ref, row.identity)
        if key in self._cited:
            return self._cited[key]
        copy = (row.ref.document, row.ref.version, row.identity)
        named = (
            row.origin
            or self.rows.reused_origin.get(copy)
            or self.rows.reading_origin.get(copy)
        )
        found: Copy | Undecided | None = None
        if named is not None:
            citing = self.rows.entries.get((row.ref.document, row.ref.version))
            entry = None
            if citing is not None:
                entry, _ = self.books.resolution(named, like=citing.spec)
            if entry is None:
                found = Undecided(f"origin {named} is not in the corpus")
            else:
                try:
                    found = (self.model.canonical(entry.reference), entry.spec.version)
                except model.ModelError:
                    found = Undecided(f"origin {named} is not in the corpus")
        self._cited[key] = found
        return found

    def said(self, row: FlagRow, bit: Bit, seen: tuple[Copy, ...]) -> _Said:
        stance = row.stance.get(bit, Stance.NONE)
        if stance is Stance.STATED:
            return (row.cells[bit], (row.ref,))
        if stance is Stance.SILENT:
            return (None, (row.ref,))
        if stance is not Stance.DELEGATED:
            return None
        if row.origin_kind == "self":
            found = self.tiered(
                [
                    each
                    for each in self.rows.copies.get(
                        (row.ref.document, row.ref.version, row.identity), []
                    )
                    if each.ref.kind == "avp-table"
                ],
                bit,
                # The copy is visited: a delegation back to it is a cycle
                # (REVIEW-B minor 4).
                (*seen, (row.ref.document, row.ref.version)),
            )
        else:
            origin = self.cited(row)
            if origin is None or isinstance(origin, Undecided):
                return origin
            found = self.follow(origin, row.identity, bit, seen)
        if isinstance(found, tuple):
            return (found[0], (row.ref, *found[1]))
        return found

    def tiered(self, rows: list[FlagRow], bit: Bit, seen: tuple[Copy, ...]) -> _Said:
        """What rows say of `bit`, whatever commands their columns name:
        the document's own statements, else its delegations."""
        rows = [each for each in rows if each.origin_kind != "editorial"]
        _, own, _, delegated = _tiers(rows, bit)
        if own:
            return _combined([self.said(each, bit, seen) for each in own])
        return _combined([self.said(each, bit, seen) for each in delegated])

    def follow(
        self, copy: Copy, identity: Identity, bit: Bit, seen: tuple[Copy, ...]
    ) -> _Said:
        """What the copy's rows say of `bit` of `identity`."""
        if copy in seen:
            return Undecided(f"a cycle of origins through {copy[0]}")
        return self.tiered(
            self.rows.copies.get((*copy, identity), []), bit, (*seen, copy)
        )

    def own(
        self,
        print_id: int,
        document: str,
        identity: Identity,
        at: Position,
        bit: Bit,
        assume: Mapping[RowRef, bool] | None = None,
    ) -> tuple[_Said | _Open, bool]:
        """What the print's document says of `bit` at `at`, by the first
        tier holding there, and whether it says anything: a row stating the
        bit or silent on it, or a delegation reaching a statement. A row the
        registry cannot place there is `_Open`, unless `assume` says
        whether it holds."""
        assume = assume or {}
        for tier in _tiers(self.local(document, identity), bit):
            holding = []
            for each in tier:
                held = assume.get(each.ref)
                if held is None:
                    for place, case, why in sorted(each.scope.undecided, key=str):
                        if place == print_id and contains(case, at):
                            return _Open(why, each), True
                if held or any(
                    place == print_id and contains(case, at)
                    for place, case in each.scope.cases
                ):
                    holding.append(each)
            if not holding:
                continue
            found = _combined([self.said(each, bit, ()) for each in holding])
            spoke = found is not None or any(
                each.stance.get(bit) in (Stance.STATED, Stance.SILENT)
                for each in holding
            )
            return found, spoke
        return None, False

    def copy_of(self, named: str, place: PrintPlace) -> Copy | None:
        """The copy of `named` the print's document cites, else its newest."""
        try:
            version = self.model.version(place.document)
        except model.ModelError:
            version = None
        citing = self.rows.entries.get((place.document, version))
        if citing is not None:
            entry, _ = self.books.resolution(named, like=citing.spec)
            if entry is not None:
                try:
                    return (self.model.canonical(entry.reference), entry.spec.version)
                except model.ModelError:
                    return None
        try:
            reference = self.model.canonical(named)
            return (reference, self.model.version(reference))
        except model.ModelError:
            return None

    def stated_by(
        self, documents: Iterable[str], place: PrintPlace, identity: Identity, bit: Bit
    ) -> _Said:
        """What the rows of `documents` (each the copy the print's document
        cites) say of `bit`, whatever commands their columns name."""
        copies = [
            found
            for each in sorted(documents)
            if (found := self.copy_of(each, place)) is not None
        ]
        return _combined([self.follow(each, identity, bit, ()) for each in copies])

    def left_out(self, name: str) -> Undecided:
        """A cell of a member the print's interface does not re-use, which
        nothing it states decides (`Prose.members`)."""
        entry = next(each for each in self.registry.prose if each.name == name)
        self.rows.used.add(name)
        return Undecided(
            f"not a member {entry.document} {entry.cites} names applicable"
            f" at its interface [{name}]"
        )

    def home(
        self,
        place: PrintPlace,
        below: Identity,
        identity: Identity,
        bit: Bit,
        apart: str | None = None,
    ) -> _Said:
        """What the documents defining the grouped AVP `below`'s body say of
        `bit` (`stated_by`); where a copy's rows neither state a cell nor are
        silent, its default ("unless otherwise stated") of the interface
        clause defining the group, standing in for their delegations as in
        the document's own prints: TS 29.212 5.4.0's M set of the RADIUS
        VSAs in Gx's Event-Report-Indication. Of a member the print's
        interface does not re-use (`apart`, the entry saying so), the
        default speaks of another interface and decides nothing."""
        documents = place.bodies.get(below, ())
        theirs = self.stated_by(documents, place, identity, bit)
        clauses = place.clauses.get(below, frozenset())
        if not clauses:
            return theirs
        found = []
        for each in sorted(documents):
            copy = self.copy_of(each, place)
            if copy is None:
                return theirs
            rows = [
                row
                for row in self.rows.copies.get((*copy, identity), [])
                if row.origin_kind != "editorial"
            ]
            _, own, _, _ = _tiers(rows, bit)
            defaults = [
                row
                for row in self.local(each, identity)
                if row.origin_kind == "default"
                and row.ref.version == copy[1]
                and row.stance.get(bit) is Stance.STATED
                and self.registry.prose[row.ref.row].clause in clauses
            ]
            if own or not defaults:
                return theirs
            if apart is not None:
                return self.left_out(apart)
            found.append(_combined([self.said(row, bit, ()) for row in defaults]))
        return _combined(found)

    def said_at(
        self,
        place: PrintPlace,
        identity: Identity,
        at: Position,
        bit: Bit,
        assume: Mapping[RowRef, bool] | None = None,
    ) -> _Said | Preferred:
        """What holds of `bit` at `at`: the print's document's statement;
        inside a grouped AVP whose body another document defines, that
        document's where the print's says nothing (BUILD-D ruling 6), the
        print's where the body's documents state no one cell; where both
        state cells that differ, the print's where a precedence it states
        reaches the other (`settled`), else the print's held by precedence
        alone (`Preferred`, FLAGPREC tier 2); at a listed position where
        neither says anything, the AVP's defining document's rows (ruling
        1). An occurrence `* [ AVP ]` admits is held to the print's alone. A
        row of the print's document the registry cannot place here decides
        nothing unless what holds is the same with it and without it."""
        found, spoke = self.own(place.id, place.document, identity, at, bit, assume)
        if isinstance(found, _Open):
            ref = found.row.ref
            held = self.said_at(place, identity, at, bit, {**(assume or {}), ref: True})
            apart = self.said_at(
                place, identity, at, bit, {**(assume or {}), ref: False}
            )
            if (
                isinstance(held, Undecided | Preferred)
                or isinstance(apart, Undecided | Preferred)
                or _outcome(held) != _outcome(apart)
            ):
                return Undecided(found.why, (ref,))
            return held
        apart = place.unadopted.get(identity, {}).get(at)
        if at.kind == "inside":
            assert at.below is not None
            theirs = self.home(place, at.below, identity, bit, apart)
            if not spoke:
                found, spoke = theirs, theirs is not None
            elif theirs is not None and not isinstance(found, Undecided):
                if isinstance(theirs, Undecided):
                    return Undecided(f"inside {at.below}: {theirs.why}", theirs.via)
                mine, other = _outcome(found), _outcome(theirs)
                if mine != other:
                    settled = (
                        None
                        if found is None
                        else self.settled(place, identity, bit, found, theirs)
                    )
                    if settled is not None:
                        return settled
                    if (place.document, identity) in _UNPREFERRED:
                        via = () if found is None else found[1]
                        return Undecided(
                            f"rows differ inside {at.below[0]}:{at.below[1]}:"
                            f" {mine}, {other}",
                            tuple(dict.fromkeys((*via, *theirs[1]))),
                        )
                    if found is None:
                        return Preferred(None, (), theirs[1])
                    return Preferred(found[0], found[1], theirs[1])
        if not spoke and at.kind != "any":
            if apart is not None and at.kind != "inside":
                # A member its interface does not re-use, listed apart from a
                # group another document defines: its definition alone may
                # state the bit for another interface (TS 29.061 table 9a's
                # 3GPP-SGSN-MCC-MNC for Gi/SGi). Inside such a group the
                # group's documents were read first (`home`).
                return self.left_out(apart)
            found = self.stated_by(
                place.defining.get(identity, ()), place, identity, bit
            )
        return found

    def settled(
        self,
        place: PrintPlace,
        identity: Identity,
        bit: Bit,
        found: tuple[Cell | None, tuple[RowRef, ...]],
        theirs: tuple[Cell | None, tuple[RowRef, ...]],
    ) -> tuple[Cell | None, tuple[RowRef, ...]] | None:
        """The print's statement `found`, where the text says it governs
        `theirs`: every row of the print's document it rests on is a re-used
        row stating the bit in a table whose document says such cells
        override the specifications the rows reference (`[[precedence]]`),
        and `theirs` is what each referenced specification states, resting
        on its rows. The statement's rows end with the entry's clause."""
        refs = set(found[1])
        rows = [
            each for each in self.local(place.document, identity) if each.ref in refs
        ]
        if not rows:
            return None
        entries = []
        for each in rows:
            entry = (
                None
                if each.ref.table is None
                else self.registry.precedence.get((each.ref.document, each.ref.table))
            )
            if (
                entry is None
                or entry.edition != each.ref.version
                or bit not in entry.bits
                or each.ref.kind != "reused"
                or each.stance.get(bit) is not Stance.STATED
            ):
                return None
            origin = self.cited(each)
            if not isinstance(origin, tuple):
                return None
            referenced = self.follow(origin, identity, bit, ())
            # `theirs` overridden only where it is the referenced
            # specification's statement: it rests on that copy's rows (TS
            # 29.336's, which TS 29.272's row names), not one the group's
            # document makes of its own that comes to the same (REVIEW-J).
            if (
                referenced is None
                or isinstance(referenced, Undecided)
                or _outcome(referenced) != _outcome(theirs)
                or not set(referenced[1]) <= set(theirs[1])
            ):
                return None
            entries.append(entry)
        for entry in entries:
            self.rows.used.add(entry.name)
        cited = tuple(
            dict.fromkeys(
                RowRef(
                    entry.document,
                    entry.edition,
                    "prose",
                    None,
                    entry.cites,
                    0,
                    entry.name,
                )
                for entry in entries
            )
        )
        return (found[0], (*cited, *found[1]))

    def requirement(
        self,
        print_id: int,
        document: str,
        identity: Identity,
        at: Position,
        bit: Bit,
        place: PrintPlace | None = None,
    ) -> Requirement | Preferred | Undecided | None:
        found: _Said | _Open | Preferred
        if place is None:
            found, _ = self.own(print_id, document, identity, at, bit)
        else:
            found = self.said_at(place, identity, at, bit)
        if isinstance(found, _Open):
            return Undecided(found.why, (found.row.ref,))
        if found is None or isinstance(found, Undecided | Preferred):
            return found
        cell, via = found
        if cell is None or cell is Cell.MAY:
            return None
        return Requirement(cell, via)

    def permitted(
        self,
        print_id: int,
        document: str,
        identity: Identity,
        at: Position = ANY,
        place: PrintPlace | None = None,
    ) -> tuple[bool | Undecided, tuple[RowRef, ...]]:
        """Whether the rows covering the command at any position, at the
        first precedence holding some, say P may; for a listed occurrence
        where no row of the print's document covers the command, what holds
        at its position (`said_at`)."""
        for tier in _tiers(self.local(document, identity), Bit.P):
            covering = [
                each
                for each in tier
                if any(place == print_id for place, _ in each.scope.cases)
            ]
            # A row the registry cannot place in the command matters only
            # where it could permit P.
            open_ = [
                each
                for each in tier
                if any(place == print_id for place, _, _ in each.scope.undecided)
                and _may_permit(self.said(each, Bit.P, ()))
            ]
            if not covering and not open_:
                continue
            undecided: Undecided | None = None
            for each in covering:
                said = self.said(each, Bit.P, ())
                if isinstance(said, Undecided):
                    undecided = undecided or said
                elif said is not None and said[0] is Cell.MAY:
                    return True, said[1]
            if undecided is None and open_:
                undecided = Undecided(
                    "a row that may permit P is undecided", (open_[0].ref,)
                )
            return (undecided if undecided is not None else False), ()
        if place is not None and at.kind != "any":
            found = self.said_at(place, identity, at, Bit.P)
            if isinstance(found, Undecided):
                return found, ()
            if isinstance(found, Preferred):
                return found.cell is Cell.MAY, found.via if found.cell else ()
            if found is not None and found[0] is Cell.MAY:
                return True, found[1]
        return False, ()

    def facts(
        self,
        print_id: int,
        document: str,
        identity: Identity,
        at: Position,
        place: PrintPlace | None = None,
    ) -> tuple[FlagFact, FlagFact]:
        m = FlagFact(self.requirement(print_id, document, identity, at, Bit.M, place))
        p_required = self.requirement(print_id, document, identity, at, Bit.P, place)
        permitted, via = self.permitted(print_id, document, identity, at, place)
        p = FlagFact(
            p_required,
            permitted,
            p_required is None and permitted is False,
            via,
        )
        return m, p


def _may_permit(said: _Said) -> bool:
    """Whether a row saying `said` of P could permit it: it says P may, or
    what it hands the bit to is open."""
    return isinstance(said, Undecided) or (said is not None and said[0] is Cell.MAY)


def _outcome(said: _Said) -> str:
    """What a statement comes to at an occurrence: a cell required, or
    `free` (a permission, a silence, nothing)."""
    if said is None or isinstance(said, Undecided):
        return "free" if said is None else "undecided"
    cell = said[0]
    return "free" if cell is None or cell is Cell.MAY else str(cell)


def entries(
    resolver: Resolver, place: PrintPlace
) -> dict[Identity, tuple[FlagEntry, ...]]:
    """The flag entries of one print, by identity: an `any` entry, and for a
    listed identity `uses`, `inside` and `below` ones, each kept only where
    it differs from what the core would fall back to (`below`, then
    `inside`, then `uses`, then `any`). Where an identity is listed inside
    another document's body, its `below` entries are all kept: the core
    takes them first."""
    found: dict[Identity, tuple[FlagEntry, ...]] = {}
    identities = set(resolver.placed.get(place.id, ())) | set(place.listed)
    for identity in sorted(identities):
        kept: list[FlagEntry] = []
        m, p = resolver.facts(place.id, place.document, identity, ANY, place)
        fallback = (NOTHING_M, NOTHING_P)
        if (m, p) != fallback:
            kept.append(FlagEntry(ANY, m, p))
            fallback = (m, p)
        positions = place.listed.get(identity, frozenset())
        inside = any(each.kind == "inside" for each in positions)
        # Listed only inside a grouped AVP, at a member its interface does
        # not re-use: the core reaches each occurrence by its `inside` entry.
        if positions and not (inside and USES in place.unadopted.get(identity, {})):
            m, p = resolver.facts(place.id, place.document, identity, USES, place)
            if (m, p) != fallback:
                kept.append(FlagEntry(USES, m, p))
                fallback = (m, p)
        if positions:
            for at in sorted(each for each in positions if each.kind != "uses"):
                m, p = resolver.facts(place.id, place.document, identity, at, place)
                if (m, p) != fallback or (inside and at.kind == "below"):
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


def selections(
    resolved: model.Model, registry: _sources.Registry, document: str, section: str
) -> dict[Identity, tuple[frozenset[Identity], str]]:
    """Per grouped AVP, the members the interface of `document`'s clause
    `section` re-uses, where an entry of the registry names them
    (`Prose.members`), with the entry's name."""
    found: dict[Identity, tuple[frozenset[Identity], str]] = {}
    try:
        version = resolved.version(document)
    except model.ModelError:
        return found
    clause = ast.interface_clause(section) if section else None
    for entry in registry.prose:
        if (
            not entry.members
            or entry.document != document
            or entry.edition != version
            or entry.clause != clause
        ):
            continue
        for name, names in entry.members:
            group = resolved.resolve(document, name)
            if not isinstance(group, model.Grouped):
                raise model.ModelError(
                    f"{entry.name}: {document} reads no grouped {name}"
                )
            held = {each.avp.identity for each in group.members if each.avp is not None}
            chosen = set()
            for each in sorted(names):
                avp = resolved.resolve(document, each)
                if avp is None or avp.identity not in held:
                    raise model.ModelError(
                        f"{entry.name}: {document}'s {name} holds no {each}"
                    )
                chosen.add(avp.identity)
            found[group.identity] = (frozenset(chosen), entry.name)
    return found


def listed(
    members: Iterable[model.Member],
    below: frozenset[Identity],
    document: str,
    chosen: Mapping[Identity, tuple[frozenset[Identity], str]] | None = None,
) -> tuple[
    dict[Identity, frozenset[Position]],
    dict[Identity, frozenset[str]],
    dict[Identity, frozenset[str]],
    dict[Identity, frozenset[str]],
    dict[Identity, dict[Position, str]],
]:
    """Every identity a body of `document` lists at any depth, with the
    positions its listed paths give it; the documents defining the readings
    listed for each; for each grouped AVP another document's body of which
    lists something, the documents of those bodies and the interface
    clauses of the clauses defining it; and the positions an identity is
    listed at only through a member of a grouped AVP that `chosen` (its
    interface's `selections`) leaves out, with the entry leaving it out."""
    chosen = chosen or {}
    found: dict[Identity, set[Position]] = defaultdict(set)
    apart: dict[Identity, dict[Position, str]] = defaultdict(dict)
    defining: dict[Identity, set[str]] = defaultdict(set)
    bodies: dict[Identity, set[str]] = defaultdict(set)
    clauses: dict[Identity, set[str]] = defaultdict(set)
    seen: set[tuple[int, frozenset[Identity], str | None]] = set()

    def walk(
        body: Iterable[model.Member],
        above: frozenset[Identity],
        holder: model.Avp | None,
        left: str | None,
    ) -> None:
        for member in body:
            avp = member.avp
            if avp is None:
                continue
            out = left
            if out is None and holder is not None and holder.identity in chosen:
                kept, name = chosen[holder.identity]
                if avp.identity not in kept:
                    out = name
            here = {Position("below", each) for each in above} if above else {USES}
            if holder is not None and holder.defined_in != document:
                here.add(Position("inside", holder.identity))
                bodies[holder.identity].add(holder.defined_in)
                if holder.section is not None:
                    clauses[holder.identity].add(ast.interface_clause(holder.section))
            if out is None:
                found[avp.identity].update(here)
            else:
                for each in here:
                    apart[avp.identity].setdefault(each, out)
            defining[avp.identity].add(avp.defined_in)
            if isinstance(avp, model.Grouped):
                inner = above | ({avp.identity} & below)
                key = (id(avp), inner, out)
                if key not in seen:
                    seen.add(key)
                    walk(avp.members, inner, avp, out)

    walk(members, frozenset(), None, None)
    unadopted = {
        identity: {
            at: name for at, name in each.items() if at not in found.get(identity, ())
        }
        for identity, each in apart.items()
    }
    positions = {
        identity: frozenset(found.get(identity, set()) | set(apart.get(identity, {})))
        for identity in {*found, *apart}
    }
    return (
        positions,
        {identity: frozenset(each) for identity, each in defining.items()},
        {identity: frozenset(each) for identity, each in bodies.items()},
        {identity: frozenset(each) for identity, each in clauses.items()},
        {identity: each for identity, each in unadopted.items() if each},
    )
