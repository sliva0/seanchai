"""The resolved rule set's plain data: what the compiler (`_compile`) makes of
the model, before anything is written for the core to read.

Nothing here is the dictionary format or the export schema; it is internal,
and step 2 of the applicability migration builds it in shadow: no generator
reads it yet (docs/development.md)."""

from __future__ import annotations

import enum
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from ..dad import ast

if TYPE_CHECKING:
    from ._lower import Check

# An AVP on the wire: (vendor, code).
type Identity = tuple[int, int]


class Authority(enum.StrEnum):
    """Why an interpreted rule holds where it does (`applies`)."""

    # The model attached the block to exact prints: `; Command:`, `; Messages:`.
    ATTACHED = "attached"
    # A fact about the AVP's own format, with a positive basis: a definition
    # value rule (`constraints.general` in the defining document).
    FORMAT = "format"
    # Carried by a reading; holds where a listing adopts the occurrence.
    CARRIED = "carried"


class Bit(enum.StrEnum):
    """The header bits flag rows rule on; V is the reading's vendor's."""

    M = "M"
    P = "P"


class Cell(enum.StrEnum):
    """A flag cell, as the four columns of an AVP table name it."""

    MUST = "must"
    MAY = "may"
    SHOULD_NOT = "should_not"
    MUST_NOT = "must_not"


class Stance(enum.StrEnum):
    """What one row says of one bit."""

    # A cell names the bit.
    STATED = "stated"
    # The row is a complete flag statement and names other bits, not this.
    SILENT = "silent"
    # The row hands the bit to its origin: a re-used row's blank M cell, or
    # an AVP-table row with no flag cell set for an AVP its document re-uses.
    DELEGATED = "delegated"
    # No flag columns, or a row no evidence is taken from.
    NONE = "none"


@dataclass(frozen=True, order=True)
class Position:
    """Where in a print a row's statement holds: `any` occurrence, listed or
    admitted by `* [ AVP ]`; every `uses`, a listed path ending at the
    identity; or a use `below` an identity on the listed path. An
    occurrence is besides `inside` the grouped AVP holding it where another
    document than the print's defines that AVP's body: the body's document
    governs the positions inside it (BUILD-D ruling 6)."""

    kind: Literal["any", "uses", "below", "inside"]
    below: Identity | None = None

    def __str__(self) -> str:
        if self.below is None:
            return self.kind
        return f"{self.kind} {self.below[0]}:{self.below[1]}"


ANY = Position("any")
USES = Position("uses")


@dataclass(frozen=True, order=True)
class RowRef:
    """Where a flag statement is written, kept to the end."""

    document: str
    version: str | None
    kind: Literal["avp-table", "reused", "prose"]
    table: str | None
    section: str
    # File order within the table; for prose, the registry entry's index.
    row: int
    # The registry entry that states what the row's cells do not (a `[[row]]`
    # or a `[[prose]]` entry), by name.
    cited: str | None = None

    def __str__(self) -> str:
        edition = "" if self.version is None else f" V{self.version}"
        table = "" if self.table is None else f" table {self.table}"
        said = f"{self.document}{edition} {self.section}{table} {self.kind}#{self.row}"
        return said if self.cited is None else f"{said} [{self.cited}]"


@dataclass(frozen=True)
class Scope:
    """The (print, position) cases a row's statement holds in, and the
    prints where the registry cannot place it, by position and why."""

    cases: frozenset[tuple[int, Position]] = frozenset()
    undecided: frozenset[tuple[int, Position, str]] = frozenset()


@dataclass(frozen=True)
class FlagRow:
    """One row's flag statement, with its provenance."""

    ref: RowRef
    identity: Identity
    stance: Mapping[Bit, Stance]
    # The cell of each STATED bit.
    cells: Mapping[Bit, Cell]
    # A re-used row's `From`, or the prose entry's origin.
    origin: str | None
    # "reference": a re-used row citing another document; "self": one citing
    # its own (TS 29.212's Gxx table citing its Gx clauses), whose bits are
    # its AVP-table rows'; "editorial": a correction inserted the row
    # (`;; inserted:`): provenance, never a row of its own. Prose: "override"
    # wins over the document's rows, "default" over their delegations,
    # "adoption" is a row where the document prints none.
    origin_kind: (
        Literal["reference", "self", "editorial", "override", "default", "adoption"]
        | None
    )
    scope: Scope = Scope()


@dataclass(frozen=True)
class Requirement:
    """A cell a bit is held to at a position: must, must_not or
    should_not."""

    cell: Cell
    via: tuple[RowRef, ...]


@dataclass(frozen=True)
class Undecided:
    """What the rows leave open; the core leaves the bit unchecked. `via`:
    the rows that disagree, where some do."""

    why: str
    via: tuple[RowRef, ...] = ()


@dataclass(frozen=True)
class Preferred:
    """A cell no text decides, held by precedence (FLAGPREC tier 2): inside
    a grouped AVP another document defines, the print's document and the
    group's state the bit differently and no text says which governs, so
    the bit is held to the more directly applicable one, the print's (its
    own row, else the document it names as the AVP's source), and a breach
    is a note, not a finding of the text. `cell` is that document's (None:
    it requires nothing, a permission or a silence), `via` its rows, `over`
    the rows of the document it is preferred to."""

    cell: Cell | None
    via: tuple[RowRef, ...]
    over: tuple[RowRef, ...]

    @property
    def held(self) -> Cell | None:
        """The cell a breach of which is noted: must, must_not or
        should_not; None where the preferred document requires nothing."""
        return None if self.cell in (None, Cell.MAY) else self.cell


@dataclass(frozen=True)
class FlagFact:
    """What one bit of one occurrence is held to."""

    # None: nothing is required at this position.
    requirement: Requirement | Preferred | Undecided | None
    # P only: a row covering the command at any position says P may.
    permitted: bool | Undecided = False
    # P only: RFC 6733 section 4.1's "SHOULD be set to 0" applies.
    default: bool = False
    permitted_via: tuple[RowRef, ...] = ()


# What a bit is held to where no row says anything.
NOTHING_M = FlagFact(None)
NOTHING_P = FlagFact(None, False, True)


@dataclass(frozen=True)
class FlagEntry:
    """One position kind's facts for one identity in one print. The core
    takes the entry of the occurrence's position (`below` where its listed
    path passes the identity, else `uses` where listed, else `any`), falling
    back from `below` to `uses` to `any` to nothing."""

    position: Position
    m: FlagFact
    p: FlagFact


@dataclass(frozen=True)
class Document:
    reference: str
    version: str | None
    applications: frozenset[int]


@dataclass(frozen=True)
class Slot:
    identity: Identity | None
    # The reading's index in `RuleSet.readings`; None for a hole.
    reading: int | None
    name: str
    presence: Literal["fixed", "required", "optional"]
    min: int
    # -1: unbounded.
    max: int
    hole: str | None = None


@dataclass(frozen=True)
class Body:
    slots: tuple[Slot, ...]
    # `* [ AVP ]`'s (min, max), max -1 for unbounded; None where it has none.
    wildcard: tuple[int, int] | None
    # Rules on this body's run, anchored at its holder (`; Within:`).
    rules: tuple[int, ...] = ()


@dataclass(frozen=True)
class Reading:
    id: int
    key: str
    identity: Identity
    name: str
    document: str
    read_through: str
    type: ast.DataType
    # Grouped only.
    body: int | None
    # Rules on each occurrence held to it: format and carried ones.
    rules: tuple[int, ...]


@dataclass(frozen=True)
class Print:
    id: int
    document: str
    version: str | None
    section: str
    name: str
    code: int
    request: bool
    proxiable: bool
    # None: the header prints no id (the core supplies the effective one).
    application: int | None
    body: int
    # The error form (`RuleSet.error_forms`) an E-bit answer of this print
    # is read against, its document's `<answer-message>` or its bases'.
    error_form: int | None
    # ATTACHED rules on the top level, and on a path (`; Command:` with
    # `; Within:`).
    rules: tuple[int, ...]
    path_rules: tuple[tuple[tuple[Identity, ...], int], ...]
    flags: Mapping[Identity, tuple[FlagEntry, ...]]
    # The reading a `* [ AVP ]` occurrence of an identity is held to, where
    # it is not `RuleSet.defaults`'.
    admitted: Mapping[Identity, int]
    # The application the print's messages are of: the header's, else the
    # one the model reads for it (`model.Message.application_id`).
    effective_application: int | None = None
    # An answer's flag entries over its E-bit form, the error form
    # (`error_form`, else `RuleSet.base_error_form`) placed in this print
    # (REVIEW-E B1): what the print's document and the defining rows say of
    # the AVPs that form lists.
    error_flags: Mapping[Identity, tuple[FlagEntry, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class ErrorForm:
    """A document's `<answer-message>`: the body an E-bit answer of the
    document's commands is held to, and the rules its blocks attach to it
    (`Where.forms`), apart from every print's (REVIEW-B B2)."""

    id: int
    document: str
    section: str
    body: int
    rules: tuple[int, ...]
    # The flag entries of the AVPs the form lists, read in no print: the
    # defining documents' rows at each listed position (BUILD-D ruling 1).
    # An E-bit answer of a code no print defines is held to these
    # (REVIEW-E B1).
    flags: Mapping[Identity, tuple[FlagEntry, ...]] = field(default_factory=dict)


@dataclass(frozen=True, order=True)
class Locator:
    """A rule's stable authored identity."""

    document: str
    version: str | None
    # "<section>#<n>": the n-th block of the copy's clause, from 0.
    block: str
    # The rule's index within the block.
    rule: int

    def __str__(self) -> str:
        edition = "" if self.version is None else f" V{self.version}"
        return f"{self.document}{edition} {self.block}/{self.rule}"


# A block of the corpus (`_classify.block_key`): document, edition, clause,
# subject, command, application, command clause, `; Within:`, its path,
# `; Messages:` and each reading's quotes.
type BlockKey = tuple[
    str,
    str | None,
    str,
    str,
    str | None,
    int | None,
    str | None,
    str | None,
    tuple[str, ...],
    str | None,
    tuple[tuple[str, ...], ...],
]


@dataclass(frozen=True)
class Where:
    authority: Authority
    # The document whose block it is.
    author: str
    # ATTACHED: the prints the model attached it to; else None.
    prints: frozenset[int] | None
    # `; Application-ID:`.
    application: int | None
    # ATTACHED: the error forms (`RuleSet.error_forms`) it is attached to,
    # which hold it on an E-bit answer alone.
    forms: frozenset[int] = frozenset()


@dataclass(frozen=True)
class Occurrence:
    # The print, None where an E-bit answer's code has none.
    print: int | None
    # The print's, or for an unnumbered print the effective one.
    application: int | None
    # Every step from the top level down to the subject is listed.
    listed: bool
    # The error form an E-bit answer is held to; None for a print's body.
    form: int | None = None


class Root(enum.StrEnum):
    SELF = "self"
    SCOPE = "scope"
    MESSAGE = "message"
    REQUEST = "request"
    HEADER = "header"


@dataclass(frozen=True)
class Rule:
    """One interpreted rule's binding: what it is on, where it holds and
    what it reads. Its operator is step 4's."""

    id: int
    locator: Locator
    on: Identity
    said: str
    where: Where
    anchor: Literal["subject", "holder"]
    holder: Identity | None
    reads: frozenset[Root]
    reads_request: bool
    # Each path the rule reads, as it is written (`H1/X`, `request/Origin-Host`,
    # `G[A]` for a selector's test of A, `Subject/M` for a `members` rule's
    # member), and the identity of each of its steps: names bound per path,
    # never one spelling for the whole rule (REVIEW-B S1, S2).
    paths: Mapping[str, tuple[Identity, ...]] = field(default_factory=dict)
    # The clause of the request a rule reading `@request/` reads, as the
    # model pairs it (`model.Constraint.request_section`).
    request: str | None = None
    # What the core evaluates (`_lower`), where the rule set was built with
    # a lowering.
    check: Check | None = None
    # The body of the request the rule's `@request/` paths were bound in: the
    # engine reads the request as that print lists it (REVIEW-C S1).
    request_body: int | None = None


OmittedReason = Literal[
    "text-only",
    "default",
    "unresolved-name",
    "no-number",
    "element-unchecked",
    "unsupported-codec",
]


@dataclass(frozen=True)
class Omitted:
    locator: Locator
    reason: OmittedReason


@dataclass(frozen=True)
class ValueSet:
    """An Enumerated AVP's values as the registry's `[[values]]` entry `name`
    reads its texts (BUILD-D ruling 4): the definition's and those the
    documents extending it add; `open` where a value none lists is no
    finding. `document` and `cites` the clause saying so."""

    values: frozenset[int]
    open: bool
    document: str
    cites: str
    name: str


@dataclass(frozen=True)
class RuleSet:
    documents: tuple[Document, ...]
    prints: tuple[Print, ...]
    readings: tuple[Reading, ...]
    bodies: tuple[Body, ...]
    rules: tuple[Rule, ...]
    omitted: tuple[Omitted, ...]
    # Every flag row read, with its scope.
    rows: tuple[FlagRow, ...]
    # The definition reading per identity.
    defaults: Mapping[Identity, int]
    # Identities whose readings over the whole corpus have several types.
    contested: frozenset[Identity]
    # RFC 6733's error form (`error_forms`), for an E-bit answer of a code
    # no print defines.
    base_error_form: int | None
    # (application or None, code, request) -> prints.
    by_key: Mapping[tuple[int | None, int, bool], tuple[int, ...]]
    # The registry entries that placed or stated something, by name.
    sources_used: frozenset[str]
    # (document, table, clause) of the flag tables ruling on no print: their
    # interface clause holds none while other flag tables of the document sit
    # with its commands (TS 29.273's EIR table).
    untargeted: tuple[tuple[str, str | None, str], ...] = ()
    error_forms: tuple[ErrorForm, ...] = ()
    # Per identity, its values where the registry states them.
    values: Mapping[Identity, ValueSet] = field(default_factory=dict)
    # The class of each rule compiled, by its block (`_classify.block_key`)
    # and its index in the block, for a generator holding a dictionary's
    # copy of the block: one class, but where one block binds a rule on
    # subjects of different defining documents.
    classes: Mapping[tuple[BlockKey, int], frozenset[Authority]] = field(
        default_factory=dict
    )
