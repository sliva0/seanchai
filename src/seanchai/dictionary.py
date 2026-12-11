"""`seanchai dictionary`: the resolved corpus as one JSON file, for Diameter
stacks generating dictionaries or codecs; also the JSON `seanchai show` and
`seanchai commands` print.

These models are the shape and `json_schema` describes them; docs/consumers.md
explains it. Every field is always written, null or empty when unstated. AVPs
are a separate list, each distinct reading once, and members refer to them by
`id`. An id depends on the reading and the corpus, not on what was selected,
and the same corpus and options give the same bytes.
"""

from __future__ import annotations

import contextlib
import dataclasses
import re
from collections.abc import Callable, Iterable, Sequence
from typing import TYPE_CHECKING, Annotated, Any, Literal, Protocol, cast

import pydantic
from pydantic.json_schema import models_json_schema

from . import __version__, _json, constraints, model
from ._json import CrossRelease, FlagRules, UndefinedBlock
from .dad import ast

if TYPE_CHECKING:
    from . import corpus

__all__ = [
    "FORMAT_VERSION",
    "Alias",
    "AnswerMessage",
    "Application",
    "Avp",
    "Command",
    "CommandHeading",
    "CommandPair",
    "Condition",
    "Conflict",
    "ConflictingReading",
    "Constraint",
    "CrossRelease",
    "Dictionary",
    "Document",
    "Element",
    "FlagRules",
    "Hole",
    "HoleError",
    "ListedApplication",
    "Listing",
    "Lookup",
    "Marks",
    "Member",
    "Path",
    "Reading",
    "Reference",
    "ResultCode",
    "Rule",
    "TwoReadingsError",
    "UndefinedBlock",
    "Value",
    "ValueRange",
    "ValueRow",
    "ValueTable",
    "Vendor",
    "avp_id",
    "build",
    "dumps",
    "feature_bit",
    "json_schema",
    "listing",
    "lookup",
]

# Changes when a reader would have to.
FORMAT_VERSION = 2


class TwoReadingsError(model.ModelError):
    """Two readings of one document would get one id: the document prints
    two AVPs under one code, which no dictionary holds. Of a corrected
    corpus, which corrects such a misprint, it is a bug in seanchai; a raw
    mirror prints the misprint as it stands (TS 29.345's copied AVP
    headers)."""

    def __init__(self, identifier: str, first: model.Avp, second: model.Avp) -> None:
        self.identifier = identifier
        self.readings = (first, second)
        super().__init__(
            f"two readings would both be {identifier}: {first!r} and"
            f" {second!r}; this is a bug in seanchai"
        )


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(frozen=True, extra="forbid")


class Alias(_Model):
    """What a consumer's `model.Alias` read an undefined name as."""

    reference: str
    name: str
    source: str


class Member(_Model):
    """One line of a body. `kind` says what it is: `avp`, naming an entry of
    `avps` in `avp`; `hole`, naming an entry of `holes` in `hole`; `placeholder`,
    an undefined name kept untyped, its block in `placeholder`; or `wildcard`,
    the `* [ AVP ]` line. `min_occurs` and `max_occurs` are RFC 6733 section
    3.2's reading, `max_occurs` null where it is unbounded. `elements` indexes
    the command's `elements` mapping a command's own member, empty in a
    grouped AVP's body."""

    name: str
    kind: Literal["avp", "hole", "placeholder", "wildcard"]
    presence: ast.Presence
    min_occurs: int
    max_occurs: int | None
    avp: str | None
    hole: str | None
    placeholder: UndefinedBlock | None
    alias: Alias | None
    elements: tuple[int, ...]


class Element(_Model):
    """One row of an information-element table describing a command
    (`model.Element`): the element as printed, null where the table names
    elements by their AVPs alone (TS 32.299's), its `category` (`M`, `C`,
    `O`, TS 32.299's `OM` and `OC`, operator provisionable, and `-`, not
    used; null for a blank cell), the AVPs it maps to (`either`: one of
    them) or the cell as `printed` where it names none, `within`, the
    grouped AVP whose members its table describes, null for the command's
    own, and `parents`, the grouped AVPs the row is set off under in its
    table, outermost first. `reference`, `version`, `section`, `table` and
    `page` locate the row, whose description the document holds."""

    name: str | None
    category: ast.Category | None
    avps: tuple[str, ...]
    either: bool
    printed: str | None
    within: str | None
    parents: tuple[str, ...]
    reference: str
    version: str | None
    section: str
    table: str | None
    page: int | None


class Reference(_Model):
    """An AVP a rule reads beside its own, by `path`, the names from the
    constraint's scope down to it: a member of its command or grouped AVP,
    or with `root` `request` a member of the request its answer answers
    (the request printed at the constraint's `request_section`), with
    `@message` a member of the checked message's top level, whatever the
    scope; with `@header`, `path` is one field of the checked message's
    header (`R`, `P`, `E`, `T`, `Application-ID`, `Command-Code`), no
    AVP. With `count` true, `count(PATH)`: how many AVPs the path names.
    `where`, instance selectors on its steps, empty where it has none."""

    root: Literal["request", "@header", "@message"] | None
    path: tuple[str, ...]
    count: bool = False
    where: tuple[StepTests, ...] = ()

    @property
    def avp(self) -> str:
        """The AVP the path ends at."""
        return self.path[-1]


class StepTests(_Model):
    """An instance selector on step `step` of a path (`NAME[t1 and t2]`): an
    instance of the step's AVP is kept where each of `tests`, a condition on
    one of its members, holds."""

    step: int
    tests: tuple[Condition, ...]


class ValueRange(_Model):
    """A range in a list of items, `low` and `high` included, `high` null
    for no bound."""

    low: int
    high: int | None


class OctetLiteral(_Model):
    """An octet string a rule compares a payload with, octet for octet:
    `text`, the UTF-8 octets of its characters, or `hex`, its octets in
    lower-case hexadecimal, the other null; `starts`, true where a payload
    beginning with those octets meets it."""

    text: str | None
    hex: str | None
    starts: bool

    @property
    def octets(self) -> bytes:
        if self.text is not None:
            return self.text.encode("utf-8")
        return bytes.fromhex(self.hex or "")


# One item of a list: a number, a name its values give it, a range, or an
# octet literal.
Item = int | str | ValueRange | OctetLiteral


class Condition(Reference):
    """A predicate's condition on the AVP `root` and `path` name: present
    (`value` and `bit` null, `values` empty), holding `value` (a number, the
    name its values give it, an `OctetLiteral`, or the value of the AVP a
    `Reference` names), holding one of `values` (items: numbers, names and
    `ValueRange`s, or octet literals), or with `bit` set (a number, or its
    bit table's name); with `negated`, not so."""

    value: int | str | Reference | OctetLiteral | None
    bit: int | str | None
    values: tuple[Item, ...]
    negated: bool


class Rule(_Model):
    """One rule of a constraint, by `kind`; the fields another kind uses are
    null or empty. `length`: `unit` (`octets`, `digits`, `characters`) and
    inclusive `low` and `high`, null where open. `range`: `low` and `high`.
    `exclude`: `values`. `encoding`: `codec`, and for an `element` the
    `document`, `clause` and `element` name, with `element_entry`, the
    element registry's entry for it (its check in words, how deep it goes and
    the documents read), null where the registry has none; for an
    `ip-filter`, `filter`, its further restrictions, null where it has none:
    the one `direction` it takes (`in`, `out`, null for either), and its
    `source` and `destination`, each the `keywords` its address may be
    (`any`, `assigned`) and the form of its `ports` (`ports`, a list;
    `port-or-range`; `port`). `present-if`,
    `absent-if`, `requires` and `excludes`: `conditions`, alternatives, each
    conditions every one of which holds (`and`).
    `default`: `value`,
    a number or a name its values give, what the AVP is read as when absent.
    `bits`: `relation` (`at-most-one`, `at-least-one`, `set`, `clear`,
    `only`) of the AVP's own `bits`, by number. `members`: `relation`
    (`at-least-one`, `only`, `at-most-one`, `exactly-one`, the last two
    counting instances) of the grouped AVP's `members`, by name, and
    `conditions`, empty or alternatives as a predicate's. `occurs`:
    `low` and `high`, the instances of the AVP each instance of the scope
    holds, and `conditions`, empty or alternatives as a predicate's, one of
    which holds where the rule does. `members-total`: `low` and `high`,
    the member AVPs each instance of the grouped AVP holds, every
    occurrence of every name counted, `high` null for no bound, and
    `conditions`, as `occurs`'s.
    `unique`: no field; no two of the `within` grouped AVPs in one body hold
    the AVP with the same value. `values`: when one of `conditions` holds,
    the value is one of `values`. `equals`: `reference`, the AVP whose value
    the AVP's equals where both are present. `absent`: no field; the AVP is
    never present in the constraint's scope. `present`: no field; the AVP is
    present in every instance of the constraint's scope. `flag`: the AVP's
    `avp_flag` (`M`), `relation` `set` or `clear`, with `deep` of every AVP
    framed inside it too, and `conditions`, empty or alternatives as a
    predicate's. `text-only`: no field; a checker reports it unknown. A
    `length`, `range`, `exclude`, `encoding`, `bits` or `equals` rule has
    `conditions` too, those after its `if`, empty where it always holds.
    `differs`, `at-most`, `at-least`, `below`: `reference`, what the AVP's
    value is compared with, and `conditions`, as `equals`'s."""

    kind: Literal[
        "length",
        "range",
        "exclude",
        "encoding",
        "present-if",
        "absent-if",
        "requires",
        "excludes",
        "default",
        "bits",
        "members",
        "members-total",
        "unique",
        "values",
        "equals",
        "differs",
        "at-most",
        "at-least",
        "below",
        "absent",
        "present",
        "occurs",
        "flag",
        "text-only",
    ]
    unit: ast.LengthUnit | None
    low: int | None
    high: int | None
    values: tuple[Item, ...]
    codec: ast.Codec | None
    document: str | None
    clause: str | None
    element: str | None
    element_entry: _json.ElementEntry | None
    filter: ast.IpFilter | None
    conditions: tuple[tuple[Condition, ...], ...]
    value: int | str | None
    relation: ast.BitsRelation | None
    bits: tuple[int, ...]
    members: tuple[str, ...]
    reference: Reference | None
    avp_flag: Literal["M"] | None = None
    deep: bool = False


class Reading(_Model):
    """Sentences of the clause, verbatim, and the rules read from them.
    `partial` is true where the quotes state more than the rules check, a
    reader's note that checks nothing."""

    quotes: tuple[str, ...]
    rules: tuple[Rule, ...]
    partial: bool = False


class Constraint(_Model):
    """What a clause's prose says of an AVP's value or presence, as a person
    read it (`model.Constraint`): `interpreted` is always true, since no
    document prints it as structure. `command` (with `application_id`, and
    `command_section`, the clause of the command's block where the document
    prints it more than once) or `within` names where the AVP is
    constrained as a member; with neither, wherever the document reads it.
    With `within`, `application_id` names the application whose messages
    carry the grouped AVP the rules hold in, with no scope the application
    whose messages carry the AVP, and a dictionary of other applications
    leaves the constraint out. `request_section` is the clause
    of the request a rule of an answer's constraint reads, where one does
    (`Reference.root`). `messages` (`answers`, `requests`), with no other
    scope, holds it in every answer or request of a document built on the
    reading one: each command carries it in its `constraints` unless its own
    document reads the AVP there, and an `<answer-message>` those reading no
    request.
    `avp_ids` are the readings carrying it: the AVP's own, the grouped AVP's
    for `within`, and the command's members of that name for `command`.
    `versions` is the range of the document's
    versions the quotes were checked against, null for a document with no
    version, an RFC. `quoted_from_pdf` is true for a hand transcription's
    constraint, its quotes held to the text of the PDF the document was
    copied from, there being no extracted source."""

    interpreted: Literal[True]
    avp: str
    avp_ids: tuple[str, ...]
    command: str | None
    application_id: int | None
    command_section: str | None
    request_section: str | None
    within: str | None
    reference: str
    version: str | None
    section: str
    table: str | None
    page: int | None
    versions: str | None
    readings: tuple[Reading, ...]
    quoted_from_pdf: bool = False
    messages: Literal["answers", "requests"] | None = None
    within_path: tuple[str, ...] = ()


class Value(_Model):
    """One line of an enumerated AVP. `kind` is `value`, with `name` and `value`;
    or `reserved`, `void` or `vendor-specific`, a range from `first` to `last`.
    `description` is the document's words."""

    kind: Literal["value", "reserved", "void", "vendor-specific"]
    name: str | None
    value: int | None
    first: int | None
    last: int | None
    description: str | None


class Avp(_Model):
    """One reading of an AVP (`model.Avp`). `id` is `vendor:code` for the
    defining document's reading (`defining`); another reading's adds
    `@read_through`, then ` in DOCUMENT` where it is defined elsewhere and
    ` via DOCUMENT` where a citation outside the citing release reached it
    (`avp_id`). `kind` says which of `members` and `values` can hold anything.
    `basic_type` is the RFC 6733 section 4.2 format `data_type` is carried in.
    `version` is `defined_in`'s for an older copy. The rest are as
    `model.Avp` has them, and `dropped` is the members `drop` took out."""

    id: str
    defining: bool
    kind: Literal["plain", "grouped", "enumerated"]
    name: str
    vendor_id: int
    code: int
    data_type: ast.DataType
    basic_type: ast.DataType
    flag_rules: FlagRules
    may_encrypt: bool | None
    defined_in: str
    version: str | None
    section: str | None
    read_through: str
    completed_by: tuple[tuple[str, str], ...]
    across_releases: CrossRelease | None
    supplied: str | None
    wireshark_name: str | None
    members: tuple[Member, ...]
    dropped: tuple[Member, ...]
    values: tuple[Value, ...]
    values_source: str | None


class CommandHeading(_Model):
    """One command as `defined_in` prints it, without its body: what `seanchai
    commands` lists. `application_id` is the id on the wire and
    `header_application_id` the one its header prints."""

    name: str
    abbreviation: str
    command_code: int
    is_request: bool
    flags: tuple[ast.CommandFlag, ...]
    application_id: int | None
    header_application_id: int | None
    defined_in: str
    section: str


class ResultCode(_Model):
    """A code a table of the command's result codes lists
    (`model.ResultCode`): its `name` as printed, the `value` and `vendor_id`
    (0 for a Result-Code value) the result-code tables give it and the
    document `defined_in` giving them, null where none does. `reference`,
    `version`, `section`, `table` and `page` locate the row, whose condition
    the document holds."""

    name: str
    value: int | None
    vendor_id: int | None
    defined_in: str | None
    reference: str
    version: str | None
    section: str
    table: str | None
    page: int | None


class Command(CommandHeading):
    """One command with its body. `members` is the body; `walk` is
    `Message.walk`, each AVP at any depth, by `id`. An answer's `answer_message`
    names the `answer_messages` entry it takes with the E bit set, null for a
    request and where no document gives one. `elements` are the rows of the
    information-element tables describing it, which members index.
    `result_codes` are the codes its document's tables of an answer's result
    codes list, in no way all it may carry: none lists the protocol errors an
    agent returns."""

    members: tuple[Member, ...]
    dropped: tuple[Member, ...]
    walk: tuple[str, ...]
    answer_message: str | None
    elements: tuple[Element, ...]
    constraints: tuple[Constraint, ...]
    result_codes: tuple[ResultCode, ...]


class CommandPair(_Model):
    """A command code's requests and answers in one application, as indexes
    into its `commands` (`model.Command`): usually one of each, two where the
    document prints a half twice, none where it prints no such half."""

    command_code: int
    requests: tuple[int, ...]
    answers: tuple[int, ...]


class AnswerMessage(_Model):
    """RFC 6733 section 7.2's `<answer-message>` as `defined_in` prints it, read
    through `read_through`, whose commands' answers take it with the E bit set
    (`model.AnswerMessage`). `id` is `read_through/defined_in:section`, each
    document with its version where it is an older copy: `version` is
    `read_through`'s, `defined_version` `defined_in`'s."""

    id: str
    defined_in: str
    defined_version: str | None
    section: str
    read_through: str
    version: str | None
    members: tuple[Member, ...]
    dropped: tuple[Member, ...]
    walk: tuple[str, ...]
    # The constraints holding in every answer that read no request
    # (`Constraint.messages`).
    constraints: tuple[Constraint, ...] = ()


class Marks(_Model):
    """What one of an application's document's tables marks about a name its
    commands reach, in a row within the application's clause
    (`model.Marks`). `avp` is the `avps` entry the document reads the name as,
    null where the dictionary holds none. A column's marks are null for a
    blank cell and empty for a dash."""

    name: str
    avp: str | None
    table: str | None
    section: str
    marks: dict[str, tuple[str, ...] | None]


class _ApplicationFields(_Model):
    id: str
    reference: str
    version: str | None
    application_id: int | None
    clause: str
    name: str | None
    stated_in: str | None


class Application(_ApplicationFields):
    """A document's commands for one application id on one interface
    (`model.Application`). `id` is `reference/clause/application_id`, with
    the version after the reference for an older copy and `-` for no id.
    `pairs` pairs the commands by code; `marks` is what the document's tables
    in the application's clause mark about the names it reaches.
    `precedence` is where its document stands among the corpus's documents
    printing commands under its application id, 0 first
    (`model.Model.precedence`): of two documents' prints of one command a
    message fits alike, a checker holds it to the one first."""

    precedence: int
    commands: tuple[Command, ...]
    pairs: tuple[CommandPair, ...]
    marks: tuple[Marks, ...]


class ListedApplication(_ApplicationFields):
    """An `Application` whose commands are headings, as `seanchai commands`
    lists them."""

    commands: tuple[CommandHeading, ...]
    pairs: tuple[CommandPair, ...]


class Hole(_json.Hole):
    """A name the corpus cannot complete, as the export has it. `id` is what a
    member's `hole` names."""

    id: str


class ValueRow(_Model):
    """A number and the name a document gives it. `section` is a result code's
    own clause, `mark` a feature's M/O column."""

    name: str
    value: int
    section: str | None
    mark: str | None


class ValueTable(_Model):
    """What one document names a numeric AVP's numbers (`model.ValueTable`).
    `avp_ids` are the `avps` entries met carrying it, or the entry its
    document reads `avp` as; `applications` the `applications` entries
    reaching it. A features table is kept only for the applications whose
    feature list it numbers (`model.Model.feature_owners`)."""

    kind: ast.ValueKind
    avp: str
    avp_ids: tuple[str, ...]
    applications: tuple[str, ...]
    reference: str
    version: str | None
    vendor_id: int
    section: str
    page: int | None
    table: str | None
    application: str | None
    feature_list_id: int | None
    rows: tuple[ValueRow, ...]


class Path(_Model):
    """Where a reading is met: the `applications` entry (null for an error
    answer's body), the command by abbreviation and clause, and the member
    names from the command's body down to it (`model.MemberPath`)."""

    application: str | None
    command: str
    section: str
    names: tuple[str, ...]


class ConflictingReading(_Model):
    """One of a conflict's readings, by `avps` id, and where it is met.
    `obsoleted_by` names the documents of the corpus whose headers obsolete
    the document the reading is defined in or read through
    (`model.Model.obsoleted_by`): RFC 7155 for a reading of RFC 4005's."""

    avp: str
    obsoleted_by: tuple[str, ...]
    paths: tuple[Path, ...]


class Conflict(_Model):
    """An identity the output holds several readings of that disagree on a
    field a codec stores (`model.Reached.conflicts`): `fields` names them,
    `defining` is the defining reading's id where the output holds it. A
    backend keeping one reading per AVP has to choose here. `obsolete` says
    the readings no obsoleted document gives agree, so the conflict is only
    with a document a newer one replaces: RFC 4005's NAS-Port against RFC
    7155's."""

    vendor_id: int
    code: int
    defining: str | None
    fields: tuple[str, ...]
    obsolete: bool
    readings: tuple[ConflictingReading, ...]


class Vendor(_Model):
    """A vendor id the output's AVPs use, the organisation it names, and where
    that is stated (`model.VENDORS`); null name and source for one the
    library does not know."""

    vendor_id: int
    name: str | None
    source: str | None


class Document(_Model):
    """A document copy the output was resolved from."""

    reference: str
    version: str | None


class _Versions(_Model):
    """What produced a document: this format, the library and the corpus, and
    the 3GPP release of the corpus read, null for a corpus stating none
    (`model.Model.release`)."""

    format_version: Annotated[int, pydantic.Field(ge=FORMAT_VERSION, le=FORMAT_VERSION)]
    seanchai_version: str
    corpus_version: str | None
    release: int | None


class Dictionary(_Versions):
    """The file. `documents`, `version` and `application_ids` are what was
    selected, `application_ids` empty for every application of those
    documents. `strict` refused any hole. `undefined_policy` is what became of
    the names an `Undefined AVP` block declares. `resolved` lists every
    document copy the output was read from, transitively. `value_tables` are
    those of the readings the selection reaches, and without
    `application_ids` every table the documents print. `answer_messages` are
    those the selected answers take. `conflicts` lists the identities read
    two ways that disagree. `vendors` names the vendor ids used."""

    undefined_policy: model.UndefinedPolicy
    strict: bool
    documents: tuple[str, ...]
    version: str | None
    application_ids: tuple[int, ...]
    resolved: tuple[Document, ...]
    vendors: tuple[Vendor, ...]
    applications: tuple[Application, ...]
    answer_messages: tuple[AnswerMessage, ...]
    avps: tuple[Avp, ...]
    holes: tuple[Hole, ...]
    value_tables: tuple[ValueTable, ...]
    constraints: tuple[Constraint, ...]
    conflicts: tuple[Conflict, ...]


class Lookup(_Versions):
    """What `seanchai show --json` prints: one AVP, in the dictionary's shapes.
    `avp` is the `id` of the reading asked for, the first of `avps`; the
    identity's other readings follow it, then every AVP their bodies name at
    any depth, so that each member's `avp` and `hole` name an entry here, as in
    the dictionary. `value_tables` are those of the identity's readings."""

    undefined_policy: model.UndefinedPolicy
    avp: str
    avps: tuple[Avp, ...]
    holes: tuple[Hole, ...]
    value_tables: tuple[ValueTable, ...]
    constraints: tuple[Constraint, ...]


class Listing(_Versions):
    """What `seanchai commands --json` prints: the applications selected, each
    command a heading, without the bodies the dictionary gives."""

    applications: tuple[ListedApplication, ...]


class HoleError(model.ModelError):
    """A strict build reached names the corpus cannot complete; `holes` lists
    them."""

    def __init__(self, holes: Sequence[model.Hole]) -> None:
        self.holes = tuple(holes)
        listing = "".join(f"\n  {hole}" for hole in self.holes)
        count = f"{len(self.holes)} hole{'' if len(self.holes) == 1 else 's'}"
        super().__init__(
            f"strict: the selection reaches {count} the corpus cannot complete"
            f" (a sidecar or an alias answers for an undefined name):{listing}"
        )


def avp_id(built: model.Model, avp: model.Avp) -> str:
    """The dictionary's `id` for `avp`, one of `built`'s readings: `vendor:code`
    for the defining document's reading, else `vendor:code@read_through`,
    with ` in DOCUMENT` where the reading is defined elsewhere than it is read
    through and ` via DOCUMENT` where a citation outside the citing release
    reached it.

    A reading is read through one copy at most once, so these tell every
    reading the corpus resolves apart; versions come in where a document is an
    older copy, as "TS32.299 V11.20.0"."""
    base = f"{avp.vendor_id}:{avp.code}"
    if avp == built.definition(avp.identity):
        return base
    identifier = f"{base}@{avp.read_through}"
    if avp.document != avp.read_through:
        identifier += f" in {avp.document}"
    if avp.across_releases is not None:
        identifier += f" via {avp.across_releases.citing}"
    return identifier


def _hole_id(hole: model.Hole) -> str:
    return f"{hole.document}/{hole.name}"


def _answer_id(answer: model.AnswerMessage) -> str:
    through = answer.read_through + (
        "" if answer.version is None else f" V{answer.version}"
    )
    return f"{through}/{answer.document}:{answer.section}"


def _application_id(application: model.Application) -> str:
    document = application.reference + (
        "" if application.version is None else f" V{application.version}"
    )
    number = "-" if application.application_id is None else application.application_id
    return f"{document}/{application.clause}/{number}"


class _Builder:
    """The readings a selection holds, and the `id` of each."""

    def __init__(self, built: model.Model) -> None:
        self._built = built
        self.readings: dict[model.Avp, None] = {}
        self.holes: dict[str, model.Hole] = {}
        self.ids: dict[model.Avp, str] = {}

    def hold(self, avps: Iterable[model.Avp]) -> None:
        """Hold `avps`, and everything their bodies name."""
        for avp in avps:
            if avp in self.readings:
                continue
            self.readings[avp] = None
            if isinstance(avp, model.Grouped):
                self.hold_members((*avp.members, *avp.dropped))

    def hold_members(self, members: Iterable[model.Member]) -> None:
        for member in members:
            if member.hole is not None:
                self.holes.setdefault(_hole_id(member.hole), member.hole)
            if member.avp is not None:
                self.hold((member.avp,))

    def number(self) -> None:
        """Give each reading its `id` (`avp_id`)."""
        owners: dict[str, model.Avp] = {}
        for avp in self.readings:
            identifier = avp_id(self._built, avp)
            other = owners.setdefault(identifier, avp)
            if other != avp:
                raise TwoReadingsError(identifier, other, avp)
            self.ids[avp] = identifier

    def member(
        self, member: model.Member, elements: Sequence[model.Element] = ()
    ) -> Member:
        kind: Literal["avp", "hole", "placeholder", "wildcard"]
        if member.avp is not None:
            kind = "avp"
        elif member.hole is not None:
            kind = "hole"
        elif member.placeholder is not None:
            kind = "placeholder"
        else:
            kind = "wildcard"
        return Member(
            name=member.name,
            kind=kind,
            presence=member.rule.presence,
            min_occurs=member.min_occurs,
            max_occurs=member.max_occurs,
            avp=None if member.avp is None else self.ids[member.avp],
            hole=None if member.hole is None else _hole_id(member.hole),
            placeholder=None
            if member.placeholder is None
            else _json.undefined_block(member.placeholder.undefined),
            alias=None
            if member.alias is None
            else Alias(
                reference=member.alias.reference,
                name=member.alias.name,
                source=member.alias.source,
            ),
            elements=tuple(
                index
                for index, element in enumerate(elements)
                if element in member.elements
            ),
        )

    def members(
        self,
        members: Iterable[model.Member],
        elements: Sequence[model.Element] = (),
    ) -> tuple[Member, ...]:
        return tuple(
            self.member(member, elements)
            for member in members
            # A body among its own descendants, `Message.walk`'s cut: the corpus
            # holds none, and the entry it would name is the one being read.
            if not _is_cut(member)
        )

    def avp(self, avp: model.Avp) -> Avp:
        members: tuple[model.Member, ...] = ()
        dropped: tuple[model.Member, ...] = ()
        values: tuple[Value, ...] = ()
        values_source = None
        kind: Literal["plain", "grouped", "enumerated"] = "plain"
        if isinstance(avp, model.Grouped):
            kind = "grouped"
            members, dropped = avp.members, avp.dropped
        elif isinstance(avp, model.Enumerated):
            kind = "enumerated"
            values = tuple(_value(each) for each in avp.to_dict()["values"])
            values_source = avp.values_source
        return Avp(
            id=self.ids[avp],
            defining=avp == self._built.definition(avp.identity),
            kind=kind,
            name=avp.name,
            vendor_id=avp.vendor_id,
            code=avp.code,
            data_type=avp.data_type,
            basic_type=avp.basic_type,
            flag_rules=_json.flag_rules(avp.flag_rules),
            may_encrypt=avp.may_encrypt,
            defined_in=avp.defined_in,
            version=avp.version,
            section=avp.section,
            read_through=avp.read_through,
            completed_by=avp.completed_by,
            across_releases=_json.cross_release(avp.across_releases),
            supplied=avp.supplied,
            wireshark_name=avp.wireshark_name,
            members=self.members(members),
            dropped=self.members(dropped),
            values=values,
            values_source=values_source,
        )

    def walk(self, members: Iterable[model.Member]) -> tuple[str, ...]:
        return tuple(
            self.ids[member.avp] for member in members if member.avp is not None
        )

    def answer(self, answer: model.AnswerMessage) -> AnswerMessage:
        return AnswerMessage(
            id=_answer_id(answer),
            defined_in=answer.defined_in,
            defined_version=answer.defined_version,
            section=answer.section,
            read_through=answer.read_through,
            version=answer.version,
            members=self.members(answer.avps),
            dropped=self.members(answer.dropped),
            walk=self.walk(answer.walk()),
            constraints=tuple(
                _constraint(
                    each,
                    [
                        self.ids[member.avp]
                        for member in answer.avps
                        if member.name == each.avp and member.avp in self.ids
                    ]
                    # One its `* [ AVP ]` admits, as the documents read it.
                    or [
                        self.ids[avp]
                        for avp in [
                            admitted_avp(
                                self._built,
                                each.avp,
                                [
                                    (answer.read_through, answer.version),
                                    (each.reference, each.version),
                                ],
                            )
                        ]
                        if avp is not None and avp in self.ids
                    ],
                )
                for each in answer.constraints
            ),
        )

    def command(
        self, message: model.Message, answer: model.AnswerMessage | None
    ) -> Command:
        return Command(
            **dict(_heading(message)),
            members=self.members(message.avps, message.elements),
            dropped=self.members(message.dropped, message.elements),
            walk=self.walk(message.walk()),
            answer_message=None
            if message.is_request or answer is None
            else _answer_id(answer),
            elements=tuple(
                Element.model_validate(element.to_dict())
                for element in message.elements
            ),
            constraints=tuple(
                _constraint(
                    each,
                    [
                        self.ids[avp]
                        for avp in _path_readings(self._built, message, each)[-1:]
                        if avp in self.ids
                    ]
                    if each.within_path
                    else [
                        self.ids[member.avp]
                        for member in message.avps
                        if member.name == each.avp and member.avp in self.ids
                    ]
                    or [
                        self.ids[avp]
                        for avp in [_admitted_own(self._built, message, each)]
                        if avp is not None and avp in self.ids
                    ],
                )
                for each in message.constraints
            ),
            result_codes=tuple(
                ResultCode.model_validate(code.to_dict())
                for code in message.result_codes
            ),
        )


def _path_readings(
    built: model.Model, message: model.Message, constraint: model.Constraint
) -> list[model.Avp]:
    """The readings of a block on a path within a command (`within_path`):
    each step's grouped AVP, then the block's AVP, each a member of the body
    before it by name, or one its `* [ AVP ]` admits, as the command's
    document means the name (`model.Model.resolve`), the reading the
    Wireshark plugin's rules and the vectors hold it to; none where a step
    is no grouped AVP of the body before it or the AVP is none of the
    last's."""
    members: Sequence[model.Member] = message.avps
    found: list[model.Avp] = []
    for name in (*constraint.within_path, constraint.avp):
        avp = next((m.avp for m in members if m.name == name and m.avp), None)
        if avp is None and any(_is_wildcard(m) for m in members):
            avp = built.resolve(message.defined_in, name, version=message.version)
        if avp is None or (
            name != constraint.avp and not isinstance(avp, model.Grouped)
        ):
            return []
        found.append(avp)
        if isinstance(avp, model.Grouped):
            members = avp.members
    return found


def _admitted_own(
    built: model.Model, message: model.Message, constraint: model.Constraint
) -> model.Avp | None:
    """The reading of the AVP a command's constraint is on where its body
    admits it only through `* [ AVP ]`: the AVP the block's document means,
    the command's where that means none, as the command's reads it
    (`admitted_avp`); None where neither means one by the name."""
    documents = [
        (message.defined_in, message.version),
        (constraint.reference, constraint.version),
    ]
    if all(
        built.resolve(document, constraint.avp, version=version) is None
        for document, version in documents
    ):
        return None
    return admitted_avp(built, constraint.avp, documents)


def _is_wildcard(member: model.Member) -> bool:
    """Whether a body's member is its `* [ AVP ]`."""
    return (
        member.avp is None
        and member.hole is None
        and member.placeholder is None
        and member.name == "AVP"
    )


def _admitted(built: model.Model, message: model.Message) -> list[model.Avp]:
    """The readings of the AVPs a command's constraints name that its body
    admits only through `* [ AVP ]`, as its document means them, and those
    of a block on a path within the command (`_path_readings`), with the
    siblings and the top-level AVPs its rules read that a `* [ AVP ]`
    admits."""
    names = {member.name for member in message.avps}
    operands = [
        avp
        for each in message.constraints
        if each.within_path and (path := _path_readings(built, message, each))
        for root, body in (
            (None, path[-2].members if isinstance(path[-2], model.Grouped) else ()),
            (ast.Root.MESSAGE, message.avps),
        )
        if any(_is_wildcard(m) for m in body)
        for name in sorted(
            {
                reference.path[0]
                for rule in each.rules
                for reference in ast.references_of(rule)
                if reference.root is root
            }
            - {m.name for m in body}
        )
        if (avp := built.resolve(message.defined_in, name, version=message.version))
        is not None
    ]
    return (
        operands
        + [
            avp
            for each in message.constraints
            if each.avp not in names
            and not each.within_path
            and (avp := _admitted_own(built, message, each)) is not None
        ]
        + [
            avp
            for each in message.constraints
            if each.within_path
            for avp in _path_readings(built, message, each)
        ]
    )


def admitted_reading(
    avps: Iterable[Avp], name: str, documents: Sequence[str]
) -> str | None:
    """The id of the reading a body's `* [ AVP ]` admits by `name`, among a
    dictionary's `avps`, as the Wireshark plugin's rules and the vectors read
    an AVP the body does not list. `documents` are a command's, where there
    is one, then the block's, whose name it is: the AVP is the one, by vendor
    and code, the last of them to have a reading of the name means, and the
    reading the first's of that AVP, the one it reads, else the one it
    defines. Where none has one, the first of the name, if every reading of
    it is of one vendor and code. None where the dictionary holds none, or
    several and no document says which."""
    named = [avp for avp in avps if avp.name == name]
    found: list[Avp] = []
    for document in documents:
        for field in ("read_through", "defined_in"):
            own = next(
                (
                    avp
                    for avp in named
                    if str(getattr(avp, field)).partition(" V")[0] == document
                ),
                None,
            )
            if own is not None:
                found.append(own)
                break
    if not found:
        if len({(avp.vendor_id, avp.code) for avp in named}) != 1:
            return None
        return named[0].id
    meant = (found[-1].vendor_id, found[-1].code)
    return next(avp.id for avp in found if (avp.vendor_id, avp.code) == meant)


def admitted_avp(
    built: model.Model, name: str, documents: Iterable[tuple[str, str | None]]
) -> model.Avp | None:
    """The reading a body's `* [ AVP ]` admits by `name`, of the whole corpus,
    which `admitted_reading` finds among a dictionary's: the AVP, by vendor
    and code, that the last of `documents` (each with its version, a
    command's, then the block's) to mean one by the name means
    (`model.Model.resolve`), as the first of them to mean that one reads it;
    where none means one, the one AVP of the name; None where it names none,
    or several and no document says which."""
    found = [
        avp
        for document, version in documents
        if (avp := built.resolve(document, name, version=version)) is not None
    ]
    if found:
        return next(avp for avp in found if avp.identity == found[-1].identity)
    named = built.readings(name)
    if len({avp.identity for avp in named}) != 1:
        return None
    return built.definition(named[0].identity) or named[0]


def every_reading(built: model.Model) -> dict[model.Avp, None]:
    """Every reading the corpus resolves: those its commands and
    answer-messages reach and its documents' tables list, and their members'
    at any depth, an older copy's a citation reaches among them."""
    found = _Builder(built)
    for application in built.applications():
        for message in application.messages:
            found.hold_members((*message.avps, *message.dropped))
    for reference in built.references():
        answer = built.answer_message(reference)
        if answer is not None:
            found.hold_members((*answer.avps, *answer.dropped))
    for reference in built.references():
        found.hold(built.avps(reference))
    return found.readings


def _admitted_steps(
    built: model.Model,
    documents: Sequence[tuple[str, str | None]],
    members: Sequence[model.Member],
    reference: ast.Reference,
    first: model.Avp | None = None,
) -> list[model.Avp]:
    """The readings of the steps of `reference`'s path, and of its
    selectors' tests', that a body admits only through its `* [ AVP ]`, as
    `documents` mean the names (`admitted_avp`): from
    `members`, the body its first name is one of, or `first`, that name's
    reading where it is known otherwise (a block's own AVP)."""
    found: list[model.Avp] = []
    avp = first
    for step, name in enumerate(reference.path):
        if step or avp is None:
            avp = next((m.avp for m in members if m.name == name and m.avp), None)
            if avp is None and any(_is_wildcard(m) for m in members):
                avp = admitted_avp(built, name, documents)
                if avp is not None:
                    found.append(avp)
        if not isinstance(avp, model.Grouped):
            break
        for selected in reference.where:
            if selected.step == step:
                for test in selected.tests:
                    found.extend(_admitted_steps(built, documents, avp.members, test))
        members = avp.members
    return found


def _admitted_operands(
    built: model.Model, message: model.Message, requests: Sequence[model.Message]
) -> list[model.Avp]:
    """The readings of the steps of a command's constraints' paths, the
    siblings', the request's and the top level's, that a body admits only
    through its `* [ AVP ]` (`_admitted_steps`), as the command's document
    means them."""
    found: list[model.Avp] = []
    for each in message.constraints:
        if each.within_path:
            path = _path_readings(built, message, each)
            if len(path) < 2 or not isinstance(path[-2], model.Grouped):
                continue
            siblings: Sequence[model.Member] = path[-2].members
        else:
            siblings = message.avps
        roots: dict[ast.Root | None, Sequence[model.Member]] = {
            None: siblings,
            ast.Root.MESSAGE: message.avps,
        }
        printed = [
            request for request in requests if request.section == each.request_section
        ]
        if len(printed) == 1:
            roots[ast.Root.REQUEST] = printed[0].avps
        documents = [
            (message.defined_in, message.version),
            (each.reference, each.version),
        ]
        for rule in each.rules:
            for reference in ast.references_of(rule):
                if (body := roots.get(reference.root)) is not None:
                    found.extend(_admitted_steps(built, documents, body, reference))
    return found


def _admitted_by_answer(
    built: model.Model, answer: model.AnswerMessage
) -> list[model.Avp]:
    """The readings of the AVPs an `<answer-message>`'s constraints are on and
    read that its body admits only through its `* [ AVP ]`, as the document
    it is read through means them (RFC 6733 section 8.12's
    Re-Auth-Request-Type, and the Authorization-Lifetime it reads)."""
    if not any(_is_wildcard(member) for member in answer.avps):
        return []
    names = {member.name for member in answer.avps}
    found: list[model.Avp] = []
    for each in answer.constraints:
        documents = [
            (answer.read_through, answer.version),
            (each.reference, each.version),
        ]
        if each.avp not in names:
            own = admitted_avp(built, each.avp, documents)
            found += [] if own is None else [own]
        for rule in each.rules:
            for reference in ast.references_of(rule):
                if reference.root in (None, ast.Root.MESSAGE):
                    found += _admitted_steps(built, documents, answer.avps, reference)
    return found


def _admitted_elsewhere(
    built: model.Model,
    constraint: model.Constraint,
    readings: Iterable[model.Avp],
    tops: Callable[[], Sequence[_Top]],
) -> list[model.Avp]:
    """What the rules of a block scoped to no command read beyond the bodies
    of `readings`, those it holds on: its own AVP and the steps of its paths
    that a body admits only through its `* [ AVP ]`, from the AVP itself with
    no scope, from each grouped AVP's members within one (TS 29.173's rules
    within Serving-Node, in TS 29.337's print of it), and those of a
    `@message/` path from the top level of each of `tops` reaching one of
    `readings`, as its document and the block's mean them, so that one the
    message names adds nothing; where none of `tops` reaches them (a
    document's tables, read with no application), the AVP the path starts
    at, as the block's document means it."""
    readings = list(readings)
    documents = [(constraint.reference, constraint.version)]
    found: list[model.Avp] = []
    bodies: list[tuple[Sequence[model.Member], model.Avp | None]] = []
    for reading in readings:
        if constraint.within is None:
            bodies.append(((), reading))
        elif isinstance(reading, model.Grouped):
            bodies.append((reading.members, None))
    for members, first in bodies:
        if (
            first is None
            and any(_is_wildcard(member) for member in members)
            and all(member.name != constraint.avp for member in members)
        ):
            own = admitted_avp(built, constraint.avp, documents)
            found += [] if own is None else [own]
    for rule in constraint.rules:
        for reference in ast.references_of(rule):
            if reference.root is ast.Root.MESSAGE:
                reaching = [
                    each for each in tops() if not each.reaches.isdisjoint(readings)
                ]
                for each in reaching:
                    found += _admitted_steps(
                        built, [*each.documents, *documents], each.members, reference
                    )
                top = admitted_avp(built, reference.path[0], documents)
                if not reaching and top is not None:
                    found.append(top)
                    found += _admitted_steps(built, documents, (), reference, top)
            elif reference.root is None:
                for members, first in bodies:
                    found += _admitted_steps(
                        built, documents, members, reference, first
                    )
    return list(dict.fromkeys(found))


@dataclasses.dataclass(frozen=True)
class _Top:
    """A command's or an error answer's top level, as its document means the
    names a `* [ AVP ]` admits, with the readings its body reaches at any
    depth."""

    documents: tuple[tuple[str, str | None], ...]
    members: tuple[model.Member, ...]
    reaches: frozenset[model.Avp]


def _top(
    documents: tuple[tuple[str, str | None], ...], members: Sequence[model.Member]
) -> _Top:
    reaches: set[model.Avp] = set()
    seen: set[int] = set()
    left = list(members)
    while left:
        member = left.pop()
        avp = member.avp
        if avp is None or id(avp) in seen:
            continue
        seen.add(id(avp))
        reaches.add(avp)
        if isinstance(avp, model.Grouped):
            left.extend(avp.members)
    return _Top(documents, tuple(members), frozenset(reaches))


def _is_cut(member: model.Member) -> bool:
    """Whether a member is where the model cut a recursive body: no reading,
    hole or placeholder, and not the wildcard."""
    return (
        member.avp is None
        and member.hole is None
        and member.placeholder is None
        and member.name != "AVP"
    )


def _heading(message: model.Message) -> CommandHeading:
    return CommandHeading(
        name=message.name,
        abbreviation=message.abbreviation,
        command_code=message.command_code,
        is_request=message.is_request,
        flags=tuple(sorted(message.flags)),
        application_id=message.application_id,
        header_application_id=message.header_application_id,
        defined_in=message.defined_in,
        section=message.section,
    )


def _pairs(application: model.Application) -> tuple[CommandPair, ...]:
    index = {id(message): at for at, message in enumerate(application.messages)}
    return tuple(
        CommandPair(
            command_code=command.command_code,
            requests=tuple(index[id(each)] for each in command.requests),
            answers=tuple(index[id(each)] for each in command.answers),
        )
        for command in application.commands
    )


def _application_fields(application: model.Application) -> dict[str, Any]:
    return {
        "id": _application_id(application),
        "reference": application.reference,
        "version": application.version,
        "application_id": application.application_id,
        "clause": application.clause,
        "name": application.name,
        "stated_in": application.stated_in,
    }


def _value(fields: dict[str, Any]) -> Value:
    """`Enumerated.to_dict`'s line, every field of `Value` present."""
    return Value.model_validate({name: fields.get(name) for name in Value.model_fields})


def _reference(each: ast.Reference) -> Reference:
    """`each` as the dictionary carries it."""
    return Reference(
        root=None if each.root is None else each.root.value,
        path=each.path,
        count=each.count,
        where=_where(each),
    )


def _where(each: ast.Reference) -> tuple[StepTests, ...]:
    """A path's instance selectors as the dictionary carries them."""
    return tuple(
        StepTests(step=selected.step, tests=tuple(map(_condition, selected.tests)))
        for selected in each.where
    )


def _item(listed: ast.Item | ast.OctetLiteral) -> Item:
    """A list's item as the dictionary carries it."""
    if isinstance(listed, ast.ValueRange):
        return ValueRange(low=listed.low, high=listed.high)
    if isinstance(listed, ast.OctetLiteral):
        return OctetLiteral(text=listed.text, hex=listed.hex, starts=listed.starts)
    return listed


def _condition(each: ast.Condition) -> Condition:
    """`each` as the dictionary carries it."""
    value = each.value
    return Condition(
        root=None if each.root is None else each.root.value,
        path=each.path,
        count=each.count,
        where=_where(each),
        value=_reference(value)
        if isinstance(value, ast.Reference)
        else OctetLiteral(text=value.text, hex=value.hex, starts=value.starts)
        if isinstance(value, ast.OctetLiteral)
        else value,
        bit=each.bit,
        values=tuple(map(_item, each.values)),
        negated=each.negated,
    )


def _rule(rule: ast.ConstraintRule) -> Rule:
    fields: dict[str, Any] = {
        "kind": str(rule.kind),
        "unit": None,
        "low": None,
        "high": None,
        "values": (),
        "codec": None,
        "document": None,
        "clause": None,
        "element": None,
        "element_entry": None,
        "filter": None,
        "conditions": (),
        "value": None,
        "relation": None,
        "bits": (),
        "members": (),
        "reference": None,
        "avp_flag": None,
        "deep": False,
    }
    match rule:
        case ast.LengthRule():
            fields |= {"unit": rule.unit, "low": rule.low, "high": rule.high}
        case ast.RangeRule():
            fields |= {"low": rule.low, "high": rule.high}
        case ast.ExcludeRule():
            fields["values"] = tuple(map(_item, rule.values))
        case ast.EncodingRule():
            fields |= {
                "codec": rule.codec,
                "document": rule.document,
                "clause": rule.clause,
                "element": rule.element,
                "element_entry": _json.element_entry(rule),
                "filter": rule.filter,
            }
        case ast.PredicateRule():
            fields["conditions"] = tuple(
                tuple(map(_condition, conjunction)) for conjunction in rule.conditions
            )
        case ast.DefaultRule():
            fields["value"] = rule.value
        case ast.BitsRule():
            fields |= {"relation": rule.relation, "bits": rule.bits}
        case ast.MembersRule():
            fields |= {"relation": rule.relation, "members": rule.members}
            fields["conditions"] = tuple(
                tuple(map(_condition, conjunction)) for conjunction in rule.conditions
            )
        case ast.OccursRule() | ast.MembersTotalRule():
            fields |= {"low": rule.low, "high": rule.high}
            fields["conditions"] = tuple(
                tuple(map(_condition, conjunction)) for conjunction in rule.conditions
            )
        case ast.ValuesRule():
            fields["values"] = tuple(map(_item, rule.values))
            fields["conditions"] = tuple(
                tuple(map(_condition, conjunction)) for conjunction in rule.conditions
            )
        case ast.EqualsRule() | ast.RelationRule():
            fields["reference"] = _reference(rule.reference)
        case ast.FlagRule():
            fields |= {
                "relation": ast.BitsRelation.SET
                if rule.set
                else ast.BitsRelation.CLEAR,
                "avp_flag": rule.flag,
                "deep": rule.deep,
            }
            fields["conditions"] = tuple(
                tuple(map(_condition, conjunction)) for conjunction in rule.conditions
            )
        case ast.UniqueRule() | ast.AbsentRule() | ast.PresentRule() | ast.TextOnly():
            pass
    if isinstance(
        rule,
        ast.LengthRule
        | ast.RangeRule
        | ast.ExcludeRule
        | ast.EncodingRule
        | ast.BitsRule
        | ast.EqualsRule
        | ast.RelationRule,
    ):
        # A value rule's conditions, after its `if`.
        fields["conditions"] = tuple(
            tuple(map(_condition, each)) for each in rule.conditions
        )
    return Rule.model_validate(fields)


def _constraint(constraint: model.Constraint, ids: Iterable[str]) -> Constraint:
    return Constraint(
        interpreted=True,
        avp=constraint.avp,
        avp_ids=tuple(sorted(set(ids))),
        command=constraint.command,
        application_id=constraint.application_id,
        command_section=constraint.command_section,
        request_section=constraint.request_section,
        within=constraint.within,
        reference=constraint.reference,
        version=constraint.version,
        section=constraint.section,
        table=constraint.table,
        page=constraint.page,
        versions=constraint.versions,
        readings=tuple(
            Reading(
                quotes=reading.quotes,
                rules=tuple(_rule(rule) for rule in reading.rules),
                partial=reading.partial,
            )
            for reading in constraint.readings
        ),
        quoted_from_pdf=constraint.quoted_from_pdf,
        messages=cast(Literal["answers", "requests"] | None, constraint.messages),
        within_path=constraint.within_path,
    )


class _Constraints:
    """The constraints on AVPs an output holds, each with the readings it
    was met with: the AVP's own, or the grouped AVP's for one scoped to its
    members. A command's are its own."""

    def __init__(self) -> None:
        self.met: dict[model.Constraint, dict[model.Avp, None]] = {}

    def add(self, constraint: model.Constraint, avps: Iterable[model.Avp] = ()) -> None:
        self.met.setdefault(constraint, {}).update(dict.fromkeys(avps))

    def reading(self, avp: model.Avp) -> None:
        """Everything `avp`, a reading met, carries."""
        for each in avp.constraints:
            self.add(each, (avp,))
        if isinstance(avp, model.Grouped):
            for each in avp.member_constraints:
                self.add(each, (avp,))

    def entries(self, built: model.Model, builder: _Builder) -> tuple[Constraint, ...]:
        found = []
        for constraint, readings in self.met.items():
            ids = [builder.ids[avp] for avp in readings if avp in builder.ids]
            if not ids:
                # One only its document's listing holds: name that document's
                # reading, where the output has it.
                own = built.resolve(
                    constraint.reference,
                    constraint.within or constraint.avp,
                    version=constraint.version,
                )
                if own is not None and own in builder.ids:
                    ids.append(builder.ids[own])
            found.append(_constraint(constraint, ids))
        return tuple(
            sorted(
                found,
                key=lambda each: (
                    each.reference,
                    each.version or "",
                    ast.section_sort_key(each.section),
                    each.within or "",
                    each.avp,
                ),
            )
        )


class _Tables:
    """The value tables an output holds, each with the readings and
    applications it was met with."""

    def __init__(self) -> None:
        self.met: dict[model.ValueTable, tuple[dict[model.Avp, None], dict[str, None]]]
        self.met = {}

    def add(
        self,
        table: model.ValueTable,
        avps: Iterable[model.Avp] = (),
        application: str | None = None,
    ) -> None:
        readings, applications = self.met.setdefault(table, ({}, {}))
        readings.update(dict.fromkeys(avps))
        if application is not None:
            applications[application] = None

    def entries(self, built: model.Model, builder: _Builder) -> tuple[ValueTable, ...]:
        found = []
        for table, (readings, applications) in self.met.items():
            ids = [builder.ids[avp] for avp in readings if avp in builder.ids]
            if not ids:
                # A table only its document's listing holds: name that
                # document's reading, where the output has it.
                own = built.resolve(table.reference, table.avp, version=table.version)
                if own is not None and own in builder.ids:
                    ids.append(builder.ids[own])
            found.append(
                ValueTable(
                    kind=table.kind,
                    avp=table.avp,
                    avp_ids=tuple(sorted(set(ids))),
                    applications=tuple(sorted(applications)),
                    reference=table.reference,
                    version=table.version,
                    vendor_id=table.vendor_id,
                    section=table.section,
                    page=table.page,
                    table=table.table,
                    application=table.application,
                    feature_list_id=table.feature_list_id,
                    rows=tuple(
                        ValueRow(
                            name=row.name,
                            value=row.value,
                            section=row.section,
                            mark=row.mark,
                        )
                        for row in table.rows
                    ),
                )
            )
        return tuple(
            sorted(
                found,
                key=lambda each: (
                    each.reference,
                    each.version or "",
                    ast.section_sort_key(each.section),
                    each.table or "",
                    each.avp,
                    each.application or "",
                    -1 if each.feature_list_id is None else each.feature_list_id,
                ),
            )
        )


class _Paths:
    """Where each reading is met, over every application and error answer
    the output holds."""

    def __init__(self) -> None:
        self.at: dict[model.Avp, dict[Path, None]] = {}

    def add(self, reached: model.Reached, application: str | None) -> None:
        for met in reached.readings:
            paths = self.at.setdefault(met.avp, {})
            for where in met.paths:
                path = Path(
                    application=application,
                    command=where.command,
                    section=where.section,
                    names=where.names,
                )
                paths[path] = None


_SPELLED = re.compile(r"^(?P<reference>\S+) V(?P<version>\S+)$")


class _Resolved:
    """The document copies an output was read from."""

    def __init__(self, built: model.Model) -> None:
        self._built = built
        self.copies: dict[tuple[str, str | None], None] = {}

    def document(self, spelled: str) -> None:
        """A document as `Hole.document` spells it: its newest copy, or the
        version it names."""
        found = _SPELLED.match(spelled)
        if found is not None:
            self.copies[found["reference"], found["version"]] = None
        else:
            self.copy(spelled, None)

    def copy(self, reference: str, version: str | None) -> None:
        if version is None:
            # A document the corpus cites and does not hold stays versionless.
            with contextlib.suppress(model.ModelError):
                version = self._built.version(reference)
        self.copies[reference, version] = None

    def avp(self, avp: model.Avp) -> None:
        self.document(avp.document)
        self.document(avp.read_through)
        for _, stating in avp.completed_by:
            self.document(stating)
        self.crossing(avp.across_releases)

    def hole(self, hole: model.Hole) -> None:
        self.document(hole.document)
        self.crossing(hole.across_releases)

    def crossing(self, crossing: corpus.CrossRelease | None) -> None:
        if crossing is not None:
            self.copies[crossing.cited, crossing.version] = None

    def entries(self) -> tuple[Document, ...]:
        return tuple(
            Document(reference=reference, version=version)
            for reference, version in sorted(
                self.copies, key=lambda each: (each[0], each[1] or "")
            )
        )


def _vendors(avps: Iterable[Avp], holes: Iterable[Hole]) -> tuple[Vendor, ...]:
    used = {avp.vendor_id for avp in avps} | {
        hole.vendor_id for hole in holes if hole.vendor_id is not None
    }
    return tuple(
        Vendor(
            vendor_id=vendor_id,
            name=None if known is None else known.name,
            source=None if known is None else known.source,
        )
        for vendor_id in sorted(used)
        for known in [model.VENDORS.get(vendor_id)]
    )


def _conflicts(
    built: model.Model, builder: _Builder, paths: _Paths
) -> tuple[Conflict, ...]:
    by_identity: dict[tuple[int, int], list[model.Avp]] = {}
    for avp in builder.readings:
        by_identity.setdefault(avp.identity, []).append(avp)
    found = []
    for identity in sorted(by_identity):
        readings = sorted(by_identity[identity], key=lambda avp: builder.ids[avp])
        if len(readings) < 2:
            continue
        defining = built.definition(identity)
        reached = model.Reached(
            vendor_id=identity[0],
            code=identity[1],
            definition=defining,
            readings=tuple(model.Met(avp, ()) for avp in readings),
        )
        if not reached.conflicts:
            continue
        obsoleted = {avp: _obsoleted_by(built, avp) for avp in readings}
        current = [avp for avp in readings if not obsoleted[avp]]
        found.append(
            Conflict(
                vendor_id=identity[0],
                code=identity[1],
                defining=builder.ids.get(defining) if defining is not None else None,
                fields=reached.conflicts,
                obsolete=bool(current)
                and not model.Reached(
                    vendor_id=identity[0],
                    code=identity[1],
                    definition=defining,
                    readings=tuple(model.Met(avp, ()) for avp in current),
                ).conflicts,
                readings=tuple(
                    ConflictingReading(
                        avp=builder.ids[avp],
                        obsoleted_by=obsoleted[avp],
                        paths=tuple(paths.at.get(avp, ())),
                    )
                    for avp in readings
                ),
            )
        )
    return tuple(found)


def _obsoleted_by(built: model.Model, avp: model.Avp) -> tuple[str, ...]:
    """The documents obsoleting the one `avp` is defined in or read through."""
    documents = {avp.defined_in, _SPELLED.sub(r"\g<reference>", avp.read_through)}
    return tuple(
        sorted({newer for each in documents for newer in built.obsoleted_by(each)})
    )


def _marks(
    built: model.Model, builder: _Builder, application: model.Application
) -> tuple[Marks, ...]:
    names = dict.fromkeys(member.name for member in application.walk())
    found = []
    for name in names:
        marked = [
            each
            for each in built.marks(
                application.reference, name, version=application.version
            )
            if ast.interface_clause(each.section) == application.clause
        ]
        if not marked:
            continue
        reading = built.resolve(
            application.reference, name, version=application.version
        )
        for each in marked:
            found.append(
                Marks(
                    name=name,
                    avp=None if reading is None else builder.ids.get(reading),
                    table=each.table,
                    section=each.section,
                    marks=dict(each.marks),
                )
            )
    return tuple(found)


def selected(
    built: model.Model,
    *,
    documents: Sequence[str] = (),
    application_ids: Sequence[int] = (),
    version: str | None = None,
) -> tuple[tuple[str, ...], list[model.Application]]:
    """The documents and applications `build` limits an output to, all when not
    given: the documents' references, and their applications of those ids. An
    id none of them uses raises `model.ModelError`."""
    if version is not None and len(documents) != 1:
        raise model.ModelError("version= reads one document: name it, and only it")
    references = tuple(
        sorted({built.canonical(each) for each in documents}) or built.references()
    )
    applications = [
        application
        for reference in references
        for application in built.applications(reference, version=version)
        if not application_ids or application.application_id in application_ids
    ]
    found = {application.application_id for application in applications}
    if unknown := sorted(set(application_ids) - found):
        raise model.ModelError(
            f"no application {', '.join(map(str, unknown))} in"
            f" {', '.join(references)}: `seanchai commands` lists them"
        )
    return references, applications


def build(
    built: model.Model,
    *,
    corpus_version: str | None = None,
    documents: Sequence[str] = (),
    application_ids: Sequence[int] = (),
    version: str | None = None,
    strict: bool = False,
) -> Dictionary:
    """Build the dictionary of `built`, limited to `documents` and
    `application_ids` (all when not given). `version` reads an older held
    copy of the one document `documents` names.

    AVPs are those the selected commands and their error answers use at any
    depth; without `application_ids`, also those the selected documents'
    tables list. Value tables are those of the readings met, and the
    application's document's own for the names it reaches, a feature list
    only for its application; without `application_ids`, also every table the
    documents print. An id no selected document uses raises
    `model.ModelError`; with `strict`, so does any hole the output would hold
    (`HoleError`).
    """
    references, applications = selected(
        built, documents=documents, application_ids=application_ids, version=version
    )
    builder = _Builder(built)
    tables = _Tables()
    constraints = _Constraints()
    paths = _Paths()
    resolved = _Resolved(built)
    # What the answers of each document holding a selected command take.
    answers = {
        reference: built.answer_message(reference, version=version)
        for reference in sorted({application.reference for application in applications})
    }
    taken = {
        _answer_id(answer): answer
        for application in applications
        if any(not message.is_request for message in application.messages)
        and (answer := answers[application.reference]) is not None
    }
    for application in applications:
        identifier = _application_id(application)
        resolved.copy(application.reference, application.version)
        for message in application.messages:
            builder.hold_members((*message.avps, *message.dropped))
            admitted = _admitted(built, message)
            builder.hold(admitted)
            for each in admitted:
                constraints.reading(each)
            # The readings of the steps of its rules' paths a body admits
            # only through `* [ AVP ]`, which the plugin's rules read.
            operands = _admitted_operands(
                built,
                message,
                [
                    each
                    for each in application.messages
                    if each.is_request and each.command_code == message.command_code
                ],
            )
            builder.hold(operands)
            for each in operands:
                constraints.reading(each)
                # The names its value tables give, which a condition on it
                # reads (TS 29.336's Type-Of-External-Identifier).
                for table in each.value_tables:
                    tables.add(table, (each,), identifier)
            # Those holding in every answer or request, listed once: the
            # command's copy names its own request's clause.
            for each in message.constraints:
                if each.messages is not None:
                    constraints.add(dataclasses.replace(each, request_section=None))
            for element in message.elements:
                resolved.copy(element.reference, element.version)
        for reached in built.reached(application):
            paths.add(reached, identifier)
            readings = [met.avp for met in reached.readings]
            for table in reached.value_tables:
                tables.add(table, readings, identifier)
            for each in readings:
                constraints.reading(each)
    for answer in taken.values():
        resolved.copy(answer.defined_in, answer.defined_version)
        builder.hold_members((*answer.avps, *answer.dropped))
        admitted = _admitted_by_answer(built, answer)
        builder.hold(admitted)
        for each in admitted:
            constraints.reading(each)
            for table in each.value_tables:
                tables.add(table, (each,))
        for reached in built.reached(answer):
            paths.add(reached, None)
            readings = [met.avp for met in reached.readings]
            for table in reached.value_tables:
                tables.add(table, readings)
            for each in readings:
                constraints.reading(each)
    if not application_ids:
        for reference in references:
            listed = built.avps(reference, version=version)
            builder.hold(listed)
            for avp in listed:
                for table in avp.value_tables:
                    tables.add(table, (avp,))
            for table in built.value_tables(reference, version=version):
                tables.add(table)
            for avp in listed:
                constraints.reading(avp)
            for each in built.constraints(reference, version=version):
                if each.command is None and each.messages is None:
                    constraints.add(each)
            for hole in built.holes(reference, version=version):
                builder.holes.setdefault(_hole_id(hole), hole)
    # What the blocks met read that no body reached holds, each block's own
    # document's reading of it, until nothing more is met: the member a block
    # within a grouped AVP names, an extension's AVP the grouped body admits
    # only through its `* [ AVP ]`, held so that a checker tells it by its
    # code (RFC 8582's OC-Maximum-Rate within RFC 7683's OC-OLR, section
    # 6.5), and the readings the paths of blocks scoped to no command name (a
    # `; Messages:` block's, each command's, above), with the rules on all of
    # them and on their members.
    met_tops: list[_Top] = []

    def tops() -> Sequence[_Top]:
        """The top levels of the selection's commands and the error answers
        they take, read once, where a block's `@message/` path asks."""
        if not met_tops:
            met_tops.extend(
                _top(((message.defined_in, message.version),), message.avps)
                for application in applications
                for message in application.messages
            )
            met_tops.extend(
                _top(((answer.read_through, answer.version),), answer.avps)
                for answer in taken.values()
            )
        return met_tops

    read: dict[model.Avp, None] = {}
    done: dict[model.Constraint, int] = {}
    while True:
        names = {avp.name for avp in builder.readings}
        for each, readings in list(constraints.met.items()):
            if done.get(each) == len(readings) or (
                # Read for another application's messages: dropped below.
                application_ids
                and each.command is None
                and each.messages is None
                and each.application_id is not None
                and each.application_id not in application_ids
            ):
                continue
            done[each] = len(readings)
            operands: list[model.Avp] = []
            if each.within is not None and each.avp not in names:
                own = built.resolve(each.reference, each.avp, version=each.version)
                operands += [] if own is None else [own]
            if each.command is None and each.messages is None:
                operands += _admitted_elsewhere(built, each, list(readings), tops)
            builder.hold(operands)
            for avp in operands:
                for table in avp.value_tables:
                    tables.add(table, (avp,))
        new = [avp for avp in builder.readings if avp not in read]
        for avp in new:
            read[avp] = None
            constraints.reading(avp)
        if not new:
            break
    if strict and builder.holes:
        raise HoleError([builder.holes[each] for each in sorted(builder.holes)])
    builder.number()
    for avp in builder.readings:
        resolved.avp(avp)
    for hole in builder.holes.values():
        resolved.hole(hole)
    for table in tables.met:
        resolved.copy(table.reference, table.version)
    if application_ids:
        # A grouped AVP's rules read for another application's messages
        # (TS 29.273's Feature-List-ID, 1 for each of its applications in a
        # clause of its own), or an AVP's with no scope, hold in none of the
        # selection's.
        for each in [
            each
            for each in constraints.met
            if each.command is None
            and each.messages is None
            and each.application_id is not None
            and each.application_id not in application_ids
        ]:
            del constraints.met[each]
    for each in constraints.met:
        resolved.copy(each.reference, each.version)
    avps = tuple(builder.avp(avp) for avp in _in_order(builder))
    holes = _holes(builder)
    return Dictionary(
        format_version=FORMAT_VERSION,
        seanchai_version=__version__,
        corpus_version=corpus_version,
        release=built.release,
        undefined_policy=built.undefined_policy,
        strict=strict,
        documents=references,
        version=version,
        application_ids=tuple(sorted(set(application_ids))),
        resolved=resolved.entries(),
        vendors=_vendors(avps, holes),
        applications=tuple(
            Application(
                **_application_fields(application),
                precedence=_precedence(built, application),
                commands=tuple(
                    builder.command(each, answers[application.reference])
                    for each in application.messages
                ),
                pairs=_pairs(application),
                marks=_marks(built, builder, application),
            )
            for application in applications
        ),
        answer_messages=tuple(builder.answer(taken[each]) for each in sorted(taken)),
        avps=avps,
        holes=holes,
        value_tables=tables.entries(built, builder),
        constraints=constraints.entries(built, builder),
        conflicts=_conflicts(built, builder, paths),
    )


def _precedence(built: model.Model, application: model.Application) -> int:
    """Where `application`'s document stands in `Model.precedence` of its id."""
    order = built.precedence(application.application_id)
    return order.index(application.reference) if application.reference in order else 0


def _in_order(builder: _Builder) -> list[model.Avp]:
    """The readings by identity, the defining one first, then by `id`."""
    return sorted(
        builder.readings,
        key=lambda avp: (
            avp.vendor_id,
            avp.code,
            "@" in builder.ids[avp],
            builder.ids[avp],
        ),
    )


def _holes(builder: _Builder) -> tuple[Hole, ...]:
    return tuple(
        Hole.model_validate({**dict(_json.hole(hole)), "id": identifier})
        for identifier, hole in sorted(builder.holes.items())
    )


def lookup(
    built: model.Model, avp: model.Avp, *, corpus_version: str | None = None
) -> Lookup:
    """Return `avp` (one of `built`'s readings) with the other readings of
    its identity and everything their bodies name at any depth."""
    builder = _Builder(built)
    others = [each for each in built.readings(avp.identity) if each != avp]
    builder.hold((avp, *others))
    builder.number()
    readings = [avp, *sorted(others, key=lambda each: builder.ids[each])]
    named = [each for each in _in_order(builder) if each.identity != avp.identity]
    tables = _Tables()
    constraints = _Constraints()
    for reading in readings:
        for table in reading.value_tables:
            tables.add(table, (reading,))
        constraints.reading(reading)
    return Lookup(
        format_version=FORMAT_VERSION,
        seanchai_version=__version__,
        corpus_version=corpus_version,
        release=built.release,
        undefined_policy=built.undefined_policy,
        avp=builder.ids[avp],
        avps=tuple(builder.avp(each) for each in (*readings, *named)),
        holes=_holes(builder),
        value_tables=tables.entries(built, builder),
        constraints=constraints.entries(built, builder),
    )


def listing(
    applications: Iterable[model.Application],
    *,
    corpus_version: str | None = None,
    release: int | None = None,
) -> Listing:
    """`applications`, each command a heading, read at `release`."""
    return Listing(
        format_version=FORMAT_VERSION,
        seanchai_version=__version__,
        corpus_version=corpus_version,
        release=release,
        applications=tuple(
            ListedApplication(
                **_application_fields(application),
                commands=tuple(_heading(each) for each in application.messages),
                pairs=_pairs(application),
            )
            for application in applications
        ),
    )


class _Scoped(Protocol):
    """A constraint as the model or the dictionary writes it, as much as
    `feature_bit` reads of it."""

    @property
    def reference(self) -> str: ...
    @property
    def version(self) -> str | None: ...
    @property
    def application_id(self) -> int | None: ...


class _BitTested(Protocol):
    """A condition as the AST or the dictionary writes it, as much as
    `feature_bit` reads of it."""

    @property
    def root(self) -> object: ...
    @property
    def path(self) -> tuple[str, ...]: ...
    @property
    def value(self) -> object: ...
    @property
    def negated(self) -> bool: ...
    @property
    def bit(self) -> int | str | None: ...
    @property
    def avp(self) -> str: ...


def feature_bit(
    built: Dictionary,
    constraint: _Scoped,
    conjunction: Sequence[_BitTested],
    condition: _BitTested,
    printed: tuple[str, str | None] | None = None,
) -> int | None:
    """The bit `condition`'s bit name stands for where it is a feature's
    (`Feature-List bit "Update-Eff"`): the bit the features tables of the
    constraint's document name it, of the feature lists of the constraint's
    application where it has one (`application_id`), and of the
    Feature-List-ID `conjunction` holds beside it
    (`constraints.feature_list_id`); where that document prints no features
    table of the AVP, those numbering the feature lists of the applications
    of `printed`, the document (and version, None for its newest copy, as an
    application names it) printing the command the constraint is attached
    to, as the linter reads a companion's block in that document's print
    (TS 29.328's blocks on TS 29.329's PUA name TS 29.329's features); None
    where the name is a number, or no such table names it, or the tables
    name it for more than one bit, a name the linter refuses
    (`constraint-value-unknown`)."""
    if not isinstance(condition.bit, str):
        return None
    owners = {each.id: each.application_id for each in built.applications}
    tables = [
        table
        for table in built.value_tables
        if table.kind is ast.ValueKind.FEATURES and table.avp == condition.avp
    ]
    own = [
        table
        for table in tables
        if table.reference == constraint.reference
        and table.version == constraint.version
        and (
            constraint.application_id is None
            or not table.applications
            or constraint.application_id
            in {owners.get(each) for each in table.applications}
        )
    ]
    if (
        not any(
            table.reference == constraint.reference
            and table.version == constraint.version
            for table in tables
        )
        and printed is not None
    ):
        prints = {
            each.id
            for each in built.applications
            if (each.reference, each.version) == printed
            and (
                constraint.application_id is None
                or each.application_id == constraint.application_id
            )
        }
        own = [table for table in tables if prints & set(table.applications)]
    lists = [
        (table.feature_list_id, {row.name: row.value for row in table.rows})
        for table in own
    ]
    numbers = constraints.feature_bits(
        condition.bit, lists, constraints.feature_list_id(conjunction, condition)
    )
    return numbers[0] if len(numbers) == 1 else None


def result_code(
    built: Dictionary, constraint: Constraint, avp: str, name: str
) -> int | None:
    """The number a result code's `name` stands for in `constraint`, on the AVP
    `avp`: its own document's where that names it (TS 29.338's
    DIAMETER_ERROR_ABSENT_USER is 5550, TS 29.173's 4201), else the first
    table's; None where none names it."""
    found = None
    for table in built.value_tables:
        if table.kind is not ast.ValueKind.RESULT_CODES or table.avp != avp:
            continue
        for row in table.rows:
            if row.name == name:
                if (table.reference, table.version) == (
                    constraint.reference,
                    constraint.version,
                ):
                    return row.value
                found = row.value if found is None else found
                break
    return found


def dumps(dictionary: Dictionary | Lookup | Listing) -> str:
    """The file's text: compact, keys sorted, every field written, one final
    newline."""
    return _json.dumps(dictionary, exclude_defaults=False)


def json_schema() -> dict[str, Any]:
    """The JSON Schema of the three documents this module writes: a
    `Dictionary`, a `Lookup` or a `Listing`."""
    roots = (Dictionary, Lookup, Listing)
    _, schema = models_json_schema(
        [(root, "validation") for root in roots], title="Seanchaí dictionary"
    )
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **schema,
        "oneOf": [{"$ref": f"#/$defs/{root.__name__}"} for root in roots],
    }
