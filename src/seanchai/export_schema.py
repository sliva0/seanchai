"""The data contract of `seanchai export`, as frozen models.

The export is written from these models and described by the `schema.json`
it carries (`json_schema`). `SCHEMA_VERSION` changes when a reader would
have to. See docs/website.md.

A field with no default is always written, null when unstated. A field with
a default is omitted while it holds the default, which keeps mostly-empty
per-token and per-line fields out of large files.
"""

from typing import Annotated, Any, Literal

import pydantic
from pydantic.json_schema import models_json_schema

from ._json import (
    CrossRelease,
    ElementEntry,
    ElementSource,
    FlagRules,
    Hole,
    UndefinedBlock,
)
from ._json import dumps as _dumps
from .dad import ast
from .linter import Severity

__all__ = [
    "GENERATOR",
    "SCHEMA_VERSION",
    "Allocation",
    "ApplicationIdentity",
    "AvpHeader",
    "AvpIdentity",
    "Block",
    "Citation",
    "Command",
    "CommandIdentity",
    "CommandSpan",
    "Commands",
    "ConstraintCondition",
    "ConstraintQuote",
    "ConstraintReading",
    "ConstraintRef",
    "ConstraintReference",
    "ConstraintRule",
    "ConstraintValueRange",
    "Correction",
    "CrossRelease",
    "Document",
    "DocumentSummary",
    "ElementEntry",
    "ElementIdentity",
    "ElementSource",
    "ElementTableRef",
    "EnumEntry",
    "Finding",
    "FlagRules",
    "Hole",
    "Index",
    "IndexedCodeRow",
    "IndexedCommand",
    "Line",
    "Member",
    "Mention",
    "RawDocument",
    "RegistryIdentity",
    "Reservation",
    "ResultCodeLine",
    "Rule",
    "Scope",
    "Search",
    "SearchEntry",
    "Section",
    "Source",
    "TableRow",
    "Target",
    "Token",
    "UndefinedBlock",
    "ValueIdentity",
    "ValueRow",
    "dumps",
    "json_schema",
]

SCHEMA_VERSION = 3

# What `index.json` says wrote it, and so what an export may replace.
GENERATOR: Literal["seanchai"] = "seanchai"

_Version = Annotated[int, pydantic.Field(ge=SCHEMA_VERSION, le=SCHEMA_VERSION)]


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(frozen=True, extra="forbid")


class Target(_Model):
    """Where a link goes: a document's page, at a clause when `section` is set.
    `name` is the AVP a re-used row's origin cell links to there, or the value
    a result code's origin links to."""

    document: str
    section: str | None = None
    name: str | None = None


class ElementTableRef(_Model):
    """An Information Elements block: its document, clause and table label,
    which tell two tables of one clause apart (a command's request and its
    answer)."""

    document: str
    section: str
    table: str | None = None


class ConstraintRef(_Model):
    """An Interpreted Constraints block of another document holding on a
    command: its document, clause, the AVP it constrains, and its `; Type:`
    line in that document's `lines`, as its `Block.line`."""

    document: str
    section: str
    name: str
    line: int


class Citation(_Model):
    """A place in the source document, for a link into it. `name` and `row` mark
    an AVP-table row's name, whose source is its table and not its definition."""

    section: str
    page: int | None = None
    name: str | None = None
    row: bool = False


class Section(_Model):
    """A clause of the file, for its table of contents. `title` is what the file
    places there: "Message User-Data-Request", "AVP Table", "Grouped AVP
    Server-Capabilities", or "AVP PCSCF-FQDN" for a clause only a table row names."""

    section: str
    page: int | None
    title: str


class Token(_Model):
    """A span of a file's text. Every token joined gives the file, byte for
    byte. Highlighting is the client's, from the editor grammar; `kind` marks
    only the `;;` comments, a note citing a declaration as `correction-note`."""

    text: str
    kind: Literal["comment", "correction-note"] | None = None
    target: Target | None = None
    source: Citation | None = None
    avp: str | None = None
    correction: str | None = None


class Line(_Model):
    """One line of a file. `anchor` is the clause this line is the link target
    of, `section` the clause it sits in, and `warning` marks a raw line the
    corrected file changes."""

    tokens: tuple[Token, ...]
    anchor: str | None = None
    section: str | None = None
    warning: bool = False


class Source(_Model):
    """The document a file was read from. `local` and `text` are paths in the
    export, the PDF of a self-hosted one and an RFC's text, null where absent."""

    kind: Literal["etsi-pdf", "rfc-text", "other"]
    url: str | None
    local: str | None
    text: str | None


class Finding(_Model):
    """A linter finding on the file. `accepted_by` cites the acceptance, whose
    reason is in the document's `corrections`."""

    severity: Severity
    rule: str
    message: str
    section: str | None
    origin: str | None
    accepted_by: str | None


class Correction(_Model):
    """A declaration the file cites, by its reason."""

    kind: Literal["correction", "delete", "insert", "supply", "interpret", "accept"]
    reason: str


class Member(_Model):
    """A member of a rule, at its `line`. `qualifier` is as printed (`1*`,
    `*2`, or empty); `min` and `max` are RFC 6733 clause 3.2's bounds, `max`
    null for none. A `strikethrough` member is one the document prints struck
    through and the rule keeps. A `struck` member is a commented-out line keeping its `;
    strikethrough`, as the document strikes it, and no member of the rule the
    corpus reads."""

    name: str
    presence: ast.Presence
    qualifier: str = ""
    min: int
    max: int | None
    bold: bool = False
    strikethrough: bool = False
    struck: bool = False
    line: int


class Rule(_Model):
    """A block's ABNF rule: the name its `::=` line at `line` defines
    (`answer-message` for an Answer Message block) and its members in file
    order, struck ones included."""

    name: str
    line: int
    members: tuple[Member, ...]


class AvpHeader(_Model):
    """What an AVP's `< AVP header: code vendor-id >` says; `vendor_id` is
    null where it prints none."""

    code: int
    vendor_id: int | None


class Command(_Model):
    """A Message block's header. `flags` in printed order; `application_id`
    is the effective id, the header's or for a bare header the one the first
    Application Scope block covering its clause states. `application` names
    the application, as `CommandIdentity` reads it, and `application_clause`
    is the clause to cite for it: for a bare header that covering block's,
    which states the id, else the clause of the scope block naming it. Both
    are null where no scope block names the application."""

    code: int
    request: bool
    flags: tuple[ast.CommandFlag, ...]
    header_application_id: int | None
    application_id: int | None
    application: str | None = None
    application_clause: str | None = None


class CommandSpan(_Model):
    """Characters `start` to `end` of line `line` name a command: a Message
    block's name, abbreviation or rule head, a half of a Command Codes row's
    name or abbreviation, or a table's column for it. `block` indexes the
    document's Message block for it; a registry half has none, and
    `allocation` indexes its row in its own block's `allocations` instead."""

    line: int
    start: int
    end: int
    code: int
    request: bool
    name: str
    abbreviation: str | None = None
    block: int | None = None
    allocation: int | None = None


class TableRow(_Model):
    """A row of an AVP Table or Reused AVPs block at `line`. `cells` are as
    printed, one per column, quotes kept: `""` is a blank cell, `-` a dash.
    The rest is what needs more than a cell to read: `name` unquoted, `code`
    and `type` where the row prints a code and a Diameter data type,
    `vendor` the vendor space the row places the AVP in (its Vendor-ID cell,
    else its V flag read with the file's `; Vendor-ID:`), and `marks` each
    mark column's marks, unquoted, with no marks for a dash and no entry for a
    blank cell."""

    line: int
    name: str
    cells: tuple[str, ...]
    code: int | None = None
    type: ast.DataType | None = None
    vendor: int | None = None
    marks: dict[str, tuple[str, ...]] = pydantic.Field(default_factory=dict)


class Allocation(_Model):
    """A row of a Registry block at `line`, `cells` as a `TableRow`'s. `code`
    is null where the row prints a placeholder; `name` and `abbreviation` are
    unquoted, null for a dash. `type` is the Diameter data type its Type
    cell prints. `documents` are the exported documents its Defined-In cell
    resolves to; `vendor` is an AVP Codes row's, the file's `; Vendor-ID:`."""

    line: int
    cells: tuple[str, ...]
    code: int | None
    name: str | None = None
    abbreviation: str | None = None
    type: ast.DataType | None = None
    documents: tuple[str, ...] = ()
    vendor: int | None = None


class Reservation(_Model):
    """A registry's `; RESERVED first..last` line at `line`."""

    line: int
    first: int
    last: int
    defined_in: tuple[str, ...] = ()
    purpose: str | None = None


class ValueRow(_Model):
    """A Value Table row at `line`. `section` is a result code's own clause,
    `mark` a feature's M/O, `origin` the document a result code's row says
    defines it, and `origin_target` where its token links."""

    line: int
    name: str
    value: int
    section: str | None = None
    mark: str | None = None
    origin: str | None = None
    origin_target: Target | None = None


class EnumEntry(_Model):
    """A line of an Enumerated AVP's body at `line`: a `value` with its
    `name`, or a `reserved`, `void` or `vendor-specific` range `first` to
    `last`. `description` is what the line says of it."""

    line: int
    kind: Literal["value", "reserved", "void", "vendor-specific"]
    name: str | None = None
    first: int
    last: int
    description: str | None = None


class ElementRow(_Model):
    """A row of an Information Elements block at `line`, `cells` as a
    `TableRow`'s: the element's `name` unquoted, null where the block's
    columns are `AVP Cat` (TS 32.299's), the `avps` its mapping cell names
    (`either`: one of them) or the cell as `printed`, its `category`, `M`,
    `C`, `O`, `OM`, `OC` or `-` (not used), null for a blank cell, and
    `depth`, how many levels it is set off under the grouped AVP rows above
    it."""

    line: int
    name: str | None
    cells: tuple[str, ...]
    avps: tuple[str, ...] = ()
    either: bool = False
    printed: str | None = None
    category: ast.Category | None = None
    depth: int = 0


class ResultCodeLine(_Model):
    """A row of a Command Result Codes block at `line`: the code's `name`
    unquoted, and the `value` and `vendor_id` (0 for a Result-Code value) the
    result-code tables give it, null where none does."""

    line: int
    name: str
    value: int | None = None
    vendor_id: int | None = None


class ConstraintQuote(_Model):
    """A sentence an Interpreted Constraints block quotes, at `line`, the
    first of the `> ` lines it is wrapped over, and its lines joined."""

    line: int
    text: str


class ConstraintReference(_Model):
    """An AVP a rule reads beside its own, by `path`, the names from the
    block's scope down to it, or with `root` `request` from the request
    its answer answers, the block's `request_target`, or with `@message`
    from the checked message's top level; with `@header`, `path` is one
    field of the checked message's header (`R`, `P`, `E`, `T`,
    `Application-ID`, `Command-Code`). With `count` true, omitted
    otherwise, `count(PATH)`: how many AVPs the path names. `where`, its
    instance selectors, omitted where it has none."""

    root: Literal["request", "@header", "@message"] | None = None
    path: tuple[str, ...]
    count: bool = False
    where: tuple["ConstraintStepTests", ...] = ()


class ConstraintStepTests(_Model):
    """An instance selector on step `step` of a path: an instance of the
    step's AVP is kept where each of `tests`, a condition on one of its
    members, holds."""

    step: int
    tests: tuple["ConstraintCondition", ...]


class ConstraintValueRange(_Model):
    """A range in a list of items, `low` and `high` included, `high`
    omitted for no bound."""

    low: int
    high: int | None = None


class ConstraintLiteral(_Model):
    """An octet string a rule compares a payload with: `text`, the UTF-8
    octets of its characters, or `hex`, its octets in lower-case
    hexadecimal; `starts`, true where a payload beginning with those octets
    meets it, omitted otherwise."""

    text: str | None = None
    hex: str | None = None
    starts: bool = False


# One item of a list: a number, a name, a range, or an octet literal.
ConstraintItem = int | str | ConstraintValueRange | ConstraintLiteral


class ConstraintCondition(ConstraintReference):
    """A predicate's condition: the AVP `root` and `path` name present,
    holding `value` (a number, a name, a `ConstraintLiteral`, or the value
    of the AVP a `ConstraintReference` names), holding one of `values`
    (numbers, names and `ConstraintValueRange`s, or literals), or with `bit`
    set, a number or a name; with `negated`, not so."""

    value: int | str | ConstraintReference | ConstraintLiteral | None = None
    bit: int | str | None = None
    values: tuple[ConstraintItem, ...] = ()
    negated: bool = False


# The selectors a reference holds are conditions, defined after it.
ConstraintStepTests.model_rebuild()
ConstraintReference.model_rebuild()
ConstraintCondition.model_rebuild()


class ConstraintIpFilterEnd(_Model):
    """What one end of an `ip-filter` may hold: an address always, the
    `keywords` among `any` and `assigned`, and `ports` of that form
    (`ports`, a list of ports and ranges; `port-or-range`; `port`)."""

    keywords: tuple[ast.IpFilterKeyword, ...] = (
        ast.IpFilterKeyword.ANY,
        ast.IpFilterKeyword.ASSIGNED,
    )
    ports: ast.IpFilterPorts = ast.IpFilterPorts.PORTS


class ConstraintIpFilter(_Model):
    """How a clause restricts an `ip-filter`: the one `direction` it takes,
    omitted for either, and its `source` and `destination` ends."""

    direction: ast.IpFilterDirection | None = None
    source: ConstraintIpFilterEnd = ConstraintIpFilterEnd()
    destination: ConstraintIpFilterEnd = ConstraintIpFilterEnd()


class ConstraintRule(_Model):
    """A rule of an Interpreted Constraints block at `line`, a rule wrapped
    over several lines at its first, by `kind`, as
    the dictionary's `Rule`: `length` has `unit`, `low` and `high`; `range`
    `low` and `high`; `exclude` `values`; `encoding` `codec`, and an
    `element`'s `document`, `clause` and `element`, with `element_entry`,
    the element registry's entry for it, omitted where it has none, and an
    `ip-filter`'s `filter`, its further restrictions, omitted where it has
    none;
    `present-if`,
    `absent-if`, `requires` and `excludes` their `conditions`, alternatives,
    each conditions joined by `and`;
    `default` its `value`; `bits` its `relation` and `bits`; `members` its
    `relation`, `members` and `conditions`, none where it always holds;
    `values` its `values` and `conditions`;
    `equals` its `reference`; `occurs` its `low`, `high` and `conditions`,
    none where it always holds; `members-total` its `low`, `high` (omitted
    for no bound) and `conditions`, as `occurs`; `flag` its `avp_flag`,
    `relation`, `deep` and `conditions`; `unique`, `absent`, `present` and
    `text-only` nothing. A `length`, `range`, `exclude`, `encoding`, `bits`
    or `equals` rule has `conditions` too, those after its `if`, omitted
    where it always holds; `differs`, `at-most`, `at-least` and `below`
    their `reference` and `conditions`, as `equals`."""

    line: int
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
    unit: ast.LengthUnit | None = None
    low: int | None = None
    high: int | None = None
    values: tuple[ConstraintItem, ...] = ()
    codec: ast.Codec | None = None
    document: str | None = None
    clause: str | None = None
    element: str | None = None
    element_entry: ElementEntry | None = None
    filter: ConstraintIpFilter | None = None
    conditions: tuple[tuple[ConstraintCondition, ...], ...] = ()
    value: int | str | None = None
    relation: ast.BitsRelation | None = None
    bits: tuple[int, ...] = ()
    members: tuple[str, ...] = ()
    reference: ConstraintReference | None = None
    avp_flag: Literal["M"] | None = None
    deep: bool = False


class ConstraintReading(_Model):
    """Quotes and the rules read from them. `partial` is true where the
    reading ends in `partial`, the quotes stating more than the rules check,
    and omitted otherwise."""

    quotes: tuple[ConstraintQuote, ...]
    rules: tuple[ConstraintRule, ...]
    partial: bool = False


class Block(_Model):
    """A `; Type:` block of a file: lines `line` (its `; Type:` line) to
    `last`, comments included. `fields` holds its other directives as printed,
    `Name` to `Applies-To`; `name` and `abbreviation` are what its `; Name:`
    or `; AVP:` names. What else it holds depends on `type`:

    - `rule` for a Message, Answer Message or Grouped AVP, with `command` for
      a Message and `avp` for a Grouped AVP, whose `fields` hold `Reprints`
      where it reprints another document's rule; a Message's `described_by`
      lists the Information Elements blocks that describe it, in any
      document (TS 29.228's describe TS 29.229's commands), and its
      `constrained_by` the Interpreted Constraints blocks of other
      documents holding on it (`command_target`), in document order then
      line order;
    - `avp` and `values` for an Enumerated AVP;
    - `columns` and `rows` for an AVP Table or Reused AVPs block;
    - `columns`, `allocations` and `reservations` for a Registry;
    - `value_kind`, `feature_list_id`, `application`, `avp_target` and
      `value_rows` for a Value Table, `avp_target` being where its `; AVP:`
      line links;
    - `columns`, `element_rows` and `described` for an Information Elements
      block, `name` being the command it describes and `described` where the
      model finds that command, none where the block names none or several
      applications print it;
    - `result_codes` and `described` for a Command Result Codes block,
      `name` being the command whose answer it lists codes of and
      `described` where the model finds that command, as an Information
      Elements block's;
    - `interpreted`, `avp_target` and `readings` for an Interpreted
      Constraints block, `name` being the AVP it constrains, `avp_target`
      where its `; AVP:` line links, `request_target` where the request
      its rules read is printed, for a block scoped to an answer whose
      rules read one, and `fields` its scope (`Command`, `Application-ID`,
      `Command-Section`, `Request-Section`, `Within` or `Messages`) and
      `Versions`.
      `interpreted` is true only here: a person read the block in the
      clause's prose, and no document prints it as structure.
      `quoted_from_pdf` is true for a hand transcription's block, its quotes
      held to the text of the PDF the document was copied from.
      `command_target` is where the command is printed for a block whose
      `Command` names another document's, one the file's Information
      Elements blocks describe (TS 29.228's on TS 29.229's Cx commands):
      the block holds on that print as if its document had written it,
      `request_target` then being that document's request; null for a
      block on its own file's command or on none. That print's Message
      block lists it in `constrained_by`.

    `commands` marks where its lines name a command.
    """

    type: str
    line: int
    last: int
    section: str
    page: int | None
    fields: dict[str, str]
    name: str | None = None
    abbreviation: str | None = None
    rule: Rule | None = None
    command: Command | None = None
    avp: AvpHeader | None = None
    values: tuple[EnumEntry, ...] = ()
    columns: tuple[str, ...] = ()
    rows: tuple[TableRow, ...] = ()
    allocations: tuple[Allocation, ...] = ()
    reservations: tuple[Reservation, ...] = ()
    value_kind: ast.ValueKind | None = None
    feature_list_id: int | None = None
    application: str | None = None
    avp_target: Target | None = None
    value_rows: tuple[ValueRow, ...] = ()
    element_rows: tuple[ElementRow, ...] = ()
    result_codes: tuple[ResultCodeLine, ...] = ()
    described: tuple[Target, ...] = ()
    described_by: tuple[ElementTableRef, ...] = ()
    interpreted: bool = False
    quoted_from_pdf: bool = False
    readings: tuple[ConstraintReading, ...] = ()
    within_path: tuple[str, ...] = ()
    request_target: Target | None = None
    command_target: Target | None = None
    constrained_by: tuple[ConstraintRef, ...] = ()
    commands: tuple[CommandSpan, ...] = ()


class DocumentSummary(_Model):
    """A document as the index lists it. `path` and `raw` are its files in the
    export; `raw` is null for a corpus with no raw mirror. `pinned` says why an
    older release is held. `interfaces` are the Diameter interfaces or
    reference points it specifies, or an RFC's application, from the corpus's
    `interfaces.toml`: empty for none, null where the corpus does not say."""

    id: str
    path: str
    raw: str | None
    reference: str
    specification: str
    version: str | None
    publisher: Literal["3GPP", "3GPP2", "ETSI", "IETF", "OMA", "oneM2M", "Private"]
    release: int | None
    title: str
    pinned: str | None
    interfaces: tuple[str, ...] | None
    source: Source


class Document(DocumentSummary):
    """`documents/<id>.json`: one corrected file, with what the page shows of
    it. `corrections` is keyed by citation, `TS29.272.py#area-scope-code`
    or an interpretation's `TS29.272.dadx#imei-digits`.
    `blocks` are its `; Type:` blocks in file order, by index into `lines`.
    `bases` are the documents its header's `; Bases:` line names, by `id`,
    in the line's order, each the copy the line's link goes to; a base the
    export holds no copy of is left out."""

    schema_version: _Version
    bases: tuple[str, ...]
    sections: tuple[Section, ...]
    lines: tuple[Line, ...]
    blocks: tuple[Block, ...]
    corrections: dict[str, Correction]
    holes: tuple[Hole, ...]
    findings: tuple[Finding, ...]


class RawDocument(_Model):
    """`documents/<id>.raw.json`: the raw mirror of a file, for the raw view,
    with its own `blocks`, by index into its own `lines`."""

    schema_version: _Version
    id: str
    lines: tuple[Line, ...]
    blocks: tuple[Block, ...]


class Index(_Model):
    """`index.json`: what the export is and which documents it holds. `generator`
    marks the directory as an export, which a later export may replace.
    `corpus_version` is null for a corpus other than the installed one.
    `releases` are the 3GPP releases the corpus holds whole, oldest first: a
    document of one of them that `pinned` gives no reason for is that
    release's copy, read as the release reads it."""

    schema_version: _Version
    generator: Literal["seanchai"]
    seanchai_version: str | None
    corpus_version: str | None
    mode: Literal["public", "self-hosted"]
    releases: tuple[int, ...]
    documents: tuple[DocumentSummary, ...]


class AvpIdentity(_Model):
    """An AVP's identity on the wire."""

    kind: Literal["avp"]
    vendor_id: int
    code: int


class CommandIdentity(_Model):
    """A command's identity. `application_id` is the effective one: the header's,
    or for a header printing none the one an Application Scope block covering
    its clause states, named in `application`. `header_application_id` is what
    the header prints, null for a bare one."""

    kind: Literal["command"]
    command_code: int
    application_id: int | None
    header_application_id: int | None
    application: str | None


class ApplicationIdentity(_Model):
    """An application a document names in an Application Scope block."""

    kind: Literal["application"]
    application_id: int


class RegistryIdentity(_Model):
    """A row of a registry table, by the code space it allocates in."""

    kind: Literal["registry"]
    registry: ast.RegistryKind
    code: int


class ElementIdentity(_Model):
    """An information element of a command's table: its category and the
    AVPs it maps to. `command` is the command the table describes, null
    where it names none."""

    kind: Literal["element"]
    category: ast.Category | None
    avps: tuple[str, ...]
    command: str | None


class ValueIdentity(_Model):
    """A name a value table gives a number: `value_kind` says of which sort, and
    `avp` of which AVP; a feature's `application` and `feature_list_id` say which
    list, as the table's caption does."""

    kind: Literal["value"]
    value_kind: ast.ValueKind
    avp: str
    value: int
    application: str | None
    feature_list_id: int | None


class SearchEntry(_Model):
    """A name as one document means it. `target` is where the name is defined,
    null for a hole. `defined_in` is the documents defining it, several for a
    registry row. `abbreviation` is a command's or a registry row's own,
    `wireshark_name` Wireshark's name for an AVP."""

    name: str
    kind: Literal["avp", "command", "application", "registry", "value", "element"]
    document: str
    target: Target | None
    identity: (
        AvpIdentity
        | CommandIdentity
        | ApplicationIdentity
        | RegistryIdentity
        | ValueIdentity
        | ElementIdentity
        | None
    )
    defined_in: tuple[str, ...]
    abbreviation: str | None
    wireshark_name: str | None
    data_type: ast.DataType | None
    across_releases: CrossRelease | None


class Mention(_Model):
    """A non-blank line of a corrected file, with the AVPs it names."""

    document: str
    section: str | None
    line: int
    text: str
    avps: tuple[str, ...]


class Search(_Model):
    """`search.json`: what only the search page needs."""

    schema_version: _Version
    entries: tuple[SearchEntry, ...]
    mentions: tuple[Mention, ...]


class Scope(_Model):
    """The Application Scope block naming a command's application, and for a
    bare header the one stating its id (`Command.application` and
    `application_clause`)."""

    name: str
    section: str


class IndexedCommand(_Model):
    """A Message block, as `commands.json` lists it across the corpus:
    `document` is the document's `id`, `line` its `; Type:` line, `flags` the
    header's in printed order, `header` the id the header prints and
    `application` the effective one."""

    document: str
    name: str
    abbreviation: str | None
    section: str
    page: int | None
    line: int
    code: int
    flags: tuple[ast.CommandFlag, ...]
    header: int | None
    application: int | None
    scope: Scope | None


class IndexedCodeRow(_Model):
    """A Command Codes registry row with a code and a name, at `line` of
    `document`; `defined` is the documents its Defined-In cell resolves to."""

    document: str
    code: int
    name: str
    abbreviation: str | None
    section: str
    page: int | None
    line: int
    table: str | None
    defined: tuple[str, ...]


class Commands(_Model):
    """`commands.json`: every document's commands and Command Codes registry
    rows, in document order, and each application's name by its id as the
    first Application IDs registry naming it prints it, for what a page
    shows of a command another document defines."""

    schema_version: _Version
    commands: tuple[IndexedCommand, ...]
    registry: tuple[IndexedCodeRow, ...]
    applications: dict[str, str]


def dumps(model: pydantic.BaseModel) -> str:
    """Serialise a model as the export writes it: compact, keys sorted, one
    final newline."""
    return _dumps(model)


def json_schema() -> dict[str, Any]:
    """Return the JSON Schema in `schema.json`: one of the export's five
    file kinds, as `dumps` writes them."""
    roots = (Index, Search, Document, RawDocument, Commands)
    _, schema = models_json_schema(
        [(root, "validation") for root in roots], title="Seanchaí export"
    )
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **schema,
        "oneOf": [{"$ref": f"#/$defs/{root.__name__}"} for root in roots],
    }
