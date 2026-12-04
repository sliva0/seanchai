"""The Wireshark plugin's rules: the corpus as a Lua table, and the plugin
file holding them with `core.lua` and `plugin.lua`.

The rules are `seanchai dictionary`'s output as a Lua table: every reading of
every AVP (type, flag rules, members, values), or with some applications
selected those a message of theirs may be held to, the commands keyed by
application id, command code and direction, the `<answer-message>` used with
the E bit, and the result codes the documents name. Beside them, read from the
corpus files (`Places`), is where each rule is written: every document cited,
with its source URL and explorer id, once, and each clause, page and table a
reading, command or answer-message cites.

Where several documents define one command under one application id, each is
a candidate and the plugin reports against the best match. A document that a
newer one in the corpus obsoletes (`; Obsoletes:`, `Model.obsoleted_by`) is
not a candidate.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlparse

from .. import constraints, corpus, dictionary, elements, model
from ..dad import ast, formatter

# The RFC 6733 sections the checks of the header, the AVP framing and the
# data formats cite, with their pages as RFC 6733's table of contents prints
# them: 3 Diameter Header, 4.1 AVP Header, 4.2 Basic AVP Data Formats, 4.3.1
# Common Derived AVP Data Formats, 7.1.3 Protocol Errors, 7.1.4 Transient
# Failures, 7.2 Error Bit.
BASE_SECTIONS = {
    "header": ("3", 34),
    "avp": ("4.1", 41),
    "basic": ("4.2", 43),
    "derived": ("4.3.1", 44),
    "protocol_errors": ("7.1.3", 90),
    "transient_failures": ("7.1.4", 92),
    "error_bit": ("7.2", 95),
}

# RFC 6733 section 7.2's rule, for an E-bit answer to a command no document
# defines.
BASE_ANSWER = "RFC6733/RFC6733:7.2"

# The flag rules a finding reports (core.lua's `check_flags`): a bit clear
# under Must, set under Must not or Should not. May and the application's M
# report nothing.
_REPORTED = ("must", "must_not", "should_not")

# A re-used row's M-bit cell stating each rule.
_M_BIT = {"must": ast.MBitOverride.MUST, "must_not": ast.MBitOverride.MUST_NOT}

# RFC 6733 section 4.1.1, where the model's V rule for an IETF reading no row
# places is written: "A Vendor-ID value of zero (0) corresponds to the
# IETF-adopted AVP values", and the V bit says whether one is present. Its
# page is as the table of contents prints it.
IETF_VENDOR_BIT = ("4.1.1", 42)


def lua_string(text: str) -> str:
    """`text` as a Lua string literal that every Lua from 5.1 reads alike."""
    out = ['"']
    for char in text:
        code = ord(char)
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif code < 32 or code == 127:
            out.append(f"\\{code:03d}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def integer_key(value: int) -> str:
    """An integer as the core compares it (core.lua's `ikey_less`), a Lua
    string of 9 octets, each a three-digit decimal escape: 0x80 and the
    value's 8 octets big-endian for one not negative, 0x7f and those of
    `value + 2**64` for a negative, the big-endian octets of `value + 2**71`
    (docs/consumers.md#integer-keys)."""
    if not -(2**63) <= value < 2**64:
        raise ValueError(f"{value} is beyond every integer type")
    octets = (value + 2**71).to_bytes(9, "big")
    return '"' + "".join(f"\\{octet:03d}" for octet in octets) + '"'


def _octets(data: bytes) -> str:
    """Octets as a Lua string literal every Lua reads alike: printable
    ASCII as itself, every other octet, `"` and `\\` a three-digit decimal
    escape."""
    return (
        '"'
        + "".join(
            chr(octet)
            if 32 <= octet <= 126 and octet not in (34, 92)
            else f"\\{octet:03d}"
            for octet in data
        )
        + '"'
    )


def _range_key(listed: dictionary.ValueRange) -> str:
    """A range as `{low, high}`, keys, `nil` for no high bound."""
    high = "nil" if listed.high is None else integer_key(listed.high)
    return f"{{{integer_key(listed.low)},{high}}}"


def _ast_item(listed: dictionary.Item) -> ast.Item:
    """A dictionary's list item as the file writes it, for its words."""
    if isinstance(listed, dictionary.ValueRange):
        return ast.ValueRange(low=listed.low, high=listed.high)
    if isinstance(listed, dictionary.OctetLiteral):
        return ast.OctetLiteral(text=listed.text, hex=listed.hex, starts=listed.starts)
    return listed


def _items(
    items: Iterable[dictionary.Item], reading: str | None, avp: str, names: _Names
) -> str | None:
    """A list's items as a rule or condition carries them, after a comma:
    `v`, the numbers' keys, names read in `reading`'s values, and `rs`, the
    ranges (`_range_key`); or `x`, the octet literals, each `{o=octets,
    s=true where a prefix, t=words}`. None where a name stands for no
    number."""
    items = list(items)
    literals = [each for each in items if isinstance(each, dictionary.OctetLiteral)]
    if literals:
        entries = ",".join(
            f"{{o={_octets(each.octets)}{',s=true' if each.starts else ''},"
            f"t={lua_string(formatter.listed(_ast_item(each)))}}}"
            for each in literals
        )
        return f",x={{{entries}}}"
    numbers = [
        names.value(reading, avp, each) for each in items if isinstance(each, int | str)
    ]
    if None in numbers:
        return None
    keys = ",".join(integer_key(number) for number in numbers if number is not None)
    ranges = ",".join(
        _range_key(each) for each in items if isinstance(each, dictionary.ValueRange)
    )
    return f",v={{{keys}}}" + (f",rs={{{ranges}}}" if ranges else "")


def _link_kind(entry: corpus.Entry, link: str) -> str:
    """How a place in `entry`'s source is linked to: `rfc` by its section's
    anchor in rfc-editor.org's HTML rendering, `pdf` by `#page=N`, `printed`
    for a PDF whose pages the corpus counts as printed, which a fragment cannot
    reach (a 3GPP2 document numbers its front matter apart: X.S0013-006's
    printed page 8 is the PDF's 14th), and `other` by the document alone."""
    url = urlparse(link)
    path = url.path.lower()
    if entry.reference.startswith("RFC") and path.endswith(".txt"):
        return "rfc"
    if not path.endswith(".pdf"):
        return "other"
    return "printed" if entry.spec.specification.startswith("3GPP2 ") else "pdf"


def _label(entry: corpus.Entry, newest: bool) -> str:
    """`entry`'s name as its cover prints it, "3GPP " left off a TS or TR, and
    the version for an older copy: "TS 29.061", "TS 29.214 V7.12.0"."""
    name = entry.spec.specification.removeprefix("3GPP ")
    if not newest and entry.spec.version is not None:
        name += f" V{entry.spec.version}"
    return name


class Places:
    """Where the corpus prints what the rules hold: each document's source and
    explorer id, and each clause and page a finding cites.

    Documents and citations are numbered in the order first cited, so that
    each is written once into the rules and a rule names it by number."""

    def __init__(self, books: corpus.Corpus) -> None:
        self._copies: dict[str, list[corpus.Entry]] = {}
        for entry in books:  # each reference's copies, newest first
            self._copies.setdefault(entry.reference, []).append(entry)
        # The copy a spelling without a version names, the one in view.
        self._viewed = {entry.reference: entry for entry in books.newest()}
        self._pages: dict[Path, dict[str, int | None]] = {}
        self.documents: dict[Path, tuple[corpus.Entry, int]] = {}
        self.citations: dict[tuple[int, str, int | None, str | None, bool], int] = {}

    def entry(self, document: str) -> corpus.Entry | None:
        """The copy a spelling names: "TS29.061" the one in the corpus's
        release view, "TS32.299 V11.20.0" that version."""
        reference, _, version = document.partition(" V")
        if not version:
            return self._viewed.get(reference)
        copies = self._copies.get(reference, [])
        copies = [each for each in copies if each.spec.version == version]
        return copies[0] if copies else None

    def copies(self, document: str) -> list[corpus.Entry]:
        """Every copy of a document, the one its spelling names first."""
        found = self.entry(document)
        if found is None:
            return []
        rest = self._copies[found.reference]
        return [found, *(each for each in rest if each is not found)]

    def _placed(self, entry: corpus.Entry) -> dict[str, int | None]:
        """Every clause `entry` places something in, with its page: its first
        block there, else the table of its first row there, as the export's
        sections have it."""
        pages = self._pages.get(entry.path)
        if pages is None:
            pages = {}
            for section in entry.spec.sections:
                pages.setdefault(section.source.section, section.source.page)
            for section in entry.spec.sections:
                if isinstance(section, ast.AvpTable | ast.ValueTable):
                    for row in section.rows:
                        if row.section:
                            pages.setdefault(row.section, section.source.page)
            self._pages[entry.path] = pages
        return pages

    def _cite(
        self,
        entry: corpus.Entry,
        clause: str,
        page: int | None,
        table: str | None = None,
    ) -> int:
        if entry.path not in self.documents:
            self.documents[entry.path] = (entry, len(self.documents) + 1)
        shown = clause in self._placed(entry)
        key = (self.documents[entry.path][1], clause, page, table, shown)
        return self.citations.setdefault(key, len(self.citations) + 1)

    def clause(
        self, document: str, clause: str | None, name: str | None = None
    ) -> int | None:
        """The citation of `clause` in `document`, or None where the corpus
        holds no copy placing it. A block named `name` there gives its page."""
        if clause is None:
            return None
        for entry in self.copies(document):
            for section in entry.spec.sections:
                if (
                    name is not None
                    and section.source.section == clause
                    and getattr(section, "name", None) == name
                ):
                    return self._cite(entry, clause, section.source.page)
            placed = self._placed(entry)
            if clause in placed:
                return self._cite(entry, clause, placed[clause])
        return None

    def table_row(self, document: str, name: str) -> int | None:
        """The AVP-table row `document` prints for `name`, as its table's
        clause, page and label, or failing one, its re-used row stating an M
        bit: what places a reading whose table prints no clause column. None
        where it prints neither."""
        for entry in self.copies(document):
            reused = None
            for section in entry.spec.sections:
                if isinstance(section, ast.AvpTable) and any(
                    row.name == name for row in section.rows
                ):
                    source = section.source
                    return self._cite(entry, source.section, source.page, section.table)
                if (
                    reused is None
                    and isinstance(section, ast.ReusedAvps)
                    and any(
                        row.name == name and row.m_bit is not None
                        for row in section.rows
                    )
                ):
                    reused = section
            if reused is not None:
                source = reused.source
                return self._cite(entry, source.section, source.page, reused.table)
        return None

    def flag_row(
        self, document: str, name: str, flag: ast.AvpFlag, rule: str
    ) -> int | None:
        """The table in `document` whose row for `name` puts `flag` under
        `rule` (`must`, `must_not`, `should_not`): an AVP-table row's flag
        cells, else, for M, a re-used row's M-bit cell (`MUST` for must,
        `MUST-NOT` for must not). None where no row of that copy says so."""
        entry = self.entry(document)
        if entry is None:
            return None
        m_bit = _M_BIT.get(rule) if flag is ast.AvpFlag.MANDATORY else None
        reused = None
        for section in entry.spec.sections:
            if isinstance(section, ast.AvpTable) and any(
                row.name == name and flag in getattr(row.flag_rules, rule)
                for row in section.rows
            ):
                source = section.source
                return self._cite(entry, source.section, source.page, section.table)
            if (
                reused is None
                and m_bit is not None
                and isinstance(section, ast.ReusedAvps)
                and any(row.name == name and row.m_bit is m_bit for row in section.rows)
            ):
                reused = section
        if reused is None:
            return None
        source = reused.source
        return self._cite(entry, source.section, source.page, reused.table)

    def flag_table(self, document: str, clause: str, table: str) -> int | None:
        """The AVP table or re-used table `table` of `document`'s `clause`,
        as its clause, page and label; failing one, the clause."""
        entry = self.entry(document)
        if entry is None:
            return None
        for section in entry.spec.sections:
            if (
                isinstance(section, ast.AvpTable | ast.ReusedAvps)
                and section.source.section == clause
                and section.table == table
            ):
                return self._cite(entry, clause, section.source.page, table)
        return self.clause(document, clause)

    def table(self, table: dictionary.ValueTable | model.ValueTable) -> int | None:
        """A value table, as its block's clause, page and label."""
        document = table.reference
        if table.version is not None:
            document += f" V{table.version}"
        entry = self.entry(document)
        if entry is None:
            return None
        return self._cite(entry, table.section, table.page, table.table)

    def constraint(self, constraint: dictionary.Constraint) -> int | None:
        """An Interpreted Constraints block, as its clause, page and the
        table its quotes are in."""
        document = constraint.reference
        if constraint.version is not None:
            document += f" V{constraint.version}"
        entry = self.entry(document)
        if entry is None:
            return None
        return self._cite(entry, constraint.section, constraint.page, constraint.table)

    def base(self, clause: str, page: int) -> int | None:
        """A section of RFC 6733, the base protocol."""
        entry = self.entry(ast.BASE_PROTOCOL)
        return None if entry is None else self._cite(entry, clause, page)

    def lua(self) -> list[str]:
        """The documents and citations as Lua lines: `docs[n]` is reference,
        label, explorer id, source URL and link kind (`_link_kind`);
        `cites[n]` is document number, clause, page or false, table or
        false, and `true` for a clause the corpus places nothing in, where
        the explorer has nothing to go to."""
        lines = []
        for entry, number in self.documents.values():
            newest = self._copies[entry.reference][0] is entry
            link = str(entry.spec.link or entry.spec.transcribed or "")
            kind = _link_kind(entry, link)
            if kind == "rfc":
                # rfc-editor.org's HTML rendering anchors every section as
                # `#section-7.2`; the plain text has no anchors.
                link = link.removesuffix(".txt") + ".html"
            fields = [
                entry.reference,
                _label(entry, newest),
                entry.path.stem,  # the explorer's id: seanchai.export.document_id
                link,
                kind,
            ]
            lines.append(f"docs[{number}]={{{','.join(map(lua_string, fields))}}}")
        for (document, clause, page, table, shown), number in self.citations.items():
            fields = [str(document), lua_string(clause), str(page or "false")]
            if table is not None or not shown:
                fields.append("false" if table is None else lua_string(table))
            if not shown:
                fields.append("true")
            lines.append(f"cites[{number}]={{{','.join(fields)}}}")
        return lines


def _cited(field: str, number: int | None) -> list[str]:
    return [] if number is None else [f"{field}={number}"]


def _flag_documents(avp: dictionary.Avp) -> list[str]:
    """The documents whose rows may state `avp`'s flag rules, in the order the
    model ranks them (docs/consumers.md): the one the reading is read through
    (its AVP-table rows, then its re-used rows' M-bit cells), the one that
    completed them, then the defining document."""
    documents = [avp.read_through]
    documents += [
        document
        for missing, document in avp.completed_by
        if missing == corpus.Missing.FLAG_RULES
    ]
    defined = avp.defined_in
    if avp.read_through.partition(" V")[0] == defined:
        defined = avp.read_through  # the copy, where an older one is read
    documents.append(defined)
    return list(dict.fromkeys(documents))


def _flag_letters(values: Iterable[str]) -> str:
    return lua_string("".join(sorted(values)))


def _body(members: Iterable[dictionary.Member]) -> str:
    """A body as `b(wildcard, m(...), ...)`, with members by reading id and
    holes and placeholders marked as such.

    `wildcard` is the `* [ AVP ]` line's `{min, max}`, or `false` where the body
    has none. RFC 6733's `Failed-AVP` is `1* { AVP }`: any AVP, at least one."""
    wildcard = "false"
    entries = []
    for member in members:
        maximum = -1 if member.max_occurs is None else member.max_occurs
        if member.kind == "wildcard":
            wildcard = f"{{min={member.min_occurs},max={maximum}}}"
            continue
        if member.kind == "avp":
            assert member.avp is not None
            entries.append(
                f"m({lua_string(member.avp)},{lua_string(member.name)},"
                f"{lua_string(member.presence.value)},{member.min_occurs},{maximum})"
            )
        else:
            reason = member.hole if member.kind == "hole" else "undefined"
            entries.append(
                f"u({lua_string(member.name)},{lua_string(reason or member.kind)},"
                f"{lua_string(member.presence.value)},{member.min_occurs},{maximum})"
            )
    return f"b({wildcard},{{{','.join(entries)}}})"


def _flag_places(avp: dictionary.Avp, places: Places) -> dict[str, int | None]:
    """Where each flag rule of `avp` a finding can report (Must, Must not,
    Should not) is written, by letter: the first of `_flag_documents` whose
    row states that rule for that bit (`Places.flag_row`), so that no cited
    cell says otherwise. Where none does, the rule is a default the model
    applies: an IETF reading's V under Must not cites RFC 6733 section 4.1.1
    (`_flags._ietf_rules`), anything else the reading's own clause, with no
    table. None where nothing places even that."""
    documents = _flag_documents(avp)
    found: dict[str, int | None] = {}
    for flag in ast.AvpFlag:
        for rule in _REPORTED:
            if flag not in getattr(avp.flag_rules, rule):
                continue
            for document in documents:
                if (at := places.flag_row(document, avp.name, flag, rule)) is not None:
                    break
            else:
                if (
                    flag is ast.AvpFlag.VENDOR
                    and rule == "must_not"
                    and avp.vendor_id == ast.IETF_VENDOR
                ):
                    at = places.base(*IETF_VENDOR_BIT)
                else:
                    at = places.clause(documents[-1], avp.section, avp.name)
            found[flag.value] = at
    return found


def _avp_citations(avp: dictionary.Avp, places: Places) -> list[str]:
    """`at`, the clause defining the reading (its Grouped AVP rule, its
    Enumerated values, or the clause its table row names), and `flags_at`,
    where its reported flag rules are written (`_flag_places`): one number
    where every bit cites one place, else a number per letter."""
    document = avp.defined_in
    if avp.read_through.partition(" V")[0] == avp.defined_in:
        document = avp.read_through  # the copy, where an older one is read
    # A table printing no clause column (TS 32.299's) is all that places it.
    at = places.clause(document, avp.section, avp.name) or places.table_row(
        document, avp.name
    )
    cited = {
        letter: each
        for letter, each in _flag_places(avp, places).items()
        if each is not None
    }
    numbers = set(cited.values())
    if len(numbers) == 1:
        return [*_cited("at", at), f"flags_at={numbers.pop()}"]
    letters = ",".join(f"{letter}={number}" for letter, number in cited.items())
    return [*_cited("at", at), *([f"flags_at={{{letters}}}"] if cited else [])]


_FLAG_CELLS = ("must", "may", "should_not", "must_not")


def _stated_flags(
    section: ast.Section,
) -> Iterable[tuple[str, ast.AvpFlag, str]]:
    """Each bit a table's rows put under a rule, with the AVP's name: an AVP
    table's flag cells, and a re-used row's M-bit cell."""
    if isinstance(section, ast.AvpTable):
        for row in section.rows:
            for rule in _FLAG_CELLS:
                for flag in getattr(row.flag_rules, rule):
                    yield row.name, flag, rule
    elif isinstance(section, ast.ReusedAvps):
        for row in section.rows:
            for rule, cell in _M_BIT.items():
                if row.m_bit is cell:
                    yield row.name, ast.AvpFlag.MANDATORY, rule


def _stated(avp: dictionary.Avp, holding: _Holding) -> list[str]:
    """`stated`, the documents in whose commands a bit's rule holds where a
    `* [ AVP ]` admits the AVP (`_Holding.stated`)."""
    letters = [
        f"{flag}={{{','.join(f'[{lua_string(each)}]=true' for each in found)}}}"
        for flag, found in holding.stated(avp).items()
    ]
    return [f"stated={{{','.join(letters)}}}"] if letters else []


class _Holding:
    """Whose messages the rules of a reading's document hold in, where a body
    admits the AVP only through its `* [ AVP ]`."""

    def __init__(self, resolved: model.Model, places: Places) -> None:
        # The documents printing commands, with their application ids; any
        # other, and RFC 6733, is every application's.
        self.documents = dictionary.document_applications(resolved)
        held = dictionary.rule_applications(resolved)
        self._readings = {
            dictionary.avp_id(resolved, avp): held(avp)
            for avp in dictionary.every_reading(resolved)
        }
        # The documents printing commands whose rows, in any copy of them, put
        # each AVP's M or P bit under each rule.
        self._stating: dict[tuple[str, ast.AvpFlag, str], set[str]] = defaultdict(set)
        for document in self.documents:
            for entry in places.copies(document):
                for section in entry.spec.sections:
                    for name, flag, rule in _stated_flags(section):
                        avp = resolved.resolve(
                            document, name, version=entry.spec.version
                        )
                        if avp is not None:
                            identity = f"{avp.vendor_id}:{avp.code}"
                            self._stating[identity, flag, rule].add(document)

    def applications(self, identifier: str) -> frozenset[int]:
        """The applications a reading is of (`dictionary.rule_applications`)."""
        return self._readings.get(identifier, frozenset())

    def stated(self, avp: dictionary.Avp) -> dict[str, list[str]]:
        """The documents that state `avp`'s rule for its M and for its P bit, by
        letter: those printing a command under an application it is of, with a
        row putting the bit of that AVP under that rule, whatever else is read
        for it there. The table of any other is not asked of the AVP where a
        `* [ AVP ]` admits it."""
        identity = avp.id.partition("@")[0]
        applications = self.applications(avp.id)
        found = {}
        for flag in (ast.AvpFlag.MANDATORY, ast.AvpFlag.PROTECTED):
            for rule in _FLAG_CELLS:
                documents = [
                    document
                    for document in sorted(
                        self._stating.get((identity, flag, rule), ())
                    )
                    if self.documents[document] & applications
                ]
                if flag in getattr(avp.flag_rules, rule) and documents:
                    found[flag.value] = documents
        return found

    def loose(self, constraint: dictionary.Constraint) -> str | None:
        """What of a constraint a reading carries holds of an AVP a `* [ AVP ]`
        admits: `open`, all but what it says of the M flag, of a document
        printing no command or RFC 6733; `general`, its rules on what the AVP's
        value is wherever it goes (`constraints.general`), of a block with no
        scope, which the core holds where the document defines the AVP
        (`held_cons`); None, nothing, but in the document's own commands. A block within
        a grouped AVP may say what an application's interface sends in it (TS
        29.272 clause 7.3.37, "cannot be sent over S6a/S6d")."""
        if constraint.reference not in self.documents:
            return "open"
        return "general" if constraint.within is None else None

    def lua(self) -> list[str]:
        """The documents' applications, `applications[document]={[id]=true}`."""
        return [
            f"applications[{lua_string(document)}]={_ids(held)}"
            for document, held in sorted(self.documents.items())
        ]


def _ids(applications: Iterable[int]) -> str:
    return "{" + ",".join(f"[{each}]=true" for each in sorted(applications)) + "}"


def _avp(
    avp: dictionary.Avp,
    places: Places,
    names: _Names,
    constraints: dict[str, list[dictionary.Constraint]],
    holding: _Holding,
) -> str:
    rules = avp.flag_rules
    applications = holding.applications(avp.id)
    parts = [
        f"name={lua_string(avp.name)}",
        f"type={lua_string(avp.data_type.value)}",
        f"defined_in={lua_string(avp.defined_in)}",
        f"read_through={lua_string(avp.read_through)}",
        "flags={"
        f"must={_flag_letters(rules.must)},"
        f"may={_flag_letters(rules.may)},"
        f"should_not={_flag_letters(rules.should_not)},"
        f"must_not={_flag_letters(rules.must_not)},"
        f"application={_flag_letters(rules.application_defined)}"
        "}",
        *_avp_citations(avp, places),
        *_stated(avp, holding),
        *([f"apps={_ids(applications)}"] if applications else []),
    ]
    if avp.kind == "grouped":
        parts.append(f"members={_body(avp.members)}")
    if avp.kind == "enumerated":
        values = [each.value for each in avp.values if each.kind == "value"]
        ranges = [
            f"{{{lua_string(each.kind)},{each.first},{each.last}}}"
            for each in avp.values
            if each.kind != "value"
        ]
        parts.append("values={" + ",".join(f"[{value}]=true" for value in values) + "}")
        parts.append("ranges={" + ",".join(ranges) + "}")
        if not values:
            # A clause citing its values elsewhere, which no correction
            # supplied (TS 29.272's Report-Interval): any number may be one.
            parts.append("values_open=true")
    # Interpreted constraints: the reading's own, and its members'. With no
    # scope a path starts at the AVP itself.
    own = [
        found
        for each in constraints.get(avp.id, ())
        if each.within is None
        and each.messages is None
        and (
            found := _constraint(
                each,
                places,
                names,
                {avp.name: avp.id},
                avp,
                loose=holding.loose(each),
            )
        )
        is not None
    ]
    if own:
        parts.append(f"cons={{{','.join(own)}}}")
    members = _scoped(
        (each for each in constraints.get(avp.id, ()) if each.within == avp.name),
        places,
        names,
        avp.members,
        loose=holding.loose,
    )
    if members is not None:
        parts.append(f"member_cons={members}")
    return "{" + ",".join(parts) + "}"


class _Names:
    """The numbers a condition's value and bit names stand for: an
    Enumerated reading's values, the result codes and bits the value tables
    give a name or a reading, and an integer AVP's values its `values`
    tables name (TS 29.336's Monitoring-Type, an Unsigned32)."""

    def __init__(self, built: dictionary.Dictionary, resolved: model.Model) -> None:
        self.built = built
        self.resolved = resolved
        # The document whose rules are being written, its reference and
        # version.
        self.document: tuple[str, str | None] = ("", None)
        self.avps = {avp.id: avp for avp in built.avps}
        # The data types of each identity whose readings are of several.
        types: dict[str, set[ast.DataType]] = defaultdict(set)
        for avp in built.avps:
            types[avp.id.partition("@")[0]].add(avp.data_type)
        self.contested = {
            identity: found for identity, found in types.items() if len(found) > 1
        }
        # The element registry's entries the rules name, numbered as met.
        self.elements: dict[elements.Element, int] = {}
        self.codes: dict[str, dict[str, int]] = defaultdict(dict)
        # And a document's own, by its reference and version, which its rules
        # mean first (TS 29.338's DIAMETER_ERROR_ABSENT_USER is 5550, TS
        # 29.173's 4201).
        self.codes_of: dict[tuple[str, str | None, str], dict[str, int]] = defaultdict(
            dict
        )
        self.bits: dict[str, dict[str, int]] = defaultdict(dict)
        # By identity, vendor and code, as the tables name the AVP.
        self.named: dict[str, dict[str, int]] = defaultdict(dict)
        for table in built.value_tables:
            if table.kind.value == "result-codes":
                for row in table.rows:
                    self.codes[table.avp].setdefault(row.name, row.value)
                    self.codes_of[table.reference, table.version, table.avp].setdefault(
                        row.name, row.value
                    )
            elif table.kind.value == "bits":
                for identifier in table.avp_ids:
                    for row in table.rows:
                        self.bits[identifier].setdefault(row.name, row.value)
            elif table.kind.value == "values":
                for identifier in table.avp_ids:
                    for row in table.rows:
                        self.named[identifier.partition("@")[0]].setdefault(
                            row.name, row.value
                        )

    def value(self, avp: str | None, name: str, value: int | str) -> int | None:
        if isinstance(value, int):
            return value
        reading = None if avp is None else self.avps.get(avp)
        if reading is not None:
            for each in reading.values:
                if each.kind == "value" and each.name == value:
                    return each.value
            if (
                reading.data_type is not ast.DataType.ENUMERATED
                and (
                    found := self.named.get(reading.id.partition("@")[0], {}).get(value)
                )
                is not None
            ):
                return found
        own = self.codes_of.get((*self.document, name), {}).get(value)
        return self.codes.get(name, {}).get(value) if own is None else own

    def contested_type(self, name: str, reading: str | None) -> str | None:
        """Of an AVP of a contested identity, the data type the rules being
        written read its value as: its reading's, where their document reads
        the AVP so too, else `?`, which no reading is of; None for any other
        AVP, whose one type every reading is of."""
        if reading is None or reading.partition("@")[0] not in self.contested:
            return None
        found = self.avps[reading]
        document, version = self.document
        own = self.resolved.resolve(document, name, version=version)
        if (
            own is not None
            and own.identity == (found.vendor_id, found.code)
            and own.data_type is not found.data_type
        ):
            return "?"
        return found.data_type.value

    def contested_lua(self) -> list[str]:
        """The contested identities, `contested[identity]` `"Grouped"` where
        that is one of its types, else true."""
        return [
            f"contested[{lua_string(identity)}]="
            + (lua_string("Grouped") if ast.DataType.GROUPED in types else "true")
            for identity, types in sorted(self.contested.items())
        ]

    def admit(self, *documents: tuple[str, str | None]) -> Callable[[str], str | None]:
        """What a body's `* [ AVP ]` admits by a name, as `documents`, each with
        its version, a command's, then the block's, mean it
        (`dictionary.admitted_avp`)."""

        def admit(name: str) -> str | None:
            found = dictionary.admitted_avp(self.resolved, name, documents)
            if found is None:
                return None
            identifier = dictionary.avp_id(self.resolved, found)
            return identifier if identifier in self.avps else None

        return admit

    def bit(self, avp: str | None, which: int | str) -> int | None:
        if isinstance(which, int):
            return which
        return None if avp is None else self.bits.get(avp, {}).get(which)

    def element(self, entry: elements.Element) -> int:
        """`entry`'s number in the rules' `elements`."""
        return self.elements.setdefault(entry, len(self.elements) + 1)

    def element_lines(self) -> list[str]:
        return [
            f"elements[{number}]={_element(entry)}"
            for entry, number in self.elements.items()
        ]


def _element(entry: elements.Element) -> str:
    """An element registry entry as `{said=, read=, check=, c={...}}`: the
    element as its rule names it, the documents read, its checks in words
    and the checks, each `{s=shape, ...}` (docs: core.lua's
    `element_problem`)."""
    shapes = []
    for shape in entry.checks:
        match shape:
            case elements.Octets():
                shapes.append(
                    f"{{s='octets',lo={shape.low}{_bound('hi', shape.high)},"
                    f"t={lua_string(shape.bounds_text())}}}"
                )
            case elements.Plmn():
                shapes.append(f"{{s='plmn',o={shape.octet}}}")
            case elements.Field():
                allowed = ",".join(f"{{{low},{high}}}" for low, high in shape.allowed)
                last = shape.octet if shape.last is None else shape.last
                shapes.append(
                    f"{{s='field',o={shape.octet},l={last},hi={shape.high},"
                    f"lo={shape.low},w={shape.width},a={{{allowed}}},"
                    f"p={lua_string(f'{shape.place()} ({shape.name})')},"
                    f"t={lua_string(shape.allowed_text())}}}"
                )
            case elements.OneBit():
                shapes.append(f"{{s='onebit',o={shape.octet}}}")
            case elements.Integer():
                shapes.append(
                    f"{{s='integer'{_key_bound('lo', shape.low)}"
                    f"{_key_bound('hi', shape.high)},"
                    f"t={lua_string(shape.bounds_text())}}}"
                )
            case elements.Tbcd():
                shapes.append(f"{{s='tbcd',o={shape.first}}}")
            case elements.Fqdn():
                patterns = ",".join(
                    lua_string(shape.lua(each)) for each in shape.templates
                )
                said = "not " + shape.forms()
                shapes.append(f"{{s='fqdn',p={{{patterns}}},t={lua_string(said)}}}")
    read = ", ".join(dict.fromkeys(source.read() for source in entry.sources))
    return (
        f"{{said={lua_string(entry.cited())},read={lua_string(read)},"
        f"check={lua_string(entry.said())},c={{{','.join(shapes)}}}}}"
    )


def _rule(
    rule: dictionary.Rule,
    constraint: dictionary.Constraint,
    names: _Names,
    terms: _Terms,
    subject: dictionary.Avp | None,
) -> str | None:
    """One rule as `_constraint` writes it, or None where it is left out."""
    kind = rule.kind
    # A value rule's conditions after `if`; one whose conditions do
    # not resolve is left out.
    guard = (
        _guard(rule, constraint, terms)
        if kind in ("length", "range", "exclude", "encoding", "bits")
        else ""
    )
    if guard is None:
        return None
    if kind == "length":
        assert rule.unit is not None
        return (
            f"{{k='length',u={lua_string(rule.unit.value)}"
            f"{_bound('lo', rule.low)}{_bound('hi', rule.high)}{guard}}}"
        )
    elif kind == "range":
        return (
            f"{{k='range'{_key_bound('lo', rule.low)}"
            f"{_key_bound('hi', rule.high)}{guard}}}"
        )
    elif kind == "exclude":
        listed = _items(
            rule.values,
            None if subject is None else subject.id,
            constraint.avp,
            names,
        )
        if listed is not None:
            return f"{{k='exclude'{listed}{guard}}}"
    elif kind == "encoding":
        assert rule.codec is not None
        if rule.codec is not ast.Codec.ELEMENT:
            return (
                f"{{k='encoding',codec={lua_string(rule.codec.value)}"
                f"{_ip_filter(rule.filter)}{guard}}}"
            )
        elif (
            rule.document is not None
            and (entry := elements.lookup(rule.document, rule.clause, rule.element))
            is not None
            and entry.checks
        ):
            return f"{{k='element',e={names.element(entry)}{guard}}}"
    elif kind == "bits":
        assert rule.relation is not None
        numbers = ",".join(str(each) for each in rule.bits)
        return (
            f"{{k='bits',r={lua_string(rule.relation.value)},b={{{numbers}}}{guard}}}"
        )
    elif kind == "default":
        # What an absent AVP is read as: nothing on the wire breaks it.
        return None
    elif kind == "members":
        assert rule.relation is not None
        if subject is None:
            return None
        held = {
            member.name: member.avp.partition("@")[0]
            for member in subject.members
            if member.avp is not None
        }
        if any(name not in held for name in rule.members):
            return None
        identities = ",".join(lua_string(held[name]) for name in rule.members)
        # Where it holds under conditions, those as a predicate's.
        conditions = _alternatives(rule, constraint, terms)
        if conditions is None:
            return None
        tested = f",c={{{','.join(conditions)}}}" if conditions else ""
        return (
            f"{{k='members',r={lua_string(rule.relation.value)},"
            f"m={{{identities}}}{tested}}}"
        )
    elif kind == "members-total":
        # Where it holds under conditions, those as a predicate's.
        conditions = _alternatives(rule, constraint, terms)
        if conditions is not None:
            tested = f",c={{{','.join(conditions)}}}" if conditions else ""
            return (
                f"{{k='members-total'{_bound('lo', rule.low)}"
                f"{_bound('hi', rule.high)}{tested}}}"
            )
    elif kind == "unique":
        # Checked by the body holding the grouped AVPs the scope names,
        # on the AVP its body lists or admits through `* [ AVP ]`.
        sibling = terms.siblings.get(constraint.avp)
        if sibling is None and None in terms.wild:
            sibling = terms.admit(constraint.avp)
        if sibling is not None:
            return (
                f"{{k='unique',i={lua_string(sibling.partition('@')[0])}"
                f"{_typed(constraint.avp, sibling, names)}}}"
            )
    elif kind == "absent":
        return "{k='absent'}"
    elif kind == "present":
        # Of a scope's members, which the predicates check.
        return "{k='present'}"
    elif kind in ("equals", "differs", "at-most", "at-least", "below"):
        related = _relation(rule, constraint, terms, subject)
        if related is not None:
            return related
    elif kind == "flag":
        conditions = _alternatives(rule, constraint, terms)
        if conditions is not None:
            reads = any(
                each.root == ast.Root.REQUEST
                or (
                    isinstance(each.value, dictionary.Reference)
                    and each.value.root == ast.Root.REQUEST
                )
                for conjunction in rule.conditions
                for each in conjunction
            )
            tested = f",c={{{','.join(conditions)}}}" if conditions else ""
            setting = "true" if rule.relation is ast.BitsRelation.SET else "false"
            return (
                f"{{k='flag',set={setting}{',deep=true' if rule.deep else ''}"
                f"{tested}{',q=true' if reads else ''}}}"
            )
    elif kind != "text-only":
        conditions = _alternatives(rule, constraint, terms)
        listed = (
            _items(
                rule.values,
                None if subject is None else subject.id,
                constraint.avp,
                names,
            )
            if kind == "values"
            else ""
        )
        if conditions is not None and listed is not None:
            said = ", ".join(formatter.listed(_ast_item(each)) for each in rule.values)
            values = (
                f"{listed},lt={lua_string(said)}"
                if kind == "values"
                else f"{_bound('lo', rule.low)}{_bound('hi', rule.high)}"
                if kind == "occurs"
                else ""
            )
            reads = any(
                each.root == ast.Root.REQUEST
                or (
                    isinstance(each.value, dictionary.Reference)
                    and each.value.root == ast.Root.REQUEST
                )
                for conjunction in rule.conditions
                for each in conjunction
            )
            # An occurs or values rule with no condition holds
            # always: no `c`.
            tested = f",c={{{','.join(conditions)}}}" if conditions else ""
            return (
                f"{{k={lua_string(kind)}{values}{tested}{',q=true' if reads else ''}}}"
            )
    return None


def _typed(name: str, reading: str | None, names: _Names) -> str:
    """`kt`, after a comma, what a term or a unique rule's member of a contested
    identity is read as (`_Names.contested_type`); nothing for any other."""
    found = names.contested_type(name, reading)
    return "" if found is None else f",kt={lua_string(found)}"


def _untyped(
    rule: dictionary.Rule, subject: dictionary.Avp | None, terms: _Terms
) -> bool:
    """Whether a rule left out reads an AVP of a contested identity, whose
    reading here may be why: the core counts it unchecked."""
    if rule.kind in ("default", "text-only", "encoding"):
        return False
    read = [] if subject is None else [subject.id]
    for reference in [
        reference
        for conjunction in rule.conditions
        for each in conjunction
        for reference in (
            each,
            *([each.value] if isinstance(each.value, dictionary.Reference) else []),
        )
    ] + ([] if rule.reference is None else [rule.reference]):
        read += _resolved(reference, terms) or []
    return any(each.partition("@")[0] in terms.names.contested for each in read)


def _constraint(
    constraint: dictionary.Constraint,
    places: Places,
    names: _Names,
    siblings: dict[str, str],
    subject: dictionary.Avp | None = None,
    request: dict[str, str] | None = None,
    needed: set[str] | None = None,
    top: dict[str, str] | None = None,
    named: set[str] | None = None,
    admit: Callable[[str], str | None] | None = None,
    wild: frozenset[ast.Root | None] = frozenset(),
    loose: str | None = None,
) -> str | None:
    """A constraint as `{at=n, rules={...}}`, each rule `{k=kind, ...}`:
    `u`, `lo`, `hi` for a length, `lo` and `hi` for a range, `v` for exclude,
    `codec` for an encoding and `f` for an ip-filter's restrictions
    (`_ip_filter`), `e` for an element's number in the rules'
    `elements`, `r` and `b` for a bits rule's relation and bits,
    `r` and `m` for a members rule's relation and the identities of the
    members it names, `lo`, `hi` and, where it has conditions, `c` for a
    members total rule, `i` for a unique rule's member identity, `c` for a
    predicate's conditions, `v` and `c` for a values rule, `lo`, `hi` and,
    where it has conditions, `c` for an occurs rule, the conditions
    alternatives, each the conditions an `and` joins, as
    `_condition` writes them, `r` for an `equals` rule's AVP, and `q=true`
    on a rule reading the request. `siblings` maps a member name to its
    reading's id, where the scope has members, and `request` a member of
    the request the constraint reads, whose identities `needed` collects;
    `subject` is the AVP's own reading where the caller knows it, else its
    sibling's. `top` maps a name of the message's top level to its
    reading's id, for `@message/` paths: the command's members where the
    caller knows the command, else (`_top_names`) a reading of each name the
    output holds. `named` names the members the scope's body lists by name,
    where they are not all `siblings` names. `admit` and `wild` are as
    `_Terms` reads them, `admit` by default a reading of the name the output
    holds, the constraint's own document's first (`names.admit`); a step
    a body admits only through `* [ AVP ]` is read so in every scope, a
    path's first where `wild` names its root, and the AVP itself where it
    names None. `loose` is `_loose`'s, of a reading's own constraints: `open`
    writes `o=true`, `general` `g=true` on each of its rules that is
    (`constraints.general`). A scoped constraint's `s` is the identity of the
    AVP it is on, which is all the core tells it by, and its `st`, like a
    term's `kt`, the type its rules read an AVP of a contested identity as
    (`_Names.contested_type`). A condition's `t` is as
    the file spells it. A predicate whose names do not resolve, an `element`
    the registry does not have or checks nothing of, a `default` and
    `text-only` are left out: what the plugin cannot check it does not report.
    None for a constraint left with no rule."""
    names.document = (constraint.reference, constraint.version)
    if subject is None and constraint.avp in siblings:
        subject = names.avps.get(siblings[constraint.avp])
    if top is None:
        top = _top_names(constraint, names)
    if admit is None:
        admit = names.admit((constraint.reference, constraint.version))
    # The members the scope's body lists by name; none for a block with no
    # scope.
    printed = set(siblings) if named is None else named
    scoped = named is not None or bool(siblings)
    if subject is None and None in wild:
        # One the scope's body admits only through its `* [ AVP ]`: the
        # reading the core holds it to (`_admitted`), a path from it too.
        subject = names.avps.get(_admitted_id(constraint, names) or "")
        if subject is not None:
            siblings = {**siblings, constraint.avp: subject.id}
    terms = _Terms(siblings, request, needed, names, top, admit, wild)
    rules = []
    for reading in constraint.readings:
        for rule in reading.rules:
            written = _rule(rule, constraint, names, terms, subject)
            if written is not None:
                general = loose == "general" and constraints.general(rule)
                rules.append(f"{written[:-1]},g=true}}" if general else written)
            elif _untyped(rule, subject, terms):
                rules.append("{k='untyped'}")
    if not rules:
        return None
    # The identity of the AVP, a member the scope's body prints or one it
    # admits only through its `* [ AVP ]`; of that the reading the constraint
    # was read for too, which the core holds it to.
    scope = constraint.command or constraint.within or constraint.messages
    identity: list[str] = []
    if scoped and scope and constraint.avp in printed:
        listed = siblings[constraint.avp].partition("@")[0]
        identity = [f"s={lua_string(listed)}"]
    elif scoped and scope and constraint.avp_ids:
        identity = _admitted(constraint, names)
    typed = names.contested_type(
        constraint.avp, None if subject is None else subject.id
    )
    # A grouped AVP's rules read for one application's messages, or an
    # AVP's with no scope (a sentence naming an interface): the core holds
    # them where the message's application is that one.
    application = (
        [f"app={constraint.application_id}"]
        if constraint.command is None
        and constraint.messages is None
        and not constraint.within_path
        and constraint.application_id is not None
        else []
    )
    return (
        "{"
        + ",".join(
            [
                *_cited("at", places.constraint(constraint)),
                *identity,
                *application,
                *(["o=true"] if loose == "open" else []),
                *([] if typed is None else [f"st={lua_string(typed)}"]),
                f"rules={{{','.join(rules)}}}",
            ]
        )
        + "}"
    )


def _no_admit(name: str) -> str | None:
    return None


class _Terms(NamedTuple):
    """What a constraint's paths resolve against: `siblings`, its scope's
    members by name, `request`, the request's, `top`, the message's top
    level's, each a name's reading id; `needed` collects the request's
    identities the rules read, and `names` the numbers names stand for.
    `admit` gives the reading id of a name a body admits only through its
    `* [ AVP ]`, as the constraint's document means it, and `wild` the roots
    (None for the siblings, `ast.Root.REQUEST`, `ast.Root.MESSAGE`) whose
    first body has one."""

    siblings: dict[str, str]
    request: dict[str, str] | None
    needed: set[str] | None
    names: _Names
    top: dict[str, str]
    admit: Callable[[str], str | None] = _no_admit
    wild: frozenset[ast.Root | None] = frozenset()


def _wild(members: Iterable[dictionary.Member]) -> bool:
    """Whether a body has its `* [ AVP ]`."""
    return any(member.kind == "wildcard" for member in members)


def _top_names(constraint: dictionary.Constraint, names: _Names) -> dict[str, str]:
    """A reading of each name a `@message/` path of the constraint starts
    at, of the top level of a message the plugin does not know: what its own
    document means by it, as `_admitted` reads a member the scope's body
    leaves to `* [ AVP ]`."""
    found: dict[str, str] = {}
    for reading in constraint.readings:
        for rule in reading.rules:
            references = [
                reference
                for conjunction in rule.conditions
                for each in conjunction
                for reference in (
                    each,
                    *(
                        [each.value]
                        if isinstance(each.value, dictionary.Reference)
                        else []
                    ),
                )
            ] + ([rule.reference] if rule.reference is not None else [])
            for reference in references:
                if reference.root != ast.Root.MESSAGE or reference.path[0] in found:
                    continue
                named = names.admit((constraint.reference, constraint.version))(
                    reference.path[0]
                )
                if named is not None:
                    found[reference.path[0]] = named
    return found


def _resolved(reference: dictionary.Reference, terms: _Terms) -> list[str] | None:
    """The readings `reference`'s path names, a member of the scope, of the
    request or of the message's top level, then of each grouped AVP before
    it, by name, or one a body admits only through its `* [ AVP ]`
    (`_Terms.admit`); None where a name does not resolve."""
    root = None if reference.root is None else ast.Root(reference.root)
    scope = {
        None: terms.siblings,
        ast.Root.REQUEST: terms.request,
        ast.Root.MESSAGE: terms.top,
    }.get(root)
    if scope is None:
        return None
    found = scope.get(reference.path[0])
    if found is None and root in terms.wild:
        found = terms.admit(reference.path[0])
    if found is None:
        return None
    readings = [found]
    for name in reference.path[1:]:
        grouped = terms.names.avps.get(readings[-1])
        if grouped is None:
            return None
        member = next(
            (m.avp for m in grouped.members if m.name == name and m.avp), None
        )
        if member is None and _wild(grouped.members):
            member = terms.admit(name)
        if member is None:
            return None
        readings.append(member)
    return readings


def _admitted_id(constraint: dictionary.Constraint, names: _Names) -> str | None:
    """The reading of the AVP a scoped constraint is on where the scope's body
    admits it only through `* [ AVP ]`: the constraint's own, a command's.
    Within a grouped AVP those are the grouped AVP's, and it is a reading of
    its name the output holds, its own document's first (RFC 8581's SourceID
    within RFC 7683's OC-OLR, which prints no SourceID); None where the
    output holds none. A command's block on a path within it is the
    command's, its AVP's reading the dictionary's."""
    if constraint.within is None or constraint.within_path:
        return constraint.avp_ids[0] if constraint.avp_ids else None
    return names.admit((constraint.reference, constraint.version))(constraint.avp)


def _admitted(constraint: dictionary.Constraint, names: _Names) -> list[str]:
    """`s`, the identity of the AVP a scoped constraint is on where the
    scope's body admits it only through `* [ AVP ]` (`_admitted_id`), and
    its reading, `a` where the constraint is of a block on the command, else
    `ar`."""
    found = _admitted_id(constraint, names)
    if found is None:
        return []
    identity = [f"s={lua_string(found.partition('@')[0])}"]
    if constraint.command is not None:
        return [*identity, f"a={lua_string(found)}"]
    return [*identity, f"ar={lua_string(found)}"]


def _relation(
    rule: dictionary.Rule,
    constraint: dictionary.Constraint,
    terms: _Terms,
    subject: dictionary.Avp | None,
) -> str | None:
    """An `equals` or other relation rule as `{k=word, r=target, t=words,
    ty=how, c=..., q=true}`: the target a term, `{h='app'}` or `{h='code'}`
    for a header number, a term with `cnt=true` for a count; `ty` how the
    two compare (`constraints.relation_type`), left out for `oct`; None
    where the target does not resolve or the two compare nothing."""
    reference = rule.reference
    assert reference is not None
    if reference.root == ast.Root.HEADER:
        term: str | None = f"{{h={lua_string(_HEADER_TERMS[reference.path[0]])}}}"
        target: ast.DataType | str | None = constraints.NUMBER
    else:
        term = _term(reference, terms)
        readings = _resolved(reference, terms)
        found = None if readings is None else terms.names.avps.get(readings[-1])
        target = (
            constraints.NUMBER
            if reference.count
            else None
            if found is None
            else found.data_type
        )
        if term is not None and reference.count:
            term = term[:-1] + ",cnt=true}"
    conditions = _alternatives(rule, constraint, terms)
    if subject is None and constraint.avp_ids:
        # Not a member of the scope's body by name: the reading the block is
        # on, whose type the two compare by.
        subject = terms.names.avps.get(constraint.avp_ids[0])
    how = constraints.relation_type(
        rule.kind, None if subject is None else subject.data_type, target
    )
    if term is None or conditions is None or how is None:
        return None
    said = lua_string(formatter.reference(_ast_reference(reference)))
    reads = reference.root == ast.Root.REQUEST or _reads(rule)
    tested = f",c={{{','.join(conditions)}}}" if conditions else ""
    typed = "" if how == "oct" else f",ty={lua_string(how)}"
    return (
        f"{{k='{rule.kind}',r={term},t={said}{typed}{tested}"
        f"{',q=true' if reads else ''}}}"
    )


def _reads(rule: dictionary.Rule) -> bool:
    """Whether a rule's conditions read the request."""
    return any(
        each.root == ast.Root.REQUEST
        or (
            isinstance(each.value, dictionary.Reference)
            and each.value.root == ast.Root.REQUEST
        )
        for conjunction in rule.conditions
        for each in conjunction
    )


def _guard(
    rule: dictionary.Rule, constraint: dictionary.Constraint, terms: _Terms
) -> str | None:
    """A value rule's conditions after `if` as `,c={...}`, with `,q=true`
    where they read the request; nothing for none, None where one does not
    resolve."""
    if not rule.conditions:
        return ""
    conditions = _alternatives(rule, constraint, terms)
    if conditions is None:
        return None
    return f",c={{{','.join(conditions)}}}{',q=true' if _reads(rule) else ''}"


def _alternatives(
    rule: dictionary.Rule, constraint: dictionary.Constraint, terms: _Terms
) -> list[str] | None:
    """A rule's conditions as `_condition` writes them, each alternative the
    conditions an `and` joins; None where one does not resolve."""
    alternatives = []
    for conjunction in rule.conditions:
        found = [
            _condition(
                each,
                terms,
                dictionary.feature_bit(
                    terms.names.built, constraint, conjunction, each
                ),
            )
            for each in conjunction
        ]
        if None in found:
            return None
        alternatives.append("{" + ",".join(map(str, found)) + "}")
    return alternatives


def _selectors(
    reference: dictionary.Reference, readings: list[str], terms: _Terms
) -> str | None:
    """A path's selectors as `,w={{s=step, c={test, ...}}, ...}`, each test
    a condition on a member of the step's reading; nothing for none, None
    where a test does not resolve."""
    if not reference.where:
        return ""
    written = []
    for selected in reference.where:
        grouped = terms.names.avps.get(readings[selected.step])
        if grouped is None:
            return None
        inner = _Terms(
            {m.name: m.avp for m in grouped.members if m.avp is not None},
            None,
            None,
            terms.names,
            terms.top,
            terms.admit,
            frozenset({None}) if _wild(grouped.members) else frozenset(),
        )
        tests = [_condition(test, inner) for test in selected.tests]
        if None in tests:
            return None
        written.append(f"{{s={selected.step},c={{{','.join(map(str, tests))}}}}}")
    return f",w={{{','.join(written)}}}"


def _term(reference: dictionary.Reference, terms: _Terms) -> str | None:
    """`{avp=identity}` for a sibling `reference` names, with `p`, the
    identities of the members on to the AVP, and `l`, its own, for a path
    through grouped AVPs, and `w`, its selectors (`_selectors`); with
    `m=true` for the message's top level's, `q=true` for the request's,
    whose first identity `needed` collects; None where it does not resolve:
    a request no print of which the constraint names, or a name its body
    does not hold."""
    readings = _resolved(reference, terms)
    if readings is None:
        return None
    identities = [each.partition("@")[0] for each in readings]
    last = f",l={lua_string(identities[-1])}" if len(identities) > 1 else ""
    selected = _selectors(reference, readings, terms)
    if selected is None:
        return None
    deeper = ",".join(lua_string(each) for each in identities[1:])
    steps = f",p={{{deeper}}}" if deeper else ""
    root = (
        ""
        if reference.root is None
        else {ast.Root.MESSAGE: ",m=true", ast.Root.REQUEST: ",q=true"}.get(
            ast.Root(reference.root), ""
        )
    )
    if reference.root == ast.Root.REQUEST and terms.needed is not None:
        # The request's top-level AVPs the rules start at, which the core
        # keeps of each request (`request_values`).
        terms.needed.add(identities[0])
    typed = _typed(reference.path[-1], readings[-1], terms.names)
    return f"{{avp={lua_string(identities[0])}{steps}{last}{root}{selected}{typed}}}"


# A header field as a condition's `h` names it.
_HEADER_TERMS = {
    "R": "R",
    "P": "P",
    "E": "E",
    "T": "T",
    "Application-ID": "app",
    "Command-Code": "code",
}


def _header_condition(condition: dictionary.Condition) -> str:
    """A condition on a header field as `{h=field, t=, v=}` or `{h=, t=,
    vs={...}, rs={...}}`, the numbers keys, or `{h=, t=}` for a flag, with
    `n=true` where negated."""
    test = _number_test(condition)
    said = formatter.condition(_ast_condition(condition))
    negated = ",n=true" if condition.negated else ""
    field = _HEADER_TERMS[condition.path[0]]
    return f"{{h={lua_string(field)},t={lua_string(said)}{test}{negated}}}"


def _number_test(condition: dictionary.Condition) -> str:
    """A header number's or a count's test, after a comma: `v=`, a key, or
    `vs={...}` and `rs={...}`, keys and ranges of keys; nothing for none."""
    test = ""
    if condition.values:
        numbers = ",".join(
            integer_key(listed)
            for listed in condition.values
            if isinstance(listed, int)
        )
        ranges = ",".join(
            _range_key(listed)
            for listed in condition.values
            if isinstance(listed, dictionary.ValueRange)
        )
        test = f",vs={{{numbers}}}" + (f",rs={{{ranges}}}" if ranges else "")
    elif isinstance(condition.value, int):
        test = f",v={integer_key(condition.value)}"
    return test


def _condition(
    condition: dictionary.Condition,
    terms: _Terms,
    feature: int | None = None,
) -> str | None:
    """A condition as `{avp=, t=, v=}` (a value), `{avp=, t=, vs={...}}` and
    `rs={{low,high},...}` (one of several values), `{avp=, t=, b=}` (a bit),
    `{avp=, t=, r={...}}` (the value of another AVP) or `{avp=, t=}`
    (present), with `q=true` for the request's, `m=true` for the message's
    top level's and `n=true` for one negated, or on a header field as
    `_header_condition` writes it; None where its names or its value do not
    resolve. `feature` is the bit a feature's name stands for in the
    constraint's feature list (`dictionary.feature_bit`), where the bit is
    one."""
    if condition.root == ast.Root.HEADER:
        return _header_condition(condition)
    names = terms.names
    term = _term(condition, terms)
    if term is None:
        return None
    if condition.count:
        # How many AVPs the path names, a number tested as a header's is.
        said = formatter.condition(_ast_condition(condition))
        negated = ",n=true" if condition.negated else ""
        return (
            term[:-1]
            + f",cnt=true,t={lua_string(said)}{_number_test(condition)}{negated}"
            + "}"
        )
    readings = _resolved(condition, terms)
    reading = None if readings is None else readings[-1]
    if isinstance(condition.value, dictionary.Reference):
        other = _term(condition.value, terms)
        if other is None:
            return None
        test = f"r={other}"
    elif isinstance(condition.value, dictionary.OctetLiteral):
        test = (_items((condition.value,), reading, condition.avp, names) or "")[1:]
    elif condition.values:
        found = _items(condition.values, reading, condition.avp, names)
        # A condition's numbers are `vs`, a values rule's `v`.
        test = (
            None
            if found is None
            else found[1:].replace("v={", "vs={", 1)
            if found.startswith(",v=")
            else found[1:]
        )
    elif condition.value is not None:
        number = names.value(reading, condition.avp, condition.value)
        test = None if number is None else f"v={integer_key(number)}"
    elif condition.bit is not None:
        number = names.bit(reading, condition.bit)
        if number is None:
            number = feature
        test = None if number is None else f"b={number}"
    else:
        test = ""
    if test is None:
        return None
    said = formatter.condition(_ast_condition(condition))
    negated = ",n=true" if condition.negated else ""
    return (
        term[:-1] + f",t={lua_string(said)}{',' + test if test else ''}{negated}" + "}"
    )


def _ast_reference(reference: dictionary.Reference) -> ast.Reference:
    return ast.Reference(
        root=None if reference.root is None else ast.Root(reference.root),
        path=reference.path,
        count=reference.count,
        where=_ast_where(reference),
    )


def _ast_where(reference: dictionary.Reference) -> tuple[ast.StepTests, ...]:
    return tuple(
        ast.StepTests(
            step=selected.step, tests=tuple(map(_ast_condition, selected.tests))
        )
        for selected in reference.where
    )


def _ast_condition(condition: dictionary.Condition) -> ast.Condition:
    """A condition as the file writes it, for its words."""
    value = condition.value
    return ast.Condition(
        root=None if condition.root is None else ast.Root(condition.root),
        path=condition.path,
        count=condition.count,
        where=_ast_where(condition),
        value=_ast_reference(value)
        if isinstance(value, dictionary.Reference)
        else ast.OctetLiteral(text=value.text, hex=value.hex, starts=value.starts)
        if isinstance(value, dictionary.OctetLiteral)
        else value,
        bit=condition.bit,
        values=tuple(map(_ast_item, condition.values)),
        negated=condition.negated,
    )


def _ip_filter(restrictions: ast.IpFilter | None) -> str:
    """An `ip-filter`'s restrictions as the plugin's `f`, after a comma:
    the direction `d`, the source's keywords `sk`, joined by spaces, and the
    form of its ports `sp`, the destination's `dk` and `dp`, each left out
    where it restricts nothing; nothing for none."""
    if restrictions is None:
        return ""
    fields = []
    if restrictions.direction is not None:
        fields.append(f"d={lua_string(restrictions.direction.value)}")
    for prefix, end in (("s", restrictions.source), ("d", restrictions.destination)):
        if end.keywords != ast.IpFilterEnd().keywords:
            words = " ".join(keyword.value for keyword in end.keywords)
            fields.append(f"{prefix}k={lua_string(words)}")
        if end.ports is not ast.IpFilterPorts.PORTS:
            fields.append(f"{prefix}p={lua_string(end.ports.value)}")
    return f",f={{{','.join(fields)}}}"


def _bound(field: str, value: int | None) -> str:
    return "" if value is None else f",{field}={value}"


def _key_bound(field: str, value: int | None) -> str:
    """An integer bound as its key (`integer_key`), nothing for none."""
    return "" if value is None else f",{field}={integer_key(value)}"


def _admitter(
    resolved: model.Model, names: _Names, document: str, version: str | None
) -> Callable[[str], str | None]:
    """The reading id of a name a `* [ AVP ]` of `document`'s command
    admits, as the document means it (`model.Model.resolve`), as the
    dictionary reads a block's AVP there; None where it means none the
    output holds."""

    def admit(name: str) -> str | None:
        found = resolved.resolve(document, name, version=version)
        if found is None:
            return None
        identifier = dictionary.avp_id(resolved, found)
        return identifier if identifier in names.avps else None

    return admit


def _referenced(constraint: dictionary.Constraint, root: str | None) -> set[str]:
    """The first names of the paths of `constraint`'s rules from `root`: a
    sibling's (None), or the message's top level's (`@message`)."""
    found = set()
    for reading in constraint.readings:
        for rule in reading.rules:
            for conjunction in rule.conditions:
                for each in conjunction:
                    for reference in (
                        each,
                        *(
                            [each.value]
                            if isinstance(each.value, dictionary.Reference)
                            else []
                        ),
                    ):
                        if reference.root == root:
                            found.add(reference.path[0])
            if rule.reference is not None and rule.reference.root == root:
                found.add(rule.reference.path[0])
    return found


def _pathed(
    constraints: Iterable[dictionary.Constraint],
    places: Places,
    names: _Names,
    members: Iterable[dictionary.Member],
    requests: Mapping[str, Iterable[dictionary.Member]] | None = None,
    needed: set[str] | None = None,
    admit: Callable[[str], str | None] = lambda name: None,
) -> str | None:
    """A command's constraints on a path within it (`within_path`), as
    `{{ids={...}, n=name, c={...}}, ...}` in block order: `ids` the
    identities of the grouped AVPs from the top level down, each step a
    member of the body before it by name, or one its `* [ AVP ]` admits,
    the reading `admit` gives of the name, the command's document's, as
    the dictionary reads the constraint's AVP (`avp_ids`); `n` the AVP and
    `c` its constraint as `_constraint` writes it, its siblings the last
    grouped AVP's members and the names its rules read there that its
    `* [ AVP ]` admits, its `@message/` paths read in the command's body
    alike. One whose path does not resolve is left out. None for none."""
    members = list(members)
    top = {member.name: member.avp for member in members if member.avp is not None}
    wildcard = any(member.kind == "wildcard" for member in members)
    entries = []
    for each in constraints:
        scope, admits, ids = top, wildcard, []
        for name in each.within_path:
            found = scope.get(name)
            if found is None and admits:
                found = admit(name)
            grouped = None if found is None else names.avps.get(found)
            if found is None or grouped is None or grouped.kind != "grouped":
                break
            ids.append(found.partition("@")[0])
            scope = {m.name: m.avp for m in grouped.members if m.avp is not None}
            admits = any(m.kind == "wildcard" for m in grouped.members)
        else:
            listed = set(scope)
            # What the last grouped AVP's and the command's `* [ AVP ]`
            # admit of the names the rules read there.
            siblings = dict(scope)
            if admits:
                for name in _referenced(each, None) - set(scope):
                    if (found := admit(name)) is not None:
                        siblings[name] = found
            tops = dict(top)
            if wildcard:
                for name in _referenced(each, ast.Root.MESSAGE.value) - set(top):
                    if (found := admit(name)) is not None:
                        tops[name] = found
            printed = (requests or {}).get(each.request_section or "")
            request = (
                None
                if printed is None
                else {m.name: m.avp for m in printed if m.avp is not None}
            )
            subject = (
                names.avps.get(each.avp_ids[0])
                if each.avp not in listed and each.avp_ids
                else None
            )
            found = _constraint(
                each,
                places,
                names,
                siblings,
                subject=subject,
                request=request,
                needed=needed,
                top=tops,
                named=listed,
                admit=admit,
                wild=frozenset(
                    root
                    for root, open_ in (
                        (None, admits),
                        (ast.Root.MESSAGE, wildcard),
                        (ast.Root.REQUEST, printed is not None and _wild(printed)),
                    )
                    if open_
                ),
            )
            if found is not None:
                identities = ",".join(map(lua_string, ids))
                entries.append(
                    f"{{ids={{{identities}}},n={lua_string(each.avp)},c={found}}}"
                )
    return "{" + ",".join(entries) + "}" if entries else None


def _scoped(
    constraints: Iterable[dictionary.Constraint],
    places: Places,
    names: _Names,
    members: Iterable[dictionary.Member],
    requests: Mapping[str, Iterable[dictionary.Member]] | None = None,
    needed: set[str] | None = None,
    document: tuple[str, str | None] | None = None,
    loose: Callable[[dictionary.Constraint], str | None] = lambda each: None,
) -> str | None:
    """Constraints on members, as `{[name]={...}}`, or None for none.
    `requests` gives the request prints an answer's constraints may read,
    by clause, and `needed` collects the request's identities they read.
    `document` is the command's, with its version, whose reading of a name a
    `* [ AVP ]` admits comes before the block's own document's where both mean
    one AVP (`dictionary.admitted_avp`), and `loose` gives each constraint's
    (`_Holding.loose`)."""
    members = list(members)
    siblings = {member.name: member.avp for member in members if member.avp is not None}
    by_name: dict[str, list[str]] = defaultdict(list)
    for each in constraints:
        printed = (requests or {}).get(each.request_section or "")
        request = (
            None
            if printed is None
            else {m.name: m.avp for m in printed if m.avp is not None}
        )
        found = _constraint(
            each,
            places,
            names,
            siblings,
            request=request,
            needed=needed,
            # A body of a `* [ AVP ]` alone lists no name, but is a scope.
            named=set(siblings),
            admit=names.admit(
                *([document] if document else []), (each.reference, each.version)
            ),
            wild=frozenset(
                root
                for root, body in ((None, members), (ast.Root.REQUEST, printed or ()))
                if _wild(body)
            ),
            loose=loose(each),
        )
        if found is not None:
            by_name[each.avp].append(found)
    if not by_name:
        return None
    entries = ",".join(
        f"[{lua_string(name)}]={{{','.join(found)}}}"
        for name, found in sorted(by_name.items())
    )
    return "{" + entries + "}"


type _Keyed = dict[str, list[tuple[dictionary.Application, dictionary.Command]]]


def _candidates(
    applications: Iterable[dictionary.Application],
    built: model.Model,
    application_ids: Sequence[int] = (),
) -> _Keyed:
    """The candidate commands per `app:code:R` key, with `application_ids`
    those under them and those printing no id, which answer for any
    application's.

    An obsoleted document's commands are dropped where the obsoleting document
    defines commands of its own. The documents' commands come in their
    applications' `precedence` (`model.Model.precedence`), each document's in
    file order: the plugin holds a message fitting two documents' prints
    alike to the first (3GPP2 X.S0013-006 prints Cx's commands as TS 29.229
    does, and TS 29.230's registry allocates 16777216 to TS 29.229)."""
    applications = list(applications)
    defining = {application.reference for application in applications}
    keyed: _Keyed = defaultdict(list)
    for application in applications:
        # A document the corpus holds because others cite it, which a newer
        # one in the corpus obsoletes: RFC 7155's header says "Obsoletes:
        # 4005", RFC 8506's "Obsoletes: 4006". Its commands are no candidates
        # where the newer document's are.
        if any(
            newer in defining for newer in built.obsoleted_by(application.reference)
        ):
            continue
        for command in application.commands:
            if application_ids and command.application_id not in (
                None,
                *application_ids,
            ):
                continue
            app = "*" if command.application_id is None else str(command.application_id)
            key = f"{app}:{command.command_code}:{1 if command.is_request else 0}"
            keyed[key].append((application, command))
    for entries in keyed.values():
        entries.sort(key=lambda entry: entry[0].precedence)
    return keyed


def _reached(
    built: dictionary.Dictionary,
    names: _Names,
    holding: _Holding,
    carried: Mapping[str, Iterable[dictionary.Constraint]],
    selected: _Keyed,
    answers: Iterable[dictionary.AnswerMessage],
    application_ids: Iterable[int],
) -> set[str]:
    """The readings `core.validate` can look up in a message of
    `application_ids`, so that a plugin of them alone says of it what the whole
    corpus's says: those the bodies of `selected`, its commands, and of
    `answers` name; each identity's own, which a `* [ AVP ]` may admit, and
    every reading of those applications, which it is held to there; the ones
    the rules of all these were read for (`_admitted`); and what their bodies
    name."""
    commands = [command for found in selected.values() for _, command in found]
    pending = [
        member.avp
        for body in (*commands, *answers)
        for member in body.members
        if member.avp is not None
    ]
    rules = [each for body in (*commands, *answers) for each in body.constraints]
    wanted = frozenset(application_ids)
    identities: dict[str, str] = {}
    for avp in built.avps:
        # In order, the defining reading first.
        identities.setdefault(avp.id.partition("@")[0], avp.id)
        if holding.applications(avp.id) & wanted:
            pending.append(avp.id)
    pending += identities.values()
    kept: set[str] = set()
    while pending or rules:
        for each in rules:
            if (found := _admitted_id(each, names)) is not None:
                pending.append(found)
        rules = []
        for identifier in pending:
            if identifier not in kept:
                kept.add(identifier)
                rules += carried.get(identifier, ())
        pending = [
            member.avp
            for identifier in pending
            for member in names.avps[identifier].members
            if member.avp is not None and member.avp not in kept
        ]
    return kept


def versions(built: dictionary.Dictionary) -> str:
    """The versions the rules come from, as the `seanchai.corpus` field and
    the plugin's `seanchai:versions` line say them: "seanchai 0.2.0, corpus
    2026.11.11"."""
    corpus_version = built.corpus_version or "unversioned"
    return f"seanchai {built.seanchai_version}, corpus {corpus_version}"


def _number_tables(
    built: dictionary.Dictionary,
) -> Iterable[tuple[dictionary.ValueTable, list[str]]]:
    """The tables naming the bits of a bit mask and the values of an integer
    AVP, each with the identities it numbers, in the dictionary's order."""
    for table in built.value_tables:
        if table.kind in (ast.ValueKind.BITS, ast.ValueKind.VALUES):
            yield (
                table,
                list(dict.fromkeys(e.partition("@")[0] for e in table.avp_ids)),
            )


class Rules(NamedTuple):
    """The rules as a Lua chunk, and how many applications' commands and how
    many AVPs' readings it holds."""

    text: str
    applications: int
    avps: int


def rules_chunk(
    built: dictionary.Dictionary,
    resolved: model.Model,
    places: Places,
    explorer: str = "",
    *,
    documents: Iterable[str] = (),
    application_ids: Sequence[int] = (),
    names: _Names | None = None,
    before: Sequence[str] = (),
    returned: Sequence[str] = (),
) -> Rules:
    """The rules as a Lua chunk returning the table `core.validate` reads.

    `built` is the whole corpus's dictionary. With `documents` the rules hold
    those documents' commands alone, and with `application_ids` the ones under
    these ids, beside them those printing no id, which answer for any
    application's, and the AVPs a message of these applications may hold
    (`_reached`): every one the corpus knows, since a `* [ AVP ]` admits any,
    and of its readings those the message is held to. What such rules say of
    a message of theirs is what the whole corpus's say.

    `explorer` is the explorer site's address, which each reference links to
    at its clause; empty for no such links. The plugin leaves it empty and
    hands `core.validate` its preference instead.

    `names`, `before` and `returned` are the engine's (`_engine`): the numbers
    names stand for, element entries already numbered among them; lines
    written before the table is returned; and fields it is returned with."""
    lines = [
        "local function m(id, name, presence, min, max)",
        "  return {id=id, name=name, presence=presence, min=min, max=max}",
        "end",
        "local function u(name, hole, presence, min, max)",
        "  return {name=name, hole=hole, presence=presence, min=min, max=max}",
        "end",
        "local function b(wildcard, members)",
        "  members.wildcard = wildcard",
        "  return members",
        "end",
        "local avps, commands, answers = {}, {}, {}",
        "local result_codes, bits, bits_at, values, values_at = {}, {}, {}, {}, {}",
        "local docs, cites, base, elements, requests = {}, {}, {}, {}, {}",
        "local applications, contested = {}, {}",
    ]
    readings: dict[str, list[str]] = defaultdict(list)
    names = _Names(built, resolved) if names is None else names
    holding = _Holding(resolved, places)
    lines.extend(holding.lua())
    lines.extend(names.contested_lua())
    carried: dict[str, list[dictionary.Constraint]] = defaultdict(list)
    for each in built.constraints:
        for identifier in each.avp_ids:
            carried[identifier].append(each)
    wanted = set(documents)
    chosen = [
        each for each in built.applications if not wanted or each.reference in wanted
    ]
    candidates_of = _candidates(chosen, resolved, application_ids)
    answering = {
        command.answer_message
        for entries in candidates_of.values()
        for _, command in entries
    } | {BASE_ANSWER}
    answers = [
        each
        for each in built.answer_messages
        if not application_ids or each.id in answering
    ]
    avps = list(built.avps)
    if application_ids:
        kept = _reached(
            built, names, holding, carried, candidates_of, answers, application_ids
        )
        avps = [avp for avp in avps if avp.id in kept]
    for avp in avps:
        written = _avp(avp, places, names, carried, holding)
        lines.append(f"avps[{lua_string(avp.id)}]={written}")
        readings[f"{avp.vendor_id}:{avp.code}"].append(avp.id)
    # The core looks a reading up by identity too, where a body does not name
    # it: the defining one, or failing that in the output, the first.
    for identity, ids in readings.items():
        if identity not in ids:
            lines.append(f"avps[{lua_string(identity)}]=avps[{lua_string(ids[0])}]")
    # The request identities an answer's rules read, by the request's
    # "app:code", which the core keeps of each request it meets.
    requested: dict[str, set[str]] = defaultdict(set)
    for key, entries in sorted(candidates_of.items()):
        candidates = []
        for application, command in entries:
            fields = [
                f"name={lua_string(command.name)}",
                f"abbreviation={lua_string(command.abbreviation)}",
                f"document={lua_string(command.defined_in)}",
                f"section={lua_string(command.section)}",
                f"interface={lua_string(application.name or application.clause)}",
                f"proxiable={'true' if 'PXY' in command.flags else 'false'}",
                f"members={_body(command.members)}",
                *_cited(
                    "at",
                    places.clause(command.defined_in, command.section, command.name),
                ),
            ]
            if command.answer_message is not None:
                fields.append(f"answer={lua_string(command.answer_message)}")
            prints = {
                each.section: each.members
                for each in application.commands
                if each.is_request
                and each.command_code == command.command_code
                and not command.is_request
            }
            needed: set[str] = set()
            scoped = _scoped(
                [each for each in command.constraints if not each.within_path],
                places,
                names,
                command.members,
                prints,
                needed,
                (command.defined_in, application.version),
            )
            pathed = _pathed(
                [each for each in command.constraints if each.within_path],
                places,
                names,
                command.members,
                prints,
                needed,
                _admitter(resolved, names, command.defined_in, application.version),
            )
            if needed:
                app = key.partition(":")[0]
                requested[f"{app}:{command.command_code}"].update(needed)
            if scoped is not None:
                fields.append(f"cons={scoped}")
            if pathed is not None:
                fields.append(f"wcons={pathed}")
            candidates.append("{" + ",".join(fields) + "}")
        lines.append(f"commands[{lua_string(key)}]={{{','.join(candidates)}}}")
    for answer in answers:
        fields = [
            f"defined_in={lua_string(answer.defined_in)}",
            f"section={lua_string(answer.section)}",
            f"read_through={lua_string(answer.read_through)}",
            f"members={_body(answer.members)}",
            *_cited("at", places.clause(answer.defined_in, answer.section)),
        ]
        # The rules holding in every answer that read no request: an
        # <answer-message> answers any.
        scoped = _scoped(
            answer.constraints,
            places,
            names,
            answer.members,
            document=(answer.read_through, answer.version),
        )
        if scoped is not None:
            fields.append(f"cons={scoped}")
        lines.append(f"answers[{lua_string(answer.id)}]={{{','.join(fields)}}}")
    codes: dict[int, dict[int, str]] = defaultdict(dict)
    masks: dict[str, set[int]] = defaultdict(set)
    masks_at: dict[str, int] = {}
    valued: dict[str, set[int]] = defaultdict(set)
    valued_at: dict[str, int] = {}
    for table in built.value_tables:
        if table.kind.value == "result-codes":
            for row in table.rows:
                codes[table.vendor_id].setdefault(row.value, row.name)
    for table, identities in _number_tables(built):
        # A bit mask's bits, or an integer AVP's values a table names: those
        # of the identity, whichever document's table names them.
        numbers, at_of = (
            (masks, masks_at)
            if table.kind is ast.ValueKind.BITS
            else (valued, valued_at)
        )
        for identity in identities:
            numbers[identity].update(row.value for row in table.rows)
            if (at := places.table(table)) is not None:
                at_of.setdefault(identity, at)
    for vendor, named in sorted(codes.items()):
        entries = ",".join(
            f"[{value}]={lua_string(name)}" for value, name in sorted(named.items())
        )
        lines.append(f"result_codes[{vendor}]={{{entries}}}")
    for identity, numbers in sorted(masks.items()):
        entries = ",".join(f"[{number}]=true" for number in sorted(numbers))
        lines.append(f"bits[{lua_string(identity)}]={{{entries}}}")
    for identity, at in sorted(masks_at.items()):
        lines.append(f"bits_at[{lua_string(identity)}]={at}")
    for identity, numbers in sorted(valued.items()):
        entries = ",".join(f"[{number}]=true" for number in sorted(numbers))
        lines.append(f"values[{lua_string(identity)}]={{{entries}}}")
    for identity, at in sorted(valued_at.items()):
        lines.append(f"values_at[{lua_string(identity)}]={at}")
    for key, identities in sorted(requested.items()):
        entries = ",".join(lua_string(each) for each in sorted(identities))
        lines.append(f"requests[{lua_string(key)}]={{{entries}}}")
    for kind, (clause, page) in BASE_SECTIONS.items():
        if (at := places.base(clause, page)) is not None:
            lines.append(f"base.{kind}={at}")
    lines.extend(before)
    lines.extend(names.element_lines())
    lines.extend(places.lua())
    lines.append(
        "return {avps=avps, commands=commands, answers=answers,"
        " result_codes=result_codes, bits=bits, bits_at=bits_at, values=values,"
        " values_at=values_at, docs=docs,"
        " elements=elements, requests=requests, applications=applications,"
        f" contested=contested, depth={constraints.MAX_DEPTH},"
        f" cites=cites, base=base, base_answer={lua_string(BASE_ANSWER)},"
        f" explorer={lua_string(explorer) if explorer else 'nil'},"
        f" corpus={lua_string(versions(built))}"
        + "".join(f", {each}" for each in returned)
        + "}"
    )
    return Rules(
        "\n".join(lines) + "\n",
        len(
            [
                each
                for each in chosen
                if not application_ids or each.application_id in application_ids
            ]
        ),
        len(avps),
    )
