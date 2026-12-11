"""What the Wireshark plugin's core reads of an AVP beside the rule set:
the corpus's readings as a Lua table, and where the corpus prints them.

`rules_chunk` writes every reading of every AVP (its name, the V bit's rule,
where it is written, an Enumerated's values), the result codes, bits and
values the documents name and the element entries the rules check, as
`seanchai dictionary` reads them. The rule set (`_engine`) is written beside
it and says the rest: the commands, their bodies and rules, the flag cells.
Read from the corpus files (`Places`) is where each is written: every
document cited, with its source URL and explorer id, once, and each clause,
page and table a reading, command or rule cites.

Where several documents define one command under one application id, each is
a candidate (`_candidates`) and the plugin reports against the best match. A
document that a newer one in the corpus obsoletes (`; Obsoletes:`,
`Model.obsoleted_by`) is not a candidate.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from pathlib import Path
from urllib.parse import urlparse

from .. import constraints, corpus, dictionary, elements, model
from ..dad import ast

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


def lua_bytes(data: bytes) -> str:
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


def _link_kind(entry: corpus.Entry, link: str) -> str:
    """How a place in `entry`'s source is linked to: `rfc` by its section's
    anchor in rfc-editor.org's HTML rendering, `pdf` by `#page=N`, a 3GPP2
    transcription's too, whose pages are its PDF's page indexes as an ETSI
    PDF's are, and `other` by the document alone."""
    url = urlparse(link)
    path = url.path.lower()
    if entry.reference.startswith("RFC") and path.endswith(".txt"):
        return "rfc"
    if not path.endswith(".pdf"):
        return "other"
    return "pdf"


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

    def quoted(self, document: str, clause: str) -> int | None:
        """The citation of `clause` in `document` where a registry entry
        quotes it: placed where the corpus places it, else the clause alone,
        with no page and nothing for the explorer to show (TS 29.215 5.4.0,
        prose the corpus file holds no block of). None where the corpus holds
        no copy of the document."""
        found = self.clause(document, clause)
        if found is not None:
            return found
        entry = self.entry(document)
        return None if entry is None else self._cite(entry, clause, None)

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


def _avp(avp: dictionary.Avp, places: Places) -> str:
    """A reading as the core reads what an AVP is: its name, the document
    it is read through, its flag rules (the V bit's is the one the core
    holds; M and P are the rule set's), where it is written, and an
    Enumerated's values."""
    rules = avp.flag_rules
    parts = [
        f"name={lua_string(avp.name)}",
        f"read_through={lua_string(avp.read_through)}",
        "flags={"
        f"must={_flag_letters(rules.must)},"
        f"should_not={_flag_letters(rules.should_not)},"
        f"must_not={_flag_letters(rules.must_not)}"
        "}",
        *_avp_citations(avp, places),
    ]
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
                    f"{'e=true,' if shape.empty else ''}"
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
            case elements.Length():
                keyed = "".join(
                    f",{{v={value},lo={low}{_bound('hi', high)},"
                    f"t={lua_string(shape.bounds_text(low, high))}}}"
                    for value, low, high in shape.keyed
                )
                key = (
                    f",k={shape.key},kp={lua_string(shape.key_place())},kb={{{keyed[1:]}}}"
                    if shape.key is not None
                    else ""
                )
                shapes.append(
                    f"{{s='length',o={shape.octet},l={shape.last},lo={shape.low},"
                    f"p={lua_string(shape.place())}{key}}}"
                )
            case elements.Items():
                count = (
                    ""
                    if shape.count is None
                    else f",n={shape.count[0]},nl={shape.count[1]},b={shape.bias},"
                    f"np={lua_string(shape.count_place())}"
                )
                plmn = "" if shape.plmn is None else f",pl={shape.plmn}"
                distinct = ",d=true" if shape.distinct else ""
                shapes.append(
                    f"{{s='items',f={shape.first},z={shape.size},"
                    f"t={lua_string(shape.name)},ts={lua_string(shape.plural)}"
                    f"{count}{plmn}{distinct}}}"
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


def _bound(field: str, value: int | None) -> str:
    return "" if value is None else f",{field}={value}"


def _key_bound(field: str, value: int | None) -> str:
    """An integer bound as its key (`integer_key`), nothing for none."""
    return "" if value is None else f",{field}={integer_key(value)}"


type _Keyed = dict[str, list[tuple[dictionary.Application, dictionary.Command]]]


def _candidates(
    applications: Iterable[dictionary.Application], built: model.Model
) -> _Keyed:
    """The candidate commands per `app:code:R` key, `*` for the app of those
    printing no id, which answer for any application's.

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
            app = "*" if command.application_id is None else str(command.application_id)
            key = f"{app}:{command.command_code}:{1 if command.is_request else 0}"
            keyed[key].append((application, command))
    for entries in keyed.values():
        entries.sort(key=lambda entry: entry[0].precedence)
    return keyed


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


def rules_chunk(
    built: dictionary.Dictionary,
    places: Places,
    names: _Names,
    explorer: str = "",
    *,
    before: Sequence[str] = (),
    returned: Sequence[str] = (),
) -> str:
    """What an AVP is, as a Lua chunk returning the table `core.lua` reads
    beside the rule set (`_engine`): every reading of every AVP the corpus
    knows, the result codes, bits and values the documents name, the element
    entries `names` numbered, every document and place cited, and the RFC
    6733 sections the base checks cite.

    `explorer` is the explorer site's address, which each reference links to
    at its clause; empty for no such links. The plugin leaves it empty and
    hands `core.validate` its preference instead. `before` are lines written
    before the table is returned (the rule set), `returned` fields it is
    returned with."""
    lines = [
        "local avps = {}",
        "local result_codes, bits, bits_at, values, values_at = {}, {}, {}, {}, {}",
        "local docs, cites, base, elements = {}, {}, {}, {}",
    ]
    of: dict[str, list[str]] = defaultdict(list)
    for avp in built.avps:
        of[f"{avp.vendor_id}:{avp.code}"].append(avp.id)
        lines.append(f"avps[{lua_string(avp.id)}]={_avp(avp, places)}")
    # The core looks a reading up by identity too, where a body does not name
    # it: the defining one, or failing that in the output, the first.
    for identity, ids in of.items():
        if identity not in ids:
            lines.append(f"avps[{lua_string(identity)}]=avps[{lua_string(ids[0])}]")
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
    for kind, (clause, page) in BASE_SECTIONS.items():
        if (at := places.base(clause, page)) is not None:
            lines.append(f"base.{kind}={at}")
    lines.extend(before)
    lines.extend(names.element_lines())
    lines.extend(places.lua())
    lines.append(
        "return {avps=avps, result_codes=result_codes, bits=bits, bits_at=bits_at,"
        " values=values, values_at=values_at, docs=docs, elements=elements,"
        f" depth={constraints.MAX_DEPTH}, cites=cites, base=base,"
        f" explorer={lua_string(explorer) if explorer else 'nil'},"
        f" corpus={lua_string(versions(built))}"
        + "".join(f", {each}" for each in returned)
        + "}"
    )
    return "\n".join(lines) + "\n"
