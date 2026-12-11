"""Test messages for a Diameter stack's own test suite, from the dictionary.

For each command of the selected applications, `build` encodes a `minimal`
message (the fixed and required members only, nested grouped AVPs filled the
same way), a `maximal` one (every optional member too, a repeatable one
twice), and `negative` ones, each breaking exactly one rule of the minimal or
maximal message: a required AVP missing, an AVP once too often, a fixed AVP
out of place, an M or V bit against its rule, a reserved or void Enumerated
value, a bit no document names, UTF-8 that is not, an integer of the wrong
length, an AVP the rule does not admit, an E-bit answer with a Result-Code
that is no protocol error, and each interpreted constraint the Wireshark
plugin checks (length, range, exclude, encoding, bits, the predicates of a
command's own members and of a grouped AVP's, and the members, unique and
values rules). An answer
whose rules read the request it answers carries the request (`Request`), and
each such rule gets a valid pair and one breaking it.

Values are valid for their type and every constraint read for the AVP: a
codec's layout (`seanchai.constraints`), a length, a range, a predicate's
siblings, a required grouped AVP's members its command's predicates name. A
member the corpus cannot complete is left out where optional;
where required, the command has no minimal message and is listed in
`skipped`. Every vector has its octets, a readable tree, the rule it breaks
with its document, clause and page, and the finding the plugin reports
(`seanchai.wireshark`'s rule names). `pcap` writes them as a capture.
"""

from __future__ import annotations

import dataclasses
import json
import struct
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import Annotated, Any, Literal

import pydantic
from pydantic.json_schema import models_json_schema

from . import __version__, constraints, dictionary, elements, ruleset
from .dad import ast
from .errors import SeanchaiError

__all__ = [
    "FORMAT_VERSION",
    "Breaks",
    "Expected",
    "Node",
    "Request",
    "Skipped",
    "Vector",
    "Vectors",
    "build",
    "dumps",
    "json_schema",
    "pcap",
]

# Changes when a reader would have to.
FORMAT_VERSION = 1

type Severity = Literal["error", "warn", "note"]


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(frozen=True, extra="forbid")


class Node(_Model):
    """One AVP of a vector, as encoded: its name, code, vendor-id (null
    without the V bit), the flags set (`M`, `V`, `P`), and its data as hex,
    or `children` for a grouped AVP."""

    name: str
    code: int
    vendor_id: int | None
    flags: str
    data: str | None
    children: tuple[Node, ...]


class Breaks(_Model):
    """The rule a negative vector breaks, as `rule` says it, and where it is
    written."""

    rule: str
    reference: str
    version: str | None
    section: str | None
    page: int | None
    table: str | None


class Expected(_Model):
    """A finding the Wireshark plugin reports, by its rule name
    (`seanchai.rule`) and severity: `note` for a `constraint-` rule, which
    is interpreted."""

    rule: str
    severity: Severity


class Request(_Model):
    """The request an answer vector answers, sent before it with the same
    Hop-by-Hop and End-to-End identifiers: its octets in hex and its tree."""

    octets: str
    tree: tuple[Node, ...]


class Vector(_Model):
    """One message. `id` is `application/abbreviation/kind[/what]`; `kind`
    is `minimal`, `maximal` or `negative`. `octets` is the whole message in
    hex, its Hop-by-Hop and End-to-End identifiers the vector's own. An
    answer whose rules read the request it answers has the request in
    `request`, which a checker reads first: the pair is valid, or breaks
    one rule, as a whole. A valid vector has no `breaks` and expects
    nothing: the plugin reports no error or warning for it, and no note but
    what the corpus leaves it unable to check, a note of an interpreted rule
    never. A negative one breaks one rule and expects one finding, a note
    for an interpreted rule."""

    id: str
    kind: Literal["minimal", "maximal", "negative"]
    application_id: int | None
    command: str
    abbreviation: str
    command_code: int
    is_request: bool
    error_bit: bool
    document: str
    section: str
    octets: str
    tree: tuple[Node, ...]
    request: Request | None
    breaks: Breaks | None
    expected: tuple[Expected, ...]


class Skipped(_Model):
    """A command, or a rule of one, no vector could be built for, and why."""

    command: str
    what: str
    reason: str


class Vectors(_Model):
    """`seanchai vectors`' file: what produced it, the vectors in a fixed
    order and what was skipped."""

    format_version: Annotated[int, pydantic.Field(ge=FORMAT_VERSION, le=FORMAT_VERSION)]
    seanchai_version: str
    corpus_version: str | None
    application_ids: tuple[int, ...]
    vectors: tuple[Vector, ...]
    skipped: tuple[Skipped, ...]


# --- values ---------------------------------------------------------------

_FAILED_AVP = 279
# The AVPs a result code is held in, whose numbers the application's tables
# name.
_RESULT_CODES = frozenset({"Result-Code", "Experimental-Result-Code"})
# Why no negative is built whose conditions give the Result-Code a number
# the application's tables, its documents' and their bases', do not name:
# the plugin of that application alone warns of it, the corpus's does not.
# None of the corpus's does since TS 29.273, built on RFC 5778, names its
# DIAMETER_SUCCESS_RELOCATE_HA (2009) for S6b's DEA (clause 9.1.2.1.3).
_UNNAMED_CODE = (
    "its conditions give the Result-Code a code the application's tables do not name"
)
_HEADER_FLAGS = {"R": 0x80, "P": 0x40, "E": 0x20, "T": 0x10}
_M, _V, _P = 0x40, 0x80, 0x20
_FIXED = {
    ast.DataType.INTEGER32: 4,
    ast.DataType.INTEGER64: 8,
    ast.DataType.UNSIGNED32: 4,
    ast.DataType.UNSIGNED64: 8,
    ast.DataType.FLOAT32: 4,
    ast.DataType.FLOAT64: 8,
    ast.DataType.TIME: 4,
    ast.DataType.ENUMERATED: 4,
}
_TEXT = {
    ast.DataType.OCTET_STRING: b"seanchai",
    ast.DataType.UTF8_STRING: b"seanchai",
    ast.DataType.DIAMETER_IDENTITY: b"host.example.com",
    ast.DataType.DIAMETER_URI: b"aaa://host.example.com",
    ast.DataType.IP_FILTER_RULE: b"permit in ip from any to any",
    ast.DataType.QOS_FILTER_RULE: b"tag in ip from any to any",
    ast.DataType.ADDRESS: b"\x00\x01\xc0\x00\x02\x01",
}
# A sample of each codec's layout, and how to make one of n digits.
_CODEC = {
    ast.Codec.PLMN_ID: b"\x21\xf3\x54",
    ast.Codec.PLMN_ID_PREFIX: b"\x21\xf3\x54\x00\x00\x01",
    ast.Codec.LABELS: b"example.org",
    ast.Codec.APN: b"internet",
    ast.Codec.APN_NI: b"internet",
    ast.Codec.PLMN_DOMAIN: b"mnc045.mcc123.3gppnetwork.org",
    ast.Codec.EPC_PLMN_DOMAIN: b"epc.mnc045.mcc123.3gppnetwork.org",
    ast.Codec.TIME_ZONE: b"+8",
    # TS 23.003 clause 19.3.2's example IMSI, MCC 234 and MNC 15.
    ast.Codec.IMSI_ROOT_NAI: b"234150999999999@nai.epc.mnc015.mcc234.3gppnetwork.org",
    ast.Codec.MAC_ADDRESS: b"00-10-A4-23-19-C0",
    ast.Codec.MAC_ADDRESS_ANY_CASE: b"00-10-a4-23-19-c0",
    ast.Codec.BASE64: b"c2VhbmNoYWk=",
    ast.Codec.SESSION_ID: b"aaa.example.com;1876543210;523",
    # Addresses and one port at each end: what every restriction admits.
    ast.Codec.IP_FILTER: b"permit in 17 from 192.0.2.10 5060 to 198.51.100.7 5060",
    ast.Codec.IP_ADDRESS: b"\x00\x01\xc0\x00\x02\x01",
    # 2001:db8:1:2::/64 and the interface identifier ::1:2:3:4.
    ast.Codec.IP_ADDRESS_IPV6_PREFIX: bytes.fromhex(
        "000220010db8000100020000000000000000"
    ),
    ast.Codec.IP_ADDRESS_IPV6_INTERFACE_ID: bytes.fromhex(
        "000200000000000000000001000200030004"
    ),
}
# A whole value of the form an AVP's clause gives in text, where the rules
# read only part of it (a `values starts` prefix, a reading `text-only`):
# what a valid vector holds of it, tried before any other, so that it
# carries a value the text calls conformant, not the prefix alone. By
# vendor and code.
_SAMPLES = {
    # TS 29.214 clause 5.3.7: the direction, then "offer", "answer" or
    # "description", each a line, then SDP lines, the first an "m" line.
    (10415, 524): b"uplink\noffer\nm=audio 49152 RTP/AVP 0\n",
    # TS 29.212 clause 5.3.71: the node type, ";" and any sequence.
    (10415, 1077): b"PCEF;1",
    # RFC 8506 sections 8.59 and 8.61: an E.164 number, a SIP URI.
    (0, 660): b"15551234567",
    (0, 662): b"sip:user@example.com",
}
# The values of an AVP whose definition gives the AVP a condition names no
# form, so that a value no rule after `if` admits still conforms beside
# them: a guard-off control (`_Negatives.unguarded`) is built with one.
# RFC 4006 and RFC 8506 section 8.47, "a credit-control server private
# identifier".
_UNFORMATTED = {"Subscription-Id-Type": ("END_USER_PRIVATE",)}
# The codecs reading an Address's IPv6 value as part of one, and the
# PDN-Type (TS 29.272 clause 7.3.62) its instances make, by whether they
# are IPv4 alone, IPv6 alone: IPv4v6 (2) where both, IPv4 (0), IPv6 (1).
_FAMILIES = (ast.Codec.IP_ADDRESS_IPV6_PREFIX, ast.Codec.IP_ADDRESS_IPV6_INTERFACE_ID)
_PDN_TYPES = {
    (False, False): (2).to_bytes(4, "big"),
    (True, False): (0).to_bytes(4, "big"),
    (False, True): (1).to_bytes(4, "big"),
}
# What breaks a codec's layout, without changing its length but for an
# IMSI's root NAI.
_BROKEN_CODEC = {
    ast.Codec.E164_TBCD: lambda good: bytes([good[0] | 0x0A]) + good[1:],
    ast.Codec.PLMN_ID: lambda good: b"\xaa" + good[1:],
    ast.Codec.PLMN_ID_PREFIX: lambda good: b"\xaa" + good[1:],
    ast.Codec.DIGITS: lambda good: b"x" + good[1:],
    ast.Codec.LABELS: lambda good: b"." * len(good),
    ast.Codec.APN: lambda good: b"." * len(good),
    ast.Codec.APN_NI: lambda good: b"-" + good[1:],
    ast.Codec.PLMN_DOMAIN: lambda good: b"x" * len(good),
    ast.Codec.EPC_PLMN_DOMAIN: lambda good: b"x" * len(good),
    ast.Codec.TIME_ZONE: lambda good: b"x" * len(good),
    # EAP-AKA's leading digit 0 prepended in front of the IMSI, what TS
    # 29.273 bans (REVIEW-N).
    ast.Codec.IMSI_ROOT_NAI: lambda good: b"0" + good,
    ast.Codec.MAC_ADDRESS: lambda good: good.lower(),
    ast.Codec.MAC_ADDRESS_ANY_CASE: lambda good: good.replace(b"-", b":"),
    ast.Codec.BASE64: lambda good: b"!" + good[1:],
    ast.Codec.SESSION_ID: lambda good: b"-" + good[1:],
    ast.Codec.IP_FILTER: lambda good: b"deny  " + good[6:],
    ast.Codec.IP_ADDRESS: lambda good: b"\x00\x03" + good[2:],
    # The last octet, of the interface identifier, set; the third, of the
    # prefix.
    ast.Codec.IP_ADDRESS_IPV6_PREFIX: lambda good: good[:-1] + b"\x01",
    ast.Codec.IP_ADDRESS_IPV6_INTERFACE_ID: lambda good: good[:2] + b"\x20" + good[3:],
}


def _tbcd(digits: str) -> bytes:
    nibbles = [int(d) for d in digits] + ([0xF] if len(digits) % 2 else [])
    return bytes(nibbles[i] | nibbles[i + 1] << 4 for i in range(0, len(nibbles), 2))


def _digits(codec: ast.Codec, count: int) -> bytes:
    digits = ("1234567890" * 2)[:count]
    return _tbcd(digits) if codec is ast.Codec.E164_TBCD else digits.encode()


def _integer(data_type: ast.DataType, value: int) -> bytes:
    size = _FIXED[data_type]
    signed = data_type in (
        ast.DataType.INTEGER32,
        ast.DataType.INTEGER64,
        ast.DataType.ENUMERATED,
    )
    return value.to_bytes(size, "big", signed=signed)


def _codec_of(rules: Sequence[dictionary.Rule]) -> ast.Codec | None:
    """The codec the rules give the payload, an element being none."""
    return next(
        (
            rule.codec
            for rule in rules
            if rule.kind == "encoding" and rule.codec is not ast.Codec.ELEMENT
        ),
        None,
    )


def _codec_sample(codec: ast.Codec, rules: Sequence[dictionary.Rule]) -> bytes:
    """A sample of `codec`'s layout the rules hold: an `ip-filter` of the
    direction one of them restricts it to."""
    sample = _CODEC[codec]
    if codec is ast.Codec.IP_FILTER and any(
        rule.filter is not None and rule.filter.direction is ast.IpFilterDirection.OUT
        for rule in rules
        if rule.kind == "encoding"
    ):
        return sample.replace(b"permit in ", b"permit out ", 1)
    return sample


def _element_of(rule: dictionary.Rule) -> elements.Element | None:
    """The registry's entry for an `encoding element` rule, where it checks
    something."""
    if rule.kind != "encoding" or rule.codec is not ast.Codec.ELEMENT:
        return None
    if rule.document is None:
        return None
    found = elements.lookup(rule.document, rule.clause, rule.element)
    return found if found is not None and found.checks else None


def _holds(
    rule: dictionary.Rule,
    payload: bytes,
    data_type: ast.DataType,
    codec: ast.Codec | None,
) -> bool:
    """Whether a value rule holds of `payload` as the plugin checks it; a rule
    it cannot tell, or a predicate, holds."""
    if rule.kind == "length":
        if rule.unit is ast.LengthUnit.OCTETS:
            count: int | None = len(payload)
        elif rule.unit is ast.LengthUnit.CHARACTERS:
            # Octets no UTF-8 text holds break it, having no characters.
            try:
                count = len(payload.decode("utf-8"))
            except UnicodeDecodeError:
                return False
        else:
            count = None if codec is None else constraints.digit_count(codec, payload)
        return count is None or (
            (rule.low is None or count >= rule.low)
            and (rule.high is None or count <= rule.high)
        )
    if rule.kind == "exclude":
        # Names are read where the AVP is known (`_items_hold`); here, the
        # numbers, ranges and literals.
        return not constraints.items_hold(_ast_items(rule.values), data_type, payload)
    if _always(rule):
        held = constraints.items_hold(_ast_items(rule.values), data_type, payload)
        return held is not False
    if rule.kind == "range":
        value = constraints.integer_value(data_type, payload)
        if value is None:
            return True
        return (rule.low is None or value >= rule.low) and (
            rule.high is None or value <= rule.high
        )
    if rule.kind == "encoding" and (entry := _element_of(rule)) is not None:
        return elements.problem(entry, payload, data_type) is None
    if rule.kind == "encoding" and rule.codec is not None:
        # A payload the codec cannot read is no value of its layout to
        # build, though the plugin leaves it unchecked.
        return (
            not constraints.codec_unreadable(rule.codec, payload)
            and constraints.codec_problem(rule.codec, payload, rule.filter) is None
        )
    if rule.kind == "bits" and rule.relation is not None:
        value = constraints.bits_value(data_type, payload)
        if value is None:
            return True
        width = 8 * len(payload)
        return constraints.bits_problem(rule.relation, rule.bits, value, width) is None
    return True


def _set_bits(rules: Sequence[dictionary.Rule]) -> int:
    """The number with the bits the `set` rules among `rules` name."""
    return sum(
        {
            1 << bit
            for rule in rules
            if rule.kind == "bits" and rule.relation is ast.BitsRelation.SET
            for bit in rule.bits
        }
    )


def _m_free(node: _Avp) -> bool:
    """Whether the rule set leaves `node`'s M flag to the sender at its
    position in the print (`_Held`): neither must, must not nor should not.
    A node no print has placed yet is held to nothing."""
    return node.cells[0] is None


def _flag_broken(node: _Avp, rule: dictionary.Rule) -> bool:
    """Whether `node`, and with `deep` an AVP framed inside it, holds its M
    flag against a flag rule."""
    wanted = rule.relation is ast.BitsRelation.SET
    if bool(node.flags & _M) != wanted:
        return True
    return rule.deep and any(_flag_broken(child, rule) for child in node.children)


# Why a value rule's negative is not built.
_NO_BREAKING_VALUE = "no value of the AVP breaks it and keeps its other rules"
_BREAKS_PREDICATE = "the value breaking it breaks a predicate on it too"
# Why a flag rule's negative is not built: the message as sent holds the
# flag as another rule on the AVP wants it.
_FLAG_SET_BACK = "a flag rule with no scope after if sets the M bit back"


def _set_flag(node: _Avp, rule: dictionary.Rule) -> bool:
    """Give `node`, and with `deep` each AVP inside it, the M flag a flag
    rule wants, where its AVP table leaves the flag free; whether all could
    take it."""
    wanted = rule.relation is ast.BitsRelation.SET
    done = True
    if bool(node.flags & _M) != wanted:
        if not _m_free(node):
            done = False
        else:
            node.flags = node.flags | _M if wanted else node.flags & ~_M
    if rule.deep:
        for child in node.children:
            done = _set_flag(child, rule) and done
    return done


def _guarded(rule: dictionary.Rule) -> bool:
    """Whether `rule` is a value rule after `if`, holding only where one of
    its conditions does."""
    return bool(rule.conditions) and rule.kind in (
        "length",
        "range",
        "exclude",
        "encoding",
        "bits",
        *_RELATIONS,
    )


def _always(rule: dictionary.Rule) -> bool:
    """Whether `rule` is a values rule with no conditions, which holds of
    the payload alone, as a value rule does."""
    return rule.kind == "values" and not rule.conditions


def _value_rules(rules: Sequence[dictionary.Rule]) -> list[dictionary.Rule]:
    return [
        rule
        for rule in rules
        if (
            rule.kind in ("length", "range", "exclude", "encoding", "bits")
            or _always(rule)
        )
        and not (
            rule.kind == "encoding"
            and rule.codec is ast.Codec.ELEMENT
            and _element_of(rule) is None
        )
    ]


class _Values:
    """The dictionary's numbers: each reading's enumerated values, the result
    codes, bits and integer values its value tables name."""

    def __init__(self, built: dictionary.Dictionary) -> None:
        self.avps = {avp.id: avp for avp in built.avps}
        self.bits: dict[str, set[int]] = {}
        # An integer AVP's values a `values` table names, by identity.
        self.named: dict[str, set[int]] = {}
        # And by the name a `values` table gives each, as the plugin reads a
        # condition naming one (TS 29.336's Monitoring-Type, an Unsigned32).
        self.value_names: dict[str, dict[str, int]] = {}
        self.bit_names: dict[str, dict[str, int]] = {}
        self.codes: dict[str, int] = {}
        # Each vendor's result codes, in the order the tables give them.
        self.vendor_codes: dict[int, list[int]] = {}
        for table in built.value_tables:
            if table.kind is ast.ValueKind.BITS:
                for identifier in table.avp_ids:
                    identity = identifier.partition("@")[0]
                    self.bits.setdefault(identity, set()).update(
                        row.value for row in table.rows
                    )
                    self.bit_names.setdefault(identity, {}).update(
                        {row.name: row.value for row in table.rows}
                    )
            elif table.kind is ast.ValueKind.VALUES:
                for identifier in table.avp_ids:
                    identity = identifier.partition("@")[0]
                    self.named.setdefault(identity, set()).update(
                        row.value for row in table.rows
                    )
                    names = self.value_names.setdefault(identity, {})
                    for row in table.rows:
                        names.setdefault(row.name, row.value)
            elif table.kind is ast.ValueKind.RESULT_CODES:
                for row in table.rows:
                    self.codes.setdefault(row.name, row.value)
                    self.vendor_codes.setdefault(table.vendor_id, []).append(row.value)

    def number(self, avp: dictionary.Avp, value: object) -> int | None:
        """The number `value`, a number or a name `avp`'s values or the result
        codes give, stands for; None for one none gives, or another item."""
        if isinstance(value, int):
            return value
        if not isinstance(value, str):
            return None
        for each in avp.values:
            if each.kind == "value" and each.name == value:
                return each.value
        if (
            avp.data_type is not ast.DataType.ENUMERATED
            and (found := self.value_names.get(_identity(avp), {}).get(value))
            is not None
        ):
            return found
        return self.codes.get(value)

    def bit(self, avp: dictionary.Avp, bit: int | str | None) -> int | None:
        if bit is None or isinstance(bit, int):
            return bit
        return self.bit_names.get(_identity(avp), {}).get(bit)


def _identity(avp: dictionary.Avp) -> str:
    return f"{avp.vendor_id}:{avp.code}"


def _opaque(avp: dictionary.Avp) -> bool:
    """Whether `avp` is Failed-AVP, which RFC 6733 section 7.5 lets hold the
    failed AVP as received: a checker holds it to its `1* { AVP }` alone, so
    nothing inside it is broken for a negative vector (TS 29.338's ALA, its
    Failed-AVP holding a Vendor-Id)."""
    return avp.vendor_id == 0 and avp.code == _FAILED_AVP


# The base protocol's AVPs naming an application (RFC 6733 sections 6.8,
# 6.9), which a message holds its own application's id in.
_APPLICATION_IDS = frozenset({258, 259})


def _payload(
    avp: dictionary.Avp,
    rules: Sequence[dictionary.Rule],
    values: _Values,
    application: int | None = None,
) -> bytes | None:
    """A valid payload for a non-grouped `avp` under its value `rules`, or
    None where none satisfies them. An Auth-Application-Id or
    Acct-Application-Id holds `application`, the id of the message's own
    application, where the rules allow it, as another document's rule on
    the command holds it (ETSI TS 183 017's Gq commands, 16777222)."""
    rules = _value_rules(rules)
    codec = _codec_of(rules)
    data_type = avp.data_type
    laid_out = [
        found
        for rule in rules
        if (entry := _element_of(rule)) is not None
        and (found := elements.sample(entry, data_type)) is not None
    ]
    candidates: list[bytes] = []
    if data_type in _FIXED:
        numbers: list[int] = []
        if avp.name == "Result-Code":
            numbers.append(2001)
        elif avp.name == "Experimental-Result-Code":
            numbers += [
                code
                for vendor, codes in sorted(values.vendor_codes.items())
                if vendor
                for code in codes
            ][:1]
        elif avp.name == "Vendor-Id":
            # The vendor of that first code, so that an Experimental-Result
            # holds a code of its Vendor-Id, as a rule on the code names it.
            numbers += [vendor for vendor in sorted(values.vendor_codes) if vendor][:1]
        if data_type is ast.DataType.ENUMERATED:
            numbers += [
                v.value for v in avp.values if v.kind == "value" and v.value is not None
            ]
            if not any(v.kind == "value" for v in avp.values):
                numbers.append(0)
        else:
            for rule in rules:
                if rule.kind == "range":
                    numbers += [n for n in (rule.low, rule.high) if n is not None]
                if (
                    rule.kind == "bits"
                    and rule.relation is ast.BitsRelation.AT_LEAST_ONE
                ):
                    numbers.insert(0, 1 << rule.bits[0])
            if required := _set_bits(rules):
                numbers.insert(0, required)
            # A value a table names before any other.
            numbers[:0] = sorted(values.named.get(_identity(avp), ()))
            numbers += [0, 1]
            if avp.vendor_id == 0 and avp.code in _APPLICATION_IDS:
                numbers.insert(0, application or 0)
        for rule in rules:
            entry = _element_of(rule)
            for shape in () if entry is None else entry.checks:
                if isinstance(shape, elements.Integer):
                    numbers += [n for n in (shape.low, shape.high) if n is not None]
        if data_type in (ast.DataType.FLOAT32, ast.DataType.FLOAT64):
            return b"\0" * _FIXED[data_type]
        bounds = constraints.integer_bounds(data_type) or (0, 2**32 - 1)
        candidates = [
            _integer(data_type, n) for n in numbers if bounds[0] <= n <= bounds[1]
        ]
    elif codec is not None and codec is not ast.Codec.ELEMENT:
        lengths = [
            r for r in rules if r.kind == "length" and r.unit is ast.LengthUnit.DIGITS
        ]
        if codec in (ast.Codec.E164_TBCD, ast.Codec.DIGITS):
            counts = [r.low for r in lengths if r.low] + [
                r.high for r in lengths if r.high
            ]
            candidates = [_digits(codec, n) for n in [*counts, 10, 15, 1]]
        else:
            candidates = [_codec_sample(codec, rules)]
    elif data_type is ast.DataType.GROUPED:
        # Typed Grouped by a table that prints no rule for it: nothing in it.
        candidates = [b""]
    else:
        base = _TEXT.get(data_type, b"seanchai")
        candidates = [base]
        for rule in rules:
            if rule.kind == "length" and rule.unit in (
                ast.LengthUnit.OCTETS,
                ast.LengthUnit.CHARACTERS,
            ):
                # The least length, or the most where no least is set; an
                # empty one where that is 0 (RFC 4072 section 4.1.4's
                # EAP-Key-Name of a Diameter-EAP-Request, length 0).
                size = rule.low or (len(base) if rule.high is None else rule.high)
                filler = b"\x01" if data_type is ast.DataType.OCTET_STRING else b"a"
                candidates.insert(0, (base + filler * size)[:size])
        if data_type is ast.DataType.OCTET_STRING and any(
            rule.kind == "bits" for rule in rules
        ):
            # Octets holding no bit but those the rules set.
            size = len(candidates[0])
            required = _set_bits(rules)
            if required < 1 << 8 * size:
                candidates.insert(0, required.to_bytes(size, "big"))
        candidates[:0] = laid_out
    # A values rule's items first, where it lists any the type holds; an
    # element's sample begun by an item's `starts` octets before them, an
    # item that is but the beginning of a payload laid out as the element
    # (RFC 4072's EAP-Reissued-Payload, an EAP packet whose Code is a
    # Request's).
    for rule in rules:
        if _always(rule):
            candidates[:0] = _item_payloads(rule.values, avp, values)
            candidates[:0] = [
                each.octets + found[len(each.octets) :]
                for each in rule.values
                if isinstance(each, dictionary.OctetLiteral) and each.starts
                for found in laid_out
                if len(each.octets) < len(found)
            ]
    if (sample := _SAMPLES.get((avp.vendor_id, avp.code))) is not None and (
        data_type not in _FIXED
    ):
        candidates.insert(0, sample)
    for payload in candidates:
        if all(_holds(rule, payload, data_type, codec) for rule in rules):
            return payload
    return None


def _variants(avp: dictionary.Avp, payload: bytes) -> Iterator[bytes]:
    """Other payloads of `avp` than `payload`, for a member a `unique` rule
    names: another of its values or numbers, or the text with a digit
    after it."""
    data_type = avp.data_type
    if data_type in _FIXED:
        value = constraints.integer_value(data_type, payload)
        bounds = constraints.integer_bounds(data_type)
        if value is None or bounds is None:
            return
        named = [
            v.value for v in avp.values if v.kind == "value" and v.value is not None
        ]
        numbers = named if data_type is ast.DataType.ENUMERATED else range(1, 10)
        for number in numbers:
            candidate = number if named else value + number
            if candidate != value and bounds[0] <= candidate <= bounds[1]:
                yield _integer(data_type, candidate)
        return
    for digit in "123456789":
        yield payload + digit.encode()


# --- messages as trees ------------------------------------------------------


@dataclasses.dataclass
class _Avp:
    """One AVP of a message being built."""

    avp: dictionary.Avp
    flags: int
    payload: bytes | None = None
    children: list[_Avp] = dataclasses.field(default_factory=list)
    # The member it fills, for predicates and positions.
    member: dictionary.Member | None = None
    # The M and P cells the rule set holds it to where the message places
    # it (`_Held`); None where nothing is required.
    cells: tuple[ruleset.Cell | None, ruleset.Cell | None] = (None, None)
    # Whether every step down to it is a member its holder's body lists,
    # where the rules a reading carries hold (APPLICABILITY-2 2.2).
    listed: bool = False

    def data(self) -> bytes:
        """The AVP's data: its payload, or its members encoded."""
        if self.payload is not None:
            return self.payload
        return b"".join(child.encode() for child in self.children)

    def encode(self) -> bytes:
        data = self.data()
        vendor = self.flags & _V
        length = (12 if vendor else 8) + len(data)
        out = struct.pack("!I", self.avp.code) + bytes([self.flags])
        out += length.to_bytes(3, "big")
        if vendor:
            out += struct.pack("!I", self.avp.vendor_id)
        out += data
        return out + b"\0" * (-len(out) % 4)

    def node(self) -> Node:
        return Node(
            name=self.avp.name,
            code=self.avp.code,
            vendor_id=self.avp.vendor_id if self.flags & _V else None,
            flags="".join(
                letter
                for letter, bit in (("V", _V), ("M", _M), ("P", _P))
                if self.flags & bit
            ),
            data=None if self.payload is None else self.payload.hex(),
            children=tuple(child.node() for child in self.children),
        )

    def copy(self) -> _Avp:
        return dataclasses.replace(
            self, children=[child.copy() for child in self.children]
        )


def _checked(node: _Avp) -> constraints.Avp:
    """A built AVP as the value helpers read its value: its type and data, and
    a grouped one's members alike."""
    return constraints.Avp(
        node.avp.name,
        node.avp.data_type,
        node.data(),
        tuple(map(_checked, node.children)),
    )


def _flags(avp: dictionary.Avp) -> int:
    """The flags an AVP is built with before its print places it
    (`_Held`): V for a vendor's, M where its definition's table asks."""
    rules = avp.flag_rules
    flags = 0
    if ast.AvpFlag.MANDATORY in rules.must:
        flags |= _M
    if avp.vendor_id != 0 or ast.AvpFlag.VENDOR in rules.must:
        flags |= _V
    return flags


# The cells a bit is set or cleared for.
_CLEARED = frozenset({ruleset.Cell.MUST_NOT, ruleset.Cell.SHOULD_NOT})


def _cell(fact: ruleset.FlagFact) -> ruleset.Cell | None:
    """The cell a bit is held to, None where nothing is or the rows leave it
    undecided (the plugin leaves it unchecked)."""
    held = fact.requirement
    return held.cell if isinstance(held, ruleset.Requirement) else None


def _entry(
    entries: Sequence[ruleset.FlagEntry],
    listed: bool,
    chain: Sequence[tuple[int, int]],
) -> ruleset.FlagEntry | None:
    """The flag entry an occurrence is held to, as the plugin takes it: where
    every step down to it is listed, one `below` a grouped AVP on its path,
    else one `inside` the grouped AVP holding it, else its `uses`; else the
    entry for `any` occurrence."""
    if listed:
        for entry in entries:
            if entry.position.kind == "below" and entry.position.below in chain:
                return entry
        if chain:
            for entry in entries:
                if (
                    entry.position.kind == "inside"
                    and entry.position.below == chain[-1]
                ):
                    return entry
        for entry in entries:
            if entry.position.kind == "uses":
                return entry
    for entry in entries:
        if entry.position.kind == "any":
            return entry
    return None


class _Held:
    """The M and P bits the rule set holds each AVP of a message to, by the
    print the message is of (APPLICABILITY-2 step 5): the flag entry of the
    AVP's position, its reading the print's slot's, else the one `* [ AVP ]`
    admits."""

    def __init__(self, rules: ruleset.RuleSet) -> None:
        self.rules = rules
        self.prints: dict[tuple[str, str, int, bool], ruleset.Print] = {}
        for each in rules.prints:
            self.prints.setdefault(
                (each.document, each.section, each.code, each.request), each
            )
        # The clauses, by document, of the blocks whose rules the rule set
        # attaches to each print, with the AVP each rule is on.
        self.attached: dict[int, set[tuple[str, str, tuple[int, int]]]] = {}
        for rule in rules.rules:
            if rule.where.authority is not ruleset.Authority.ATTACHED:
                continue
            clause = rule.locator.document, rule.locator.block.split("#")[0]
            for each in rule.where.prints or ():
                self.attached.setdefault(each, set()).add((*clause, rule.on))

    def holds_every(
        self,
        command: dictionary.Command,
        each: dictionary.Constraint,
        avps: Mapping[str, dictionary.Avp],
    ) -> bool:
        """Whether a block holding in every answer or request (RFC 6733's)
        holds in `command`'s print, as the rule set attaches it: in every
        print whose body reaches what it reads (TS 29.061's Gmb STA, RFC 6733
        7.6's Result-Code or Experimental-Result), where the dictionary
        reads the documents built on RFC 6733 alone."""
        print_ = self.print_of(command)
        if print_ is None:
            return True
        attached = self.attached.get(print_.id, set())
        return any(
            (each.reference, each.section, (avp.vendor_id, avp.code)) in attached
            for avp_id in each.avp_ids
            if (avp := avps.get(avp_id)) is not None
        )

    def print_of(self, command: dictionary.Command) -> ruleset.Print | None:
        return self.prints.get(
            (
                command.defined_in,
                command.section,
                command.command_code,
                command.is_request,
            )
        )

    def place(self, message: _Message, kept: Sequence[_Avp] = ()) -> None:
        """Give every AVP of `message` the cells its position holds it to,
        and the bits they ask (must: set; must not, should not: clear;
        otherwise as built), but those of `kept`, which a negative breaks."""
        rules = self.rules
        print_ = self.print_of(message.command)
        if print_ is None:
            return
        body = rules.bodies[print_.body]
        flags = print_.flags
        if message.error_bit and not message.command.is_request:
            form = (
                print_.error_form
                if print_.error_form is not None
                else rules.base_error_form
            )
            if form is None:
                return
            body = rules.bodies[rules.error_forms[form].body]
            # The form's positions as the print places it (REVIEW-E B1).
            flags = print_.error_flags
        spared = {id(node) for node in kept}

        def walk(
            nodes: Sequence[_Avp],
            body: ruleset.Body | None,
            chain: tuple[tuple[int, int], ...],
            above: bool,
        ) -> None:
            for node in nodes:
                identity = (node.avp.vendor_id, node.avp.code)
                slot = (
                    None
                    if body is None
                    else next((s for s in body.slots if s.identity == identity), None)
                )
                if slot is not None and slot.reading is not None:
                    reading: int | None = slot.reading
                    listed = above
                else:
                    reading = print_.admitted.get(
                        identity, rules.defaults.get(identity)
                    )
                    listed = False
                entry = _entry(flags.get(identity, ()), listed, chain)
                cells = (
                    (None, None) if entry is None else (_cell(entry.m), _cell(entry.p))
                )
                node.cells = cells
                if id(node) not in spared:
                    for cell, bit in zip(cells, (_M, _P), strict=True):
                        if cell is ruleset.Cell.MUST:
                            node.flags |= bit
                        elif cell in _CLEARED:
                            node.flags &= ~bit
                if node.children and reading is not None:
                    inner = rules.readings[reading].body
                    walk(
                        node.children,
                        None if inner is None else rules.bodies[inner],
                        (*chain, identity),
                        listed,
                    )

        walk(message.nodes, body, (), True)


class _Unbuildable(SeanchaiError):
    """A required member the corpus cannot complete, or no valid value."""


@dataclasses.dataclass(frozen=True)
class _Scope:
    """A body and the constraints its owner holds for its members, by name;
    for an answer whose rules read its request, the request's scope."""

    members: tuple[dictionary.Member, ...]
    rules: Mapping[str, tuple[dictionary.Constraint, ...]]
    name: str
    request: _Scope | None = None
    # Whether every step down to the body's holder is listed: where not,
    # the rules its reading carries for its members do not hold.
    listed: bool = True


def _unlisted(scope: _Scope, nodes: Sequence[_Avp]) -> list[_Avp]:
    """Those of `nodes` the body of `scope` does not list, which its
    `* [ AVP ]` admits."""
    listed = {m.name for m in scope.members if m.avp is not None}
    return [n for n in nodes if n.avp.name not in listed]


def _named(node: _Avp, name: str) -> bool:
    """Whether `node` is the member `name` of what holds it, listed or
    admitted by its `* [ AVP ]`."""
    return (node.member.name if node.member else node.avp.name) == name


# The rules on an AVP's own value, flags, members, or beside its own kind.
_ON_VALUE = frozenset(
    {
        "length",
        "range",
        "exclude",
        "encoding",
        "bits",
        "values",
        "flag",
        "unique",
        "members",
        "members-total",
        "equals",
        "differs",
        "at-most",
        "at-least",
        "below",
    }
)


def _terms(rule: dictionary.Rule) -> list[dictionary.Condition]:
    """Every condition of a rule's alternatives."""
    return [each for conjunction in rule.conditions for each in conjunction]


def _listed_holds(
    value: int, avp: dictionary.Avp, condition: dictionary.Condition, values: _Values
) -> bool:
    """Whether `value` is one of an `in` condition's values or ranges."""
    return any(
        listed.low <= value and (listed.high is None or value <= listed.high)
        if isinstance(listed, dictionary.ValueRange)
        else False
        if isinstance(listed, dictionary.OctetLiteral)
        else value == values.number(avp, listed)
        for listed in condition.values
    )


def _ast_items(items: Sequence[dictionary.Item]) -> tuple[ast.Item, ...]:
    """A dictionary's list items as the AST's, which the value helpers read."""
    return tuple(
        ast.ValueRange(low=each.low, high=each.high)
        if isinstance(each, dictionary.ValueRange)
        else ast.OctetLiteral(text=each.text, hex=each.hex, starts=each.starts)
        if isinstance(each, dictionary.OctetLiteral)
        else each
        for each in items
    )


def _items_hold(
    items: Sequence[dictionary.Item],
    avp: dictionary.Avp,
    payload: bytes,
    values: _Values | None = None,
) -> bool | None:
    """Whether `payload` of `avp` meets one of a list's items, as the
    plugin's core reads it (`constraints.items_hold`), names read in `avp`'s
    values; None where that cannot be told."""
    names = {
        each: number
        for each in items
        if isinstance(each, str)
        and values is not None
        and (number := values.number(avp, each)) is not None
    }
    return constraints.items_hold(_ast_items(items), avp.data_type, payload, names)


def _item_payloads(
    items: Sequence[dictionary.Item], avp: dictionary.Avp, values: _Values
) -> list[bytes]:
    """A payload of `avp` meeting each item it can, in order: a number, a
    name's number, a range's low bound, a literal's octets."""
    found = []
    for each in items:
        if isinstance(each, dictionary.OctetLiteral):
            if avp.data_type in constraints.OCTET_TYPES:
                found.append(each.octets)
            continue
        if avp.data_type not in _FIXED:
            continue
        number = (
            each.low
            if isinstance(each, dictionary.ValueRange)
            else values.number(avp, each)
        )
        bounds = constraints.integer_bounds(avp.data_type)
        if (
            number is not None
            and bounds is not None
            and bounds[0] <= number <= bounds[1]
        ):
            found.append(_integer(avp.data_type, number))
    return found


def _other_octets(
    literal: dictionary.OctetLiteral, avp: dictionary.Avp
) -> Iterator[bytes]:
    """Payloads near a literal's octets meeting no literal like it: its last
    octet replaced, by the next of `a` to `z` for a text one, by the next
    octet for a hex one, kept valid UTF-8 for a UTF8String."""
    octets = literal.octets
    if literal.text is not None:
        last = octets[-1:]
        letters = b"abcdefghijklmnopqrstuvwxyz"
        start = letters.find(last) + 1 if last in letters else 0
        for step in range(26):
            yield octets[:-1] + letters[(start + step) % 26 : (start + step) % 26 + 1]
        return
    for step in range(1, 256):
        candidate = octets[:-1] + bytes([(octets[-1] + step) % 256])
        if avp.data_type is ast.DataType.UTF8_STRING:
            try:
                candidate.decode("utf-8")
            except UnicodeDecodeError:
                continue
        yield candidate


def _item_text(each: dictionary.Item) -> str:
    """A list's item as a vector's rule says it."""
    if isinstance(each, dictionary.ValueRange):
        return f"{each.low}..{'*' if each.high is None else each.high}"
    if isinstance(each, dictionary.OctetLiteral):
        form = f'text "{each.text}"' if each.text is not None else f'hex "{each.hex}"'
        return f"starts {form}" if each.starts else form
    return str(each)


def _positive(condition: dictionary.Condition) -> dictionary.Condition:
    """`condition` without its `not`."""
    return condition.model_copy(update={"negated": False})


def _unrooted(condition: dictionary.Condition) -> dictionary.Condition:
    """A `@message/` condition as a condition on the top level's members."""
    return condition.model_copy(update={"root": None})


def _deeper(condition: dictionary.Condition) -> dictionary.Condition:
    """`condition` from the grouped AVP its path names first, its selectors
    on the steps after it."""
    return condition.model_copy(
        update={
            "root": None,
            "path": condition.path[1:],
            "where": tuple(
                each.model_copy(update={"step": each.step - 1})
                for each in condition.where
                if each.step
            ),
        }
    )


def _tests_at(
    reference: dictionary.Reference, step: int
) -> tuple[dictionary.Condition, ...]:
    """The tests of `reference`'s selector on `step`, none where it has none."""
    return next((each.tests for each in reference.where if each.step == step), ())


def _presence(condition: dictionary.Condition) -> bool:
    """Whether `condition` asks only whether a sibling is there."""
    return (
        condition.root is None
        and len(condition.path) == 1
        and not condition.where
        and not condition.count
        and condition.value is None
        and condition.bit is None
        and not condition.values
    )


def _reads_request(rule: dictionary.Rule) -> bool:
    """Whether `rule` reads an AVP of the request its answer answers."""
    references: list[dictionary.Reference] = [*_terms(rule)]
    references += [
        each.value
        for each in _terms(rule)
        if isinstance(each.value, dictionary.Reference)
    ]
    if rule.reference is not None:
        references.append(rule.reference)
    return any(each.root == ast.Root.REQUEST for each in references)


# What a header condition says can be made of a vector where it is not met.
_FIXED_BY_HEADER = "the condition is fixed by the command's header"


def _header_holds(
    condition: dictionary.Condition, header: tuple[int, int, int]
) -> bool:
    """Whether a condition on a header field, without its `not`, holds of a
    header's flags, command code and application id."""
    flags, code, application = header
    field = condition.path[0]
    if field in _HEADER_FLAGS:
        return bool(flags & _HEADER_FLAGS[field])
    number = application if field == "Application-ID" else code
    return _number_holds(condition, number)


def _number_holds(condition: dictionary.Condition, number: int) -> bool:
    """Whether a header number or a count meets a condition's number test."""
    if condition.values:
        return any(
            listed.low <= number and (listed.high is None or number <= listed.high)
            if isinstance(listed, dictionary.ValueRange)
            else number == listed
            for listed in condition.values
        )
    return number == condition.value


# Why a negative is skipped whose breaking value makes the rule's own
# conditions fail, so that it holds there.
_GUARD_LOST = "the value breaking it fails its conditions"

# The words relating an AVP's value to another's.
_RELATIONS = ("equals", "differs", "at-most", "at-least", "below")
# A relation's target value: its type (an AVP's, or `constraints.NUMBER`),
# and an AVP's payload or a number.
_Target = tuple[ast.DataType | str | None, bytes | int]


def _legacy(rule: dictionary.Rule) -> bool:
    """Whether `rule` is an `equals` of an AVP's path, which the vectors held
    before the other relations: its value copied, octet for octet."""
    return (
        rule.kind == "equals"
        and rule.reference is not None
        and rule.reference.root != ast.Root.HEADER
        and not rule.reference.count
    )


def _encode_time(seconds: int) -> bytes | None:
    """A Time payload of `seconds` since 1900, within RFC 4330's two eras."""
    if not 2**31 <= seconds < 2**32 + 2**31:
        return None
    return (seconds if seconds < 2**32 else seconds - 2**32).to_bytes(4, "big")


def _relating(
    word: str, avp: dictionary.Avp, target: _Target, breaking: bool
) -> list[bytes]:
    """Payloads of `avp` standing to `target` as `word` says, or with
    `breaking` not: the target's own value, or one more or less (`equals`
    holding and `differs` broken by the same; `at-most` broken by one above,
    `at-least` by one below, `below` by the same), as their types compare
    (`constraints.relation_type`); none where none is in the type's
    bounds."""
    kind, value = target
    # `above`, the target's side of a `below`.
    how = constraints.relation_type(
        "below" if word == "above" else word, avp.data_type, kind
    )
    if how is None:
        return []
    keeps = {
        "equals": (0,),
        "differs": (1, -1),
        "at-most": (0, -1),
        "at-least": (0, 1),
        "below": (-1,),
        "above": (1,),
    }
    breaks = {
        "equals": (1, -1),
        "differs": (0,),
        "at-most": (1,),
        "at-least": (-1,),
        "below": (0, 1),
        "above": (0, -1),
    }
    steps = (breaks if breaking else keeps)[word]
    if how == "oct":
        assert isinstance(value, bytes)
        if 0 in steps:
            return [value]
        return [each for each in _variants(avp, value) if each != value]
    found: list[bytes] = []
    for step in steps:
        if how == "addr":
            assert isinstance(value, bytes)
            width = len(value) - 2
            number = int.from_bytes(value[2:], "big") + step
            if width > 0 and 0 <= number < 1 << 8 * width:
                found.append(value[:2] + number.to_bytes(width, "big"))
        elif how == "time":
            assert isinstance(value, bytes)
            seconds = constraints.time_value(value)
            made = None if seconds is None else _encode_time(seconds + step)
            if made is not None:
                found.append(made)
        else:
            number = (
                value
                if isinstance(value, int)
                else constraints.integer_value(kind, value)
                if isinstance(kind, ast.DataType)
                else None
            )
            if number is None or avp.data_type is None:
                continue
            bounds = constraints.integer_bounds(avp.data_type)
            if bounds is None:
                continue
            if bounds[0] <= number + step <= bounds[1]:
                found.append(_integer(avp.data_type, number + step))
    return found


class _Builder:
    def __init__(self, built: dictionary.Dictionary) -> None:
        self.built = built
        self.values = _Values(built)
        self.avps = self.values.avps
        # The header of the message being built, its flags, command code and
        # application id, and its top-level AVPs and the members its body
        # prints, which `@header/` and `@message/` read.
        self.header: tuple[int, int, int] = (0, 0, 0)
        self.top: list[_Avp] = []
        self.top_members: dict[str, dictionary.Avp] = {}
        self.top_body: tuple[dictionary.Member, ...] = ()
        # Whether a condition on the header kept `make_hold` or `make_fail`
        # from what it was asked.
        self.header_fixed = False
        # The command's constraints on a path within it (`within_path`).
        self.paths: tuple[dictionary.Constraint, ...] = ()
        # The command's document, and that of the block whose rule is being
        # built: whose reading of a name a `* [ AVP ]` admits is built.
        self.document: str | None = None
        self.block: dictionary.Constraint | None = None
        # A reading's own constraints, and a grouped reading's for its members.
        self.own: dict[str, list[dictionary.Constraint]] = {}
        self.within: dict[str, dict[str, list[dictionary.Constraint]]] = {}
        # The application of the command being built, whose messages a
        # grouped AVP's rules read for one application hold in.
        self.application: int | None = None
        # The class of each rule the rule set compiles, by its block and its
        # index there (`RuleSet.classes`), which `holds` reads; and the
        # blocks `kept` has cut to the rules holding off a listed path.
        self.classes: Mapping[
            tuple[ruleset.BlockKey, int], frozenset[ruleset.Authority]
        ] = {}
        self.unlisted: dict[int, dictionary.Constraint | None] = {}
        for each in built.constraints:
            if each.messages is not None or each.within_path:
                # Every answer's or request's, or a command's on a path within
                # it: each command carries it.
                continue
            for identifier in each.avp_ids:
                if each.within is None:
                    self.own.setdefault(identifier, []).append(each)
                elif self.avps[identifier].name == each.within:
                    self.within.setdefault(identifier, {}).setdefault(
                        each.avp, []
                    ).append(each)

    def holds(self, each: dictionary.Constraint, index: int, listed: bool) -> bool:
        """Whether the rule set holds the `index`-th rule of the block `each`
        on an occurrence, `listed` where every step from the print's top
        level down to it is a slot its holder's body lists: the one place
        the generator asks it (APPLICABILITY-2 2.2, REVIEW-F B3). An attached
        rule holds where the model attaches its block, which the command
        that carries it says; a format rule wherever the AVP is; a carried
        rule, and one the rule set compiles nowhere, on a listed path alone.
        The class is the rule's own, never its block's or its clause's."""
        if listed or each.command is not None or each.messages is not None:
            return True
        found = self.classes.get((ruleset.block_key(each), index), frozenset())
        return bool(found) and ruleset.Authority.CARRIED not in found

    def kept(
        self, each: dictionary.Constraint, listed: bool
    ) -> dictionary.Constraint | None:
        """`each` as it holds on an occurrence (`holds`): whole on a listed
        path, else with the rules that hold there alone, None where none
        does."""
        if listed:
            return each
        if id(each) not in self.unlisted:
            index = 0
            readings = []
            for reading in each.readings:
                rules = []
                for rule in reading.rules:
                    if self.holds(each, index, False):
                        rules.append(rule)
                    index += 1
                if rules:
                    readings.append(reading.model_copy(update={"rules": tuple(rules)}))
            whole = sum(len(reading.rules) for reading in readings) == index
            self.unlisted[id(each)] = (
                each
                if whole
                else each.model_copy(update={"readings": tuple(readings)})
                if readings
                else None
            )
        return self.unlisted[id(each)]

    def held_own(self, avp_id: str, listed: bool) -> list[dictionary.Constraint]:
        """A reading's own constraints in the messages of `application`, as
        they hold on an occurrence of it (`kept`): those read for another
        application's left out (`; Application-ID:` on a block with no
        scope; a command's block chooses among the command's applications,
        which the command's rules hold)."""
        return [
            kept
            for each in self.own.get(avp_id, ())
            if each.command is not None
            or each.application_id in (None, self.application)
            if (kept := self.kept(each, listed)) is not None
        ]

    def held_within(self, avp_id: str) -> dict[str, list[dictionary.Constraint]]:
        """The constraints a grouped reading holds for its members, by name, in
        the messages of `application`: those read for another application's
        left out (TS 29.273's Feature-List-ID within Supported-Features)."""
        return {
            name: kept
            for name, held in self.within.get(avp_id, {}).items()
            if (
                kept := [
                    each
                    for each in held
                    if each.application_id in (None, self.application)
                ]
            )
        }

    def scope_of(
        self, avp: dictionary.Avp, chain: tuple[str, ...] = (), listed: bool = True
    ) -> _Scope:
        """A grouped AVP's body and the rules on its members: its own, and
        where `chain` names the grouped AVPs from the command's top level
        down to it, the command's on that path (`paths`). Where a step down
        to it is not `listed`, or its body lists not the member, the rules
        its reading carries for the member do not hold (APPLICABILITY-2
        2.2, REVIEW-E B3): format ones alone."""
        members = {m.name for m in avp.members if m.avp is not None}
        rules = {
            name: kept
            for name, held in self.held_within(avp.id).items()
            if (
                kept := [
                    found
                    for each in held
                    if (found := self.kept(each, listed and name in members))
                    is not None
                ]
            )
        }
        for each in self.paths:
            if chain and each.within_path == chain:
                rules.setdefault(each.avp, []).append(each)
        return _Scope(
            avp.members,
            {k: tuple(v) for k, v in rules.items()},
            avp.name,
            listed=listed,
        )

    def admitted(
        self,
        scope: _Scope,
        member: dictionary.Member | None,
        each: dictionary.Constraint,
    ) -> str | None:
        """The reading to build for the subject of `each`, a constraint of
        `scope`: its member's, or where the body lists it not, the
        constraint's own where the body's `* [ AVP ]` admits it (TS 32.299's
        CCA, its Supported-Features), the reading the Wireshark plugin holds
        it to; None where neither can be built."""
        if member is not None:
            return member.avp
        if not any(m.kind == "wildcard" for m in scope.members) or not each.avp_ids:
            return None
        if each.within is not None and not each.within_path:
            # A grouped AVP's constraint's readings are the grouped AVP's:
            # the member's is one of its name the output holds, its
            # document's first (RFC 8581's SourceID within RFC 7683's OC-OLR).
            found = self.admit(each.avp, each)
            return None if found is None else found.id
        return each.avp_ids[0] if each.avp_ids[0] in self.avps else None

    def admit(
        self, name: str, each: dictionary.Constraint | None
    ) -> dictionary.Avp | None:
        """The reading a body's `* [ AVP ]` admits by `name`, as a rule of the
        block `each` reads it: a command's block, its command's document's,
        then its own document's (`dictionary.admitted_reading`); of its own AVP
        the one it was read for (`admitted`)."""
        if (
            each is not None
            and each.avp == name
            and each.avp_ids
            and (each.within is None or each.within_path)
        ):
            return self.avps.get(each.avp_ids[0])
        documents = []
        if self.document is not None and (
            each is None or each.command or each.messages or each.within_path
        ):
            documents.append(self.document)
        if each is not None:
            documents.append(each.reference)
        found = dictionary.admitted_reading(self.avps.values(), name, documents)
        return None if found is None else self.avps[found]

    def room(self, scope: _Scope, nodes: Sequence[_Avp]) -> int | None:
        """How many more AVPs `nodes` may hold that the body of `scope` does
        not list: none without a `* [ AVP ]`, None for no bound."""
        wildcard = next((m for m in scope.members if m.kind == "wildcard"), None)
        if wildcard is None:
            return 0
        if wildcard.max_occurs is None:
            return None
        return max(wildcard.max_occurs - len(_unlisted(scope, nodes)), 0)

    def wildcard_avp(
        self, scope: _Scope, nodes: Sequence[_Avp], name: str
    ) -> dictionary.Avp | None:
        """The reading of `name` to add to `nodes` as an AVP the body of
        `scope` admits only through its `* [ AVP ]`; None where it lists the
        name, admits no more, or nothing says what the name means."""
        if any(m.name == name for m in scope.members) or self.room(scope, nodes) == 0:
            return None
        return self.admit(name, self.block)

    def add_pathed(
        self, scope: _Scope, nodes: list[_Avp], path: tuple[str, ...], maximal: bool
    ) -> None:
        """Add to `nodes`, the run within the grouped AVPs `path` names, what
        the command's rules on paths within it read there and the body admits
        only through its `* [ AVP ]`: the next step of a path, twice where
        `unique` holds it apart from those beside it, or the AVP itself where
        a rule is on its value."""
        chain = tuple(self.avps[each].name for each in path if each in self.avps)
        for each in self.paths:
            steps = (*each.within_path, each.avp)
            depth = len(chain)
            if depth >= len(steps) or steps[:depth] != chain:
                continue
            name = steps[depth]
            kinds = {rule.kind for reading in each.readings for rule in reading.rules}
            if depth == len(steps) - 1 and not kinds & _ON_VALUE:
                continue
            if any(m.name == name for m in scope.members) or any(
                n.avp.name == name for n in nodes
            ):
                continue
            avp = (
                self.avps.get(each.avp_ids[0] if each.avp_ids else "")
                if depth == len(steps) - 1
                else self.admit(name, each)
            )
            if avp is None:
                continue
            for _ in range(2 if depth == len(steps) - 2 and "unique" in kinds else 1):
                if self.room(scope, nodes) == 0:
                    break
                try:
                    nodes.append(self.avp(avp, scope, None, maximal, path))
                except _Unbuildable:
                    break

    def rules_for(
        self, avp: dictionary.Avp, scope: _Scope, name: str
    ) -> list[dictionary.Rule]:
        """The rules on `avp`, the member `name` of `scope`: its reading's
        own as they hold where it is (`holds`), and the scope's on it."""
        listed = scope.listed and any(
            m.name == name and m.avp is not None for m in scope.members
        )
        own = self.held_own(avp.id, listed)
        found = [
            rule
            for each in (*own, *scope.rules.get(name, ()))
            for reading in each.readings
            for rule in reading.rules
        ]
        return found

    def avp(
        self,
        avp: dictionary.Avp,
        scope: _Scope,
        member: dictionary.Member | None,
        maximal: bool,
        path: tuple[str, ...],
    ) -> _Avp:
        node = _Avp(
            avp, _flags(avp), member=member, listed=scope.listed and member is not None
        )
        flagged = [
            rule
            for each in self.held_own(avp.id, node.listed)
            for reading in each.readings
            for rule in reading.rules
            if rule.kind == "flag" and not rule.conditions
        ]
        if avp.kind == "grouped":
            if avp.id in path or len(path) > 24:
                raise _Unbuildable(f"{avp.name} holds itself")
            chain = (*(self.avps[each].name for each in path if each in self.avps),)
            inner = self.scope_of(avp, (*chain, avp.name), node.listed)
            node.children = self.body(inner, maximal, (*path, avp.id))
            rules = self.rules_for(avp, scope, member.name if member else avp.name)
            self.hold_members(
                inner, node.children, rules, (*path, avp.id), node, maximal
            )
            # The M flag its blocks with no scope want, where its table
            # leaves the flag free.
            for rule in flagged:
                _set_flag(node, rule)
            return node
        rules = self.rules_for(avp, scope, member.name if member else avp.name)
        # A value meeting the rules after `if` too, so that it holds whether
        # their conditions do; else one meeting those that always hold,
        # mended where the conditions hold (`settle`).
        payload = _payload(avp, rules, self.values, self.application)
        if payload is None and any(_guarded(rule) for rule in rules):
            payload = _payload(
                avp,
                [rule for rule in rules if not _guarded(rule)],
                self.values,
                self.application,
            )
        if payload is None:
            raise _Unbuildable(f"no value of {avp.name} meets its rules")
        node.payload = payload
        for rule in flagged:
            _set_flag(node, rule)
        return node

    def hold_members(
        self,
        inner: _Scope,
        children: list[_Avp],
        rules: Sequence[dictionary.Rule],
        path: tuple[str, ...],
        node: _Avp | None = None,
        maximal: bool = False,
    ) -> None:
        """Mend what the `members` rules among `rules` say of a grouped AVP's
        `children`: add a member one of which must be there, drop one that
        may not. A rule under conditions on `node`'s own members is mended
        where they hold; one under its siblings', which cannot be read of
        here, is left to the run once built (`hold_on_siblings`); one
        reading the request or the message, always. A maximal message's
        node rather has the value its own members' conditions test changed,
        so that they fail and it keeps every member."""
        for rule in rules:
            if rule.kind not in ("members", "members-total"):
                continue
            if node is not None and self.on_siblings(rule, node):
                continue
            if node is not None and (
                not self.members_apply(rule, node, None)
                or (maximal and self.fail_own(node, rule))
            ):
                continue
            if rule.kind == "members-total":
                self.hold_total(inner, children, rule, path)
                continue
            if rule.relation is ast.BitsRelation.ONLY:
                for child in children:
                    name = child.member.name if child.member else child.avp.name
                    if (
                        name not in rule.members
                        and child.member
                        and (child.member.min_occurs)
                    ):
                        raise _Unbuildable(f"{name} is required and a rule forbids it")
                children[:] = [
                    child
                    for child in children
                    if (child.member.name if child.member else "") in rule.members
                ]
                continue
            if rule.relation in (
                ast.BitsRelation.AT_MOST_ONE,
                ast.BitsRelation.EXACTLY_ONE,
            ):
                # One instance of them: a required one, or else the first.
                named = [
                    child
                    for child in children
                    if child.member is not None and child.member.name in rule.members
                ]
                required = [c for c in named if c.member and c.member.min_occurs]
                if len(required) > 1 or any(
                    c.member and c.member.min_occurs > 1 for c in required
                ):
                    raise _Unbuildable(
                        f"{', '.join(rule.members)} are required, and one at most"
                        " may be there"
                    )
                kept = required[0] if required else named[0] if named else None
                if len(named) > 1:
                    children[:] = [c for c in children if c not in named or c is kept]
                if rule.relation is ast.BitsRelation.AT_MOST_ONE:
                    continue
            if not any(
                child.member is not None and child.member.name in rule.members
                for child in children
            ):
                for name in rule.members:
                    member = next((m for m in inner.members if m.name == name), None)
                    if member is None or member.avp is None:
                        continue
                    try:
                        children.append(
                            self.avp(self.avps[member.avp], inner, member, False, path)
                        )
                    except _Unbuildable:
                        continue
                    self.satisfy(inner, children, False)
                    break
                else:
                    raise _Unbuildable(f"none of {', '.join(rule.members)} is built")

    def hold_total(
        self,
        inner: _Scope,
        children: list[_Avp],
        rule: dictionary.Rule,
        path: tuple[str, ...],
    ) -> None:
        """Mend a grouped AVP's `children` to as many members as a `members
        total` rule allows: drop the last members the body does not require
        while there are too many, add members the body admits, by name or
        else through its `* [ AVP ]`, while there are too few."""
        assert rule.low is not None

        def held(member: dictionary.Member | None) -> int:
            return sum(1 for c in children if c.member == member)

        while rule.high is not None and len(children) > rule.high:
            spare = next(
                (
                    c
                    for c in reversed(children)
                    if held(c.member)
                    > (
                        c.member.min_occurs
                        if c.member is not None
                        else sum(
                            m.min_occurs for m in inner.members if m.kind == "wildcard"
                        )
                    )
                ),
                None,
            )
            if spare is None:
                raise _Unbuildable("the body requires the members it forbids")
            children.remove(spare)
        while len(children) < rule.low:
            added = None
            for member in inner.members:
                if (
                    member.kind != "avp"
                    or member.avp is None
                    or (
                        member.max_occurs is not None
                        and held(member) >= member.max_occurs
                    )
                ):
                    continue
                try:
                    added = self.avp(self.avps[member.avp], inner, member, False, path)
                except _Unbuildable:
                    continue
                break
            if added is None and any(m.kind == "wildcard" for m in inner.members):
                added = self.filler(inner)
            if added is None:
                raise _Unbuildable("no member can be added")
            children.append(added)
            self.satisfy(inner, children, False)

    def on_siblings(self, rule: dictionary.Rule, node: _Avp) -> bool:
        """Whether a `members` rule's conditions read grouped `node`'s run,
        each unrooted, one of them a sibling's: TS 29.212's
        Packet-Filter-Information `members only` where the CCR's
        Packet-Filter-Operation is DELETION (clause 5.3.56)."""
        own = node.member.name if node.member else node.avp.name
        terms = _terms(rule)
        return (
            bool(terms)
            and all(c.root is None for c in terms)
            and any(c.path[0] != own for c in terms)
        )

    def hold_on_siblings(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        maximal: bool,
        path: tuple[str, ...],
        request: Sequence[_Avp] | None = None,
    ) -> None:
        """Mend what the `members` rules on a grouped AVP of `nodes` under
        conditions on its siblings (`on_siblings`) say where they hold of
        `nodes`, its run, as `hold_members` mends one with none. A maximal
        message's sibling is first given another value its rules keep and
        no predicate of the run breaks for, so that they fail and the AVP
        keeps every member (`fail_siblings`)."""
        chain = tuple(self.avps[each].name for each in path if each in self.avps)
        for node in nodes:
            if node.avp.kind != "grouped":
                continue
            name = node.member.name if node.member else node.avp.name
            rules = [
                rule
                for rule in self.rules_for(node.avp, scope, name)
                if rule.kind in ("members", "members-total")
                and self.on_siblings(rule, node)
            ]
            if not rules:
                continue
            inner = self.scope_of(node.avp, (*chain, node.avp.name), node.listed)
            for rule in rules:
                if not self.members_apply(rule, node, nodes):
                    continue
                if maximal and self.fail_siblings(scope, nodes, node, rule, request):
                    continue
                self.hold_members(inner, node.children, [rule], (*path, node.avp.id))

    def fail_siblings(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        node: _Avp,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """Make a `members` rule's conditions on grouped `node`'s siblings
        fail of `nodes`, its run, by giving a sibling a plain condition
        tests (`Packet-Filter-Operation = DELETION`) another value its own
        rules keep, where no predicate of the run breaks that did not.
        Whether they fail now. A value is kept only where every value rule
        after `if` of the run holding there holds too (REVIEW-K S1: Fl-Op's
        `range 0 if Fl-Info`), as the predicates are."""
        before = {(n, k) for n, k, _ in self.broken(scope, nodes, request)}
        values = self.values_broken(scope, nodes, request)
        for conjunction in rule.conditions:
            for condition in conjunction:
                if (
                    condition.negated
                    or condition.count
                    or condition.bit is not None
                    or len(condition.path) != 1
                    or isinstance(
                        condition.value, dictionary.Reference | dictionary.OctetLiteral
                    )
                    or (condition.value is None and not condition.values)
                ):
                    continue
                for sibling in [
                    n
                    for n in nodes
                    if n.avp.name == condition.avp
                    and n is not node
                    and n.payload is not None
                    and n.avp.data_type in _FIXED
                ]:
                    name = sibling.member.name if sibling.member else sibling.avp.name
                    own = _value_rules(self.rules_for(sibling.avp, scope, name))
                    codec = _codec_of(own)
                    held = sibling.payload
                    assert held is not None
                    for payload in _variants(sibling.avp, held):
                        if not all(
                            _holds(r, payload, sibling.avp.data_type, codec)
                            for r in own
                            if not _guarded(r)
                        ):
                            continue
                        sibling.payload = payload
                        now = {(n, k) for n, k, _ in self.broken(scope, nodes, request)}
                        if (
                            now <= before
                            and self.values_broken(scope, nodes, request) <= values
                            and not self.members_apply(rule, node, nodes)
                        ):
                            return True
                        sibling.payload = held
        return not self.members_apply(rule, node, nodes)

    def values_broken(
        self,
        scope: _Scope,
        nodes: Sequence[_Avp],
        request: Sequence[_Avp] | None,
    ) -> set[int]:
        """The AVPs of `nodes` (by `id`) whose value a value rule holding of
        it there breaks (`applicable`), those after `if` included."""
        found = set()
        for node in nodes:
            if node.payload is None:
                continue
            rules = self.applicable(node, scope, nodes, request)
            if not rules:
                continue
            codec = _codec_of(rules)
            if not all(
                _holds(r, node.payload, node.avp.data_type, codec) for r in rules
            ):
                found.add(id(node))
        return found

    def members_apply(
        self, rule: dictionary.Rule, node: _Avp, run: Sequence[_Avp] | None
    ) -> bool:
        """Whether a `members` rule holds of grouped `node` in `run`, its
        siblings: one with no conditions always; with `run` unknown, one
        whose conditions read only paths from the node is read of it, and
        another taken to hold."""
        if not rule.conditions:
            return True
        own = node.member.name if node.member else node.avp.name
        if run is None:
            if any(c.path[0] != own for c in _terms(rule)):
                return True
            run = [node]
        return self.alternatives(
            [n for n in run if n.avp.name != node.avp.name or n is node],
            rule.conditions,
        )

    def fail_own(self, node: _Avp, rule: dictionary.Rule) -> bool:
        """Make each alternative of a `members` rule's conditions fail of
        grouped `node`, where it tests the value of one of the node's own
        members through a path from it, by giving that member another value
        its rules and the node's predicates keep. Whether it could."""
        own = node.member.name if node.member else node.avp.name
        inner = self.scope_of(node.avp, listed=node.listed)
        if not rule.conditions or any(
            c.path[0] != own or len(c.path) != 2 for c in _terms(rule)
        ):
            return False
        for conjunction in rule.conditions:
            if not all(self.condition([node], c) != c.negated for c in conjunction):
                continue
            for c in conjunction:
                child = next(
                    (n for n in node.children if n.avp.name == c.path[1]), None
                )
                if (
                    c.negated
                    or child is None
                    or child.payload is None
                    or (c.value is None and c.bit is None and not c.values)
                ):
                    continue
                name = child.member.name if child.member else child.avp.name
                rules = _value_rules(self.rules_for(child.avp, inner, name))
                codec = _codec_of(rules)
                good = child.payload
                for payload in _variants(child.avp, good):
                    if not all(
                        _holds(r, payload, child.avp.data_type, codec) for r in rules
                    ):
                        continue
                    child.payload = payload
                    if not self.condition([node], c) and not self.broken(
                        inner, node.children
                    ):
                        break
                    child.payload = good
                if child.payload != good:
                    break
                # No other value kept: an optional member left out instead
                # (TS 29.212's Usage-Monitoring-Support, whose one value
                # USAGE_MONITORING_DISABLED keeps the other members out of
                # Usage-Monitoring-Information, clause 4.5.17.3).
                if child.member is not None and child.member.min_occurs == 0:
                    place = node.children.index(child)
                    node.children.remove(child)
                    if not self.condition([node], c) and not self.broken(
                        inner, node.children
                    ):
                        break
                    node.children.insert(place, child)
            else:
                return False
        return True

    def vary(self, nodes: list[_Avp], path: tuple[str, ...] = ()) -> None:
        """Give each repeated grouped AVP of `nodes`, a run within the grouped
        AVPs `path` names from the top level, its own values of a member a
        `unique` rule names, its reading's or the command's on that path:
        each instance of it a value no grouped AVP before holds, as the
        plugin compares them, and none another instance holds."""
        seen: dict[tuple[str, str], set[bytes]] = {}
        chain = tuple(self.avps[each].name for each in path if each in self.avps)
        for node in list(nodes):
            if node.avp.kind != "grouped":
                continue
            rules = self.scope_of(node.avp, (*chain, node.avp.name), node.listed).rules
            for name, held in rules.items():
                if not any(
                    rule.kind == "unique"
                    for each in held
                    for reading in each.readings
                    for rule in reading.rules
                ):
                    continue
                children = [c for c in node.children if _named(c, name)]
                taken = seen.setdefault((node.avp.id, name), set())
                # Its instances apart from each other too, so that a negative
                # copying one value from another grouped AVP breaks it once.
                here: set[bytes] = set()
                for child in children:
                    if child.data() in taken | here and not self.vary_one(
                        child, node.avp, name, taken | here
                    ):
                        break
                    here.add(child.data())
                else:
                    taken.update(here)
                    continue
                nodes.remove(node)
                break

    def vary_one(
        self, child: _Avp, parent: dictionary.Avp, name: str, taken: set[bytes]
    ) -> bool:
        """Give `child`, the member `name` of a `parent`, data none of `taken`
        holds: another value of its own, or for a grouped member another value
        of one of its members, as the plugin compares a grouped member's
        octets whole; False where no such value holds its rules."""
        for leaf, owner, member in self.leaves(child, parent, name):
            kept = leaf.payload
            assert kept is not None
            rules = _value_rules(self.rules_for(leaf.avp, self.scope_of(owner), member))
            codec = _codec_of(rules)
            for candidate in _variants(leaf.avp, kept):
                if not all(
                    _holds(r, candidate, leaf.avp.data_type, codec) for r in rules
                ):
                    continue
                leaf.payload = candidate
                if child.data() not in taken:
                    return True
            leaf.payload = kept
        return False

    def leaves(
        self, node: _Avp, parent: dictionary.Avp, name: str
    ) -> Iterator[tuple[_Avp, dictionary.Avp, str]]:
        """`node`, the member `name` of a `parent`, or else each AVP with a
        payload it holds at any depth, with the grouped AVP and member name
        holding it."""
        if node.payload is not None:
            yield node, parent, name
            return
        for each in node.children:
            if each.member is not None:
                yield from self.leaves(each, node.avp, each.member.name)

    def filler(self, scope: _Scope) -> _Avp:
        """An AVP the body does not list, for a `* { AVP }` that requires one:
        Failed-AVP's `1* { AVP }`."""
        listed = {
            _identity(self.avps[m.avp]) for m in scope.members if m.avp is not None
        }
        for avp in self.built.avps:
            if (
                avp.kind == "plain"
                and avp.vendor_id == 0
                and avp.data_type is ast.DataType.UNSIGNED32
                and _identity(avp) not in listed
                and avp.id not in self.own
                and avp.name not in ("Result-Code", "Experimental-Result-Code")
            ):
                payload = _payload(avp, (), self.values)
                if payload is not None:
                    return _Avp(avp, _flags(avp), payload)
        raise _Unbuildable(f"{scope.name} requires an AVP it does not list")

    def body(
        self,
        scope: _Scope,
        maximal: bool,
        path: tuple[str, ...] = (),
        request: Sequence[_Avp] | None = None,
    ) -> list[_Avp]:
        nodes: list[_Avp] = []
        for member in scope.members:
            if member.kind == "wildcard":
                nodes += [self.filler(scope) for _ in range(member.min_occurs)]
                continue
            count = member.min_occurs
            if maximal:
                high = member.max_occurs
                count = max(
                    count, 1 if high == 1 else 2 if high is None or high >= 2 else 1
                )
            if member.kind != "avp" or member.avp is None:
                if count and member.min_occurs:
                    raise _Unbuildable(
                        f"{member.name} is required and the corpus cannot complete it"
                    )
                continue
            avp = self.avps[member.avp]
            for _ in range(count):
                try:
                    nodes.append(self.avp(avp, scope, member, maximal, path))
                except _Unbuildable:
                    if member.min_occurs:
                        raise
                    break
        if maximal:
            self.add_pathed(scope, nodes, path, maximal)
        self.satisfy(scope, nodes, maximal, request)
        self.vary(nodes, path)
        self.families(scope, nodes, request)
        self.guide(scope, nodes, request)
        self.settle(scope, nodes, request)
        self.hold_on_siblings(scope, nodes, maximal, path, request)
        if not path:
            # The message whole: its blocks with no scope's flag rules after
            # `if`, which read the header and the top level.
            self.top = nodes
            self.guarded_flags(nodes)
        return nodes

    def families(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        request: Sequence[_Avp] | None = None,
    ) -> None:
        """Give the instances of an Address of `nodes` whose rules read an
        IPv6 prefix or interface identifier (`_FAMILIES`) one IPv4 address
        and one IPv6 value where it repeats, a PDN's addresses being one of
        each (TS 29.272 clause 7.3.35, TS 29.273 clause 5.2.3.26), and a
        PDN-Type beside them the type they make, where its rules keep it and
        no predicate of `nodes` breaks that did not (REVIEW-N): two IPv6
        prefixes beside an IPv4 PDN-Type are no PDN's."""
        for name in dict.fromkeys(n.avp.name for n in nodes):
            instances = [n for n in nodes if n.avp.name == name]
            first = instances[0]
            if first.avp.data_type is not ast.DataType.ADDRESS:
                continue
            member = first.member.name if first.member else name
            rules = _value_rules(self.rules_for(first.avp, scope, member))
            codec = _codec_of(rules)
            if codec not in _FAMILIES:
                continue
            types = [n for n in nodes if n.avp.name == "PDN-Type" and n.payload]
            before = {(n, k) for n, k, _ in self.broken(scope, nodes, request)}
            kept = [(n, n.payload) for n in (*instances, *types)]
            ipv4 = _CODEC[ast.Codec.IP_ADDRESS]
            if len(instances) > 1 and all(
                _holds(r, ipv4, first.avp.data_type, codec) for r in rules
            ):
                first.payload = ipv4
            held = {(n.payload or b"")[:2] for n in instances}
            pdn = _PDN_TYPES[held == {b"\0\1"}, held == {b"\0\2"}]
            for each in types:
                own = each.member.name if each.member else each.avp.name
                if all(
                    _holds(r, pdn, each.avp.data_type, None)
                    for r in _value_rules(self.rules_for(each.avp, scope, own))
                ):
                    each.payload = pdn
            now = {(n, k) for n, k, _ in self.broken(scope, nodes, request)}
            if not now <= before:
                for each, payload in kept:
                    each.payload = payload

    def guide(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        request: Sequence[_Avp] | None = None,
    ) -> None:
        """Make hold, for each AVP of `nodes` that a reading stating more
        than it checks (`partial`) reads by value rules after `if`, the
        conditions of one of them, where none holds: the value the AVP is
        given meets those rules, and beside a sibling the reading gives
        another form it would be of a form the reader left to the text (an
        IMEISV's User-Equipment-Info-Type beside a MAC address, RFC 4006
        section 8.50). A sibling is given the number a condition names
        where its own rules keep it and no predicate breaks; else the AVP
        is left as it was."""
        for node in nodes:
            if node.payload is None or node.avp.kind == "grouped":
                continue
            name = node.member.name if node.member else node.avp.name
            listed = scope.listed and any(
                m.name == name and m.avp is not None for m in scope.members
            )
            bound = [n for n in nodes if n.avp.name != node.avp.name or n is node]
            for each in (
                *self.held_own(node.avp.id, listed),
                *scope.rules.get(name, ()),
            ):
                for reading in each.readings:
                    guarded = [r for r in _value_rules(reading.rules) if _guarded(r)]
                    if not reading.partial or not guarded:
                        continue
                    if any(
                        not _reads_request(r)
                        and self.alternatives(bound, r.conditions, request)
                        for r in guarded
                    ):
                        continue
                    for rule in guarded:
                        if self.steer(scope, nodes, node, rule, request):
                            break

    def steer(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        node: _Avp,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """`guide`'s work for one rule: give the siblings its conditions
        name, in one alternative, the numbers it asks; whether it holds now."""
        if _reads_request(rule):
            return False
        before = {(n, k) for n, k, _ in self.broken(scope, nodes, request)}
        bound = [n for n in nodes if n.avp.name != node.avp.name or n is node]
        for conjunction in rule.conditions:
            changed: list[tuple[_Avp, bytes | None]] = []
            for condition in conjunction:
                sibling = self.steered(scope, nodes, node, condition)
                if sibling is None:
                    break
                changed.append(sibling)
            else:
                now = {(n, k) for n, k, _ in self.broken(scope, nodes, request)}
                if now <= before and self.alternatives(bound, rule.conditions, request):
                    return True
            for sibling, payload in changed:
                sibling.payload = payload
        return False

    def steered(
        self,
        scope: _Scope,
        nodes: Sequence[_Avp],
        node: _Avp,
        condition: dictionary.Condition,
    ) -> tuple[_Avp, bytes | None] | None:
        """Give the sibling a plain condition names (`Type = 1`, `Type in
        0..4`) a number it asks that its own rules keep: the sibling and the
        payload it held, or None where none could be given."""
        if (
            condition.root is not None
            or condition.negated
            or condition.count
            or condition.bit is not None
            or len(condition.path) != 1
            or condition.avp == node.avp.name
            or isinstance(
                condition.value, dictionary.Reference | dictionary.OctetLiteral
            )
            or (condition.value is None and not condition.values)
        ):
            return None
        sibling = next(
            (n for n in nodes if n.avp.name == condition.avp and n.payload is not None),
            None,
        )
        if sibling is None or sibling.avp.data_type not in _FIXED:
            return None
        items = condition.values or (condition.value,)
        numbers = [
            item.low
            if isinstance(item, dictionary.ValueRange)
            else self.values.number(sibling.avp, item)
            for item in items
            if not isinstance(item, dictionary.OctetLiteral)
        ]
        name = sibling.member.name if sibling.member else sibling.avp.name
        own = _value_rules(self.rules_for(sibling.avp, scope, name))
        codec = _codec_of(own)
        bounds = constraints.integer_bounds(sibling.avp.data_type)
        named = {v.value for v in sibling.avp.values if v.kind == "value"}
        for number in numbers:
            if number is None or bounds is None:
                continue
            if not bounds[0] <= number <= bounds[1]:
                continue
            if sibling.avp.data_type is ast.DataType.ENUMERATED and number not in named:
                continue
            payload = _integer(sibling.avp.data_type, number)
            if not all(
                _holds(r, payload, sibling.avp.data_type, codec)
                for r in own
                if not _guarded(r)
            ):
                continue
            held = sibling.payload
            sibling.payload = payload
            return sibling, held
        return None

    def guarded_flags(self, nodes: Sequence[_Avp]) -> None:
        """Give each AVP of `nodes`, at any depth, the M flag its blocks
        with no scope's flag rules after `if` want where their conditions
        hold, on paths from the AVP itself, the header and the top level
        (`top`), where its AVP table leaves the flag free."""
        for node in nodes:
            for each in self.held_own(node.avp.id, node.listed):
                for reading in each.readings:
                    for rule in reading.rules:
                        if (
                            rule.kind == "flag"
                            and rule.conditions
                            and self.alternatives([node], rule.conditions)
                        ):
                            _set_flag(node, rule)
            self.guarded_flags(node.children)

    def applicable(
        self,
        node: _Avp,
        scope: _Scope,
        nodes: Sequence[_Avp],
        request: Sequence[_Avp] | None = None,
    ) -> list[dictionary.Rule] | None:
        """The value rules holding of `node` in `nodes`, its run: those that
        always hold, and those after `if` whose conditions hold there, a path
        from the node reading it alone; None where a condition reads what
        cannot be read."""
        name = node.member.name if node.member else node.avp.name
        bound = [n for n in nodes if n.avp.name != node.avp.name or n is node]
        found = []
        for rule in _value_rules(self.rules_for(node.avp, scope, name)):
            if not _guarded(rule):
                found.append(rule)
            elif _reads_request(rule) and request is None:
                return None
            elif self.alternatives(bound, rule.conditions, request):
                found.append(rule)
        return found

    def settle(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        request: Sequence[_Avp] | None = None,
    ) -> None:
        """Give each AVP of `nodes` whose value rules after `if` hold there a
        value meeting them, where its value does not."""
        for node in nodes:
            if node.payload is None:
                continue
            name = node.member.name if node.member else node.avp.name
            if not any(
                _guarded(rule) for rule in self.rules_for(node.avp, scope, name)
            ):
                continue
            rules = self.applicable(node, scope, nodes, request)
            if rules is None:
                continue
            codec = _codec_of(rules)
            if all(
                _holds(rule, node.payload, node.avp.data_type, codec) for rule in rules
            ):
                continue
            payload = _payload(node.avp, rules, self.values, self.application)
            if payload is None:
                raise _Unbuildable(f"no value of {node.avp.name} meets its rules")
            node.payload = payload

    # Predicates.

    def predicates(
        self, scope: _Scope
    ) -> Iterator[tuple[str, dictionary.Constraint, dictionary.Rule]]:
        """The predicates, `values` and `equals` rules the plugin checks in
        `scope`: those whose every name is a sibling's, or the request's
        member's, and every value or bit a number."""
        siblings = {
            m.name: self.avps[m.avp] for m in scope.members if m.avp is not None
        }
        asked = {
            m.name: self.avps[m.avp]
            for m in (scope.request.members if scope.request else ())
            if m.avp is not None
        }

        # The block whose rules are read, and the reading of its AVP: an AVP
        # a body's `* [ AVP ]` admits is read as the plugin's rules read it.
        block: dictionary.Constraint | None = None
        mine: dictionary.Avp | None = None
        # Whether each root's first body has its `* [ AVP ]`.
        wild = {
            root: any(m.kind == "wildcard" for m in members)
            for root, members in (
                (None, scope.members),
                (ast.Root.REQUEST, scope.request.members if scope.request else ()),
                (ast.Root.MESSAGE, self.top_body),
            )
        }

        def admit(name: str) -> dictionary.Avp | None:
            return self.admit(name, block)

        def resolves(reference: dictionary.Reference) -> dictionary.Avp | None:
            """The reading the path ends at, each step a member of the body
            before it, or one its `* [ AVP ]` admits (`admit`)."""
            root = None if reference.root is None else ast.Root(reference.root)
            first = reference.path[0]
            found = {
                None: siblings,
                ast.Root.REQUEST: asked,
                ast.Root.MESSAGE: self.top_members,
            }.get(root, {}).get(first)
            if found is None and wild.get(root):
                found = (
                    mine
                    if root is None and block is not None and first == block.avp
                    else admit(first)
                )
            for name in reference.path[1:]:
                if found is None:
                    return None
                member = next(
                    (m for m in found.members if m.name == name and m.avp), None
                )
                if member is None and any(m.kind == "wildcard" for m in found.members):
                    found = admit(name)
                else:
                    found = None if member is None else self.avps.get(member.avp or "")
            return found

        def selectable(reference: dictionary.Reference) -> bool:
            """Whether each test of the path's selectors names a member of
            its step's reading, and a value or bit it numbers."""
            for selected in reference.where:
                owner = resolves(
                    reference.model_copy(
                        update={
                            "path": reference.path[: selected.step + 1],
                            "where": (),
                        }
                    )
                )
                if owner is None:
                    return False
                members = {
                    m.name: self.avps[m.avp] for m in owner.members if m.avp is not None
                }
                wild = any(m.kind == "wildcard" for m in owner.members)
                for test in selected.tests:
                    avp = members.get(test.path[0])
                    if avp is None and wild:
                        avp = admit(test.path[0])
                    if avp is None:
                        return False
                    if isinstance(test.value, int | str) and (
                        self.values.number(avp, test.value) is None
                    ):
                        return False
                    if test.bit is not None and self.values.bit(avp, test.bit) is None:
                        return False
                    if any(
                        isinstance(listed, int | str)
                        and self.values.number(avp, listed) is None
                        for listed in test.values
                    ):
                        return False
            return True

        for name, held in scope.rules.items():
            for each in held:
                block = each
                mine = siblings.get(name)
                if mine is None:
                    mine = self.avps.get(self.admitted(scope, None, each) or "")
                for reading in each.readings:
                    for rule in reading.rules:
                        if _always(rule):
                            # A value rule (`_value_rules`).
                            continue
                        if not all(selectable(c) for c in _terms(rule)) or (
                            rule.reference is not None
                            and not selectable(rule.reference)
                        ):
                            continue
                        if rule.kind in ("absent", "present"):
                            yield name, each, rule
                            continue
                        if rule.kind in _RELATIONS:
                            reference = rule.reference
                            assert reference is not None
                            target: ast.DataType | str | None = constraints.NUMBER
                            if reference.root != ast.Root.HEADER:
                                ended = resolves(reference)
                                if ended is None:
                                    continue
                                if not reference.count:
                                    target = ended.data_type
                            # Two types the plugin's core compares.
                            if (
                                constraints.relation_type(
                                    rule.kind,
                                    None if mine is None else mine.data_type,
                                    target,
                                )
                                is not None
                            ):
                                yield name, each, rule
                            continue
                        if rule.kind not in (
                            "present-if",
                            "absent-if",
                            "requires",
                            "excludes",
                            "values",
                            "occurs",
                            "flag",
                        ):
                            continue
                        if all(
                            c.root == ast.Root.HEADER
                            # Whether an AVP the body cannot hold is there:
                            # never (RFC 6733 7.6's Result-Code "not
                            # Experimental-Result" in TS 29.061's Gmb STA).
                            or (_presence(c) and resolves(c) is None)
                            or (
                                (avp := resolves(c)) is not None
                                and (
                                    c.value is None
                                    or isinstance(c.value, dictionary.OctetLiteral)
                                    or (
                                        resolves(c.value) is not None
                                        if isinstance(c.value, dictionary.Reference)
                                        else self.values.number(avp, c.value)
                                        is not None
                                    )
                                )
                                and (
                                    c.bit is None
                                    or self.values.bit(avp, c.bit) is not None
                                )
                                and all(
                                    isinstance(
                                        listed,
                                        dictionary.ValueRange | dictionary.OctetLiteral,
                                    )
                                    or self.values.number(avp, listed) is not None
                                    for listed in c.values
                                )
                            )
                            for c in _terms(rule)
                        ) and (
                            rule.kind != "values"
                            or mine is None
                            or all(
                                not isinstance(listed, str)
                                or self.values.number(mine, listed) is not None
                                for listed in rule.values
                            )
                        ):
                            yield name, each, rule

    def reached(
        self,
        nodes: Sequence[_Avp],
        reference: dictionary.Reference,
        request: Sequence[_Avp] | None,
    ) -> list[_Avp]:
        """The AVPs `reference` names: of `nodes`, of the request's or of
        the message's top level, and on through each grouped AVP's members,
        every one of each name."""
        found = (
            list(request or ())
            if reference.root == ast.Root.REQUEST
            else list(self.top)
            if reference.root == ast.Root.MESSAGE
            else list(nodes)
        )
        for depth, name in enumerate(reference.path):
            if depth:
                found = [child for node in found for child in node.children]
            found = [node for node in found if node.avp.name == name]
            if tests := _tests_at(reference, depth):
                found = [node for node in found if self.selects(node, tests)]
        return found

    def selects(self, node: _Avp, tests: Sequence[dictionary.Condition]) -> bool:
        """Whether an instance meets each of a selector's tests."""
        return all(
            self.condition(node.children, test) != test.negated for test in tests
        )

    def condition(
        self,
        nodes: Sequence[_Avp],
        condition: dictionary.Condition,
        request: Sequence[_Avp] | None = None,
    ) -> bool:
        if condition.root == ast.Root.HEADER:
            return _header_holds(condition, self.header)
        found = self.reached(nodes, condition, request)
        if condition.count:
            return _number_holds(condition, len(found))
        if not found:
            return False
        if isinstance(condition.value, dictionary.Reference):
            # The same value, each read as its type, as the plugin's core reads it
            # (`constraints.same_value`); one not read is no match.
            others = self.reached(nodes, condition.value, request)
            return any(
                constraints.same_value(_checked(n), _checked(other)) is True
                for n in found
                for other in others
            )
        if condition.value is None and condition.bit is None and not condition.values:
            return True
        literals = condition.values or (
            (condition.value,)
            if isinstance(condition.value, dictionary.OctetLiteral)
            else ()
        )
        if literals and isinstance(literals[0], dictionary.OctetLiteral):
            return any(
                _items_hold(literals, held.avp, held.payload or b"") for held in found
            )
        for held in found:
            value = constraints.integer_value(held.avp.data_type, held.payload or b"")
            if value is None:
                continue
            if condition.values:
                if _listed_holds(value, held.avp, condition, self.values):
                    return True
                continue
            if condition.value is not None:
                if value == self.values.number(held.avp, condition.value):
                    return True
                continue
            bit = self.values.bit(held.avp, condition.bit)
            if bit is not None and value >> bit & 1:
                return True
        return False

    def alternatives(
        self,
        nodes: Sequence[_Avp],
        alternatives: Sequence[Sequence[dictionary.Condition]],
        request: Sequence[_Avp] | None = None,
    ) -> bool:
        """Whether one of `alternatives` holds, each when every condition of
        it does, a negated one when it does not."""
        return any(
            all(self.condition(nodes, c, request) != c.negated for c in conjunction)
            for conjunction in alternatives
        )

    def broken(
        self,
        scope: _Scope,
        nodes: Sequence[_Avp],
        request: Sequence[_Avp] | None = None,
    ) -> list[tuple[str, str, dictionary.Constraint]]:
        """The predicates of `scope` that `nodes` break: name, kind,
        constraint. One reading the request is held to `request`, and with
        none is not evaluated, as the plugin leaves it."""
        return [
            (name, kind, each)
            for name, kind, each, _ in self.broken_rules(scope, nodes, request)
        ]

    def broken_rules(
        self,
        scope: _Scope,
        nodes: Sequence[_Avp],
        request: Sequence[_Avp] | None = None,
    ) -> list[tuple[str, str, dictionary.Constraint, dictionary.Rule]]:
        """`broken`, each with the rule broken: a block may hold several of a
        kind (TS 29.272's ULA's Subscription-Data, clause 5.2.1.1.3)."""
        found = []
        for name, each, rule in self.predicates(scope):
            if _reads_request(rule) and request is None:
                continue
            instances = [n for n in nodes if n.avp.name == name]
            if rule.kind == "absent":
                if instances:
                    found.append((name, rule.kind, each, rule))
                continue
            if rule.kind == "present":
                if not instances:
                    found.append((name, rule.kind, each, rule))
                continue
            if rule.kind == "occurs":
                if self.miscounted(nodes, name, rule, request):
                    found.append((name, rule.kind, each, rule))
                continue
            # Each instance in turn, a path starting at the AVP's name
            # reading that one alone, as the plugin reads it.
            if any(
                self.breaks(
                    [n for n in nodes if n.avp.name != name or n is instance],
                    name,
                    rule,
                    request,
                    instance is not None,
                )
                for instance in (instances or [None])
            ):
                found.append((name, rule.kind, each, rule))
        return found

    def miscounted(
        self,
        nodes: Sequence[_Avp],
        name: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None = None,
    ) -> bool:
        """Whether `nodes` hold the AVP `name` more or fewer times than an
        `occurs` rule allows, where its conditions hold."""
        if rule.conditions and not self.alternatives(nodes, rule.conditions, request):
            return False
        count = sum(1 for n in nodes if n.avp.name == name)
        assert rule.low is not None
        return count < rule.low or (rule.high is not None and count > rule.high)

    def breaking(
        self,
        nodes: Sequence[_Avp],
        name: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """Whether `nodes` still break `rule` on the AVP `name`, of any
        instance: a mend for another rule of the pass may have kept it."""
        instances = [n for n in nodes if n.avp.name == name]
        return any(
            self.breaks(
                [n for n in nodes if n.avp.name != name or n is instance],
                name,
                rule,
                request,
                instance is not None,
            )
            for instance in (instances or [None])
        )

    def breaks(
        self,
        nodes: Sequence[_Avp],
        name: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
        subject: bool,
    ) -> bool:
        """Whether `nodes`, holding at most one AVP `name`, break `rule`."""
        if rule.kind in _RELATIONS:
            assert rule.reference is not None
            return (
                subject
                and (
                    not rule.conditions
                    or self.alternatives(nodes, rule.conditions, request)
                )
                and not (
                    self.equal(nodes, name, rule.reference, request)
                    if self.legacy(nodes, name, rule, request)
                    else self.related(nodes, name, rule, request)
                )
            )
        if rule.kind in ("absent", "present"):
            return subject == (rule.kind == "absent")
        if rule.kind == "flag":
            held = next((n for n in nodes if n.avp.name == name), None)
            met = not rule.conditions or self.alternatives(
                nodes, rule.conditions, request
            )
            return held is not None and met and _flag_broken(held, rule)
        # A values rule with no conditions holds always.
        holds = (rule.kind == "values" and not rule.conditions) or self.alternatives(
            nodes, rule.conditions, request
        )
        return (
            (rule.kind == "present-if" and holds and not subject)
            or (rule.kind == "absent-if" and holds and subject)
            or (rule.kind == "requires" and subject and not holds)
            or (rule.kind == "excludes" and subject and holds)
            or (
                rule.kind == "values"
                and subject
                and holds
                and not self.allowed(nodes, name, rule)
            )
        )

    def targets(
        self,
        nodes: Sequence[_Avp],
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> list[_Target]:
        """The values a relation rule's target names in `nodes`: a header
        number, a count, or each AVP's payload, with its type."""
        reference = rule.reference
        assert reference is not None
        if reference.root == ast.Root.HEADER:
            _, code, application = self.header
            field = reference.path[0]
            return [
                (constraints.NUMBER, application if field == "Application-ID" else code)
            ]
        found = self.reached(nodes, reference, request)
        if reference.count:
            return [(constraints.NUMBER, len(found))]
        return [(n.avp.data_type, n.payload) for n in found if n.payload is not None]

    def unkept_relations(
        self,
        nodes: Sequence[_Avp],
        held: _Avp,
        scope: _Scope,
        rule: dictionary.Rule,
        payload: bytes,
        request: Sequence[_Avp] | None,
    ) -> list[dictionary.Rule]:
        """The other relations under no conditions (`rule` aside) that
        `held` with `payload` breaks, as `related` reads them."""
        name = held.member.name if held.member else held.avp.name
        others = [
            other
            for other in self.rules_for(held.avp, scope, name)
            if other.kind in _RELATIONS
            and other is not rule
            and not other.conditions
            and not _legacy(other)
        ]
        saved = held.payload
        held.payload = payload
        try:
            return [
                other
                for other in others
                if not self.related(nodes, name, other, request)
            ]
        finally:
            held.payload = saved

    def mend_target(
        self,
        nodes: Sequence[_Avp],
        scope: _Scope,
        held: _Avp,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """Give a relation's target, a sibling AVP or one at the request's
        top level, a value its subject `held` stands to as the rule says,
        where no value of the subject's does: `below` a 0 target, the
        target one above. Whether it could."""
        reference = rule.reference
        assert reference is not None
        if (
            reference.root not in (None, ast.Root.REQUEST)
            or (reference.root == ast.Root.REQUEST and request is None)
            or reference.count
            or reference.where
            or len(reference.path) != 1
            or held.payload is None
        ):
            return False
        side = {"at-most": "at-least", "at-least": "at-most", "below": "above"}
        word = side.get(rule.kind, rule.kind)
        mended = False
        pool = nodes if reference.root is None else (request or ())
        for target in [n for n in pool if n.avp.name == reference.path[0]]:
            # A request's AVP is held to the request's rules.
            within = scope if reference.root is None else scope.request
            if within is None:
                return False
            rules = _value_rules(self.rules_for(target.avp, within, reference.path[0]))
            codec = _codec_of(rules)
            payload = next(
                (
                    each
                    for each in _relating(
                        word, target.avp, (held.avp.data_type, held.payload), False
                    )
                    if all(_holds(r, each, target.avp.data_type, codec) for r in rules)
                ),
                None,
            )
            if payload is None:
                return False
            target.payload = payload
            mended = True
        return mended

    def related(
        self,
        nodes: Sequence[_Avp],
        name: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """Whether the AVP `name` of `nodes` stands to each value its
        relation's target names as the rule says, or cannot be compared."""
        held = next(n for n in nodes if n.avp.name == name)
        subject = constraints.Avp(name, held.avp.data_type, held.payload or b"")
        for kind, value in self.targets(nodes, rule, request):
            how = constraints.relation_type(rule.kind, held.avp.data_type, kind)
            target = (
                value
                if isinstance(value, int)
                else constraints.Avp(
                    "", kind if isinstance(kind, ast.DataType) else None, value
                )
            )
            if how is not None and (
                constraints.compared(rule.kind, how, subject, target) is False
            ):
                return False
        return True

    def legacy(
        self,
        nodes: Sequence[_Avp],
        name: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None = None,
    ) -> bool:
        """Whether `rule` is an `equals` of a path (`_legacy`) whose AVPs in
        `nodes` are of the type of the AVP `name`, held octet for octet: of
        two integer types they are held as integers, as by the other
        relations."""
        if not _legacy(rule):
            return False
        assert rule.reference is not None
        held = next((n for n in nodes if n.avp.name == name), None)
        if held is None:
            return True
        return all(
            n.avp.data_type == held.avp.data_type
            for n in self.reached(nodes, rule.reference, request)
        )

    def equal(
        self,
        nodes: Sequence[_Avp],
        name: str,
        reference: dictionary.Reference,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """Whether the AVP `name` of `nodes` holds the value of every one the
        reference names, or none is there to compare."""
        held = next(n for n in nodes if n.avp.name == name)
        others = self.reached(nodes, reference, request)
        return all(n.payload == held.payload for n in others)

    def allowed(self, nodes: Sequence[_Avp], name: str, rule: dictionary.Rule) -> bool:
        """Whether the AVP `name` of `nodes` holds one of a values rule's
        values, or a value the plugin cannot read."""
        held = next(n for n in nodes if n.avp.name == name)
        met = _items_hold(rule.values, held.avp, held.payload or b"", self.values)
        return met is not False

    def satisfy(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        maximal: bool,
        request: Sequence[_Avp] | None = None,
        keep: frozenset[str] = frozenset(),
    ) -> None:
        """Mend what the predicates of `scope` say of `nodes`: drop an
        optional subject that may not be there, add one that must, give one
        the value it must hold. A subject in `keep`, which a predicate
        outside the scope wants, stays where an `excludes` forbids its
        siblings: they go instead."""
        optional = {m.name for m in scope.members if m.min_occurs == 0}
        if not any(m.kind == "wildcard" and m.min_occurs for m in scope.members):
            optional |= {n.avp.name for n in _unlisted(scope, nodes)}
        for _ in range(8):
            broken = self.broken_rules(scope, nodes, request)
            if not broken:
                return
            # Once a relation gave an AVP a value, the rules after it are
            # mended only while still broken: TS 29.228's MAA, its
            # SIP-Number-Auth-Items counting the items an `absent-if` read
            # as none would otherwise drop.
            stale = False
            for name, kind, each, rule in broken:
                if stale and not any(
                    other is rule and found == name
                    for found, _, _, other in self.broken_rules(scope, nodes, request)
                ):
                    continue
                if kind in _RELATIONS and not self.legacy(nodes, name, rule, request):
                    stale = True
                    # The value its target's first asks, kept by the AVP's
                    # value rules: a count's, a header number's, or another
                    # AVP's, equal, or one more or less.
                    for held in [n for n in nodes if n.avp.name == name]:
                        targets = self.targets(nodes, rule, request)
                        rules = _value_rules(self.rules_for(held.avp, scope, name))
                        codec = _codec_of(rules)
                        candidates = [
                            each
                            for each in (
                                _relating(kind, held.avp, targets[0], False)
                                if targets
                                else []
                            )
                            if all(
                                _holds(r, each, held.avp.data_type, codec)
                                for r in rules
                            )
                        ]
                        # One keeping the AVP's other relations too, else its
                        # target mended where it can be: TS 29.228's MAA, its
                        # SIP-Number-Auth-Items the count of its items and at
                        # most the MAR's, which is raised to it (clause 6.3.1).
                        payload = next(
                            (
                                each
                                for each in candidates
                                if not self.unkept_relations(
                                    nodes, held, scope, rule, each, request
                                )
                            ),
                            None,
                        )
                        if payload is None and self.mend_target(
                            nodes, scope, held, rule, request
                        ):
                            continue
                        if payload is None and candidates:
                            # The first, the other relations' targets mended
                            # to it where they can be.
                            payload = candidates[0]
                            for other in self.unkept_relations(
                                nodes, held, scope, rule, payload, request
                            ):
                                saved = held.payload
                                held.payload = payload
                                try:
                                    self.mend_target(nodes, scope, held, other, request)
                                finally:
                                    held.payload = saved
                        if payload is None:
                            raise _Unbuildable(
                                f"{name} cannot take a value its relation wants"
                            )
                        held.payload = payload
                elif kind == "equals":
                    assert rule.reference is not None
                    other = self.reached(nodes, rule.reference, request)
                    if len({n.payload for n in other}) > 1:
                        raise _Unbuildable(f"{name} cannot take every value it echoes")
                    for held in [n for n in nodes if n.avp.name == name]:
                        if held.payload is None or other[0].payload is None:
                            raise _Unbuildable(
                                f"{name} cannot take the value it echoes"
                            )
                        held.payload = other[0].payload
                elif kind == "values":
                    for held in [n for n in nodes if n.avp.name == name]:
                        payloads = _item_payloads(rule.values, held.avp, self.values)
                        if not payloads:
                            raise _Unbuildable(f"{name} takes none of its values")
                        # The first value its own value rules keep: TS 29.328's
                        # PUR, its Data-Reference one an External Identifier's
                        # key admits (table 7.1.1) and Sh-Update allows (7.6.1).
                        own = _value_rules(
                            self.rules_for(
                                held.avp,
                                scope,
                                held.member.name if held.member else held.avp.name,
                            )
                        )
                        codec = _codec_of(own)
                        held.payload = next(
                            (
                                payload
                                for payload in payloads
                                if all(
                                    _holds(each, payload, held.avp.data_type, codec)
                                    for each in own
                                )
                            ),
                            payloads[0],
                        )
                elif kind == "flag":
                    for held in [n for n in nodes if n.avp.name == name]:
                        if not _set_flag(held, rule):
                            raise _Unbuildable(f"{name}: M bit fixed by the AVP table")
                elif kind == "occurs":
                    self.recount(scope, nodes, name, each, rule)
                elif kind in ("present-if", "present"):
                    if any(n.avp.name == name for n in nodes):
                        # Added for another block on it in this pass.
                        continue
                    member = next((m for m in scope.members if m.name == name), None)
                    identifier = self.admitted(scope, member, each)
                    if identifier is None:
                        raise _Unbuildable(
                            f"{name} is to be present and cannot be built"
                            if member is not None
                            else f"{name} is to be present and the body does not"
                            " admit it"
                        )
                    nodes.append(
                        self.avp(self.avps[identifier], scope, member, False, ())
                    )
                elif kind == "excludes" and name in keep:
                    forbidden = {
                        c.path[0]
                        for conjunction in rule.conditions
                        for c in conjunction
                        if c.root is None
                        and len(c.path) == 1
                        and c.path[0] in optional
                        and c.value is None
                        and c.bit is None
                        and not c.values
                        and not c.negated
                    }
                    if not forbidden:
                        if self.mend_inside(nodes, name, kind, rule, request):
                            continue
                        raise _Unbuildable(
                            f"{name} is wanted and a predicate forbids it"
                        )
                    nodes[:] = [n for n in nodes if n.avp.name not in forbidden]
                elif kind in ("absent-if", "excludes") and (
                    other := self.lesser(scope, nodes, name, rule, request, keep)
                ):
                    nodes[:] = [n for n in nodes if n.avp.name != other]
                elif (
                    maximal
                    and name in optional
                    and kind in ("absent-if", "excludes")
                    and self.renumber(scope, nodes, name, kind, rule, request)
                ):
                    continue
                elif name in optional:
                    if kind != "requires" or not (
                        self.mend_inside(nodes, name, kind, rule, request)
                        or not self.breaking(nodes, name, rule, request)
                    ):
                        nodes[:] = [n for n in nodes if n.avp.name != name]
                elif not self.mend_inside(nodes, name, kind, rule, request):
                    raise _Unbuildable(f"{name} is required and a predicate forbids it")
        if self.broken(scope, nodes, request):
            raise _Unbuildable("the predicates cannot all hold")

    def renumber(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        name: str,
        kind: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """Keep the optional AVP `name` of a maximal message that an
        `absent-if` or `excludes` keeps out through a sibling's number:
        give the sibling another its own rules keep, breaking no other
        predicate of `scope`, so that the alternative no longer holds (TS
        29.228's MAA, its SIP-Auth-Data-Item absent with SIP-Number-Auth-Items
        0). Whether it gave one."""
        before = {
            (each, which) for each, which, _ in self.broken(scope, nodes, request)
        }
        for conjunction in rule.conditions:
            if not all(
                self.condition(nodes, c, request) != c.negated for c in conjunction
            ):
                continue
            for c in conjunction:
                if (
                    c.root is not None
                    or len(c.path) != 1
                    or c.path[0] == name
                    or c.negated
                    or c.bit is not None
                    or isinstance(c.value, dictionary.Reference)
                    or (c.value is None and not c.values)
                ):
                    continue
                sibling = next((n for n in nodes if n.avp.name == c.path[0]), None)
                if sibling is None or sibling.avp.data_type not in _FIXED:
                    continue
                listed = c.values or ((c.value,) if c.value is not None else ())
                if any(isinstance(each, dictionary.ValueRange) for each in listed):
                    continue
                forbidden = {
                    self.values.number(sibling.avp, each)
                    for each in listed
                    if isinstance(each, int | str)
                }
                candidates = [
                    v.value
                    for v in sibling.avp.values
                    if v.kind == "value" and v.value is not None
                ] or [0, 1, 2]
                good = sibling.payload
                rules = _value_rules(
                    self.rules_for(
                        sibling.avp,
                        scope,
                        sibling.member.name if sibling.member else sibling.avp.name,
                    )
                )
                codec = _codec_of(rules)
                for value in candidates:
                    if value in forbidden:
                        continue
                    payload = _integer(sibling.avp.data_type, value)
                    if not all(
                        _holds(each, payload, sibling.avp.data_type, codec)
                        for each in rules
                    ):
                        continue
                    sibling.payload = payload
                    after = {
                        (each, which)
                        for each, which, _ in self.broken(scope, nodes, request)
                    }
                    if after <= before - {(name, kind)}:
                        return True
                    sibling.payload = good
        return False

    def recount(
        self,
        scope: _Scope,
        nodes: list[_Avp],
        name: str,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
    ) -> None:
        """Mend an `occurs` rule: drop the instances of `name` past its high
        bound, or add those its low bound wants, within the body's own."""
        member = next((m for m in scope.members if m.name == name), None)
        held = [n for n in nodes if n.avp.name == name]
        assert rule.low is not None
        if rule.high is not None and len(held) > rule.high:
            if member is not None and rule.high < member.min_occurs:
                raise _Unbuildable(f"{name} is required more often than a rule allows")
            dropped = held[rule.high :]
            nodes[:] = [n for n in nodes if not any(n is d for d in dropped)]
            return
        identifier = self.admitted(scope, member, each)
        if identifier is None or (
            member is not None
            and member.max_occurs is not None
            and member.max_occurs < rule.low
        ):
            raise _Unbuildable(f"{name} is to be present {rule.low} times")
        for _ in range(rule.low - len(held)):
            nodes.append(self.avp(self.avps[identifier], scope, member, False, ()))

    def lesser(
        self,
        scope: _Scope,
        nodes: Sequence[_Avp],
        name: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
        keep: frozenset[str],
    ) -> str | None:
        """The optional sibling to drop, rather than the optional AVP `name`,
        where an `absent-if` or `excludes` holds through it: one fewer of the
        scope's predicates read than `name`. A maximal answer keeps its
        Result-Code, which most rules read, beside an Experimental-Result
        whose code would set it aside (TS 29.272 clause 7.4.3). A sibling's
        readers are the other AVPs whose rules test it."""
        optional = {m.name for m in scope.members if m.min_occurs == 0}
        if name not in optional:
            return None
        readers: dict[str, set[str]] = {}
        for subject, _, predicate in self.predicates(scope):
            for c in _terms(predicate):
                if c.root is None and c.path[0] != subject:
                    readers.setdefault(c.path[0], set()).add(subject)

        def read(other: str) -> int:
            return len(readers.get(other, set()) - {name, other})

        for conjunction in rule.conditions:
            if not all(
                self.condition(nodes, c, request) != c.negated for c in conjunction
            ):
                continue
            for c in conjunction:
                other = c.path[0]
                if (
                    c.root is None
                    and not c.negated
                    and other != name
                    and other in optional
                    and other not in keep
                    and read(other) < read(name)
                ):
                    return other
        return None

    def mend_inside(
        self,
        nodes: list[_Avp],
        name: str,
        kind: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """Mend a required grouped AVP `name` of `nodes` that a predicate's
        paths into its own members, at any depth, break: add the members an
        alternative of a `requires` wants present, each grouped AVP on the
        way too (TS 29.338's RDR, a cause within one node's outcome within
        its SM-Delivery-Outcome), or give one the number it wants (TS
        29.154's BTR, its Vendor-Specific-Application-Id holding Nt's
        Auth-Application-Id), or drop an optional member making an
        alternative of an `excludes` or `absent-if` hold (TS 29.336's SIR,
        its User-Identifier holding exactly one identifier). Whether it
        changed anything."""
        changed = False
        for held in [n for n in nodes if n.avp.name == name]:
            # Each instance as the rule reads it, a path from the AVP's name
            # reading that one alone.
            bound = [n for n in nodes if n.avp.name != name or n is held]
            changed = self.mend_one(bound, held, name, kind, rule, request) or changed
        return changed

    def mend_one(
        self,
        nodes: list[_Avp],
        held: _Avp,
        name: str,
        kind: str,
        rule: dictionary.Rule,
        request: Sequence[_Avp] | None,
    ) -> bool:
        """`mend_inside` of one instance, `held`, the only AVP `name` of
        `nodes`."""
        if held.avp.kind != "grouped":
            return False

        def into(condition: dictionary.Condition) -> bool:
            # A path from the AVP itself into its members, at any depth.
            return (
                condition.root is None
                and len(condition.path) >= 2
                and condition.path[0] == name
                and condition.bit is None
                and not condition.values
                and not condition.negated
                and not isinstance(condition.value, dictionary.Reference)
            )

        def own(condition: dictionary.Condition) -> bool:
            # The presence of a member of the AVP itself, by a path from it.
            return into(condition) and condition.value is None

        def number(condition: dictionary.Condition) -> int | None:
            # The number a member of the AVP itself is to hold, by a path from
            # it: a number, or a name its values give it.
            if not into(condition) or condition.value is None:
                return None
            assert not isinstance(condition.value, dictionary.Reference)
            if isinstance(condition.value, int):
                return condition.value
            chain = self.chain(held.avp, condition.path[1:])
            if chain is None:
                return None
            return self.values.number(self.avps[chain[-1].avp or ""], condition.value)

        if kind == "requires":
            for conjunction in rule.conditions:
                wanted = [
                    c
                    for c in conjunction
                    if self.condition(nodes, c, request) == c.negated
                ]
                if not wanted or not all(
                    own(c) or number(c) is not None for c in wanted
                ):
                    continue
                chains = [self.chain(held.avp, c.path[1:]) for c in wanted]
                if any(
                    chain is None
                    or (
                        number(c) is not None
                        and self.avps[chain[-1].avp or ""].data_type not in _FIXED
                    )
                    for c, chain in zip(wanted, chains, strict=True)
                ):
                    continue
                # Each grouped AVP the paths pass through, with the members
                # wanted in it, mended deepest first.
                touched: dict[int, tuple[_Avp, set[str]]] = {}
                for c, chain in zip(wanted, chains, strict=True):
                    assert chain is not None
                    node = held
                    for depth, member in enumerate(chain):
                        assert member.avp is not None
                        touched.setdefault(id(node), (node, set()))[1].add(member.name)
                        child = next(
                            (n for n in node.children if n.avp.name == member.name),
                            None,
                        )
                        if child is None:
                            definition = self.avps[member.avp]
                            child = self.avp(
                                definition,
                                self.scope_of(node.avp, listed=node.listed),
                                member,
                                False,
                                (),
                            )
                            node.children.append(child)
                        if depth < len(chain) - 1:
                            node = child
                        elif (wanted_number := number(c)) is not None:
                            child.payload = _integer(child.avp.data_type, wanted_number)
                for node, names in reversed(touched.values()):
                    self.satisfy(
                        self.scope_of(node.avp, listed=node.listed),
                        node.children,
                        False,
                        keep=frozenset(names),
                    )
                return True
            return False
        if kind in ("excludes", "absent-if"):
            for conjunction in rule.conditions:
                if not all(
                    self.condition(nodes, c, request) != c.negated for c in conjunction
                ):
                    continue
                for c in reversed(conjunction):
                    if own(c) and self.drop_along(held, c.path[1:]):
                        return True
                    # A member holding the number the alternative wants takes
                    # the next one: an AMBR's two bandwidths, not both 0 (TS
                    # 29.272 clause 7.3.2).
                    if (wanted_number := number(c)) is not None:
                        found = [
                            n
                            for n in self.reached([held], c, None)
                            if n.avp.data_type in _FIXED
                        ]
                        for child in found:
                            child.payload = _integer(
                                child.avp.data_type, wanted_number + 1
                            )
                        if found:
                            return True
            return False
        return False

    def chain(
        self, avp: dictionary.Avp, names: Sequence[str]
    ) -> list[dictionary.Member] | None:
        """The members a path of `names` passes through from grouped `avp`,
        each one's body holding the next; None where one is no member the
        corpus completes, or one before the last is not grouped."""
        found: list[dictionary.Member] = []
        for depth, name in enumerate(names):
            member = next(
                (m for m in avp.members if m.name == name and m.avp is not None), None
            )
            if member is None or member.avp not in self.avps:
                return None
            found.append(member)
            avp = self.avps[member.avp]
            if depth < len(names) - 1 and avp.kind != "grouped":
                return None
        return found

    def drop_along(self, held: _Avp, names: Sequence[str]) -> bool:
        """Drop from grouped `held` the AVPs a path of `names` from it reaches,
        so that it reaches none: the last of the path where optional in every
        body holding it, or else the nearest optional one before it (TS
        29.336's SIR, its User-Identifier holding exactly one identifier).
        Whether it dropped any."""
        for depth in range(len(names) - 1, -1, -1):
            parents = [held]
            for name in names[:depth]:
                parents = [c for p in parents for c in p.children if c.avp.name == name]
            dropped = [
                c for p in parents for c in p.children if c.avp.name == names[depth]
            ]
            if not dropped:
                continue
            if all(c.member is not None and c.member.min_occurs == 0 for c in dropped):
                for parent in parents:
                    parent.children[:] = [
                        c for c in parent.children if c.avp.name != names[depth]
                    ]
                return True
        return False


# --- vectors ---------------------------------------------------------------


# The Hop-by-Hop and End-to-End identifiers of the first vector; each next
# vector's are one more, so that a capture pairs an answer with its own
# request alone.
_IDENTIFIERS = 0x5EA4C4A1


def _header_of(
    command: dictionary.Command, error_bit: bool = False
) -> tuple[int, int, int]:
    """The flags, command code and application id a command's message
    carries, as `_Message.encode` writes them."""
    flags = 0
    if command.is_request:
        flags |= _HEADER_FLAGS["R"]
    if "PXY" in command.flags:
        flags |= _HEADER_FLAGS["P"]
    if error_bit:
        flags |= _HEADER_FLAGS["E"]
    return flags, command.command_code, command.application_id or 0


@dataclasses.dataclass
class _Message:
    application: dictionary.Application
    command: dictionary.Command
    nodes: list[_Avp]
    error_bit: bool = False
    # The request an answer answers, where its rules read one.
    request: _Message | None = None
    # The AVPs whose bits a negative breaks, which `_Held.place` leaves.
    kept: list[_Avp] = dataclasses.field(default_factory=list)

    @property
    def asked(self) -> list[_Avp] | None:
        """The request's AVPs, None for no request."""
        return None if self.request is None else self.request.nodes

    def encode(self, identifiers: int = _IDENTIFIERS) -> bytes:
        flags, code, application = _header_of(self.command, self.error_bit)
        body = b"".join(node.encode() for node in self.nodes)
        return (
            bytes([1])
            + (20 + len(body)).to_bytes(3, "big")
            + bytes([flags])
            + code.to_bytes(3, "big")
            + struct.pack("!III", application, identifiers, identifiers)
            + body
        )

    def copy(self) -> _Message:
        return dataclasses.replace(
            self,
            nodes=[n.copy() for n in self.nodes],
            request=None if self.request is None else self.request.copy(),
            kept=[],
        )


class _Pages:
    """Each clause's page in the corpus, by document, version and clause."""

    def __init__(self, pages: Mapping[tuple[str, str | None, str], int]) -> None:
        self.pages = pages
        self.newest: dict[tuple[str, str], int] = {}
        for (reference, _version, section), page in pages.items():
            self.newest.setdefault((reference, section), page)

    def __call__(
        self, reference: str, version: str | None, section: str | None
    ) -> int | None:
        if section is None:
            return None
        return self.pages.get((reference, version, section)) or self.newest.get(
            (reference, section)
        )


def _application_name(application: dictionary.Application) -> str:
    return application.name or (
        str(application.application_id)
        if application.application_id is not None
        else application.reference
    )


# A rule holding in every answer or request, in an application: its
# document, clause, AVP and kind, and the application id.
type _Sample = tuple[str, str, str, str, int | None]


# What `_Generator.enter` sets of the builder.
_ENTERED = (
    "application",
    "header",
    "paths",
    "top",
    "document",
    "block",
    "top_body",
    "top_members",
)


class _Generator:
    def __init__(
        self,
        built: dictionary.Dictionary,
        pages: Mapping[tuple[str, str | None, str], int],
        rules: ruleset.RuleSet,
    ) -> None:
        self.built = built
        self.held = _Held(rules)
        self.builder = _Builder(built)
        self.builder.classes = rules.classes
        # The blocks holding in every answer, or every request, of the
        # dictionary, once each.
        self.every: dict[str, list[dictionary.Constraint]] = {
            "answers": [],
            "requests": [],
        }
        seen: set[tuple[str, str, str]] = set()
        for each in built.constraints:
            key = (each.reference, each.section, each.avp)
            if each.messages is not None and key not in seen:
                seen.add(key)
                self.every[each.messages].append(each)
        self.pages = _Pages(pages)
        self.answers = {answer.id: answer for answer in built.answer_messages}
        self.vectors: list[Vector] = []
        self.skipped: list[Skipped] = []
        # The rules holding in every answer or request of the documents built
        # on another (RFC 6733's), broken in one command of each application
        # carrying them, by rule and application id; and of those no command
        # of an application has broken yet, the first one tried and why not.
        self.sampled: set[_Sample] = set()
        self.unsampled: dict[_Sample, Skipped] = {}
        # While a command's negatives are built again from another shape of
        # its full message (`_Negatives.shaped`), the ids emitted so far:
        # only a vector of a new id is kept.
        self.fresh: set[str] | None = None

    def run(self) -> Vectors:
        for application in self.built.applications:
            for command in application.commands:
                self.command(application, command)
        self.skipped += [
            skipped
            for sample, skipped in self.unsampled.items()
            if sample not in self.sampled
        ]
        return Vectors(
            format_version=FORMAT_VERSION,
            seanchai_version=__version__,
            corpus_version=self.built.corpus_version,
            application_ids=self.built.application_ids,
            vectors=tuple(self.vectors),
            skipped=tuple(self.skipped),
        )

    def label(
        self, application: dictionary.Application, command: dictionary.Command
    ) -> str:
        return f"{_application_name(application)}/{command.abbreviation}"

    def scope(
        self,
        command: dictionary.Command,
        request: dictionary.Command | None = None,
    ) -> _Scope:
        rules: dict[str, list[dictionary.Constraint]] = {}
        held = [
            each
            for each in command.constraints
            if each.messages is None
            or self.held.holds_every(command, each, self.builder.avps)
        ]
        # Those holding in every answer or request the rule set attaches to
        # the print and the dictionary does not list for the command.
        listed = {(each.reference, each.section, each.avp) for each in held}
        kind = "requests" if command.is_request else "answers"
        held += [
            each
            for each in self.every[kind]
            if (each.reference, each.section, each.avp) not in listed
            and self.held.holds_every(command, each, self.builder.avps)
        ]
        for each in held:
            # One on a path within the command is its grouped AVP's
            # (`_Builder.scope_of`).
            if not each.within_path:
                rules.setdefault(each.avp, []).append(each)
        return _Scope(
            command.members,
            {k: tuple(v) for k, v in rules.items()},
            command.name,
            None if request is None else self.scope(request),
        )

    def request_of(
        self, application: dictionary.Application, command: dictionary.Command
    ) -> dictionary.Command | None:
        """The request an answer's rules read, by the clause their
        constraints give it, or None where none reads one."""
        sections = {
            each.request_section
            for each in command.constraints
            if each.request_section is not None
            and any(
                _reads_request(rule)
                for reading in each.readings
                for rule in reading.rules
            )
        }
        if command.is_request or len(sections) != 1:
            return None
        (section,) = sections
        return next(
            (
                each
                for each in application.commands
                if each.is_request
                and each.command_code == command.command_code
                and each.section == section
            ),
            None,
        )

    def where(
        self, command: dictionary.Command, application: dictionary.Application
    ) -> dict[str, Any]:
        version = (
            application.version if command.defined_in == application.reference else None
        )
        return {
            "reference": command.defined_in,
            "version": version,
            "section": command.section,
            "page": self.pages(command.defined_in, version, command.section),
            "table": None,
        }

    def emit(
        self,
        message: _Message,
        kind: Literal["minimal", "maximal", "negative"],
        what: str | None = None,
        breaks: Breaks | None = None,
        expected: Iterable[Expected] = (),
    ) -> None:
        vector = self.vector(message, kind, what, breaks, expected)
        if self.fresh is not None:
            if vector.id in self.fresh:
                return
            self.fresh.add(vector.id)
        self.vectors.append(vector)

    def settled(self, message: _Message) -> None:
        """`message` as sent: its blocks with no scope's flag rules after
        `if` held where what was built or broken makes their conditions
        hold (`_Builder.guarded_flags`), and each AVP's M and P bits as the
        rule set holds them at its position (`_Held`)."""
        top = self.builder.top
        self.builder.top = message.nodes
        self.builder.guarded_flags(message.nodes)
        self.builder.top = top
        self.held.place(message, message.kept)
        if message.request is not None:
            # The request an answer is sent with as its own print holds it
            # (REVIEW-E B4): under its header, its top level and its rules.
            builder = self.builder
            saved = {name: getattr(builder, name) for name in _ENTERED}
            self.enter(message.request.command)
            try:
                self.settled(message.request)
            finally:
                for name, value in saved.items():
                    setattr(builder, name, value)

    def vector(
        self,
        message: _Message,
        kind: Literal["minimal", "maximal", "negative"],
        what: str | None = None,
        breaks: Breaks | None = None,
        expected: Iterable[Expected] = (),
    ) -> Vector:
        self.settled(message)
        label = self.label(message.application, message.command)
        identifier = f"{label}/{kind}" + (f"/{what}" if what else "")
        identifiers = (_IDENTIFIERS + len(self.vectors)) % 2**32
        request = message.request
        return Vector(
            id=identifier,
            kind=kind,
            application_id=message.command.application_id,
            command=message.command.name,
            abbreviation=message.command.abbreviation,
            command_code=message.command.command_code,
            is_request=message.command.is_request,
            error_bit=message.error_bit,
            document=message.command.defined_in,
            section=message.command.section,
            octets=message.encode(identifiers).hex(),
            tree=tuple(node.node() for node in message.nodes),
            request=None
            if request is None
            else Request(
                octets=request.encode(identifiers).hex(),
                tree=tuple(node.node() for node in request.nodes),
            ),
            breaks=breaks,
            expected=tuple(expected),
        )

    def enter(self, command: dictionary.Command) -> None:
        """Build what follows as `command`'s: its header, its rules on paths
        within it, its top level."""
        self.builder.application = command.application_id
        self.builder.header = _header_of(command)
        self.builder.paths = tuple(c for c in command.constraints if c.within_path)
        self.builder.top = []
        self.builder.document = command.defined_in
        self.builder.block = None
        self.builder.top_body = tuple(command.members)
        self.builder.top_members = {
            m.name: self.builder.avps[m.avp]
            for m in command.members
            if m.avp is not None
        }

    def command(
        self, application: dictionary.Application, command: dictionary.Command
    ) -> None:
        label = self.label(application, command)
        asked = self.request_of(application, command)
        scope = self.scope(command, asked)
        # The request an answer's rules read: the fullest one buildable, so
        # that what it may carry is there for the rules to read; built as
        # the request's own, under its header and its rules.
        request = None
        if asked is not None and scope.request is not None:
            self.enter(asked)
            for maximal in (True, False):
                try:
                    request = _Message(
                        application, asked, self.builder.body(scope.request, maximal)
                    )
                    break
                except _Unbuildable:
                    continue
        self.enter(command)
        built = {}
        for maximal in (False, True):
            try:
                nodes = self.builder.body(
                    scope, maximal, request=None if request is None else request.nodes
                )
            except _Unbuildable as error:
                self.skipped.append(
                    Skipped(
                        command=label,
                        what="maximal" if maximal else "minimal",
                        reason=str(error),
                    )
                )
                continue
            message = _Message(
                application,
                command,
                nodes,
                request=None if request is None else request.copy(),
            )
            self.builder.top = message.nodes
            built[maximal] = message
            self.emit(message, "maximal" if maximal else "minimal")
        if not built:
            return
        negatives = _Negatives(self, application, command, scope, built)
        negatives.run()


@dataclasses.dataclass
class _Negatives:
    generator: _Generator
    application: dictionary.Application
    command: dictionary.Command
    scope: _Scope
    built: dict[bool, _Message]
    # How many `in` lists `make_hold` has met, choosing each one's value.
    _turn: int = 0
    # Whether `make_hold` could not make a selector keep an instance.
    unselected: bool = False
    # The names of the grouped AVPs from the top level down to each grouped
    # node the walks met, by the node's id (`inner`).
    chains: dict[int, tuple[str, ...]] = dataclasses.field(default_factory=dict)
    # The rules each vector's `what` names, in the order met: a block's
    # second rule of a kind on an AVP is told from its first by `/2`
    # (REVIEW-G S3, TS 32.299's Variable-Part-Value lengths by type).
    whats: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    # Whether the constraints' negatives are being built again from another
    # shape of the full message (`shaped`): what none is built of there is
    # said of the maximal's shape already.
    shaping: bool = False

    @property
    def builder(self) -> _Builder:
        return self.generator.builder

    def what(self, kind: str, name: str, section: str, rule: dictionary.Rule) -> str:
        """`constraint-<kind>/<AVP>/<clause>`, numbered by `rule` among the
        rules of that kind on the AVP in the clause."""
        base = f"constraint-{kind}/{name}/{section}"
        seen = self.whats.setdefault(base, [])
        text = _rule_text(rule)
        if text not in seen:
            seen.append(text)
        number = seen.index(text) + 1
        return base if number == 1 else f"{base}/{number}"

    def base(self) -> _Message:
        message = (self.built.get(False) or self.built[True]).copy()
        self.builder.top = message.nodes
        return message

    def full(self) -> _Message:
        message = (self.built.get(True) or self.built[False]).copy()
        self.builder.top = message.nodes
        return message

    def keeps_flag(self, message: _Message, node: _Avp) -> bool:
        """Whether `node`'s M flag, made to break a flag rule, stays so once
        `message` is as sent (`_Generator.settled`), where a block with no
        scope's flag rule after `if` may set it back."""
        flags = node.flags
        self.generator.settled(message)
        return node.flags == flags

    def abnf(self, rule: str) -> Breaks:
        return Breaks(rule=rule, **self.generator.where(self.command, self.application))

    def at_avp(self, avp: dictionary.Avp, rule: str) -> Breaks:
        return Breaks(
            rule=rule,
            reference=avp.read_through,
            version=avp.version,
            section=avp.section,
            page=self.generator.pages(avp.read_through, avp.version, avp.section),
            table=None,
        )

    def emit(
        self,
        message: _Message,
        what: str,
        breaks: Breaks,
        rule: str,
        severity: Severity,
        also: Iterable[Expected] = (),
    ) -> None:
        self.generator.emit(
            message,
            "negative",
            what,
            breaks,
            [Expected(rule=rule, severity=severity), *also],
        )

    def elsewhere(self, each: dictionary.Constraint) -> bool:
        """Whether `each` holds in every answer or request and is another
        document's than the command's: every command's valid vectors keep
        it, and its negatives are its own document's commands' and one
        command's of each application carrying it (`sample`)."""
        return each.messages is not None and each.reference != self.command.defined_in

    def sample(
        self, each: dictionary.Constraint, rule: dictionary.Rule
    ) -> _Sample | None:
        """For a rule `elsewhere` holds of `each`, the key its negative is
        built under once per application; None for one whose application
        has one already, which the command builds none of."""
        sample = (
            each.reference,
            each.section,
            each.avp,
            rule.kind,
            self.command.application_id,
        )
        return None if sample in self.generator.sampled else sample

    def sampled(self, sample: _Sample, what: str, why: str | None, built: bool) -> None:
        """Record whether the command built the negative of a sampled rule:
        one built, here or as a print another holds no such rule of, ends
        the application's sampling; one not, the first command of the
        application to try is listed in `skipped`, with why, if no other
        builds it."""
        if built:
            self.generator.sampled.add(sample)
            return
        if self.shaping:
            return
        self.generator.unsampled.setdefault(
            sample,
            Skipped(
                command=self.generator.label(self.application, self.command),
                what=what,
                reason=why or "no negative is built",
            ),
        )

    def built_count(self) -> int:
        """How many negatives the generator has built."""
        return len(self.generator.vectors)

    def skip(self, what: str, reason: str) -> None:
        if self.shaping:
            return
        self.generator.skipped.append(
            Skipped(
                command=self.generator.label(self.application, self.command),
                what=what,
                reason=reason,
            )
        )

    def run(self) -> None:
        self.missing()
        self.occurrences()
        self.position()
        self.flags()
        self.values()
        self.not_allowed()
        self.error_bit()
        self.constraints()
        self.shaped()
        self.unreached_paths()

    def shaped(self) -> None:
        """The constraints' negatives built again from each of `shapes`,
        those of a rule the maximal's shape built none of kept, and the
        rule's skip, said of the maximal's shape, dropped: TS 29.228's MAA,
        its SIP-Auth-Data-Item holding SIP Digest's or GPRS-IMS-Bundled's
        members, which IMS-AKA's scheme in the maximal refuses (table
        6.3.5)."""
        shapes = self.shapes()
        if not shapes:
            return
        label = self.generator.label(self.application, self.command)
        before = {v.id for v in self.generator.vectors}
        maximal = self.built[True]
        self.generator.fresh = set(before)
        self.shaping = True
        try:
            for shape in shapes:
                self.built[True] = shape
                self.constraints()
        finally:
            self.built[True] = maximal
            self.shaping = False
            self.generator.fresh = None
        made = {
            v.id.removeprefix(f"{label}/negative/")
            for v in self.generator.vectors
            if v.id not in before and v.id.startswith(f"{label}/negative/")
        }
        self.generator.skipped[:] = [
            s
            for s in self.generator.skipped
            if s.command != label or s.what not in made
        ]

    def shapes(self) -> list[_Message]:
        """Full messages beside the maximal: a grouped AVP of it holding
        the value of a member that an optional member it leaves out
        `requires` (`X = value`, or one of `X in`'s), that member and the
        others the value admits placed and those it refuses left out,
        where every rule holds."""
        found: list[_Message] = []
        seen: set[tuple[int, str, bytes | None]] = set()
        for index, (node, _, _) in enumerate(list(self.each_grouped(self.full()))):
            scope = self.inner(node)
            present = {n.avp.name for n in node.children}
            absent = [
                m
                for m in scope.members
                if m.kind == "avp"
                and m.avp is not None
                and m.min_occurs == 0
                and m.name not in present
            ]
            wanted: list[dictionary.Condition] = []
            for member in absent:
                assert member.avp is not None
                held = [
                    *self.builder.held_own(member.avp, scope.listed),
                    *scope.rules.get(member.name, ()),
                ]
                for each in held:
                    for reading in each.readings:
                        for rule in reading.rules:
                            if rule.kind != "requires" or len(rule.conditions) != 1:
                                continue
                            (conjunction,) = rule.conditions
                            if len(conjunction) != 1:
                                continue
                            (condition,) = conjunction
                            if (
                                condition.root is None
                                and len(condition.path) == 1
                                and condition.path[0] in present
                                and not condition.negated
                                and not condition.count
                                and condition.bit is None
                                and (condition.value is not None or condition.values)
                                and not isinstance(
                                    condition.value, dictionary.Reference
                                )
                            ):
                                wanted.append(condition)
            for condition in wanted:
                shape = self.shape(index, absent, condition)
                if shape is None:
                    continue
                trial, value = shape
                key = (index, condition.path[0], value)
                if key in seen:
                    continue
                seen.add(key)
                found.append(trial)
        return found

    def shape(
        self,
        index: int,
        absent: Sequence[dictionary.Member],
        condition: dictionary.Condition,
    ) -> tuple[_Message, bytes | None] | None:
        """`shapes`' work for one grouped AVP, the `index`th of the full
        message's, and one condition on its member: the message and the
        member's value, or None where a rule breaks."""
        trial = self.full()
        node, outer, run = list(self.each_grouped(trial))[index]
        scope = self.inner(node)
        # The grouped AVPs from the top level down to it, by id, so that a
        # member placed in it is built with the command's rules on its path.
        names = self.chains.get(id(node), (node.avp.name,))
        path: list[str] = []
        level = trial.nodes
        for step in names:
            held = next((n for n in level if n.avp.name == step), None)
            if held is None:
                return None
            path.append(held.avp.id)
            level = held.children
        children = node.children
        if not self.make_hold(children, condition, scope):
            return None
        name = condition.path[0]
        self.shed(children, scope, name)
        # That instance alone, the run mended to it: SIP Digest's and
        # GIBA's MAA delivers one item (TS 29.228 table 6.3.4).
        run[:] = [n for n in run if n is node or n.avp.name != node.avp.name]
        try:
            self.builder.satisfy(
                outer, run, True, trial.asked if run is trial.nodes else None
            )
        except _Unbuildable:
            return None
        if not any(n is node for n in run):
            return None
        for member in absent:
            assert member.avp is not None
            if any(n.avp.name == member.name for n in children):
                continue
            try:
                placed = self.builder.avp(
                    self.builder.avps[member.avp], scope, member, True, tuple(path)
                )
            except _Unbuildable:
                continue
            children.append(placed)
            if self.builder.broken(scope, children) or not all(
                not self.builder.broken(self.inner(inner), inner.children)
                for inner, _, _ in self.each_grouped(trial)
            ):
                children.remove(placed)
        if (
            self.builder.broken(scope, children)
            or self.builder.broken(self.scope, trial.nodes, trial.asked)
            or not self.inner_holds(scope, children)
            or not self.counts_hold(trial.nodes)
            or not self.all_members_hold(trial)
            or any(
                self.builder.broken(self.inner(inner), inner.children)
                for inner, _, _ in self.each_grouped(trial)
            )
            or not self.values_hold(trial)
        ):
            return None
        value = next((n.payload for n in children if n.avp.name == name), None)
        return trial, value

    def unreached_paths(self) -> None:
        """A rule on a path within the command (`within_path`) that no
        vector broke nor any skip names: its path the full message does not
        hold, and none can be built."""
        label = self.generator.label(self.application, self.command)
        said = {
            v.id.removeprefix(f"{label}/negative/")
            for v in self.generator.vectors
            if v.id.startswith(f"{label}/negative/")
        } | {s.what for s in self.generator.skipped if s.command == label}
        for each in self.builder.paths:
            for reading in each.readings:
                for rule in reading.rules:
                    if rule.kind in ("text-only", "default"):
                        continue
                    kind = "element" if _element_of(rule) else rule.kind
                    what = f"constraint-{kind}/{each.avp}/{each.section}"
                    if what not in said:
                        self.skip(what, "the path cannot be built")
                        said.add(what)

    # The ABNF.

    def top_level(self, message: _Message) -> dict[str, list[_Avp]]:
        found: dict[str, list[_Avp]] = {}
        for node in message.nodes:
            found.setdefault(node.avp.name, []).append(node)
        return found

    def missing(self) -> None:
        message = self.base()
        for member in self.command.members:
            if member.min_occurs == 0 or member.avp is None:
                continue
            trial = message.copy()
            trial.nodes = [n for n in trial.nodes if n.avp.name != member.name]
            if self.builder.broken(self.scope, trial.nodes, trial.asked):
                continue
            bracket = "< >" if member.presence == "fixed" else "{ }"
            self.emit(
                trial,
                f"avp-missing/{member.name}",
                self.abnf(f"{bracket[0]} {member.name} {bracket[-1]} is required"),
                "avp-missing",
                "error",
            )
            return

    def occurrences(self) -> None:
        message = self.base()
        for member in self.command.members:
            # A fixed member's copy would move the fixed members after it.
            if (
                member.avp is None
                or member.max_occurs is None
                or member.presence == "fixed"
            ):
                continue
            present = [
                i for i, n in enumerate(message.nodes) if n.avp.name == member.name
            ]
            if not present:
                continue
            trial = message.copy()
            node = trial.nodes[present[0]]
            extra = member.max_occurs + 1 - len(present)
            for _ in range(extra):
                trial.nodes.insert(present[0] + 1, node.copy())
            high = "" if member.max_occurs == 1 else str(member.max_occurs)
            self.emit(
                trial,
                f"avp-occurrences/{member.name}",
                self.abnf(f"{member.name} occurs at most {high or 'once'}"),
                "avp-occurrences",
                "error",
            )
            return

    def position(self) -> None:
        message = self.base()
        leading = []
        for member in self.command.members:
            if member.presence != "fixed":
                break
            leading.append(member.name)
        if not leading or len(message.nodes) <= len(leading):
            return
        trial = message.copy()
        first = next(
            (i for i, n in enumerate(trial.nodes) if n.avp.name == leading[0]), None
        )
        other = next(
            (i for i, n in enumerate(trial.nodes) if n.avp.name not in leading), None
        )
        if first is None or other is None:
            return
        trial.nodes[first], trial.nodes[other] = trial.nodes[other], trial.nodes[first]
        self.emit(
            trial,
            f"avp-position/{leading[0]}",
            self.abnf(f"< {leading[0]} > is AVP 1"),
            "avp-position",
            "error",
        )

    # Flags.

    def flags(self) -> None:
        message = self.full()
        self.generator.held.place(message)
        cleared = set_ = None
        for index, node in enumerate(message.nodes):
            rules = node.avp.flag_rules
            if cleared is None and node.cells[0] is ruleset.Cell.MUST:
                cleared = index
            if (
                set_ is None
                and node.avp.vendor_id == 0
                and ast.AvpFlag.VENDOR in rules.must_not
            ):
                set_ = index
        if cleared is not None:
            trial = message.copy()
            node = trial.nodes[cleared]
            node.flags &= ~_M
            trial.kept.append(node)
            self.emit(
                trial,
                f"flag-must/{node.avp.name}/M",
                self.at_avp(node.avp, f"{node.avp.name}: the M bit must be set"),
                "flag-must",
                "error",
            )
        if set_ is not None:
            trial = message.copy()
            node = trial.nodes[set_]
            node.flags |= _V
            self.emit(
                trial,
                f"flag-must-not/{node.avp.name}/V",
                self.at_avp(node.avp, f"{node.avp.name}: the V bit must not be set"),
                "flag-must-not",
                "error",
            )

    # Values.

    def each_node(self, message: _Message) -> Iterator[tuple[_Avp, _Scope]]:
        """Every non-grouped AVP of `message` with its scope, depth first."""

        def walk(
            nodes: list[_Avp], scope: _Scope, chain: tuple[str, ...]
        ) -> Iterator[tuple[_Avp, _Scope]]:
            for node in nodes:
                if _opaque(node.avp):
                    continue
                if node.avp.kind == "grouped":
                    inner = (*chain, node.avp.name)
                    self.chains[id(node)] = inner
                    yield from walk(
                        node.children,
                        self.builder.scope_of(node.avp, inner, node.listed),
                        inner,
                    )
                else:
                    yield node, scope

        yield from walk(message.nodes, self.scope, ())

    def first(self, test) -> Iterator[tuple[_Message, _Avp, _Scope]]:
        message = self.full()
        for node, scope in self.each_node(message):
            if test(node):
                yield message, node, scope

    def compared(self, node: _Avp, scope: _Scope) -> bool:
        """Whether an `equals` rule holds `node` to another AVP's value."""
        return any(
            rule.kind == "equals"
            for rule in self.builder.rules_for(
                node.avp, scope, node.member.name if node.member else node.avp.name
            )
        )

    def keeps_rules(
        self,
        node: _Avp,
        scope: _Scope,
        payload: bytes,
        ignoring: Sequence[dictionary.Rule] = (),
        run: Sequence[_Avp] | None = None,
    ) -> bool:
        """Whether `payload` keeps `node`'s value rules: with `run`, the
        node's siblings, those holding there, a rule after `if` whose
        conditions fail there left out (REVIEW-G S4); else every one."""
        rules = _value_rules(
            self.builder.rules_for(
                node.avp, scope, node.member.name if node.member else node.avp.name
            )
        )
        if run is not None:
            held = node.payload
            node.payload = payload
            try:
                active = self.builder.applicable(node, scope, [*run, node])
            finally:
                node.payload = held
            if active is not None:
                rules = active
        codec = _codec_of(rules)
        return all(
            _holds(rule, payload, node.avp.data_type, codec)
            for rule in rules
            if not any(rule is each for each in ignoring)
        )

    def undefined_bit(
        self, node: _Avp, scope: _Scope, bit: int
    ) -> list[dictionary.Rule]:
        """The `bits only` rules of `node` leaving out `bit`, one its table
        names not: a flags AVP's "Bits not defined in this table shall be
        cleared", which says of the bit what the table does."""
        return [
            rule
            for rule in _value_rules(
                self.builder.rules_for(
                    node.avp,
                    scope,
                    node.member.name if node.member else node.avp.name,
                )
            )
            if rule.kind == "bits"
            and rule.relation is ast.BitsRelation.ONLY
            and bit not in rule.bits
        ]

    def values(self) -> None:
        # A reserved or void value.
        for message, node, scope in self.first(
            lambda n: (
                n.avp.data_type is ast.DataType.ENUMERATED
                and any(v.kind in ("reserved", "void") for v in n.avp.values)
            )
        ):
            withdrawn = next(
                v for v in node.avp.values if v.kind in ("reserved", "void")
            )
            assert withdrawn.first is not None
            payload = _integer(ast.DataType.ENUMERATED, withdrawn.first)
            if not self.keeps_rules(node, scope, payload):
                continue
            node.payload = payload
            self.emit(
                message,
                f"enum-value/{node.avp.name}",
                self.at_avp(
                    node.avp, f"{node.avp.name} {withdrawn.first} is {withdrawn.kind}"
                ),
                "enum-value",
                "error",
            )
            break
        # A bit no document names. An AVP whose `bits only` rule leaves the
        # bit out, as its table does, is taken where no other is, the
        # negative expecting that rule's note too: TS 29.229's UAR-Flags,
        # each Cx request's or answer's only flags AVP.
        chosen: tuple[_Message, _Avp, int, list[dictionary.Rule]] | None = None
        for message, node, scope in self.first(
            lambda n: (
                n.avp.data_type is ast.DataType.UNSIGNED32
                and _identity(n.avp) in self.builder.values.bits
            )
        ):
            named = self.builder.values.bits[_identity(node.avp)]
            bit = next((b for b in range(32) if b not in named), None)
            if bit is None:
                continue
            payload = _integer(ast.DataType.UNSIGNED32, 1 << bit)
            if self.keeps_rules(node, scope, payload):
                chosen = (message, node, bit, [])
                break
            undefined = self.undefined_bit(node, scope, bit)
            if (
                chosen is None
                and undefined
                and self.keeps_rules(node, scope, payload, ignoring=undefined)
            ):
                chosen = (message, node, bit, undefined)
        if chosen is not None:
            message, node, bit, undefined = chosen
            node.payload = _integer(ast.DataType.UNSIGNED32, 1 << bit)
            self.emit(
                message,
                f"bits/{node.avp.name}/{bit}",
                self.at_avp(node.avp, f"{node.avp.name} names no bit {bit}"),
                "bits",
                "note",
                [Expected(rule="constraint-bits", severity="note")] * len(undefined),
            )
        # A value no document names.
        for message, node, scope in self.first(
            lambda n: (
                n.avp.data_type is ast.DataType.UNSIGNED32
                and _identity(n.avp) in self.builder.values.named
            )
        ):
            named = self.builder.values.named[_identity(node.avp)]
            value = next(
                number for number in range(len(named) + 1) if number not in named
            )
            payload = _integer(ast.DataType.UNSIGNED32, value)
            if not self.keeps_rules(node, scope, payload):
                continue
            node.payload = payload
            self.emit(
                message,
                f"values/{node.avp.name}/{value}",
                self.at_avp(node.avp, f"{node.avp.name} names no value {value}"),
                "values",
                "note",
            )
            break
        # UTF-8 that is not, in an AVP no rule holds to another's value,
        # which the broken octets would break too.
        for message, node, scope in self.first(
            lambda n: n.avp.data_type is ast.DataType.UTF8_STRING
        ):
            payload = b"\xff" + (node.payload or b"")[1:]
            if not self.keeps_rules(node, scope, payload) or self.compared(node, scope):
                continue
            node.payload = payload
            self.emit(
                message,
                f"utf8/{node.avp.name}",
                Breaks(
                    rule=f"{node.avp.name} is UTF8String",
                    reference="RFC6733",
                    version=None,
                    section="4.3.1",
                    page=self.generator.pages("RFC6733", None, "4.3.1"),
                    table=None,
                ),
                "utf8",
                "error",
            )
            break
        # An integer of the wrong length.
        for message, node, _scope in self.first(
            lambda n: (
                n.avp.data_type in (ast.DataType.UNSIGNED32, ast.DataType.INTEGER32)
            )
        ):
            node.payload = (node.payload or b"\0\0\0\0")[:3]
            self.emit(
                message,
                f"data-length/{node.avp.name}",
                Breaks(
                    rule=f"{node.avp.name} is {node.avp.data_type}, 4 octets",
                    reference="RFC6733",
                    version=None,
                    section="4.2",
                    page=self.generator.pages("RFC6733", None, "4.2"),
                    table=None,
                ),
                "data-length",
                "error",
            )
            break

    def not_allowed(self) -> None:
        if any(m.kind == "wildcard" for m in self.command.members):
            return
        listed = {
            _identity(self.builder.avps[m.avp]) for m in self.command.members if m.avp
        }
        for avp in self.generator.built.avps:
            if (
                avp.kind != "plain"
                or _identity(avp) in listed
                or avp.data_type
                not in (ast.DataType.UNSIGNED32, ast.DataType.OCTET_STRING)
                or avp.id in self.builder.own
                or _identity(avp) in self.builder.values.bits
                or _identity(avp) in self.builder.values.named
                or avp.name in ("Result-Code", "Experimental-Result-Code")
            ):
                continue
            message = self.base()
            payload = _payload(avp, (), self.builder.values)
            if payload is None:
                continue
            message.nodes.insert(len(message.nodes), _Avp(avp, _flags(avp), payload))
            if self.command.members and self.command.members[-1].presence == "fixed":
                # The trailing fixed member stays last.
                message.nodes.insert(-1, message.nodes.pop())
            self.emit(
                message,
                f"avp-not-allowed/{avp.name}",
                self.abnf(f"{self.command.name} has no * [ AVP ]"),
                "avp-not-allowed",
                "error",
            )
            return

    def error_bit(self) -> None:
        if self.command.is_request or self.command.answer_message is None:
            return
        answer = self.generator.answers.get(self.command.answer_message)
        if answer is None:
            return
        rules: dict[str, list[dictionary.Constraint]] = {}
        for each in answer.constraints:
            rules.setdefault(each.avp, []).append(each)
        scope = _Scope(
            answer.members, {k: tuple(v) for k, v in rules.items()}, "answer-message"
        )
        header = self.builder.header
        self.builder.header = _header_of(self.command, error_bit=True)
        try:
            nodes = self.builder.body(scope, False)
        except _Unbuildable as error:
            self.skip("e-bit-unexpected", str(error))
            return
        finally:
            self.builder.header = header
        message = _Message(self.application, self.command, nodes, error_bit=True)
        self.emit(
            message,
            "e-bit-unexpected",
            Breaks(
                rule="the E bit is set on an answer whose Result-Code is no"
                " protocol error or permanent failure",
                reference="RFC6733",
                version=None,
                section="7.2",
                page=self.generator.pages("RFC6733", None, "7.2"),
                table=None,
            ),
            "e-bit-unexpected",
            "warn",
        )

    # Interpreted constraints.

    def at_constraint(self, constraint: dictionary.Constraint, rule: str) -> Breaks:
        return Breaks(
            rule=rule,
            reference=constraint.reference,
            version=constraint.version,
            section=constraint.section,
            page=constraint.page,
            table=constraint.table,
        )

    def constraints(self) -> None:
        done: set[tuple[str, str, str, str]] = set()
        # A value rule of an AVP the full message holds that no payload
        # breaks alone, or none without breaking a predicate: listed in
        # `skipped` once every holder is tried.
        missed: dict[tuple[str, str, str, str], tuple[str, str]] = {}
        message = self.full()
        for index, (node, scope, run) in enumerate(list(self.each_leaf(message))):
            self.builder.top = message.nodes
            name = node.member.name if node.member else node.avp.name
            held = [
                *self.builder.held_own(node.avp.id, node.listed),
                *scope.rules.get(name, ()),
            ]
            # Beside rules after `if`, the value rules holding where it is.
            applicable = (
                self.builder.applicable(
                    node, scope, run, message.asked if run is message.nodes else None
                )
                if any(
                    _guarded(rule)
                    for rule in self.builder.rules_for(node.avp, scope, name)
                )
                else None
            )
            for each in held:
                for reading in each.readings:
                    for rule in _value_rules(reading.rules):
                        key = (each.section, name, rule.kind, _rule_text(rule))
                        if key in done or _guarded(rule):
                            # One after `if` is `guarded_vectors`'.
                            continue
                        kind = "element" if _element_of(rule) else rule.kind
                        what = self.what(kind, name, each.section, rule)
                        payload = self.breaking(node, scope, rule, applicable)
                        if payload is None:
                            missed.setdefault(key, (what, _NO_BREAKING_VALUE))
                            continue
                        # Another block's rule word for word, which no payload
                        # breaks apart, is broken with it, a note of each
                        # expected: TS 29.229's Confidentiality-Key, 16 octets
                        # wherever read, and TS 29.272's within UTRAN-Vector.
                        twins = self.value_twins(held, each, rule)
                        trial = message.copy()
                        self.builder.top = trial.nodes
                        # The copy at the node's own place: another of its
                        # reading and value may sit in another grouped AVP
                        # (TS 29.273's PDN-Type in TWAN-Connectivity-Parameters
                        # and in APN-Configuration).
                        target, inner, siblings = list(self.each_leaf(trial))[index]
                        target.payload = payload
                        if any(n is target for n in trial.nodes):
                            # The optional AVPs an `absent-if` or `excludes`
                            # keeps out beside the value left out: TS 29.328's
                            # UDA, its User-Data a success's alone (clause
                            # 6.1.1.1), beside a Result-Code TS 29.329 refuses.
                            self.drop_kept_out(
                                trial.nodes, self.scope, name, rule, trial
                            )
                        else:
                            # A sibling's predicate the value breaks, where the
                            # sibling may be left out: TS 29.228's
                            # SIP-Authorization, in the MAR's
                            # SIP-Auth-Data-Item, requires the IMS-AKA scheme
                            # another scheme breaks (REVIEW-G S2).
                            self.shed(siblings, inner, name)
                        if (
                            self.builder.broken(self.scope, trial.nodes, trial.asked)
                            or (
                                siblings is not trial.nodes
                                and self.builder.broken(inner, siblings)
                            )
                            or not self.all_members_hold(trial)
                        ):
                            # Every value breaking it breaks a predicate on a
                            # path to it too, or on a sibling it cannot leave.
                            missed[key] = (what, _BREAKS_PREDICATE)
                            continue
                        done.add(key)
                        done.update((other, name, rule.kind, key[3]) for other in twins)
                        self.emit(
                            trial,
                            what,
                            self.at_constraint(each, f"{name}: {_rule_text(rule)}"),
                            f"constraint-{kind}",
                            "note",
                            [
                                *self.unnamed_code(target),
                                *[Expected(rule=f"constraint-{kind}", severity="note")]
                                * len(twins),
                            ],
                        )
        self.placed_holders(done, missed)
        for key, (what, why) in missed.items():
            if key not in done:
                self.skip(what, why)
        self.guarded_vectors()
        self.flag_vectors()
        self.predicate_vectors()
        self.request_vectors()
        self.grouped_vectors()

    def placed_holders(
        self,
        done: set[tuple[str, str, str, str]],
        missed: dict[tuple[str, str, str, str], tuple[str, str]],
    ) -> None:
        """`constraints`' value rules on an AVP the full message leaves out
        where they hold: one the command's `* [ AVP ]` alone admits at its
        top level (RFC 4006's Tariff-Change-Usage, section 8.27), or a
        member a grouped AVP's `members` rule kept out of the maximal one
        (RFC 8506's Subscription-Id-IMSI, Subscription-Id-Extension holding
        exactly one member, sections 8.58 and 8.60). The AVP is placed in
        one instance of the scope, the scope's other optional members left
        out one at a time where its rules ask, and its value broken
        (REVIEW-G S3)."""
        full = self.full()
        holders: list[tuple[int | None, _Scope, list[_Avp]]] = [
            (None, self.scope, full.nodes)
        ]
        holders += [
            (index, self.inner(node), node.children)
            for index, (node, _, _) in enumerate(self.each_grouped(full))
        ]
        tried: set[tuple[str, str, str, str]] = set()
        for index, scope, nodes in holders:
            present = {n.avp.name for n in nodes}
            names = [
                m.name
                for m in scope.members
                if m.kind == "avp" and m.avp is not None and m.name not in present
            ]
            names += [n for n in scope.rules if n not in present and n not in names]
            for name in names:
                member = next((m for m in scope.members if m.name == name), None)
                held = list(scope.rules.get(name, ()))
                if member is not None and member.avp is not None:
                    held = [*self.builder.held_own(member.avp, scope.listed), *held]
                for each in held:
                    for reading in each.readings:
                        for rule in _value_rules(reading.rules):
                            key = (each.section, name, rule.kind, _rule_text(rule))
                            if key in done or key in tried or _guarded(rule):
                                continue
                            tried.add(key)
                            kind = "element" if _element_of(rule) else rule.kind
                            what = self.what(kind, name, each.section, rule)
                            why = self.placed_vector(index, name, member, each, rule)
                            if why is None:
                                done.add(key)
                            else:
                                missed.setdefault(key, (what, why))

    def placed_vector(
        self,
        index: int | None,
        name: str,
        member: dictionary.Member | None,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
    ) -> str | None:
        """`placed_holders`' work for one rule: why no vector, or None once
        emitted."""
        trial = self.full()
        self.builder.top = trial.nodes
        self.builder.block = each
        if index is None:
            scope, nodes, top = self.scope, trial.nodes, True
        else:
            node = list(self.each_grouped(trial))[index][0]
            scope, nodes, top = self.inner(node), node.children, False
        identifier = self.builder.admitted(scope, member, each)
        if identifier is None or identifier not in self.builder.avps:
            return "the body admits the AVP only through * [ AVP ]"
        try:
            target = self.builder.avp(
                self.builder.avps[identifier], scope, member, False, ()
            )
        except _Unbuildable:
            return "the corpus cannot complete the AVP"
        nodes.append(target)
        asked = trial.asked if top else None

        def valid() -> bool:
            return (
                not self.builder.broken(scope, nodes, asked)
                and not self.builder.broken(self.scope, trial.nodes, trial.asked)
                and (top or self.inner_holds(scope, nodes))
                and (not top or self.counts_hold(trial.nodes))
                and self.all_members_hold(trial)
            )

        if not valid():
            # Another optional member at a time left out, the AVP kept:
            # Subscription-Id-Extension's other identifier.
            optional = [
                n
                for n in nodes
                if n is not target
                and n.member is not None
                and n.member.min_occurs == 0
                and n.avp.name != name
            ]
            for other in optional:
                nodes.remove(other)
                if valid():
                    break
                nodes.append(other)
            else:
                return "placing the AVP breaks the message's other rules"
        applicable = self.builder.applicable(target, scope, nodes, asked)
        if applicable is None or not any(r is rule for r in applicable):
            return "its conditions cannot be made to hold"
        payload = self.breaking(target, scope, rule, applicable)
        if payload is None:
            return _NO_BREAKING_VALUE
        target.payload = payload
        if not top:
            self.shed(nodes, scope, name)
        if (
            self.builder.broken(scope, nodes, asked)
            or self.builder.broken(self.scope, trial.nodes, trial.asked)
            or not self.all_members_hold(trial)
        ):
            return _BREAKS_PREDICATE
        kind = "element" if _element_of(rule) else rule.kind
        self.emit(
            trial,
            self.what(kind, name, each.section, rule),
            self.at_constraint(each, f"{name}: {_rule_text(rule)}"),
            f"constraint-{kind}",
            "note",
            self.unnamed_code(target),
        )
        return None

    def each_leaf(self, message: _Message) -> Iterator[tuple[_Avp, _Scope, list[_Avp]]]:
        """`each_node`, each with the run holding it."""

        def walk(
            nodes: list[_Avp], scope: _Scope, chain: tuple[str, ...]
        ) -> Iterator[tuple[_Avp, _Scope, list[_Avp]]]:
            for node in nodes:
                if _opaque(node.avp):
                    continue
                if node.avp.kind == "grouped":
                    inner = (*chain, node.avp.name)
                    self.chains[id(node)] = inner
                    yield from walk(
                        node.children,
                        self.builder.scope_of(node.avp, inner, node.listed),
                        inner,
                    )
                else:
                    yield node, scope, nodes

        yield from walk(message.nodes, self.scope, ())

    def guarded_vectors(self) -> None:
        """For each value rule after `if` on an AVP the full message holds: a
        negative, its conditions made to hold and a value breaking it; and
        once of each kind on each AVP a valid vector,
        `maximal/conditional/<kind>/<AVP>`, its conditions made to fail and
        the same value, which draws no note, showing the guard. One no
        instance breaks is listed in `skipped`, with why."""
        done: set[tuple[str, str, str, str]] = set()
        shown: set[tuple[str, str]] = set()
        missed: dict[tuple[str, str, str, str], tuple[str, str]] = {}
        full = self.full()
        for index, (node, scope, _run) in enumerate(list(self.each_leaf(full))):
            name = node.member.name if node.member else node.avp.name
            held = [
                *self.builder.held_own(node.avp.id, node.listed),
                *scope.rules.get(name, ()),
            ]
            for each in held:
                for reading in each.readings:
                    for rule in _value_rules(reading.rules):
                        key = (each.section, name, rule.kind, _rule_text(rule))
                        if not _guarded(rule) or key in done:
                            continue
                        kind = "element" if _element_of(rule) else rule.kind
                        what = self.what(kind, name, each.section, rule)
                        why = self.guarded_vector(
                            index, each, rule, what, (kind, name) not in shown
                        )
                        if why is None:
                            done.add(key)
                            shown.add((kind, name))
                        else:
                            missed[key] = (what, why)
        for key, (what, why) in missed.items():
            if key not in done:
                self.skip(what, why)

    def guarded_vector(
        self,
        index: int,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
        what: str,
        shown: bool,
    ) -> str | None:
        """`guarded_vectors`' work on the `index`th AVP of the full message:
        why its negative could not be built, or None once emitted."""
        self.builder.header_fixed = False
        self.builder.block = each
        trial = self.full()
        target, scope, run = list(self.each_leaf(trial))[index]
        name = target.member.name if target.member else target.avp.name
        kind = "element" if _element_of(rule) else rule.kind
        top = run is trial.nodes
        asked = trial.asked if top else None
        if not all(self.make_hold(run, c, scope) for c in rule.conditions[0]):
            if self.builder.header_fixed:
                return _FIXED_BY_HEADER
            return "its conditions cannot be made to hold"
        try:
            # The values other rules after `if` now want.
            self.builder.settle(scope, run, asked)
        except _Unbuildable:
            return "its conditions cannot be made to hold"
        rules = self.builder.applicable(target, scope, run, asked)
        if rules is None or not any(each is rule for each in rules):
            return "its conditions cannot be made to hold"
        payload = self.breaking(target, scope, rule, rules)
        if payload is None:
            return "no value of the AVP breaks it and keeps its other rules"
        target.payload = payload
        # The rule itself again, its conditions read with the value breaking
        # it: `range 2 if Rl-A = 2` is never broken.
        rules = self.builder.applicable(target, scope, run, asked)
        if rules is None or not any(each is rule for each in rules):
            return _GUARD_LOST
        if not top:
            self.shed(run, scope, name)
            rules = self.builder.applicable(target, scope, run, asked)
            if rules is None or not any(each is rule for each in rules):
                return _GUARD_LOST
        if self.builder.broken(scope, run, asked) or (
            not top and self.builder.broken(self.scope, trial.nodes, trial.asked)
        ):
            return "the value breaking it breaks a predicate on it too"
        self.emit(
            trial,
            what,
            self.at_constraint(each, f"{name}: {_rule_text(rule)}"),
            f"constraint-{kind}",
            "note",
        )
        if shown:
            self.unguarded(index, each, rule, payload, f"conditional/{kind}/{name}")
        return None

    def unguarded(
        self,
        index: int,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
        payload: bytes,
        what: str,
    ) -> None:
        """A valid vector of the `index`th AVP of the full message holding
        `payload`, which breaks `rule`, where the rule's conditions are made
        to fail and every rule holding there keeps the value. Where `rule`'s
        reading states more than it checks (`partial`), the value the
        conditions are made to fail with must be one the reader read too, a
        rule of the reading after `if` holding there (TS 32.299's
        Variable-Part-Type Number, up to 24 digits), or one whose definition
        names no form (`_UNFORMATTED`): beside another the payload may be
        of no form the text allows (an IMSI's digits beside END_USER_E164),
        and no vector is built."""
        trial = self.full()
        target, scope, run = list(self.each_leaf(trial))[index]
        top = run is trial.nodes
        asked = trial.asked if top else None
        if not all(
            any(self.make_fail(run, c, scope) for c in conjunction)
            for conjunction in rule.conditions
        ):
            return
        try:
            self.builder.settle(scope, run, asked)
        except _Unbuildable:
            return
        rules = self.builder.applicable(target, scope, run, asked)
        if rules is None or any(r is rule for r in rules):
            return
        reading = next(r for r in each.readings if any(x is rule for x in r.rules))
        if reading.partial and not any(
            _guarded(r) and any(r is x for x in reading.rules) for r in rules
        ):
            if not self.unformatted(run, scope, rule, asked):
                return
            rules = self.builder.applicable(target, scope, run, asked)
            if rules is None or any(r is rule for r in rules):
                return
        codec = _codec_of(rules)
        data_type = target.avp.data_type
        if not all(_holds(each, payload, data_type, codec) for each in rules):
            return
        target.payload = payload
        if self.builder.broken(scope, run, asked) or (
            not top and self.builder.broken(self.scope, trial.nodes, trial.asked)
        ):
            return
        self.generator.emit(trial, "maximal", what)

    def unformatted(
        self,
        run: list[_Avp],
        scope: _Scope,
        rule: dictionary.Rule,
        asked: Sequence[_Avp] | None,
    ) -> bool:
        """Give a sibling `rule`'s conditions name a value of `_UNFORMATTED`
        that fails them, where its own rules keep it and no predicate breaks;
        whether one was given."""
        before = {(n, k) for n, k, _ in self.builder.broken(scope, run, asked)}
        for condition in _terms(rule):
            if condition.root is not None or len(condition.path) != 1:
                continue
            for sibling in run:
                if sibling.avp.name != condition.avp or sibling.payload is None:
                    continue
                for name in _UNFORMATTED.get(sibling.avp.name, ()):
                    number = self.builder.values.number(sibling.avp, name)
                    if number is None or sibling.avp.data_type not in _FIXED:
                        continue
                    payload = _integer(sibling.avp.data_type, number)
                    if not self.keeps_rules(sibling, scope, payload):
                        continue
                    held = sibling.payload
                    sibling.payload = payload
                    now = {(n, k) for n, k, _ in self.builder.broken(scope, run, asked)}
                    if now <= before and not self.builder.alternatives(
                        run, rule.conditions, asked
                    ):
                        return True
                    sibling.payload = held
        return False

    def flag_vectors(self) -> None:
        """One vector per flag rule of a block with no scope with no
        conditions, on an AVP the full message holds: its M flag the other
        way, where its AVP table leaves the flag free."""
        done: set[tuple[str, str]] = set()
        message = self.full()
        nodes = [node for node, _ in self.each_node(message)] + [
            node for node, _, _ in self.each_grouped(message)
        ]
        for index, node in enumerate(nodes):
            for each in self.builder.held_own(node.avp.id, node.listed):
                for reading in each.readings:
                    for rule in reading.rules:
                        key = (each.section, node.avp.name)
                        if rule.kind != "flag" or rule.conditions or key in done:
                            continue
                        what = f"constraint-flag/{node.avp.name}/{each.section}"
                        if not _m_free(node):
                            self.skip(what, "M bit fixed by the AVP table")
                            continue
                        done.add(key)
                        trial = message.copy()
                        self.builder.top = trial.nodes
                        copies = [n for n, _ in self.each_node(trial)] + [
                            n for n, _, _ in self.each_grouped(trial)
                        ]
                        target = copies[index]
                        target.flags ^= _M
                        if not self.keeps_flag(trial, target):
                            self.skip(what, _FLAG_SET_BACK)
                            continue
                        self.emit(
                            trial,
                            what,
                            self.at_constraint(
                                each, f"{node.avp.name}: {_rule_text(rule)}"
                            ),
                            "constraint-flag",
                            "note",
                        )

    def value_twins(
        self,
        held: Sequence[dictionary.Constraint],
        each: dictionary.Constraint,
        rule: dictionary.Rule,
    ) -> list[str]:
        """The clauses of the other blocks of `held` holding `rule` word for
        word, which `breaking` breaks with it."""
        return [
            other.section
            for other in held
            if other is not each
            for reading in other.readings
            for twin in _value_rules(reading.rules)
            if twin == rule
        ]

    def unnamed_code(self, node: _Avp) -> list[Expected]:
        """The warning a Result-Code no document numbers draws beside the
        rule its value breaks: TS 29.338's codes, which clause 7.3.1 keeps
        out of Result-Code, are none of the base protocol's."""
        if node.avp.name != "Result-Code" or node.payload is None:
            return []
        value = int.from_bytes(node.payload, "big")
        if value in self.builder.values.vendor_codes.get(0, ()):
            return []
        return [Expected(rule="result-code", severity="warn")]

    def each_grouped(
        self, message: _Message
    ) -> Iterator[tuple[_Avp, _Scope, list[_Avp]]]:
        """Every grouped AVP of `message` with its scope and the run holding
        it, depth first."""

        def walk(
            nodes: list[_Avp], scope: _Scope, chain: tuple[str, ...]
        ) -> Iterator[tuple[_Avp, _Scope, list[_Avp]]]:
            for node in nodes:
                if node.avp.kind == "grouped" and not _opaque(node.avp):
                    inner = (*chain, node.avp.name)
                    self.chains[id(node)] = inner
                    yield node, scope, nodes
                    yield from walk(
                        node.children,
                        self.builder.scope_of(node.avp, inner, node.listed),
                        inner,
                    )

        yield from walk(message.nodes, self.scope, ())

    def inner(self, node: _Avp) -> _Scope:
        """A grouped AVP's scope where the last walk met it, the command's
        rules on its path among its members' (`_Builder.scope_of`)."""
        return self.builder.scope_of(
            node.avp, self.chains.get(id(node), ()), node.listed
        )

    def grouped_vectors(self) -> None:
        """One vector per members, unique and nested values rule the plugin
        checks: a grouped AVP's members, two grouped AVPs beside each other, or
        a member against its siblings, broken."""
        done: set[tuple[str, str, str, str]] = set()
        # A members total rule no instance could be broken in.
        unbroken: dict[tuple[str, str, str, str], str] = {}
        # A members rule no instance could be broken in, with why.
        missed: dict[tuple[str, str, str, str], tuple[str, str]] = {}
        message = self.full()
        for index, (node, scope, _run) in enumerate(self.each_grouped(message)):
            name = node.member.name if node.member else node.avp.name
            inner = self.inner(node)
            held = [
                *self.builder.held_own(node.avp.id, node.listed),
                *scope.rules.get(name, ()),
            ]
            for each in held:
                self.builder.block = each
                for reading in each.readings:
                    for rule in reading.rules:
                        key = (each.section, name, rule.kind, _rule_text(rule))
                        if rule.kind == "members-total" and key not in done:
                            what = self.what(rule.kind, name, each.section, rule)
                            if self.total_vector(index, each, rule, what):
                                done.add(key)
                                unbroken.pop(key, None)
                            else:
                                unbroken[key] = what
                            continue
                        if rule.kind != "members" or key in done:
                            continue
                        trial = message.copy()
                        self.builder.top = trial.nodes
                        target, outer, run = list(self.each_grouped(trial))[index]
                        # A rule under conditions, made to hold: on the
                        # siblings, or on a path from the AVP itself, which
                        # reads this instance alone, as `members_apply` does,
                        # so that the others of its run keep theirs (TS
                        # 29.212's Gx CCR holds two Packet-Filter-Information).
                        if rule.conditions and not (
                            all(
                                self.make_hold(
                                    [target]
                                    if c.root is None and c.path[0] == name
                                    else run,
                                    c,
                                    outer,
                                )
                                for c in rule.conditions[0]
                            )
                            and self.builder.members_apply(rule, target, run)
                        ):
                            missed.setdefault(
                                key,
                                (
                                    self.what(rule.kind, name, each.section, rule),
                                    "its conditions cannot be made to hold",
                                ),
                            )
                            continue
                        # Conditions on the siblings made to hold hold of
                        # the run's other instances of the AVP too: those
                        # mended to keep the rule, so that one breaks it (TS
                        # 29.212's Gx CCR, two Packet-Filter-Information
                        # beside a DELETION).
                        if self.builder.on_siblings(rule, target) and not all(
                            self.mend_instance(other, rule)
                            for other in run
                            if other is not target
                            and other.avp.name == target.avp.name
                            and self.builder.members_apply(rule, other, run)
                        ):
                            missed.setdefault(
                                key,
                                (
                                    self.what(rule.kind, name, each.section, rule),
                                    "breaking it breaks another rule too",
                                ),
                            )
                            continue
                        # Breaking the rule must keep the predicates of the
                        # run holding the AVP whose paths reach into it: TS
                        # 29.336's CIR requires its User-Identifier to hold
                        # an External-Identifier or MSISDN.
                        # And the AVP's other `members` rules: RFC 4005's ACR
                        # holds Vendor-Specific-Application-Id to an
                        # Acct-Application-Id, RFC 6733 section 6.11 to one of
                        # the two ids, which no member breaks together.
                        if (
                            self.break_members(target, inner, rule)
                            and not self.builder.broken(outer, run)
                            and all(
                                self.members_kept(target, kept)
                                for other in held
                                for kept_reading in other.readings
                                for kept in kept_reading.rules
                                if kept is not rule
                                and kept.kind in ("members", "members-total")
                                and self.builder.members_apply(kept, target, run)
                            )
                        ):
                            done.add(key)
                            self.emit(
                                trial,
                                self.what(rule.kind, name, each.section, rule),
                                self.at_constraint(each, f"{name}: {_rule_text(rule)}"),
                                "constraint-members",
                                "note",
                            )
                        else:
                            missed[key] = (
                                self.what(rule.kind, name, each.section, rule),
                                "breaking it breaks another rule too",
                            )
            for member, rules in inner.rules.items():
                for each in rules:
                    self.builder.block = each
                    for reading in each.readings:
                        for rule in reading.rules:
                            key = (
                                each.section,
                                member,
                                rule.kind,
                                _rule_text(rule),
                            )
                            if (
                                rule.kind not in ("unique", "values")
                                or _always(rule)
                                or key in done
                            ):
                                continue
                            trial = message.copy()
                            self.builder.top = trial.nodes
                            target, _, run = list(self.each_grouped(trial))[index]
                            if rule.kind == "unique":
                                broke = self.break_unique(target, run, member)
                            else:
                                broke = self.break_values(
                                    target.children, inner, member, rule
                                )
                            # Breaking a member's rule must keep the grouped
                            # AVP's own: a values rule made to fail by adding
                            # a member breaks a `members only` of TS 29.214's
                            # Media-Component-Description in
                            # Acceptable-Service-Info.
                            if broke and self.members_hold(target, held, run):
                                done.add(key)
                                self.emit(
                                    trial,
                                    self.what(rule.kind, member, each.section, rule),
                                    self.at_constraint(
                                        each, f"{member}: {_rule_text(rule)}"
                                    ),
                                    f"constraint-{rule.kind}",
                                    "note",
                                )

        for what in unbroken.values():
            self.skip(what, "no member can be added")
        for key, (what, why) in missed.items():
            if key not in done:
                self.skip(what, why)

    def total_vector(
        self,
        index: int,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
        what: str,
    ) -> bool:
        """A vector breaking a `members total` rule on the `index`th grouped
        AVP of the full message, its conditions made to hold, keeping every
        other rule: the AVP emptied where the rule wants a member and its
        body requires none, else a member its body admits added past the
        rule's bound. Whether one was emitted."""
        # The shapes breaking it alone first; then emptied beside the AVP's
        # other `members total` rules it breaks too.
        for empty, beside in ((True, False), (False, False), (True, True)):
            trial = self.full()
            target, outer, run = list(self.each_grouped(trial))[index]
            name = target.member.name if target.member else target.avp.name
            inner = self.inner(target)
            if rule.conditions and not (
                all(self.make_hold(run, c, outer) for c in rule.conditions[0])
                and self.builder.members_apply(rule, target, run)
            ):
                return False
            if not self.break_total(target, inner, rule, empty):
                continue
            if rule.conditions and not self.builder.members_apply(rule, target, run):
                # Emptying it, or adding to it, fails its conditions.
                continue
            others = [
                other
                for other in (
                    *self.builder.held_own(target.avp.id, target.listed),
                    *outer.rules.get(name, ()),
                )
            ]
            broken = [
                kept
                for other in others
                for reading in other.readings
                for kept in reading.rules
                if kept is not rule
                and kept.kind in ("members", "members-total")
                and self.builder.members_apply(kept, target, run)
                and not self.members_kept(target, kept)
            ]
            # Emptied, it may break the AVP's other `members total` rules
            # too, a note of each expected: RFC 8506's
            # Subscription-Id-Extension, one member at least and exactly one
            # (section 8.58; REVIEW-G S3).
            if self.builder.broken(outer, run) or any(
                kept.kind != "members-total" or not beside for kept in broken
            ):
                continue
            self.emit(
                trial,
                what,
                self.at_constraint(each, f"{name}: {_rule_text(rule)}"),
                "constraint-members-total",
                "note",
                [Expected(rule="constraint-members-total", severity="note")]
                * len(broken),
            )
            return True
        return False

    def break_total(
        self, node: _Avp, inner: _Scope, rule: dictionary.Rule, empty: bool
    ) -> bool:
        """Break a `members total` rule in grouped `node`: with `empty`, no
        member where it wants one and the body requires none; else members
        the body admits added past its bound. Whether the body's counts and
        predicates still hold."""
        assert rule.low is not None
        children = node.children
        if not self.members_kept(node, rule):
            return self.inner_holds(inner, children)
        if empty:
            if rule.low < 1 or any(m.min_occurs for m in inner.members):
                return False
            children.clear()
            return self.inner_holds(inner, children)
        if rule.high is None:
            return False
        while len(children) <= rule.high:
            added = None
            for member in inner.members:
                count = sum(1 for c in children if c.member == member)
                if (
                    member.kind != "avp"
                    or member.avp is None
                    or (member.max_occurs is not None and count >= member.max_occurs)
                ):
                    continue
                try:
                    added = self.builder.avp(
                        self.builder.avps[member.avp], inner, member, False, ()
                    )
                except _Unbuildable:
                    continue
                break
            if added is None and any(m.kind == "wildcard" for m in inner.members):
                try:
                    added = self.builder.filler(inner)
                except _Unbuildable:
                    added = None
            if added is None:
                return False
            children.append(added)
        return self.inner_holds(inner, children)

    def values_hold(self, message: _Message) -> bool:
        """Whether each AVP of `message` keeps its value rules, those after
        `if` where their conditions hold."""
        for node, scope, run in self.each_leaf(message):
            if node.payload is None:
                continue
            rules = self.builder.applicable(
                node, scope, run, message.asked if run is message.nodes else None
            )
            if rules is None:
                continue
            codec = _codec_of(rules)
            if not all(
                _holds(rule, node.payload, node.avp.data_type, codec) for rule in rules
            ):
                return False
        return True

    def all_members_hold(self, message: _Message) -> bool:
        """Whether each grouped AVP of `message` keeps the `members` rules on
        it, its own and its scope's."""
        for node, scope, run in self.each_grouped(message):
            name = node.member.name if node.member else node.avp.name
            held = [
                *self.builder.held_own(node.avp.id, node.listed),
                *scope.rules.get(name, ()),
            ]
            if not self.members_hold(node, held, run):
                return False
        return True

    def mend_on_siblings(self, message: _Message) -> None:
        """Mend each grouped AVP of `message` to keep the `members` rules on
        it under conditions on its siblings (`_Builder.on_siblings`) that
        hold of its run now, as the builder holds them: a negative's
        conditions made to hold may have made them hold (TS 29.212's Gx CCR
        whose QoS-Information a DELETION wants, its Packet-Filter-Information
        then its identifier alone, clause 5.3.56). What it cannot mend is
        left for the checks after it."""
        for node, scope, run in list(self.each_grouped(message)):
            name = node.member.name if node.member else node.avp.name
            for each in (
                *self.builder.held_own(node.avp.id, node.listed),
                *scope.rules.get(name, ()),
            ):
                for reading in each.readings:
                    for rule in reading.rules:
                        if (
                            rule.kind in ("members", "members-total")
                            and self.builder.on_siblings(rule, node)
                            and self.builder.members_apply(rule, node, run)
                            and not self.members_kept(node, rule)
                        ):
                            self.mend_instance(node, rule)

    def mend_instance(self, node: _Avp, rule: dictionary.Rule) -> bool:
        """Mend grouped `node` to keep a `members` rule, as the builder holds
        one (`hold_members`), its body's counts and predicates kept.
        Whether it could."""
        inner = self.inner(node)
        try:
            self.builder.hold_members(inner, node.children, [rule], ())
        except _Unbuildable:
            return False
        return self.members_kept(node, rule) and self.inner_holds(inner, node.children)

    def members_hold(
        self,
        node: _Avp,
        held: Sequence[dictionary.Constraint],
        run: Sequence[_Avp] | None = None,
    ) -> bool:
        """Whether grouped `node`'s members keep the `members` rules of
        `held`, the constraints on the node itself, those under conditions
        where they hold of `run`, the node's siblings."""
        return all(
            self.members_kept(node, rule)
            for each in held
            for reading in each.readings
            for rule in reading.rules
            if rule.kind in ("members", "members-total")
            and self.builder.members_apply(rule, node, run)
        )

    def members_kept(self, node: _Avp, rule: dictionary.Rule) -> bool:
        """Whether grouped `node`'s members keep a `members` or `members
        total` rule, whatever its conditions."""
        if rule.kind == "members-total":
            assert rule.low is not None
            count = len(node.children)
            return count >= rule.low and (rule.high is None or count <= rule.high)
        names = {c.member.name for c in node.children if c.member}
        count = sum(
            1 for c in node.children if c.member and c.member.name in rule.members
        )
        if rule.relation is ast.BitsRelation.ONLY:
            return names <= set(rule.members)
        if rule.relation is ast.BitsRelation.AT_MOST_ONE:
            return count <= 1
        if rule.relation is ast.BitsRelation.EXACTLY_ONE:
            return count == 1
        return count > 0

    def inner_holds(self, scope: _Scope, children: Sequence[_Avp]) -> bool:
        """Whether `children` keep their body's counts and predicates."""
        for member in scope.members:
            if member.avp is None:
                continue
            count = sum(
                1 for n in children if n.member and n.member.name == member.name
            )
            if count < member.min_occurs or (
                member.max_occurs is not None and count > member.max_occurs
            ):
                return False
        return not self.builder.broken(scope, children)

    def break_members(self, node: _Avp, inner: _Scope, rule: dictionary.Rule) -> bool:
        """Break a members rule in grouped `node`, and nothing else: its
        conditions made to hold may have broken it already."""
        children = node.children
        if not self.members_kept(node, rule):
            if self.inner_holds(inner, children):
                return True
            if rule.relation is not ast.BitsRelation.ONLY:
                return False
            # Broken already, but beside members the rule's conditions made
            # hold leave a sibling's predicate broken: the named members and
            # one other alone, each tried (TS 29.212's Flow-Information with
            # no Flow-Direction, clause 5.3.53, holding a
            # Packet-Filter-Usage, where a Flow-Description would want the
            # direction; REVIEW-G S3).
            named = [c for c in children if c.member and c.member.name in rule.members]
            for other in [c for c in children if c not in named]:
                kept = [c for c in children if c in named or c is other]
                if self.inner_holds(inner, kept):
                    children[:] = kept
                    return True
            return False
        if rule.relation in (
            ast.BitsRelation.AT_MOST_ONE,
            ast.BitsRelation.EXACTLY_ONE,
        ) and self.add_named(children, inner, rule):
            return self.inner_holds(inner, children)
        if rule.relation is ast.BitsRelation.AT_MOST_ONE:
            return False
        if rule.relation in (
            ast.BitsRelation.AT_LEAST_ONE,
            ast.BitsRelation.EXACTLY_ONE,
        ):
            children[:] = [
                c for c in children if not (c.member and c.member.name in rule.members)
            ]
        else:
            listed = {c.member.name for c in children if c.member}
            for member in inner.members:
                if (
                    member.kind != "avp"
                    or member.avp is None
                    or member.name in rule.members
                    or member.name in listed
                ):
                    continue
                try:
                    children.append(
                        self.builder.avp(
                            self.builder.avps[member.avp], inner, member, False, ()
                        )
                    )
                except _Unbuildable:
                    continue
                break
            else:
                return False
        return self.inner_holds(inner, children)

    def add_named(
        self, children: list[_Avp], inner: _Scope, rule: dictionary.Rule
    ) -> bool:
        """Add to `children` an instance of a member a counting `members`
        rule names, beside the one it holds, keeping the body's occurrences:
        one more in all than the rule allows."""
        held = [c for c in children if c.member and c.member.name in rule.members]
        for member in inner.members:
            if member.name not in rule.members or member.avp is None:
                continue
            count = sum(
                1 for c in children if c.member and c.member.name == member.name
            )
            if member.max_occurs is not None and count >= member.max_occurs:
                continue
            try:
                children.append(
                    self.builder.avp(
                        self.builder.avps[member.avp], inner, member, False, ()
                    )
                )
            except _Unbuildable:
                continue
            return bool(held) or self.add_named(children, inner, rule)
        return False

    def break_unique(self, node: _Avp, run: list[_Avp], member: str) -> bool:
        """Give the member `member` of `node` the value another grouped AVP of
        its reading beside it holds."""
        mine = next((c for c in node.children if _named(c, member)), None)
        for other in run:
            if other is node or other.avp.id != node.avp.id:
                continue
            theirs = next((c for c in other.children if _named(c, member)), None)
            if mine is None or theirs is None or theirs.payload is None:
                return False
            if mine.payload == theirs.payload:
                return False
            mine.payload = theirs.payload
            return True
        return False

    def break_values(
        self, children: list[_Avp], inner: _Scope, member: str, rule: dictionary.Rule
    ) -> bool:
        """Make a values rule's condition hold among `children`, a run of
        `inner`'s members, and its AVP `member` hold another value, and break
        nothing else."""
        if not all(
            self.builder.values.number(self.builder.avps[m.avp], c.value) is not None
            for c in _terms(rule)
            for m in inner.members
            if m.name == c.avp
            and m.avp is not None
            and c.value is not None
            and not isinstance(c.value, dictionary.Reference)
        ):
            return False
        if not all(self.make_hold(children, c, inner) for c in rule.conditions[0]):
            return False
        subject = self.sibling(children, member, inner)
        literal = isinstance(rule.values[0], dictionary.OctetLiteral)
        if subject is None or subject.avp.data_type not in (
            constraints.OCTET_TYPES if literal else _FIXED
        ):
            return False
        if any(n.avp.name == member and n is not subject for n in children):
            # One instance to break, so that the checker reports one: another
            # keeping its valid value would break the rule too once its
            # condition holds (TS 29.214's AAR, its two Specific-Actions
            # beside an UPDATE_REQUEST, clause 5.3.13).
            held = next((m for m in inner.members if m.name == member), None)
            if held is None or held.min_occurs > 1:
                return False
            children[:] = [n for n in children if n.avp.name != member or n is subject]
        candidates = [
            v.value
            for v in subject.avp.values
            if v.kind == "value" and v.value is not None
        ]
        if subject.avp.name == "Result-Code":
            # Another code a document numbers, so that the plugin warns of
            # no unnamed one beside (TS 29.128's TDA, its Result-Code
            # DIAMETER_SUCCESS beside the Acknowledged Delivery bit).
            candidates += sorted(self.builder.values.vendor_codes.get(0, ()))
        # Each forbidden value in turn, the first breaking nothing else: TS
        # 29.328's SNR, its Data-Reference beside an MSISDN no
        # RepositoryData, whose Service-Indication the message leaves out
        # (table 7.6.1), but IMSUserState.
        # An optional AVP the value then keeps out is left out, one the rule
        # names apart: an SNR's Identity-Set beside no IMSPublicIdentity.
        named = {c.path[0] for c in _terms(rule) if c.root is None} | {member}
        optional = {m.name for m in inner.members if m.min_occurs == 0} - named
        held = list(children)
        payload_held = subject.payload
        first = rule.values[0]
        payloads = (
            list(_other_octets(first, subject.avp))
            if isinstance(first, dictionary.OctetLiteral)
            else [
                _integer(subject.avp.data_type, value)
                for value in candidates or [0, 1, 2]
            ]
        )
        for payload in payloads:
            if _items_hold(rule.values, subject.avp, payload, self.builder.values):
                continue
            if not self.keeps_rules(subject, inner, payload):
                continue
            children[:] = held
            subject.payload = payload
            for _ in range(len(children)):
                dropped = {
                    n
                    for n, k, _ in self.builder.broken(inner, children)
                    if n in optional and k in ("absent-if", "excludes", "requires")
                }
                if not dropped:
                    break
                children[:] = [c for c in children if c.avp.name not in dropped]
            broken = self.builder.broken(inner, children)
            if [(n, k) for n, k, _ in broken] == [(member, "values")] and (
                self.inner_holds(_Scope(inner.members, {}, inner.name), children)
            ):
                return True
        children[:] = held
        subject.payload = payload_held
        return False

    def breaking(
        self,
        node: _Avp,
        scope: _Scope,
        rule: dictionary.Rule,
        applicable: Sequence[dictionary.Rule] | None = None,
    ) -> bytes | None:
        """A payload breaking `rule` and no other value rule of the AVP, or
        of `applicable`, those holding where it is
        (`_Builder.applicable`)."""
        good = node.payload or b""
        data_type = node.avp.data_type
        rules = (
            list(applicable)
            if applicable is not None
            else _value_rules(
                self.builder.rules_for(
                    node.avp, scope, node.member.name if node.member else node.avp.name
                )
            )
        )
        codec = _codec_of(rules)
        candidates: list[bytes] = []
        if rule.kind == "length":
            counts = [
                n
                for n in ((rule.high or 0) + 1, (rule.low or 0) - 1)
                if n >= 0 and (rule.high is not None or n < (rule.low or 0))
            ]
            for count in counts:
                if rule.unit is ast.LengthUnit.DIGITS and codec is not None:
                    candidates.append(_digits(codec, count))
                elif rule.unit is ast.LengthUnit.CHARACTERS:
                    candidates.append((good * (count + 1))[:count] or b"")
                else:
                    candidates.append((good + b"\x01" * count)[:count])
            if rule.unit is ast.LengthUnit.CHARACTERS:
                # Octets no UTF-8 text holds, of the good value's length
                # and more, where a count of characters keeps an octet bound
                # (RFC 5580 section 4.1's Operator-Name).
                candidates.append(good + b"\xff")
        elif rule.kind == "range":
            bounds = constraints.integer_bounds(data_type)
            if bounds is not None:
                for value in ((rule.high or 0) + 1, (rule.low or 0) - 1):
                    if bounds[0] <= value <= bounds[1] and (
                        (rule.high is not None and value > rule.high)
                        or (rule.low is not None and value < rule.low)
                    ):
                        candidates.append(_integer(data_type, value))
        elif rule.kind == "bits" and (
            data_type in _FIXED or data_type is ast.DataType.OCTET_STRING
        ):
            held = constraints.bits_value(data_type, good) or 0
            named = sorted(self.builder.values.bits.get(_identity(node.avp), ()))
            match rule.relation:
                case ast.BitsRelation.AT_MOST_ONE:
                    values = [sum(1 << each for each in rule.bits)]
                case ast.BitsRelation.SET:
                    values = [held & ~(1 << each) for each in rule.bits]
                case ast.BitsRelation.CLEAR:
                    values = [held | 1 << each for each in rule.bits]
                case ast.BitsRelation.ONLY:
                    values = [
                        held | 1 << each
                        for each in [*named, *range(64)]
                        if each not in rule.bits
                    ][:8]
                case _:
                    values = [0]
            # Bits are the payload's octets read unsigned, whatever its type.
            for value in values:
                if data_type is ast.DataType.OCTET_STRING:
                    if good and value < 1 << 8 * len(good):
                        candidates.append(value.to_bytes(len(good), "big"))
                elif 0 <= value < 1 << 8 * _FIXED[data_type]:
                    candidates.append(value.to_bytes(_FIXED[data_type], "big"))
        elif rule.kind == "exclude":
            # The first excluded item's octets, or number.
            candidates += _item_payloads(rule.values, node.avp, self.builder.values)
        elif _always(rule):
            first = rule.values[0]
            if isinstance(first, dictionary.OctetLiteral):
                candidates += list(_other_octets(first, node.avp))
            elif data_type in _FIXED:
                bounds = constraints.integer_bounds(data_type) or (0, 2**32 - 1)
                candidates += [
                    _integer(data_type, number)
                    for number in (0, 1, 2, 3, bounds[1])
                    if bounds[0] <= number <= bounds[1]
                ]
        elif rule.kind == "encoding" and (entry := _element_of(rule)) is not None:
            candidates += elements.breaking(entry, good, data_type)
        elif (
            rule.kind == "encoding"
            and (broken := _BROKEN_CODEC.get(rule.codec) if rule.codec else None)
            and good
        ):
            candidates.append(broken(good))
        if rule.kind in ("exclude", "values") and good:
            # Each shorter one laid over the good payload's first octets, last:
            # a literal begins a payload laid out otherwise too (an EAP
            # packet's Code, RFC 4072's `starts hex "01"`), which its octets
            # alone are not; then over each other payload an element held on
            # the AVP gives, where the good one's layout is the literal's
            # no more (an EAP Success's Length, 4, RFC 3748 section 4.2).
            bases = [
                good,
                *(
                    other
                    for each in rules
                    if each.kind == "encoding"
                    and (entry := _element_of(each)) is not None
                    for other in entry.others
                ),
            ]
            candidates += [
                each + base[len(each) :]
                for base in bases
                for each in list(candidates)
                if 0 < len(each) < len(base)
            ]
        # A rule word for word another block's is broken with it
        # (`value_twins`).
        for payload in candidates:
            if _holds(rule, payload, data_type, codec):
                continue
            others = [r for r in rules if r is not rule and r != rule]
            if not all(_holds(r, payload, data_type, codec) for r in others):
                continue
            if data_type is ast.DataType.ENUMERATED:
                value = constraints.integer_value(data_type, payload)
                if not any(
                    v.kind == "value" and v.value == value for v in node.avp.values
                ):
                    continue
            named = self.builder.values.named.get(_identity(node.avp))
            if (
                named is not None
                and constraints.integer_value(data_type, payload) not in named
            ):
                continue
            if data_type is ast.DataType.UTF8_STRING:
                try:
                    payload.decode("utf-8")
                except UnicodeDecodeError:
                    continue
            if data_type is ast.DataType.DIAMETER_IDENTITY and not _host(payload):
                continue
            if data_type in _FIXED and len(payload) != _FIXED[data_type]:
                continue
            if data_type is ast.DataType.ADDRESS and not _address(payload):
                continue
            if _identity(node.avp) in self.builder.values.bits:
                value = constraints.bits_value(data_type, payload) or 0
                named = self.builder.values.bits[_identity(node.avp)]
                if any(value >> b & 1 and b not in named for b in range(64)):
                    continue
            return payload
        return None

    def predicate_vectors(self) -> None:
        """One vector per predicate the plugin checks, of the command's own
        scope and of each grouped AVP's the full message holds: the subject
        placed, or not, against its conditions. One no vector breaks is
        listed in `skipped`, with why."""
        done: set[tuple[str, str, str, str]] = set()
        for name, each, rule in self.builder.predicates(self.scope):
            if _reads_request(rule):
                continue  # `request_vectors`
            what = self.what(rule.kind, name, each.section, rule)
            sample = None
            if self.elsewhere(each) and (sample := self.sample(each, rule)) is None:
                continue
            message = self.full()
            before = self.built_count()
            why = self.predicate_vector(
                message, message.nodes, self.scope, name, each, rule
            )
            if sample is not None:
                self.sampled(sample, what, why, self.built_count() > before)
            elif why is not None:
                self.skip(what, why)
        full = self.full()
        # Of a grouped AVP's, why the last occurrence tried could not.
        missed: dict[tuple[str, str, str, str], tuple[str, str]] = {}
        for index, (node, _scope, _run) in enumerate(self.each_grouped(full)):
            inner = self.inner(node)
            for name, each, rule in self.builder.predicates(inner):
                key = (each.section, name, rule.kind, _rule_text(rule))
                # A grouped AVP's values rules are `grouped_vectors`'.
                if key in done or rule.kind == "values" or _reads_request(rule):
                    continue
                message = full.copy()
                target, _, _ = list(self.each_grouped(message))[index]
                why = self.predicate_vector(
                    message, target.children, inner, name, each, rule
                )
                if why is None:
                    done.add(key)
                else:
                    missed[key] = (self.what(rule.kind, name, each.section, rule), why)
        for key, (what, why) in missed.items():
            if key not in done:
                self.skip(what, why)

    def predicate_vector(
        self,
        message: _Message,
        nodes: list[_Avp],
        scope: _Scope,
        name: str,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
    ) -> str | None:
        """Break `rule` on `name` in `nodes`, the run of `message` `scope`
        reads, and nothing else, and emit the vector; why not where it
        cannot."""
        self.builder.top = message.nodes
        self.builder.block = each
        self.builder.header_fixed = False
        self.unselected = False
        why = self.predicate_broken(message, nodes, scope, name, each, rule)
        if why == "its conditions cannot be made to hold" and self.unselected:
            return "the selected instance cannot be built"
        if (
            why is not None
            and self.builder.header_fixed
            and why
            in (
                "its conditions cannot be made to hold",
                "its conditions cannot be made to fail",
            )
        ):
            return _FIXED_BY_HEADER
        return why

    def predicate_broken(
        self,
        message: _Message,
        nodes: list[_Avp],
        scope: _Scope,
        name: str,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
    ) -> str | None:
        """`predicate_vector`'s work: why the rule could not be broken, or
        None once its vector is emitted."""
        top = nodes is message.nodes
        twins = 0
        if rule.kind == "absent":
            # Within a grouped AVP too: TS 32.299's Quota-Holding-Time in a
            # CCR's Multiple-Services-Credit-Control (REVIEW-G S3).
            if not self.add_absent(message, name, each, nodes, scope):
                return "the AVP it keeps out cannot be added breaking nothing else"
        elif rule.kind == "occurs":
            why = self.miscount(message, nodes, scope, name, each, rule)
            if why is not None:
                return why
        elif rule.kind == "values":
            if not self.break_values(nodes, scope, name, rule):
                return "no value it forbids keeps the message's other rules"
            if not top and self.builder.broken(
                self.scope, message.nodes, message.asked
            ):
                return "breaking it breaks a predicate on a path into it"
        elif rule.kind == "flag":
            subject = self.sibling(nodes, name, scope)
            if subject is None:
                return "the corpus cannot complete the AVP"
            if rule.conditions and not all(
                self.make_hold(nodes, c, scope) for c in rule.conditions[0]
            ):
                return "its conditions cannot be made to hold"
            # Its own M flag the other way, where its table leaves it free.
            if not _m_free(subject) or not _set_flag(subject, rule):
                return "M bit fixed by the AVP table"
            subject.flags ^= _M
            if not self.keeps_flag(message, subject):
                return _FLAG_SET_BACK
            broken = self.builder.broken_rules(
                scope, nodes, message.asked if top else None
            )
            if [(n, k) for n, k, _, _ in broken] != [(name, "flag")]:
                return "breaking it breaks another predicate too"
        else:
            member = next((m for m in scope.members if m.name == name), None)
            # A `present-if` is broken by the AVP's absence, which needs no
            # member to leave out (RFC 6733 section 7.1.5's Failed-AVP in an
            # answer leaving it to its `* [ AVP ]`).
            # One the body admits only through its `* [ AVP ]` is built from
            # the reading the plugin holds it to: RFC 8582's OC-Maximum-Rate
            # within RFC 7683's OC-OLR, excluding an OC-Reduction-Percentage
            # (section 6.5).
            identifier = self.builder.admitted(scope, member, each)
            if (
                member is None
                and rule.kind not in ("present-if", "present")
                and identifier is None
            ):
                return "the body admits the AVP only through * [ AVP ]"
            subject = [n for n in nodes if n.avp.name == name]
            if len(subject) > 1 and member is not None and member.min_occurs <= 1:
                # One instance to break, so that the checker reports one.
                nodes[:] = [n for n in nodes if n.avp.name != name or n is subject[0]]
                subject = subject[:1]
            # An instance of the valid message, to keep the rule beside the
            # one made to break it.
            good = subject[0].copy() if subject else None
            if rule.kind in _RELATIONS and (
                not self.builder.legacy(
                    nodes, name, rule, message.asked if top else None
                )
                or rule.conditions
            ):
                # Its conditions made to hold, the AVP a value crossing its
                # target's: another than it echoes, the same it must differ
                # from, one above, one below.
                assert rule.reference is not None
                if not subject and (placed := self.sibling(nodes, name, scope)):
                    subject = [placed]
                if not subject:
                    return "the corpus cannot complete the AVP"
                if rule.conditions and not all(
                    self.make_hold(nodes, c, scope) for c in rule.conditions[0]
                ):
                    return "its conditions cannot be made to hold"
                self.place_target(nodes, scope, rule.reference)
                targets = self.builder.targets(
                    nodes, rule, message.asked if top else None
                )
                if not targets:
                    return "the value it is compared with is not there"
                target = subject[0]
                candidates = _relating(rule.kind, target.avp, targets[0], True)
                if not candidates:
                    return "no crossing value"
                payload = next(
                    (
                        each
                        for each in candidates
                        if self.keeps_rules(target, scope, each)
                    ),
                    None,
                )
                if payload is None:
                    return "the subject's value is fixed by another rule"
                target.payload = payload
                if not self.builder.breaks(
                    nodes, name, rule, message.asked if top else None, True
                ):
                    # The value crossing its target fails its conditions.
                    return _GUARD_LOST
            elif rule.kind in ("absent-if", "excludes", "present-if", "present"):
                if rule.conditions and not all(
                    self.make_hold(nodes, c, scope) for c in rule.conditions[0]
                ):
                    return "its conditions cannot be made to hold"
                if rule.kind in ("present-if", "present"):
                    if member is not None and member.min_occurs:
                        return "the AVP is required, so never absent"
                    nodes[:] = [n for n in nodes if n.avp.name != name]
                elif not any(n.avp.name == name for n in nodes):
                    # Making a condition on a path into the subject hold
                    # placed it (TS 29.272's AMBR, excluded with both its
                    # bandwidths 0).
                    if identifier is None:
                        return "the corpus cannot complete the AVP"
                    try:
                        nodes.append(
                            self.builder.avp(
                                self.builder.avps[identifier], scope, member, False, ()
                            )
                        )
                    except _Unbuildable:
                        return "the corpus cannot complete the AVP"
                # A present-if's conditions keep other AVPs out too: RFC
                # 6733's Failed-AVP present-if an error's Result-Code, beside
                # TS 29.328's UDA's User-Data, a success's alone.
                self.drop_kept_out(nodes, scope, name, rule, message if top else None)
            else:  # requires
                if not subject:
                    if identifier is None:
                        return "the corpus cannot complete the AVP"
                    try:
                        nodes.append(
                            self.builder.avp(
                                self.builder.avps[identifier], scope, member, False, ()
                            )
                        )
                    except _Unbuildable:
                        return "the corpus cannot complete the AVP"
                if top:
                    self.keep_beside(message, name, rule)
                if not all(
                    any(self.make_fail(nodes, c, scope) for c in conjunction)
                    for conjunction in rule.conditions
                ):
                    return "its conditions cannot be made to fail"
                self.drop_kept_out(nodes, scope, name, rule, message if top else None)
            # The rules reading the request too, which the plugin holds the
            # answer to where the capture has it.
            if top and not message.error_bit and self.protocol_error(nodes):
                # RFC 6733 section 7.1.3: such an answer sets the E bit and
                # is the <answer-message>, which no negative is built of.
                return "its conditions make a protocol error, sent with the E bit"
            if top:
                self.mend_others(message, name, rule)
                if any(self.unnamed_code(n) for n in nodes):
                    return _UNNAMED_CODE
            self.mend_on_siblings(message)
            broken = self.builder.broken_rules(
                scope, nodes, message.asked if top else None
            )
            # Another block's rule word for word, which no message breaks
            # apart, is expected beside it: RFC 8581's SourceID within OC-OLR,
            # present-if a PEER_REPORT in sections 6.2.4 and 7.2.
            same = [r for n, k, _, r in broken if (n, k) == (name, rule.kind)]
            twins = max(sum(1 for r in same if r == rule) - 1, 0)
            if [(n, k) for n, k, _, _ in broken] != [(name, rule.kind)] * (1 + twins):
                return "breaking it breaks another predicate too"
            if not self.counts_hold(nodes, scope):
                return "breaking it breaks the body's occurrences"
            if not top and (
                self.builder.broken(self.scope, message.nodes, message.asked)
                or not self.counts_hold(message.nodes)
            ):
                return "breaking it breaks a rule on a path into its grouped AVP"
            if any(
                self.builder.broken(self.inner(node), node.children)
                for node, _, _ in self.each_grouped(message)
                if node.children is not nodes
            ):
                return "making its conditions hold breaks a grouped AVP's own rule"
            if (
                good is not None
                and rule.kind not in ("present-if", "present")
                and _binds(rule, name)
                and member is not None
                and (member.max_occurs is None or member.max_occurs > 1)
            ):
                self.beside(message, nodes, scope, name, rule, good, top)
                # The instance beside it mended too, its run unbroken but
                # for the rule: TS 29.212's Gx CCR, a DELETION's
                # Packet-Filter-Information beside one with no identifier.
                self.mend_on_siblings(message)
                broken = self.builder.broken_rules(
                    scope, nodes, message.asked if top else None
                )
                if [(n, k) for n, k, _, _ in broken] != [(name, rule.kind)] * (
                    1 + twins
                ):
                    return "breaking it breaks another predicate too"
        if not self.all_members_hold(message):
            # Adding the subject broke a `members` rule on the grouped AVP
            # holding it: TS 32.299's Multiple-Services-Credit-Control within
            # Offline-Charging, given a Reporting-Reason.
            return "placing the AVP breaks a members rule on the AVP holding it"
        self.emit(
            message,
            self.what(rule.kind, name, each.section, rule),
            self.at_constraint(each, f"{name}: {_rule_text(rule)}"),
            f"constraint-{rule.kind}",
            "note",
            [Expected(rule=f"constraint-{rule.kind}", severity="note")] * twins,
        )
        return None

    def mend_others(self, message: _Message, name: str, rule: dictionary.Rule) -> None:
        """Keep, in `message` and its request, the command's other
        predicates that breaking `rule` on `name` breaks beside it: drop an
        optional AVP an `absent-if`, `excludes` or `requires` then refuses,
        place one a `present-if` asks for, or else make fail a condition of
        the other rule's that `rule` does not share, where `rule` stays
        broken and nothing new breaks. TS 29.228's LIA, its LIA-Flags' PSI
        Direct Routing bit without a Server-Name, a success's (clause
        6.1.4.1); its MAA, SIP-Number-Auth-Items 2 without the items, where
        1 asks for one (table 6.3.4); its SAA, a Charging-Information
        without the User-Data a success not already holding it asks for."""
        shared = _terms(rule)
        named = {c.path[0] for c in shared if c.root is None}
        optional = {m.name for m in self.scope.members if m.min_occurs == 0}
        optional -= named | {name}

        def found() -> list[tuple[str, str, dictionary.Rule]]:
            return [
                (n, k, r)
                for n, k, _, r in self.builder.broken_rules(
                    self.scope, message.nodes, message.asked
                )
                if r != rule
            ]

        def mine() -> bool:
            return any(
                (n, k) == (name, rule.kind) and r == rule
                for n, k, _, r in self.builder.broken_rules(
                    self.scope, message.nodes, message.asked
                )
            )

        for _ in range(len(self.scope.members)):
            others = found()
            if not others:
                return
            mended = False
            for other, kind, broken in others:
                if other in optional and kind in ("absent-if", "excludes", "requires"):
                    message.nodes[:] = [n for n in message.nodes if n.avp.name != other]
                    mended = True
                    break
                if (
                    other in optional
                    and kind == "present-if"
                    and self.sibling(message.nodes, other) is not None
                ):
                    mended = True
                    break
                if kind not in ("present-if", "absent-if", "excludes", "values"):
                    continue
                before = {(n, k) for n, k, _ in others}
                for condition in (c for each in broken.conditions for c in each):
                    if condition in shared or (
                        # Another result code than one named may be no code
                        # the application's tables give, which the checker
                        # warns of: S6b's DEA (TS 29.273 clause 9.1.2.1.3).
                        not condition.negated
                        and (condition.value is not None or condition.values)
                        and condition.path[-1] in _RESULT_CODES
                    ):
                        continue
                    saved = message.copy()
                    run = self.run_of(message, condition)
                    if (
                        run is not None
                        and self.make_fail(run[0], condition, run[1])
                        and mine()
                        and {(n, k) for n, k, _ in found()} < before
                    ):
                        mended = True
                        break
                    message.nodes[:] = saved.nodes
                    message.request = saved.request
                if mended:
                    break
            if not mended:
                return

    def miscount(
        self,
        message: _Message,
        nodes: list[_Avp],
        scope: _Scope,
        name: str,
        each: dictionary.Constraint,
        rule: dictionary.Rule,
    ) -> str | None:
        """Break an `occurs` rule on `name` in `nodes`, the run of `message`
        `scope` reads: its conditions made to hold, one instance more than
        it allows, or none where it wants one; why not where that breaks
        something else too."""
        top = nodes is message.nodes
        member = next((m for m in scope.members if m.name == name), None)
        # A condition on a value of the AVP counted is met by an instance of
        # its own, each such condition another: TS 29.209's RAR, its
        # INDICATION_OF_LOSS_OF_BEARER beside INDICATION_OF_RECOVERY_OF_BEARER
        # in a Specific-Action each (clause 6.3.3).
        claimed: list[_Avp] = []
        for condition in rule.conditions[0] if rule.conditions else ():
            if not (
                condition.root is None
                and condition.path == (name,)
                and not condition.negated
                and (condition.value is not None or condition.values)
            ):
                if not self.make_hold(nodes, condition, scope):
                    return "its conditions cannot be made to hold"
                continue
            free = [
                n
                for n in nodes
                if n.avp.name == name and not any(n is m for m in claimed)
            ]
            if free:
                target = free[0]
            else:
                identifier = self.builder.admitted(scope, member, each)
                if identifier is None:
                    return "the corpus cannot complete the AVP"
                try:
                    target = self.builder.avp(
                        self.builder.avps[identifier], scope, member, False, ()
                    )
                except _Unbuildable:
                    return "the corpus cannot complete the AVP"
                nodes.append(target)
            if not self.make_hold([target], condition, scope):
                return "its conditions cannot be made to hold"
            claimed.append(target)
        held = [n for n in nodes if n.avp.name == name]
        assert rule.low is not None
        if rule.high is not None and (
            member is None or member.max_occurs is None or member.max_occurs > rule.high
        ):
            identifier = self.builder.admitted(scope, member, each)
            if identifier is None:
                return "the corpus cannot complete the AVP"
            try:
                for _ in range(rule.high + 1 - len(held)):
                    nodes.append(
                        self.builder.avp(
                            self.builder.avps[identifier], scope, member, False, ()
                        )
                    )
            except _Unbuildable:
                return "the corpus cannot complete the AVP"
        elif rule.low > 0 and (member is None or not member.min_occurs):
            nodes[:] = [n for n in nodes if n.avp.name != name]
        else:
            return "the body's occurrences leave no count it forbids"
        self.drop_excluded(nodes, scope, name, message.asked if top else None)
        broken = self.builder.broken(scope, nodes, message.asked if top else None)
        if [(n, k) for n, k, _ in broken] != [(name, rule.kind)]:
            return "breaking it breaks another predicate too"
        if not self.counts_hold(nodes, scope):
            return "breaking it breaks the body's occurrences"
        if not top and (
            self.builder.broken(self.scope, message.nodes, message.asked)
            or not self.counts_hold(message.nodes)
        ):
            return "breaking it breaks a rule on a path into its grouped AVP"
        if any(
            self.builder.broken(self.inner(node), node.children)
            for node, _, _ in self.each_grouped(message)
            if node.children is not nodes
        ):
            return "making its conditions hold breaks a grouped AVP's own rule"
        return None

    def drop_excluded(
        self,
        nodes: list[_Avp],
        scope: _Scope,
        name: str,
        request: Sequence[_Avp] | None,
    ) -> None:
        """Drop from `nodes` each optional AVP but `name` that an `excludes`
        of `name` names, where the instances an `occurs` negative added
        break it beside one the valid message held: RFC 8582's
        OC-Maximum-Rate excludes the OC-Reduction-Percentage a maximal
        OC-OLR holds without it (section 6.5)."""
        optional = {m.name for m in scope.members if m.min_occurs == 0} - {name}
        for other, kind, _, rule in self.builder.broken_rules(scope, nodes, request):
            if other != name or kind != "excludes":
                continue
            named = {
                c.path[0]
                for c in _terms(rule)
                if c.root is None and not c.negated and c.path[0] in optional
            }
            nodes[:] = [n for n in nodes if n.avp.name not in named]

    def shed(self, nodes: list[_Avp], scope: _Scope, name: str) -> None:
        """Drop from `nodes`, a grouped AVP's members, each optional one but
        `name` whose own `requires`, `excludes` or `absent-if` now breaks,
        so that a value broken in `name` breaks its rule alone."""
        optional = {m.name for m in scope.members if m.min_occurs == 0} - {name}
        for _ in range(len(nodes)):
            others = {
                other
                for other, kind, _ in self.builder.broken(scope, nodes)
                if other in optional and kind in ("requires", "excludes", "absent-if")
            }
            if not others:
                return
            nodes[:] = [n for n in nodes if n.avp.name not in others]

    def drop_kept_out(
        self,
        nodes: list[_Avp],
        scope: _Scope,
        name: str,
        rule: dictionary.Rule,
        message: _Message | None,
    ) -> None:
        """Drop from `nodes` each optional AVP but `name` an `absent-if` or
        `excludes` keeps out once the conditions made to hold for `rule` on
        `name` hold, so that the negative breaks that one alone: RFC 5778's
        Diameter-EAP-Answer keeps six AVPs out of a DIAMETER_MULTI_ROUND_AUTH
        answer (section 5.1.2), each broken beside none of the others. An
        AVP the conditions name stays."""
        optional = {m.name for m in scope.members if m.min_occurs == 0} - {
            c.path[0] for c in _terms(rule) if c.root is None
        }
        request = None if message is None else message.asked
        for _ in range(len(nodes)):
            others = {
                other
                for other, kind, _ in self.builder.broken(scope, nodes, request)
                if other != name
                and other in optional
                and kind in ("absent-if", "excludes")
            }
            if not others:
                return
            nodes[:] = [n for n in nodes if n.avp.name not in others]

    def protocol_error(self, nodes: Sequence[_Avp]) -> bool:
        """Whether `nodes` hold a Result-Code of a protocol error (3xxx)."""
        return any(
            n.avp.name == "Result-Code"
            and n.payload is not None
            and 3000 <= int.from_bytes(n.payload, "big") < 4000
            for n in nodes
        )

    def beside(
        self,
        message: _Message,
        nodes: list[_Avp],
        scope: _Scope,
        name: str,
        rule: dictionary.Rule,
        good: _Avp,
        top: bool,
    ) -> None:
        """Put `good`, an instance of the AVP `name` keeping `rule`, before
        the one breaking it, where that breaks nothing else: a checker
        reading any instance for a path from the AVP would miss the break
        (RFC 4006 section 5.2, two Multiple-Services-Credit-Control of an
        initial request, one without its Requested-Service-Unit)."""
        request = message.asked if top else None
        alone = [n for n in nodes if n.avp.name != name] + [good]
        if self.builder.breaks(alone, name, rule, request, True):
            return
        if good.avp.kind == "grouped" and self.collides(good, nodes):
            # A copy would hold a member a `unique` rule keeps apart from the
            # instance it copies: TS 29.272's Context-Identifier in each
            # APN-Configuration of TS 29.273's Non-3GPP-User-Data.
            return
        index = next(i for i, n in enumerate(nodes) if n.avp.name == name)
        nodes.insert(index, good)
        broken = self.builder.broken(scope, nodes, request)
        kept = [(n, k) for n, k, _ in broken] == [(name, rule.kind)] and (
            self.counts_hold(nodes, scope)
        )
        if kept and not top:
            kept = not self.builder.broken(
                self.scope, message.nodes, message.asked
            ) and self.counts_hold(message.nodes)
        if not kept:
            nodes.remove(good)

    def collides(self, good: _Avp, run: Sequence[_Avp]) -> bool:
        """Whether grouped `good` holds a member a `unique` rule on its
        reading keeps apart, with the value another of its reading in `run`
        holds."""
        inner = self.builder.scope_of(good.avp, listed=good.listed)
        unique = {
            member
            for member, rules in inner.rules.items()
            if any(
                rule.kind == "unique"
                for each in rules
                for reading in each.readings
                for rule in reading.rules
            )
        }
        for member in unique:
            mine = {
                c.payload
                for c in good.children
                if _named(c, member) and c.payload is not None
            }
            for other in run:
                if other is good or other.avp.id != good.avp.id:
                    continue
                if mine & {c.payload for c in other.children if _named(c, member)}:
                    return True
        return False

    def add_absent(
        self,
        message: _Message,
        name: str,
        each: dictionary.Constraint,
        nodes: list[_Avp] | None = None,
        scope: _Scope | None = None,
    ) -> bool:
        """Add to `nodes`, `message`'s top level or a grouped AVP's members
        `scope` reads, the AVP `name`, which an `absent` rule keeps out, a
        member of the body or one its `* [ AVP ]` admits, and break nothing
        else."""
        top = nodes is None or nodes is message.nodes
        nodes = message.nodes if nodes is None else nodes
        scope = scope or self.scope
        member = next((m for m in scope.members if m.name == name), None)
        identifier = self.builder.admitted(scope, member, each)
        if identifier is None or identifier not in self.builder.avps:
            return False
        if member is not None and member.max_occurs is not None:
            held = sum(1 for n in nodes if n.member and n.member.name == name)
            if held >= member.max_occurs:
                return False
        try:
            node = self.builder.avp(
                self.builder.avps[identifier], scope, member, False, ()
            )
        except _Unbuildable:
            return False
        nodes.append(node)
        broken = self.builder.broken(scope, nodes, message.asked if top else None)
        if [(n, k) for n, k, _ in broken] != [(name, "absent")]:
            return False
        if top:
            return self.counts_hold(message.nodes)
        return not self.builder.broken(
            self.scope, message.nodes, message.asked
        ) and self.all_members_hold(message)

    def request_vectors(self) -> None:
        """For each rule of the command's own scope reading the request: a
        valid pair, the rule's conditions met and the rule kept, and a
        negative pair breaking it and nothing else."""
        if self.scope.request is None:
            return
        for name, each, rule in self.builder.predicates(self.scope):
            if not _reads_request(rule):
                continue
            self.builder.block = each
            sample = None
            if self.elsewhere(each) and (sample := self.sample(each, rule)) is None:
                continue
            what = self.what(rule.kind, name, each.section, rule).removeprefix(
                "constraint-"
            )
            member = next((m for m in self.scope.members if m.name == name), None)
            made = why = None
            if each.request_section is None:
                # The rule reads no print of the request the command's other
                # rules read, so a checker reading the answer against that
                # request leaves it unchecked: an answer whose document
                # prints its request more than once in the answer's own
                # interface clause under its application, or not at all.
                why = "the rule reads no print of the request the answer is sent with"
            elif rule.kind == "present-if" and member is not None and member.min_occurs:
                why = "the AVP is required, so never absent"
            elif isinstance(paired := self.pair(name, rule, each), str):
                why = paired
            else:
                made = paired
            if sample is not None:
                self.sampled(sample, f"constraint-{what}", why, made is not None)
            elif why is not None:
                self.skip(f"constraint-{what}", why)
            if made is None:
                continue
            valid, negative, twins = made
            self.generator.emit(valid, "maximal", f"request/{what}")
            self.emit(
                negative,
                f"constraint-{what}",
                self.at_constraint(each, f"{name}: {_rule_text(rule)}"),
                f"constraint-{rule.kind}",
                "note",
                [Expected(rule=f"constraint-{rule.kind}", severity="note")] * twins,
            )

    def keep_beside(self, message: _Message, name: str, rule: dictionary.Rule) -> None:
        """Make hold, in `message` and its request, the conditions of the
        command's other `requires` rules on `name` that placing the AVP to
        keep or break `rule` breaks beside it: TS 29.229's SAA, its
        SCSCF-Restoration-Info requiring IMSRestorationInd in its own
        Supported-Features and in the SAR's (clause 7.2); one taking another
        AVP's value takes it from the message or its request (TS 29.328's
        PUA, its Data-Reference one of the PUR's, clause 6.1.2.1)."""
        asked = message.asked

        def reach(reference: dictionary.Reference) -> list[_Avp]:
            return self.builder.reached(message.nodes, reference, asked)

        for other_name, kind, _, other in self.builder.broken_rules(
            self.scope, message.nodes, asked
        ):
            if other_name != name or other == rule or kind != "requires":
                continue
            for condition in other.conditions[0]:
                found = self.run_of(message, condition)
                if found is not None:
                    self.make_hold(found[0], condition, found[1], reach)

    def run_of(
        self, message: _Message, reference: dictionary.Reference
    ) -> tuple[list[_Avp], _Scope] | None:
        """The run of AVPs `reference` names one of, and its scope: the
        answer's, or the request's."""
        if reference.root != ast.Root.REQUEST:
            return message.nodes, self.scope
        if message.request is None or self.scope.request is None:
            return None
        return message.request.nodes, self.scope.request

    def holds_but(
        self,
        message: _Message,
        broken: list[tuple[str, str]],
        forced: frozenset[str] = frozenset(),
    ) -> bool:
        """Whether `message` and its request break no rule but `broken`, the
        answer's predicates' names and kinds, and the request's rules on
        `forced`, the request's AVPs the answer's rule wants absent: an
        answer to a request lacking what its own rules ask for, ES 283 034's
        UDA answering a UDR holding neither User-Name nor
        Globally-Unique-Address (clause 5.2.2.3). What the request breaks is
        the request's to report, not the answer's."""
        request = message.request
        if request is None or self.scope.request is None:
            return False
        found = self.builder.broken(self.scope, message.nodes, request.nodes)
        return (
            [(n, k) for n, k, _ in found] == broken
            and all(
                n in forced
                for n, _, _ in self.builder.broken(self.scope.request, request.nodes)
            )
            and self.counts_hold(message.nodes)
            and self.counts_hold(request.nodes, self.scope.request)
        )

    def pair(
        self, name: str, rule: dictionary.Rule, each: dictionary.Constraint
    ) -> tuple[_Message, _Message, int] | str:
        """A valid request and answer for `rule` on the answer's AVP `name`,
        its conditions met, and the same pair breaking the rule, with how
        many other blocks it breaks word for word (`twins`); or why there is
        none. The AVP is a member of the body or one its `* [ AVP ]`
        admits."""
        valid = self.full()
        if valid.request is None:
            # TS 29.154's ECA, whose ECR requires an External-Group-Identifier
            # the corpus cannot complete.
            return "the request it reads cannot be built"
        member = next((m for m in self.scope.members if m.name == name), None)
        unmet = (
            "no request and answer meet the rule's conditions and keep every other rule"
        )

        def reach(message: _Message) -> Callable[[dictionary.Reference], list[_Avp]]:
            # The AVPs a condition's value names, in the answer or its request.
            return lambda reference: self.builder.reached(
                message.nodes, reference, message.asked
            )

        def present(message: _Message) -> _Avp | None:
            if member is not None:
                return self.sibling(message.nodes, name)
            held = next((n for n in message.nodes if n.avp.name == name), None)
            identifier = self.builder.admitted(self.scope, None, each)
            if held is not None or identifier is None:
                return held
            try:
                node = self.builder.avp(
                    self.builder.avps[identifier], self.scope, None, False, ()
                )
            except _Unbuildable:
                return None
            message.nodes.append(node)
            return node

        removed: list[_Avp] = []

        def absent(message: _Message) -> bool:
            if member is not None and member.min_occurs:
                return False
            removed[:] = [n for n in message.nodes if n.avp.name == name]
            message.nodes[:] = [n for n in message.nodes if n.avp.name != name]
            return True

        if rule.kind in _RELATIONS and not self.builder.legacy(
            valid.nodes, name, rule, valid.asked
        ):
            assert rule.reference is not None
            for condition in rule.conditions[0] if rule.conditions else ():
                held = self.run_of(valid, condition)
                if held is None or not self.make_hold(
                    held[0], condition, held[1], reach(valid)
                ):
                    return "its conditions cannot be made to hold"
            subject = present(valid)
            targets = self.builder.targets(valid.nodes, rule, valid.asked)
            if subject is None or not targets:
                return unmet
            good = next(
                (
                    each
                    for each in _relating(rule.kind, subject.avp, targets[0], False)
                    if self.keeps_rules(subject, self.scope, each)
                ),
                None,
            )
            if good is None:
                return unmet
            subject.payload = good
            negative = valid.copy()
            target = next(n for n in negative.nodes if n.avp.name == name)
            candidates = _relating(rule.kind, target.avp, targets[0], True)
            if not candidates:
                return "no crossing value"
            payload = next(
                (
                    each
                    for each in candidates
                    if self.keeps_rules(target, self.scope, each)
                ),
                None,
            )
            if payload is None:
                return "the subject's value is fixed by another rule"
            target.payload = payload
        elif rule.kind == "equals":
            assert rule.reference is not None
            # After `if`, where its conditions are made to hold.
            for condition in rule.conditions[0] if rule.conditions else ():
                held = self.run_of(valid, condition)
                if held is None or not self.make_hold(
                    held[0], condition, held[1], reach(valid)
                ):
                    return "its conditions cannot be made to hold"
            found = self.run_of(valid, rule.reference)
            subject = present(valid)
            if found is None or subject is None or subject.payload is None:
                return unmet
            other = self.sibling(found[0], rule.reference.avp, found[1])
            if other is None or other.payload is None:
                return unmet
            if not self.keeps_rules(subject, self.scope, other.payload):
                return unmet
            subject.payload = other.payload
            negative = valid.copy()
            target = next(n for n in negative.nodes if n.avp.name == name)
            payload = next(
                (
                    each
                    for each in _variants(target.avp, other.payload)
                    if each != other.payload
                    and self.keeps_rules(target, self.scope, each)
                ),
                None,
            )
            if payload is None:
                return unmet
            target.payload = payload
        else:
            for condition in rule.conditions[0]:
                found = self.run_of(valid, condition)
                if found is None or not self.make_hold(
                    found[0], condition, found[1], reach(valid)
                ):
                    return "its conditions cannot be made to hold"
            # The optional AVPs an `absent-if` or `excludes` keeps out once
            # the conditions hold: TS 29.228's UAA, its Server-Name present
            # with a success answering DE_REGISTRATION, which keeps its
            # Server-Capabilities out (clause 6.1.1.1).
            self.drop_kept_out(valid.nodes, self.scope, name, rule, valid)
            if rule.kind == "flag":
                # The answer's AVP holding the M flag the rule wants, and
                # the other way in the negative: TS 29.212's initial CCA
                # answering a CCR holding Supported-Features (clause 5.4.1,
                # REVIEW-G S3).
                subject = present(valid)
                if subject is None:
                    return unmet
                if not _m_free(subject) or not _set_flag(subject, rule):
                    return "M bit fixed by the AVP table"
                negative = valid.copy()
                target = next(n for n in negative.nodes if n.avp.name == name)
                target.flags ^= _M
                if not self.keeps_flag(valid, subject) or not self.keeps_flag(
                    negative, target
                ):
                    return _FLAG_SET_BACK
            elif rule.kind == "values":
                # The value the rule names, and another in the negative (TS
                # 32.299's ACA, its Accounting-Record-Type the ACR's).
                made = self.pair_values(valid, name, rule)
                if made is None:
                    return unmet
                if self.unmeet_others(valid, made, name, rule, reach(valid)):
                    made = self.pair_values(valid, name, rule)
                    if made is None:
                        return unmet
                negative = made
            else:
                if rule.kind in ("present-if", "requires"):
                    if present(valid) is None:
                        return unmet
                    self.keep_beside(valid, name, rule)
                elif rule.kind in ("absent-if", "excludes"):
                    if not absent(valid):
                        return "the AVP is required, so never absent"
                else:
                    return unmet
                self.settle(valid, name, rule)
                negative = valid.copy()
                if rule.kind == "present-if":
                    if not absent(negative):
                        return "the AVP is required, so never absent"
                elif rule.kind == "requires":
                    for conjunction in rule.conditions:
                        if not any(
                            (found := self.run_of(negative, condition)) is not None
                            and self.make_fail(
                                found[0], condition, found[1], reach(negative)
                            )
                            for condition in conjunction
                        ):
                            # RFC 5778's MIA, whose User-Name needs the
                            # MIR's, which the MIR's body requires.
                            return "its conditions cannot be made to fail"
                else:
                    # The instance the conditions made: TS 29.228's LIA, its
                    # LIA-Flags absent with its own PSI Direct Routing bit
                    # set after an Originating-Request (clause 6.1.4.1).
                    if removed:
                        negative.nodes.extend(n.copy() for n in removed)
                    elif present(negative) is None:
                        return unmet
                    self.keep_beside(negative, name, rule)
                self.settle(negative, name, rule)
        if any(self.unnamed_code(n) for n in negative.nodes):
            return _UNNAMED_CODE
        twins = self.twins(negative, name, rule)
        # The request's AVPs the rule's conditions want absent, which the
        # request's own rules may ask for.
        forced = frozenset(
            condition.path[0]
            for condition in (rule.conditions[0] if rule.conditions else ())
            if condition.root == "request"
            and condition.negated
            and condition.value is None
            and condition.bit is None
            and not condition.values
            and len(condition.path) == 1
        )
        if not self.holds_but(valid, [], forced) or not self.holds_but(
            negative, [(name, rule.kind)] * (1 + twins), forced
        ):
            return unmet
        return valid, negative, twins

    def settle(self, message: _Message, name: str, rule: dictionary.Rule) -> None:
        """Make the answer of `message` keep its other predicates once
        `rule`'s conditions hold and its AVP `name` is placed or left out:
        drop each optional AVP but `name` an `absent-if`, `excludes` or
        `requires` then breaks, and place each a `present-if` then asks
        for. TS 29.228's UAA, its Server-Capabilities absent with a success
        answering DE_REGISTRATION, where the maximal answer's Server-Name,
        left out beside its DIAMETER_FIRST_REGISTRATION, is then present
        (clause 6.1.1.1); its SAA, its User-Data absent answering a
        deregistration, and so the Charging-Information requiring it. An AVP
        the conditions name stays."""
        named = {c.path[0] for c in _terms(rule) if c.root is None}
        optional = {m.name for m in self.scope.members if m.min_occurs == 0} - named
        optional.discard(name)
        for _ in range(len(self.scope.members)):
            found = self.builder.broken_rules(self.scope, message.nodes, message.asked)
            drop = {
                other
                for other, kind, _, _ in found
                if other in optional and kind in ("absent-if", "excludes", "requires")
            }
            place = {
                other
                for other, kind, _, _ in found
                if other in optional and kind == "present-if"
            } - drop
            # An AVP the conditions name, kept out beside an optional one it
            # names in turn: TS 29.229's SAA, its Experimental-Result
            # excluding a Result-Code beside one of its clause 6.2 codes.
            drop |= {
                condition.path[0]
                for other, kind, _, broken in found
                if other in named | {name}
                and other != name
                and kind in ("absent-if", "excludes")
                for conjunction in broken.conditions
                for condition in conjunction
                if condition.root is None
                and not condition.negated
                and condition.value is None
                and condition.bit is None
                and not condition.values
                and len(condition.path) == 1
                and condition.path[0] in optional
            }
            if not drop and not place:
                return
            message.nodes[:] = [n for n in message.nodes if n.avp.name not in drop]
            for other in sorted(place):
                if self.sibling(message.nodes, other) is None:
                    return

    def unmeet_others(
        self,
        valid: _Message,
        negative: _Message,
        name: str,
        rule: dictionary.Rule,
        reach: Callable[[dictionary.Reference], list[_Avp]],
    ) -> bool:
        """Make fail, in `valid`, a condition of each other rule of `rule`'s
        kind on `name` that `negative` breaks beside it, a condition `rule`
        does not share; whether one was: TS 32.299's refund's CCA, its
        EVENT_REQUEST also a success's, whose Result-Code the clause leaves
        "the related result code"."""
        request = negative.request
        others = [
            r
            for n, k, _, r in self.builder.broken_rules(
                self.scope, negative.nodes, None if request is None else request.nodes
            )
            if (n, k) == (name, rule.kind) and r != rule
        ]
        shared = [c for conjunction in rule.conditions for c in conjunction]
        changed = False
        for other in others:
            for condition in other.conditions[0]:
                if condition in shared:
                    continue
                found = self.run_of(valid, condition)
                if found is not None and self.make_fail(
                    found[0], condition, found[1], reach
                ):
                    changed = True
                    break
        return changed

    def twins(self, negative: _Message, name: str, rule: dictionary.Rule) -> int:
        """How many other blocks of the scope `negative` breaks with the rule
        `rule` on `name` word for word, which no message breaks apart: TS
        32.299's CCA, clauses 6.3.4 and 6.3.5 each giving an INITIAL_REQUEST's
        success its request's CC-Request-Type."""
        request = negative.request
        found = self.builder.broken_rules(
            self.scope, negative.nodes, None if request is None else request.nodes
        )
        same = [r for n, k, _, r in found if (n, k) == (name, rule.kind) and r == rule]
        return max(len(same) - 1, 0)

    def pair_values(
        self, valid: _Message, name: str, rule: dictionary.Rule
    ) -> _Message | None:
        """Give `valid`'s AVP `name` the first value a `values` rule reading
        the request names, and return a copy holding another: one its
        values or, for a Result-Code, a document numbers, which no warning
        of an unnamed value goes with. None where neither keeps its rules."""
        subject = self.sibling(valid.nodes, name)
        if subject is None:
            return None
        payloads = _item_payloads(rule.values, subject.avp, self.builder.values)
        if not payloads:
            return None
        allowed = payloads[0]
        if not self.keeps_rules(subject, self.scope, allowed):
            return None
        subject.payload = allowed
        # The value given may break a sibling's rule, which the answer is
        # mended for: TS 32.299's CCA, an EVENT_REQUEST's holding no
        # Multiple-Services-Credit-Control with a G-S-U-Pool-Reference.
        asked = None if valid.request is None else valid.request.nodes
        if self.builder.broken(self.scope, valid.nodes, asked):
            try:
                self.builder.satisfy(
                    self.scope, valid.nodes, False, asked, keep=frozenset({name})
                )
            except _Unbuildable:
                return None
            subject = next((n for n in valid.nodes if n.avp.name == name), None)
            if subject is None or subject.payload != allowed:
                return None
        negative = valid.copy()
        target = next(n for n in negative.nodes if n.avp.name == name)
        named = [
            v.value
            for v in target.avp.values
            if v.kind == "value" and v.value is not None
        ]
        if target.avp.name == "Result-Code":
            named += sorted(self.builder.values.vendor_codes.get(0, ()))
        first = rule.values[0]
        others = (
            list(_other_octets(first, target.avp))
            if isinstance(first, dictionary.OctetLiteral)
            else [_integer(target.avp.data_type, value) for value in named or [0, 1, 2]]
        )
        for payload in others:
            if not _items_hold(
                rule.values, target.avp, payload, self.builder.values
            ) and self.keeps_rules(target, self.scope, payload):
                target.payload = payload
                return negative
        return None

    def counts_hold(self, nodes: Sequence[_Avp], scope: _Scope | None = None) -> bool:
        # A body printing a member twice admits the two prints' occurrences
        # together: OMA-DDS-Charging_Data's CCR, its two [ AoC-Request-Type ]
        # (clause 8.2.1).
        bounds: dict[str, tuple[int, int | None]] = {}
        for member in (scope or self.scope).members:
            if member.avp is None:
                continue
            low, high = bounds.get(member.name, (0, 0))
            bounds[member.name] = (
                low + member.min_occurs,
                None
                if high is None or member.max_occurs is None
                else high + member.max_occurs,
            )
        for name, (low, high) in bounds.items():
            count = sum(1 for n in nodes if n.avp.name == name)
            if count < low or (high is not None and count > high):
                return False
        # What the body does not list, within its `* [ AVP ]`'s bounds.
        wildcard = next(
            (m for m in (scope or self.scope).members if m.kind == "wildcard"), None
        )
        return (
            wildcard is None
            or wildcard.max_occurs is None
            or len(_unlisted(scope or self.scope, nodes)) <= wildcard.max_occurs
        )

    def sibling(
        self, nodes: list[_Avp], name: str, scope: _Scope | None = None
    ) -> _Avp | None:
        scope = scope or self.scope
        held = next((n for n in nodes if n.avp.name == name), None)
        if held is not None:
            return held
        member = next((m for m in scope.members if m.name == name), None)
        avp = (
            self.builder.wildcard_avp(scope, nodes, name)
            if member is None
            else self.builder.avps.get(member.avp or "")
        )
        if avp is None:
            return None
        try:
            node = self.builder.avp(avp, scope, member, False, ())
        except _Unbuildable:
            return None
        nodes.append(node)
        return node

    def place_target(
        self, nodes: list[_Avp], scope: _Scope, reference: dictionary.Reference
    ) -> None:
        """Place in `nodes`, a run of `scope`, what a relation's target names
        and the message lacks: one its body admits only through its
        `* [ AVP ]`, which the full message does not hold."""
        if (
            reference.root in (ast.Root.HEADER, ast.Root.REQUEST)
            or reference.count
            or self.builder.reached(nodes, reference, None)
        ):
            return
        if reference.root == ast.Root.MESSAGE:
            nodes, scope = self.builder.top, self.scope
        for step, name in enumerate(reference.path):
            node = self.sibling(nodes, name, scope)
            if node is None or not self.make_selected(node, _tests_at(reference, step)):
                return
            nodes, scope = (
                node.children,
                self.builder.scope_of(node.avp, listed=node.listed),
            )

    def make_hold(
        self,
        nodes: list[_Avp],
        condition: dictionary.Condition,
        scope: _Scope | None = None,
        reach: Callable[[dictionary.Reference], list[_Avp]] | None = None,
    ) -> bool:
        """Make `condition` hold of `nodes`, a run of `scope`: place what it
        names, give it the number, bit or value it asks; one comparing with
        another AVP's value, `reach` giving that AVP (TS 29.154's ECA, its
        Event-Reports' reference ID the ECR's), takes its value. Whether it
        could."""
        if condition.negated:
            return self.make_fail(nodes, _positive(condition), scope, reach)
        if condition.root == ast.Root.HEADER:
            # The vector's kind fixes R and E, the command's PXY P, and the
            # command its code and application id.
            met = _header_holds(condition, self.builder.header)
            self.builder.header_fixed = self.builder.header_fixed or not met
            return met
        if condition.root == ast.Root.MESSAGE:
            return self.make_hold(
                self.builder.top, _unrooted(condition), self.scope, reach
            )
        if condition.count:
            return self.recount_to(nodes, condition, scope or self.scope, True)
        if isinstance(condition.value, dictionary.Reference) and reach is None:
            return False
        if len(condition.path) > 1:
            parent = self.sibling(nodes, condition.path[0], scope)
            if parent is None or parent.avp.kind != "grouped":
                return False
            if not self.make_selected(parent, _tests_at(condition, 0)):
                return False
            inner = self.builder.scope_of(parent.avp, listed=parent.listed)
            if not self.make_hold(parent.children, _deeper(condition), inner, reach):
                return False
            self.unbreak(parent, condition, inner, reach)
            # The optional members the value refuses left out beside it:
            # TS 29.228's MAA, an item made NASS-Bundled's without IMS-AKA's
            # members (table 6.3.5).
            if len(condition.path) == 2:
                # Read with the command's rules on its path where it is at
                # the top level, as the plugin reads it.
                held = (
                    self.builder.scope_of(parent.avp, (parent.avp.name,), parent.listed)
                    if scope is None or scope is self.scope
                    else inner
                )
                self.shed(parent.children, held, condition.path[1])
            return True
        node = self.sibling(nodes, condition.avp, scope)
        if node is None:
            return False
        if not self.make_selected(node, _tests_at(condition, 0)):
            return False
        if isinstance(condition.value, dictionary.Reference):
            assert reach is not None
            # A value of the AVP's own type, which its octets are.
            held = [
                n.payload
                for n in reach(condition.value)
                if n.payload is not None and n.avp.data_type == node.avp.data_type
            ]
            if not held or node.payload is None:
                return False
            if not self.keeps_rules(node, scope or self.scope, held[0]):
                return False
            node.payload = held[0]
            return True
        if condition.value is None and condition.bit is None and not condition.values:
            return True
        literal = (
            condition.value
            if isinstance(condition.value, dictionary.OctetLiteral)
            else condition.values[self._turn % len(condition.values)]
            if condition.values
            and isinstance(condition.values[0], dictionary.OctetLiteral)
            else None
        )
        if isinstance(literal, dictionary.OctetLiteral):
            # The literal's octets, which a prefix's meet too.
            if condition.values:
                self._turn += 1
            if node.avp.data_type not in constraints.OCTET_TYPES:
                return False
            # That literal, else another of the list's.
            literals = [literal] + [
                each
                for each in condition.values
                if isinstance(each, dictionary.OctetLiteral) and each is not literal
            ]
            for each in literals:
                if self.keeps_rules(node, scope or self.scope, each.octets, run=nodes):
                    node.payload = each.octets
                    return True
            return False
        numbers: list[int | None]
        if condition.values:
            # One of the list's values, a later one each time a list is met,
            # so that the vectors cover more than its first; the others, and
            # a range's other numbers, after it where its own rules refuse it
            # (REVIEW-G S4).
            turn = self._turn % len(condition.values)
            self._turn += 1
            numbers = []
            for listed in (*condition.values[turn:], *condition.values[:turn]):
                if isinstance(listed, dictionary.ValueRange):
                    top = listed.low + 15 if listed.high is None else listed.high
                    numbers += range(listed.low, min(top, listed.low + 15) + 1)
                    if listed.high is not None:
                        numbers.append(listed.high)
                else:
                    numbers.append(self.builder.values.number(node.avp, listed))
            number = numbers[0]
        elif condition.value is not None:
            number = self.builder.values.number(node.avp, condition.value)
            numbers = [number]
        else:
            bit = self.builder.values.bit(node.avp, condition.bit)
            # The bit set beside those another condition of the conjunction
            # set or cleared (TS 29.329's Update-Eff-Enhance without
            # Update-Eff, bit 2 set and bit 1 clear).
            held = (
                constraints.integer_value(node.avp.data_type, node.payload or b"")
                if node.avp.data_type in _FIXED
                else None
            )
            number = None if bit is None else (held or 0) | 1 << bit
            if (
                bit is not None
                and number is not None
                and held
                and node.avp.data_type in _FIXED
                and not self.keeps_rules(
                    node,
                    scope or self.scope,
                    _integer(node.avp.data_type, number),
                    run=nodes,
                )
            ):
                # The bits it held beside break its own rules (TS 29.273's
                # TWAN-Connection-Mode, SC-MODE and MC-MODE at most one of
                # them): the bit alone.
                number = 1 << bit
            numbers = [number]
        if node.avp.data_type not in _FIXED:
            return False
        named = {v.value for v in node.avp.values if v.kind == "value"}
        bounds = constraints.integer_bounds(node.avp.data_type)
        for number in numbers:
            if number is None:
                continue
            if (
                (condition.value is not None or condition.values)
                and node.avp.data_type is ast.DataType.ENUMERATED
                and number not in named
            ):
                # A number the AVP's values do not name, which a checker
                # reports.
                continue
            if bounds is not None and not bounds[0] <= number <= bounds[1]:
                # A number the AVP's type cannot hold (the linter refuses
                # it): no value meets the condition.
                continue
            payload = _integer(node.avp.data_type, number)
            if not self.keeps_rules(node, scope or self.scope, payload, run=nodes):
                # A number the AVP's own rules refuse where it is: TS 29.273's
                # SWx Subscription-Id-Type, no END_USER_IMSI (clause 8.2.3.2),
                # where RFC 4006's Subscription-Id-Data reads an IMSI's digits.
                continue
            node.payload = payload
            return True
        return False

    def recount_to(
        self,
        nodes: list[_Avp],
        condition: dictionary.Condition,
        scope: _Scope,
        met: bool,
    ) -> bool:
        """Make a `count(...)` condition hold (`met`) or fail of `nodes`, a
        run of `scope`: as many instances of the AVP it counts as its test
        asks, or does not, within the body's occurrences, the count nearest
        the run's; through a selector on the AVP, as many it keeps, others
        left as they are. A path through grouped AVPs is not recounted.
        Whether it could."""
        if len(condition.path) != 1:
            return False
        name = condition.path[0]
        tests = _tests_at(condition, 0)
        member = next((m for m in scope.members if m.name == name), None)
        if member is None:
            # One the body admits only through its `* [ AVP ]`, as many as
            # that allows.
            avp = self.builder.admit(name, self.builder.block)
            room = self.builder.room(scope, nodes)
            held = sum(1 for n in nodes if n.avp.name == name)
            least, most = 0, None if room is None else room + held
        else:
            avp = self.builder.avps.get(member.avp or "")
            least, most = member.min_occurs, member.max_occurs
        if avp is None or most == 0:
            return False
        every = [n for n in nodes if n.avp.name == name]
        have = [n for n in every if not tests or self.builder.selects(n, tests)]
        others = len(every) - len(have)
        highest = len(have) + 3 if most is None else most - others
        counts = [
            n
            for n in range(max(least - others, 0), max(highest, 0) + 1)
            if _number_holds(condition, n) == met
        ]
        if not counts:
            return False
        wanted = min(counts, key=lambda n: (abs(n - len(have)), n))
        while len(have) > wanted:
            dropped = have.pop()
            nodes.remove(dropped)
        while len(have) < wanted:
            try:
                made = (
                    have[0].copy()
                    if have
                    else self.builder.avp(avp, scope, member, False, ())
                )
            except _Unbuildable:
                return False
            if tests and not self.make_selected(made, tests):
                return False
            place = every[-1] if every else None
            at = nodes.index(place) + 1 if place in nodes else len(nodes)
            nodes.insert(at, made)
            have.append(made)
            every.append(made)
        return True

    def make_selected(self, node: _Avp, tests: Sequence[dictionary.Condition]) -> bool:
        """Make a selector keep the instance `node`: each of its tests made
        to hold of its members. Whether it could."""
        if not tests:
            return True
        inner = self.builder.scope_of(node.avp, listed=node.listed)
        if node.avp.kind == "grouped" and all(
            self.make_hold(node.children, test, inner) for test in tests
        ):
            return True
        self.unselected = True
        return False

    def rejected(self, node: _Avp, tests: Sequence[dictionary.Condition]) -> bool:
        """Make a selector keep out the instance `node`, where it keeps it:
        one of its tests made to fail. Whether it is kept out."""
        if not self.builder.selects(node, tests):
            return True
        inner = self.builder.scope_of(node.avp, listed=node.listed)
        return any(
            self.make_fail(node.children, test, inner)
            and not self.builder.selects(node, tests)
            for test in tests
        )

    def unbreak(
        self,
        parent: _Avp,
        condition: dictionary.Condition,
        inner: _Scope,
        reach: Callable[[dictionary.Reference], list[_Avp]] | None,
    ) -> None:
        """Make fail, in grouped `parent`, another condition of each
        `excludes` or `absent-if` of its members that `condition`, made to
        hold through it, breaks there, `condition` and the instance's
        selection kept: TS 29.329's Update-Eff-Enhance set in a
        Feature-List for a condition, and Update-Eff beside it, which the
        feature requires (clause 7.1)."""
        deeper = _deeper(condition)
        tests = _tests_at(condition, 0)
        for _, kind, _, other in self.builder.broken_rules(inner, parent.children):
            if kind not in ("excludes", "absent-if") or not other.conditions:
                continue
            for each in other.conditions[0]:
                if each == deeper:
                    continue
                saved = [n.copy() for n in parent.children]
                if (
                    self.make_fail(parent.children, each, inner, reach)
                    and self.builder.condition(parent.children, deeper)
                    != deeper.negated
                    and self.builder.selects(parent, tests)
                    and not any(
                        rule is other
                        for *_, rule in self.builder.broken_rules(
                            inner, parent.children
                        )
                    )
                ):
                    break
                parent.children[:] = saved

    def make_fail(
        self,
        nodes: list[_Avp],
        condition: dictionary.Condition,
        scope: _Scope | None = None,
        reach: Callable[[dictionary.Reference], list[_Avp]] | None = None,
    ) -> bool:
        """Make `condition` fail of `nodes`, a run of `scope`: leave out what
        it names, or give it another number, bit or value than it asks, one
        comparing with another AVP's value, `reach` giving that AVP, another
        than that one's. Whether it could."""
        scope = scope or self.scope
        if condition.negated:
            return self.make_hold(nodes, _positive(condition), scope, reach)
        if condition.root == ast.Root.HEADER:
            met = _header_holds(condition, self.builder.header)
            self.builder.header_fixed = self.builder.header_fixed or met
            return not met
        if condition.root == ast.Root.MESSAGE:
            return self.make_fail(
                self.builder.top, _unrooted(condition), self.scope, reach
            )
        if condition.count:
            return self.recount_to(nodes, condition, scope, False)
        if isinstance(condition.value, dictionary.Reference) and reach is None:
            return False
        tests = _tests_at(condition, 0)
        if len(condition.path) > 1:
            # Every one the path passes through, the condition holding of any:
            # one its selector keeps out, or one it fails in.
            return all(
                parent.avp.kind == "grouped"
                and (
                    self.rejected(parent, tests)
                    or self.make_fail(
                        parent.children,
                        _deeper(condition),
                        self.builder.scope_of(parent.avp, listed=parent.listed),
                        reach,
                    )
                )
                for parent in nodes
                if parent.avp.name == condition.path[0]
            )
        if tests:
            # Every instance its selector keeps, kept out.
            return all(
                self.rejected(each, tests)
                for each in nodes
                if each.avp.name == condition.avp
            )
        member = next((m for m in scope.members if m.name == condition.avp), None)
        if (
            member is None
            and self.builder.admit(condition.avp, self.builder.block) is None
        ):
            return False
        # One the body admits only through its `* [ AVP ]` is never required.
        least = 0 if member is None else member.min_occurs
        if isinstance(condition.value, dictionary.Reference):
            assert reach is not None
            node = next((n for n in nodes if n.avp.name == condition.avp), None)
            if node is None or node.payload is None:
                return node is None
            # A value each the other path names is read to differ from.
            held = [_checked(n) for n in reach(condition.value)]
            other = next(
                (
                    each
                    for each in _variants(node.avp, node.payload)
                    if all(
                        constraints.same_value(
                            constraints.Avp(node.avp.name, node.avp.data_type, each),
                            target,
                        )
                        is False
                        for target in held
                    )
                    and self.keeps_rules(node, scope, each, run=nodes)
                ),
                None,
            )
            if other is None:
                return False
            node.payload = other
            return True
        if condition.value is None and condition.bit is None and not condition.values:
            if least:
                return False
            nodes[:] = [n for n in nodes if n.avp.name != condition.avp]
            return True
        held_by = [n for n in nodes if n.avp.name == condition.avp]
        if not held_by and (condition.value is not None or condition.values):
            # Absent, it meets no value, but where a present-if asks for it,
            # it is placed with another value: TS 29.328's UDR, its
            # Current-Location, which LocationInformation asks for,
            # InitiateActiveLocationRetrieval beside a Serving-Node-Indication
            # (table 7.6.1, Note 6).
            asked = {(n, k) for n, k, _ in self.builder.broken(scope, nodes)}
            if not asked & {(condition.avp, "present-if"), (condition.avp, "present")}:
                return True
            placed = self.sibling(nodes, condition.avp, scope)
            if placed is None:
                return True
            held_by = [placed]
        if not held_by:
            return True
        node = held_by[0]
        literals = condition.values or (
            (condition.value,)
            if isinstance(condition.value, dictionary.OctetLiteral)
            else ()
        )
        if literals and isinstance(literals[0], dictionary.OctetLiteral):
            # Octets near the first literal's meeting none of them.
            if len(held_by) > 1:
                if least > 1:
                    return False
                nodes[:] = [
                    n for n in nodes if n.avp.name != condition.avp or n is node
                ]
            # The other values the AVP's own `values` rules list first, where
            # they list them: TS 29.229's SIP-Authentication-Scheme, which
            # takes one of five texts, none near another.
            listed = [
                item.octets
                for rule in self.builder.rules_for(
                    node.avp, scope, node.member.name if node.member else node.avp.name
                )
                if rule.kind == "values" and not rule.conditions
                for item in rule.values
                if isinstance(item, dictionary.OctetLiteral) and not item.starts
            ]
            for payload in (*listed, *_other_octets(literals[0], node.avp)):
                if not _items_hold(literals, node.avp, payload) and self.keeps_rules(
                    node, scope, payload, run=nodes
                ):
                    node.payload = payload
                    return True
            return False
        if node.avp.data_type not in _FIXED:
            return False
        if len(held_by) > 1:
            # Any instance meeting the condition meets it, so none may: TS
            # 29.328's SNR, its two Data-References no IMSPublicIdentity
            # beside an Identity-Set (table 6.1.3.1). One is kept, where the
            # body lets it hold one.
            if least > 1:
                return False
            nodes[:] = [n for n in nodes if n.avp.name != condition.avp or n is node]
        if condition.value is not None or condition.values:
            if node.avp.name == "Result-Code":
                # Another code a document names, and no protocol error, which
                # the E bit would have to go with.
                candidates = [
                    code
                    for code in self.builder.values.vendor_codes.get(0, [])
                    if not 3000 <= code < 4000
                ]
            else:
                candidates = [
                    v.value
                    for v in node.avp.values
                    if v.kind == "value" and v.value is not None
                ] or (
                    [0, 1] if node.avp.data_type is not ast.DataType.ENUMERATED else []
                )
            # Another value, none the condition names, one the AVP's own
            # rules allow.
            named = condition.model_copy(
                update={"values": condition.values or (condition.value,), "value": None}
            )
            others = [
                value
                for value in candidates
                if not _listed_holds(value, node.avp, named, self.builder.values)
                and self.keeps_rules(
                    node, scope, _integer(node.avp.data_type, value), run=nodes
                )
            ]
            if not others:
                return False
            # Of those, the first breaking no other predicate of the run that
            # held before: TS 29.328's UDR, its Data-Reference no
            # LocationInformation but one an External Identifier's access key
            # admits (table 7.1.1).
            before = {(n, k) for n, k, _ in self.builder.broken(scope, nodes)}
            fewest: tuple[int, int] | None = None
            for value in others:
                node.payload = _integer(node.avp.data_type, value)
                now = {(n, k) for n, k, _ in self.builder.broken(scope, nodes)}
                if now <= before:
                    return True
                # Else the one breaking fewest that held: the rule whose
                # condition this is breaks with each, TS 29.328's SNR, its
                # Identity-Set beside Charging information, which an
                # External Identifier's access key admits, where
                # RepositoryData would ask for a Service-Indication too.
                if fewest is None or len(now - before) < fewest[0]:
                    fewest = (len(now - before), value)
            assert fewest is not None
            node.payload = _integer(node.avp.data_type, fewest[1])
            return True
        bit = self.builder.values.bit(node.avp, condition.bit)
        held = constraints.integer_value(node.avp.data_type, node.payload or b"")
        # The bit cleared, those another condition set kept.
        node.payload = _integer(
            node.avp.data_type,
            0 if bit is None or held is None else held & ~(1 << bit),
        )
        return True


def _host(payload: bytes) -> bool:
    try:
        text = payload.decode("ascii")
    except UnicodeDecodeError:
        return False
    return (
        bool(text)
        and all(
            label and not label.startswith("-") and not label.endswith("-")
            for label in text.rstrip(".").split(".")
        )
        and all(c.isalnum() or c in ".-" for c in text)
    )


def _address(payload: bytes) -> bool:
    if len(payload) < 2:
        return False
    family = int.from_bytes(payload[:2], "big")
    return {1: 4, 2: 16}.get(family, len(payload) - 2) == len(payload) - 2


def _binds(rule: dictionary.Rule, name: str) -> bool:
    """Whether a path of `rule` starts at the AVP `name` it is on, and so
    reads the instance checked."""
    references: list[dictionary.Reference] = [
        c for conjunction in rule.conditions for c in conjunction
    ]
    if rule.reference is not None:
        references.append(rule.reference)
    return any(
        each.root is None and len(each.path) > 1 and each.path[0] == name
        for each in references
    )


def _rule_text(rule: dictionary.Rule) -> str:
    if _guarded(rule):
        # A value rule after `if`: its own words, then the conditions.
        bare = _rule_text(rule.model_copy(update={"conditions": ()}))
        said = _rule_text(rule.model_copy(update={"kind": "present-if"}))
        return f"{bare} if {said.removeprefix('present-if ')}"
    if rule.kind == "length":
        return f"length {_span(rule.low, rule.high)} {rule.unit}"
    if rule.kind == "range":
        return f"range {_span(rule.low, rule.high)}"
    if rule.kind == "exclude":
        return "exclude " + ", ".join(map(_item_text, rule.values))
    if rule.kind == "encoding" and rule.codec is ast.Codec.ELEMENT:
        named = [rule.document, rule.clause, rule.element and f'"{rule.element}"']
        return "encoding element " + " ".join(each for each in named if each)
    if rule.kind == "encoding":
        return f"encoding {rule.codec}"
    if rule.kind == "bits":
        return f"bits {rule.relation} {' '.join(map(str, rule.bits))}"
    if rule.kind in ("members", "occurs", "members-total"):
        text = (
            f"members {rule.relation} {' '.join(rule.members)}"
            if rule.kind == "members"
            else f"members total {_span(rule.low, rule.high)}"
            if rule.kind == "members-total"
            else f"occurs {_span(rule.low, rule.high)}"
        )
        if not rule.conditions:
            return text
        rule = rule.model_copy(update={"kind": "present-if"})
        return f"{text} if {_rule_text(rule).removeprefix('present-if ')}"
    if rule.kind in ("unique", "absent", "present"):
        return rule.kind
    if rule.kind in _RELATIONS and rule.reference is not None:
        return f"{rule.kind} {_path(rule.reference)}"
    if rule.kind == "flag":
        text = f"flag M {rule.relation}" + (" deep" if rule.deep else "")
        if not rule.conditions:
            return text
        rule = rule.model_copy(update={"kind": "present-if"})
        return f"{text} if {_rule_text(rule).removeprefix('present-if ')}"
    conditions = " or ".join(
        " and ".join(
            ("not " if c.negated else "")
            + _path(c)
            + (
                f" = {_path(c.value)}"
                if isinstance(c.value, dictionary.Reference)
                else f" = {_item_text(c.value)}"
                if c.value is not None
                else ""
            )
            + (f" bit {c.bit}" if c.bit is not None else "")
            + (" in " + ", ".join(map(_item_text, c.values)) if c.values else "")
            for c in conjunction
        )
        for conjunction in rule.conditions
    )
    if rule.kind == "values":
        listed = ", ".join(map(_item_text, rule.values))
        return f"values {listed} if {conditions}" if conditions else f"values {listed}"
    return f"{rule.kind} {conditions}"


def _path(reference: dictionary.Reference) -> str:
    names = "/".join(reference.path)
    text = names if reference.root is None else f"{reference.root}/{names}"
    return f"count({text})" if reference.count else text


def _span(low: int | None, high: int | None) -> str:
    if low == high:
        return str(low)
    return f"{'*' if low is None else low}..{'*' if high is None else high}"


# --- the public face --------------------------------------------------------


def build(
    built: dictionary.Dictionary,
    pages: Mapping[tuple[str, str | None, str], int] | None,
    rules: ruleset.RuleSet,
) -> Vectors:
    """The vectors of every command `built` holds, each AVP's M and P bits
    as `rules`, the whole corpus's rule set, holds them in its print. `pages`
    gives each clause's page, by document, version and clause (`pages_of`),
    for `Breaks.page`. A vector names its print by document and clause
    (`Vector.document`, `Vector.section`), which a checker reading it pins:
    a negative breaks a rule of that print."""
    return _Generator(_own_numbers(built), pages or {}, rules).run()


def _own_numbers(built: dictionary.Dictionary) -> dictionary.Dictionary:
    """`built` with each condition's feature name (`Feature-List bit
    "Update-Eff"`) the bit it stands for in its constraint's feature list
    (`dictionary.feature_bit`), a command's constraint read in its print's
    document's feature lists where the constraint's prints none, so that a
    condition reads it as a bit table's; a name standing for no one bit
    stays, and does not resolve. And
    each result code's name two tables number differently the number its own
    document gives it (`dictionary.result_code`): TS 29.338's
    DIAMETER_ERROR_ABSENT_USER, 5550, beside TS 29.173's, 4201."""
    codes: dict[str, set[int]] = {}
    for table in built.value_tables:
        if table.kind is ast.ValueKind.RESULT_CODES:
            for row in table.rows:
                codes.setdefault(row.name, set()).add(row.value)

    def number(each: dictionary.Constraint, avp: str, value: Any) -> Any:
        if not isinstance(value, str) or len(codes.get(value, ())) < 2:
            return value
        found = dictionary.result_code(built, each, avp, value)
        return value if found is None else found

    def condition(
        each: dictionary.Constraint,
        conjunction: Sequence[dictionary.Condition],
        c: dictionary.Condition,
        printed: tuple[str, str | None] | None,
    ) -> dictionary.Condition:
        bit = dictionary.feature_bit(built, each, conjunction, c, printed)
        read = {
            "bit": c.bit if bit is None else bit,
            "value": number(each, c.avp, c.value),
            "values": tuple(number(each, c.avp, listed) for listed in c.values),
        }
        changed = {k: v for k, v in read.items() if v != getattr(c, k)}
        return c.model_copy(update=changed) if changed else c

    def constraint(
        each: dictionary.Constraint, printed: tuple[str, str | None] | None = None
    ) -> dictionary.Constraint:
        readings = []
        for reading in each.readings:
            rules = []
            for rule in reading.rules:
                conditions = tuple(
                    tuple(condition(each, conjunction, c, printed) for c in conjunction)
                    for conjunction in rule.conditions
                )
                rules.append(
                    rule
                    if conditions == rule.conditions
                    else rule.model_copy(update={"conditions": conditions})
                )
            readings.append(reading.model_copy(update={"rules": tuple(rules)}))
        return each.model_copy(update={"readings": tuple(readings)})

    return built.model_copy(
        update={
            "constraints": tuple(map(constraint, built.constraints)),
            "applications": tuple(
                application.model_copy(
                    update={
                        "commands": tuple(
                            command.model_copy(
                                update={
                                    "constraints": tuple(
                                        constraint(
                                            each,
                                            (
                                                application.reference,
                                                application.version,
                                            ),
                                        )
                                        for each in command.constraints
                                    )
                                }
                            )
                            for command in application.commands
                        )
                    }
                )
                for application in built.applications
            ),
            "answer_messages": tuple(
                answer.model_copy(
                    update={"constraints": tuple(map(constraint, answer.constraints))}
                )
                for answer in built.answer_messages
            ),
        }
    )


def pages_of(books: Any) -> dict[tuple[str, str | None, str], int]:
    """Each clause's page in a corpus's files, by reference, version and
    clause, a version of None for the copy in the corpus's release view, as
    the model names it: what `build` cites pages from."""
    found: dict[tuple[str, str | None, str], int] = {}
    for entry in books.newest():
        for section in entry.spec.sections:
            if section.source.page is not None:
                found.setdefault(
                    (entry.reference, None, section.source.section),
                    section.source.page,
                )
    for entry in books:
        for section in entry.spec.sections:
            if section.source.page is not None:
                found.setdefault(
                    (entry.reference, entry.spec.version, section.source.section),
                    section.source.page,
                )
    return found


def dumps(vectors: Vectors) -> str:
    """The file: compact JSON, keys sorted, one final newline."""
    return (
        json.dumps(
            vectors.model_dump(mode="json"),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    )


def json_schema() -> dict[str, Any]:
    """The JSON Schema of `Vectors`."""
    _, schema = models_json_schema(
        [(Vectors, "serialization")], title="seanchai vectors"
    )
    return schema


def pcap(vectors: Vectors) -> bytes:
    """Every vector as one capture: each message in its own TCP segment to
    port 3868, over IPv4 and Ethernet, in the file's order, an answer's
    request just before it."""
    out = struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    sequence = 1000
    frames = 0
    messages = [
        bytes.fromhex(each)
        for vector in vectors.vectors
        for each in (
            *([vector.request.octets] if vector.request else []),
            vector.octets,
        )
    ]
    for index, message in enumerate(messages):
        # A message longer than a segment is split, as TCP would.
        for start in range(0, len(message), _SEGMENT):
            payload = message[start : start + _SEGMENT]
            tcp = struct.pack(
                "!HHIIBBHHH", 40000, 3868, sequence, 1, 5 << 4, 0x18, 65535, 0, 0
            )
            sequence = (sequence + len(payload)) % 2**32
            ip = struct.pack(
                "!BBHHHBBH4s4s",
                0x45,
                0,
                20 + len(tcp) + len(payload),
                frames % 2**16,
                0,
                64,
                6,
                0,
                bytes([10, 0, 0, 1]),
                bytes([10, 0, 0, 2]),
            )
            frame = b"\0\1\2\3\4\5\0\1\2\3\4\6\x08\x00" + ip + tcp + payload
            out += struct.pack("!IIII", index, frames, len(frame), len(frame)) + frame
            frames += 1
    return out


# The TCP payload of one frame.
_SEGMENT = 1400
