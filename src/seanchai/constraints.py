"""Checking an AVP's payload against interpreted constraints
(`model.Constraint`), and what each codec implies of the payload.

`check` tells whether one rule holds of a payload, as the Wireshark plugin
checks it: length, range, exclude, bits, every codec, and an `element` as
far as the element registry (`seanchai.elements`) reads its document.
`holds` tells whether a predicate, an `absent`, `present` or `occurs`, a
`values` or an `equals` rule holds of an AVP among the others of its run
(`Avp`), and of the request its answer answers where the rule reads one;
`check` does too where the request alone settles it, given the request. A
rule reading the request with none given is not evaluated,
`Check.needs_request`. A `members` or `unique` rule, an element the
registry does not have or checks nothing of its document's layout, and
`text-only` a reader, so both answer None for them: unknown, never a guess.
docs/constraints.md#codecs gives each codec's clause, and
docs/constraints.md#elements each element's.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import NamedTuple, Protocol

from . import elements
from .dad import ast, formatter

__all__ = [
    "CODEC_TYPES",
    "MAX_DEPTH",
    "OCTET_TYPES",
    "Avp",
    "Check",
    "Message",
    "Request",
    "Run",
    "bits_problem",
    "bits_value",
    "check",
    "codec_digits",
    "codec_octets",
    "codec_problem",
    "digit_count",
    "element_of",
    "element_problem",
    "feature_bits",
    "feature_list_id",
    "general",
    "holds",
    "integer_bounds",
    "integer_value",
    "items_hold",
    "items_text",
    "ordered",
    "readable",
    "time_value",
]

_TEXT = frozenset(
    {
        ast.DataType.OCTET_STRING,
        ast.DataType.UTF8_STRING,
        ast.DataType.DIAMETER_IDENTITY,
    }
)

# An IPFilterRule's text, or an OctetString holding one.
_FILTER = frozenset({ast.DataType.IP_FILTER_RULE, ast.DataType.OCTET_STRING})

# The data types a codec can describe the payload of. An `element` is any.
CODEC_TYPES: dict[ast.Codec, frozenset[ast.DataType]] = {
    ast.Codec.E164_TBCD: frozenset({ast.DataType.OCTET_STRING}),
    ast.Codec.PLMN_ID: frozenset({ast.DataType.OCTET_STRING}),
    ast.Codec.PLMN_ID_PREFIX: frozenset({ast.DataType.OCTET_STRING}),
    ast.Codec.DIGITS: _TEXT,
    ast.Codec.LABELS: _TEXT,
    ast.Codec.APN: _TEXT,
    ast.Codec.APN_NI: _TEXT,
    ast.Codec.PLMN_DOMAIN: _TEXT,
    ast.Codec.EPC_PLMN_DOMAIN: _TEXT,
    ast.Codec.TIME_ZONE: _TEXT,
    ast.Codec.MAC_ADDRESS: _TEXT,
    ast.Codec.SESSION_ID: _TEXT,
    ast.Codec.BASE64: _TEXT,
    ast.Codec.IP_FILTER: _FILTER,
    ast.Codec.IP_ADDRESS: frozenset({ast.DataType.ADDRESS}),
    ast.Codec.ELEMENT: frozenset(ast.DataType),
}

# The octet counts a codec's layout allows, inclusive; None for no bound.
_OCTETS: dict[ast.Codec, tuple[int, int | None]] = {
    # At most 15 digits (ITU-T E.164), two per octet.
    ast.Codec.E164_TBCD: (1, 8),
    ast.Codec.PLMN_ID: (3, 3),
    ast.Codec.PLMN_ID_PREFIX: (3, None),
    # 63 octets encoded, a length octet before each label (TS 23.003 9.1.1).
    ast.Codec.APN_NI: (1, 62),
}

# The digits a digit-carrying codec allows.
_DIGITS: dict[ast.Codec, tuple[int, int | None]] = {
    ast.Codec.E164_TBCD: (1, 15),
    ast.Codec.DIGITS: (1, None),
}


def _apn_ni_problem(text: str) -> str | None:
    """Why `text` is no APN Network Identifier (TS 23.003 clause 9.1.1), or
    None."""
    if text == "*":
        return "the wild card '*', which a Network Identifier never is"
    if not _APN_NI.fullmatch(text):
        return (
            "not labels of letters, digits and hyphens, each beginning and"
            " ending with a letter or digit"
        )
    if len(text) > 62:
        return f"{len(text) + 1} octets encoded, not at most 63"
    folded = text.lower()
    if folded.startswith(("rac", "lac", "sgsn", "rnc")):
        return "begins with 'rac', 'lac', 'sgsn' or 'rnc'"
    if folded.rsplit(".", 1)[-1] == "gprs":
        return "ends in '.gprs'"
    return None


def codec_octets(codec: ast.Codec) -> tuple[int, int | None] | None:
    """The octet counts `codec`'s layout allows, or None where it bounds
    none."""
    return _OCTETS.get(codec)


def codec_digits(codec: ast.Codec) -> tuple[int, int | None] | None:
    """The digit counts a digit-carrying codec allows, or None for a codec
    carrying no digits."""
    return _DIGITS.get(codec)


def _tbcd_digits(payload: bytes) -> str | None:
    """A TBCD-string's decimal digits (TS 29.002 clause 17.7.8: the first
    digit in bits 1-4, "1111" filling bits 5-8 of the last octet after an odd
    count), or None if it is no such string of decimal digits."""
    found = []
    for index, octet in enumerate(payload):
        low, high = octet & 0x0F, octet >> 4
        if low > 9:
            return None
        found.append(str(low))
        if high == 0x0F and index == len(payload) - 1:
            break
        if high > 9:
            return None
        found.append(str(high))
    return "".join(found)


def _plmn_problem(payload: bytes) -> str | None:
    if len(payload) < 3:
        return f"a PLMN identity is 3 octets, not {len(payload)}"
    mcc = (payload[0] & 0x0F, payload[0] >> 4, payload[1] & 0x0F)
    mnc3, mnc = payload[1] >> 4, (payload[2] & 0x0F, payload[2] >> 4)
    if any(digit > 9 for digit in (*mcc, *mnc)):
        return "an MCC or MNC digit is no decimal digit"
    if mnc3 > 9 and mnc3 != 0x0F:
        return "MNC digit 3 is neither a digit nor the '1111' filler"
    return None


def _text(payload: bytes) -> str | None:
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        return None


_LABELS = re.compile(r"[^.]+(?:\.[^.]+)*")
# An APN's label (TS 23.003 clause 9.1): letters, digits and hyphens,
# beginning and ending with a letter or digit.
_APN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_APN_NI = re.compile(rf"{_APN_LABEL}(?:\.{_APN_LABEL})*")
_PLMN_DOMAIN = re.compile(r"mnc[0-9]{2,3}\.mcc[0-9]{3}\.3gppnetwork\.org", re.I)
_EPC_PLMN_DOMAIN = re.compile(r"epc\." + _PLMN_DOMAIN.pattern, re.I)
# Zero offset is positive: "ahead of or equal to UTC" takes "+".
_TIME_ZONE = re.compile(r"\+[0-9]+|-0*[1-9][0-9]*")
# RFC 4648 clause 4: groups of four, the last padded with "=".
_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_MAC_ADDRESS = re.compile(r"[0-9A-F]{2}(?:-[0-9A-F]{2}){5}")
# A host name's characters, RFC 6733 clause 4.3.1's DiameterIdentity being an
# FQDN in ASCII form, an IDN by its A-labels.
_HOST_CHARACTERS = re.compile(r"[A-Za-z0-9.-]+")


def _identity_problem(text: str) -> str | None:
    """Why `text` is no DiameterIdentity (RFC 6733 clause 4.3.1), as the
    Wireshark plugin's `identity_problem` says, in its order: the character
    set last, the weakest, since the clause says "FQDN" without spelling out
    its characters; None if it is one."""
    if not text:
        return "an empty DiameterIdentity"
    if len(text) > 255:
        return "a DiameterIdentity over 255 octets"
    for label in text.removesuffix(".").split("."):
        if not label:
            return "an empty label"
        if len(label) > 63:
            return "a label over 63 octets"
        if label.startswith("-") or label.endswith("-"):
            return "a label starting or ending in a hyphen"
    if not _HOST_CHARACTERS.fullmatch(text):
        return "a character no host name holds"
    return None


def _ip_filter_address(
    token: str, keywords: tuple[ast.IpFilterKeyword, ...]
) -> str | None:
    """Why `token` is no IPFilterRule address: one of `keywords` (`any`,
    `assigned`), or an IPv4 or IPv6 number with an optional mask width
    valid for its version."""
    if token in ast.IpFilterKeyword:
        if token in keywords:
            return None
        return f"the keyword {token!r} is used"
    number, slash, bits = token.partition("/")
    if "%" in number:
        return f"{token!r} is no address, 'any' or 'assigned'"
    try:
        address = ipaddress.ip_address(number)
    except ValueError:
        return f"{token!r} is no address, 'any' or 'assigned'"
    if slash:
        width = 32 if address.version == 4 else 128
        if not bits.isdigit() or not 0 <= int(bits) <= width:
            return f"{token!r} has no mask width 0 to {width}"
    return None


def _ip_filter_ports(token: str) -> bool:
    """Whether `token` is a list of ports and port ranges, 0 to 65535."""
    for part in token.split(","):
        low, dash, high = part.partition("-")
        if not low.isdigit() or (dash and not high.isdigit()):
            return False
        if int(low) > 65535 or (dash and not int(low) <= int(high) <= 65535):
            return False
    return True


_NO_RESTRICTIONS = ast.IpFilter.model_construct()


def _ip_filter_problem(text: str, restrictions: ast.IpFilter | None) -> str | None:
    """Why `text` is no IPFilterRule (RFC 6733 clause 4.3.1) as the
    documents restrict it: `permit`, a direction, a protocol number or
    `ip`, `from` a source and `to` a destination, each an address and
    optional ports, no options and no `!`; and as `restrictions` restrict
    it further, its direction, each end's keywords and the form of its
    ports."""
    if restrictions is None:
        restrictions = _NO_RESTRICTIONS
    if "!" in text:
        return "the invert modifier '!' is used"
    tokens = text.split()
    if not tokens or tokens[0] != "permit":
        return "the action is not 'permit'"
    direction = restrictions.direction
    if len(tokens) < 2 or tokens[1] not in ast.IpFilterDirection:
        return "no direction 'in' or 'out'"
    if direction is not None and tokens[1] != direction:
        return f"the direction is not {str(direction)!r}"
    if len(tokens) < 3 or not (
        tokens[2] == "ip" or (tokens[2].isdigit() and int(tokens[2]) <= 255)
    ):
        return "no protocol number or 'ip'"
    position = 3
    for keyword, end, name in (
        ("from", restrictions.source, "source"),
        ("to", restrictions.destination, "destination"),
    ):
        if len(tokens) <= position or tokens[position] != keyword:
            return f"no '{keyword}'"
        if len(tokens) <= position + 1:
            return f"no address after '{keyword}'"
        problem = _ip_filter_address(tokens[position + 1], end.keywords)
        if problem is not None:
            return f"{problem} as the {name}"
        position += 2
        if position < len(tokens) and tokens[position] != "to":
            ports = tokens[position]
            if not _ip_filter_ports(ports):
                if keyword == "to":
                    return "options are used"
                return f"{ports!r} are no ports"
            if end.ports is ast.IpFilterPorts.PORT and not ports.isdigit():
                return f"the {name} port {ports!r} is a list or range"
            if end.ports is ast.IpFilterPorts.PORT_OR_RANGE and "," in ports:
                return f"the {name} port {ports!r} is a list"
            position += 1
    if position != len(tokens):
        return "options are used"
    return None


def codec_problem(
    codec: ast.Codec, payload: bytes, restrictions: ast.IpFilter | None = None
) -> str | None:
    """Why `payload` is not laid out as `codec` says, or None if it is, or
    if `codec` is an `element`, whose layout `element_problem` checks; an
    `ip-filter` as its rule's `restrictions` restrict it further."""
    match codec:
        case ast.Codec.E164_TBCD:
            if not 1 <= len(payload) <= 8:
                return f"a TBCD E.164 number is 1 to 8 octets, not {len(payload)}"
            digits = _tbcd_digits(payload)
            if digits is None:
                return (
                    "not a TBCD-string of decimal digits, '1111' filling only"
                    " the last octet's bits 5-8"
                )
            if len(digits) > 15:
                return f"an E.164 number has at most 15 digits, not {len(digits)}"
            return None
        case ast.Codec.PLMN_ID:
            if len(payload) != 3:
                return f"a PLMN identity is 3 octets, not {len(payload)}"
            return _plmn_problem(payload)
        case ast.Codec.PLMN_ID_PREFIX:
            return _plmn_problem(payload)
        case ast.Codec.IP_ADDRESS:
            if len(payload) < 2:
                return "an Address has a 2-octet family"
            family, size = int.from_bytes(payload[:2], "big"), len(payload) - 2
            if (family, size) not in ((1, 4), (2, 16)):
                return f"not an IPv4 or IPv6 address (family {family}, {size} octets)"
            return None
        case ast.Codec.ELEMENT:
            return None
    text = _text(payload)
    if text is None:
        return "not UTF-8 text"
    match codec:
        case ast.Codec.DIGITS:
            ok = bool(text) and all("0" <= char <= "9" for char in text)
            return None if ok else "not decimal digits"
        case ast.Codec.LABELS:
            return None if _LABELS.fullmatch(text) else "not labels separated by dots"
        case ast.Codec.APN:
            ok = text == "*" or _LABELS.fullmatch(text)
            return None if ok else "neither labels separated by dots nor '*'"
        case ast.Codec.APN_NI:
            return _apn_ni_problem(text)
        case ast.Codec.PLMN_DOMAIN:
            ok = _PLMN_DOMAIN.fullmatch(text)
            return None if ok else "not mnc<MNC>.mcc<MCC>.3gppnetwork.org"
        case ast.Codec.EPC_PLMN_DOMAIN:
            ok = _EPC_PLMN_DOMAIN.fullmatch(text)
            return None if ok else "not epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org"
        case ast.Codec.TIME_ZONE:
            ok = _TIME_ZONE.fullmatch(text)
            if ok:
                return None
            if re.fullmatch(r"-0+", text):
                return "a zero offset signed -, which UTC itself takes as +"
            return "not a sign and a number of 15 minutes"
        case ast.Codec.BASE64:
            ok = _BASE64.fullmatch(text)
            return (
                None if ok else "not base64: groups of four, the last padded with '='"
            )
        case ast.Codec.MAC_ADDRESS:
            ok = _MAC_ADDRESS.fullmatch(text)
            return None if ok else "not six upper-case hexadecimal octets joined by '-'"
        case ast.Codec.SESSION_ID:
            sender, delimiter, remainder = text.partition(";")
            problem = _identity_problem(sender)
            if problem is not None:
                return f"not begun by its sender's: {problem}"
            if not delimiter:
                return "no ';' after its sender's identity"
            return None if remainder else "nothing after its sender's identity's ';'"
        case ast.Codec.IP_FILTER:
            return _ip_filter_problem(text, restrictions)
    raise AssertionError(codec)


def element_of(rule: ast.EncodingRule) -> elements.Element | None:
    """The registry's entry for the element an `encoding element` rule
    names, or None for another codec or an element it does not have."""
    return elements.of_rule(rule)


def element_problem(
    rule: ast.EncodingRule, payload: bytes, data_type: ast.DataType | None = None
) -> str | None:
    """Why `payload`, of `data_type`, is not the element `rule` names, as
    far as the registry checks it; None if it is, or where the registry has
    no entry or its entry checks nothing."""
    found = element_of(rule)
    return None if found is None else elements.problem(found, payload, data_type)


def digit_count(codec: ast.Codec, payload: bytes) -> int | None:
    """The digits `payload` carries under `codec`, or None where it carries
    none or is malformed."""
    if codec is ast.Codec.E164_TBCD:
        digits = _tbcd_digits(payload)
        return None if digits is None else len(digits)
    if codec is ast.Codec.DIGITS and codec_problem(codec, payload) is None:
        return len(payload)
    return None


_INTEGERS = {
    ast.DataType.INTEGER32: (4, True),
    ast.DataType.INTEGER64: (8, True),
    ast.DataType.UNSIGNED32: (4, False),
    ast.DataType.UNSIGNED64: (8, False),
    ast.DataType.ENUMERATED: (4, True),
}


def integer_value(data_type: ast.DataType, payload: bytes) -> int | None:
    """The integer an integer-typed payload holds (an Enumerated is an
    Integer32), or None for another type or a wrong length."""
    found = _INTEGERS.get(data_type)
    if found is None or len(payload) != found[0]:
        return None
    return int.from_bytes(payload, "big", signed=found[1])


def integer_bounds(data_type: ast.DataType) -> tuple[int, int] | None:
    """The values an integer type holds, or None for another type."""
    found = _INTEGERS.get(data_type)
    if found is None:
        return None
    bits = found[0] * 8
    return (-(2 ** (bits - 1)), 2 ** (bits - 1) - 1) if found[1] else (0, 2**bits - 1)


def time_value(payload: bytes) -> int | None:
    """A Time payload's seconds since 1900-01-01 00:00 UTC (RFC 6733 clause
    4.3.1), the era read by RFC 4330 clause 3's rule, which 4.3.1 makes
    mandatory: a value with its top bit clear is of era 1, from 2036-02-07
    06:28:16; None for a payload not 4 octets long."""
    if len(payload) != 4:
        return None
    seconds = int.from_bytes(payload, "big")
    return seconds if seconds >= 2**31 else seconds + 2**32


def ordered(data_type: ast.DataType, payload: bytes) -> int | None:
    """The number an ordered comparison reads of a payload: an integer
    type's value, a Time's seconds (`time_value`); None for another type or
    a malformed payload. A Float is compared by nothing."""
    if data_type is ast.DataType.TIME:
        return time_value(payload)
    return integer_value(data_type, payload)


def bits_value(data_type: ast.DataType, payload: bytes) -> int | None:
    """The number a `bits` rule reads its bits from: the payload's octets as
    one unsigned big-endian number, bit 0 the last octet's least
    significant, whatever its type (an Integer32 of -1 has bits 0 to 31
    set), its width 8 bits an octet; None for a type no bits are read of or
    an integer of the wrong length."""
    if data_type is ast.DataType.OCTET_STRING:
        return int.from_bytes(payload, "big")
    if integer_value(data_type, payload) is None:
        return None
    return int.from_bytes(payload, "big")


def bits_problem(
    relation: ast.BitsRelation, bits: Sequence[int], value: int, width: int
) -> str | None:
    """Why a `bits` rule of `relation` on `bits` does not hold of the bits of
    `value`, an unsigned number `width` bits wide (`bits_value`), or None
    if it does. A bit at or beyond the width is clear."""
    held = [bit for bit in bits if value >> bit & 1]
    named = ", ".join(map(str, bits))
    match relation:
        case ast.BitsRelation.AT_MOST_ONE if len(held) > 1:
            return f"bits {', '.join(map(str, held))} are all set"
        case ast.BitsRelation.AT_LEAST_ONE if not held:
            return f"none of bits {named} is set"
        case ast.BitsRelation.SET if len(held) < len(bits):
            unset = [bit for bit in bits if bit not in held]
            return f"bits {', '.join(map(str, unset))} are clear"
        case ast.BitsRelation.CLEAR if held:
            return f"bits {', '.join(map(str, held))} are set"
        case ast.BitsRelation.ONLY:
            others = [
                bit for bit in range(width) if value >> bit & 1 and bit not in bits
            ]
            if others:
                return f"bits {', '.join(map(str, others))} are set, not only {named}"
    return None


class Check(NamedTuple):
    """Whether a rule holds of a payload: True, False with the reason, or
    None where the payload alone cannot tell; `needs_request` where that is
    because the rule reads the request and none was given."""

    holds: bool | None
    reason: str | None = None
    needs_request: bool = False


_NEEDS_REQUEST = Check(None, "reads the request, which was not given", True)


@dataclasses.dataclass(frozen=True)
class Avp:
    """An AVP of a message as `holds` reads it: its name, the one the rule's
    document gives its code and vendor (an AVP another document names alike
    is another AVP, and not to be given that name), and data type, its
    payload, and a grouped AVP's `members`, and the numbers its values,
    result codes and bits are named by, which a condition may name.
    `framed` is False for a grouped AVP whose payload does not frame as
    AVPs: what `members` holds of it is not all it may hold. A path reads a
    grouped AVP's `members`, those its `payload` frames, in order, each with
    its own payload, or where no `payload` is given all it holds; members
    other than the payload's, or none of a payload that is not empty, leave
    what it holds unknown. Comparing its value needs its `payload` too, and
    that it frames to full depth: `framed`, and each member's type, of it
    and of each grouped member. `flags` is its header's flags octet, which
    a `flag` rule reads. `depth` is how many grouped AVPs of its message hold
    it, 0 at the top level; its members' follow from it. What a grouped AVP
    holds is not known where `MAX_DEPTH` hold that one."""

    name: str
    data_type: ast.DataType | None = None
    payload: bytes = b""
    members: tuple[Avp, ...] = ()
    values: Mapping[str, int] = dataclasses.field(default_factory=dict)
    bits: Mapping[str, int] = dataclasses.field(default_factory=dict)
    framed: bool = True
    flags: int = 0
    depth: int = 0


@dataclasses.dataclass(frozen=True)
class Message:
    """The message holding the AVP a rule is checked on, as a rule reading
    `@header/` or `@message/` reads it: its header's flags octet, command
    code and application id as the wire carries them, and its top-level
    AVPs. `complete` is False where they may not be all it holds, as a
    `Request`'s."""

    flags: int
    code: int
    application: int
    avps: Sequence[Avp] = ()
    complete: bool = True


@dataclasses.dataclass(frozen=True)
class Request:
    """The request an answer's rules read (`request/`): its top-level AVPs,
    and whether they are all it holds. `complete` is False where they may
    not be: the capture holds less of the request than its header's
    length says (cut anywhere, at an AVP's end too), or its top level does
    not frame as AVPs. An AVP a rule looks for there and does not find is
    then not known to be absent, nor is a count over it known; a value
    read there may still prove a rule broken. A sequence of AVPs given
    instead is a complete request's."""

    avps: Sequence[Avp] = ()
    complete: bool = True


# A request as `holds` takes it: its AVPs, all it holds, or a `Request`.
type Asked = Sequence[Avp] | Request


@dataclasses.dataclass(frozen=True)
class Run:
    """The run of AVPs holding the AVP a rule is on, its scope: the AVPs, and
    whether they are all it holds. `complete` is False of a message's top
    level where they may not be: the capture holds less of the message than
    its header's length says (cut anywhere, at an AVP's end too), or its top
    level does not frame as AVPs. What it lacks is then not known to be
    absent, nor is a count over it known; a value read in it may still prove
    a rule broken. A sequence of AVPs given instead is a complete run."""

    avps: Sequence[Avp] = ()
    complete: bool = True


@dataclasses.dataclass(frozen=True)
class _Bound(Run):
    """A run as a rule on one AVP of it reads it: of the name `own` that
    instance alone, whatever else the run may hold."""

    own: str | None = None


# A scope as `holds` takes it: its AVPs, all it holds, or a `Run`.
type Scope = Sequence[Avp] | Run


# The header's flags (RFC 6733 section 3) by the field naming them.
_HEADER_FLAGS = {"R": 0x80, "P": 0x40, "E": 0x20, "T": 0x10}

_NEEDS_MESSAGE = Check(None, "reads the message, which was not given")


def _reached(
    reference: ast.Reference,
    scope: Scope,
    request: Asked | None,
    message: Message | None = None,
) -> tuple[list[Avp], bool]:
    """The AVPs `reference` names: of `scope`, of the request's or of the
    message's top level, and on through each grouped AVP's members, every
    one of each name, each step's instances those its selector keeps; and
    whether it may name more: the request, the message or the scope is not
    `complete`, a grouped AVP it passes through does not frame (none of its
    members is read, not even those before the octets that do not frame),
    or its members are not those its payload holds (`_inside`), or a
    selector cannot tell of an instance.
    Failed-AVP is never read into."""
    unknown = False
    if reference.root is ast.Root.REQUEST:
        if isinstance(request, Request):
            # What a request the capture holds in part may hold beyond.
            found = list(request.avps)
            unknown = not request.complete
        else:
            found = list(request or ())
    elif reference.root is ast.Root.MESSAGE:
        found = list(() if message is None else message.avps)
        unknown = message is not None and not message.complete
    elif isinstance(scope, Run):
        found = list(scope.avps)
        own = scope.own if isinstance(scope, _Bound) else None
        unknown = not scope.complete and reference.path[0] != own
    else:
        found = list(scope)
    selected = {each.step: each.tests for each in reference.where}
    for depth, name in enumerate(reference.path):
        if depth:
            inside = [_inside(avp) for avp in found if avp.name != _FAILED_AVP]
            unknown = unknown or None in inside
            found = [member for members in inside for member in members or ()]
        found = [avp for avp in found if avp.name == name]
        if depth in selected:
            # The instances a selector keeps; one it cannot tell of leaves
            # what the path names unknown.
            kept = []
            for avp in found:
                verdict = _selected(avp, selected[depth])
                if verdict:
                    kept.append(avp)
                unknown = unknown or verdict is None
            found = kept
    return found, unknown


def _selected(avp: Avp, tests: Sequence[ast.Condition]) -> bool | None:
    """Whether a selector keeps an instance: each test, a condition on its
    members, holds (True), one does not (False), or None where none fails
    and one cannot be read, or its payload does not frame or its members are
    not known (`_inside`)."""
    inside = None if avp.name == _FAILED_AVP else _inside(avp)
    if inside is None:
        return None
    met: bool | None = True
    for test in tests:
        found = _condition_holds(test, inside, None)
        if found is not None and test.negated:
            found = not found
        if found is False:
            return False
        if found is None:
            met = None
    return met


_FAILED_AVP = "Failed-AVP"


class _Tested(Protocol):
    """A condition as the AST or the dictionary writes it."""

    @property
    def root(self) -> object: ...
    @property
    def path(self) -> tuple[str, ...]: ...
    @property
    def value(self) -> object: ...
    @property
    def negated(self) -> bool: ...


_FEATURE_LIST_ID = "Feature-List-ID"


def feature_list_id(conjunction: Iterable[_Tested], condition: _Tested) -> int | None:
    """The Feature-List-ID `conjunction` holds `condition`'s AVP beside: a
    condition of it, not negated, testing the Feature-List-ID of the same
    grouped AVP for a number (`Feature-List-ID = 1 and Feature-List bit
    "Update-Eff"`), which names the feature list a feature bit's name is
    read in; None where none does."""
    sibling = (*condition.path[:-1], _FEATURE_LIST_ID)
    # A selector on the grouped AVP holding it names the list:
    # `Supported-Features[Feature-List-ID = 1]/Feature-List bit X`.
    for selected in getattr(condition, "where", ()):
        if selected.step != len(condition.path) - 2:
            continue
        for test in selected.tests:
            if (
                test.path == (_FEATURE_LIST_ID,)
                and not test.negated
                and isinstance(test.value, int)
            ):
                return test.value
    for each in conjunction:
        if (
            each.root == condition.root
            and each.path == sibling
            and not each.negated
            and isinstance(each.value, int)
        ):
            return each.value
    return None


def feature_bits(
    name: str,
    lists: Iterable[tuple[int | None, Mapping[str, int]]],
    feature_list_id: int | None = None,
) -> tuple[int, ...]:
    """The bits `name` stands for among feature lists, each its
    Feature-List-ID and its features' names and bits (TS 29.229 clause
    6.3.29: a list is its application's, Vendor-Id's and Feature-List-ID's),
    in order: one where the name is the bit's of one feature list, or of
    several that agree, none where no list names it, and more where the
    lists disagree, a name no condition can read without saying which list
    it means. `feature_list_id`, where given, keeps the lists of that id,
    as `feature_list_id` reads it from the condition's conjunction."""
    return tuple(
        sorted(
            {
                features[name]
                for identifier, features in lists
                if name in features
                and (feature_list_id is None or identifier in (None, feature_list_id))
            }
        )
    )


def _number(value: int | str, names: Mapping[str, int]) -> int | None:
    return value if isinstance(value, int) else names.get(value)


# The types an octet literal is held to: OctetString and those derived from
# it (RFC 6733 sections 4.2 and 4.3).
OCTET_TYPES = frozenset(
    {
        ast.DataType.OCTET_STRING,
        ast.DataType.UTF8_STRING,
        ast.DataType.DIAMETER_IDENTITY,
        ast.DataType.DIAMETER_URI,
        ast.DataType.IP_FILTER_RULE,
        ast.DataType.QOS_FILTER_RULE,
        ast.DataType.ADDRESS,
    }
)


def items_hold(
    items: Sequence[ast.Item],
    data_type: ast.DataType | None,
    payload: bytes,
    names: Mapping[str, int] | None = None,
) -> bool | None:
    """Whether a payload of `data_type` meets one of a list's items: octet
    literals on an octet type (`OCTET_TYPES`), compared octet for octet;
    integers, names (`names`, its values' numbers) and ranges on an integer
    type. None where it cannot tell: a value not read, a name no number
    stands for, or a type the items are not held to."""
    if not items:
        return False
    if isinstance(items[0], ast.OctetLiteral):
        if data_type not in OCTET_TYPES:
            return None
        return any(
            isinstance(each, ast.OctetLiteral) and each.meets(payload) for each in items
        )
    value = None if data_type is None else integer_value(data_type, payload)
    if value is None:
        return None
    unknown = False
    for each in items:
        if isinstance(each, ast.ValueRange):
            if each.holds(value):
                return True
        elif isinstance(each, int | str):
            wanted = _number(each, names or {})
            if wanted is None:
                unknown = True
            elif wanted == value:
                return True
    return None if unknown else False


def items_text(items: Sequence[ast.Item]) -> str:
    """A list's items as a rule writes them."""
    return ", ".join(formatter.listed(each) for each in items)


def _header_holds(condition: ast.Condition, message: Message) -> bool:
    """Whether a condition on a header field holds: a flag set, or a number
    meeting its test."""
    field = condition.path[0]
    if field in _HEADER_FLAGS:
        return bool(message.flags & _HEADER_FLAGS[field])
    number = message.application if field == "Application-ID" else message.code
    return _number_holds(condition, number)


def _number_holds(condition: ast.Condition, number: int) -> bool:
    """Whether a header number or a count meets a condition's number test,
    `=` an integer or `in` integers and ranges."""
    if condition.values:
        return any(
            listed.holds(number)
            if isinstance(listed, ast.ValueRange)
            else number == listed
            for listed in condition.values
        )
    return number == condition.value


def _condition_holds(
    condition: ast.Condition,
    scope: Scope,
    request: Asked | None,
    message: Message | None = None,
) -> bool | None:
    """Whether `condition` holds: True, False, or None where a value it tests
    cannot be read, or a grouped AVP on its path does not frame. Of the AVPs
    it names, any meeting it does."""
    if condition.root is ast.Root.HEADER:
        return None if message is None else _header_holds(condition, message)
    found, unknown = _reached(condition, scope, request, message)
    if condition.count:
        # How many AVPs the path names, unknown where it passes through a
        # grouped AVP that does not frame.
        if unknown:
            return None
        return _number_holds(condition, len(found))
    if not found:
        return None if unknown else False
    if isinstance(condition.value, ast.Reference):
        # The same value as one the other path names, each read as its
        # type; one not read leaves the rest unknown.
        reached, hidden = _reached(condition.value, scope, request, message)
        unknown = unknown or hidden
        for avp in found:
            for other in reached:
                same = same_value(avp, other)
                if same:
                    return True
                unknown = unknown or same is None
        return None if unknown else False
    if condition.value is None and condition.bit is None and not condition.values:
        return True
    for avp in found:
        value = (
            None if avp.data_type is None else integer_value(avp.data_type, avp.payload)
        )
        listed = condition.values or (
            (condition.value,) if isinstance(condition.value, ast.OctetLiteral) else ()
        )
        if listed:
            # As `Foo = A or Foo = B` would hold: any listed value met is
            # enough, and one not read leaves the rest unknown.
            met = items_hold(listed, avp.data_type, avp.payload, avp.values)
            if met:
                return True
            unknown = unknown or met is None
            continue
        wanted = (
            _number(condition.value, avp.values)
            if isinstance(condition.value, int | str)
            else None
            if condition.bit is None
            else _number(condition.bit, avp.bits)
        )
        if value is None or wanted is None:
            unknown = True
        elif condition.value is not None:
            if value == wanted:
                return True
        # A bit of the payload's octets, read unsigned (`bits_value`).
        elif int.from_bytes(avp.payload, "big") >> wanted & 1:
            return True
    return None if unknown else False


def _any_holds(
    alternatives: Sequence[Sequence[ast.Condition]],
    scope: Scope,
    request: Asked | None,
    message: Message | None = None,
) -> bool | None:
    """Whether one of `alternatives` holds, each when every condition of it
    does, a negated one when it does not; None where that rests on a value
    not read."""
    unknown = False
    for conjunction in alternatives:
        met: bool | None = True
        for condition in conjunction:
            found = _condition_holds(condition, scope, request, message)
            if found is not None and condition.negated:
                found = not found
            if found is False:
                met = False
                break
            if found is None:
                met = None
        if met:
            return True
        unknown = unknown or met is None
    return None if unknown else False


def holds(
    rule: ast.ConstraintRule,
    avp: str,
    scope: Scope,
    request: Asked | None = None,
    message: Message | None = None,
    codec: ast.Codec | None = None,
) -> Check:
    """Whether a predicate, an `absent`, `present` or `occurs`, a `values`,
    an `equals`, a `flag` or a `members total` rule on the AVP named `avp`
    holds of `scope`, the run of AVPs
    holding it (its command's, or its grouped AVP's members; a `Run` where
    they may not be all it holds) and, for a rule
    reading the request, of `request`, the request's AVPs. With no request,
    such a rule is not evaluated (`needs_request`). A rule reading
    `@header/` or `@message/` reads `message`, the message holding the AVP,
    and with none given is not evaluated. Another kind is None: `check`
    reads it.
    The rule holds of each AVP of the name, a path starting at the name
    reading that one alone, and an `equals` rule holds it to every AVP its
    path names. A value rule after `if` holds of the instance's payload
    where a condition holds, a `digits` length counting with `codec`
    (`digit_codec`). Of a scope that may hold more than it gives (a `Run`
    not `complete`, or the `avps` of a `message` that is not), only what is
    read in it breaks a rule, and one nothing breaks is not known to hold."""
    if ast.reads_request(rule) and request is None:
        return _NEEDS_REQUEST
    if (ast.reads_header(rule) or ast.reads_message(rule)) and message is None:
        return _NEEDS_MESSAGE
    run = _run(scope, message)
    # What a rule nothing read breaks is: of a run that may hold more,
    # unknown.
    unbroken = Check(True if run.complete else None)
    instances = [each for each in run.avps if each.name == avp]
    if isinstance(rule, ast.AbsentRule):
        return unbroken if not instances else Check(False, "not allowed")
    if isinstance(rule, ast.PresentRule):
        if instances:
            return Check(True)
        return Check(False, f"missing {avp}") if run.complete else unbroken
    if isinstance(rule, ast.OccursRule):
        met = (
            _any_holds(rule.conditions, run, request, message)
            if rule.conditions
            else True
        )
        if met is False:
            return Check(True)
        if _within(len(instances), rule.low, rule.high):
            return unbroken
        if met is None:
            return Check(None)
        if not run.complete and _within(len(instances), None, rule.high):
            # Too few read, of a run that may hold more.
            return Check(None)
        said = f"{len(instances)} instances, not {_bounds(rule.low, rule.high)}"
        if rule.conditions:
            said += f", with {formatter.conditions(rule.conditions)}"
        return Check(False, said)
    if not instances:
        if not run.complete:
            # The AVP is not known to be absent.
            return Check(None)
        return _holds_of(rule, avp, run, request, None, message, codec)
    # Each instance in turn, a path starting at the AVP's name reading that
    # one alone: every Multiple-Services-Credit-Control of an initial
    # request holds a Requested-Service-Unit (RFC 4006 section 5.2).
    unknown = None
    for instance in instances:
        bound = _Bound(
            [each for each in run.avps if each.name != avp or each is instance],
            run.complete,
            avp,
        )
        found = _holds_of(rule, avp, bound, request, instance, message, codec)
        if found.holds is False:
            return found
        if found.holds is None:
            unknown = found
    return unknown or unbroken


def _run(scope: Scope, message: Message | None) -> Run:
    """A scope as a `Run`: one that is `message`'s own `avps` as complete as
    the message."""
    if isinstance(scope, Run):
        return scope
    whole = message is None or scope is not message.avps or message.complete
    return Run(scope, whole)


def unique(avp: str, groups: Scope) -> Check:
    """Whether a `unique` rule on the AVP named `avp` holds of `groups`, the
    grouped AVPs its scope names in one body, in order: the instances of
    `; Within:` G beside each other in one run, or of a command path's last
    step beside each other in the one before it, which a caller picks (a
    path's every grouped AVP framing, as the plugin does). No instance of
    `avp` in one holds a value an instance in an earlier one holds, each
    read as its type octet for octet (`same_value`); instances in one group
    are not compared. A group whose payload does not frame or whose members
    are not known (`_inside`), or a value not readable as its type, is not
    read, leaving it unknown where nothing read
    breaks it, as groups of a `Run` not `complete` do. The plugin's core
    reads it so (`check_unique`)."""
    seen: list[Avp] = []
    run = _run(groups, None)
    unknown = not run.complete
    for group in run.avps:
        inside = _inside(group)
        if inside is None:
            unknown = True
            continue
        here = []
        for member in inside:
            if member.name != avp:
                continue
            if not _read(member):
                unknown = True
                continue
            if any(same_value(member, other) for other in seen):
                return Check(False, f"same as in another {group.name} beside it")
            here.append(member)
        seen.extend(here)
    return Check(None) if unknown else Check(True)


def _holds_of(
    rule: ast.ConstraintRule,
    avp: str,
    scope: Run,
    request: Asked | None,
    subject: Avp | None,
    message: Message | None = None,
    codec: ast.Codec | None = None,
) -> Check:
    """`holds` of one instance of the AVP, `subject`, the only one of its
    name `scope` holds, or of none."""
    if isinstance(rule, _GUARDED) and rule.conditions:
        # A value rule after `if`: where a condition holds, of the
        # instance's payload; where none does, it holds.
        if subject is None:
            return Check(True)
        met = _any_holds(rule.conditions, scope, request, message)
        if met is False:
            return Check(True)
        if met is None:
            return Check(None)
        bare = rule.model_copy(update={"conditions": ()})
        if isinstance(bare, ast.EqualsRule | ast.RelationRule):
            return _holds_of(bare, avp, scope, request, subject, message)
        if subject.data_type is None:
            return Check(None)
        return check(
            bare, subject.payload, subject.data_type, codec, names=subject.values
        )
    match rule:
        case ast.EqualsRule() | ast.RelationRule():
            if subject is None:
                return Check(True)
            return _related(rule, subject, scope, request, message)
        case ast.FlagRule():
            if subject is None:
                return Check(True)
            met = (
                _any_holds(rule.conditions, scope, request, message)
                if rule.conditions
                else True
            )
            if met is False:
                return Check(True)
            if met is None:
                return Check(None)
            problem, unknown = _flag_problem(rule, subject, subject.name)
            if problem is None and unknown:
                return Check(None)
            return Check(problem is None, problem)
        case ast.MembersTotalRule():
            if subject is None:
                return Check(True)
            met = (
                _any_holds(rule.conditions, scope, request, message)
                if rule.conditions
                else True
            )
            if met is False:
                return Check(True)
            # Of a Grouped AVP alone; one whose payload does not frame may
            # hold more than was read, and one of no known members any number.
            inside = _inside(subject)
            if subject.data_type is not ast.DataType.GROUPED or inside is None:
                return Check(None)
            count = len(inside)
            if _within(count, rule.low, rule.high):
                return Check(True)
            if met is None:
                return Check(None)
            said = f"{count} members, not {_bounds(rule.low, rule.high)}"
            if rule.conditions:
                said += f", with {formatter.conditions(rule.conditions)}"
            return Check(False, said)
        case ast.ValuesRule() if not rule.conditions:
            met = True
        case ast.PredicateRule() | ast.ValuesRule():
            met = _any_holds(rule.conditions, scope, request, message)
        case _:
            return Check(None)
    said = formatter.conditions(rule.conditions)
    match rule:
        case ast.PredicateRule(kind=ast.PredicateKind.PRESENT_IF) if (
            met and subject is None
        ):
            return Check(False, f"missing {avp}, required with {said}")
        case ast.PredicateRule(
            kind=ast.PredicateKind.ABSENT_IF | ast.PredicateKind.EXCLUDES
        ) if met and subject is not None:
            return Check(False, f"not allowed with {said}")
        case ast.PredicateRule(kind=ast.PredicateKind.REQUIRES) if (
            subject is not None and met is False
        ):
            return Check(False, f"not allowed without {said}")
        case ast.ValuesRule() if met and subject is not None:
            allowed = items_hold(
                rule.values, subject.data_type, subject.payload, subject.values
            )
            if allowed is None:
                return Check(None)
            if not allowed:
                return Check(False, _values_reason(rule, subject, said))
    if met is None:
        return Check(None)
    return Check(True)


_M = 0x40

# The value rules that take conditions after `if`.
_GUARDED = (
    ast.LengthRule,
    ast.RangeRule,
    ast.ExcludeRule,
    ast.EncodingRule,
    ast.BitsRule,
    ast.EqualsRule,
    ast.RelationRule,
)

# The codecs a `digits` length counts with.
DIGIT_CODECS = frozenset({ast.Codec.E164_TBCD, ast.Codec.DIGITS})


class _Encoding(Protocol):
    """An encoding rule as the AST or the dictionary writes it."""

    @property
    def kind(self) -> str: ...
    @property
    def codec(self) -> ast.Codec | None: ...
    @property
    def conditions(self) -> Sequence[object]: ...


def digit_codec[R: _Encoding](
    rules: Iterable[R], met: Callable[[R], bool | None]
) -> ast.Codec | None:
    """The codec a `digits` length counts with at a place, among `rules`,
    every rule holding there: the one digit-carrying codec (`DIGIT_CODECS`)
    of its encodings that apply, unconditional ones and those whose
    conditions `met` says hold. None where none applies, two different ones
    do, or one's conditions cannot be read."""
    found: set[ast.Codec] = set()
    for rule in rules:
        codec = rule.codec
        if rule.kind != "encoding" or codec is None or codec not in DIGIT_CODECS:
            continue
        held = met(rule) if rule.conditions else True
        if held is None:
            return None
        if held:
            found.add(codec)
    return next(iter(found)) if len(found) == 1 else None


class _Rooted(Protocol):
    """A path or condition as the AST or the dictionary writes it."""

    @property
    def root(self) -> str | None: ...


class _Conditional(Protocol):
    """A rule as the AST or the dictionary writes it."""

    @property
    def kind(self) -> str: ...


# The kinds saying what an AVP's own value is.
_OWN_VALUE = frozenset(
    {"length", "range", "exclude", "encoding", "bits", "values"},
)


def general(rule: _Conditional) -> bool:
    """Whether `rule`, of a block with no scope on an AVP the block's document
    defines, says what the AVP's value is wherever the AVP goes, so that it
    holds also where a `* [ AVP ]` admits the AVP in a message of an
    application the document knows nothing of: a rule on the AVP's own
    payload whose conditions, where it has some, read nothing but the AVP.
    Any other such rule (its presence, its members, its M flag, a relation)
    may be what the document's own applications ask, and holds in their
    messages alone. The rule set classes such a rule of the defining
    document `format` by this (`ruleset._classify`,
    docs/wireshark-plugin.md#optional-avps)."""
    conditions: Iterable[Iterable[_Rooted]] = getattr(rule, "conditions", ())
    return rule.kind in _OWN_VALUE and all(
        each.root is None
        and getattr(getattr(each, "value", None), "root", None) is None
        for conjunction in conditions
        for each in conjunction
    )


_INTEGER_TYPES = frozenset(
    {
        ast.DataType.INTEGER32,
        ast.DataType.INTEGER64,
        ast.DataType.UNSIGNED32,
        ast.DataType.UNSIGNED64,
    }
)
# A header number or a count, which a relation compares as an integer.
NUMBER = "number"


def relation_type(
    word: str,
    subject: ast.DataType | None,
    target: ast.DataType | str | None,
) -> str | None:
    """How a relation `word` compares an AVP of type `subject` with a
    target of type `target`, an AVP's or `NUMBER`: `oct`, octet for octet;
    `int`, as exact integers; `time`, as Times; `addr`, as Addresses of one
    family. None where it compares nothing, which is not checked (the
    linter refuses it; docs/constraints.md#relations): two other types, or
    a type not known. `equals` with a path of the same type compares
    octets, as it did before the other words; of two integer types, the
    integers."""
    ordered = word in ("at-most", "at-least", "below")
    if target == NUMBER:
        if subject in _INTEGER_TYPES:
            return "int"
        if subject is ast.DataType.ENUMERATED and not ordered:
            return "int"
        return None
    if subject is not None and subject == target:
        if word == "equals":
            return "oct"
        if subject in (ast.DataType.FLOAT32, ast.DataType.FLOAT64):
            return None
        if subject is ast.DataType.GROUPED:
            return None
        if not ordered:
            return "oct"
        if subject in _INTEGER_TYPES:
            return "int"
        if subject is ast.DataType.TIME:
            return "time"
        if subject is ast.DataType.ADDRESS:
            return "addr"
        return None
    if subject in _INTEGER_TYPES and target in _INTEGER_TYPES:
        return "int"
    # Two other types, or one not known: compared by nothing.
    return None


def compared(word: str, how: str, subject: Avp, target: Avp | int) -> bool | None:
    """Whether `subject` stands to `target` as `word` says, compared as
    `how` (`relation_type`); None where a value cannot be read (`readable`,
    and a grouped AVP to full depth), or two Addresses are of different
    families or lengths."""
    other = target.payload if isinstance(target, Avp) else b""
    if how == "oct":
        if not (
            isinstance(target, Avp)
            and target.data_type == subject.data_type
            and _read(subject)
            and _read(target)
        ):
            return None
        same = subject.payload == other
        return same if word == "equals" else not same
    mine: int | None
    theirs: int | None
    if how == "addr":
        # One family, one length: the address octets, unsigned.
        if (
            len(subject.payload) < 2
            or subject.payload[:2] != other[:2]
            or len(subject.payload) != len(other)
        ):
            return None
        mine = int.from_bytes(subject.payload[2:], "big")
        theirs = int.from_bytes(other[2:], "big")
    else:
        assert subject.data_type is not None
        kind = ast.DataType.TIME if how == "time" else subject.data_type
        mine = ordered(kind, subject.payload)
        if isinstance(target, int):
            theirs = target
        else:
            assert target.data_type is not None
            theirs = ordered(
                ast.DataType.TIME if how == "time" else target.data_type, other
            )
    if mine is None or theirs is None:
        return None
    match word:
        case "equals":
            return mine == theirs
        case "differs":
            return mine != theirs
        case "at-most":
            return mine <= theirs
        case "at-least":
            return mine >= theirs
    return mine < theirs


def same_value(one: Avp, other: Avp) -> bool | None:
    """Whether two AVPs hold the same value, as a condition `X = Y` reads
    it and an `equals` rule does (`relation_type`, `compared`): of one type,
    octet for octet, each readable as that type; of two integer types, as
    integers; None where a value cannot be read, or for two other types or
    one not known, which compare nothing."""
    how = relation_type("equals", one.data_type, other.data_type)
    return None if how is None else compared("equals", how, one, other)


# The octets each fixed-size type's value is (RFC 6733 sections 4.2, 4.3).
_FIXED_SIZE = {
    ast.DataType.INTEGER32: 4,
    ast.DataType.INTEGER64: 8,
    ast.DataType.UNSIGNED32: 4,
    ast.DataType.UNSIGNED64: 8,
    ast.DataType.FLOAT32: 4,
    ast.DataType.FLOAT64: 8,
    ast.DataType.TIME: 4,
    ast.DataType.ENUMERATED: 4,
}


def readable(data_type: ast.DataType, payload: bytes) -> bool:
    """Whether a payload can be read as a value of `data_type`: a fixed-size
    type's of its size, an Address's holding its 2-octet family, a Grouped
    AVP's framing as AVPs (the members' payloads are not read: a message's
    AVPs, `Avp`, tell their types); every other type's octets are its
    value."""
    size = _FIXED_SIZE.get(data_type)
    if size is not None:
        return len(payload) == size
    if data_type is ast.DataType.GROUPED:
        return _split(payload) is not None
    return data_type is not ast.DataType.ADDRESS or len(payload) >= 2


def _split(payload: bytes) -> list[bytes] | None:
    """The data of each AVP a payload splits into, each padded, as RFC 6733
    section 4 lays them out; None where it does not."""
    found = []
    at = 0
    while at < len(payload):
        if len(payload) - at < 8:
            return None
        length = int.from_bytes(payload[at + 5 : at + 8], "big")
        header = 12 if payload[at + 4] & 0x80 else 8
        if length < header:
            return None
        found.append(payload[at + header : at + length])
        at += length + -length % 4
        if at > len(payload):
            return None
    return found


# How many grouped AVPs at most hold an AVP that is read, by any rule, here and
# by the Wireshark plugin's core, whose rules carry this number (`rules.depth`):
# what a grouped AVP held by that many holds is not known.
MAX_DEPTH = 32


def _inside(avp: Avp) -> Sequence[Avp] | None:
    """The AVPs a grouped AVP holds, each with its payload and depth: its
    `members`, where its payload frames those, in order, or it was given by them
    alone; None where what it holds is not known: its payload does not frame,
    it was given other members than its payload's (none of one that is not
    empty among them), or `MAX_DEPTH` grouped AVPs hold it. Every rule reading
    into an AVP does so by this, as by the core's `inside`."""
    grouped = avp.data_type in (None, ast.DataType.GROUPED)
    if not avp.framed or (grouped and avp.depth >= MAX_DEPTH):
        return None
    deeper = avp.depth + 1
    if not avp.payload or not grouped:
        return [dataclasses.replace(each, depth=deeper) for each in avp.members]
    parts = _split(avp.payload)
    if parts is None or len(parts) != len(avp.members):
        return None
    inside = []
    for member, part in zip(avp.members, parts, strict=True):
        if member.payload != part:
            if member.payload or not member.members:
                return None
            # Given by its members alone, its octets in this one's payload.
            member = dataclasses.replace(member, payload=part)
        inside.append(dataclasses.replace(member, depth=deeper))
    return inside


def _read(avp: Avp) -> bool:
    """Whether an AVP's value can be read (`readable`), to compare it: a
    grouped AVP's framing to full depth, its own payload and each grouped
    member's, every member given with its type (`_inside`), but
    Failed-AVP's own alone, which is never read into; one given by its
    `members` alone holds no octets to compare."""
    if avp.data_type is None or not readable(avp.data_type, avp.payload):
        return False
    if avp.data_type is not ast.DataType.GROUPED:
        return True
    if not avp.framed or (avp.members and not avp.payload):
        return False
    if avp.name == _FAILED_AVP:
        return avp.depth < MAX_DEPTH
    inside = _inside(avp)
    return inside is not None and all(
        member.data_type is not None
        and (member.data_type is not ast.DataType.GROUPED or _read(member))
        for member in inside
    )


# Why a relation is broken, by its word.
_RELATED = {
    "equals": "not the value of",
    "differs": "the value of",
    "at-most": "above the value of",
    "at-least": "below the value of",
    "below": "not below the value of",
}


def _related(
    rule: ast.EqualsRule | ast.RelationRule,
    subject: Avp,
    scope: Scope,
    request: Asked | None,
    message: Message | None,
) -> Check:
    """An `equals` or other relation rule on `subject`: against each value
    its target names, an AVP's, a header number or a count; a value proven
    to break it is a breach whatever else cannot be read."""
    reference = rule.reference
    targets: list[tuple[ast.DataType | str | None, Avp | int]]
    if reference.root is ast.Root.HEADER:
        assert message is not None
        field = reference.path[0]
        number = message.application if field == "Application-ID" else message.code
        targets = [(NUMBER, number)]
        unknown = False
    else:
        found, unknown = _reached(reference, scope, request, message)
        if reference.count:
            if unknown:
                return Check(None)
            targets = [(NUMBER, len(found))]
        else:
            targets = [(each.data_type, each) for each in found]
    for kind, target in targets:
        how = relation_type(rule.kind, subject.data_type, kind)
        held = None if how is None else compared(rule.kind, how, subject, target)
        if held is False:
            text = formatter.reference(reference)
            return Check(False, f"{_RELATED[rule.kind]} {text}")
        unknown = unknown or held is None
    return Check(None) if unknown else Check(True)


def _flag_problem(rule: ast.FlagRule, avp: Avp, path: str) -> tuple[str | None, bool]:
    """Why `avp`, at `path`, breaks a flag rule: its M flag, and with `deep`
    those of the AVPs framed inside it, down through each grouped member a
    caller typed (`members`), not into Failed-AVP nor a grouped AVP that
    does not frame; None where none does. And whether an AVP inside may
    break it that is not known: of a payload given without its members, or
    beyond `MAX_DEPTH` (`_inside`)."""
    if bool(avp.flags & _M) != rule.set:
        said = "clear, must be set" if rule.set else "set, must be clear"
        return f"{path}: M flag {said}", False
    if not rule.deep or not avp.framed or avp.name == _FAILED_AVP:
        return None, False
    inside = _inside(avp)
    unknown = inside is None
    for member in inside or ():
        problem, hidden = _flag_problem(rule, member, f"{path} > {member.name}")
        if problem is not None:
            return problem, False
        unknown = unknown or hidden
    return None, unknown


def _values_reason(rule: ast.ValuesRule, subject: Avp, said: str) -> str:
    """Why a values rule's AVP breaks it, as the plugin says it: its integer
    and the listed ones, or the octet literals it is none of."""
    listed = items_text(rule.values)
    if isinstance(rule.values[0], ast.OctetLiteral):
        reason = f"not {listed}"
    else:
        assert subject.data_type is not None
        reason = (
            f"{integer_value(subject.data_type, subject.payload)}, but only {listed}"
        )
    return f"{reason} with {said}" if rule.conditions else reason


def _within(count: int, low: int | None, high: int | None) -> bool:
    return (low is None or count >= low) and (high is None or count <= high)


def _bounds(low: int | None, high: int | None) -> str:
    if low == high:
        return str(low)
    if high is None:
        return f"at least {low}"
    if low is None:
        return f"at most {high}"
    return f"{low} to {high}"


def check(
    rule: ast.ConstraintRule,
    payload: bytes,
    data_type: ast.DataType,
    codec: ast.Codec | None = None,
    request: Asked | None = None,
    names: Mapping[str, int] | None = None,
) -> Check:
    """Whether `rule` holds of an AVP's data `payload`, the AVP being of
    `data_type` and, for a `digits` length, encoded as `codec`; a name an
    `exclude` or `values` rule lists stands for the number `names`, the
    AVP's values, gives it. A rule reading only the request, and no other
    AVP of the AVP's own message, is held to `request`, the request's AVPs,
    as `holds` holds it; with none given it is not evaluated
    (`needs_request`)."""
    if ast.reads_request(rule):
        if request is None:
            return _NEEDS_REQUEST
        if all(each.root is ast.Root.REQUEST for each in ast.references_of(rule)):
            own = Avp("", data_type, payload)
            return holds(rule, "", (own,), request, codec=codec)
        return Check(None)
    if isinstance(rule, _GUARDED) and rule.conditions:
        # Its conditions read other AVPs, which `holds` is given.
        return Check(None)
    match rule:
        case ast.LengthRule(unit=ast.LengthUnit.OCTETS):
            count = len(payload)
        case ast.LengthRule(unit=ast.LengthUnit.CHARACTERS):
            text = _text(payload)
            if text is None:
                return Check(False, "not UTF-8 text")
            count = len(text)
        case ast.LengthRule():
            found = None if codec is None else digit_count(codec, payload)
            if found is None:
                return Check(None)
            count = found
        case ast.ExcludeRule():
            for each in rule.values:
                if items_hold((each,), data_type, payload, names):
                    if isinstance(each, ast.OctetLiteral):
                        return Check(False, f"{formatter.listed(each)} is excluded")
                    return Check(
                        False, f"{integer_value(data_type, payload)} is excluded"
                    )
            if items_hold(rule.values, data_type, payload, names) is None:
                return Check(None)
            return Check(True)
        case ast.ValuesRule() if not rule.conditions:
            allowed = items_hold(rule.values, data_type, payload, names)
            if allowed is None:
                return Check(None)
            if allowed:
                return Check(True)
            return Check(False, _values_reason(rule, Avp("", data_type, payload), ""))
        case ast.RangeRule():
            value = integer_value(data_type, payload)
            if value is None:
                return Check(None)
            if _within(value, rule.low, rule.high):
                return Check(True)
            return Check(False, f"{value}, not {_bounds(rule.low, rule.high)}")
        case ast.EncodingRule():
            if rule.codec is ast.Codec.ELEMENT:
                found = element_of(rule)
                if found is None or not found.checks:
                    return Check(None)
                if found.integer and integer_value(data_type, payload) is None:
                    return Check(None)
                problem = elements.problem(found, payload, data_type)
                return Check(problem is None, problem)
            problem = codec_problem(rule.codec, payload, rule.filter)
            return Check(problem is None, problem)
        case ast.AbsentRule():
            # A payload is an AVP present.
            return Check(False, "not allowed")
        case ast.PresentRule():
            return Check(True)
        case ast.BitsRule():
            value = bits_value(data_type, payload)
            if value is None:
                return Check(None)
            problem = bits_problem(rule.relation, rule.bits, value, 8 * len(payload))
            return Check(problem is None, problem)
        case _:
            return Check(None)
    if _within(count, rule.low, rule.high):
        return Check(True)
    return Check(False, f"{count} {rule.unit}, not {_bounds(rule.low, rule.high)}")
