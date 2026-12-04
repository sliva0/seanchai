"""Relations, `differs`, `at-most`, `at-least`, `below` and `equals` of a
header number or a count, and `count(PATH)` conditions
(docs/constraints.md#relations), held alike by both checkers and the
vectors."""

import json
import shutil
import struct
import subprocess

import plugin_rules
import pytest
from click.testing import CliRunner
from seanchai_corpus import CORPUS_DIR

from seanchai import constraints, vectors
from seanchai.cli import main
from seanchai.dad import ast, formatter, parser
from seanchai.dad.ast import DataType
from seanchai.dad.parser import DadParseError
from seanchai.linter import lint


def _rule(line: str, command: str = "Example-Answer") -> ast.ConstraintRule:
    text = (
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n"
        f"; Command: {command}\n; Section: 7.3.1\n; Versions: *..*\n"
        f"> Read.\n    {line}\n"
    )
    (block,) = plugin_rules.rules_of(text)
    (found,) = block.rules
    return found


_APPLICATION_ID = (
    "equals @header/Application-ID if not @header/Command-Code in 257, 258, 274,"
    " 275 and not @header/Application-ID = 4294967295 or @header/Command-Code in"
    " 258, 274, 275 and not @header/Application-ID in 0, 4294967295"
)


@pytest.mark.parametrize(
    "line",
    [
        # Section 11.1's lines, and section 13.7's conversions.
        "equals count(SIP-Auth-Data-Item)",
        "at-most request/Maximum-Retransmission-Time",
        "at-least @message/Authorization-Lifetime if not MIP-MSA-Lifetime = 0",
        "differs Called-Party-Address",
        "below IP-Address-End",
        "equals @header/Application-ID if not @header/Command-Code = 257",
        "present-if count(Transfer-Policy) in 2..*",
        "present-if count(request/Subscription-Data/APN-Configuration) = 0",
        "at-most @message/Session-Timeout if not Authorization-Lifetime in 0,"
        " 4294967295 and not @message/Session-Timeout in 0, 4294967295",
        "at-least @message/Authorization-Lifetime if not MIP-MSA-Lifetime = 0 and"
        " not @message/Authorization-Lifetime = 4294967295",
        "equals @message/Origin-Host if Load-Type = HOST",
        _APPLICATION_ID,
        "equals @header/Command-Code",
        "absent-if not count(@message/Origin-Host) = 1",
    ],
)
def test_a_relation_or_count_reads_and_formats_back(line):
    command = (
        "Example-Request"
        if "@message" not in line and "request/" not in line
        else "Example-Answer"
    )
    scope = "" if "@message" in line else f"; Command: {command}\n"
    text = (
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n"
        f"{scope}; Section: 7.3.1\n; Versions: *..*\n> Read.\n    {line}\n"
    )
    (block,) = plugin_rules.rules_of(text)
    (rule,) = block.rules
    assert formatter.constraint_rule(rule) == line


def test_the_trees_of_a_relation_and_a_count():
    assert _rule("equals count(SIP-Auth-Data-Item)") == ast.EqualsRule(
        reference=ast.Reference(path=("SIP-Auth-Data-Item",), count=True)
    )
    assert _rule("at-most request/Maximum-Retransmission-Time") == ast.RelationRule(
        kind="at-most",
        reference=ast.Reference(
            root=ast.Root.REQUEST, path=("Maximum-Retransmission-Time",)
        ),
    )
    assert _rule("equals @header/Application-ID") == ast.EqualsRule(
        reference=ast.Reference(root=ast.Root.HEADER, path=("Application-ID",))
    )
    rule = _rule("present-if count(request/A/B) in 2..*")
    assert isinstance(rule, ast.PredicateRule)
    assert rule.conditions == (
        (
            ast.Condition(
                root=ast.Root.REQUEST,
                path=("A", "B"),
                count=True,
                values=(ast.ValueRange(low=2, high=None),),
            ),
        ),
    )
    assert ast.reads_request(rule)


@pytest.mark.parametrize(
    "line",
    [
        # `count` before anything but `(` names an AVP, as before.
        "requires count",
        "requires count = 5",
        "requires count/X",
        "requires not count",
    ],
)
def test_count_before_anything_but_a_parenthesis_is_a_name(line):
    rule = _rule(line, "Example-Request")
    assert not any(each.count for each in ast.conditions_of(rule))
    assert formatter.constraint_rule(rule) == line


@pytest.mark.parametrize(
    ("line", "said"),
    [
        ("requires count(X)", "is a number"),
        ("requires count(X) = A", "is a number"),
        ("requires count(X) bit 1", "is a number"),
        ('requires count(X) = text "a"', "is a number"),
        ("requires count(@header/R) = 1", "counts AVPs"),
        ("requires count(X = 1", r"ends with '\)'"),
        ("requires X = count(Y)", "stands as a condition's subject"),
        ("requires count(count(X)) = 1", "stands as a condition's subject"),
        ("equals @header/R", "is a flag"),
        ("differs @header/E", "is a flag"),
        ("at-most X Y", "malformed rule"),
        ("below", "malformed rule"),
        ("Differs X", "malformed rule"),
        ("requires X[Y", "ends with ']'"),
    ],
)
def test_a_malformed_relation_or_count_is_refused(line, said):
    with pytest.raises(DadParseError, match=said):
        parser.parse(
            "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
            "; Type: Interpreted Constraints\n; AVP: Example\n"
            "; Command: Example-Request\n; Section: 7.3.1\n"
            f"; Versions: *..*\n> Read.\n    {line}\n"
        )


def _linted(rules: str) -> list[str]:
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Message\n; Name: Lr-Request, LRR\n; Section: 6.1.1\n"
        "<Lr-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >\n"
        "        < Session-Id >\n        [ Lr-F ]\n        [ Lr-G ]\n"
        "        [ Lr-O ]\n        [ Lr-P ]\n        [ Lr-E ]\n        [ Lr-U ]\n"
        "        [ Lr-W ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Lr-F\n; Command: Lr-Request\n"
        "; Section: 6.1.1\n; Versions: 19.0.0\n> Read.\n"
        + "".join(f"    {line}\n" for line in rules.splitlines())
        + "\n\n; Type: AVP Table\n; Section: 6.2\n"
        "; Columns: Name   Code   Section   Type          Must   May\n"
        "Lr-F              1      6.2.1     Float32       V      M\n"
        "Lr-G              2      6.2.2     Float32       V      M\n"
        "Lr-O              3      6.2.3     OctetString   V      M\n"
        "Lr-P              4      6.2.4     OctetString   V      M\n"
        "Lr-E              5      6.2.5     Enumerated    V      M\n"
        "Lr-U              6      6.2.6     Unsigned32    V      M\n"
        "Lr-W              7      6.2.7     Unsigned64    V      M\n"
    )
    return [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]


def test_the_linter_refuses_what_a_relation_cannot_compare():
    found = _linted("differs Lr-G")
    assert any(
        f.startswith("constraint-type-mismatch")
        and "differs cannot compare Float32 with Float32" in f
        for f in found
    ), found
    assert not any("cannot compare" in f for f in _linted("equals Lr-G"))
    found = _linted("at-most Lr-O")
    assert any("at-most cannot compare Float32 with OctetString" in f for f in found)
    # A count is a number of AVPs, whatever their type.
    assert not any(
        f.startswith("constraint-type-mismatch")
        for f in _linted("absent-if count(Lr-O) in 2..*")
    )
    found = _linted("equals Lr-G\ndiffers Lr-G")
    assert any(
        f.startswith("constraint-contradiction") and "equals Lr-G and differs Lr-G" in f
        for f in found
    ), found


def test_the_linter_judges_relations_by_the_types_they_compare():
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Message\n; Name: Lr-Request, LRR\n; Section: 6.1.1\n"
        "<Lr-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >\n"
        "        < Session-Id >\n        [ Lr-E ]\n        [ Lr-U ]\n"
        "        [ Lr-W ]\n        [ Lr-O ]\n        [ Lr-P ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Lr-U\n; Command: Lr-Request\n"
        "; Section: 6.1.1\n; Versions: 19.0.0\n> Read.\n"
        "    at-most Lr-W\n    equals Lr-W\n    below @header/Command-Code\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Lr-E\n; Command: Lr-Request\n"
        "; Section: 6.1.1\n; Versions: 19.0.0\n> Read.\n"
        "    equals @header/Application-ID\n    at-least count(Lr-O)\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Lr-O\n; Command: Lr-Request\n"
        "; Section: 6.1.1\n; Versions: 19.0.0\n> Read.\n"
        "    differs Lr-P\n    below Lr-P\n\n\n"
        "; Type: Enumerated AVP\n; Name: Lr-E\n; Section: 6.2.5\n"
        "Lr-E ::= < Enumerated AVP header: 5 10415 >\n         A = 0\n\n\n"
        "; Type: AVP Table\n; Section: 6.2\n"
        "; Columns: Name   Code   Section   Type          Must   May\n"
        "Lr-O              3      6.2.3     OctetString   V      M\n"
        "Lr-P              4      6.2.4     OctetString   V      M\n"
        "Lr-E              5      6.2.5     Enumerated    V      M\n"
        "Lr-U              6      6.2.6     Unsigned32    V      M\n"
        "Lr-W              7      6.2.7     Unsigned64    V      M\n"
    )
    found = [
        f.message
        for f in lint(parser.parse(text))
        if f.rule == "constraint-type-mismatch"
    ]
    assert sorted(each.split(": ", 1)[-1] for each in found) == [
        "at-least cannot compare Enumerated with a count",
        "below cannot compare OctetString with OctetString",
    ], found


# A request of AVPs compared with each other, a header number and counts,
# and its answer, whose Rl-N is the number of the request's Rl-Item.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Relation-Request, RLR
; Section: 6.1.1
<Relation-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Rl-A ]
        [ Rl-B ]
        [ Rl-C ]
        [ Rl-D ]
        [ Rl-E ]
        [ Rl-F ]
        [ Rl-T ]
        [ Rl-T2 ]
        [ Rl-Ad ]
        [ Rl-Ad2 ]
        [ Rl-N ]
        *[ Rl-Item ]
        [ Rl-App ]
        [ Rl-M ]
        *[ Rl-G ]
        [ Rl-P ]
        [ Rl-Z ]
        [ Rl-Y ]
        [ Rl-Q ]
        *[ Rl-Item2 ]
        *[ AVP ]


; Type: Message
; Name: Relation-Answer, RLA
; Section: 6.1.2
<Relation-Answer> ::= < Diameter Header: 9, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        [ Rl-N ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Rl-G
; Section: 6.2.15
Rl-G ::= < AVP header: 15 10415 >
        [ Rl-V ]


; Type: Interpreted Constraints
; AVP: Rl-A
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It does not exceed Rl-B.
    at-most Rl-B


; Type: Interpreted Constraints
; AVP: Rl-C
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is below Rl-D.
    below Rl-D


; Type: Interpreted Constraints
; AVP: Rl-E
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It differs from Rl-F.
    differs Rl-F


; Type: Interpreted Constraints
; AVP: Rl-T
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is no earlier than Rl-T2.
    at-least Rl-T2


; Type: Interpreted Constraints
; AVP: Rl-Ad
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is below Rl-Ad2.
    below Rl-Ad2


; Type: Interpreted Constraints
; AVP: Rl-N
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is the number of Rl-Item.
    equals count(Rl-Item)


; Type: Interpreted Constraints
; AVP: Rl-App
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is the header's application.
    equals @header/Application-ID


; Type: Interpreted Constraints
; AVP: Rl-M
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It exceeds no Rl-V.
    at-most Rl-G/Rl-V


; Type: Interpreted Constraints
; AVP: Rl-P
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is absent beside two Rl-V or more.
    absent-if count(Rl-G/Rl-V) in 2..*


; Type: Interpreted Constraints
; AVP: Rl-Z
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is no less than Rl-Y.
    at-least Rl-Y


; Type: Interpreted Constraints
; AVP: Rl-Q
; Command: Relation-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is absent where no Rl-Item2 is.
    absent-if count(Rl-Item2) = 0


; Type: Interpreted Constraints
; AVP: Rl-N
; Command: Relation-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It is the number of the request's Rl-Item.
    equals count(request/Rl-Item)


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May
Rl-A              1      6.2.1     Unsigned32    V      M
Rl-B              2      6.2.2     Unsigned64    V      M
Rl-C              3      6.2.3     Unsigned64    V      M
Rl-D              4      6.2.4     Unsigned64    V      M
Rl-E              5      6.2.5     Integer64     V      M
Rl-F              6      6.2.6     Unsigned64    V      M
Rl-T              7      6.2.7     Time          V      M
Rl-T2             8      6.2.8     Time          V      M
Rl-Ad             9      6.2.9     Address       V      M
Rl-Ad2            10     6.2.10    Address       V      M
Rl-N              11     6.2.11    Unsigned32    V      M
Rl-Item           12     6.2.12    Unsigned32    V      M
Rl-App            13     6.2.13    Unsigned32    V      M
Rl-M              14     6.2.14    Unsigned32    V      M
Rl-G              15     6.2.15    Grouped       V      M
Rl-V              16     6.2.16    Unsigned32    V      M
Rl-P              17     6.2.17    Unsigned32    V      M
Rl-Z              18     6.2.18    Unsigned32    V      M
Rl-Y              19     6.2.19    Unsigned32    V      M
Rl-Q              20     6.2.20    Unsigned32    V      M
Rl-Item2          21     6.2.21    Unsigned32    V      M
"""
)

_U32 = struct.Struct("!I")
_U64 = struct.Struct("!Q")
_I64 = struct.Struct("!q")


def _avp(code: int, data: bytes) -> bytes:
    return plugin_rules.avp(code, data, flags=0)


def _u32(code: int, value: int) -> bytes:
    return _avp(code, _U32.pack(value))


def _u64(code: int, value: int) -> bytes:
    return _avp(code, _U64.pack(value))


def _rlr(*avps: bytes, application: int = 16777990) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.R | plugin_rules.P, application, *plugin_rules.base(), *avps
    )


def _rla(*avps: bytes) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.P, 16777990, *plugin_rules.base(realm=False), *avps
    )


_V4 = b"\x00\x01"
_V6 = b"\x00\x02"
_ITEM = _u32(12, 7)
_RLV = 2**53


def _g(value: bytes) -> bytes:
    return _avp(15, _avp(16, value))


# (the message, or answer and request, and the notes, as (rule, path, message))
_CASES = [
    (_rlr(_u32(1, 5), _u64(2, 5)), []),
    (
        _rlr(_u32(1, 6), _u64(2, 5)),
        [("constraint-at-most", "Rl-A", "above the value of Rl-B")],
    ),
    (_rlr(_u64(3, _RLV), _u64(4, _RLV + 1)), []),
    (
        _rlr(_u64(3, _RLV + 1), _u64(4, _RLV + 1)),
        [("constraint-below", "Rl-C", "not below the value of Rl-D")],
    ),
    # Integer64 -1 and Unsigned64 2^64 - 1 differ, whatever their octets.
    (_rlr(_avp(5, _I64.pack(-1)), _u64(6, 2**64 - 1)), []),
    (
        _rlr(_avp(5, _I64.pack(5)), _u64(6, 5)),
        [("constraint-differs", "Rl-E", "the value of Rl-F")],
    ),
    # 2036-02-07 06:28:16, era 1, after 06:28:15, era 0.
    (_rlr(_avp(7, b"\0\0\0\0"), _avp(8, b"\xff\xff\xff\xff")), []),
    (
        _rlr(_avp(7, b"\xff\xff\xff\xff"), _avp(8, b"\0\0\0\0")),
        [("constraint-at-least", "Rl-T", "below the value of Rl-T2")],
    ),
    # Two families: not compared.
    (_rlr(_avp(9, _V4 + bytes(4)), _avp(10, _V6 + bytes(16))), []),
    (_rlr(_avp(9, _V4 + b"\n\0\0\1"), _avp(10, _V4 + b"\n\0\0\2")), []),
    (
        _rlr(_avp(9, _V4 + b"\n\0\0\2"), _avp(10, _V4 + b"\n\0\0\1")),
        [("constraint-below", "Rl-Ad", "not below the value of Rl-Ad2")],
    ),
    (_rlr(_u32(11, 2), _ITEM, _ITEM), []),
    (
        _rlr(_u32(11, 1), _ITEM, _ITEM),
        [("constraint-equals", "Rl-N", "not the value of count(Rl-Item)")],
    ),
    (_rlr(_u32(11, 0)), []),
    (_rlr(_u32(13, 16777990)), []),
    (
        _rlr(_u32(13, 5)),
        [("constraint-equals", "Rl-App", "not the value of @header/Application-ID")],
    ),
    # One target proves the breach, another unread: noted.
    (
        _rlr(_u32(14, 5), _g(_U32.pack(3)), _g(b"\0\0\1")),
        [("constraint-at-most", "Rl-M", "above the value of Rl-G/Rl-V")],
    ),
    # None proves it, one unread: not checked.
    (_rlr(_u32(14, 5), _g(_U32.pack(9)), _g(b"\0\0\1")), []),
    (
        _rlr(_u32(17, 1), _g(_U32.pack(1)), _g(_U32.pack(2))),
        [("constraint-absent-if", "Rl-P", "not allowed with count(Rl-G/Rl-V) in 2..*")],
    ),
    (_rlr(_u32(17, 1), _g(_U32.pack(1))), []),
    # A grouped AVP that does not frame: the count is unknown.
    (_rlr(_u32(17, 1), _g(_U32.pack(1)), _avp(15, _avp(16, _U32.pack(1))[:-2])), []),
    (
        _rlr(_u32(20, 1)),
        [("constraint-absent-if", "Rl-Q", "not allowed with count(Rl-Item2) = 0")],
    ),
    (_rlr(_u32(20, 1), _u32(21, 1)), []),
    # The answer's count of the request's Rl-Item, with the request and not.
    (_rla(_u32(11, 1)), []),
    (
        (_rla(_u32(11, 1)), _rlr(_ITEM, _ITEM)),
        [("constraint-equals", "Rl-N", "not the value of count(request/Rl-Item)")],
    ),
    ((_rla(_u32(11, 2)), _rlr(_ITEM, _ITEM)), []),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_both_checkers_hold_relations_and_counts(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    judged = plugin_rules.judge(lua, rules, tmp_path, [case[0] for case in _CASES])
    for (message, notes), found in zip(_CASES, judged, strict=True):
        assert found.notes() == notes, (message, found.findings)
    # The answer read without its request leaves its rule unchecked.
    assert judged[-3].unchecked >= 1


def _a(name: str, data_type: DataType, payload: bytes) -> constraints.Avp:
    return constraints.Avp(name, data_type, payload)


def test_python_holds_relations_and_counts():
    def holds(avp: str, *run: constraints.Avp, request=None, application=16777990):
        rule = plugin_rules.rule(
            _DOCUMENT, avp, 1 if avp == "Rl-N" and request is not None else 0
        )
        message = constraints.Message(
            flags=0x80, code=9, application=application, avps=run
        )
        return constraints.holds(rule, avp, run, request, message)

    u32, u64 = DataType.UNSIGNED32, DataType.UNSIGNED64
    assert holds("Rl-A", _a("Rl-A", u32, _U32.pack(5)), _a("Rl-B", u64, _U64.pack(5)))
    found = holds("Rl-A", _a("Rl-A", u32, _U32.pack(6)), _a("Rl-B", u64, _U64.pack(5)))
    assert found == constraints.Check(False, "above the value of Rl-B")
    assert holds(
        "Rl-C", _a("Rl-C", u64, _U64.pack(_RLV)), _a("Rl-D", u64, _U64.pack(_RLV + 1))
    ).holds
    assert holds(
        "Rl-E",
        _a("Rl-E", DataType.INTEGER64, _I64.pack(-1)),
        _a("Rl-F", u64, _U64.pack(2**64 - 1)),
    ).holds
    time = DataType.TIME
    assert holds(
        "Rl-T", _a("Rl-T", time, b"\0\0\0\0"), _a("Rl-T2", time, b"\xff" * 4)
    ).holds
    address = DataType.ADDRESS
    assert (
        holds(
            "Rl-Ad",
            _a("Rl-Ad", address, _V4 + bytes(4)),
            _a("Rl-Ad2", address, _V6 + bytes(16)),
        ).holds
        is None
    )
    item = _a("Rl-Item", u32, _U32.pack(7))
    assert holds("Rl-N", _a("Rl-N", u32, _U32.pack(2)), item, item).holds
    assert not holds("Rl-N", _a("Rl-N", u32, _U32.pack(1)), item, item).holds
    assert holds("Rl-App", _a("Rl-App", u32, _U32.pack(16777990))).holds
    assert not holds("Rl-App", _a("Rl-App", u32, _U32.pack(5))).holds

    def group(payload: bytes, framed: bool = True) -> constraints.Avp:
        return constraints.Avp(
            "Rl-G", DataType.GROUPED, members=(_a("Rl-V", u32, payload),), framed=framed
        )

    m = _a("Rl-M", u32, _U32.pack(5))
    assert not holds("Rl-M", m, group(_U32.pack(3)), group(b"\0\0\1")).holds
    assert holds("Rl-M", m, group(_U32.pack(9)), group(b"\0\0\1")).holds is None
    p = _a("Rl-P", u32, _U32.pack(1))
    assert not holds("Rl-P", p, group(_U32.pack(1)), group(_U32.pack(2))).holds
    assert holds("Rl-P", p, group(_U32.pack(1))).holds
    assert holds("Rl-P", p, group(_U32.pack(1)), group(b"", framed=False)).holds is None
    # The answer's rule reads the request.
    answer = plugin_rules.rule(_DOCUMENT, "Rl-N", 1)
    run = [_a("Rl-N", u32, _U32.pack(1))]
    assert constraints.holds(answer, "Rl-N", run).needs_request
    assert not constraints.holds(answer, "Rl-N", run, [item, item]).holds


# Section 11.3's vectors, with the lead's ruling: a message whose header
# carries the relay application id, 0xffffffff, is exempt too.
@pytest.mark.parametrize(
    ("code", "application", "value", "holds"),
    [
        (275, 0, 2, True),  # RFC 4004's STR, header 0
        (258, 0, 9, True),  # RFC 5866's RAR, header 0
        (275, 2, 0, False),  # the same STR with its application's header
        (257, 0, 4, True),  # a CER
        (265, 1, 5, False),  # an AAR of another application
        (265, 0xFFFFFFFF, 1, True),  # relayed
        (265, 1, 1, True),
    ],
)
def test_the_application_id_rule_of_section_11_3(code, application, value, holds):
    rule = _rule(_APPLICATION_ID, "Example-Request")
    avp = _a("Auth-Application-Id", DataType.UNSIGNED32, _U32.pack(value))
    message = constraints.Message(flags=0x80, code=code, application=application)
    found = constraints.holds(rule, "Auth-Application-Id", [avp], message=message)
    assert found.holds is holds


def test_vectors_hold_and_break_relations_and_counts(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(_DOCUMENT, "utf-8")
    options = ["--corpus", str(corpus), "--application", "16777990"]
    for command in (
        ["vectors", *options, "-o", str(tmp_path / "v.json")],
        ["wireshark-plugin", *options, "--rules-only", "-o", str(tmp_path / "r.lua")],
    ):
        done = CliRunner().invoke(main, command)
        assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json((tmp_path / "v.json").read_text())
    ids = {v.id for v in found.vectors}
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    for what in (
        "RLR/negative/constraint-at-most/Rl-A/6.1.1",
        "RLR/negative/constraint-below/Rl-C/6.1.1",
        "RLR/negative/constraint-differs/Rl-E/6.1.1",
        "RLR/negative/constraint-at-least/Rl-T/6.1.1",
        "RLR/negative/constraint-below/Rl-Ad/6.1.1",
        "RLR/negative/constraint-equals/Rl-N/6.1.1",
        "RLR/negative/constraint-equals/Rl-App/6.1.1",
        "RLR/negative/constraint-absent-if/Rl-Q/6.1.1",
        "RLA/negative/constraint-equals/Rl-N/6.1.2",
    ):
        assert f"16777990/{what}" in ids, (what, sorted(ids), skipped)
    # Rl-Y is 0: nothing is below it.
    assert skipped[("16777990/RLR", "constraint-at-least/Rl-Z/6.1.1")] == (
        "no crossing value"
    )
    # A count through a grouped AVP is not recounted.
    assert skipped[("16777990/RLR", "constraint-absent-if/Rl-P/6.1.1")] == (
        "its conditions cannot be made to hold"
    )
    if not plugin_rules.LUAS:
        return
    lines = tmp_path / "lines.txt"
    lines.write_text(
        "".join(
            f"{v.octets}\t{v.request.octets if v.request else ''}\n"
            for v in found.vectors
        )
    )
    runner = tmp_path / "runner.lua"
    runner.write_text(plugin_rules._RUNNER, "utf-8")
    # Every Lua reports the same findings, in one order.
    seen = []
    for lua in plugin_rules.LUAS:
        done = subprocess.run(
            [
                lua,
                str(runner),
                str(plugin_rules.CORE),
                str(tmp_path / "r.lua"),
                str(lines),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        seen.append(done.stdout)
        for vector, line in zip(found.vectors, done.stdout.splitlines(), strict=True):
            judged = plugin_rules.Judged(line)
            reported = sorted(f"{s} {r}" for s, r, _, _ in judged.findings)
            assert reported == sorted(
                f"{e.severity} {e.rule}" for e in vector.expected
            ), (vector.id, json.dumps(judged.findings))
    assert len(set(seen)) <= 1


def _holds_both(lua, tmp_path, document, avp, cases, index=0):
    """Each case, (the message or answer and request, Python's run, its
    request, and the note the plugin gives or None), judged alike by both
    checkers: a note where Python finds a breach, none where it holds or
    cannot tell."""
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    rule = plugin_rules.rule(document, avp, index)
    judged = plugin_rules.judge(lua, rules, tmp_path, [each[0] for each in cases])
    for (message, run, request, note), found in zip(cases, judged, strict=True):
        python = constraints.holds(rule, avp, run, request)
        if note is None:
            assert python.holds is not False, (message, python)
            assert found.notes() == [], (message, found.findings)
        else:
            assert python == constraints.Check(False, note[2]), (message, python)
            assert found.notes() == [note], (message, found.findings)


def _rlg(*members: constraints.Avp, framed: bool = True) -> constraints.Avp:
    return constraints.Avp("Rl-G", DataType.GROUPED, members=members, framed=framed)


_N1 = _a("Rl-N", DataType.UNSIGNED32, _U32.pack(1))
_V = _a("Rl-V", DataType.UNSIGNED32, _U32.pack(1))
_V2 = _a("Rl-V", DataType.UNSIGNED32, _U32.pack(2))


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_selector_on_the_request_is_read_in_the_request(lua, tmp_path):
    document = _DOCUMENT.replace(
        "count(request/Rl-Item)", "count(request/Rl-G[Rl-V = 1])"
    )
    said = "not the value of count(request/Rl-G[Rl-V = 1])"
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-N",
        [
            # The request's one Rl-G is not selected: none counted.
            (
                (_rla(_u32(11, 1)), _rlr(_g(_U32.pack(2)))),
                [_N1],
                [_rlg(_V2)],
                (
                    "constraint-equals",
                    "Rl-N",
                    said,
                ),
            ),
            ((_rla(_u32(11, 1)), _rlr(_g(_U32.pack(1)))), [_N1], [_rlg(_V)], None),
            # One it cannot tell of: not checked.
            (
                (_rla(_u32(11, 1)), _rlr(_g(b"\0\0\1"))),
                [_N1],
                [_rlg(_a("Rl-V", DataType.UNSIGNED32, b"\0\0\1"))],
                None,
            ),
        ],
        index=1,
    )
    # Without the request: unchecked, and counted so.
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    (alone,) = plugin_rules.judge(lua, rules, tmp_path, [_rla(_u32(11, 1))])
    (base,) = plugin_rules.judge(
        lua,
        plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990),
        tmp_path,
        [_rla(_u32(11, 1))],
    )
    assert alone.notes() == [] and alone.unchecked == base.unchecked >= 1


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_request_path_through_a_group_that_does_not_frame_is_unknown(lua, tmp_path):
    document = _DOCUMENT.replace("count(request/Rl-Item)", "count(request/Rl-G/Rl-V)")
    said = "not the value of count(request/Rl-G/Rl-V)"
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-N",
        [
            # Its Rl-G's payload is no AVP: how many Rl-V it holds is unknown.
            (
                (_rla(_u32(11, 1)), _rlr(_avp(15, b"bad!"))),
                [_N1],
                [_rlg(framed=False)],
                None,
            ),
            # A framed Rl-V before the octets that do not frame counts for
            # nothing: unknown still.
            (
                (_rla(_u32(11, 2)), _rlr(_avp(15, _avp(16, _U32.pack(1)) + b"bad!"))),
                [_a("Rl-N", DataType.UNSIGNED32, _U32.pack(2))],
                [_rlg(_V, framed=False)],
                None,
            ),
            (
                (_rla(_u32(11, 1)), _rlr()),
                [_N1],
                [],
                ("constraint-equals", "Rl-N", said),
            ),
            ((_rla(_u32(11, 1)), _rlr(_g(_U32.pack(1)))), [_N1], [_rlg(_V)], None),
            # The request's top level does not frame: what it lacks is not
            # known to be absent.
            # (Python is given no request there: not checked either way.)
            ((_rla(_u32(11, 1)), _rlr(b"bad!")), [_N1], None, None),
        ],
        index=1,
    )


def _cut(request: bytes, short: int) -> bytes:
    """A request the capture holds `short` octets less of, its header's
    length as sent."""
    return request[:-short]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_request_the_capture_holds_in_part_proves_nothing_it_lacks(lua, tmp_path):
    # What the capture lacks of the request may hold what a rule counts or
    # looks for, wherever the capture is cut, at an AVP's end too: the count
    # is unknown, in Python a `Request` not `complete`.
    document = _DOCUMENT.replace(
        "count(request/Rl-Item)", "count(request/Rl-G[Rl-V = 1])"
    )
    group = _g(_U32.pack(1))
    whole = _rlr(_u32(12, 7), group)
    partial = constraints.Request((), complete=False)
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-N",
        [
            ((_rla(_u32(11, 1)), _cut(whole, len(group))), [_N1], partial, None),
            ((_rla(_u32(11, 1)), _cut(whole, 3)), [_N1], partial, None),
            ((_rla(_u32(11, 1)), whole), [_N1], [_rlg(_V)], None),
            # The request whole without it: none counted.
            (
                (_rla(_u32(11, 1)), _rlr(_u32(12, 7))),
                [_N1],
                [],
                (
                    "constraint-equals",
                    "Rl-N",
                    "not the value of count(request/Rl-G[Rl-V = 1])",
                ),
            ),
        ],
        index=1,
    )
    # A value read in what it holds still proves a rule broken.
    document = _DOCUMENT.replace("count(request/Rl-Item)", "request/Rl-G/Rl-V")
    other = _g(_U32.pack(2))
    whole = _rlr(other, group)
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-N",
        [
            (
                (_rla(_u32(11, 1)), _cut(whole, len(group))),
                [_N1],
                constraints.Request((_rlg(_V2),), complete=False),
                ("constraint-equals", "Rl-N", "not the value of request/Rl-G/Rl-V"),
            ),
            (
                (_rla(_u32(11, 2)), _cut(whole, len(group))),
                [_a("Rl-N", DataType.UNSIGNED32, _U32.pack(2))],
                constraints.Request((_rlg(_V2),), complete=False),
                None,
            ),
        ],
        index=1,
    )


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_group_that_does_not_frame_gives_no_member_to_a_path(lua, tmp_path):
    m2 = _a("Rl-M", DataType.UNSIGNED32, _U32.pack(2))
    said = ("constraint-at-most", "Rl-M", "above the value of Rl-G/Rl-V")
    _holds_both(
        lua,
        tmp_path,
        _DOCUMENT,
        "Rl-M",
        [
            # Rl-V = 1 framed before octets that do not: not read.
            (
                _rlr(_u32(14, 2), _avp(15, _avp(16, _U32.pack(1)) + b"bad!")),
                [
                    m2,
                    _rlg(_V, framed=False),
                ],
                None,
                None,
            ),
            # Another Rl-G, framed, proves the breach.
            (
                _rlr(
                    _u32(14, 2),
                    _avp(15, _avp(16, _U32.pack(9)) + b"bad!"),
                    _g(_U32.pack(1)),
                ),
                [
                    m2,
                    _rlg(_a("Rl-V", DataType.UNSIGNED32, _U32.pack(9)), framed=False),
                    _rlg(_V),
                ],
                None,
                said,
            ),
        ],
    )


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_equality_of_two_values_reads_each_of_its_type(lua, tmp_path):
    document = _DOCUMENT.replace("    at-most Rl-B", "    equals Rl-Y")
    u32 = DataType.UNSIGNED32
    a1 = _a("Rl-A", u32, _U32.pack(1))
    said = ("constraint-equals", "Rl-A", "not the value of Rl-Y")
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-A",
        [
            (
                _rlr(_u32(1, 1), _u32(19, 1)),
                [a1, _a("Rl-Y", u32, _U32.pack(1))],
                None,
                None,
            ),
            (
                _rlr(_u32(1, 1), _u32(19, 2)),
                [a1, _a("Rl-Y", u32, _U32.pack(2))],
                None,
                said,
            ),
            # An Unsigned32 of one octet is no value: not checked.
            (
                _rlr(_u32(1, 1), _avp(19, b"\1")),
                [a1, _a("Rl-Y", u32, b"\1")],
                None,
                None,
            ),
            (
                _rlr(_avp(1, b"\0\1"), _u32(19, 2)),
                [_a("Rl-A", u32, b"\0\1"), _a("Rl-Y", u32, _U32.pack(2))],
                None,
                None,
            ),
        ],
    )


def test_python_compares_no_two_types_but_integers():
    rule = _rule("equals Other", "Example-Request")
    x = _a("Example", DataType.UNSIGNED32, _U32.pack(1))
    for other in (
        _a("Other", DataType.OCTET_STRING, _U32.pack(2)),
        _a("Other", DataType.ENUMERATED, _U32.pack(2)),
        constraints.Avp("Other", None, _U32.pack(2)),
    ):
        assert constraints.holds(rule, "Example", [x, other]).holds is None
    wide = _a("Other", DataType.UNSIGNED64, _U64.pack(2))
    assert not constraints.holds(rule, "Example", [x, wide]).holds
    for word, kind in (("equals", DataType.UTF8_STRING), ("differs", DataType.TIME)):
        assert constraints.relation_type(word, kind, DataType.OCTET_STRING) is None


def _merged_base(*blocks: str) -> str:
    """RFC 6733 as the corpus holds it, `blocks` of an interpretations file
    merged into it as the corpus merges them (`corrections.apply`)."""
    from seanchai.dad import corrections, interpretations

    text = "; Interprets: RFC 6733\n" + "".join(f"\n\n{block}\n" for block in blocks)
    _, items = interpretations.parse(text, None)
    spec = parser.parse((CORPUS_DIR / "rfc" / "rfc6733.dad").read_text("utf-8"))
    merged, _ = corrections.apply(spec, items)
    return formatter.format_spec(merged)


def test_a_merged_block_reads_header_fields_and_inherited_top_level_avps():
    for scope, line in (
        ("", _APPLICATION_ID),
        ("; Messages: answers\n", "flag M clear if @header/E"),
        ("; Within: Vendor-Specific-Application-Id\n", "equals @message/Origin-Host"),
    ):
        merged = _merged_base(
            "; Type: Interpreted Constraints\n; Id: header-test\n"
            f"; AVP: Auth-Application-Id\n{scope}; Section: 2.4\n> Read.\n"
            f"    {line}"
        )
        assert line in " ".join(merged.split())


# Section 11.3's line on RFC 6733's Auth-Application-Id, merged as the corpus
# merges an interpretation, held by the plugin to the messages of its
# vectors: a relayed AAR is exempt, by the lead's ruling.
_BASE_CASES = [
    (275, 0, 2, True),  # RFC 4004's STR, header 0
    (258, 0, 9, True),  # RFC 5866's RAR, header 0
    (275, 2, 0, False),  # the same STR with its application's header
    (257, 0, 4, True),  # a CER
    # A request of an application's own (an AAR's part): another
    # application's id, relayed, its own.
    (9, 16777990, 5, False),
    (9, 0xFFFFFFFF, 16777990, True),
    (9, 16777990, 16777990, True),
]

# An application's request carrying Auth-Application-Id, beside RFC 6733.
_AUTHORIZED = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Authorized-Request, AUR
; Section: 6.1.1
<Authorized-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Application-Id }
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        *[ AVP ]
"""
)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_holds_section_11_3s_merged_rule(lua, tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "rfc6733.dad").write_text(
        _merged_base(
            "; Type: Interpreted Constraints\n; Id: auth-application-id-header\n"
            "; AVP: Auth-Application-Id\n; Section: 2.4\n> Read.\n"
            f"    {_APPLICATION_ID}"
        ),
        "utf-8",
    )
    (corpus / "29990-j00.dad").write_text(_AUTHORIZED, "utf-8")
    rules = tmp_path / "rules.lua"
    done = CliRunner().invoke(
        main,
        ["wireshark-plugin", "--corpus", str(corpus), "--rules-only", "-o", str(rules)],
    )
    assert done.exit_code == 0, done.output
    messages = [
        plugin_rules.message(
            code,
            plugin_rules.R | plugin_rules.P,
            application,
            *plugin_rules.base(),
            plugin_rules.avp(258, plugin_rules.u32(value), vendor=None),
        )
        for code, application, value, _ in _BASE_CASES
    ]
    judged = plugin_rules.judge(lua, rules, tmp_path, messages)
    for (code, application, value, holds), found in zip(
        _BASE_CASES, judged, strict=True
    ):
        notes = [n for n in found.notes() if n[1] == "Auth-Application-Id"]
        expected = (
            []
            if holds
            else [
                (
                    "constraint-equals",
                    "Auth-Application-Id",
                    "not the value of @header/Application-ID",
                )
            ]
        )
        assert notes == expected, (code, application, value, found.findings)


def _own(document: str, name: str, line: str, section: str = "6.2") -> str:
    """`document` and a block with no scope on `name` holding `line`."""
    return document + (
        f"\n\n; Type: Interpreted Constraints\n; AVP: {name}\n; Section: {section}\n"
        f"; Versions: 19.0.0\n> Read.\n    {line}\n"
    )


def test_vectors_hold_a_flag_rule_with_no_scope_after_if(tmp_path):
    document = _own(_DOCUMENT, "Rl-Item", "flag M set if @header/R")
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    (maximal,) = (v for v in found.vectors if v.id == "16777990/RLR/maximal")
    items = [node for node in maximal.tree if node.name == "Rl-Item"]
    assert items and all("M" in node.flags for node in items)


def test_vectors_build_an_answers_request_as_the_requests_own(tmp_path):
    document = _DOCUMENT.replace(
        "    at-most Rl-B", "    flag M set if @header/R"
    ).replace("        [ Rl-A ]\n", "        { Rl-A }\n")
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    # Each answer's request, held as a request of its own.
    asked = [bytes.fromhex(v.request.octets) for v in found.vectors if v.request]
    assert asked
    rules = tmp_path / "r.lua"
    for lua in plugin_rules.LUAS:
        judged = plugin_rules.judge(lua, rules, tmp_path, asked)
        assert all(each.notes() == [] for each in judged)


def test_vectors_hold_equality_of_two_integer_types_as_integers(tmp_path):
    document = _DOCUMENT.replace("    at-most Rl-B", "    equals Rl-B")
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    (maximal,) = (v for v in found.vectors if v.id == "16777990/RLR/maximal")
    (a,) = (node for node in maximal.tree if node.name == "Rl-A")
    assert a.data is not None and len(bytes.fromhex(a.data)) == 4
    assert "16777990/RLR/negative/constraint-equals/Rl-A/6.1.1" in {
        v.id for v in found.vectors
    }


def test_a_negative_breaking_its_own_guard_is_skipped(tmp_path):
    document = _DOCUMENT.replace("    at-most Rl-B", "    range 2 if Rl-A = 2")
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    ids = {v.id for v in found.vectors}
    assert "16777990/RLR/negative/constraint-range/Rl-A/6.1.1" not in ids
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    assert skipped[("16777990/RLR", "constraint-range/Rl-A/6.1.1")] == (
        "the value breaking it fails its conditions"
    )


def test_a_guard_no_value_of_its_type_meets_is_refused_and_skipped(tmp_path):
    document = _DOCUMENT.replace("    at-most Rl-B", "    range 0 if Rl-B = -1")
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(document))]
    assert any(
        "constraint-type-mismatch" in f and "-1 is beyond what Unsigned64 holds" in f
        for f in found
    ), found
    vectors_found, _ = plugin_rules.judge_vectors(tmp_path, document)
    skipped = {(s.command, s.what): s.reason for s in vectors_found.skipped}
    assert skipped[("16777990/RLR", "constraint-range/Rl-A/6.1.1")] == (
        "its conditions cannot be made to hold"
    )


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_condition_comparing_two_values_reads_each_as_its_type(lua, tmp_path):
    # `X = Y` holds where the two hold one value, each read as its type, as
    # `equals` reads them: a value not read, on either side, leaves it
    # unknown, and so the rule unchecked, whatever its octets.
    document = _DOCUMENT.replace(
        "equals count(request/Rl-Item)", "excludes not Rl-N = request/Rl-G/Rl-V"
    )
    said = (
        "constraint-excludes",
        "Rl-N",
        "not allowed with not Rl-N = request/Rl-G/Rl-V",
    )
    short = _a("Rl-V", DataType.UNSIGNED32, b"x")
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-N",
        [
            (
                (_rla(_u32(11, 1)), _rlr(_avp(15, _avp(16, b"x")))),
                [_N1],
                [_rlg(short)],
                None,
            ),
            ((_rla(_u32(11, 1)), _rlr(_g(_U32.pack(1)))), [_N1], [_rlg(_V)], None),
            ((_rla(_u32(11, 1)), _rlr(_g(_U32.pack(2)))), [_N1], [_rlg(_V2)], said),
            # The answer's own value not read.
            (
                (_rla(_avp(11, b"\0\1")), _rlr(_g(_U32.pack(1)))),
                [_a("Rl-N", DataType.UNSIGNED32, b"\0\1")],
                [_rlg(_V)],
                None,
            ),
            # Of several, one the same is enough; none, with one not read,
            # leaves it unknown.
            (
                (_rla(_u32(11, 1)), _rlr(_avp(15, _avp(16, b"x")), _g(_U32.pack(1)))),
                [_N1],
                [_rlg(short), _rlg(_V)],
                None,
            ),
            (
                (_rla(_u32(11, 1)), _rlr(_avp(15, _avp(16, b"x")), _g(_U32.pack(2)))),
                [_N1],
                [_rlg(short), _rlg(_V2)],
                None,
            ),
        ],
        index=1,
    )
    # Two integer types compare as integers.
    document = _DOCUMENT.replace(
        "equals count(request/Rl-Item)", "excludes Rl-N = request/Rl-B"
    )
    b = [_a("Rl-B", DataType.UNSIGNED64, _U64.pack(n)) for n in (1, 2)]
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-N",
        [
            (
                (_rla(_u32(11, 1)), _rlr(_u64(2, 1))),
                [_N1],
                [b[0]],
                ("constraint-excludes", "Rl-N", "not allowed with Rl-N = request/Rl-B"),
            ),
            ((_rla(_u32(11, 1)), _rlr(_u64(2, 2))), [_N1], [b[1]], None),
        ],
        index=1,
    )


_UNIQUE = (
    _DOCUMENT
    + """

; Type: Interpreted Constraints
; AVP: Rl-V
; Within: Rl-G
; Section: 6.2.15
; Versions: 19.0.0
> No two Rl-G beside each other hold one.
    unique
"""
)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_unique_rule_reads_each_value_as_its_type(lua, tmp_path):
    # Within a grouped AVP's own block: two values of one octets, unreadable
    # as an Unsigned32, are not read; two readable ones the same are.
    rules = plugin_rules.write_rules(tmp_path, _UNIQUE, 16777990)
    short = _avp(15, _avp(16, b"x"))
    cases = [
        (_rlr(_g(_U32.pack(1)), _g(_U32.pack(1))), (_V, _V)),
        (_rlr(_g(_U32.pack(1)), _g(_U32.pack(2))), (_V, _V2)),
        (_rlr(short, short), (_a("Rl-V", DataType.UNSIGNED32, b"x"),) * 2),
    ]
    judged = plugin_rules.judge(lua, rules, tmp_path, [each[0] for each in cases])
    said = "same as in another Rl-G beside it"
    for (_, values), found in zip(cases, judged, strict=True):
        python = constraints.unique("Rl-V", [_rlg(value) for value in values])
        if python.holds is False:
            assert python.reason == said
            assert found.notes() == [("constraint-unique", "Rl-G[2] > Rl-V", said)]
        else:
            assert found.notes() == []
    assert [found.notes() != [] for found in judged] == [True, False, False]


def _request(*avps: bytes, hop: int) -> bytes:
    return plugin_rules.message(
        9,
        plugin_rules.R | plugin_rules.P,
        16777990,
        *plugin_rules.base(),
        *avps,
        hop=hop,
    )


def _answer(*avps: bytes, hop: int) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.P, 16777990, *plugin_rules.base(realm=False), *avps, hop=hop
    )


def _frame(number: int, pdu: bytes, paired: tuple[int, ...] = (), visited=False):
    """A frame of one PDU as `plugin_rules.dissect` reads it, between two
    endpoints, the PDU paired with the frames `paired`."""
    return (
        f"frame {number} {int(visited)} 10.0.0.1 10.0.0.2 {pdu.hex()}"
        f" {','.join(map(str, paired)) or '-'}"
    )


_SELECTED = _DOCUMENT.replace("count(request/Rl-Item)", "count(request/Rl-G[Rl-V = 1])")


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_reads_an_answer_against_its_paired_request_or_none(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _SELECTED, 16777990)
    answer = _answer(_u32(11, 1), hop=7)
    shown = plugin_rules.dissect(
        lua,
        rules,
        tmp_path,
        [
            "limit 3 100000000",
            # The request answered: one Rl-V = 1, as the answer counts.
            _frame(1, _request(_g(_U32.pack(1)), hop=7)),
            *(_frame(n, _request(hop=n)) for n in (2, 3, 4)),
            # Another request of the same endpoints, command and identifiers,
            # once the first was dropped: none counted.
            _frame(5, _request(_g(_U32.pack(2)), hop=7)),
            # Wireshark pairs the answer with frame 1, no longer kept: read
            # with no request, never with frame 5's.
            _frame(6, answer, (1,)),
            _frame(6, answer, (1,), visited=True),
            # A frame holding no request kept.
            _frame(7, answer, (6,)),
            # Paired with frame 5: read against it.
            _frame(8, answer, (5,)),
            # Not paired by Wireshark: read with no request.
            _frame(9, answer),
            "state",
        ],
    )
    equals = "constraint-equals"
    by_frame = {(row[0], i): row for i, row in enumerate(shown)}
    assert shown[0][:3] == ["1", "-", "-"]
    for row in (
        by_frame[("6", 5)],
        by_frame[("6", 6)],
        by_frame[("7", 7)],
        by_frame[("9", 9)],
    ):
        assert row[1] == "-" and int(row[2]) >= 1 and equals not in row[3], row
    row = by_frame[("8", 8)]
    assert row[1] == "5" and row[2] == "-" and equals in row[3], row
    # Three kept, three frames indexed.
    assert shown[-1][1] == "3" and shown[-1][3] == "3"


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_takes_no_request_wireshark_does_not_pair(lua, tmp_path):
    # Only the frame Wireshark names, and of it only the request of the
    # answer's command, application and both identifiers: another is another
    # exchange's, whose values would break the rule.
    rules = plugin_rules.write_rules(tmp_path, _SELECTED, 16777990)
    other = _request(_g(_U32.pack(2)), hop=7)
    right = _request(_g(_U32.pack(1)), hop=8)
    answer = _answer(_u32(11, 1), hop=8)
    other_end = answer[:16] + _U32.pack(7) + answer[20:]
    other_hop = answer[:12] + _U32.pack(7) + answer[16:]
    other_application = answer[:8] + _U32.pack(16777991) + answer[12:]
    two = f"{answer.hex()},{_answer(_u32(11, 1), hop=7).hex()}"
    shown = plugin_rules.dissect(
        lua,
        rules,
        tmp_path,
        [
            _frame(1, other),
            # Its own request outside the capture; paired with another's.
            _frame(2, answer),
            _frame(3, answer, (1,)),
            _frame(4, right),
            _frame(5, answer, (4,)),
            _frame(6, other_end, (4,)),
            _frame(7, other_hop, (4,)),
            _frame(8, other_application, (4,)),
            # Wireshark names two frames for one answer.
            _frame(9, answer, (1, 4)),
            # One frame, two answers, the first alone paired: the second's
            # identifiers are a request's of a frame named for the first.
            _frame(10, right),
            f"frame 11 0 10.0.0.1 10.0.0.2 {right.hex()},{other.hex()} -",
            f"frame 12 0 10.0.0.1 10.0.0.2 {two} 11",
            f"frame 13 0 10.0.0.1 10.0.0.2 {two} 11/11",
        ],
    )
    read = {row[0]: row[1:] for row in shown}
    assert read["5"] == ["4", "-", ""]
    for frame in ("2", "3", "6", "7", "9"):
        assert read[frame][0] == "-" and int(read[frame][1]) >= 1, (frame, read[frame])
        assert "constraint" not in read[frame][2], (frame, read[frame])
    assert read["8"][0] == "-" and "constraint" not in read["8"][2]
    # The first request frame of a frame's answers is written.
    assert read["12"][0] == "11" and int(read["12"][1]) >= 1
    assert read["12"][2] == ""
    assert read["13"][:2] == ["11", "-"] and read["13"][2] == "constraint-equals"


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_shows_no_request_the_core_did_not_read(lua, tmp_path):
    """One kept for another application's answers, which Wireshark pairs the
    answer with: how many rules on the request went unchecked is shown, as with
    no request, and no request frame. And one whose application is not known,
    or whose answer's is not."""
    away = _DOCUMENT.replace("29.990", "29.991").replace("16777990", "16777991")
    corpus = tmp_path / "corpus"
    plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    (corpus / "29991-j00.dad").write_text(away, "utf-8")
    rules = tmp_path / "both.lua"
    command = ["wireshark-plugin", "--corpus", str(corpus), "--rules-only"]
    done = CliRunner().invoke(main, [*command, "-o", str(rules)])
    assert done.exit_code == 0, done.output
    relay = 0xFFFFFFFF
    own, other = _BASE["auth"], _BASE["other"]

    def asked(*avps: bytes) -> bytes:
        return _rlr(*avps, _ITEM, _ITEM, application=relay)

    def answer(*avps: bytes) -> bytes:
        head = plugin_rules.base(realm=False)
        return plugin_rules.message(9, plugin_rules.P, relay, *head, *avps, _u32(11, 3))

    script = []
    for index, (request, answered) in enumerate(
        [
            (asked(own), answer(own)),
            (asked(other), answer(own)),
            (asked(own, other), answer(own)),
            (asked(own), answer(own, other)),
        ]
    ):
        number = 2 * index + 1
        script += [
            _frame(number, request),
            _frame(number + 1, answered, (number,)),
        ]
    shown = plugin_rules.dissect(lua, rules, tmp_path, script)
    (unchecked,) = {
        each.unchecked
        for each in plugin_rules.judge(lua, rules, tmp_path, [answer(own)])
    }
    assert unchecked > 0
    assert shown[1::2] == [
        ["2", "1", "-", "constraint-equals"],
        ["4", "-", str(unchecked), ""],
        ["6", "-", str(unchecked), ""],
        ["8", "-", "-", ""],
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_two_requests_of_one_frame_and_key_answer_none(lua, tmp_path):
    # Neither is certainly the one answered, whether each is kept or not, and
    # dropping them leaves the index and the dissection sound.
    rules = plugin_rules.write_rules(tmp_path, _SELECTED, 16777990)
    one = _request(_g(_U32.pack(1)), hop=7)
    other = _request(_g(_U32.pack(2)), hop=7)
    answer = _answer(_u32(11, 1), hop=7)
    later = [
        _frame(2, answer, (1,)),
        _frame(3, _request(hop=2)),
        _frame(4, _request(hop=3)),
        _frame(5, _request(hop=4)),
        "state",
        _frame(6, answer, (1,)),
        _frame(7, one),
        _frame(8, answer, (7,)),
    ]
    for first in (
        [f"frame 1 0 10.0.0.1 10.0.0.2 {one.hex()},{other.hex()} -"],
        [_frame(1, one), _frame(1, other)],
        [_frame(1, other), _frame(1, one), _frame(1, one)],
    ):
        shown = plugin_rules.dissect(
            lua, rules, tmp_path, ["limit 2 200000000", *first, *later]
        )
        read = {row[0]: row[1:] for row in shown[len(first) :]}
        for frame in ("2", "6"):
            assert read[frame][0] == "-" and int(read[frame][1]) >= 1, read[frame]
            assert read[frame][2] == "", read[frame]
        assert read["state"][0] == "2" and read["state"][2] == "2"
        assert read["8"] == ["7", "-", ""]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_keeps_requests_within_a_byte_budget(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _SELECTED, 16777990)

    def big(hop: int, value: int = 1) -> bytes:
        # The Rl-G the rule reads, holding beside Rl-V 256 KiB the rule does
        # not read, all of which is kept.
        return _request(
            _avp(15, _avp(16, _U32.pack(value)) + _avp(999, b"a" * 262144)), hop=hop
        )

    shown = plugin_rules.dissect(
        lua,
        rules,
        tmp_path,
        [
            "limit 100000 600000",
            *(_frame(n, big(n)) for n in (1, 2, 3, 4)),
            "state",
            _frame(5, _answer(_u32(11, 1), hop=1), (1,)),
            _frame(6, _answer(_u32(11, 1), hop=4), (4,)),
            # A request costing more than the budget alone is not kept, nor
            # is its answer read against an older request of the same
            # endpoints, command and identifiers.
            "limit 100000 100000",
            _frame(7, _request(_g(_U32.pack(2)), hop=50)),
            _frame(8, big(50)),
            _frame(9, _answer(_u32(11, 1), hop=50), (8,)),
            "state",
        ],
    )
    kept, cost, frames = map(int, shown[4][1:])
    assert kept == 2 and frames == 2 and cost <= 600000, shown[4]
    assert shown[5][1] == "-" and int(shown[5][2]) >= 1, shown[5]
    assert shown[6][1] == "4" and shown[6][3] == "", shown[6]
    assert shown[9][1] == "-" and int(shown[9][2]) >= 1, shown[9]
    kept, cost, frames = map(int, shown[10][1:])
    assert kept == 1 and frames == 1 and cost <= 100000, shown[11]
    # With the store's own budget, 64 MiB: what Lua holds once collected
    # grows by no more, though the requests hold 75 MiB.
    shown = plugin_rules.dissect(
        lua,
        rules,
        tmp_path,
        ["heap", f"repeat 300 1 {big(1).hex()}", "state", "heap"],
    )
    kept, cost, _ = map(int, shown[1][1:])
    assert kept < 300 and cost <= 64 * 2**20
    assert int(shown[2][1]) - int(shown[0][1]) < 65 * 2**10


def test_vectors_hold_a_condition_comparing_two_values(tmp_path):
    # Built and broken as both checkers read `X = request/Y`.
    document = _DOCUMENT.replace(
        "equals count(request/Rl-Item)", "excludes not Rl-N = request/Rl-G/Rl-V"
    )
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    assert "16777990/RLA/negative/constraint-excludes/Rl-N/6.1.2" in {
        v.id for v in found.vectors
    }


def test_a_flag_negative_another_flag_rule_sets_back_is_skipped(tmp_path):
    # The scoped rule broken, its AVP's M clear, would be set again by the
    # block with no scope's `flag M set if @header/R` in the request as sent:
    # no message breaks the one alone.
    document = _own(
        _DOCUMENT.replace("    at-most Rl-B", "    flag M set"),
        "Rl-A",
        "flag M set if @header/R",
    )
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    assert "16777990/RLR/negative/constraint-flag/Rl-A/6.1.1" not in {
        v.id for v in found.vectors
    }
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    assert skipped[("16777990/RLR", "constraint-flag/Rl-A/6.1.1")] == (
        "a flag rule with no scope after if sets the M bit back"
    )


_A2 = _a("Rl-A", DataType.UNSIGNED32, _U32.pack(2))
_ITEM1 = _a("Rl-Item", DataType.UNSIGNED32, _U32.pack(7))


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    ("line", "held", "lost", "problem"),
    [
        # What the octets lost may hold, or hold more of, is unknown.
        ("equals count(Rl-Item)", "N", "I", None),
        ("excludes not Rl-Item", "N", "I", None),
        ("requires Rl-Item", "N", "I", None),
        ("absent-if count(Rl-Item) = 0", "N", "I", None),
        ("range 5 if not Rl-Item", "N", "I", None),
        ("flag M set if not Rl-Item", "N", "I", None),
        ("occurs 2..3 if not Rl-Item", "N", "I", None),
        ("present-if Rl-A", "A", "N", None),
        ("present", "A", "N", None),
        ("occurs 1", "A", "N", None),
        # What is read proves a rule broken whatever they hold.
        ("equals Rl-A", "NA", "I", "not the value of Rl-A"),
        ("absent-if Rl-A", "NA", "I", "not allowed with Rl-A"),
        ("absent-if not Rl-N = 2", "N", "I", "not allowed with not Rl-N = 2"),
        ("range 5 if Rl-A", "NA", "I", "1, not 5"),
        ("absent", "N", "I", "not allowed"),
        ("occurs 0..1", "NN", "I", "2 instances, not 0 to 1"),
    ],
)
def test_a_message_held_in_part_proves_nothing_it_lacks(
    lua, tmp_path, line, held, lost, problem
):
    # The message checked itself: the capture holds less of it than its
    # header's length says, cut at an AVP's end or within one, or its top
    # level does not frame.
    document = _DOCUMENT.replace("equals count(Rl-Item)", line)
    wire = {"N": _u32(11, 1), "A": _u32(1, 2), "I": _ITEM}
    avps = {"N": _N1, "A": _A2, "I": _ITEM1}
    whole = _rlr(*(wire[each] for each in held + lost))
    run = [avps[each] for each in held]
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    rule = plugin_rules.rule(document, "Rl-N")
    messages = [
        whole[: -len(wire[lost])],
        whole[:-4],
        _rlr(*(wire[each] for each in held), b"bad!"),
        # The same AVPs, all the message holds.
        _rlr(*(wire[each] for each in held)),
    ]
    judged = plugin_rules.judge(lua, rules, tmp_path, messages)
    for message, found in zip(messages[:3], judged[:3], strict=True):
        said = [
            text
            for kind, _, text in found.notes()
            if kind == f"constraint-{line.split()[0]}"
        ]
        assert said == ([] if problem is None else [problem]), (message, found.findings)
        assert any(severity == "error" for severity, *_ in found.findings)
    broken = [kind for kind, _, _ in judged[3].notes()]
    assert broken.count(f"constraint-{line.split()[0]}") == 1, judged[3].findings
    part = constraints.holds(rule, "Rl-N", constraints.Run(run, complete=False))
    assert (part.holds, part.reason) == (None if problem is None else False, problem)
    assert constraints.holds(rule, "Rl-N", run).holds is False
    # The message's own AVPs are as complete as the message.
    message = constraints.Message(0x80, 9, 16777990, run, complete=False)
    assert constraints.holds(rule, "Rl-N", run, message=message) == part


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_message_path_reads_a_message_held_in_part_as_such(lua, tmp_path):
    # `@message/` from a grouped AVP that frames, its message cut after it.
    for line, problem in (
        ("excludes not @message/Rl-Item", None),
        ("equals count(@message/Rl-Item)", None),
        ("equals @message/Rl-A", "not the value of @message/Rl-A"),
    ):
        document = _UNIQUE.replace("    unique\n", f"    {line}\n")
        rules = plugin_rules.write_rules(tmp_path, document, 16777990)
        rule = plugin_rules.rule(document, "Rl-V")
        group = _g(_U32.pack(1))
        whole = _rlr(_u32(1, 2), group, _ITEM, _ITEM)
        judged = plugin_rules.judge(
            lua, rules, tmp_path, [whole[: -2 * len(_ITEM)], _rlr(_u32(1, 2), group)]
        )
        said = [[text for _, _, text in found.notes()] for found in judged]
        assert said[0] == ([] if problem is None else [problem]), judged[0].findings
        assert len(said[1]) == 1
        for complete, texts in ((False, said[0]), (True, said[1])):
            found = constraints.holds(
                rule,
                "Rl-V",
                [_V],
                message=constraints.Message(
                    0x80, 9, 16777990, (_A2, _rlg(_V)), complete=complete
                ),
            )
            assert found == constraints.Check(
                False if texts else None, texts[0] if texts else None
            )


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    ("printed", "held", "lost", "problem"),
    [
        # A member the octets lost may be, or may hold more of.
        ("        { Rl-Item }\n", "N", "I", None),
        ("        2*{ Rl-Item }\n", "NI", "I", None),
        # The body's last two, the second of them lost.
        ("        < Rl-Item2 >\n        < Rl-Item >\n", "N2", "I", None),
        # What is read proves it broken whatever they hold.
        ("        0*1[ Rl-Item ]\n", "II", "N", "avp-occurrences"),
        ("        < Rl-Item2 >\n        < Rl-Item >\n", "2AB", "I", "avp-position"),
    ],
)
def test_a_body_is_not_held_to_what_a_message_held_in_part_lacks(
    lua, tmp_path, printed, held, lost, problem
):
    # The plugin's check of the command's ABNF, beside the interpreted rules
    # above: the same message whole, cut at an AVP's end or within one, or
    # its top level not framing.
    last = "        *[ AVP ]\n\n\n; Type: Message\n; Name: Relation-Answer"
    document = _DOCUMENT.replace("        *[ Rl-Item ]\n", "")
    document = document.replace("        *[ Rl-Item2 ]\n", "")
    document = document.replace("equals count(Rl-Item)", "range 1")
    document = document.replace("absent-if count(Rl-Item2) = 0", "range 1")
    assert last in document
    document = document.replace(last, last.replace("\n\n", f"\n{printed}\n", 1))
    wire = {"N": _u32(11, 1), "I": _ITEM, "2": _u32(21, 1)}
    wire |= {"A": _u32(1, 1), "B": _u64(2, 1)}
    whole = _rlr(*(wire[each] for each in held + lost))
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    messages = [
        whole[: -len(wire[lost])],
        whole[:-4],
        _rlr(*(wire[each] for each in held), b"bad!"),
        # The same AVPs, all the message holds.
        _rlr(*(wire[each] for each in held)),
    ]
    judged = plugin_rules.judge(lua, rules, tmp_path, messages)
    body = ("avp-missing", "avp-occurrences", "avp-position")
    for found in judged[:3]:
        said = {rule for _, rule, *_ in found.findings if rule in body}
        assert said == ({problem} if problem else set()), found.findings
        # The framing itself is still said.
        assert any(rule in _FRAMING for _, rule, *_ in found.findings)
    assert any(rule in body for _, rule, *_ in judged[3].findings)


_FRAMING = ("header-length", "avp-length", "avp-truncated")


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_message_held_in_part_may_hold_what_its_wildcard_needs(lua, tmp_path):
    # `2*{ AVP }`, one read; and a grouped AVP's body, read whole or not
    # framing, of a message held in part or whole.
    document = _DOCUMENT.replace(
        "        *[ Rl-Item2 ]\n        *[ AVP ]", "        2*{ AVP }"
    ).replace("absent-if count(Rl-Item2) = 0", "range 1")
    document = document.replace("        [ Rl-V ]\n", "        { Rl-V }\n")
    document = document.replace("equals count(Rl-Item)", "range 1")
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    one, group = _u32(21, 1), _avp(15, _u32(1, 1))
    whole = _rlr(_g(_U32.pack(1)), one, one)
    cut, short, empty, unframed = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [
            whole[: -len(one)],
            _rlr(_g(_U32.pack(1)), one),
            # Every octet of the grouped AVP is read: what it lacks it lacks.
            _rlr(group, one, one)[: -len(one)],
            # Its own payload does not frame.
            _rlr(_avp(15, b"bad!"), one, one),
        ],
    )

    def missing(found: plugin_rules.Judged) -> list[tuple[str, str]]:
        return [(p, t) for _, rule, p, t in found.findings if rule == "avp-missing"]

    assert missing(cut) == []
    assert missing(short) == [("RLR", "1 unlisted AVP, * [ AVP ] needs 2")]
    assert missing(empty) == [("Rl-G", "missing Rl-V")]
    assert missing(unframed) == []
    assert [rule for s, rule, *_ in unframed.findings if s == "error"] == [
        "avp-truncated"
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_relayed_message_held_in_part_may_name_its_application(lua, tmp_path):
    # Its Auth-Application-Id, which says whose command it is, is in the
    # octets lost.
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    auth = plugin_rules.avp(258, _U32.pack(16777990), vendor=None)
    whole = _rlr(auth, application=0xFFFFFFFF)
    found = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [whole, whole[: -len(auth)], _rlr(application=0xFFFFFFFF)],
    )
    assert found[0].document == "TS29.990"
    assert [rule for _, rule, *_ in found[1].findings] == ["header-length"]
    assert [rule for _, rule, *_ in found[2].findings] == ["unknown-command"]


_BASE = {
    name: plugin_rules.avp(code, _U32.pack(value), vendor=None)
    for name, code, value in (
        ("vendor", 266, 10415),
        ("auth", 258, 16777990),
        ("other", 258, 16777991),
    )
}


def _vendor_specific(tail: bytes = b"", named: str = "auth") -> bytes:
    return plugin_rules.avp(260, _BASE["vendor"] + _BASE[named] + tail, vendor=None)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize("held", ["whole", "cut", "inside"])
@pytest.mark.parametrize("options", [("--application", "16777990"), ()])
def test_a_relayed_messages_application_is_read_where_it_frames(
    lua, tmp_path, held, options
):
    """What names a relayed message's application, at its top level or in a
    Vendor-Specific-Application-Id that frames, names one application and is
    all that could: nothing cut from the message, no
    Vendor-Specific-Application-Id that does not frame, no AVP too short, no
    other id anywhere, in whatever order. Else the message says only what does
    not frame."""
    document = _DOCUMENT.replace("equals count(Rl-Item)", "equals count(Rl-N)")
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    if not options:
        rules = tmp_path / "whole.lua"
        corpus = ["--corpus", str(tmp_path / "corpus")]
        done = CliRunner().invoke(
            main, ["wireshark-plugin", *corpus, "--rules-only", "-o", str(rules)]
        )
        assert done.exit_code == 0, done.output
    bad = _vendor_specific(b"bad!")
    short = plugin_rules.avp(258, b"\0\0\1", vendor=None)
    inner = plugin_rules.avp(260, _BASE["vendor"] + short, vendor=None)
    past = bytearray(_vendor_specific())
    # Its Auth-Application-Id longer than what holds it.
    past[-5] = 60
    auth, other = _BASE["auth"], _BASE["other"]
    acct = plugin_rules.avp(259, _U32.pack(16777991), vendor=None)
    inside = plugin_rules.avp(260, _BASE["vendor"] + auth + acct, vendor=None)
    read = [(auth,), (_vendor_specific(),), (auth, _vendor_specific(), auth)]
    unread = [(bad,), (bytes(past),), (bad, bad), (inner,), (short,)]
    for one, two in (
        (auth, other),
        (auth, acct),
        (auth, _vendor_specific(named="other")),
        (_vendor_specific(), _vendor_specific(named="other")),
        (_vendor_specific(), acct),
        (auth, bad),
        (auth, bytes(past)),
        (auth, inner),
        (auth, short),
    ):
        unread += [(one, two), (two, one)]
    unread.append((inside,))
    if held != "whole":
        # What was cut may name another.
        unread, read = [*unread, *read], []

    def sent(*avps: bytes) -> bytes:
        whole = _rlr(_u32(11, 2), *avps, _ITEM, application=0xFFFFFFFF)
        lost = {"whole": 0, "cut": len(_ITEM), "inside": 2}[held]
        return whole[: len(whole) - lost]

    judged = plugin_rules.judge(
        lua, rules, tmp_path, [sent(*each) for each in (*read, *unread)]
    )
    for found in judged[: len(read)]:
        assert found.document == "TS29.990"
        assert [(r, p) for r, p, _ in found.notes()] == [("constraint-equals", "Rl-N")]
    framing = {"header-length", "avp-length", "avp-truncated"}
    for found, avps in zip(judged[len(read) :], unread, strict=True):
        assert found.document == "-", avps
        assert {rule for _, rule, *_ in found.findings} <= framing, avps
        assert found.unchecked == 0, avps
    (one, _, two, *_) = judged[len(read) :]
    name = "Vendor-Specific-Application-Id"
    assert [p for _, r, p, _ in one.findings if r == "avp-truncated"] == [name]
    assert [p for _, r, p, _ in two.findings if r == "avp-truncated"] == [
        f"{name}[1]",
        f"{name}[2]",
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_relayed_request_is_read_where_its_application_is_the_answers(lua, tmp_path):
    """An answer's rules on its request, both relayed: one whose application
    is not known, or is another's, was not kept for these rules, and leaves
    them unchecked rather than its AVPs absent."""
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    relay = 0xFFFFFFFF

    def asked(*avps: bytes) -> bytes:
        return _rlr(*avps, _ITEM, _ITEM, application=relay)

    def answer(number: int) -> bytes:
        return plugin_rules.message(
            9,
            plugin_rules.P,
            relay,
            *plugin_rules.base(realm=False),
            _BASE["auth"],
            _u32(11, number),
        )

    known = [asked(_BASE["auth"]), asked(_vendor_specific())]
    unknown = [
        asked(_vendor_specific(b"bad!")),
        asked(_BASE["other"]),
        asked(_vendor_specific(named="other")),
        asked(),
        # Which application is not known, in either order.
        asked(_BASE["auth"], _BASE["other"]),
        asked(_BASE["other"], _BASE["auth"]),
        asked(_BASE["auth"], _vendor_specific(named="other")),
        asked(_BASE["auth"], _vendor_specific(b"bad!")),
        asked(_vendor_specific(b"bad!"), _BASE["auth"]),
        asked(_BASE["auth"])[: -len(_ITEM)],
    ]
    for number, notes in ((2, []), (3, ["constraint-equals"])):
        judged = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [(answer(number), each) for each in (*known, *unknown)],
        )
        for found in judged[: len(known)]:
            assert [rule for rule, *_ in found.notes()] == notes
            assert found.unchecked == 0
        for found in judged[len(known) :]:
            assert found.notes() == []
            assert found.unchecked > 0


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_e_bit_is_held_to_the_messages_own_result_code(lua, tmp_path):
    # A Result-Code some grouped AVP holds, framing or not, is not it.
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    code = plugin_rules.avp(268, _U32.pack(3002), vendor=None)
    host = plugin_rules.avp(280, b"proxy.example.com", vendor=None)
    state = plugin_rules.avp(33, b"state", vendor=None)
    proxy = plugin_rules.avp(284, host + state + code, vendor=None)
    broken = plugin_rules.avp(284, host + state + code + b"bad!", vendor=None)
    head = plugin_rules.base(realm=False)[:-1]
    top, inside, unframed = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [
            plugin_rules.message(9, plugin_rules.P, 16777990, *head, code),
            _rla(proxy),
            _rla(broken),
        ],
    )
    assert "e-bit-missing" in {rule for _, rule, *_ in top.findings}
    for found in (inside, unframed):
        assert "e-bit-missing" not in {rule for _, rule, *_ in found.findings}


# An Rl-V that is Grouped, so that a grouped AVP's value holds another's.
_NESTED = (
    _DOCUMENT.replace(
        "Rl-V              16     6.2.16    Unsigned32",
        "Rl-V              16     6.2.16    Grouped   ",
    )
    .replace("at-most Rl-G/Rl-V", "at-most Rl-A")
    .replace("        [ Rl-N ]\n        *[ AVP ]", "        *[ AVP ]\n        [ Rl-G ]")
    + """

; Type: Grouped AVP
; Name: Rl-V
; Section: 6.2.16
Rl-V ::= < AVP header: 16 10415 >
        [ Rl-A ]
"""
)


def _nested(payload: bytes, framed: bool = True) -> constraints.Avp:
    """An Rl-G holding a Grouped Rl-V of `payload`, an Rl-A where it frames."""
    held = (
        (constraints.Avp("Rl-A", DataType.UNSIGNED32, payload[-4:]),) if framed else ()
    )
    return constraints.Avp(
        "Rl-G",
        DataType.GROUPED,
        _avp(16, payload),
        members=(
            constraints.Avp("Rl-V", DataType.GROUPED, payload, held, framed=framed),
        ),
    )


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_grouped_value_is_compared_where_it_frames_to_full_depth(lua, tmp_path):
    # Octet for octet, as a value of any other type that can be read; where
    # it, or a grouped AVP in it, does not frame, a guard, a relation and a
    # `unique` rule have no value of it.
    one, two = _u32(1, 1), _u32(1, 2)

    def wire(payload: bytes) -> bytes:
        return _avp(15, _avp(16, payload))

    flat = constraints.Avp("Rl-G", DataType.GROUPED, b"bad!", framed=False)
    excludes = _NESTED.replace(
        "equals count(request/Rl-Item)", "excludes not Rl-G = request/Rl-G"
    ).replace("*[ AVP ]\n        [ Rl-G ]", "[ Rl-G ]\n        [ Rl-N ]")
    equals = _NESTED.replace(
        "; AVP: Rl-N\n; Command: Relation-Answer",
        "; AVP: Rl-G\n; Command: Relation-Answer",
    ).replace("equals count(request/Rl-Item)", "equals request/Rl-G")
    for document, avp, run, note in (
        (
            excludes,
            "Rl-N",
            lambda value: [_N1, value],
            ("constraint-excludes", "Rl-N", "not allowed with not Rl-G = request/Rl-G"),
        ),
        (
            equals,
            "Rl-G",
            lambda value: [value],
            ("constraint-equals", "Rl-G", "not the value of request/Rl-G"),
        ),
    ):
        n = (_u32(11, 1),) if avp == "Rl-N" else ()
        _holds_both(
            lua,
            tmp_path,
            document,
            avp,
            [
                ((_rla(*n, wire(mine)), _rlr(theirs)), run(held), [asked], said)
                for mine, held, theirs, asked, said in (
                    (one, _nested(one), wire(one), _nested(one), None),
                    (one, _nested(one), wire(two), _nested(two), note),
                    # The outer payload does not frame, on either side.
                    (one, _nested(one), _avp(15, b"bad!"), flat, None),
                    # The nested one does not, on either side.
                    (one, _nested(one), wire(b"bad!"), _nested(b"bad!", False), None),
                    (b"bad!", _nested(b"bad!", False), wire(one), _nested(one), None),
                )
            ],
            index=1 if avp == "Rl-N" else 0,
        )
    # Given by its octets or its members alone, what does not frame or holds
    # no octets has no value.
    rule = plugin_rules.rule(equals, "Rl-G")
    for asked in (
        constraints.Avp("Rl-G", DataType.GROUPED, b"bad!"),
        constraints.Avp("Rl-G", DataType.GROUPED, members=(_A2,)),
    ):
        assert constraints.holds(rule, "Rl-G", [_nested(one)], [asked]).holds is None


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_unique_rule_reads_a_grouped_value_that_frames(lua, tmp_path):
    document = _NESTED + _UNIQUE[len(_DOCUMENT) :]
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    said = "same as in another Rl-G beside it"
    # A Failed-AVP frames or not itself: what it holds is never read.
    failed = plugin_rules.avp(279, plugin_rules.avp(15, b"bad!"), vendor=None)
    for payload, framed in (
        (_u32(1, 1), True),
        (b"bad!", False),
        (_avp(15, b"bad!"), None),
        (failed, True),
    ):
        pdu = _rlr(*(_avp(15, _avp(16, payload)) for _ in range(2)))
        (found,) = plugin_rules.judge(lua, rules, tmp_path, [pdu])
        members = {
            _u32(1, 1): (constraints.Avp("Rl-A", DataType.UNSIGNED32, _U32.pack(1)),),
            _avp(15, b"bad!"): (
                constraints.Avp("Rl-G", DataType.GROUPED, b"bad!", framed=False),
            ),
            failed: (constraints.Avp("Failed-AVP", DataType.GROUPED, failed[8:]),),
        }.get(payload, ())
        value = constraints.Avp(
            "Rl-V", DataType.GROUPED, payload, members, framed=framed is not False
        )
        python = constraints.unique("Rl-V", [_rlg(value), _rlg(value)])
        if framed:
            assert python == constraints.Check(False, said)
            assert found.notes() == [("constraint-unique", "Rl-G[2] > Rl-V", said)]
        else:
            assert python.holds is None
            assert found.notes() == []


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_grouped_value_holding_an_avp_of_no_known_type_is_not_compared(lua, tmp_path):
    # AVP 999, which no document defines, may be Grouped and not frame; Python
    # has it with no type, or the group by its octets alone, so that what is
    # in it is not known either. An empty group is a value.
    document = _NESTED.replace(
        "equals count(request/Rl-Item)", "excludes not Rl-G = request/Rl-G"
    )
    unknown = _avp(999, b"\0\0\0\1")

    def known(data_type: DataType | None) -> constraints.Avp:
        return constraints.Avp(
            "Rl-G",
            DataType.GROUPED,
            unknown,
            (constraints.Avp("AVP 999", data_type, b"\0\0\0\1"),),
        )

    inner = _avp(16, b"bad!")
    plain = constraints.Avp("Rl-G", DataType.GROUPED, inner)
    empty = constraints.Avp("Rl-G", DataType.GROUPED)
    one = _nested(_u32(1, 1))
    note = ("constraint-excludes", "Rl-N", "not allowed with not Rl-G = request/Rl-G")

    def case(mine, theirs, said):
        (a, python), (b, asked) = mine, theirs
        pair = (_rla(_u32(11, 1), _avp(15, a)), _rlr(_avp(15, b)))
        return pair, [_N1, python], [asked], said

    held = (_avp(16, _u32(1, 1)), one)
    _holds_both(
        lua,
        tmp_path,
        document,
        "Rl-N",
        [
            case(held, (unknown, known(None)), None),
            case((unknown, known(None)), (unknown, known(None)), None),
            # The outer payload alone splits into an AVP, of which nothing
            # says that it frames.
            case(held, (inner, plain), None),
            case(held, (inner, _nested(b"bad!", False)), None),
            case(held, (b"", empty), note),
            case((b"", empty), (b"", empty), None),
        ],
        index=1,
    )
    # Two copies of an undescribed payload are not known to be one value, and
    # members that are not those the payload frames do not describe it.
    other = constraints.Avp(
        "Rl-G",
        DataType.GROUPED,
        inner,
        (constraints.Avp("Rl-V", DataType.UNSIGNED32, b"\0\0\0\1"),),
    )
    for value in (plain, other, known(None)):
        wrapper = constraints.Avp("Wrapper", DataType.GROUPED, members=(value,))
        assert constraints.unique("Rl-G", [wrapper, wrapper]).holds is None
    wrapper = constraints.Avp(
        "Wrapper", DataType.GROUPED, members=(known(DataType.UNSIGNED32),)
    )
    assert constraints.unique("Rl-G", [wrapper, wrapper]).holds is False


def test_python_reads_no_member_of_a_payload_it_was_given_no_members_of():
    # A grouped AVP given by its octets alone is not known to lack anything.
    def check(line: str, group: constraints.Avp) -> bool | None:
        run = [_N1, group]
        name = "Rl-G" if line.startswith(("members", "flag")) else "Rl-N"
        return constraints.holds(_rule(line), name, run).holds

    opaque = constraints.Avp("Rl-G", DataType.GROUPED, _u32(16, 1), flags=0x40)
    typed = constraints.Avp(
        "Rl-G",
        DataType.GROUPED,
        _u32(16, 1),
        (constraints.Avp("Rl-V", DataType.UNSIGNED32, _U32.pack(1), flags=0x40),),
        flags=0x40,
    )
    empty = constraints.Avp("Rl-G", DataType.GROUPED, flags=0x40)
    for line, of_typed, of_empty in (
        ("requires Rl-G/Rl-V", True, False),
        ("excludes not Rl-G/Rl-V", True, False),
        ("excludes count(Rl-G/Rl-V) = 0", True, False),
        ("requires Rl-G[Rl-V = 1]", True, False),
        ("excludes not Rl-G[Rl-V = 1]", True, False),
        ("members total 1..2", True, False),
        ("flag M set deep", True, True),
    ):
        assert check(line, opaque) is None, line
        assert check(line, typed) is of_typed, line
        assert check(line, empty) is of_empty, line
    # Nor is a `unique` member of a group not known to hold it once.
    rule = [constraints.Avp("W", DataType.GROUPED, _u32(16, 1))] * 2
    assert constraints.unique("Rl-V", rule).holds is None


# Rl-B, which the request admits through its `* [ AVP ]` alone, the answer
# listing it.
_WILD_B = _DOCUMENT.replace("        [ Rl-B ]\n", "").replace(
    "        [ Rl-N ]\n        *[ AVP ]",
    "        [ Rl-N ]\n        [ Rl-B ]\n        *[ AVP ]",
)


def _clean(document: str) -> None:
    assert not [
        (f.rule, f.message)
        for f in lint(parser.parse(document))
        if f.rule.startswith("constraint")
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    ("line", "broken", "kept"),
    [
        ("at-most Rl-B", (2, 1), (1, 2)),
        ("equals Rl-B", (2, 1), (1, 1)),
        ("excludes Rl-B", (2, 1), (2, None)),
        ("excludes Rl-B = 1", (2, 1), (2, 3)),
        ("requires Rl-B", (2, None), (2, 1)),
        ("present-if Rl-B", (None, 1), (None, None)),
        ("absent-if not Rl-B", (2, None), (2, 1)),
        ("values 1 if Rl-B", (2, 1), (2, None)),
        ("range 1 if count(Rl-B) = 1", (2, 1), (2, None)),
        ("flag M set if Rl-B bit 0", (2, 1), (2, 2)),
        ("occurs 1 if Rl-B", (None, 1), (None, None)),
    ],
)
def test_a_first_name_the_body_admits_alone_is_read_in_the_plugin(
    lua, tmp_path, line, broken, kept
):
    document = _WILD_B.replace("at-most Rl-B", line)
    _clean(document)
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    rule = plugin_rules.rule(document, "Rl-A")
    for case, breach in ((broken, True), (kept, False)):
        a, b = case
        wire = [] if a is None else [_u32(1, a)]
        run = [] if a is None else [_a("Rl-A", DataType.UNSIGNED32, _U32.pack(a))]
        if b is not None:
            wire.append(_u64(2, b))
            run.append(_a("Rl-B", DataType.UNSIGNED64, _U64.pack(b)))
        (found,) = plugin_rules.judge(lua, rules, tmp_path, [_rlr(*wire)])
        assert bool(found.notes()) is breach, (case, found.findings)
        python = constraints.holds(rule, "Rl-A", run)
        assert (python.holds is False) is breach, (case, python)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_first_name_the_request_admits_alone_is_linted_as_it_is_read(lua, tmp_path):
    # Rl-Item, which the answer's rule counts, admitted by the request's
    # `* [ AVP ]` alone: clean, and held by both checkers. A request with no
    # `* [ AVP ]` holds none.
    open_request = _DOCUMENT.replace("        *[ Rl-Item ]\n", "").replace(
        "equals count(Rl-Item)", "range 1"
    )
    _clean(open_request)
    _holds_both(
        lua,
        tmp_path,
        open_request,
        "Rl-N",
        [
            ((_rla(_u32(11, 1)), _rlr(_ITEM)), [_N1], [_ITEM1], None),
            (
                (_rla(_u32(11, 1)), _rlr()),
                [_N1],
                [],
                (
                    "constraint-equals",
                    "Rl-N",
                    "not the value of count(request/Rl-Item)",
                ),
            ),
        ],
        index=1,
    )
    closed = open_request.replace("        *[ Rl-Item2 ]\n        *[ AVP ]\n", "")
    said = [f.message for f in lint(parser.parse(closed))]
    assert any("which the body of the request does not hold" in m for m in said), said


def test_vectors_hold_a_first_name_the_body_admits_alone(tmp_path):
    for line in (
        "at-most Rl-B",
        "excludes Rl-B",
        "requires Rl-B",
        "present-if Rl-B",
        "values 1 if Rl-B = 1",
    ):
        path = tmp_path / line.split()[0]
        path.mkdir()
        found, _ = plugin_rules.judge_vectors(
            path, _WILD_B.replace("at-most Rl-B", line)
        )
        what = f"constraint-{line.split()[0]}/Rl-A/6.1.1"
        ids = {v.id for v in found.vectors}
        assert f"16777990/RLR/negative/{what}" in ids, (line, found.skipped)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_first_name_a_grouped_avps_body_admits_alone_is_read(lua, tmp_path):
    # Within Rl-G, whose body is Rl-V and `* [ AVP ]`: an operand, and the
    # block's own AVP, admitted through it, compared as its own type. A rule
    # on an AVP the `* [ AVP ]` alone admits holds there where its block says
    # it holds wherever the AVP goes (`; Holds: format`; a carried one holds
    # where its AVP is listed, APPLICABILITY-2).
    open_g = _DOCUMENT.replace(
        "        [ Rl-V ]\n", "        [ Rl-V ]\n        *[ AVP ]\n"
    )
    for avp, line, held, said in (
        ("Rl-V", "at-most Rl-A", (_u32(16, 2), _u32(1, 1)), "above the value of Rl-A"),
        ("Rl-A", "at-most Rl-V", (_u32(1, 2), _u32(16, 1)), "above the value of Rl-V"),
        ("Rl-A", "at-most Rl-N", (_u32(1, 2), _u32(11, 1)), "above the value of Rl-N"),
        ("Rl-A", "range 1 if Rl-N", (_u32(1, 2), _u32(11, 1)), "2, not 1"),
    ):
        holds = "; Holds: format\n" if avp == "Rl-A" else ""
        document = open_g + (
            f"\n\n; Type: Interpreted Constraints\n; AVP: {avp}\n; Within: Rl-G\n"
            f"{holds}; Section: 6.2.15\n; Versions: 19.0.0\n> Read.\n    {line}\n"
        )
        _clean(document)
        rules = plugin_rules.write_rules(tmp_path, document, 16777990)
        broken, kept = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [_rlr(_avp(15, b"".join(held))), _rlr(_avp(15, held[0]))],
        )
        assert broken.notes() == [
            (f"constraint-{line.split()[0]}", f"Rl-G > {avp}", said)
        ], (line, broken.findings)
        assert kept.notes() == [], (line, kept.findings)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_base_protocols_rules_read_what_an_answer_admits_alone(lua, tmp_path):
    # RFC 6733 section 7.6: an answer holds a Result-Code or an
    # Experimental-Result, also one printing neither.
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    experimental = plugin_rules.avp(
        297,
        plugin_rules.avp(266, _U32.pack(10415), vendor=None)
        + plugin_rules.avp(298, _U32.pack(5001), vendor=None),
        vendor=None,
    )
    head = plugin_rules.base(realm=False)[:-1]
    neither, either = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [
            plugin_rules.message(9, plugin_rules.P, 16777990, *head),
            plugin_rules.message(9, plugin_rules.P, 16777990, *head, experimental),
        ],
    )
    said = "missing Result-Code, required with not Experimental-Result"
    assert neither.notes() == [("constraint-present-if", "RLA", said)]
    assert either.notes() == []
