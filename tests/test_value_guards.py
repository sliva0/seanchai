"""`if` on value rules: `length`, `range`, `exclude`, `encoding`, `bits` and
`equals` holding only where their conditions do
(docs/grammar.md#interpreted-constraints), and a `digits` length counting
with the one digit-carrying codec that applies, held by the plugin's core
and built by the vectors."""

import json
import shutil
import struct
import subprocess

import plugin_rules
import pytest
from click.testing import CliRunner
from seanchai_corpus import CORPUS_DIR

from seanchai import vectors
from seanchai.cli import main
from seanchai.dad import ast, formatter, parser
from seanchai.dad.ast import Codec
from seanchai.dad.parser import DadParseError
from seanchai.linter import lint


def _rule(line: str) -> ast.ConstraintRule:
    text = (
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n"
        "; Command: Example-Answer\n; Section: 7.3.1\n; Versions: *..*\n"
        f"> Read.\n    {line}\n"
    )
    (block,) = plugin_rules.rules_of(text)
    (found,) = block.rules
    return found


def _when(condition: ast.Condition) -> tuple[tuple[ast.Condition, ...], ...]:
    return ((condition,),)


_R = ((ast.Condition(root=ast.Root.HEADER, path=("R",)),),)


@pytest.mark.parametrize(
    ("line", "tree"),
    [
        # The guards' lines, and conversions of the corpus's readings to
        # them.
        (
            'range 0..32 if IP-Address in starts hex "0001"',
            ast.RangeRule(
                low=0,
                high=32,
                conditions=_when(
                    ast.Condition(
                        path=("IP-Address",),
                        values=(ast.OctetLiteral(hex="0001", starts=True),),
                    )
                ),
            ),
        ),
        (
            "bits set 0 if @header/R",
            ast.BitsRule(relation=ast.BitsRelation.SET, bits=(0,), conditions=_R),
        ),
        (
            "length 8 octets if User-Equipment-Info-Type = EUI64",
            ast.LengthRule(
                unit=ast.LengthUnit.OCTETS,
                low=8,
                high=8,
                conditions=_when(
                    ast.Condition(path=("User-Equipment-Info-Type",), value="EUI64")
                ),
            ),
        ),
        (
            "encoding e164-tbcd if Subscription-Id-Type = END_USER_E164",
            ast.EncodingRule(
                codec=Codec.E164_TBCD,
                conditions=_when(
                    ast.Condition(path=("Subscription-Id-Type",), value="END_USER_E164")
                ),
            ),
        ),
        (
            "equals request/User-Name if Result-Code = DIAMETER_SUCCESS",
            ast.EqualsRule(
                reference=ast.Reference(root=ast.Root.REQUEST, path=("User-Name",)),
                conditions=_when(
                    ast.Condition(path=("Result-Code",), value="DIAMETER_SUCCESS")
                ),
            ),
        ),
        (
            "exclude 0 if Mode = 1 or not Mode",
            ast.ExcludeRule(
                values=(0,),
                conditions=(
                    (ast.Condition(path=("Mode",), value=1),),
                    (ast.Condition(path=("Mode",), negated=True),),
                ),
            ),
        ),
        # `if` inside an element's quoted name is its name's; a list item
        # named `if` follows a comma.
        (
            'encoding element TS24.008 10.5.5.32 "a if b" if Mode = 1',
            ast.EncodingRule(
                codec=Codec.ELEMENT,
                document="TS24.008",
                clause="10.5.5.32",
                element="a if b",
                conditions=_when(ast.Condition(path=("Mode",), value=1)),
            ),
        ),
        (
            "encoding ip-filter out from any if Mode",
            ast.EncodingRule(
                codec=Codec.IP_FILTER,
                filter=ast.IpFilter(
                    direction=ast.IpFilterDirection.OUT,
                    source=ast.IpFilterEnd(keywords=(ast.IpFilterKeyword.ANY,)),
                ),
                conditions=_when(ast.Condition(path=("Mode",))),
            ),
        ),
        ("exclude 1, if", ast.ExcludeRule(values=(1, "if"))),
        (
            "length 1..* characters",
            ast.LengthRule(unit=ast.LengthUnit.CHARACTERS, low=1),
        ),
    ],
)
def test_a_value_rule_after_if_reads_and_formats_back(line, tree):
    rule = _rule(line)
    assert rule == tree
    assert formatter.constraint_rule(rule) == line


@pytest.mark.parametrize(
    ("line", "said"),
    [
        ("range 0..32 if", "malformed rule"),
        ("bits set 0 if @header/R = 1", "takes no test"),
        ("length 8 octets if X if Y", "malformed condition"),
        ("equals X if", "malformed rule"),
        ("exclude 1 if X[Y or Z]", "joined by `and`"),
    ],
)
def test_a_malformed_value_rule_after_if_is_refused(line, said):
    with pytest.raises(DadParseError, match=said):
        parser.parse(
            "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
            "; Type: Interpreted Constraints\n; AVP: Example\n"
            "; Command: Example-Answer\n; Section: 7.3.1\n"
            f"; Versions: *..*\n> Read.\n    {line}\n"
        )


def test_a_value_rule_reading_the_request_needs_an_answer():
    with pytest.raises(DadParseError, match="scoped to no answer"):
        parser.parse(
            "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
            "; Type: Interpreted Constraints\n; AVP: Example\n; Section: 7.3.1\n"
            "; Versions: *..*\n> Read.\n    length 8 octets if request/X\n"
        )


# A command holding Gv-Data, an E.164 number in TBCD where Gv-Type is 0, in
# digits where it is 1, of 15 digits, and of 4 octets where Gv-Type is 2;
# Gv-Num up to 5 where Gv-Type is 1; Gv-Bits with bit 0 set in a request;
# Gv-Ex not 3 where Gv-Type is 2; Gv-Copy Gv-Data's where Gv-Type is 3; and
# any number of Gv-Group, each its Gv-Width up to 32 where its Gv-Kind is 1.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Guard-Request, GVR
; Section: 6.1.1
<Guard-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Gv-Type ]
        [ Gv-Data ]
        [ Gv-Num ]
        [ Gv-Bits ]
        [ Gv-Ex ]
        [ Gv-Copy ]
        *[ Gv-Group ]
        [ Gv-Err ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Gv-Group
; Section: 6.2.7
Gv-Group ::= < AVP header: 7 10415 >
        [ Gv-Kind ]
        [ Gv-Width ]


; Type: Interpreted Constraints
; AVP: Gv-Data
; Command: Guard-Request
; Section: 6.1.1
; Versions: 19.0.0
> Its number is E.164 in TBCD for type 0, digits for type 1, of 15 digits.
    encoding e164-tbcd if Gv-Type = 0
    encoding digits if Gv-Type = 1
    length 15 digits
> It is 4 octets for type 2.
    length 4 octets if Gv-Type = 2


; Type: Interpreted Constraints
; AVP: Gv-Num
; Command: Guard-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is at most 5 for type 1.
    range 0..5 if Gv-Type = 1


; Type: Interpreted Constraints
; AVP: Gv-Bits
; Section: 6.2.4
; Versions: 19.0.0
> A request sets its bit 0.
    bits set 0 if @header/R


; Type: Interpreted Constraints
; AVP: Gv-Ex
; Command: Guard-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is not 3 for type 2.
    exclude 3 if Gv-Type = 2


; Type: Interpreted Constraints
; AVP: Gv-Copy
; Command: Guard-Request
; Section: 6.1.1
; Versions: 19.0.0
> It copies the data for type 3.
    equals Gv-Data if Gv-Type = 3


; Type: Interpreted Constraints
; AVP: Gv-Err
; Section: 6.2.10
; Versions: 19.0.0
> In an error answer it is 0 or 1.
    range 0..1 if @header/E


; Type: Interpreted Constraints
; AVP: Gv-Width
; Within: Gv-Group
; Section: 6.2.7
; Versions: 19.0.0
> Of kind 1, it is 32 at most.
    range 0..32 if Gv-Kind = 1


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May
Gv-Type           1      6.2.1     Unsigned32    V      M
Gv-Data           2      6.2.2     OctetString   V      M
Gv-Num            3      6.2.3     Unsigned32    V      M
Gv-Bits           4      6.2.4     Unsigned32    V      M
Gv-Ex             5      6.2.5     Unsigned32    V      M
Gv-Copy           6      6.2.6     OctetString   V      M
Gv-Group          7      6.2.7     Grouped       V      M
Gv-Kind           8      6.2.8     Unsigned32    V      M
Gv-Width          9      6.2.9     Unsigned32    V      M
Gv-Err            10     6.2.10    Unsigned32    V      M
"""
)


def _u32(value: int) -> bytes:
    return struct.pack("!I", value)


def _avp(code: int, data: bytes) -> bytes:
    return plugin_rules.avp(code, data, flags=0)


def _tbcd(digits: str) -> bytes:
    padded = digits + "f" * (len(digits) % 2)
    return bytes(int(padded[i + 1] + padded[i], 16) for i in range(0, len(padded), 2))


def _gvr(*avps: bytes) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.R | plugin_rules.P, 16777990, *plugin_rules.base(), *avps
    )


def _type(value: int) -> bytes:
    return _avp(1, _u32(value))


def _group(kind: int, width: int) -> bytes:
    return _avp(7, _avp(8, _u32(kind)) + _avp(9, _u32(width)))


_FIFTEEN = "123456789012345"

# (the message, the notes the plugin gives, as (rule, path, message))
_CASES = [
    (_gvr(_type(0), _avp(2, _tbcd(_FIFTEEN))), []),
    (
        _gvr(_type(0), _avp(2, _tbcd(_FIFTEEN[:-1]))),
        [("constraint-length", "Gv-Data", "14 digits, not 15")],
    ),
    (_gvr(_type(1), _avp(2, _FIFTEEN.encode())), []),
    (
        _gvr(_type(1), _avp(2, _FIFTEEN[:-1].encode())),
        [("constraint-length", "Gv-Data", "14 digits, not 15")],
    ),
    # No encoding applies: digits are not counted.
    (_gvr(_avp(2, _FIFTEEN[:-1].encode())), []),
    # A type of the wrong length: no codec is known, nothing is counted.
    (_gvr(_avp(1, b"\0\0\1"), _avp(2, _FIFTEEN[:-1].encode())), []),
    (
        _gvr(_type(2), _avp(2, b"12345")),
        [("constraint-length", "Gv-Data", "5 octets, not 4")],
    ),
    (_gvr(_type(2), _avp(2, b"1234")), []),
    (
        _gvr(_type(1), _avp(3, _u32(9))),
        [("constraint-range", "Gv-Num", "9, not 0 to 5")],
    ),
    (_gvr(_type(2), _avp(3, _u32(9))), []),
    (_gvr(_avp(1, b"\0\0\1"), _avp(3, _u32(9))), []),
    (
        _gvr(_avp(4, _u32(2))),
        [("constraint-bits", "Gv-Bits", "bit 0 clear, must be set")],
    ),
    (_gvr(_avp(4, _u32(1))), []),
    (
        _gvr(_type(2), _avp(5, _u32(3))),
        [("constraint-exclude", "Gv-Ex", "3 is excluded")],
    ),
    (_gvr(_type(1), _avp(5, _u32(3))), []),
    (
        _gvr(_type(3), _avp(2, b"ab"), _avp(6, b"cd")),
        [("constraint-equals", "Gv-Copy", "not the value of Gv-Data")],
    ),
    (_gvr(_type(3), _avp(2, b"ab"), _avp(6, b"ab")), []),
    (_gvr(_type(1), _avp(2, _FIFTEEN.encode()), _avp(6, b"cd")), []),
    # A request never has the E bit.
    (_gvr(_avp(10, _u32(7))), []),
    # Each Gv-Group its own.
    (
        _gvr(_group(1, 40), _group(2, 40)),
        [("constraint-range", "Gv-Group[1] > Gv-Width", "40, not 0 to 32")],
    ),
    (_gvr(_group(2, 40), _group(1, 32)), []),
]


# The cases the core cannot tell all of, and the rules it leaves unchecked by
# reason (core.lua's REASON_ORDER); every other case leaves none, a rule
# that holds told apart from one not known.
_UNCHECKED = {
    # Gv-Data's 15 digits counted by no codec where Gv-Type is neither 0 nor
    # 1: no digit-carrying codec applies.
    _gvr(_avp(2, _FIFTEEN[:-1].encode())): {"codec": 1},
    _gvr(_type(2), _avp(2, b"12345")): {"codec": 1},
    _gvr(_type(2), _avp(2, b"1234")): {"codec": 1},
    _gvr(_type(3), _avp(2, b"ab"), _avp(6, b"cd")): {"codec": 1},
    _gvr(_type(3), _avp(2, b"ab"), _avp(6, b"ab")): {"codec": 1},
    # A Gv-Type of three octets: whether a codec applies is not known, nor
    # whether 4 octets are asked, nor whether the TBCD reading (of 28
    # digits, beyond E.164's 15) is: each for the type's reason.
    _gvr(_avp(1, b"\0\0\1"), _avp(2, _FIFTEEN[:-1].encode())): {"unreadable": 3},
    # Nor whether Gv-Num is held to 0 to 5.
    _gvr(_avp(1, b"\0\0\1"), _avp(3, _u32(9))): {"unreadable": 1},
}


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_holds_a_value_rule_where_its_conditions_do(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT)
    judged = plugin_rules.judge(lua, rules, tmp_path, [case[0] for case in _CASES])
    for (message, notes), found in zip(_CASES, judged, strict=True):
        assert found.notes() == notes, (message.hex(), found.findings)
        assert found.reasons == _UNCHECKED.get(message, {}), message.hex()


def _linted(rules: str, body: str = "        [ Lg-Type ]\n") -> list[str]:
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Message\n; Name: Lg-Request, LGR\n; Section: 6.1.1\n"
        "<Lg-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >\n"
        "        < Session-Id >\n        [ Lg-Data ]\n"
        f"{body}\n\n"
        "; Type: Interpreted Constraints\n; AVP: Lg-Data\n; Command: Lg-Request\n"
        "; Section: 6.1.1\n; Versions: 19.0.0\n> Read.\n"
        + "".join(f"    {line}\n" for line in rules.splitlines())
        + "\n\n; Type: AVP Table\n; Section: 6.2\n"
        "; Columns: Name   Code   Section   Type          Must   May\n"
        "Lg-Data           1      6.2.1     OctetString   V      M\n"
        "Lg-Type           2      6.2.2     Unsigned32    V      M\n"
    )
    return [
        f"{f.rule}: {f.message}"
        for f in lint(parser.parse(text))
        if f.rule == "constraint-contradiction"
    ]


def test_the_linter_refuses_two_codecs_not_shown_exclusive():
    exclusive = "encoding e164-tbcd if Lg-Type = 0\nencoding digits if Lg-Type in 1, 2"
    assert _linted(exclusive) == []
    # The sibling repeated: two conditions may both hold.
    found = _linted(exclusive, "        *[ Lg-Type ]\n")
    assert any("e164-tbcd cannot both hold" in f for f in found), found
    # Values in common.
    found = _linted(
        "encoding e164-tbcd if Lg-Type = 0\nencoding digits if Lg-Type in 0..2"
    )
    assert any("cannot both hold" in f for f in found), found
    # One with no condition beside one after `if`.
    found = _linted("encoding e164-tbcd\nencoding digits if Lg-Type = 1")
    assert any("cannot both hold" in f for f in found), found
    # A rule after `if` that the others leave no value for.
    found = _linted("length 3 octets\nlength 5 octets if Lg-Type = 1")
    assert any("leave none" in f for f in found), found
    # Rules after `if` that do not hold together, under other conditions.
    assert (
        _linted("length 3 octets if Lg-Type = 0\nlength 5 octets if Lg-Type = 1") == []
    )
    # A digit length beside a digit codec after `if`.
    assert _linted("length 15 digits\nencoding digits if Lg-Type = 1") == []


def test_vectors_hold_and_break_a_value_rule_where_its_conditions_do(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(_DOCUMENT, "utf-8")
    options = ["--corpus", str(corpus), "--application", "16777990"]
    for command in (
        ["vectors", *options, "-o", str(tmp_path / "v.json")],
        [
            "wireshark-plugin",
            "--corpus",
            str(corpus),
            "--rules-only",
            "-o",
            str(tmp_path / "r.lua"),
        ],
    ):
        done = CliRunner().invoke(main, command)
        assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json((tmp_path / "v.json").read_text())
    ids = {v.id for v in found.vectors}
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    for what in (
        "negative/constraint-encoding/Gv-Data/6.1.1",
        "negative/constraint-length/Gv-Data/6.1.1",
        "negative/constraint-range/Gv-Num/6.1.1",
        "negative/constraint-bits/Gv-Bits/6.2.4",
        "negative/constraint-exclude/Gv-Ex/6.1.1",
        "negative/constraint-equals/Gv-Copy/6.1.1",
        "negative/constraint-range/Gv-Width/6.2.7",
        "maximal/conditional/range/Gv-Num",
        "maximal/conditional/exclude/Gv-Ex",
        "maximal/conditional/range/Gv-Width",
    ):
        assert f"16777990/GVR/{what}" in ids, (what, sorted(ids), skipped)
    # A request has no E bit.
    assert skipped[("16777990/GVR", "constraint-range/Gv-Err/6.2.10")] == (
        "the condition is fixed by the command's header"
    )
    if not plugin_rules.LUAS:
        return
    lines = tmp_path / "lines.txt"
    lines.write_text("".join(f"{v.octets}\t\n" for v in found.vectors))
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


# A named value an `exclude` after `if` lists, read in the AVP's own values
# by the plugin's core.
_NAMED = (
    _DOCUMENT.replace(
        "        [ Gv-Err ]\n", "        [ Gv-Err ]\n        [ Gv-Enum ]\n"
    )
    .replace(
        "; Type: AVP Table\n",
        """; Type: Enumerated AVP
; Name: Gv-Enum
; Section: 6.2.11
Gv-Enum ::= < Enumerated AVP header: 11 10415 >
         ONE = 1
         TWO = 2


; Type: Interpreted Constraints
; AVP: Gv-Enum
; Command: Guard-Request
; Section: 6.1.1
; Versions: 19.0.0
> A request does not take ONE.
    exclude ONE if @header/R


; Type: AVP Table
""",
    )
    .replace(
        "Gv-Err            10     6.2.10    Unsigned32    V      M\n",
        "Gv-Err            10     6.2.10    Unsigned32    V      M\n"
        "Gv-Enum           11     6.2.11    Enumerated    V      M\n",
    )
)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_reads_a_guarded_exclusions_names(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _NAMED)
    judged = plugin_rules.judge(
        lua, rules, tmp_path, [_gvr(_avp(11, _u32(1))), _gvr(_avp(11, _u32(2)))]
    )
    assert [found.notes() for found in judged] == [
        [("constraint-exclude", "Gv-Enum", "1 is excluded")],
        [],
    ]


# Operands of no value, a request cut short and a digit length: _DOCUMENT
# with an answer, a
# grouped Gv-Other whose Gv-Nested a block within it reads as TBCD, and
# rules whose conditions read an operand that is no value (its encoding
# breaking where a scope not walked yet, or the request's command, holds
# it) or a request cut short.
_NO_VALUE_DOCUMENT = (
    _DOCUMENT.replace(
        "; Type: Grouped AVP",
        """; Type: Message
; Name: Guard-Answer, GVA
; Section: 6.1.2
<Guard-Answer> ::= < Diameter Header: 9, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Result-Code }
        [ Gv-Ex ]
        *[ AVP ]


; Type: Grouped AVP""",
        1,
    )
    .replace("        [ Gv-Width ]", "        [ Gv-Width ]\n        [ Gv-Nested ]")
    .replace("        *[ Gv-Group ]", "        *[ Gv-Group ]\n        [ Gv-Other ]")
    .replace(
        "; Type: AVP Table",
        """; Type: Grouped AVP
; Name: Gv-Other
; Section: 6.2.12
Gv-Other ::= < AVP header: 12 10415 >
        [ Gv-Nested ]


; Type: AVP Table""",
        1,
    )
    + "Gv-Other          12     6.2.12    Grouped       V      M\n"
    + "Gv-Nested         11     6.2.11    OctetString   V      M\n"
    + """

; Type: Interpreted Constraints
; AVP: Gv-Nested
; Within: Gv-Other
; Section: 6.2.12
; Versions: 19.0.0
> The nested number is TBCD.
    encoding e164-tbcd


; Type: Interpreted Constraints
; AVP: Gv-Width
; Within: Gv-Group
; Section: 6.2.7
; Versions: 19.0.0
> A guard reads a member of another grouped AVP.
    exclude 9 if @message/Gv-Other/Gv-Nested = hex "ff"


; Type: Interpreted Constraints
; AVP: Gv-Ex
; Command: Guard-Answer
; Section: 6.1.2
; Versions: 19.0.0
> A guard reads the request's data.
    exclude 3 if request/Gv-Data = hex "ff"
> Another counts the request's types.
    exclude 4 if not count(request/Gv-Type) in 0..1


; Type: Interpreted Constraints
; AVP: Gv-Copy
; Command: Guard-Request
; Section: 6.1.1
; Versions: 19.0.0
> An encoding's guard reads another AVP held to an encoding.
    encoding digits if Gv-Data = hex "ff"
"""
)


def _gva(*avps: bytes) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.P, 16777990, *plugin_rules.base(realm=False), *avps
    )


_TBCD_NOTE = "not TBCD digits, '1111' filling only the end"
_NESTED = _avp(12, _avp(11, b"\xff"))
_WIDTH = _avp(7, _avp(9, _u32(9)))
_COUNTED = _gvr(_type(0), _type(0), _avp(2, b"\x11"))

# Each message, or (answer, request), the notes it draws and the rules it
# leaves unchecked by reason.
_NO_VALUE_CASES = [
    # Gv-Nested, ff, is no TBCD number within Gv-Other, walked after
    # Gv-Group or before it: Gv-Width's guard comparing it is not known.
    (
        _gvr(_WIDTH, _NESTED),
        [("constraint-encoding", "Gv-Other > Gv-Nested", _TBCD_NOTE)],
        {"unreadable": 1},
    ),
    (
        _gvr(_NESTED, _WIDTH),
        [("constraint-encoding", "Gv-Other > Gv-Nested", _TBCD_NOTE)],
        {"unreadable": 1},
    ),
    # The request's Gv-Data, ff, is no TBCD number in the request's
    # command (Gv-Type 0): the answer's guard comparing it is not known.
    ((_gva(_avp(5, _u32(3))), _gvr(_type(0), _avp(2, b"\xff"))), [], {"unreadable": 1}),
    # A request cut inside its Gv-Data after two Gv-Types: the count
    # proves nothing of it, nor does the other guard's read.
    ((_gva(_avp(5, _u32(4))), _COUNTED[:-6]), [], {"request-incomplete": 3}),
    # Gv-Copy's encoding guard reads Gv-Data, no TBCD number: not known
    # whether Gv-Copy is held to digits.
    (
        _gvr(_type(0), _avp(2, b"\xff"), _avp(6, b"abc")),
        [("constraint-encoding", "Gv-Data", _TBCD_NOTE)],
        {"unreadable": 2},
    ),
    # 16 TBCD digits, no E.164 number: its digits are not
    # counted against the 15 asked.
    (
        _gvr(_type(0), _avp(2, bytes.fromhex("1122334455667788"))),
        [
            (
                "constraint-encoding",
                "Gv-Data",
                "16 digits, an E.164 number is at most 15",
            )
        ],
        {"unreadable": 1},
    ),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    ("message", "notes", "reasons"),
    _NO_VALUE_CASES,
    ids=[
        "member-after",
        "member-before",
        "request-operand",
        "cut-request",
        "encoding-guard",
        "digits",
    ],
)
def test_an_operand_of_no_value_or_a_cut_request_proves_nothing(
    lua, tmp_path, message, notes, reasons
):
    rules = plugin_rules.write_rules(tmp_path, _NO_VALUE_DOCUMENT)
    (found,) = plugin_rules.judge(lua, rules, tmp_path, [message])

    assert found.notes() == notes, found.findings
    assert found.reasons == reasons
