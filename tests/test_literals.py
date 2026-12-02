"""Octet literals (`text "…"`, `hex "…"`), `starts`, open ranges and the
items `values` and `exclude` list (docs/grammar.md#interpreted-constraints):
read and written back alike, refused where malformed, and held to payloads
alike by both checkers."""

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
from seanchai.dad.ast import DataType, OctetLiteral, ValueRange
from seanchai.dad.parser import DadParseError
from seanchai.linter import lint


def _text(rule: str, scope: str = "; Command: Example-Request\n") -> str:
    return (
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        f"; Type: Interpreted Constraints\n; AVP: Example\n{scope}"
        f"; Section: 7.3.1\n; Versions: *..*\n> Read.\n    {rule}\n"
    )


def _rule(rule: str, scope: str = "; Command: Example-Request\n") -> ast.ConstraintRule:
    (block,) = plugin_rules.rules_of(_text(rule, scope))
    (found,) = block.rules
    return found


def _round_trip(rule: str, scope: str = "; Command: Example-Request\n") -> str:
    text = _text(rule, scope)
    tree, comments = parser.parse_with_comments(text)
    formatted = formatter.format_spec(tree, comments)
    assert parser.parse(formatted) == tree
    return formatted


# Section 6's examples and section 13.2's fixtures, each with its tree.
_EXAMPLES = [
    (
        'present-if request/Framed-IP-Netmask = hex "ffffffff"',
        "; Command: AA-Answer\n",
        ast.PredicateRule(
            kind=ast.PredicateKind.PRESENT_IF,
            conditions=(
                (
                    ast.Condition(
                        root=ast.Root.REQUEST,
                        path=("Framed-IP-Netmask",),
                        value=OctetLiteral(hex="ffffffff"),
                    ),
                ),
            ),
        ),
    ),
    (
        'values text "EAP-AKA", text "EAP-AKA\'"',
        "; Within: SIP-Auth-Data-Item\n; Application-ID: 16777265\n",
        ast.ValuesRule(
            values=(OctetLiteral(text="EAP-AKA"), OctetLiteral(text="EAP-AKA'"))
        ),
    ),
    (
        'values starts text "flus"',
        "",
        ast.ValuesRule(values=(OctetLiteral(text="flus", starts=True),)),
    ),
    (
        'exclude starts text "urn:service:"',
        "",
        ast.ExcludeRule(values=(OctetLiteral(text="urn:service:", starts=True),)),
    ),
    (
        'requires Service-Selection = text "*"',
        "; Within: APN-Configuration\n",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=(
                (
                    ast.Condition(
                        path=("Service-Selection",), value=OctetLiteral(text="*")
                    ),
                ),
            ),
        ),
    ),
    (
        "values 1, 3001..3010, 5000..*",
        "",
        ast.ValuesRule(
            values=(1, ValueRange(low=3001, high=3010), ValueRange(low=5000, high=None))
        ),
    ),
    (
        "present-if Result-Code in 2001, 5000..* and Codec-Data in starts hex"
        ' "75706c696e6b0a"',
        "",
        ast.PredicateRule(
            kind=ast.PredicateKind.PRESENT_IF,
            conditions=(
                (
                    ast.Condition(
                        path=("Result-Code",),
                        values=(2001, ValueRange(low=5000, high=None)),
                    ),
                    ast.Condition(
                        path=("Codec-Data",),
                        values=(OctetLiteral(hex="75706c696e6b0a", starts=True),),
                    ),
                ),
            ),
        ),
    ),
    (
        'present-if SIP-Auth-Data-Item/SIP-Authentication-Scheme = text "EAP-AKA\'"',
        "",
        ast.PredicateRule(
            kind=ast.PredicateKind.PRESENT_IF,
            conditions=(
                (
                    ast.Condition(
                        path=("SIP-Auth-Data-Item", "SIP-Authentication-Scheme"),
                        value=OctetLiteral(text="EAP-AKA'"),
                    ),
                ),
            ),
        ),
    ),
    (
        "exclude 0, DIAMETER_SUCCESS, 5000..*",
        "",
        ast.ExcludeRule(
            values=(0, "DIAMETER_SUCCESS", ValueRange(low=5000, high=None))
        ),
    ),
]


@pytest.mark.parametrize(
    ("line", "scope", "tree"), _EXAMPLES, ids=[e[0][:40] for e in _EXAMPLES]
)
def test_each_example_reads_as_one_tree_and_formats_back(line, scope, tree):
    assert _rule(line, scope) == tree
    # A line past 80 columns is wrapped after an `in` list's comma.
    joined = _round_trip(line, scope).replace(",\n        ", ", ")
    assert f"    {line}\n" in joined


@pytest.mark.parametrize(
    "inside",
    [
        "a, b",
        "a and b",
        "a or b",
        "a if b",
        "a/b",
        "[a]",
        "(a)",
        "back\\slash",
        "@message/X",
        "it's",
        "été",
        "été",
        "x" * 120,
        "count(X)",
        "starts text",
    ],
)
def test_a_literal_holds_any_text_and_formats_back(inside):
    line = f'requires X = text "{inside}"'
    rule = _rule(line)
    assert isinstance(rule, ast.PredicateRule)
    (((condition,),)) = rule.conditions
    assert condition.value == OctetLiteral(text=inside)
    assert f"    {line}\n" in _round_trip(line)


def test_composed_and_decomposed_text_are_two_literals():
    one = OctetLiteral(text="é")
    other = OctetLiteral(text="é")
    assert one != other and one.octets != other.octets
    assert one.meets("é".encode()) and not other.meets("é".encode())


def test_a_list_of_literals_is_wrapped_and_read_back_whole():
    names = ", ".join(f'text "value number {n}, a long one"' for n in range(6))
    line = f"requires X in {names}"
    formatted = _round_trip(line)
    assert any(row.startswith("        text") for row in formatted.splitlines())
    rule = _rule(line)
    assert isinstance(rule, ast.PredicateRule)
    assert len(rule.conditions[0][0].values) == 6


@pytest.mark.parametrize(
    ("line", "said"),
    [
        ('requires X = hex "FF"', "lower-case"),
        ('requires X = hex "abc"', "whole octets"),
        ('requires X = hex ""', "whole octets"),
        ('requires X = text ""', "holds a character"),
        ('requires X = text "a\u0001b"', "control"),
        # A line ends at U+2028, so the literal does too.
        ('requires X = text "a\u2028b"', "ends with"),
        ('values 1, text "a"', "not both"),
        ('requires X = starts text "a"', "starts stands in a list"),
        ('values text "a", text "a"', "names a value twice"),
        ("values 1..5, 4..*", "overlap"),
        ("values 5000..*, 6000", "is in range"),
        ("values 5..1", "reversed"),
        ('requires X = text "a', "ends with"),
        ('requires @header/Command-Code = text "a"', "holds no octets"),
    ],
)
def test_what_the_grammar_refuses_is_refused(line, said):
    with pytest.raises(DadParseError, match=said):
        parser.parse(_text(line))


def test_a_literal_list_is_held_to_octet_types_and_numbers_to_integer_ones():
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Ex-Number\n; Section: 7.3.1\n"
        '; Versions: 19.0.0\n> Read.\n    values text "a"\n\n\n'
        "; Type: Interpreted Constraints\n; AVP: Ex-Text\n; Section: 7.3.2\n"
        "; Versions: 19.0.0\n> Read.\n    exclude 1..5\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Ex-Kind\n; Section: 7.3.3\n"
        "; Versions: 19.0.0\n> Read.\n    values 1, 2\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Ex-Number\n; Section: 7.3.4\n"
        "; Versions: 19.0.0\n> Read.\n    values 7, 8\n    range 1..5\n\n\n"
        "; Type: Enumerated AVP\n; Name: Ex-Kind\n; Section: 7.3.3\n"
        "Ex-Kind ::= < Enumerated AVP header: 3 10415 >\n         ONE = 1\n"
        "         ; VOID = 2\n\n\n"
        "; Type: AVP Table\n; Section: 7.3\n"
        "; Columns: Name   Code   Section   Type         Must\n"
        "Ex-Number   1   7.3.1   Unsigned32   M,V\n"
        "Ex-Text     2   7.3.2   UTF8String   M,V\n"
        "Ex-Kind     3   7.3.3   Enumerated   M,V\n"
    )
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert any("values lists octets, which no Unsigned32 holds" in f for f in found)
    # As the linter has always worded it.
    assert any("a exclude needs an integer, not UTF8String" in f for f in found)
    assert any("values names 2, which Ex-Kind reserves or voids" in f for f in found)
    assert any("the range leaves none of the values" in f for f in found)


# (data type, payload, items as a list writes them, whether one is met)
_MATCHES = [
    (DataType.OCTET_STRING, b"\x00\xff\x80", 'hex "00ff80"', True),
    (DataType.OCTET_STRING, b"\x00\xff\x81", 'hex "00ff80"', False),
    (DataType.OCTET_STRING, b"\x00\xff\x80\x01", 'starts hex "00ff80"', True),
    (DataType.UTF8_STRING, "é".encode(), 'text "é"', True),
    (DataType.UTF8_STRING, "é".encode(), 'text "é"', False),
    (DataType.OCTET_STRING, b"\xc3\x28", 'text "a"', False),
    (DataType.UTF8_STRING, b"flus", 'starts text "flus"', True),
    (DataType.UTF8_STRING, b"flu", 'starts text "flus"', False),
    (DataType.UTF8_STRING, b"flusher", 'starts text "flus"', True),
    (DataType.UNSIGNED32, struct.pack("!I", 2**32 - 1), "5000..*", True),
    (DataType.UNSIGNED64, (2**64 - 1).to_bytes(8, "big"), "5000..*", True),
    (DataType.UNSIGNED32, struct.pack("!I", 4999), "5000..*", False),
    (DataType.UNSIGNED32, struct.pack("!I", 7), 'text "a"', None),
    (DataType.UTF8_STRING, b"a", "5000..*", None),
]


@pytest.mark.parametrize(("data_type", "payload", "items", "met"), _MATCHES)
def test_an_items_list_is_met_octet_for_octet_or_number_by_number(
    data_type, payload, items, met
):
    rule = _rule(f"values {items}", "")
    assert isinstance(rule, ast.ValuesRule)
    assert constraints.items_hold(rule.values, data_type, payload) is met


# A command whose AVPs `values` and `exclude` rules hold to literals and
# open ranges, in a block with no scope and in the command's.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Literal-Request, LTR
; Section: 6.1.1
<Literal-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Lt-Scheme ]
        [ Lt-Urn ]
        [ Lt-Raw ]
        [ Lt-Code ]
        [ Lt-Name ]
        [ Lt-Flag ]
        *[ AVP ]


; Type: Interpreted Constraints
; AVP: Lt-Scheme
; Command: Literal-Request
; Section: 6.1.1
; Versions: 19.0.0
> One of the two schemes.
    values text "EAP-AKA", text "EAP-AKA'"


; Type: Interpreted Constraints
; AVP: Lt-Urn
; Section: 6.2.2
; Versions: 19.0.0
> The prefix is left out.
    exclude starts text "urn:service:"


; Type: Interpreted Constraints
; AVP: Lt-Raw
; Section: 6.2.3
; Versions: 19.0.0
> Never all ones, nor NUL and a high octet.
    exclude hex "ffffffff", hex "0080"


; Type: Interpreted Constraints
; AVP: Lt-Code
; Section: 6.2.4
; Versions: 19.0.0
> A success or a permanent failure.
    values 2001, 5000..*


; Type: Interpreted Constraints
; AVP: Lt-Name
; Section: 6.2.5
; Versions: 19.0.0
> Its prefix.
    values starts text "flus"


; Type: Interpreted Constraints
; AVP: Lt-Flag
; Command: Literal-Request
; Section: 6.1.1
; Versions: 19.0.0
> Present for the AKA' scheme.
    present-if Lt-Scheme = text "EAP-AKA'"


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must
Lt-Scheme         1      6.2.1     UTF8String    M,V
Lt-Urn            2      6.2.2     UTF8String    M,V
Lt-Raw            3      6.2.3     OctetString   M,V
Lt-Code           4      6.2.4     Unsigned64    M,V
Lt-Name           5      6.2.5     UTF8String    M,V
Lt-Flag           6      6.2.6     Unsigned32    M,V
"""
)

_CODES = {"Lt-Scheme": 1, "Lt-Urn": 2, "Lt-Raw": 3, "Lt-Code": 4, "Lt-Name": 5}
_TYPES = {
    "Lt-Scheme": DataType.UTF8_STRING,
    "Lt-Urn": DataType.UTF8_STRING,
    "Lt-Raw": DataType.OCTET_STRING,
    "Lt-Code": DataType.UNSIGNED64,
    "Lt-Name": DataType.UTF8_STRING,
}

# (the AVP, its payload, whether its rule is breached)
_CASES = [
    ("Lt-Scheme", b"EAP-AKA'", False),
    ("Lt-Scheme", b"EAP-AKA", False),
    ("Lt-Scheme", b"EAP-AKB", True),
    ("Lt-Urn", b"urn:service:sos", True),
    ("Lt-Urn", b"sos", False),
    ("Lt-Raw", b"\xff\xff\xff\xff", True),
    ("Lt-Raw", b"\x00\x80", True),
    ("Lt-Raw", b"\x00\x81", False),
    ("Lt-Code", (2**64 - 1).to_bytes(8, "big"), False),
    ("Lt-Code", (2001).to_bytes(8, "big"), False),
    ("Lt-Code", (4999).to_bytes(8, "big"), True),
    ("Lt-Name", b"flus", False),
    ("Lt-Name", b"flu", True),
    ("Lt-Name", b"\xc3\x28", True),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_both_checkers_hold_payloads_to_literals_and_open_ranges(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    flag = plugin_rules.avp(6, struct.pack("!I", 1))
    messages = []
    for name, payload, _ in _CASES:
        extra = [flag] if payload == b"EAP-AKA'" else []
        messages.append(
            plugin_rules.message(
                9,
                plugin_rules.R | plugin_rules.P,
                16777990,
                *plugin_rules.base(),
                plugin_rules.avp(_CODES[name], payload),
                *extra,
            )
        )
    judged = plugin_rules.judge(lua, rules, tmp_path, messages)
    blocks = {b.avp: b for b in plugin_rules.rules_of(_DOCUMENT)}
    for (name, payload, breached), found in zip(_CASES, judged, strict=True):
        noted = [path for _, path, _ in found.notes()]
        assert noted == ([name] if breached else []), (name, payload, found.findings)
        (rule,) = blocks[name].rules
        subject = constraints.Avp(name, _TYPES[name], payload)
        python = (
            constraints.holds(rule, name, [subject])
            if isinstance(rule, ast.ValuesRule)
            else constraints.check(rule, payload, _TYPES[name])
        )
        assert python.holds is (not breached), (name, payload, python)


def test_each_literal_rule_gets_a_valid_and_a_negative_vector(tmp_path):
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
    for what in (
        "constraint-values/Lt-Scheme/6.1.1",
        "constraint-exclude/Lt-Urn/6.2.2",
        "constraint-exclude/Lt-Raw/6.2.3",
        "constraint-values/Lt-Code/6.2.4",
        "constraint-values/Lt-Name/6.2.5",
        "constraint-present-if/Lt-Flag/6.1.1",
    ):
        assert f"16777990/LTR/negative/{what}" in ids, (what, found.skipped)
    (maximal,) = (v for v in found.vectors if v.kind == "maximal")
    data = {node.name: node.data for node in maximal.tree}
    assert bytes.fromhex(data["Lt-Name"] or "").startswith(b"flus")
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


def test_a_values_rule_within_a_grouped_avp_is_broken_as_a_value_rule(tmp_path):
    document = (
        plugin_rules.HEAD
        + """

; Type: Message
; Name: Grouped-Request, GRR
; Section: 6.1.1
<Grouped-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Gr-Outer ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Gr-Outer
; Section: 6.2.1
Gr-Outer ::= < AVP header: 1 10415 >
        [ Gr-Qop ]


; Type: Interpreted Constraints
; AVP: Gr-Qop
; Within: Gr-Outer
; Section: 6.2.2
; Versions: 19.0.0
> It is auth.
    values text "auth"


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must
Gr-Outer          1      6.2.1     Grouped       M,V
Gr-Qop            2      6.2.2     UTF8String    M,V
"""
    )
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(document, "utf-8")
    out = tmp_path / "v.json"
    done = CliRunner().invoke(
        main,
        [
            "vectors",
            "--corpus",
            str(corpus),
            "--application",
            "16777990",
            "-o",
            str(out),
        ],
    )
    assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json(out.read_text())
    (negative,) = (
        v for v in found.vectors if v.kind == "negative" and "Gr-Qop" in v.id
    )
    assert negative.id == "16777990/GRR/negative/constraint-values/Gr-Qop/6.2.2"
    (maximal,) = (v for v in found.vectors if v.kind == "maximal")
    (outer,) = (node for node in maximal.tree if node.name == "Gr-Outer")
    assert [(n.name, n.data) for n in outer.children] == [("Gr-Qop", b"auth".hex())]
