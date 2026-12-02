"""`members total BOUNDS [if CONDITIONS]`: how many member AVPs a grouped
AVP holds, every occurrence of every name counted
(docs/grammar.md#interpreted-constraints), held alike by both checkers and
the vectors."""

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


def _rule(line: str, scope: str = "") -> ast.ConstraintRule:
    text = (
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n"
        f"{scope}; Section: 7.3.1\n; Versions: *..*\n"
        f"> Read.\n    {line}\n"
    )
    (block,) = plugin_rules.rules_of(text)
    (found,) = block.rules
    return found


_PPR = ast.Condition(path=("PPR-Flags",), bit="P-CSCF Restoration Request")


@pytest.mark.parametrize(
    ("line", "tree", "written"),
    [
        # Section 9's lines, and section 13.5's conversions.
        ("members total 1", ast.MembersTotalRule(low=1, high=1), None),
        ("members total 1..*", ast.MembersTotalRule(low=1), None),
        (
            'members total 0 if PPR-Flags bit "P-CSCF Restoration Request"',
            ast.MembersTotalRule(low=0, high=0, conditions=((_PPR,),)),
            None,
        ),
        (
            "members total 1..* if Treatment-Action = 1",
            ast.MembersTotalRule(
                low=1,
                conditions=((ast.Condition(path=("Treatment-Action",), value=1),),),
            ),
            None,
        ),
        ("members total 1..1", ast.MembersTotalRule(low=1, high=1), "members total 1"),
        ("members total 0..2", ast.MembersTotalRule(low=0, high=2), None),
        (
            "members total 0 if @header/E",
            ast.MembersTotalRule(
                low=0,
                high=0,
                conditions=((ast.Condition(root=ast.Root.HEADER, path=("E",)),),),
            ),
            None,
        ),
    ],
)
def test_a_members_total_rule_reads_and_formats_back(line, tree, written):
    rule = _rule(line)
    assert rule == tree
    assert formatter.constraint_rule(rule) == (written or line)
    assert _rule(formatter.constraint_rule(rule)) == tree


@pytest.mark.parametrize(
    ("line", "said"),
    [
        ("members total", "malformed rule"),
        ("members total x", "malformed rule"),
        ("members total 1 extra", "malformed rule"),
        ("members total *..2", "low bound is a number"),
        ("members total 2..1", "inverted"),
        ("members total -1", "greater than or equal to 0"),
        ("members totals 1", "unknown relation 'totals'"),
        ("members total 1 if request/X", "read no request"),
    ],
)
def test_a_malformed_members_total_rule_is_refused(line, said):
    with pytest.raises(DadParseError, match=said):
        parser.parse(
            "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
            "; Type: Interpreted Constraints\n; AVP: Example\n"
            "; Command: Example-Answer\n; Section: 7.3.1\n"
            f"; Versions: *..*\n> Read.\n    {line}\n"
        )


def test_the_linter_holds_a_members_total_rule_to_its_avp_and_body():
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Grouped AVP\n; Name: Mt-Pair\n; Section: 7.3.1\n"
        "Mt-Pair ::= < AVP header: 1 10415 >\n        { Mt-Leaf }\n"
        "        { Mt-Other }\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Mt-Pair\n; Section: 7.3.1\n"
        "; Versions: 19.0.0\n> Read.\n    members total 1\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Mt-Pair\n; Section: 7.3.1\n"
        "; Versions: 19.0.0\n> Read.\n    members total 3..*\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Mt-Leaf\n; Section: 7.3.2\n"
        "; Versions: 19.0.0\n> Read.\n    members total 0\n\n\n"
        "; Type: AVP Table\n; Section: 7.3\n"
        "; Columns: Name   Code   Section   Type         Must   May\n"
        "Mt-Pair    1   7.3.1   Grouped      V      M\n"
        "Mt-Leaf    2   7.3.2   Unsigned32   V      M\n"
        "Mt-Other   3   7.3.3   Unsigned32   V      M\n"
    )
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert any(
        "constraint-contradiction" in f and "requires 2 members" in f for f in found
    ), found
    assert any(
        "constraint-contradiction" in f and "admits 2 members at most" in f
        for f in found
    ), found
    assert any(
        "constraint-type-mismatch" in f
        and "members total rule needs a grouped AVP, not Unsigned32" in f
        for f in found
    ), found


def test_the_linter_counts_the_members_a_body_requires_not_its_optional_ones():
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Grouped AVP\n; Name: Mt-Any\n; Section: 7.3.1\n"
        "Mt-Any ::= < AVP header: 1 10415 >\n        [ Mt-Leaf ]\n"
        "        [ Mt-Other ]\n        *[ AVP ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Mt-Any\n; Section: 7.3.1\n"
        "; Versions: 19.0.0\n> Read.\n    members total 1\n"
        "    members total 0 if Mt-Any/Mt-Leaf\n\n\n"
        "; Type: AVP Table\n; Section: 7.3\n"
        "; Columns: Name   Code   Section   Type         Must   May\n"
        "Mt-Any     1   7.3.1   Grouped      V      M\n"
        "Mt-Leaf    2   7.3.2   Unsigned32   V      M\n"
        "Mt-Other   3   7.3.3   Unsigned32   V      M\n"
    )
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert not any("constraint-contradiction" in f for f in found), found


# A command holding any number of Mt-Group, of which each holds one member,
# whatever it is; Mt-Other, empty where the command's Mt-Mode is 1; and
# Mt-Req, whose body requires Mt-A, holding one member or more.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Total-Request, TTR
; Section: 6.1.1
<Total-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        *[ Mt-Group ]
        [ Mt-Other ]
        [ Mt-Mode ]
        [ Mt-Req ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Mt-Group
; Section: 6.2.1
Mt-Group ::= < AVP header: 1 10415 >
        [ Mt-A ]
        *[ Mt-B ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Mt-Other
; Section: 6.2.2
Mt-Other ::= < AVP header: 2 10415 >
        [ Mt-A ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Mt-Req
; Section: 6.2.3
Mt-Req ::= < AVP header: 3 10415 >
        { Mt-A }
        [ Mt-B ]


; Type: Interpreted Constraints
; AVP: Mt-Group
; Section: 6.2.1
; Versions: 19.0.0
> Exactly one AVP is included inside it.
    members total 1


; Type: Interpreted Constraints
; AVP: Mt-Other
; Command: Total-Request
; Section: 6.1.1
; Versions: 19.0.0
> In mode 1 it is included as an empty AVP.
    members total 0 if Mt-Mode = 1


; Type: Interpreted Constraints
; AVP: Mt-Req
; Section: 6.2.3
; Versions: 19.0.0
> It holds an AVP.
    members total 1..*


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May
Mt-Group          1      6.2.1     Grouped       V      M
Mt-Other          2      6.2.2     Grouped       V      M
Mt-Req            3      6.2.3     Grouped       V      M
Mt-A              4      6.2.4     Unsigned32    V      M
Mt-B              5      6.2.5     Unsigned32    V      M
Mt-Mode           6      6.2.6     Unsigned32    V      M
"""
)

_ONE = struct.pack("!I", 1)


def _avp(code: int, data: bytes) -> bytes:
    return plugin_rules.avp(code, data, flags=0)


def _ttr(*avps: bytes) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.R | plugin_rules.P, 16777990, *plugin_rules.base(), *avps
    )


_A, _B, _MODE = _avp(4, _ONE), _avp(5, _ONE), _avp(6, _ONE)

# (the message, the notes the plugin gives, as (path, message))
_CASES = [
    (_ttr(_avp(1, _A)), []),
    # An AVP the body admits only by `* [ AVP ]` is a member like another.
    (_ttr(_avp(1, _MODE)), []),
    (_ttr(_avp(1, b"")), [("Mt-Group", "0 members, not 1")]),
    # Repeated members, each occurrence counted.
    (_ttr(_avp(1, _B + _B)), [("Mt-Group", "2 members, not 1")]),
    (_ttr(_avp(1, _A + _MODE)), [("Mt-Group", "2 members, not 1")]),
    # A payload that does not frame: not checked.
    (_ttr(_avp(1, _A + _B[:-2])), []),
    # Two instances, each its own.
    (_ttr(_avp(1, _A), _avp(1, _A + _B)), [("Mt-Group[2]", "2 members, not 1")]),
    # Under the command's condition on a sibling.
    (
        _ttr(_avp(2, _A), _avp(6, _ONE)),
        [("Mt-Other", "1 members, not 0, with Mt-Mode = 1")],
    ),
    (_ttr(_avp(2, _A), _avp(6, struct.pack("!I", 2))), []),
    (_ttr(_avp(2, _A)), []),
    (_ttr(_avp(2, b""), _avp(6, _ONE)), []),
    (_ttr(_avp(3, _A + _B)), []),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_both_checkers_count_the_members(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    judged = plugin_rules.judge(lua, rules, tmp_path, [case[0] for case in _CASES])
    for (_, notes), found in zip(_CASES, judged, strict=True):
        assert [(path, text) for _, path, text in found.notes()] == notes, (
            found.findings
        )
        assert all(rule == "constraint-members-total" for rule, _, _ in found.notes())


def _member(name: str) -> constraints.Avp:
    return constraints.Avp(name, DataType.UNSIGNED32, _ONE)


def test_python_counts_the_members():
    total = plugin_rules.rule(_DOCUMENT, "Mt-Group")

    def group(*members: constraints.Avp, framed: bool = True) -> constraints.Avp:
        return constraints.Avp(
            "Mt-Group", DataType.GROUPED, members=members, framed=framed
        )

    for members, reason in (
        ((_member("Mt-A"),), None),
        ((_member("Mt-Mode"),), None),
        ((), "0 members, not 1"),
        ((_member("Mt-B"), _member("Mt-B")), "2 members, not 1"),
    ):
        found = constraints.holds(total, "Mt-Group", [group(*members)])
        assert found == constraints.Check(reason is None, reason)
    unframed = group(_member("Mt-A"), _member("Mt-B"), framed=False)
    assert constraints.holds(total, "Mt-Group", [unframed]).holds is None
    # Each instance in turn.
    found = constraints.holds(
        total,
        "Mt-Group",
        [group(_member("Mt-A")), group(_member("Mt-A"), _member("Mt-B"))],
    )
    assert found == constraints.Check(False, "2 members, not 1")
    other = plugin_rules.rule(_DOCUMENT, "Mt-Other")
    subject = constraints.Avp("Mt-Other", DataType.GROUPED, members=(_member("Mt-A"),))
    for mode, holds in ((1, False), (2, True), (None, True)):
        run = [subject]
        if mode is not None:
            run.append(
                constraints.Avp("Mt-Mode", DataType.UNSIGNED32, struct.pack("!I", mode))
            )
        assert constraints.holds(other, "Mt-Other", run).holds is holds
    # A value its condition cannot read: not checked.
    run = [subject, constraints.Avp("Mt-Mode", DataType.UNSIGNED32, b"\0")]
    assert constraints.holds(other, "Mt-Other", run).holds is None


def test_vectors_hold_and_break_the_total(tmp_path):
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
        "constraint-members-total/Mt-Group/6.2.1",
        "constraint-members-total/Mt-Other/6.1.1",
    ):
        assert f"16777990/TTR/negative/{what}" in ids, (what, found.skipped)
    # Its body requires a member, and the rule bounds none from above.
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    assert (
        skipped.get(("16777990/TTR", "constraint-members-total/Mt-Req/6.2.3"))
        == "no member can be added"
    ), skipped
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


def test_python_counts_the_members_of_a_grouped_avp_alone():
    total = _rule("members total 1")
    for avp in (
        constraints.Avp("Example", DataType.UNSIGNED32, _ONE),
        constraints.Avp("Example"),
    ):
        assert constraints.holds(total, "Example", [avp]).holds is None
    empty = constraints.Avp("Example", DataType.GROUPED)
    assert constraints.holds(total, "Example", [empty]) == constraints.Check(
        False, "0 members, not 1"
    )
    broken = constraints.Avp("Example", DataType.GROUPED, framed=False)
    assert constraints.holds(total, "Example", [broken]).holds is None


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_neither_checker_counts_the_members_of_a_scalar(lua, tmp_path):
    # The linter refuses the rule; were it written, neither checker reads it.
    document = _DOCUMENT.replace(
        "; AVP: Mt-Req\n; Section: 6.2.3", "; AVP: Mt-Mode\n; Section: 6.2.6"
    )
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    (found,) = plugin_rules.judge(lua, rules, tmp_path, [_ttr(_avp(6, _ONE))])
    assert found.notes() == []
    rule = plugin_rules.rule(document, "Mt-Mode")
    run = [constraints.Avp("Mt-Mode", DataType.UNSIGNED32, _ONE)]
    assert constraints.holds(rule, "Mt-Mode", run).holds is None


@pytest.mark.parametrize(
    "line",
    [
        "members total 2147483648",
        "members total 0..18446744073709551615",
        "occurs 0..2147483648",
        "length 1..4294967296 octets",
    ],
)
def test_a_count_beyond_the_largest_is_refused(line):
    with pytest.raises(DadParseError, match="beyond the largest count, 2147483647"):
        _rule(line, "; Within: Example-Group\n")


def test_the_largest_count_reads():
    rule = _rule("members total 2147483647")
    assert isinstance(rule, ast.MembersTotalRule) and rule.low == 2147483647


@pytest.mark.parametrize(
    "build",
    [
        lambda bound: ast.MembersTotalRule(low=bound, high=bound),
        lambda bound: ast.OccursRule(low=bound, high=bound),
        lambda bound: ast.LengthRule(unit=ast.LengthUnit.OCTETS, low=bound, high=bound),
        lambda bound: ast.LengthRule(unit=ast.LengthUnit.OCTETS, low=0, high=bound),
    ],
    ids=["members-total", "occurs", "length", "length-high"],
)
def test_the_tree_refuses_a_count_beyond_the_largest_as_the_parser_does(build):
    # Built otherwise than by the parser, as a caller of `constraints.holds`
    # may: the same refusal, not a verdict the plugin cannot give.
    for bound in (2**31, 2**64 - 1):
        with pytest.raises(ValueError, match=f"{bound} is beyond the largest count"):
            build(bound)
    build(2**31 - 1)
    # A range's bounds are integers, not counts.
    assert ast.RangeRule(low=2**64 - 1, high=2**64 - 1).high == 2**64 - 1
