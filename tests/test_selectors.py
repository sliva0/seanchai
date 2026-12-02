"""Instance selectors, `NAME[t1 and t2]` on a path's step
(docs/constraints.md#instance-selectors), held alike by both checkers and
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


def _block(line: str, scope: str = "; Command: Example-Request\n") -> str:
    return (
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n"
        f"{scope}; Section: 7.3.1\n; Versions: *..*\n> Read.\n    {line}\n"
    )


def _rule(line: str, scope: str = "; Command: Example-Request\n") -> ast.ConstraintRule:
    (block,) = plugin_rules.rules_of(_block(line, scope))
    (found,) = block.rules
    return found


@pytest.mark.parametrize(
    ("line", "scope"),
    [
        # Section 12's lines, and section 13.8's conversions.
        (
            "requires Supported-Features[Vendor-Id = 10415 and Feature-List-ID = 1]"
            "/Feature-List bit IMSRestorationInd",
            "; Command: Example-Request\n",
        ),
        ("occurs 0..1 if Flow-Grouping[not Flows]", "; Command: Example-Request\n"),
        (
            "present-if Media-Component-Description[Media-Component-Number = 0]"
            "/Media-Sub-Component",
            "; Command: Example-Request\n",
        ),
        (
            'excludes SAR-Flags bit "P-CSCF Restoration Indication" and not'
            " Supported-Features[Vendor-Id = 10415 and Feature-List-ID = 1]"
            "/Feature-List bit P-CSCF-Restoration-mechanism",
            "; Command: Example-Request\n",
        ),
        (
            "occurs 1 if APN-Validity-Time[not Service-Selection]",
            "; Within: NIDD-Authorization-Update\n",
        ),
        ("present-if count(A[B in 1, 2..3]/C) in 2..*", "; Command: Example-Request\n"),
        ('requires A[B in starts text "a]", text "b"]', "; Command: Example-Request\n"),
        ("requires A[B bit 3]/C[not D and E = X]/F", "; Command: Example-Request\n"),
        ("equals count(A[B = 1])", "; Command: Example-Request\n"),
    ],
)
def test_a_selector_reads_and_formats_back(line, scope):
    rule = _rule(line, scope)
    assert formatter.constraint_rule(rule) == line
    assert _rule(formatter.constraint_rule(rule), scope) == rule


def test_the_tree_of_a_selector():
    rule = _rule(
        "requires Supported-Features[Vendor-Id = 10415 and Feature-List-ID = 1]"
        "/Feature-List bit 3"
    )
    assert isinstance(rule, ast.PredicateRule)
    assert rule.conditions == (
        (
            ast.Condition(
                path=("Supported-Features", "Feature-List"),
                bit=3,
                where=(
                    ast.StepTests(
                        step=0,
                        tests=(
                            ast.Condition(path=("Vendor-Id",), value=10415),
                            ast.Condition(path=("Feature-List-ID",), value=1),
                        ),
                    ),
                ),
            ),
        ),
    )


@pytest.mark.parametrize(
    ("line", "said"),
    [
        ("requires A[B[C]]", "do not nest"),
        ("requires A[B or C]", "joined by `and`"),
        ("requires A[B", "ends with ']'"),
        ("requires A[]", "malformed condition"),
        ("requires A[B/C]", "one member"),
        ("requires A[count(B) = 1]", "one member"),
        ("requires A[@message/B]", "one member"),
        ("requires A[B = @message/C]", "one member"),
        ("requires @header/R[X]", "malformed"),
        ("requires A [B]", "malformed"),
    ],
)
def test_a_malformed_selector_is_refused(line, said):
    with pytest.raises(DadParseError, match=said):
        parser.parse(_block(line))


def test_the_linter_holds_a_selector_to_its_steps_body():
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Message\n; Name: Ls-Request, LSR\n; Section: 6.1.1\n"
        "<Ls-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >\n"
        "        < Session-Id >\n        [ Ls-X ]\n        *[ Ls-G ]\n\n\n"
        "; Type: Grouped AVP\n; Name: Ls-G\n; Section: 6.2.2\n"
        "Ls-G ::= < AVP header: 2 10415 >\n        [ Ls-A ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Ls-X\n; Command: Ls-Request\n"
        "; Section: 6.1.1\n; Versions: 19.0.0\n> Read.\n"
        "    requires Ls-G[Ls-B = 1]/Ls-A\n\n\n"
        "; Type: AVP Table\n; Section: 6.2\n"
        "; Columns: Name   Code   Section   Type          Must   May\n"
        "Ls-X              1      6.2.1     Unsigned32    V      M\n"
        "Ls-G              2      6.2.2     Grouped       V      M\n"
        "Ls-A              3      6.2.3     Unsigned32    V      M\n"
        "Ls-B              4      6.2.4     Unsigned32    V      M\n"
    )
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert any(
        f.startswith("constraint-not-member")
        and "a selector on Ls-G tests Ls-B, which its body does not hold" in f
        for f in found
    ), found


# A request holding Sf, each a vendor, a list id and a list, of which 3GPP's
# list 1 must have bit 0 set where Sl-X is present; Fg, one at most where
# one lacks Fl; and Sl-Y, present where two Fh or more have Fn 1.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Select-Request, SLR
; Section: 6.1.1
<Select-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        *[ Sf ]
        [ Sl-X ]
        *[ Fg ]
        *[ Fh ]
        [ Sl-Y ]
        [ Sl-Z ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Sf
; Section: 6.2.1
Sf ::= < AVP header: 1 10415 >
        [ Sf-Vendor ]
        [ Sf-Id ]
        [ Sf-List ]
        [ Sf-Text ]


; Type: Grouped AVP
; Name: Fg
; Section: 6.2.6
Fg ::= < AVP header: 6 10415 >
        [ Fl ]
        [ Fn ]


; Type: Grouped AVP
; Name: Fh
; Section: 6.2.11
Fh ::= < AVP header: 11 10415 >
        [ Fn ]


; Type: Enumerated AVP
; Name: Sf-Id
; Section: 6.2.3
Sf-Id ::= < Enumerated AVP header: 3 10415 >
         ONE = 1
         TWO = 2


; Type: Interpreted Constraints
; AVP: Sl-X
; Command: Select-Request
; Section: 6.1.1
; Versions: 19.0.0
> It needs bit 0 of 3GPP's list 1.
    requires Sf[Sf-Vendor = 10415 and Sf-Id = 1]/Sf-List bit 0


; Type: Interpreted Constraints
; AVP: Fg
; Command: Select-Request
; Section: 6.1.1
; Versions: 19.0.0
> One lacking Fl is alone.
    occurs 0..1 if Fg[not Fl]


; Type: Interpreted Constraints
; AVP: Sl-Y
; Command: Select-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is present beside two Fh of Fn 1.
    present-if count(Fh[Fn = 1]) in 2..*


; Type: Interpreted Constraints
; AVP: Sl-Z
; Command: Select-Request
; Section: 6.1.1
; Versions: 19.0.0
> It needs a list whose text is the number 1, which no text is.
    present-if Sf[Sf-Text = 1]/Sf-List


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May
Sf                1      6.2.1     Grouped       V      M
Sf-Vendor         2      6.2.2     Unsigned32    V      M
Sf-Id             3      6.2.3     Enumerated    V      M
Sf-List           4      6.2.4     Unsigned32    V      M
Sl-X              5      6.2.5     Unsigned32    V      M
Fg                6      6.2.6     Grouped       V      M
Fl                7      6.2.7     Unsigned32    V      M
Fn                8      6.2.8     Unsigned32    V      M
Sl-Y              9      6.2.9     Unsigned32    V      M
Sl-Z              10     6.2.10    Unsigned32    V      M
Fh                11     6.2.11    Grouped       V      M
Sf-Text           12     6.2.12    OctetString   V      M
"""
)


def _avp(code: int, data: bytes) -> bytes:
    return plugin_rules.avp(code, data, flags=0)


def _u(code: int, value: int) -> bytes:
    return _avp(code, struct.pack("!I", value))


def _slr(*avps: bytes) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.R | plugin_rules.P, 16777990, *plugin_rules.base(), *avps
    )


def _sf(vendor: int, list_id: bytes | int, bits: int) -> bytes:
    raw = list_id if isinstance(list_id, bytes) else struct.pack("!I", list_id)
    return _avp(1, _u(2, vendor) + _avp(3, raw) + _u(4, bits))


def _fg(*members: bytes) -> bytes:
    return _avp(6, b"".join(members))


def _fh(*members: bytes) -> bytes:
    return _avp(11, b"".join(members))


_X = _u(5, 1)
_Y = _u(9, 1)
_FL, _FN1, _FN2 = _u(7, 1), _u(8, 1), _u(8, 2)
_REQUIRES = "not allowed without Sf[Sf-Vendor = 10415 and Sf-Id = 1]/Sf-List bit 0"

# (the message, the notes the plugin gives, as (rule, path, message))
_CASES = [
    (_slr(_sf(10415, 1, 1), _X), []),
    # 3GPP's list 1 lacks the bit, another vendor's has it: breached, where
    # the bare path would hold of the other.
    (
        _slr(_sf(10415, 1, 0), _sf(99, 1, 1), _X),
        [("constraint-requires", "Sl-X", _REQUIRES)],
    ),
    (_slr(_sf(99, 1, 1), _X), [("constraint-requires", "Sl-X", _REQUIRES)]),
    # An instance its selector cannot tell of: unknown.
    (_slr(_sf(10415, 1, 0), _sf(10415, b"\0\0\1", 1), _X), []),
    # One that does not frame: unknown.
    (_slr(_sf(10415, 1, 0), _avp(1, _u(2, 10415)[:-2]), _X), []),
    (
        _slr(_fg(_FL), _fg(_FN1)),
        [("constraint-occurs", "Fg[2]", "2 instances, not 0 to 1, with Fg[not Fl]")],
    ),
    (_slr(_fg(_FL), _fg(_FL, _FN1)), []),
    (_slr(_fg(_FN1)), []),
    (
        _slr(_fh(_FN1), _fh(_FN1)),
        [
            (
                "constraint-present-if",
                "SLR",
                "missing Sl-Y, required with count(Fh[Fn = 1]) in 2..*",
            )
        ],
    ),
    (_slr(_fh(_FN1), _fh(_FN2)), []),
    (_slr(_fh(_FN1), _fh(_avp(8, b"\0\1"))), []),
    (_slr(_fh(_FN1), _fh(_FN1), _Y), []),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_both_checkers_select_instances(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    judged = plugin_rules.judge(lua, rules, tmp_path, [case[0] for case in _CASES])
    for (message, notes), found in zip(_CASES, judged, strict=True):
        assert found.notes() == notes, (message.hex(), found.findings)


def _a(name: str, payload: bytes | int, data_type: DataType = DataType.UNSIGNED32):
    raw = payload if isinstance(payload, bytes) else struct.pack("!I", payload)
    return constraints.Avp(name, data_type, raw)


def _group(name: str, *members: constraints.Avp, framed: bool = True):
    return constraints.Avp(name, DataType.GROUPED, members=members, framed=framed)


def test_python_selects_instances():
    requires = plugin_rules.rule(_DOCUMENT, "Sl-X")

    def sf(vendor: int, list_id: bytes | int, bits: int) -> constraints.Avp:
        return _group(
            "Sf",
            _a("Sf-Vendor", vendor),
            _a("Sf-Id", list_id, DataType.ENUMERATED),
            _a("Sf-List", bits),
        )

    x = _a("Sl-X", 1)
    assert constraints.holds(requires, "Sl-X", [sf(10415, 1, 1), x]).holds is True
    assert constraints.holds(
        requires, "Sl-X", [sf(10415, 1, 0), sf(99, 1, 1), x]
    ) == constraints.Check(False, _REQUIRES)
    assert (
        constraints.holds(
            requires, "Sl-X", [sf(10415, 1, 0), sf(10415, b"\0", 1), x]
        ).holds
        is None
    )
    broken = _group("Sf", framed=False)
    assert (
        constraints.holds(requires, "Sl-X", [sf(10415, 1, 0), broken, x]).holds is None
    )
    occurs = plugin_rules.rule(_DOCUMENT, "Fg")
    fl, fn1 = _a("Fl", 1), _a("Fn", 1)
    assert not constraints.holds(
        occurs, "Fg", [_group("Fg", fl), _group("Fg", fn1)]
    ).holds
    assert constraints.holds(occurs, "Fg", [_group("Fg", fl), _group("Fg", fl)]).holds
    present = plugin_rules.rule(_DOCUMENT, "Sl-Y")
    two = [_group("Fh", fn1), _group("Fh", fn1)]
    assert not constraints.holds(present, "Sl-Y", two).holds
    unread = [_group("Fh", fn1), _group("Fh", _a("Fn", b"\0"))]
    assert constraints.holds(present, "Sl-Y", unread).holds is None


def test_vectors_hold_and_break_rules_through_selectors(tmp_path):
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
        "constraint-requires/Sl-X/6.1.1",
        "constraint-occurs/Fg/6.1.1",
        "constraint-present-if/Sl-Y/6.1.1",
    ):
        assert f"16777990/SLR/negative/{what}" in ids, (what, sorted(ids), skipped)
    assert skipped[("16777990/SLR", "constraint-present-if/Sl-Z/6.1.1")] == (
        "the selected instance cannot be built"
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


# A predicate whose own condition selects among the instances of its AVP
# reads each instance as itself, whichever comes first: Python binds each,
# and so must the plugin.
_OWN_SELECTOR = _DOCUMENT.replace(
    "    occurs 0..1 if Fg[not Fl]", "    excludes Fg[Fl]"
)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_selector_on_the_rules_own_avp_reads_each_instance(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _OWN_SELECTOR, 16777990)
    excludes = plugin_rules.rule(_OWN_SELECTOR, "Fg")
    fl = _a("Fl", 1)
    cases = [
        (_slr(_fg(), _fg(_FL)), [_group("Fg"), _group("Fg", fl)], "Fg[2]"),
        (_slr(_fg(_FL), _fg()), [_group("Fg", fl), _group("Fg")], "Fg[1]"),
        (_slr(_fg(), _fg(_FN1)), [_group("Fg"), _group("Fg", _a("Fn", 1))], None),
    ]
    judged = plugin_rules.judge(lua, rules, tmp_path, [each[0] for each in cases])
    for (_, run, path), found in zip(cases, judged, strict=True):
        python = constraints.holds(excludes, "Fg", run)
        if path is None:
            assert python.holds is True
            assert found.notes() == []
        else:
            assert python == constraints.Check(False, "not allowed with Fg[Fl]")
            assert found.notes() == [
                ("constraint-excludes", path, "not allowed with Fg[Fl]")
            ]


# Two subjects' findings of one run: in one order, by the subject's name,
# in every Lua and every run of one.
_TWO_MISSING = _DOCUMENT.replace(
    "    occurs 0..1 if Fg[not Fl]", "    present-if @header/R"
).replace("    present-if count(Fh[Fn = 1]) in 2..*", "    present-if @header/R")


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
def test_the_plugin_reports_a_runs_findings_in_one_order(tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _TWO_MISSING, 16777990)
    expected = [
        ("constraint-present-if", "SLR", "missing Fg, required with @header/R"),
        ("constraint-present-if", "SLR", "missing Sl-Y, required with @header/R"),
    ]
    for lua in plugin_rules.LUAS:
        # Lua 5.4 seeds its hash order per process: several processes.
        for _ in range(8):
            (found,) = plugin_rules.judge(lua, rules, tmp_path, [_slr()])
            assert found.notes() == expected, lua


def test_a_members_total_negative_keeps_its_guard(tmp_path):
    document = _DOCUMENT.replace(
        "    occurs 0..1 if Fg[not Fl]", "    members total 1 if Fg[Fl]"
    )
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    (negative,) = (
        v
        for v in found.vectors
        if v.id == "16777990/SLR/negative/constraint-members-total/Fg/6.1.1"
    )
    # An instance its selector keeps, holding a member more than the rule
    # allows: emptied, it would be one the rule does not hold of.
    assert any(
        len(node.children) == 2 and any(c.name == "Fl" for c in node.children)
        for node in negative.tree
        if node.name == "Fg"
    )
