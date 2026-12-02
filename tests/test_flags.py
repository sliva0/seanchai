"""`flag M set`, `flag M clear`, with `deep` and `if`: an AVP's M flag as a
clause states it beyond its AVP table (docs/grammar.md#interpreted-constraints),
held alike by both checkers and the vectors."""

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


@pytest.mark.parametrize(
    ("line", "tree"),
    [
        ("flag M clear", ast.FlagRule(set=False)),
        ("flag M set", ast.FlagRule(set=True)),
        ("flag M clear deep", ast.FlagRule(set=False, deep=True)),
        (
            "flag M clear if CC-Request-Type = INITIAL_REQUEST and"
            " request/Supported-Features and Result-Code = DIAMETER_SUCCESS",
            ast.FlagRule(
                set=False,
                conditions=(
                    (
                        ast.Condition(
                            path=("CC-Request-Type",), value="INITIAL_REQUEST"
                        ),
                        ast.Condition(
                            root=ast.Root.REQUEST, path=("Supported-Features",)
                        ),
                        ast.Condition(path=("Result-Code",), value="DIAMETER_SUCCESS"),
                    ),
                ),
            ),
        ),
        (
            "flag M set deep if @header/R",
            ast.FlagRule(
                set=True,
                deep=True,
                conditions=((ast.Condition(root=ast.Root.HEADER, path=("R",)),),),
            ),
        ),
    ],
)
def test_a_flag_rule_reads_and_formats_back(line, tree):
    rule = _rule(line)
    assert rule == tree
    assert formatter.constraint_rule(rule) == line


@pytest.mark.parametrize(
    ("line", "said"),
    [
        ("flag V set", "the M flag alone"),
        ("flag M on", "`set` or `clear`"),
        ("flag M set deeper", "malformed rule"),
        ("flag M set if", "malformed rule"),
        ("flag M clear if request/X", "reads the request"),
    ],
)
def test_a_malformed_flag_rule_is_refused(line, said):
    with pytest.raises(DadParseError, match=said):
        parser.parse(
            "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
            "; Type: Interpreted Constraints\n; AVP: Example\n; Section: 7.3.1\n"
            f"; Versions: *..*\n> Read.\n    {line}\n"
        )


def test_a_flag_rule_against_its_avp_table_is_refused_or_a_duplicate():
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Fl-Must\n; Section: 7.3.1\n"
        "; Versions: 19.0.0\n> Read.\n    flag M clear\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Fl-Never\n; Section: 7.3.2\n"
        "; Versions: 19.0.0\n> Read.\n    flag M clear\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Fl-Text\n; Section: 7.3.3\n"
        "; Versions: 19.0.0\n> Read.\n    flag M clear deep\n\n\n"
        "; Type: AVP Table\n; Section: 7.3\n"
        "; Columns: Name   Code   Section   Type         Must   M.not\n"
        "Fl-Must    1   7.3.1   Unsigned32   M,V   -\n"
        "Fl-Never   2   7.3.2   Unsigned32   V     M\n"
        "Fl-Text    3   7.3.3   UTF8String   V     -\n"
    )
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert any(
        "constraint-contradiction" in f and "M must for Fl-Must" in f for f in found
    ), found
    assert any(
        "constraint-duplicate" in f and "says so of Fl-Never already" in f
        for f in found
    ), found
    assert any(
        "constraint-type-mismatch" in f and "deep needs a grouped AVP" in f
        for f in found
    ), found


# A command whose Fl-Item is clear of M, with its members, deep, and whose
# Fl-Each is clear where its sibling Fl-Mode is 1; Fl-Item's Fl-Raw an
# OctetString, whose payload is no AVP to read.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Flag-Request, FLR
; Section: 6.1.1
<Flag-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Fl-Item ]
        *[ Fl-Each ]
        [ Fl-Mode ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Fl-Item
; Section: 6.2.1
Fl-Item ::= < AVP header: 1 10415 >
        [ Fl-Inner ]
        [ Fl-Raw ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Fl-Inner
; Section: 6.2.2
Fl-Inner ::= < AVP header: 2 10415 >
        [ Fl-Leaf ]


; Type: Interpreted Constraints
; AVP: Fl-Item
; Section: 6.2.1
; Versions: 19.0.0
> It and all AVPs within it have the M bit cleared.
    flag M clear deep


; Type: Interpreted Constraints
; AVP: Fl-Each
; Command: Flag-Request
; Section: 6.1.1
; Versions: 19.0.0
> In mode 1 it is not mandatory.
    flag M clear if Fl-Mode = 1


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May
Fl-Item           1      6.2.1     Grouped       V      M
Fl-Inner          2      6.2.2     Grouped       V      M
Fl-Leaf           3      6.2.3     Unsigned32    V      M
Fl-Raw            4      6.2.4     OctetString   V      M
Fl-Each           5      6.2.5     Unsigned32    V      M
Fl-Mode           6      6.2.6     Unsigned32    V      M
"""
)

M = plugin_rules.M
_ONE = struct.pack("!I", 1)


def _avp(code: int, data: bytes, mandatory: bool = False) -> bytes:
    return plugin_rules.avp(code, data, flags=M if mandatory else 0)


def _flr(*avps: bytes) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.R | plugin_rules.P, 16777990, *plugin_rules.base(), *avps
    )


# An OctetString holding what would read as an AVP with M set: not read.
_RAW = _avp(4, _avp(3, _ONE, mandatory=True))

# (the message, the notes the plugin gives, as paths)
_CASES = [
    (_flr(_avp(1, _avp(2, _avp(3, _ONE)) + _RAW)), []),
    (_flr(_avp(1, b"", mandatory=True)), ["Fl-Item"]),
    # A member of a member, and an AVP only `* [ AVP ]` admits.
    (
        _flr(_avp(1, _avp(2, _avp(3, _ONE, mandatory=True)))),
        ["Fl-Item > Fl-Inner > Fl-Leaf"],
    ),
    (_flr(_avp(1, _avp(6, _ONE, mandatory=True))), ["Fl-Item > Fl-Mode"]),
    # A member whose payload does not frame: not read into.
    (_flr(_avp(1, _avp(2, _avp(3, _ONE, mandatory=True)[:-2]))), []),
    # Failed-AVP within it is never read into.
    (
        _flr(
            _avp(
                1,
                plugin_rules.avp(
                    279, _avp(3, _ONE, mandatory=True), vendor=None, flags=0
                ),
            )
        ),
        [],
    ),
    # Two instances, two notes, where the condition holds.
    (
        _flr(_avp(5, _ONE, True), _avp(5, _ONE, True), _avp(6, _ONE)),
        ["Fl-Each[1]", "Fl-Each[2]"],
    ),
    (_flr(_avp(5, _ONE, True), _avp(6, struct.pack("!I", 2))), []),
    (_flr(_avp(5, _ONE, True)), []),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_both_checkers_hold_the_m_flag(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    judged = plugin_rules.judge(lua, rules, tmp_path, [case[0] for case in _CASES])
    for (_, notes), found in zip(_CASES, judged, strict=True):
        assert [path for _, path, _ in found.notes()] == notes, found.findings
        assert all(rule == "constraint-flag" for rule, _, _ in found.notes())


def test_python_holds_the_m_flag_deep_and_under_conditions():
    item = plugin_rules.rule(_DOCUMENT, "Fl-Item")
    leaf = constraints.Avp("Fl-Leaf", DataType.UNSIGNED32, _ONE, flags=M)
    inner = constraints.Avp("Fl-Inner", DataType.GROUPED, members=(leaf,))
    outer = constraints.Avp("Fl-Item", DataType.GROUPED, members=(inner,))
    assert constraints.holds(item, "Fl-Item", [outer]) == constraints.Check(
        False, "Fl-Item > Fl-Inner > Fl-Leaf: M flag set, must be clear"
    )
    broken = constraints.Avp(
        "Fl-Item", DataType.GROUPED, members=(), framed=False, flags=0
    )
    assert constraints.holds(item, "Fl-Item", [broken]).holds is True
    each = plugin_rules.rule(_DOCUMENT, "Fl-Each")
    subject = constraints.Avp("Fl-Each", DataType.UNSIGNED32, _ONE, flags=M)
    for mode, holds in ((1, False), (2, True)):
        run = [
            subject,
            constraints.Avp("Fl-Mode", DataType.UNSIGNED32, struct.pack("!I", mode)),
        ]
        assert constraints.holds(each, "Fl-Each", run).holds is holds


def test_vectors_set_and_break_the_m_flag(tmp_path):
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
    for what in ("constraint-flag/Fl-Item/6.2.1", "constraint-flag/Fl-Each/6.1.1"):
        assert f"16777990/FLR/negative/{what}" in ids, (what, found.skipped)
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
