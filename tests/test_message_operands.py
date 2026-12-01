"""`@header/` and `@message/`: conditions on the header and the top level of
the message holding the AVP checked (docs/grammar.md#interpreted-constraints).
The parser reads them by their first characters, so no legacy path through
AVPs changes meaning; both checkers read them alike."""

import struct

import plugin_rules
import pytest

from seanchai import constraints
from seanchai.dad import ast, formatter, parser
from seanchai.dad.ast import DataType
from seanchai.dad.parser import DadParseError
from seanchai.linter import lint

R, P, E, T = plugin_rules.R, plugin_rules.P, plugin_rules.E, plugin_rules.T


def _block(rule: str, scope: str = "; Within: Example-Group\n") -> str:
    return (
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        f"; Type: Interpreted Constraints\n; AVP: Example\n{scope}"
        f"; Section: 7.3.1\n; Versions: *..*\n> Read.\n    {rule}\n"
    )


def _rule(rule: str, scope: str = "; Within: Example-Group\n") -> ast.ConstraintRule:
    (block,) = plugin_rules.rules_of(_block(rule, scope))
    (found,) = block.rules
    return found


def _condition(**fields) -> ast.Condition:
    return ast.Condition(**fields)


_HEADER = ast.Root.HEADER
_MESSAGE = ast.Root.MESSAGE

# Section 5's examples, each with the tree it must give.
_EXAMPLES = [
    (
        "present-if @header/E and Result-Code = DIAMETER_REDIRECT_INDICATION",
        ast.PredicateRule(
            kind=ast.PredicateKind.PRESENT_IF,
            conditions=(
                (
                    _condition(root=_HEADER, path=("E",)),
                    _condition(
                        path=("Result-Code",), value="DIAMETER_REDIRECT_INDICATION"
                    ),
                ),
            ),
        ),
    ),
    (
        "absent-if not @header/Command-Code = 271",
        ast.PredicateRule(
            kind=ast.PredicateKind.ABSENT_IF,
            conditions=(
                (
                    _condition(
                        root=_HEADER, path=("Command-Code",), value=271, negated=True
                    ),
                ),
            ),
        ),
    ),
    (
        "requires not @header/Command-Code in 257, 280, 282",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=(
                (
                    _condition(
                        root=_HEADER,
                        path=("Command-Code",),
                        values=(257, 280, 282),
                        negated=True,
                    ),
                ),
            ),
        ),
    ),
    (
        "present-if OC-Feature-Vector bit OC_PEER_REPORT and @header/R",
        ast.PredicateRule(
            kind=ast.PredicateKind.PRESENT_IF,
            conditions=(
                (
                    _condition(path=("OC-Feature-Vector",), bit="OC_PEER_REPORT"),
                    _condition(root=_HEADER, path=("R",)),
                ),
            ),
        ),
    ),
    (
        "requires @message/Origin-Host",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=((_condition(root=_MESSAGE, path=("Origin-Host",)),),),
        ),
    ),
    (
        "excludes Load-Type = HOST and not SourceID = @message/Origin-Host",
        ast.PredicateRule(
            kind=ast.PredicateKind.EXCLUDES,
            conditions=(
                (
                    _condition(path=("Load-Type",), value="HOST"),
                    _condition(
                        path=("SourceID",),
                        value=ast.Reference(root=_MESSAGE, path=("Origin-Host",)),
                        negated=True,
                    ),
                ),
            ),
        ),
    ),
    (
        "requires @header/Application-ID in 0..3, 4294967295",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=(
                (
                    _condition(
                        root=_HEADER,
                        path=("Application-ID",),
                        values=(ast.ValueRange(low=0, high=3), 4294967295),
                    ),
                ),
            ),
        ),
    ),
    (
        "equals @message/Origin-Host",
        ast.EqualsRule(reference=ast.Reference(root=_MESSAGE, path=("Origin-Host",))),
    ),
    (
        "occurs 0..1 if not @header/T and @message/Example-Group",
        ast.OccursRule(
            low=0,
            high=1,
            conditions=(
                (
                    _condition(root=_HEADER, path=("T",), negated=True),
                    _condition(root=_MESSAGE, path=("Example-Group",)),
                ),
            ),
        ),
    ),
]


@pytest.mark.parametrize(("line", "tree"), _EXAMPLES, ids=[e[0] for e in _EXAMPLES])
def test_each_example_reads_as_one_tree_and_formats_back(line, tree):
    rule = _rule(line)
    assert rule == tree
    assert formatter.constraint_rule(rule) == line


# The lines a legacy file may hold, read as paths through AVPs named
# `message`, `header` and `count`, and values named `text`, `hex` and
# `starts`, as before.
_LEGACY = [
    (
        "requires message/Origin-Host",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=((_condition(path=("message", "Origin-Host")),),),
        ),
    ),
    (
        "requires header/R",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=((_condition(path=("header", "R")),),),
        ),
    ),
    (
        "absent-if count = 5",
        ast.PredicateRule(
            kind=ast.PredicateKind.ABSENT_IF,
            conditions=((_condition(path=("count",), value=5),),),
        ),
    ),
    (
        "absent-if count in 1..2",
        ast.PredicateRule(
            kind=ast.PredicateKind.ABSENT_IF,
            conditions=(
                (_condition(path=("count",), values=(ast.ValueRange(low=1, high=2),)),),
            ),
        ),
    ),
    (
        "requires X = text",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=((_condition(path=("X",), value="text"),),),
        ),
    ),
    (
        "requires X in hex, starts",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=((_condition(path=("X",), values=("hex", "starts")),),),
        ),
    ),
    (
        "equals message/Y",
        ast.EqualsRule(reference=ast.Reference(path=("message", "Y"))),
    ),
    (
        "requires not = 5",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=((_condition(path=("not",), value=5),),),
        ),
    ),
    (
        "requires starts and text",
        ast.PredicateRule(
            kind=ast.PredicateKind.REQUIRES,
            conditions=((_condition(path=("starts",)), _condition(path=("text",))),),
        ),
    ),
]


@pytest.mark.parametrize(("line", "tree"), _LEGACY, ids=[e[0] for e in _LEGACY])
def test_a_legacy_line_keeps_its_tree(line, tree):
    rule = _rule(line, "; Command: Example-Request\n")
    assert rule == tree
    assert formatter.constraint_rule(rule) == line


@pytest.mark.parametrize(
    ("line", "scope", "said"),
    [
        ("requires @message/Origin-Host", "; Command: Example-Request\n", "@message/"),
        ("requires @message/Origin-Host", "; Messages: answers\n", "@message/"),
        ("requires request/@header/R", "; Command: Example-Answer\n", "malformed"),
        ("requires @message/request/X", "", "reads the checked message alone"),
        ("requires @header/R = 1", "", "takes no test"),
        ("requires @header/R/X", "", "nothing below it"),
        ("requires @header/Command-Code bit 1", "", "integer"),
        ("requires @header/Command-Code", "", "integer"),
        ("requires @header/Command-Code = ANSWER", "", "integer"),
        ("requires @header/Command-Code = @message/X", "", "header"),
        ("requires @Header/R", "", "@ begins only"),
        ("requires @header/r", "", "the header's fields"),
        ("requires @header/Flags", "", "the header's fields"),
        ("requires X = @header/R", "", "request/ or @message/"),
        ("equals @header/Application-ID", "", "not yet supported"),
        ("requires X = 18446744073709551616", "", "beyond every integer type"),
        ("range -9223372036854775809..0", "", "beyond every integer type"),
        ("requires X in 5000..*", "", "not yet supported"),
        ('requires X = text "a"', "", "not yet supported"),
        ("requires count(X) = 1", "", "not yet supported"),
        ("requires X[Y]", "", "not yet supported"),
        ("members only A if request/B", "", "read no request"),
    ],
)
def test_what_the_grammar_refuses_is_refused(line, scope, said):
    with pytest.raises(
        DadParseError, match=said.replace("(", r"\(").replace("*", r"\*")
    ):
        parser.parse(_block(line, scope))


def test_header_and_message_rules_are_told_apart_by_what_they_read():
    rule = _rule("requires @header/E and @message/Origin-Host")
    assert ast.reads_header(rule) and ast.reads_message(rule)
    assert not ast.reads_request(rule)
    assert not ast.reads_header(_rule("requires Origin-Host"))


def test_a_header_number_beyond_its_field_is_a_type_mismatch():
    text = (
        "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n; Section: 7.3.1\n"
        "; Versions: 19.0.0\n> Read.\n"
        "    requires @header/Command-Code = 16777216\n"
        "    excludes @header/Application-ID in 0..4294967296\n\n\n"
        "; Type: AVP Table\n; Section: 7.3\n; Columns: Name   Code   Section   Type"
        "         Must\nExample   1   7.3.1   Unsigned32   M,V\n"
    )
    found = [f.message for f in lint(parser.parse(text)) if "mismatch" in f.rule]
    assert any("16777216 is beyond what @header/Command-Code holds" in f for f in found)
    assert any("4294967296 is beyond what @header/Application-ID" in f for f in found)


# A request and its answer whose AVPs a no-scope block on each holds to the
# message's header, and a grouped AVP two levels down to the top level.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Header-Request, HDR
; Section: 6.1.1
<Header-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Auth-Application-Id ]
        [ Hd-Outer ]
        [ Hd-Mark ]
        [ Hd-Probe ]
        [ Hd-R ]
        [ Hd-P ]
        [ Hd-E ]
        [ Hd-T ]
        [ Hd-Relay ]
        [ Hd-Code ]
        [ Hd-Other ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Hd-Outer
; Section: 6.2.1
Hd-Outer ::= < AVP header: 1 10415 >
        [ Hd-Middle ]


; Type: Grouped AVP
; Name: Hd-Middle
; Section: 6.2.2
Hd-Middle ::= < AVP header: 2 10415 >
        [ Hd-Leaf ]


; Type: Interpreted Constraints
; AVP: Hd-Leaf
; Within: Hd-Middle
; Section: 6.2.3
; Versions: 19.0.0
> Only beside the message's mark.
    requires @message/Hd-Mark


; Type: Interpreted Constraints
; AVP: Hd-Probe
; Section: 6.2.5
; Versions: 19.0.0
> Only beside a leaf.
    requires @message/Hd-Outer/Hd-Middle/Hd-Leaf


; Type: Interpreted Constraints
; AVP: Hd-R
; Section: 6.2.6
; Versions: 19.0.0
> In requests.
    requires @header/R


; Type: Interpreted Constraints
; AVP: Hd-P
; Section: 6.2.7
; Versions: 19.0.0
> Never proxied.
    requires not @header/P


; Type: Interpreted Constraints
; AVP: Hd-E
; Section: 6.2.8
; Versions: 19.0.0
> In errors.
    requires @header/E


; Type: Interpreted Constraints
; AVP: Hd-T
; Section: 6.2.9
; Versions: 19.0.0
> Retransmitted.
    requires @header/T


; Type: Interpreted Constraints
; AVP: Hd-Relay
; Section: 6.2.10
; Versions: 19.0.0
> Relayed.
    requires @header/Application-ID = 4294967295


; Type: Interpreted Constraints
; AVP: Hd-Code
; Section: 6.2.11
; Versions: 19.0.0
> In the base commands.
    requires @header/Command-Code in 257, 280, 282


; Type: Interpreted Constraints
; AVP: Hd-Other
; Section: 6.2.12
; Versions: 19.0.0
> In command 9.
    requires not @header/Command-Code in 257, 280, 282 and @header/Command-Code in 1..9


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type         Must
Hd-Outer          1      6.2.1     Grouped      M,V
Hd-Middle         2      6.2.2     Grouped      M,V
Hd-Leaf           3      6.2.3     Unsigned32   M,V
Hd-Mark           4      6.2.4     Unsigned32   M,V
Hd-Probe          5      6.2.5     Unsigned32   M,V
Hd-R              6      6.2.6     Unsigned32   M,V
Hd-P              7      6.2.7     Unsigned32   M,V
Hd-E              8      6.2.8     Unsigned32   M,V
Hd-T              9      6.2.9     Unsigned32   M,V
Hd-Relay          10     6.2.10    Unsigned32   M,V
Hd-Code           11     6.2.11    Unsigned32   M,V
Hd-Other          12     6.2.12    Unsigned32   M,V
"""
)

_CODES = {
    "Hd-Mark": 4,
    "Hd-Probe": 5,
    "Hd-R": 6,
    "Hd-P": 7,
    "Hd-E": 8,
    "Hd-T": 9,
    "Hd-Relay": 10,
    "Hd-Code": 11,
    "Hd-Other": 12,
}
_ONE = struct.pack("!I", 1)


def _leaf(*, framed: bool = True) -> bytes:
    """Hd-Outer holding Hd-Middle holding Hd-Leaf, or holding a Hd-Middle
    whose payload does not frame as AVPs."""
    leaf = plugin_rules.avp(3, _ONE)
    middle = plugin_rules.avp(2, leaf if framed else leaf[:-3])
    return plugin_rules.avp(1, middle)


def _python(message: constraints.Message) -> dict[str, constraints.Check]:
    """Each no-scope rule's verdict on its AVP in `message`, by Python."""
    found = {}
    for block in plugin_rules.rules_of(_DOCUMENT):
        if block.within is not None or block.avp not in message_names(message):
            continue
        (rule,) = block.rules
        subject = next(each for each in message.avps if each.name == block.avp)
        found[block.avp] = constraints.holds(
            rule, block.avp, [subject], message=message
        )
    return found


def message_names(message: constraints.Message) -> set[str]:
    return {each.name for each in message.avps}


def _python_message(flags: int, application: int, names: list[str], leaf: str | None):
    avps = [constraints.Avp(name, DataType.UNSIGNED32, _ONE) for name in names]
    if leaf is not None:
        middle = constraints.Avp(
            "Hd-Middle",
            DataType.GROUPED,
            members=()
            if leaf == "malformed"
            else (constraints.Avp("Hd-Leaf", DataType.UNSIGNED32, _ONE),),
            framed=leaf != "malformed",
        )
        avps.append(constraints.Avp("Hd-Outer", DataType.GROUPED, members=(middle,)))
    return constraints.Message(flags=flags, code=9, application=application, avps=avps)


# (header flags, header application id, the AVPs present, the leaf's
# Hd-Outer: "framed", "malformed" or None, the rules breached)
_CASES = [
    (
        R | P,
        16777990,
        ["Hd-R", "Hd-P", "Hd-Code", "Hd-Other"],
        None,
        {"Hd-P", "Hd-Code"},
    ),
    (R, 16777990, ["Hd-P", "Hd-E", "Hd-T"], None, {"Hd-E", "Hd-T"}),
    (R | E | T, 16777990, ["Hd-E", "Hd-T", "Hd-Relay"], None, {"Hd-Relay"}),
    (R | P, 0xFFFFFFFF, ["Hd-Relay"], None, set()),
    (R | P, 16777990, ["Hd-Probe", "Hd-Mark"], "framed", set()),
    (R | P, 16777990, ["Hd-Probe"], None, {"Hd-Probe"}),
    # Through a grouped AVP that does not frame: not checked.
    (R | P, 16777990, ["Hd-Probe"], "malformed", set()),
    # Two levels down, the message's top level read.
    (R | P, 16777990, ["Hd-Mark"], "framed", set()),
    (R | P, 16777990, [], "framed", {"Hd-Leaf"}),
]


def _wire(flags: int, application: int, names: list[str], leaf: str | None) -> bytes:
    avps = [plugin_rules.avp(_CODES[name], _ONE) for name in names]
    if leaf is not None:
        avps.append(_leaf(framed=leaf == "framed"))
    if application == 0xFFFFFFFF:
        # The plugin finds a relayed message's print by its application AVP.
        avps.insert(0, plugin_rules.avp(258, struct.pack("!I", 16777990), vendor=None))
    return plugin_rules.message(9, flags, application, *plugin_rules.base(), *avps)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_both_checkers_read_the_header_and_the_top_level_alike(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    judged = plugin_rules.judge(
        lua, rules, tmp_path, [_wire(*case[:4]) for case in _CASES]
    )
    for (flags, application, names, leaf, breached), found in zip(
        _CASES, judged, strict=True
    ):
        noted = {path.split(" > ")[-1] for _, path, _ in found.notes()}
        assert noted == breached, (flags, application, names, leaf, found.findings)
        python = _python(_python_message(flags, application, names, leaf))
        assert {name for name, check in python.items() if check.holds is False} == (
            breached - {"Hd-Leaf"}
        )
        if leaf == "malformed":
            assert python["Hd-Probe"].holds is None
    # Within Hd-Middle, the leaf read with the message's top level.
    leaf_rule = plugin_rules.rule(_DOCUMENT, "Hd-Leaf")
    leaf = [constraints.Avp("Hd-Leaf", DataType.UNSIGNED32, _ONE)]
    for names, holds in ((["Hd-Mark"], True), ([], False)):
        message = _python_message(R | P, 16777990, names, "framed")
        assert (
            constraints.holds(leaf_rule, "Hd-Leaf", leaf, message=message).holds
            is holds
        )


def test_a_rule_reading_the_message_without_one_is_not_evaluated():
    rule = plugin_rules.rule(_DOCUMENT, "Hd-R")
    subject = [constraints.Avp("Hd-R", DataType.UNSIGNED32, _ONE)]
    assert constraints.holds(rule, "Hd-R", subject) == constraints.Check(
        None, "reads the message, which was not given"
    )


_VECTORED = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Vector-Request, VCR
; Section: 6.1.1
<Vector-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Vc-Outer ]
        [ Vc-Mark ]
        *[ AVP ]


; Type: Message
; Name: Vector-Answer, VCA
; Section: 6.1.2
<Vector-Answer> ::= < Diameter Header: 9, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        [ Result-Code ]
        [ Vc-Outer ]
        [ Vc-Mark ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Vc-Outer
; Section: 6.2.1
Vc-Outer ::= < AVP header: 1 10415 >
        [ Vc-Leaf ]
        [ Vc-Other ]


; Type: Interpreted Constraints
; AVP: Vc-Leaf
; Within: Vc-Outer
; Section: 6.2.2
; Versions: 19.0.0
> Present in a request.
    present-if @header/R


; Type: Interpreted Constraints
; AVP: Vc-Other
; Within: Vc-Outer
; Section: 6.2.3
; Versions: 19.0.0
> Only beside the message's mark.
    requires @message/Vc-Mark


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type         Must
Vc-Outer          1      6.2.1     Grouped      M,V
Vc-Leaf           2      6.2.2     Unsigned32   M,V
Vc-Other          3      6.2.3     Unsigned32   M,V
Vc-Mark           4      6.2.4     Unsigned32   M,V
"""
)


def test_vectors_hold_the_header_fixed_and_build_the_top_level(tmp_path):
    """A condition on the header holds or fails as the command's header
    says: the request's negative is built, the answer's skipped; a
    `@message/` condition is made to fail by leaving the top-level AVP
    out. The plugin reports exactly what each expects."""
    import json
    import shutil
    import subprocess

    from click.testing import CliRunner
    from seanchai_corpus import CORPUS_DIR

    from seanchai import vectors
    from seanchai.cli import main

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(_VECTORED, "utf-8")
    options = ["--corpus", str(corpus), "--application", "16777990"]
    for command in (
        ["vectors", *options, "-o", str(tmp_path / "v.json")],
        ["wireshark-plugin", *options, "--rules-only", "-o", str(tmp_path / "r.lua")],
    ):
        done = CliRunner().invoke(main, command)
        assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json((tmp_path / "v.json").read_text())
    ids = {v.id for v in found.vectors}
    label = "16777990"
    assert f"{label}/VCR/negative/constraint-present-if/Vc-Leaf/6.2.2" in ids
    assert f"{label}/VCR/negative/constraint-requires/Vc-Other/6.2.3" in ids
    assert f"{label}/VCA/negative/constraint-requires/Vc-Other/6.2.3" in ids
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    assert skipped[(f"{label}/VCA", "constraint-present-if/Vc-Leaf/6.2.2")] == (
        "the condition is fixed by the command's header"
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
        for vector, line in zip(found.vectors, done.stdout.splitlines(), strict=True):
            judged = plugin_rules.Judged(line)
            reported = sorted(f"{s} {r}" for s, r, _, _ in judged.findings)
            assert reported == sorted(
                f"{e.severity} {e.rule}" for e in vector.expected
            ), (vector.id, json.dumps(judged.findings))
