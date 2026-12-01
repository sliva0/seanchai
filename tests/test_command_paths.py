"""`; Command:` with a `; Within:` path: a command's rules on a member of a
grouped AVP reached through a path from its top level, holding there alone
(docs/grammar.md#interpreted-constraints), in both checkers and the vectors."""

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

_HEAD = "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"


def _block(directives: str, rule: str = "values 1") -> str:
    return (
        f"{_HEAD}; Type: Interpreted Constraints\n; AVP: Example\n{directives}"
        f"; Section: 7.3.1\n; Versions: *..*\n> Read.\n    {rule}\n"
    )


@pytest.mark.parametrize(
    "path", ["G1", "G1/G2", "G1/G2/G3"], ids=["depth-1", "depth-2", "depth-3"]
)
def test_a_path_reads_and_formats_after_the_commands_lines(path):
    text = _block(
        f"; Within: {path}\n; Command: Example-Answer\n; Application-ID: 16777999\n"
    )
    (block,) = plugin_rules.rules_of(text)
    names = tuple(path.split("/"))
    assert (block.command, block.within_path, block.within) == (
        "Example-Answer",
        names,
        names[-1],
    )
    formatted = formatter.format_spec(parser.parse(text))
    assert (
        "; Command: Example-Answer\n; Application-ID: 16777999\n"
        f"; Within: {path}\n; Section: 7.3.1\n"
    ) in formatted
    assert parser.parse(formatted) == parser.parse(text)


@pytest.mark.parametrize(
    ("directives", "said"),
    [
        ("; Within: G1/G2\n", "follows Command"),
        ("; Within: G1/G2\n; Messages: answers\n", "follows Command"),
        ("; Command: Example-Answer\n; Within: G1//G2\n", "is no AVP name"),
    ],
)
def test_a_path_without_its_command_is_refused(directives, said):
    with pytest.raises(DadParseError, match=said):
        parser.parse(_block(directives))


# A request and its answer both holding Pa-Item, the answer's rules on its
# Pa-Inner's Pa-Qop and its Pa-Scheme, the latter reading the request.
_DOCUMENT = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Path-Request, PTR
; Section: 6.1.1
<Path-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Pa-Item ]
        [ Pa-Inner ]
        *[ AVP ]


; Type: Message
; Name: Path-Answer, PTA
; Section: 6.1.2
<Path-Answer> ::= < Diameter Header: 9, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        [ Result-Code ]
        [ Pa-Item ]
        [ Pa-Inner ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Pa-Item
; Section: 6.2.1
Pa-Item ::= < AVP header: 1 10415 >
        [ Pa-Scheme ]
        [ Pa-Inner ]


; Type: Grouped AVP
; Name: Pa-Inner
; Section: 6.2.2
Pa-Inner ::= < AVP header: 2 10415 >
        [ Pa-Qop ]


; Type: Interpreted Constraints
; AVP: Pa-Qop
; Command: Path-Answer
; Within: Pa-Item/Pa-Inner
; Section: 6.1.2
; Versions: 19.0.0
> The answer's item sets it to auth.
    values text "auth"


; Type: Interpreted Constraints
; AVP: Pa-Scheme
; Command: Path-Answer
; Within: Pa-Item
; Section: 6.1.2
; Versions: 19.0.0
> Only where the request held an item.
    requires request/Pa-Item


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must
Pa-Item           1      6.2.1     Grouped       M,V
Pa-Inner          2      6.2.2     Grouped       M,V
Pa-Qop            3      6.2.3     UTF8String    M,V
Pa-Scheme         4      6.2.4     UTF8String    M,V
"""
)

R, P, E = plugin_rules.R, plugin_rules.P, plugin_rules.E
_avp = plugin_rules.avp


def _inner(qop: bytes, *, framed: bool = True) -> bytes:
    member = _avp(3, qop)
    return _avp(2, member if framed else member[:-2])


def _item(*members: bytes) -> bytes:
    return _avp(1, b"".join(members))


def _answer(*avps: bytes, flags: int = P) -> bytes:
    result = _avp(268, struct.pack("!I", 2001), vendor=None)
    return plugin_rules.message(
        9, flags, 16777990, *plugin_rules.base(realm=False), result, *avps
    )


def _request(*avps: bytes) -> bytes:
    return plugin_rules.message(9, R | P, 16777990, *plugin_rules.base(), *avps)


# (the message, or answer and request, the notes the plugin gives as paths,
# and how many more rules reading the request it leaves unchecked than in an
# answer holding no Pa-Item, RFC 6733's own among them)
# A Pa-Item in an answer with no request at hand leaves its rule reading the
# request unchecked, as any scope's rule reading it.
_CASES = [
    (_answer(_item(_inner(b"auth"))), [], 1),
    (_answer(_item(_inner(b"auth-int"))), ["Pa-Item > Pa-Inner > Pa-Qop"], 1),
    # Another print of the grouped AVP: the request's.
    (_request(_item(_inner(b"auth-int"))), [], 0),
    # Pa-Inner reached by another path: at the top level.
    (_answer(_inner(b"auth-int")), [], 0),
    # An answer with the E bit: its <answer-message>.
    (_answer(_item(_inner(b"auth-int")), flags=P | E), [], 0),
    # Pa-Inner does not frame: nothing within it is checked.
    (_answer(_item(_inner(b"auth-int", framed=False))), [], 1),
    # A rule reading the request: unchecked without it, held to it with it.
    (_answer(_item(_avp(4, b"x"))), [], 1),
    ((_answer(_item(_avp(4, b"x"))), _request()), ["Pa-Item > Pa-Scheme"], 0),
    ((_answer(_item(_avp(4, b"x"))), _request(_item())), [], 0),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_rule_on_a_path_holds_on_that_path_of_that_command_alone(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    judged = plugin_rules.judge(
        lua, rules, tmp_path, [*(case[0] for case in _CASES), _answer()]
    )
    base = judged.pop()
    for (message, notes, unchecked), found in zip(_CASES, judged, strict=True):
        assert [path for _, path, _ in found.notes()] == notes, found.findings
        # An answer's own print reads the base protocol's request rules too;
        # an <answer-message> none.
        alone = isinstance(message, bytes) and not message[4] & (R | E)
        assert found.unchecked - (base.unchecked if alone else 0) == unchecked


def test_python_holds_a_rule_on_a_path_to_the_last_grouped_avps_members():
    qop = plugin_rules.rule(_DOCUMENT, "Pa-Qop")
    for payload, holds in ((b"auth", True), (b"auth-int", False)):
        run = [constraints.Avp("Pa-Qop", DataType.UTF8_STRING, payload)]
        assert constraints.holds(qop, "Pa-Qop", run).holds is holds
    scheme = plugin_rules.rule(_DOCUMENT, "Pa-Scheme")
    run = [constraints.Avp("Pa-Scheme", DataType.UTF8_STRING, b"x")]
    assert constraints.holds(scheme, "Pa-Scheme", run).needs_request
    assert constraints.holds(scheme, "Pa-Scheme", run, []).holds is False
    asked = [constraints.Avp("Pa-Item", DataType.GROUPED)]
    assert constraints.holds(scheme, "Pa-Scheme", run, asked).holds is True


def test_a_path_step_no_body_holds_is_not_a_member():
    text = _DOCUMENT.replace("; Within: Pa-Item/Pa-Inner", "; Within: Pa-Inner/Pa-Item")
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert any(
        "constraint-not-member" in f and "does not hold Pa-Item, step 2" in f
        for f in found
    ), found


def test_a_rule_on_a_path_restating_the_grouped_avps_own_is_a_duplicate():
    text = _DOCUMENT + (
        "\n\n; Type: Interpreted Constraints\n; AVP: Pa-Qop\n; Within: Pa-Inner\n"
        '; Section: 6.2.2\n; Versions: 19.0.0\n> Always auth.\n    values text "auth"\n'
    )
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert any("constraint-duplicate" in f for f in found), found


def test_vectors_build_the_path_and_break_the_rule_there(tmp_path):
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
    assert "16777990/PTA/negative/constraint-values/Pa-Qop/6.1.2" in ids, found.skipped
    (maximal,) = (v for v in found.vectors if v.id == "16777990/PTA/maximal")
    (item,) = (node for node in maximal.tree if node.name == "Pa-Item")
    (inner,) = (node for node in item.children if node.name == "Pa-Inner")
    assert [(n.name, n.data) for n in inner.children] == [("Pa-Qop", b"auth".hex())]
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


def test_the_model_carries_a_path_on_the_command_not_the_grouped_avp(tmp_path):
    from seanchai import dictionary
    from seanchai.corpus import Corpus
    from seanchai.model import Model

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(_DOCUMENT, "utf-8")
    built = dictionary.build(
        Model.build(Corpus.load([corpus])), application_ids=[16777990]
    )
    (answer,) = (
        c for a in built.applications for c in a.commands if c.name == "Path-Answer"
    )
    pathed = [c for c in answer.constraints if c.within_path]
    assert [(c.avp, c.within_path, c.within) for c in pathed] == [
        ("Pa-Qop", ("Pa-Item", "Pa-Inner"), "Pa-Inner"),
        ("Pa-Scheme", ("Pa-Item",), "Pa-Item"),
    ]
    inner = next(avp for avp in built.avps if avp.name == "Pa-Inner")
    assert not any(c.within_path for c in built.constraints if c.within == inner.name)
    assert all(c.within_path == () for c in built.constraints if c.command is None)
    assert ast.InterpretedConstraints  # the AST type the model reads


def test_a_path_the_message_cannot_hold_is_skipped(tmp_path):
    document = _DOCUMENT.replace(
        "; Type: AVP Table",
        "; Type: Grouped AVP\n; Name: Pa-Other\n; Section: 6.2.5\n"
        "Pa-Other ::= < AVP header: 5 10415 >\n        [ Pa-Inner ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Pa-Qop\n; Command: Path-Request\n"
        "; Within: Pa-Other/Pa-Inner\n; Section: 6.1.1\n; Versions: 19.0.0\n"
        '> The request\'s other item sets it to auth.\n    values text "auth"\n\n\n'
        "; Type: AVP Table",
    ).replace(
        "Pa-Scheme         4      6.2.4     UTF8String    M,V\n",
        "Pa-Scheme         4      6.2.4     UTF8String    M,V\n"
        "Pa-Other          5      6.2.5     Grouped       M,V\n",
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
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    assert skipped[("16777990/PTR", "constraint-values/Pa-Qop/6.1.1")] == (
        "the path cannot be built"
    )
