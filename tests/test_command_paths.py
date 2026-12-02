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
    # Pa-Other, which the request admits only through its `* [ AVP ]`,
    # requires an AVP nothing types: no message holds it.
    document = _DOCUMENT.replace(
        "; Type: AVP Table",
        "; Type: Grouped AVP\n; Name: Pa-Other\n; Section: 6.2.5\n"
        "Pa-Other ::= < AVP header: 5 10415 >\n        { Pa-Gone }\n"
        "        [ Pa-Inner ]\n\n\n"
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


# A protocol document and a procedures document describing its answer, as
# TS 29.229 and TS 29.228, each in two releases; the procedures document's
# block on a path within the answer, in one release of it.
def _protocol(version: str) -> str:
    return (
        f"; Specification: 3GPP TS 29.997\n; Version: {version}\n; Vendor-ID: 10415\n"
        "\n\n; Type: Message\n; Name: Pair-Request, PRR\n; Section: 6.1.1\n"
        "<Pair-Request> ::= < Diameter Header: 9, REQ, 99 >\n        < Session-Id >\n"
        "\n\n; Type: Message\n; Name: Pair-Answer, PRA\n; Section: 6.1.2\n"
        "<Pair-Answer> ::= < Diameter Header: 9, 99 >\n        < Session-Id >\n"
        "        [ Pair-Group ]\n"
        "\n\n; Type: Grouped AVP\n; Name: Pair-Group\n; Section: 6.3.1\n"
        "Pair-Group ::= < AVP header: 1 10415 >\n        [ Pair-Leaf ]\n"
        "\n\n; Type: AVP Table\n; Section: 6.3\n"
        "; Columns: Name Code Section Type Must\n"
        "Pair-Group 1 6.3.1 Grouped V\nPair-Leaf 2 6.3.2 Unsigned32 V\n"
    )


def _procedures(version: str, block: bool) -> str:
    text = (
        f"; Specification: 3GPP TS 29.996\n; Version: {version}\n; Vendor-ID: 10415\n"
        "\n\n; Type: Information Elements\n; Command: Pair-Answer\n"
        "; From: TS29.997\n; Section: 6.1\n; Table: 6.1.2\n; Columns: Name AVP Cat\n"
        '"Group" Pair-Group O\n'
    )
    if block:
        text += (
            "\n\n; Type: Interpreted Constraints\n; AVP: Pair-Leaf\n"
            "; Command: Pair-Answer\n; Within: Pair-Group\n; Section: 6.1\n"
            f"; Versions: {version}\n> Q.\n    values 1\n"
        )
    return text


@pytest.mark.parametrize("release", ["18.0.0", "19.0.0"])
def test_a_companions_path_block_holds_on_the_paired_release_alone(tmp_path, release):
    """A procedures document's block on a path within the protocol
    document's command, in one of its releases, holds on that release's
    print alone, the copy it is paired with as its tables' citation
    resolves, and on no grouped AVP's members."""
    from seanchai.corpus import Corpus
    from seanchai.model import HolePolicy, Model

    for version, name in (("18.0.0", "i00"), ("19.0.0", "j00")):
        (tmp_path / f"29997-{name}.dad").write_text(_protocol(version), "utf-8")
        (tmp_path / f"29996-{name}.dad").write_text(
            _procedures(version, version == release), "utf-8"
        )
    built = Model.build(Corpus.load(tmp_path), holes=HolePolicy.ANY)
    held = {}
    for version in ("18.0.0", "19.0.0"):
        (answer,) = [
            m
            for m in built.messages("TS29.997", version=version)
            if m.name == "Pair-Answer"
        ]
        held[version] = [
            (c.reference, c.avp, c.within_path) for c in answer.constraints
        ]
    assert held == {
        version: [("TS29.996", "Pair-Leaf", ("Pair-Group",))]
        if version == release
        else []
        for version in ("18.0.0", "19.0.0")
    }


# Two prints of one answer, identical but for a rule on a path within the
# first, which reads the request (section 3.4's print ranking).
_RANKED = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Rank-Request, RKR
; Section: 6.1.1
<Rank-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Rk-V ]
        *[ AVP ]


; Type: Message
; Name: Rank-Answer, RKA
; Section: 6.1.2
<Rank-Answer> ::= < Diameter Header: 9, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        [ Rk-G ]
        *[ AVP ]


; Type: Message
; Name: Rank-Answer, RKA
; Section: 6.1.3
<Rank-Answer> ::= < Diameter Header: 9, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        [ Rk-G ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Rk-G
; Section: 6.2.1
Rk-G ::= < AVP header: 1 10415 >
        [ Rk-V ]


; Type: Interpreted Constraints
; AVP: Rk-V
; Command: Rank-Answer
; Command-Section: 6.1.2
; Within: Rk-G
; Section: 6.1.2
; Versions: 19.0.0
> It echoes the request's.
    equals request/Rk-V


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May
Rk-G              1      6.2.1     Grouped       V      M
Rk-V              2      6.2.2     Unsigned32    V      M
"""
)

_RANK_RUNNER = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
for line in io.lines(arg[3]) do
  local octets, request = line:match("^(%x+)\\t(%x*)$")
  local values = request ~= "" and core.request_values(rules, unhex(request)) or nil
  local result = core.validate(rules, unhex(octets), {}, values)
  local notes = 0
  for _, each in ipairs(result.findings) do
    if each.rule:match("^constraint%-") then
      notes = notes + 1
    end
  end
  io.write(result.command.section, "\\t", tostring(result.request_unchecked),
    "\\t", tostring(notes), "\\n")
end
"""


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_path_rule_reading_the_request_ranks_a_print_only_with_it(lua, tmp_path):
    """Section 3.4: the print chosen among two of one document differing
    only by a rule on a path within one, reading the request, is the one
    ranking gives today; the rule counts against its print only where the
    request is at hand. A request evicted from the plugin's store reaches
    the core as one missing: no values."""
    rules = plugin_rules.write_rules(tmp_path, _RANKED, 16777990)
    answer = plugin_rules.message(
        9,
        plugin_rules.P,
        16777990,
        *plugin_rules.base(realm=False),
        plugin_rules.avp(1, plugin_rules.avp(2, plugin_rules.u32(1))),
    )
    request = plugin_rules.message(
        9,
        plugin_rules.R | plugin_rules.P,
        16777990,
        *plugin_rules.base(),
        plugin_rules.avp(2, plugin_rules.u32(2)),
    )
    same = plugin_rules.message(
        9,
        plugin_rules.R | plugin_rules.P,
        16777990,
        *plugin_rules.base(),
        plugin_rules.avp(2, plugin_rules.u32(1)),
    )
    lines = tmp_path / "lines.txt"
    lines.write_text(
        f"{answer.hex()}\t{request.hex()}\n"
        f"{answer.hex()}\t{same.hex()}\n"
        f"{answer.hex()}\t\n"
    )
    runner = tmp_path / "runner.lua"
    runner.write_text(_RANK_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(plugin_rules.CORE), str(rules), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    breached, kept, missing = (line.split("\t") for line in done.stdout.splitlines())
    # The request at hand and breaking the rule: the other print, clean.
    assert breached == ["6.1.3", "0", "0"]
    # The request at hand and keeping it, or none: today's order, the
    # first print, the rule unchecked without the request.
    assert kept == ["6.1.2", "0", "0"]
    assert missing[0] == "6.1.2"
    assert int(missing[1]) >= 1 and missing[2] == "0"


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_rule_on_a_path_holds_below_grouped_avps_that_all_frame(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _DOCUMENT, 16777990)
    judged = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [
            # Pa-Inner frames, the Pa-Item holding it does not: not checked.
            _answer(_item(_inner(b"other"), b"bad!")),
            _answer(_item(_inner(b"other"))),
        ],
    )
    assert [found.notes() for found in judged] == [
        [],
        [("constraint-values", "Pa-Item > Pa-Inner > Pa-Qop", 'not text "auth"')],
    ]


# Pa-Qop admitted by Pa-Inner's `* [ AVP ]`, and Pa-Scheme at the answer's
# top level by its own, the rule reading it there.
_ADMITTED = _DOCUMENT.replace(
    "Pa-Inner ::= < AVP header: 2 10415 >\n        [ Pa-Qop ]",
    "Pa-Inner ::= < AVP header: 2 10415 >\n        *[ AVP ]",
)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_rule_on_a_path_holds_of_what_a_wildcard_admits(lua, tmp_path):
    for document, scheme in (
        (_ADMITTED, b""),
        (
            _DOCUMENT.replace(
                '    values text "auth"', '    values text "auth" if @message/Pa-Scheme'
            ),
            _avp(4, b"x"),
        ),
    ):
        rules = plugin_rules.write_rules(tmp_path, document, 16777990)
        judged = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [
                _answer(_item(_inner(b"other")), scheme),
                _answer(_item(_inner(b"auth")), scheme),
            ],
        )
        said = 'not text "auth"' + (" with @message/Pa-Scheme" if scheme else "")
        assert [found.notes() for found in judged] == [
            [("constraint-values", "Pa-Item > Pa-Inner > Pa-Qop", said)],
            [],
        ], document
    rule = plugin_rules.rule(_ADMITTED, "Pa-Qop")
    run = [constraints.Avp("Pa-Qop", DataType.UTF8_STRING, b"other")]
    assert constraints.holds(rule, "Pa-Qop", run) == constraints.Check(
        False, 'not text "auth"'
    )


def test_the_dictionary_reads_a_path_blocks_avp_a_wildcard_admits(tmp_path):
    from seanchai import dictionary
    from seanchai.corpus import Corpus
    from seanchai.model import Model

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(_ADMITTED, "utf-8")
    built = dictionary.build(
        Model.build(Corpus.load([corpus])), application_ids=[16777990]
    )
    (answer,) = (
        c for a in built.applications for c in a.commands if c.abbreviation == "PTA"
    )
    (path,) = (c for c in answer.constraints if c.avp == "Pa-Qop")
    assert tuple(path.avp_ids) == ("10415:3",)


# `unique` on a path: no two Pa-Inner of one Pa-Item hold one Pa-Qop.
_UNIQUE = _DOCUMENT.replace(
    "        [ Pa-Scheme ]\n        [ Pa-Inner ]",
    "        [ Pa-Scheme ]\n        *[ Pa-Inner ]",
).replace('    values text "auth"', "    unique")


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_unique_rule_on_a_path_holds_within_each_grouped_avp(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _UNIQUE, 16777990)
    judged = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [
            _answer(_item(_inner(b"auth"), _inner(b"auth"))),
            _answer(_item(_inner(b"auth"), _inner(b"auth-int"))),
            # Two Pa-Item, one Pa-Inner each: no two beside each other.
            _answer(_item(_inner(b"auth")), _item(_inner(b"auth"))),
            # Not on another path: the request's.
            _request(_item(_inner(b"auth"), _inner(b"auth"))),
            # Not below a Pa-Item that does not frame.
            _answer(_item(_inner(b"auth"), _inner(b"auth"), b"bad!")),
        ],
    )
    assert [found.notes() for found in judged] == [
        [
            (
                "constraint-unique",
                "Pa-Item > Pa-Inner[2] > Pa-Qop",
                "same as in another Pa-Inner beside it",
            )
        ],
        [],
        [],
        [],
        [],
    ]


def test_a_path_through_a_scalar_is_refused(tmp_path):
    text = _DOCUMENT.replace(
        "; Within: Pa-Item/Pa-Inner", "; Within: Pa-Item/Pa-Scheme/Pa-Inner"
    )
    found = [f"{f.rule}: {f.message}" for f in lint(parser.parse(text))]
    assert any(
        "constraint-not-member" in f
        and "Pa-Scheme, step 2 of the path, is of type UTF8String, not Grouped" in f
        for f in found
    ), found


def test_messages_beside_a_path_is_refused_at_its_own_line():
    text = _block("; Command: Example-Answer\n; Within: G1/G2\n; Messages: answers\n")
    with pytest.raises(DadParseError, match="Messages takes no Within path") as error:
        parser.parse(text)
    lines = text.splitlines()
    assert lines[error.value.lineno - 1] == "; Messages: answers"


def _inners(*qops: bytes) -> bytes:
    return _avp(2, b"".join(_avp(3, qop) for qop in qops))


def _groups(*groups: tuple[bytes, ...]) -> list[constraints.Avp]:
    return [
        constraints.Avp(
            "Pa-Inner",
            DataType.GROUPED,
            members=tuple(
                constraints.Avp("Pa-Qop", DataType.UTF8_STRING, qop) for qop in qops
            ),
        )
        for qops in groups
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_unique_rule_on_a_path_reads_every_instance_a_body_admits(lua, tmp_path):
    # The AVP a `* [ AVP ]` admits, and each instance of a repeated one, in
    # each grouped AVP, held against those in the others beside it, never
    # against its own's.
    said = "same as in another Pa-Inner beside it"
    for document, cases in (
        (
            _UNIQUE.replace(
                "Pa-Inner ::= < AVP header: 2 10415 >\n        [ Pa-Qop ]",
                "Pa-Inner ::= < AVP header: 2 10415 >\n        *[ AVP ]",
            ),
            [
                ((b"auth",), (b"auth",)),
                ((b"auth",), (b"auth-int",)),
            ],
        ),
        (
            _UNIQUE.replace(
                "Pa-Inner ::= < AVP header: 2 10415 >\n        [ Pa-Qop ]",
                "Pa-Inner ::= < AVP header: 2 10415 >\n        *[ Pa-Qop ]",
            ),
            [
                ((b"a", b"same"), (b"b", b"same")),
                ((b"same", b"a"), (b"same", b"b")),
                ((b"same", b"same"),),
                ((b"a", b"b"), (b"c", b"d")),
            ],
        ),
    ):
        rules = plugin_rules.write_rules(tmp_path, document, 16777990)
        judged = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [_answer(_item(*(_inners(*qops) for qops in each))) for each in cases],
        )
        for qops, found in zip(cases, judged, strict=True):
            python = constraints.unique("Pa-Qop", _groups(*qops))
            notes = found.notes()
            if python.holds is False:
                assert python.reason == said
                assert [(rule, text) for rule, _, text in notes] == [
                    ("constraint-unique", said)
                ], (qops, notes)
            else:
                assert notes == [], (qops, notes)
        assert [len(found.notes()) for found in judged][:2] in ([1, 0], [1, 1])
    # Where: the second Pa-Inner's instance holding the value seen before.
    assert judged[0].notes()[0][1] == "Pa-Item > Pa-Inner[2] > Pa-Qop[2]"
    assert judged[1].notes()[0][1] == "Pa-Item > Pa-Inner[2] > Pa-Qop[1]"


def test_python_holds_a_unique_rule_across_the_grouped_avps_given():
    def unique(*groups: tuple[bytes, ...]) -> bool | None:
        return constraints.unique("Pa-Qop", _groups(*groups)).holds

    assert unique((b"x",), (b"x",)) is False
    assert unique((b"x", b"x")) is True
    assert unique((b"x",), (b"y", b"x")) is False
    assert unique((b"x",), (b"y",)) is True
    unframed = constraints.Avp("Pa-Inner", DataType.GROUPED, framed=False)
    assert constraints.unique("Pa-Qop", [*_groups((b"x",)), unframed]).holds is None
    assert (
        constraints.unique("Pa-Qop", [unframed, *_groups((b"x",), (b"x",))]).holds
        is False
    )
    # A value not readable as its type is not read.
    short = constraints.Avp(
        "Pa-Inner",
        DataType.GROUPED,
        members=(constraints.Avp("Pa-Qop", DataType.UNSIGNED32, b"x"),),
    )
    assert constraints.unique("Pa-Qop", [short, short]).holds is None


# Pa-Item admitting what it does not list: a Pa-Qop of its own.
_OPEN = _DOCUMENT.replace(
    "        [ Pa-Scheme ]\n        [ Pa-Inner ]\n",
    "        [ Pa-Scheme ]\n        [ Pa-Inner ]\n        *[ AVP ]\n",
)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_path_reads_a_step_a_body_admits_at_any_depth(lua, tmp_path):
    # Not only a path's first name: each step a body admits only through its
    # `* [ AVP ]`, on the message's top level, the request's and through a
    # selector, as the command's document means the name.
    qop = constraints.Avp("Pa-Qop", DataType.UTF8_STRING, b"other")
    for rule, operand, said in (
        (
            '    values text "auth" if @message/Pa-Item/Pa-Qop',
            lambda value: [_answer(_item(_inner(b"other"), _avp(3, value)))],
            'not text "auth" with @message/Pa-Item/Pa-Qop',
        ),
        (
            '    values text "auth" if count(@message/Pa-Item[Pa-Qop = text "on"]) = 1',
            lambda value: [_answer(_item(_inner(b"other"), _avp(3, value)))],
            'not text "auth" with count(@message/Pa-Item[Pa-Qop = text "on"]) = 1',
        ),
        (
            '    values text "auth" if request/Pa-Item/Pa-Qop',
            lambda value: [
                (_answer(_item(_inner(b"other"))), _request(_item(_avp(3, value))))
            ],
            'not text "auth" with request/Pa-Item/Pa-Qop',
        ),
    ):
        document = _OPEN.replace('    values text "auth"', rule)
        assert not [
            f for f in lint(parser.parse(document)) if f.rule.startswith("constraint")
        ], rule
        rules = plugin_rules.write_rules(tmp_path, document, 16777990)
        held, other = (
            plugin_rules.judge(lua, rules, tmp_path, operand(b"on"))[0],
            plugin_rules.judge(lua, rules, tmp_path, operand(b"off"))[0],
        )
        assert held.notes() == [
            ("constraint-values", "Pa-Item > Pa-Inner > Pa-Qop", said)
        ], rule
        expected = [] if "count" in rule or "@message/Pa-Item/" not in rule else None
        if "count" in rule:
            assert other.notes() == [], rule
        elif expected is None:
            # `@message/Pa-Item/Pa-Qop` holds of any Pa-Qop there.
            assert other.notes() == held.notes(), rule
        # Python, given the message and the request, as its caller types them.
        item = constraints.Avp(
            "Pa-Item",
            DataType.GROUPED,
            members=(constraints.Avp("Pa-Qop", DataType.UTF8_STRING, b"on"),),
        )
        python = constraints.holds(
            plugin_rules.rule(document, "Pa-Qop"),
            "Pa-Qop",
            [qop],
            [item],
            constraints.Message(0x40, 9, 16777990, (item,)),
        )
        assert python == constraints.Check(False, said), rule


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_grouped_avps_block_reads_a_member_a_body_admits(lua, tmp_path):
    # A block within Pa-Item reading, through Pa-Inner's `* [ AVP ]`, a
    # Pa-Scheme it does not list.
    document = (
        _DOCUMENT.replace(
            "        [ Pa-Qop ]\n",
            "        [ Pa-Qop ]\n        *[ AVP ]\n",
        )
        + """

; Type: Interpreted Constraints
; AVP: Pa-Scheme
; Within: Pa-Item
; Section: 6.2.1
; Versions: 19.0.0
> Only beside a Pa-Inner holding one.
    requires Pa-Inner/Pa-Scheme
"""
    )
    assert not [
        f for f in lint(parser.parse(document)) if f.rule.startswith("constraint")
    ]
    rules = plugin_rules.write_rules(tmp_path, document, 16777990)
    judged = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [
            _request(_item(_avp(4, b"x"), _inner(b"auth"))),
            _request(_item(_avp(4, b"x"), _avp(2, _avp(3, b"auth") + _avp(4, b"y")))),
        ],
    )
    said = "not allowed without Pa-Inner/Pa-Scheme"
    assert [found.notes() for found in judged] == [
        [("constraint-requires", "Pa-Item > Pa-Scheme", said)],
        [],
    ]


def test_vectors_keep_every_instance_of_a_unique_member_apart(tmp_path):
    # Each Pa-Qop of a Pa-Inner a value no other holds, so that the maximal
    # message holds the rule and its negative breaks it once, as both Luas
    # read every instance.
    document = _UNIQUE.replace(
        "Pa-Inner ::= < AVP header: 2 10415 >\n        [ Pa-Qop ]",
        "Pa-Inner ::= < AVP header: 2 10415 >\n        *[ Pa-Qop ]",
    )
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    assert "16777990/PTA/negative/constraint-unique/Pa-Qop/6.1.2" in {
        v.id for v in found.vectors
    }


@pytest.mark.parametrize(
    "rule",
    [
        '    values text "auth" if @message/Pa-Item/Pa-Qop',
        '    values text "auth" if request/Pa-Item/Pa-Qop',
    ],
)
def test_vectors_hold_a_path_through_a_step_a_body_admits(tmp_path, rule):
    plugin_rules.judge_vectors(tmp_path, _OPEN.replace('    values text "auth"', rule))


_OPEN_INNER = "Pa-Inner ::= < AVP header: 2 10415 >\n        *[ AVP ]"


@pytest.mark.parametrize(
    ("document", "what", "bound"),
    [
        # `unique` on an AVP the last grouped AVP admits alone.
        (
            _UNIQUE.replace(
                "Pa-Inner ::= < AVP header: 2 10415 >\n        [ Pa-Qop ]", _OPEN_INNER
            ),
            "constraint-unique/Pa-Qop/6.1.2",
            None,
        ),
        # A step, and a step and the AVP, admitted alone.
        (
            _DOCUMENT.replace(
                "        [ Pa-Scheme ]\n        [ Pa-Inner ]",
                "        [ Pa-Scheme ]\n        *[ AVP ]",
            ),
            "constraint-values/Pa-Qop/6.1.2",
            None,
        ),
        (
            _DOCUMENT.replace(
                "        [ Pa-Scheme ]\n        [ Pa-Inner ]",
                "        [ Pa-Scheme ]\n        0*1[ AVP ]",
            ).replace(
                "Pa-Inner ::= < AVP header: 2 10415 >\n        [ Pa-Qop ]", _OPEN_INNER
            ),
            "constraint-values/Pa-Qop/6.1.2",
            1,
        ),
        # Two Pa-Inner to hold apart, where the wildcard admits one AVP.
        (
            _UNIQUE.replace(
                "        [ Pa-Scheme ]\n        *[ Pa-Inner ]",
                "        [ Pa-Scheme ]\n        0*1[ AVP ]",
            ),
            "constraint-unique/Pa-Qop/6.1.2",
            0,
        ),
    ],
)
def test_vectors_build_a_path_a_body_admits_alone(tmp_path, document, what, bound):
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    ids = {v.id for v in found.vectors}
    skipped = {(s.command, s.what): s.reason for s in found.skipped}
    if bound == 0:
        assert skipped[("16777990/PTA", what)] == "the path cannot be built"
        return
    assert f"16777990/PTA/negative/{what}" in ids, found.skipped
    if bound is not None:
        # Within the wildcard's occurrences: one AVP the body does not list.
        for vector in found.vectors:
            for item in vector.tree:
                if item.name == "Pa-Item":
                    unlisted = [c for c in item.children if c.name != "Pa-Scheme"]
                    assert len(unlisted) <= bound, vector.id


def test_vectors_build_the_operand_a_body_admits_alone(tmp_path):
    # A selector's discriminator, as TS 29.336's Type-Of-External-Identifier
    # in a release whose User-Identifier prints none.
    document = _OPEN.replace(
        '    values text "auth"',
        '    absent-if @message/Pa-Item[Pa-Qop = text "on"]/Pa-Scheme',
    )
    found, _ = plugin_rules.judge_vectors(tmp_path, document)
    assert "16777990/PTA/negative/constraint-absent-if/Pa-Qop/6.1.2" in {
        v.id for v in found.vectors
    }, found.skipped
