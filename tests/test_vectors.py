"""`seanchai vectors`: the messages it writes, and the Wireshark plugin's
core as their end-to-end test. Every valid vector draws no error, warning
or note of an interpreted rule from `core.lua`, and every negative one
exactly the finding it expects, under
each Lua on PATH; the generated plugin under tshark reads the capture alike.
"""

import collections
import dataclasses
import gc
import json
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
from click.testing import CliRunner
from seanchai_corpus import CORPUS_DIR

from seanchai import dictionary, vectors, wireshark
from seanchai.cli import main
from seanchai.corpus import Corpus
from seanchai.model import Model
from seanchai.wireshark import _rules as generator

CORE = Path(wireshark.__file__).parent / "core.lua"
LUAS = [name for name in ("lua5.1", "lua5.2", "lua5.3", "lua5.4") if shutil.which(name)]
S6A = 16777251


@pytest.fixture(scope="module")
def built():
    books = Corpus.installed()
    return books, Model.build(books)


def _vectors(built, *applications: int) -> vectors.Vectors:
    books, model = built
    return vectors.build(
        dictionary.build(
            model, application_ids=applications, corpus_version=books.version
        ),
        vectors.pages_of(books),
    )


@pytest.fixture(scope="module")
def s6a(built):
    return _vectors(built, S6A)


def test_every_command_gets_valid_and_negative_vectors_in_a_fixed_order(s6a, built):
    assert vectors.dumps(s6a) == vectors.dumps(_vectors(built, S6A))
    assert vectors.Vectors.model_validate_json(vectors.dumps(s6a)) == s6a
    commands = {(v.abbreviation, v.is_request) for v in s6a.vectors}
    for kind in ("minimal", "maximal"):
        assert {
            (v.abbreviation, v.is_request) for v in s6a.vectors if v.kind == kind
        } == commands
    negative = [v for v in s6a.vectors if v.kind == "negative"]
    # One finding each, but a Result-Code holding one of TS 29.272's own
    # codes (clause 7.4.3), which no Result-Code table names either, a bit
    # no table names where the flags AVP's bits rule leaves it out too
    # (ULR-Flags, clause 7.3.7), and one of each block holding the rule word
    # for word (RFC 8581's SourceID within OC-OLR, sections 6.2.4 and 7.2).
    assert all(
        v.breaks is not None
        and (
            len({e.rule for e in v.expected}) == 1
            or [e.rule for e in v.expected]
            in (["constraint-exclude", "result-code"], ["bits", "constraint-bits"])
        )
        for v in negative
    )
    assert any(len(v.expected) == 2 and "/SourceID/" in v.id for v in negative)
    assert all(
        not v.expected and v.breaks is None for v in s6a.vectors if v.kind != "negative"
    )
    rules = {v.expected[0].rule for v in negative}
    assert rules >= {
        "avp-missing",
        "avp-occurrences",
        "avp-position",
        "flag-must",
        "flag-must-not",
        "utf8",
        "data-length",
        "bits",
        "e-bit-unexpected",
        "constraint-length",
        "constraint-range",
        "constraint-exclude",
        "constraint-encoding",
        "constraint-requires",
        "constraint-present-if",
        "constraint-absent-if",
        "constraint-bits",
    }
    assert "vectors" in json.dumps(vectors.json_schema())


def test_a_minimal_message_holds_its_fixed_and_required_members_only(s6a):
    (ulr,) = [v for v in s6a.vectors if v.id == "16777251/ULR/minimal"]
    assert [node.name for node in ulr.tree] == [
        "Session-Id",
        "Auth-Session-State",
        "Origin-Host",
        "Origin-Realm",
        "Destination-Realm",
        "User-Name",
        "RAT-Type",
        "ULR-Flags",
        "Visited-PLMN-Id",
    ]
    visited = next(node for node in ulr.tree if node.name == "Visited-PLMN-Id")
    # TS 29.272 clause 7.3.9's PLMN identity: MCC 123, MNC 45.
    assert (visited.vendor_id, visited.flags, visited.data) == (10415, "VM", "21f354")
    assert bytes.fromhex(ulr.octets)[4] & 0x80  # a request


def test_a_negative_vector_cites_the_rule_it_breaks(s6a):
    imei, *_ = [v for v in s6a.vectors if v.id.endswith("constraint-length/IMEI/7.3.4")]
    assert imei.breaks is not None
    assert (imei.breaks.reference, imei.breaks.section, imei.breaks.page) == (
        "TS29.272",
        "7.3.4",
        100,
    )
    assert imei.expected == (
        vectors.Expected(rule="constraint-length", severity="note"),
    )


def test_a_negative_another_print_of_the_command_accepts_is_skipped(built):
    s6b = _vectors(built, 16777272)
    # TS 29.273 prints S6b's AA-Answer twice, a rule of each print being no
    # rule of the other: the plugin may hold the message to either.
    assert {(s.command, s.what) for s in s6b.skipped} >= {
        ("16777272/AAA", "constraint-absent-if/APN-Configuration/9.1.2.2.1"),
        ("16777272/AAA", "constraint-present-if/MIP-Session-Key/9.1.2.6.1"),
    }
    assert any(v.request is not None for v in s6b.vectors)


def test_a_command_requiring_what_the_corpus_cannot_complete_is_skipped(built):
    nta = _vectors(built, 16777358)
    assert {(s.command, s.what) for s in nta.skipped} >= {
        ("Nta/ECR", "minimal"),
        ("Nta/ECR", "maximal"),
    }


def test_a_rule_no_negative_breaks_alone_is_skipped_with_why(s6a):
    """TS 29.272 clause 7.3.35 holds SCEF-ID and SCEF-Realm to the same
    siblings, so no vector breaks one's rule and not the other's: it is
    listed, not dropped. A condition on a path into the subject places it
    once: a Subscription-Data's AMBR, excluded with both its bandwidths 0."""
    skipped = {(s.command, s.what): s.reason for s in s6a.skipped}
    assert skipped[("16777251/ULA", "constraint-requires/SCEF-ID/7.3.35")] == (
        "breaking it breaks another predicate too"
    )
    assert all(s.reason for s in s6a.skipped)
    negative = {v.id for v in s6a.vectors if v.kind == "negative"}
    assert "16777251/ULA/negative/constraint-excludes/AMBR/7.3.2" in negative


def test_a_rule_on_an_avp_only_the_wildcard_admits_builds_it(built):
    """TS 32.299's CCA leaves Supported-Features to its `* [ AVP ]`, and
    clause 6.5.10.3 wants one in an answer to an initial request with
    DIAMETER_ERROR_FEATURE_UNSUPPORTED, TS 32.299's first 3GPP code, which
    Ro's dictionary alone gives its Experimental-Result-Code: the AVP is
    built, read as TS 32.299 reads it, Feature-List-ID's M bit set as its
    table prints it."""
    ro = _vectors(built, 4)
    (cca,) = [v for v in ro.vectors if v.id == "Ro/CCA/maximal"]
    (features,) = [node for node in cca.tree if node.name == "Supported-Features"]
    flags = {node.name: node.flags for node in features.children}
    assert flags["Feature-List-ID"] == "VM"


def test_nothing_inside_a_failed_avp_is_broken(built):
    """RFC 6733 section 7.5 lets Failed-AVP hold the failed AVP as received,
    so a checker holds it to its `1* { AVP }` alone: a negative changes
    nothing inside it (TS 29.338's ALA, whose Failed-AVP holds a Vendor-Id:
    its one integer to shorten is the Vendor-Id of the
    Vendor-Specific-Application-Id an agent may add, clause 5.3.2.2)."""
    s6c = _vectors(built, 16777312)

    def inside(vector: vectors.Vector) -> set[tuple[str, str, str | None]]:
        return {
            (child.name, child.flags, child.data)
            for node in vector.tree
            if node.name == "Failed-AVP"
            for child in node.children
        }

    valid = set().union(*(inside(v) for v in s6c.vectors if v.kind != "negative"))
    assert valid
    assert all(inside(v) <= valid for v in s6c.vectors if v.kind == "negative")
    shortened = [
        v for v in s6c.vectors if v.id.startswith("16777312/ALA/negative/data")
    ]
    assert [v.id for v in shortened] == ["16777312/ALA/negative/data-length/Vendor-Id"]
    (vendor,) = [
        child
        for node in shortened[0].tree
        if node.name == "Vendor-Specific-Application-Id"
        for child in node.children
        if child.name == "Vendor-Id"
    ]
    assert vendor.data is not None and len(vendor.data) < 8


_RUNNER = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
for line in io.lines(arg[3]) do
  local pin, octets, request = line:match("^(%S+)\\t(%x+)\\t(%x*)$")
  local values = request ~= "" and core.request_values(rules, unhex(request)) or nil
  local result = core.validate(rules, unhex(octets), { pin = pin }, values)
  local parts = { result.command and result.command.document or "-" }
  for _, each in ipairs(result.findings) do
    parts[#parts + 1] = each.severity .. " " .. each.rule
  end
  for _, reading in ipairs(result.other_readings) do
    for _, each in ipairs(reading.findings) do
      parts[#parts + 1] = "other " .. each.rule
    end
  end
  for _, each in ipairs(result.others) do
    parts[#parts + 1] = "candidate " .. each.candidate.document
  end
  io.write(table.concat(parts, "\\t"), "\\n")
end
"""


# An application id, None for the commands printing none, or an obsoleted
# document's reference.
type _Key = int | str | None


@dataclasses.dataclass(frozen=True)
class _Kept:
    """What the plugin's test reads of a vector."""

    id: str
    document: str
    expected: tuple[vectors.Expected, ...]


@dataclasses.dataclass(frozen=True)
class _Checked:
    """Every application's vectors, as lines the runner reads, and the
    plugin's rules: the whole corpus's, and each application's own; and
    beside the applications each obsoleted document's, by its reference."""

    kept: dict[_Key, list[_Kept]]
    rules: Path
    own_rules: dict[_Key, Path]
    lines: dict[_Key, Path]
    runner: Path
    # The negatives another print of the command accepts (`vectors.build`'s
    # `elsewhere`), read with no document pinned, and their applications.
    elsewhere: list[_Kept]
    elsewhere_lines: Path
    elsewhere_applications: list[int | None]


@pytest.fixture(scope="module")
def checked(built, tmp_path_factory) -> _Checked:
    """The vectors of every application the corpus holds, so of every
    document with interpreted rules, and the plugin's rules for them, the
    whole corpus's and each application's; an obsoleted document's, which
    that plugin holds to the newer one (RFC 4005's to RFC 7155), with the
    rules of a plugin of that document (`--document`); of each vector only
    what the test reads is kept."""
    books, model = built
    work = tmp_path_factory.mktemp("vectors")
    whole = dictionary.build(model, corpus_version=books.version)
    places = generator.Places(books)
    rules = work / "rules.lua"
    rules.write_text(generator.rules_chunk(whole, model, places).text, "utf-8")
    obsolete = {r for r in model.references() if model.obsoleted_by(r)}
    # Each interpreted document's applications are among them.
    assert {each.application_id for each in whole.applications} >= {
        16777217,  # TS 29.329's Sh
        16777250,  # TS 29.273's STa and SWd, SWa's commands with them
        16777251,  # TS 29.272's S6a/S6d
        16777252,  # S13
        16777264,  # SWm
        16777265,  # SWx
        16777272,  # S6b
        16777308,  # S7a/S7d
    }
    groups: dict[int | None, list[dictionary.Application]] = {}
    for each in whole.applications:
        groups.setdefault(each.application_id, []).append(each)
    pages = vectors.pages_of(books)
    checked = _Checked(
        {}, rules, {}, {}, work / "runner.lua", [], work / "elsewhere.txt", []
    )
    checked.runner.write_text(_RUNNER, "utf-8")
    # One application id at a time, as `seanchai vectors --application`
    # builds them: from the dictionary of that application alone, whose
    # value tables, and so the values chosen, are its own (TS 32.299's CCA
    # reaches a rule on its Supported-Features only with TS 32.299's first
    # Experimental-Result-Code). The commands printing no id, which no
    # selection names, from the whole dictionary's. All at once hold over a
    # gigabyte.
    for key in sorted(groups, key=lambda key: (key is None, key or 0)):
        part = (
            whole.model_copy(update={"applications": groups[key]})
            if key is None
            else dictionary.build(
                model, application_ids=(key,), corpus_version=books.version
            )
        )
        own = work / f"rules-{key}.lua"
        selected = () if key is None else (key,)
        own.write_text(
            generator.rules_chunk(whole, model, places, application_ids=selected).text,
            "utf-8",
        )
        checked.own_rules[key] = own
        kept = checked.kept[key] = []
        lines = checked.lines[key] = work / f"vectors-{key}.txt"
        elsewhere: list[vectors.Vector] = []
        with lines.open("w") as out:
            for v in vectors.build(part, pages, elsewhere=elsewhere).vectors:
                request = v.request.octets if v.request else ""
                line = f"{v.document}\t{v.octets}\t{request}\n"
                if v.document in obsolete:
                    checked.kept.setdefault(v.document, []).append(
                        _Kept(v.id, v.document, v.expected)
                    )
                    theirs = work / f"vectors-{v.document}.txt"
                    checked.lines[v.document] = theirs
                    with theirs.open("a") as beside:
                        beside.write(line)
                    continue
                out.write(line)
                kept.append(_Kept(v.id, v.document, v.expected))
        with checked.elsewhere_lines.open("a") as out:
            for v in elsewhere:
                if v.document in obsolete:
                    continue
                request = v.request.octets if v.request else ""
                out.write(f"-\t{v.octets}\t{request}\n")
                checked.elsewhere.append(_Kept(v.id, v.document, v.expected))
                checked.elsewhere_applications.append(v.application_id)
        del part
        gc.collect()
    for reference in sorted(obsolete & {str(key) for key in checked.kept}):
        own = checked.own_rules[reference] = work / f"rules-{reference}.lua"
        own.write_text(
            generator.rules_chunk(whole, model, places, documents=(reference,)).text,
            "utf-8",
        )
    return checked


# What each Lua reported of the vectors, by the Lua, the rules and the
# applications' keys: every one must report the same, in the same order.
_OUTPUTS: dict[tuple[str, str, tuple[_Key, ...]], str] = {}


def _judged(
    lua: str, checked: _Checked, rules: Path, keys: Sequence[_Key]
) -> tuple[int, int, list[tuple[str, list[tuple[str, str]], list[str]]]]:
    """How many of the vectors of the applications `keys` the core read,
    how many it held to another document's definition, and those it reports
    otherwise than they expect."""
    lines = rules.parent / f"judged-{rules.stem}.txt"
    with lines.open("w") as out:
        for key in keys:
            out.write(checked.lines[key].read_text())
    done = subprocess.run(
        [lua, str(checked.runner), str(CORE), str(rules), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    _OUTPUTS[lua, str(rules), tuple(keys)] = done.stdout
    kept = [vector for key in keys for vector in checked.kept[key]]
    held, wrong = 0, []
    for vector, line in zip(kept, done.stdout.splitlines(), strict=True):
        chosen, *found = line.split("\t")
        found = [
            each for each in found if not each.startswith(("other ", "candidate "))
        ]
        if chosen != vector.document:
            # Held to another document's definition of the command: one printing
            # no application id goes out in application 0 (TS 29.234's RAR),
            # or two copies of a document print it (TS 32.299 V11.20.0 and
            # V19.4.0's ACR).
            held += 1
            continue
        # Every error, warning and note of an interpreted rule exactly; other
        # notes (what the corpus cannot complete) only where expected.
        reported = sorted(
            (severity, rule)
            for severity, rule in (each.split(" ") for each in found)
            if severity != "note" or rule.startswith("constraint-")
        )
        expected = sorted(
            (e.severity, e.rule)
            for e in vector.expected
            if e.severity != "note" or e.rule.startswith("constraint-")
        )
        notes = {each.split(" ")[1] for each in found if each.startswith("note ")}
        if reported != expected or not all(
            e.rule in notes for e in vector.expected if e.severity == "note"
        ):
            wrong.append((vector.id, expected, found))
    return len(kept), held, wrong


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_reports_exactly_what_each_vector_expects(lua, checked):
    applications = [key for key in checked.kept if not isinstance(key, str)]
    count, held, wrong = _judged(lua, checked, checked.rules, applications)
    assert not wrong, wrong[:5]
    assert held < count / 50
    # Each finding of every vector in one order, in every Lua so far: no
    # order rests on `pairs`.
    keys = (str(checked.rules), tuple(applications))
    outputs = {each for (_, *key), each in _OUTPUTS.items() if tuple(key) == keys}
    assert len(outputs) == 1


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_an_obsoleted_documents_vectors_are_held_to_its_own_rules(lua, checked):
    """RFC 4005's and 4006's, of which the whole corpus's plugin holds the
    commands to RFC 7155 and 8506, their own profile another."""
    documents = [key for key in checked.kept if isinstance(key, str)]
    assert {"RFC4005", "RFC4006"} <= set(documents)
    for document in documents:
        count, held, wrong = _judged(
            lua, checked, checked.own_rules[document], [document]
        )
        assert not wrong, wrong[:5]
        assert count > 50
        assert held == 0


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_negative_another_print_accepts_is_shown_as_one_reading_or_another(
    lua, checked
):
    """The negatives `skipped` because another print of the command holds no
    such rule (TS 29.273's S6b AA-Request and AA-Answer and STa's
    Diameter-EAP-Answer, and Gq's commands, which ETSI TS 183 017 prints
    after TS 29.209), built all the same and read with no document pinned:
    each draws the errors and warnings it expects, and the interpreted rule
    it breaks either from the print it is held to or, the message fitting
    the other as well, as that print's other reading. One
    held to no definition of its document is not read: a command printing
    no application id goes out in application 0 (RFC 6733's RAR, which RFC
    5866's defines there)."""
    done = subprocess.run(
        [
            lua,
            str(checked.runner),
            str(CORE),
            str(checked.rules),
            str(checked.elsewhere_lines),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    wrong, shown, held = [], set(), 0
    for vector, application, line in zip(
        checked.elsewhere,
        checked.elsewhere_applications,
        done.stdout.splitlines(),
        strict=True,
    ):
        chosen, *found = line.split("\t")
        candidates = {
            each.split(" ")[1] for each in found if each.startswith("candidate ")
        }
        if vector.document not in candidates | {chosen}:
            held += 1
            continue
        found = [each for each in found if not each.startswith("candidate ")]
        said = sorted(
            each for each in found if not each.startswith(("note ", "other "))
        )
        noted = {each.split(" ")[1] for each in found if each.startswith("note ")}
        other = {each.split(" ")[1] for each in found if each.startswith("other ")}
        expected = vector.expected
        if said != sorted(
            f"{e.severity} {e.rule}" for e in expected if e.severity != "note"
        ) or not all(e.rule in noted | other for e in expected if e.severity == "note"):
            wrong.append((vector.id, expected, found))
        if any(e.rule in other - noted for e in expected):
            shown.add(application)
    assert not wrong, wrong[:5]
    assert {16777272, 16777250, 16777222} <= shown
    assert held < len(checked.elsewhere) / 10


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
def test_the_plugin_of_one_application_reports_what_its_vectors_expect(checked):
    """`seanchai wireshark-plugin --application`'s rules hold only what the
    application reaches: its vectors draw from them what they expect, as
    from the whole corpus's (Gx's Result-Code reads RFC 6733's codes, which
    TS 29.212's own table adds to)."""
    wrong = []
    for key, rules in checked.own_rules.items():
        wrong += _judged(LUAS[-1], checked, rules, [key])[2]
    assert not wrong, wrong[:5]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark on PATH")
def test_tshark_reads_the_capture_as_the_core_does(s6a, tmp_path):
    plugin = tmp_path / "seanchai_diameter.lua"
    capture = tmp_path / "s6a.pcap"
    result = CliRunner().invoke(
        main,
        [
            "vectors",
            "--application",
            str(S6A),
            "-o",
            str(tmp_path / "s6a.json"),
            "--pcap",
            str(capture),
        ],
    )
    assert result.exit_code == 0, result.output
    done = CliRunner().invoke(
        main, ["wireshark-plugin", "--application", str(S6A), "-o", str(plugin)]
    )
    assert done.exit_code == 0, done.output
    shown = subprocess.run(
        [
            "tshark",
            "-n",
            "-r",
            str(capture),
            "-X",
            f"lua_script:{plugin}",
            "-T",
            "fields",
            "-e",
            "seanchai.errors",
            "-e",
            "seanchai.rule",
            "-Y",
            "seanchai",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Lua" not in shown.stderr, shown.stderr
    errors = [
        int(line.split("\t")[0]) for line in shown.stdout.splitlines() if line.strip()
    ]
    # An answer's request is a frame of its own, just before it.
    paired = sum(1 for v in s6a.vectors if v.request is not None)
    assert len(errors) == len(s6a.vectors) + paired
    failing = [v for v in s6a.vectors if any(e.severity == "error" for e in v.expected)]
    assert sum(1 for count in errors if count) == len(failing)
    # A breach of an interpreted rule is expert info of its own, a note.
    noted = subprocess.run(
        [
            "tshark",
            "-n",
            "-r",
            str(capture),
            "-X",
            f"lua_script:{plugin}",
            "-T",
            "fields",
            "-e",
            "_ws.expert.severity",
            "-Y",
            "seanchai.interpreted",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    interpreted = [
        v
        for v in s6a.vectors
        if any(e.rule.startswith("constraint-") for e in v.expected)
    ]
    lines = [line for line in noted.stdout.splitlines() if line.strip()]
    assert len(lines) == len(interpreted)
    # PI_NOTE among the frame's expert infos, which Wireshark's own Diameter
    # dissector adds to.
    assert all(str(0x00400000) in line.split(",") for line in lines)


# A document whose answer's rules read the request it answers, one of each
# form: a bit of a request's flags, a request's AVP present, and an echo.
_ASKED = """\
; Specification: 3GPP TS 29.999
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Message
; Name: Example-Request, EXR
; Section: 6.1.1
<Example-Request> ::= < Diameter Header: 9, REQ, PXY, 16777999 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Example-Flags ]
        [ Example-Id ]
        [ Ex-Set ]
        [ Example-Must ]
        *[ Example-Many ]
        [ Ex-One ]
        *[ AVP ]


; Type: Message
; Name: Example-Answer, EXA
; Section: 6.1.2
<Example-Answer> ::= < Diameter Header: 9, PXY, 16777999 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        [ Result-Code ]
        [ Example-Id ]
        [ Example-Report ]
        [ Example-Data ]
        [ Example-Kept ]
        [ Ex-Set ]
        [ Example-Note ]
        [ Ex-Pair ]
        *[ AVP ]


; Type: Interpreted Constraints
; AVP: Example-Must
; Command: Example-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is always sent, though the body prints it optional.
    present


; Type: Interpreted Constraints
; AVP: Example-Must
; Command: Example-Request
; Section: 6.3.13
; Versions: 19.0.0
> Its own clause says so again.
    present


; Type: Interpreted Constraints
; AVP: Example-Report
; Command: Example-Answer
; Section: 6.3.4
; Versions: 19.0.0
> Its own clause says so again.
    present-if request/Example-Flags bit 0


; Type: Interpreted Constraints
; AVP: Example-Many
; Command: Example-Request
; Section: 6.1.1
; Versions: 19.0.0
> It is sent twice at most.
    occurs 0..2


; Type: Interpreted Constraints
; AVP: Ex-Set
; Command: Example-Request
; Section: 6.1.1
; Versions: 19.0.0
> Beside an identity, the set holds flags.
    members at-least-one Example-Flags if Example-Id


; Type: Grouped AVP
; Name: Ex-One
; Section: 6.3.14
Ex-One ::= < AVP header: 15 10415 >
        [ Example-Left ]
        [ Example-Right ]
        *[ AVP ]


; Type: Interpreted Constraints
; AVP: Ex-One
; Section: 6.3.14
; Versions: 19.0.0
> It holds exactly one of the two.
    members exactly-one Example-Left Example-Right


; Type: Interpreted Constraints
; AVP: Example-Report
; Command: Example-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It is present if the request asks for it.
    present-if request/Example-Flags bit 0


; Type: Interpreted Constraints
; AVP: Example-Data
; Command: Example-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It is absent if the request withholds it.
    absent-if request/Example-Flags bit 1


; Type: Interpreted Constraints
; AVP: Example-Kept
; Command: Example-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It is sent only if the request carried an identity, and not with a report.
    requires request/Example-Id and not Example-Report


; Type: Interpreted Constraints
; AVP: Example-Id
; Command: Example-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It is the request's.
    equals request/Example-Id


; Type: Interpreted Constraints
; AVP: Example-Never
; Command: Example-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It is never sent, though * [ AVP ] admits it.
    absent


; Type: Interpreted Constraints
; AVP: Example-Note
; Command: Example-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It is present if the request's group asks, and the answer's does not.
    present-if request/Ex-Set/Example-Flags bit 2 and not Ex-Set/Example-Flags bit 2


; Type: Grouped AVP
; Name: Ex-Set
; Section: 6.3.8
Ex-Set ::= < AVP header: 7 10415 >
        [ Example-Flags ]


; Type: Grouped AVP
; Name: Ex-Pair
; Section: 6.3.12
Ex-Pair ::= < AVP header: 11 10415 >
        [ Example-Mode ]
        [ Example-Count ]
        *[ Example-Tag ]


; Type: Interpreted Constraints
; AVP: Example-Count
; Within: Ex-Pair
; Section: 6.3.12
; Versions: 19.0.0
> A count goes with a mode.
    requires Example-Mode


; Type: Interpreted Constraints
; AVP: Example-Tag
; Within: Ex-Pair
; Section: 6.3.12
; Versions: 19.0.0
> Mode 1 carries one tag or more.
    occurs 1..* if Example-Mode = 1


; Type: Interpreted Constraints
; AVP: Ex-Pair
; Section: 6.3.12
; Versions: 19.0.0
> It is not sent with mode 2.
    excludes Ex-Pair/Example-Mode = 2
> Mode 3 holds its tags alone.
    members only Example-Mode Example-Tag if Ex-Pair/Example-Mode = 3


; Type: AVP Table
; Section: 6.3.1
; Columns: Name     Code   Section   Type          Must
Example-Flags       1      6.3.2     Unsigned32    M,V
Example-Id          2      6.3.3     UTF8String    M,V
Example-Report      3      6.3.4     OctetString   M,V
Example-Data        4      6.3.5     OctetString   M,V
Example-Kept        5      6.3.6     OctetString   M,V
Example-Never       6      6.3.7     OctetString   M,V
Ex-Set       7      6.3.8     Grouped       M,V
Example-Note        8      6.3.9     OctetString   M,V
Example-Mode        9      6.3.10    Unsigned32    M,V
Example-Count       10     6.3.11    Unsigned32    M,V
Ex-Pair      11     6.3.12    Grouped       M,V
Example-Must        12     6.3.13    OctetString   M,V
Example-Many        13     6.3.15    OctetString   M,V
Example-Tag         14     6.3.16    OctetString   M,V
Ex-One       15     6.3.14    Grouped       M,V
Example-Left        16     6.3.17    OctetString   M,V
Example-Right       17     6.3.18    OctetString   M,V
"""


@pytest.fixture(scope="module")
def asked(tmp_path_factory):
    """Vectors, rules and a plugin for `_ASKED` beside RFC 6733."""
    work = tmp_path_factory.mktemp("asked")
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", work / "rfc6733.dad")
    (work / "29999-j00.dad").write_text(_ASKED, "utf-8")
    options = ["--corpus", str(work), "--application", "16777999"]
    for command in (
        [
            "vectors",
            *options,
            "-o",
            str(work / "v.json"),
            "--pcap",
            str(work / "v.pcap"),
        ],
        ["wireshark-plugin", *options, "--rules-only", "-o", str(work / "rules.lua")],
        ["wireshark-plugin", *options, "-o", str(work / "plugin.lua")],
    ):
        done = CliRunner().invoke(main, command)
        assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json((work / "v.json").read_text("utf-8"))
    return work, found


def test_an_answer_reading_its_request_is_sent_with_it(asked):
    _, found = asked
    paired = {v.id: v for v in found.vectors if v.request is not None}
    # Each rule reading the request: a valid pair and a pair breaking it.
    for kind, name in (
        ("present-if", "Example-Report"),
        ("absent-if", "Example-Data"),
        ("requires", "Example-Kept"),
        ("equals", "Example-Id"),
        ("present-if", "Example-Note"),
    ):
        valid = paired[f"16777999/EXA/maximal/request/{kind}/{name}/6.1.2"]
        broken = paired[f"16777999/EXA/negative/constraint-{kind}/{name}/6.1.2"]
        assert valid.expected == ()
        twice = 2 if name == "Example-Report" else 1
        assert (
            broken.expected
            == (vectors.Expected(rule=f"constraint-{kind}", severity="note"),) * twice
        )
    # A predicate of a grouped AVP's scope, broken in the answer's Ex-Pair.
    (count,) = [
        v for v in found.vectors if "/constraint-requires/Example-Count" in v.id
    ]
    assert count.id == "16777999/EXA/negative/constraint-requires/Example-Count/6.3.12"
    (pair,) = [node for node in count.tree if node.name == "Ex-Pair"]
    assert [n.name for n in pair.children if n.name != "Example-Tag"] == [
        "Example-Count"
    ]
    # An AVP only `* [ AVP ]` admits, which a rule keeps out.
    (never,) = [v for v in found.vectors if "/constraint-absent/Example-" in v.id]
    assert never.id == "16777999/EXA/negative/constraint-absent/Example-Never/6.1.2"
    assert never.tree[-1].name == "Example-Never"
    # An AVP the body prints optional, which a rule makes present: in every
    # valid request, and left out of one negative.
    must = [v for v in found.vectors if "/constraint-present/" in v.id]
    assert [v.id for v in must] == [
        "16777999/EXR/negative/constraint-present/Example-Must/6.1.1",
        "16777999/EXR/negative/constraint-present/Example-Must/6.3.13",
    ]
    # Two blocks' rules word for word, which no message breaks apart: each
    # negative expects both, and so does an answer's against its request.
    for vector in must:
        assert not any(node.name == "Example-Must" for node in vector.tree)
        assert (
            vector.expected
            == (vectors.Expected(rule="constraint-present", severity="note"),) * 2
        )
    report = paired["16777999/EXA/negative/constraint-present-if/Example-Report/6.3.4"]
    assert (
        report.expected
        == (vectors.Expected(rule="constraint-present-if", severity="note"),) * 2
    )
    requests = [v for v in found.vectors if v.is_request and not v.expected]
    assert requests and all(
        any(node.name == "Example-Must" for node in v.tree) for v in requests
    )
    # A count, of the command's members and, where its condition holds, of a
    # grouped AVP's, and a members rule counting instances.
    many = [v for v in found.vectors if "/constraint-occurs/Example-Many/" in v.id]
    assert [v.id for v in many] == [
        "16777999/EXR/negative/constraint-occurs/Example-Many/6.1.1"
    ]
    assert sum(node.name == "Example-Many" for node in many[0].tree) == 3
    (tag,) = [v for v in found.vectors if "/constraint-occurs/Example-Tag/" in v.id]
    assert tag.id == "16777999/EXA/negative/constraint-occurs/Example-Tag/6.3.12"
    (pair,) = [node for node in tag.tree if node.name == "Ex-Pair"]
    assert not any(node.name == "Example-Tag" for node in pair.children)
    (one,) = [v for v in found.vectors if "/constraint-members/Ex-One/" in v.id]
    (group,) = [node for node in one.tree if node.name == "Ex-One"]
    assert len(group.children) != 1
    for vector in found.vectors:
        if not vector.expected:
            for node in vector.tree:
                if node.name == "Ex-One":
                    assert len(node.children) == 1, vector.id
    # A members rule under conditions: on the command's siblings, and on a
    # path from the grouped AVP itself.
    (flags,) = [v for v in found.vectors if "/constraint-members/Ex-Set/" in v.id]
    assert flags.id == "16777999/EXR/negative/constraint-members/Ex-Set/6.1.1"
    assert any(node.name == "Example-Id" for node in flags.tree)
    (bare,) = [node for node in flags.tree if node.name == "Ex-Set"]
    assert not bare.children
    (alone,) = [v for v in found.vectors if "/constraint-members/Ex-Pair/" in v.id]
    (pair,) = [node for node in alone.tree if node.name == "Ex-Pair"]
    assert {node.name: node.data for node in pair.children}["Example-Mode"] == (
        "00000003"
    )
    assert any(node.name == "Example-Count" for node in pair.children)
    # A pair shares its identifiers, which no other vector's are.
    identifiers = [bytes.fromhex(v.octets)[12:20] for v in found.vectors]
    assert len(set(identifiers)) == len(identifiers)
    for vector in paired.values():
        assert vector.request is not None
        request = bytes.fromhex(vector.request.octets)
        assert (
            request[4] & 0x80 and request[12:20] == bytes.fromhex(vector.octets)[12:20]
        )


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_core_reads_an_answer_against_its_request(lua, asked):
    work, found = asked
    lines = work / "lines.txt"
    lines.write_text(
        "".join(
            f"{v.document}\t{v.octets}\t{v.request.octets if v.request else ''}\n"
            for v in found.vectors
        )
    )
    runner = work / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(work / "rules.lua"), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    for vector, line in zip(found.vectors, done.stdout.splitlines(), strict=True):
        _, *reported = line.split("\t")
        assert sorted(reported) == sorted(
            f"{e.severity} {e.rule}" for e in vector.expected
        ), vector.id


def _shown(plugin: Path, capture: Path, *fields: str) -> list[list[str]]:
    shown = subprocess.run(
        [
            "tshark",
            "-n",
            "-r",
            str(capture),
            "-X",
            f"lua_script:{plugin}",
            "-T",
            "fields",
            *(arg for field in fields for arg in ("-e", field)),
            "-Y",
            "seanchai and diameter.flags.request == 0",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Lua" not in shown.stderr, shown.stderr
    return [line.split("\t") for line in shown.stdout.splitlines()]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="no tshark on PATH")
def test_the_plugin_pairs_an_answer_with_its_request_in_the_capture(asked, tmp_path):
    work, found = asked
    answers = [v for v in found.vectors if not v.is_request]
    rows = _shown(
        work / "plugin.lua",
        work / "v.pcap",
        "frame.number",
        "seanchai.request_frame",
        "seanchai.request_missing",
        "seanchai.rule",
    )
    assert len(rows) == len(answers)
    for vector, (frame, request, missing, rules) in zip(answers, rows, strict=True):
        assert sorted(filter(None, rules.split(","))) == sorted(
            e.rule for e in vector.expected
        ), vector.id
        if vector.request is not None:
            # The request is the frame before; each finding links it too.
            assert set(request.split(",")) == {str(int(frame) - 1)}
            assert missing == ""
    # Without the requests, the answers' rules on them go unchecked, said
    # once per answer, and no finding of them is reported (Example-Count's
    # reads the answer's Ex-Pair alone, and RFC 6733's rules on every answer
    # that read no request, broken in EXA too, are left out): the six of
    # the document's own and RFC 6733's three on every answer, two on its
    # Session-Id and one on the Proxy-Info the request admits (section 6.2).
    alone = vectors.Vectors.model_validate(
        {
            **found.model_dump(),
            "vectors": [
                {**v.model_dump(), "request": None}
                for v in answers
                if v.request
                and "/Example-Count/" not in v.id
                and (v.breaks is None or "request/" in v.breaks.rule)
            ],
        }
    )
    capture = tmp_path / "alone.pcap"
    capture.write_bytes(vectors.pcap(alone))
    rows = _shown(
        work / "plugin.lua", capture, "seanchai.request_missing", "seanchai.rule"
    )
    assert rows and all(missing == "9" for missing, _ in rows)
    reading = {"present-if", "absent-if", "requires", "equals"}
    assert not any(rule.removeprefix("constraint-") in reading for _, rule in rows)


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_core_checks_a_predicate_of_a_block_with_no_scope(lua, asked, tmp_path):
    work, found = asked
    # Ex-Pair's own rule, wherever read: its path starts at Ex-Pair itself.
    held = next(
        v
        for v in found.vectors
        if v.kind == "maximal" and not v.is_request and "Ex-Pair" in str(v.tree)
    )
    mode = "00000009c0000010000028af"  # Example-Mode, V and M, vendor 10415
    assert held.octets.count(mode + "00000000") == 1
    lines = tmp_path / "lines.txt"
    request = held.request.octets if held.request else ""
    lines.write_text(
        "".join(
            f"{held.document}\t{octets}\t{request}\n"
            for octets in (
                held.octets,
                held.octets.replace(mode + "00000000", mode + "00000002"),
            )
        )
    )
    runner = tmp_path / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(work / "rules.lua"), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    valid, broken = done.stdout.splitlines()
    assert valid.split("\t")[1:] == []
    assert broken.split("\t")[1:] == ["note constraint-excludes"]


# A request whose required grouped AVP holds exactly one of two identities,
# a rule of the command on its members, as TS 29.336's CIR holds its
# User-Identifier's External-Identifier or MSISDN.
_ONE_OF = """\
; Specification: 3GPP TS 29.998
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Message
; Name: Choice-Request, CHR
; Section: 6.1.1
<Choice-Request> ::= < Diameter Header: 9, REQ, PXY, 16777998 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        { Ch-Id }
        *[ AVP ]


; Type: Grouped AVP
; Name: Ch-Id
; Section: 6.2.1
Ch-Id ::= < AVP header: 1 10415 >
        [ Ch-Name ]
        [ Ch-Number ]
        [ Ch-Other ]


; Type: Interpreted Constraints
; AVP: Ch-Id
; Command: Choice-Request
; Section: 6.1.1
; Versions: 19.0.0
> It holds a name or a number, not both.
    requires Ch-Id/Ch-Name or Ch-Id/Ch-Number
    excludes Ch-Id/Ch-Name and Ch-Id/Ch-Number


; Type: Interpreted Constraints
; AVP: Ch-Id
; Section: 6.2.1
; Versions: 19.0.0
> It is never empty.
    members at-least-one Ch-Other Ch-Name Ch-Number


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type         Must
Ch-Id             1      6.2.1     Grouped      M,V
Ch-Name           2      6.2.2     UTF8String   M,V
Ch-Number         3      6.2.3     UTF8String   M,V
Ch-Other          4      6.2.4     UTF8String   M,V
"""


def test_a_required_grouped_avp_is_mended_for_its_commands_rules(tmp_path):
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    (tmp_path / "29998-j00.dad").write_text(_ONE_OF, "utf-8")
    out = tmp_path / "v.json"
    done = CliRunner().invoke(
        main,
        [
            "vectors",
            "--corpus",
            str(tmp_path),
            "--application",
            "16777998",
            "-o",
            str(out),
        ],
    )
    assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json(out.read_text("utf-8"))
    built = {v.kind: v for v in found.vectors if v.kind != "negative"}

    def held(vector: vectors.Vector) -> set[str]:
        (identity,) = (node for node in vector.tree if node.name == "Ch-Id")
        return {child.name for child in identity.children}

    # The minimal message, its Ch-Other built for the members rule, gains
    # the member the command's rule asks for; the maximal one drops one of
    # the two it may not hold together.
    assert set(built) == {"minimal", "maximal"}
    assert len(held(built["minimal"]) & {"Ch-Name", "Ch-Number"}) == 1
    assert len(held(built["maximal"]) & {"Ch-Name", "Ch-Number"}) == 1
    # Emptying Ch-Id would break the command's rule too: no vector breaks
    # the members rule alone.
    ids = {v.id for v in found.vectors}
    assert "16777998/CHR/negative/constraint-members/Ch-Id/6.2.1" not in ids
    assert "16777998/CHR/negative/constraint-excludes/Ch-Id/6.1.1" in ids


# A request whose required grouped AVP holds a member of a given number, a
# rule of the command on its member, beside a rule within the grouped AVP
# keeping that member apart from its sibling, as TS 29.154's BTR holds Nt's
# Auth-Application-Id in its Vendor-Specific-Application-Id.
_NUMBERED = """\
; Specification: 3GPP TS 29.997
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Message
; Name: Number-Request, NUR
; Section: 6.1.1
<Number-Request> ::= < Diameter Header: 9, REQ, PXY, 16777997 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        { Nu-Id }
        *[ AVP ]


; Type: Grouped AVP
; Name: Nu-Id
; Section: 6.2.1
Nu-Id ::= < AVP header: 1 10415 >
        [ Nu-Auth ]
        [ Nu-Acct ]


; Type: Interpreted Constraints
; AVP: Nu-Id
; Command: Number-Request
; Section: 6.1.1
; Versions: 19.0.0
> It holds the application's number.
    requires Nu-Id/Nu-Auth = 16777997


; Type: Interpreted Constraints
; AVP: Nu-Auth
; Within: Nu-Id
; Section: 6.2.1
; Versions: 19.0.0
> It holds one of the two.
    excludes Nu-Acct


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type         Must
Nu-Id             1      6.2.1     Grouped      M,V
Nu-Auth           2      6.2.2     Unsigned32   M,V
Nu-Acct           3      6.2.3     Unsigned32   M,V
"""


def test_a_required_grouped_avp_is_given_the_number_its_commands_rule_wants(
    tmp_path,
):
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    (tmp_path / "29997-j00.dad").write_text(_NUMBERED, "utf-8")
    out = tmp_path / "v.json"
    done = CliRunner().invoke(
        main,
        [
            "vectors",
            "--corpus",
            str(tmp_path),
            "--application",
            "16777997",
            "-o",
            str(out),
        ],
    )
    assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json(out.read_text("utf-8"))
    built = {v.kind: v for v in found.vectors if v.kind != "negative"}

    def held(vector: vectors.Vector) -> dict[str, str | None]:
        (identity,) = (node for node in vector.tree if node.name == "Nu-Id")
        return {child.name: child.data for child in identity.children}

    # Both messages hold the number the command's rule wants; the maximal
    # one keeps it and drops the sibling the grouped AVP's rule forbids.
    assert set(built) == {"minimal", "maximal"}
    assert held(built["minimal"]) == {"Nu-Auth": "0100030d"}
    assert held(built["maximal"]) == {"Nu-Auth": "0100030d"}


def test_a_grouped_avps_rule_for_one_application_is_broken_there_alone(built):
    """TS 29.273 sets Feature-List-ID to 1 for each of its applications in a
    clause of its own, the 3GPP list's: SWm's vectors break clause
    7.2.3.2's rule, with the 3GPP Vendor-Id, and no other application's."""
    swm = _vectors(built, 16777264)
    broken = {
        v.id.rsplit("/", 1)[1]
        for v in swm.vectors
        if "/constraint-values/Feature-List-ID/" in v.id
    }
    assert broken == {"7.2.3.2"}
    for vector in swm.vectors:
        if vector.kind != "negative":
            for node in vector.tree:
                if node.name == "Supported-Features":
                    fields = {child.name: child.data for child in node.children}
                    assert fields["Vendor-Id"] == f"{10415:08x}"
                    assert fields["Feature-List-ID"] == f"{1:08x}"


def test_a_rule_on_each_instance_is_broken_beside_one_keeping_it(built):
    """TS 29.128 clause 5.2.2.0: every Monitoring-Event-Report of an RIR holds
    its SCEF-ID and Monitoring-Type, the rule's paths from the AVP reading
    the one checked. Its negative holds one that does beside one that does
    not, which a checker reading any one would pass."""
    (vector,) = [
        vector
        for vector in _vectors(built, 16777346).vectors
        if vector.id
        == "16777346/RIR/negative/constraint-requires/Monitoring-Event-Report/5.2.2.0"
    ]
    held = [
        {child.name for child in node.children}
        for node in vector.tree
        if node.name == "Monitoring-Event-Report"
    ]
    assert sorted("SCEF-ID" in each for each in held) == [False, True]


def test_a_condition_naming_an_integer_avps_value_is_its_tables_number(built):
    """TS 29.128 clause 5.7.1: a CMR establishing a connection, its
    Connection-Action CONNECTION_ESTABLISHMENT, an Unsigned32 clause 6.4.18
    names the values of, carries its Service-Selection. The name is the
    values table's 0, so the negative holds that and no Service-Selection,
    and clause 5.2.2.7's PDN_CONNECTIVITY_STATUS is TS 29.336's 10."""
    t6a = _vectors(built, 16777346)
    (vector,) = [
        vector
        for vector in t6a.vectors
        if vector.id
        == "16777346/CMR/negative/constraint-present-if/Service-Selection/5.7.1"
    ]
    fields = {node.name: node.data for node in vector.tree}
    assert fields["Connection-Action"] == f"{0:08x}"
    assert "Service-Selection" not in fields
    (report,) = [
        vector
        for vector in t6a.vectors
        if vector.id
        == "16777346/RIR/negative/constraint-excludes/Monitoring-Event-Report/5.2.2.7"
    ]
    types = [
        child.data
        for node in report.tree
        if node.name == "Monitoring-Event-Report"
        and not any(c.name == "PDN-Connectivity-Status-Report" for c in node.children)
        for child in node.children
        if child.name == "Monitoring-Type"
    ]
    assert types == [f"{10:08x}"]


def test_a_values_rule_on_a_result_code_is_broken_by_a_numbered_code(built):
    """TS 29.128 clause 5.6.3: a TDA with TDA-Flags' Acknowledged Delivery
    bit answers DIAMETER_SUCCESS. Its negative holds another code a document
    numbers, so that the plugin warns of no unnamed one beside."""
    (vector,) = [
        vector
        for vector in _vectors(built, 16777346).vectors
        if vector.id == "16777346/TDA/negative/constraint-values/Result-Code/5.6.3"
    ]
    (code,) = [node.data for node in vector.tree if node.name == "Result-Code"]
    assert code is not None and int(code, 16) not in (0, 2001)
    assert [e.rule for e in vector.expected] == ["constraint-values"]


def test_the_base_protocols_rules_on_every_answer_hold_in_each(built):
    """RFC 6733 section 6.2's echo of the request's Session-Id and Proxy-Info
    holds in every answer: S6a's valid answers carry the request's. Its
    negatives are each of the base protocol's own commands', and of one
    command of each application carrying it, S6a's among them."""
    s6a = _vectors(built, 16777251)
    (ula,) = [v for v in s6a.vectors if v.id == "16777251/ULA/maximal"]
    assert ula.request is not None
    asked = [n for n in ula.request.tree if n.name == "Proxy-Info"]
    assert asked
    assert [n for n in ula.tree if n.name == "Proxy-Info"] == asked
    session = [n.data for n in ula.tree if n.name == "Session-Id"]
    assert session == [n.data for n in ula.request.tree if n.name == "Session-Id"]
    broken = collections.Counter(
        v.id.split("/negative/")[1]
        for v in s6a.vectors
        if v.kind == "negative"
        and v.breaks is not None
        and v.breaks.reference == "RFC6733"
        and v.id.endswith(("/6.2", "/6.5", "/6.6", "/7.1.5"))
    )
    assert set(broken) >= {
        "constraint-absent/Destination-Host/6.5",
        "constraint-equals/Session-Id/6.2",
        "constraint-present-if/Proxy-Info/6.2",
    }
    assert set(broken.values()) == {1}
    base = _vectors(built, 0)
    assert (
        sum(
            v.id.endswith("/constraint-absent/Destination-Host/6.5")
            for v in base.vectors
        )
        > 1
    )


def test_the_base_protocols_rules_on_every_answer_are_broken_elsewhere(built):
    """RFC 6733 section 7.6's Result-Code where an answer holds no
    Experimental-Result, and section 8.12's Re-Auth-Request-Type beside a
    positive Authorization-Lifetime, which no command of RFC 6733's own can
    break, are broken in a command of an application built on it: Gx's CCA
    holding neither result, NASREQ's AA-Answer a lifetime of 1 and no
    Re-Auth-Request-Type."""
    (gx,) = [
        v
        for v in _vectors(built, 16777238).vectors
        if v.id.endswith("/negative/constraint-present-if/Result-Code/7.6")
    ]
    names = {node.name for node in gx.tree}
    assert not names & {"Result-Code", "Experimental-Result"}
    assert gx.expected == (
        vectors.Expected(rule="constraint-present-if", severity="note"),
    )
    (nasreq,) = [
        v
        for v in _vectors(built, 1).vectors
        if v.id.endswith("/negative/constraint-present-if/Re-Auth-Request-Type/8.12")
    ]
    fields = {node.name: node.data for node in nasreq.tree}
    assert "Re-Auth-Request-Type" not in fields
    lifetime = fields["Authorization-Lifetime"]
    assert lifetime is not None and 0 < int(lifetime, 16) < 2**32 - 1


def test_a_feature_named_in_a_condition_is_its_lists_bit(built):
    """TS 29.329 clause 7.1: a Sh feature list 1 naming Update-Eff-Enhance
    names Update-Eff, each by its name in table 7.1.1. The negative sets
    bit 2 and leaves bit 1 clear, the two conditions on one Feature-List
    each kept."""
    (vector,) = [
        vector
        for vector in _vectors(built, 16777217).vectors
        if vector.id == "16777217/UDR/negative/constraint-excludes/Feature-List/7.1"
    ]
    lists = [
        {child.name: child.data or "" for child in node.children}
        for node in vector.tree
        if node.name == "Supported-Features"
    ]
    broken = [
        fields
        for fields in lists
        if int(fields["Feature-List"], 16) & 0b110 == 0b100
        and fields["Feature-List-ID"] == f"{1:08x}"
    ]
    assert len(broken) == 1


def test_a_members_value_rule_is_broken_at_its_own_place(built):
    """TS 29.273 clause 5.2.3.26 holds PDN-Type in TWAN-Connectivity-Parameters
    to IPv4, IPv6 or IPv4v6: STa's answer breaks that PDN-Type, not the
    APN-Configuration's of the same reading and value before it."""
    (vector,) = [
        vector
        for vector in _vectors(built, 16777250).vectors
        if vector.id == "16777250/DEA/negative/constraint-range/PDN-Type/5.2.3.26"
        and vector.section == "5.2.2.1.2"
    ]
    held = {
        node.name: {child.name: child.data for child in node.children}
        for node in vector.tree
        if node.name in ("TWAN-Connectivity-Parameters", "APN-Configuration")
    }
    assert held["TWAN-Connectivity-Parameters"]["PDN-Type"] == f"{3:08x}"
    assert held["APN-Configuration"]["PDN-Type"] != f"{3:08x}"


def test_a_copy_beside_a_broken_instance_keeps_a_unique_member_apart(built):
    """TS 29.273 clause 8.2.3.1 keeps a non-IP APN-Configuration out of
    Non-3GPP-User-Data, a rule on each instance; a valid copy beside the
    broken one would repeat its Context-Identifier, which TS 29.272 keeps
    apart in APN-Configurations beside each other, so none is added."""
    broken = [
        vector
        for vector in _vectors(built, 16777265).vectors
        if "/constraint-excludes/APN-Configuration/8.2.3.1" in vector.id
    ]
    assert broken
    for vector in broken:
        for node in vector.tree:
            if node.name != "Non-3GPP-User-Data":
                continue
            contexts = [
                grand.data
                for child in node.children
                if child.name == "APN-Configuration"
                for grand in child.children
                if grand.name == "Context-Identifier"
            ]
            assert len(contexts) == len(set(contexts))


# A request whose required grouped AVP holds a member two grouped AVPs down
# that its command's rule wants, and one it forbids, as TS 29.338's RDR
# holds a cause within one node's outcome within its SM-Delivery-Outcome.
_DEEP = """\
; Specification: 3GPP TS 29.996
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Message
; Name: Deep-Request, DPR
; Section: 6.1.1
<Deep-Request> ::= < Diameter Header: 9, REQ, PXY, 16777996 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        { De-Outer }
        *[ AVP ]


; Type: Grouped AVP
; Name: De-Outer
; Section: 6.2.1
De-Outer ::= < AVP header: 1 10415 >
        [ De-Middle ]
        [ De-Other ]


; Type: Grouped AVP
; Name: De-Middle
; Section: 6.2.2
De-Middle ::= < AVP header: 2 10415 >
        [ De-Leaf ]
        [ De-Note ]


; Type: Interpreted Constraints
; AVP: De-Outer
; Command: Deep-Request
; Section: 6.1.1
; Versions: 19.0.0
> It holds a leaf of 7 within its middle, and no note.
    requires De-Outer/De-Middle/De-Leaf = 7
    excludes De-Outer/De-Middle/De-Note


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type         Must
De-Outer          1      6.2.1     Grouped      M,V
De-Middle         2      6.2.2     Grouped      M,V
De-Leaf           3      6.2.3     Unsigned32   M,V
De-Note           4      6.2.4     UTF8String   M,V
De-Other          5      6.2.5     UTF8String   M,V
"""


def test_a_path_of_any_depth_is_mended_and_broken(tmp_path):
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    (tmp_path / "29996-j00.dad").write_text(_DEEP, "utf-8")
    options = ["--corpus", str(tmp_path), "--application", "16777996"]
    for command in (
        ["vectors", *options, "-o", str(tmp_path / "v.json")],
        ["wireshark-plugin", *options, "--rules-only", "-o", str(tmp_path / "r.lua")],
    ):
        done = CliRunner().invoke(main, command)
        assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json(
        (tmp_path / "v.json").read_text("utf-8")
    )
    built = {v.kind: v for v in found.vectors if v.kind != "negative"}

    def middle(vector: vectors.Vector) -> dict[str, str | None]:
        (outer,) = (node for node in vector.tree if node.name == "De-Outer")
        (held,) = (node for node in outer.children if node.name == "De-Middle")
        return {child.name: child.data for child in held.children}

    # Each grouped AVP on the way is built; the maximal message drops the
    # member the rule forbids, two AVPs down.
    assert set(built) == {"minimal", "maximal"}
    assert middle(built["minimal"]) == {"De-Leaf": f"{7:08x}"}
    assert middle(built["maximal"]) == {"De-Leaf": f"{7:08x}"}
    negative = {v.id: v for v in found.vectors if v.kind == "negative"}
    requires = negative["16777996/DPR/negative/constraint-requires/De-Outer/6.1.1"]
    assert middle(requires)["De-Leaf"] != f"{7:08x}"
    excludes = negative["16777996/DPR/negative/constraint-excludes/De-Outer/6.1.1"]
    assert "De-Note" in middle(excludes)
    if not LUAS:
        return
    lines = tmp_path / "lines.txt"
    lines.write_text("".join(f"{v.document}\t{v.octets}\t\n" for v in found.vectors))
    runner = tmp_path / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [LUAS[-1], str(runner), str(CORE), str(tmp_path / "r.lua"), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    for vector, line in zip(found.vectors, done.stdout.splitlines(), strict=True):
        _, *reported = line.split("\t")
        assert sorted(reported) == sorted(
            f"{e.severity} {e.rule}" for e in vector.expected
        ), vector.id


# An answer whose grouped AVP holds the request's reference, as TS 29.154's
# ECA holds the ECR's Extended-SCEF-Reference-ID in its Event-Reports, and
# whose request carries an empty key it answers, as RFC 4072's
# Diameter-EAP-Request carries an empty EAP-Key-Name.
_ECHOED = """\
; Specification: 3GPP TS 29.995
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Message
; Name: Echo-Request, ECQ
; Section: 6.1.1
<Echo-Request> ::= < Diameter Header: 9, REQ, PXY, 16777995 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Ec-Ref ]
        [ Ec-Key ]
        *[ AVP ]


; Type: Message
; Name: Echo-Answer, ECN
; Section: 6.1.2
<Echo-Answer> ::= < Diameter Header: 9, PXY, 16777995 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        [ Result-Code ]
        [ Ec-Status ]
        [ Ec-Key ]
        *[ AVP ]


; Type: Grouped AVP
; Name: Ec-Status
; Section: 6.2.1
Ec-Status ::= < AVP header: 1 10415 >
        [ Ec-Ref ]


; Type: Interpreted Constraints
; AVP: Ec-Status
; Command: Echo-Answer
; Section: 6.1.2
; Versions: 19.0.0
> It holds the reference the request provided.
    requires Ec-Status/Ec-Ref = request/Ec-Ref


; Type: Interpreted Constraints
; AVP: Ec-Key
; Command: Echo-Request
; Section: 6.1.1
; Versions: 19.0.0
> The request's key is empty.
    length 0 octets


; Type: Interpreted Constraints
; AVP: Ec-Key
; Command: Echo-Answer
; Section: 6.1.2
; Versions: 19.0.0
> The answer carries a key only if the request carried an empty one.
    requires request/Ec-Key


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must
Ec-Status         1      6.2.1     Grouped       M,V
Ec-Ref            2      6.2.2     Unsigned64    M,V
Ec-Key            3      6.2.3     OctetString   M,V
"""


def test_an_answer_echoing_its_requests_value_or_key_is_paired(tmp_path):
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    (tmp_path / "29995-j00.dad").write_text(_ECHOED, "utf-8")
    options = ["--corpus", str(tmp_path), "--application", "16777995"]
    for command in (
        ["vectors", *options, "-o", str(tmp_path / "v.json")],
        ["wireshark-plugin", *options, "--rules-only", "-o", str(tmp_path / "r.lua")],
    ):
        done = CliRunner().invoke(main, command)
        assert done.exit_code == 0, done.output
    found = vectors.Vectors.model_validate_json(
        (tmp_path / "v.json").read_text("utf-8")
    )
    paired = {v.id: v for v in found.vectors if v.request is not None}

    def field(tree: Sequence[vectors.Node], *path: str) -> str | None:
        for node in tree:
            if node.name == path[0]:
                return node.data if len(path) == 1 else field(node.children, *path[1:])
        return None

    # The request's empty key is built, so its answer's rule on it is
    # broken by a request without one.
    valid = paired["16777995/ECN/maximal/request/requires/Ec-Key/6.1.2"]
    broken = paired["16777995/ECN/negative/constraint-requires/Ec-Key/6.1.2"]
    assert valid.request is not None and broken.request is not None
    assert field(valid.request.tree, "Ec-Key") == ""
    assert field(broken.request.tree, "Ec-Key") is None
    assert field(broken.tree, "Ec-Key") is not None
    # The answer's reference is the request's, and another in its negative.
    valid = paired["16777995/ECN/maximal/request/requires/Ec-Status/6.1.2"]
    broken = paired["16777995/ECN/negative/constraint-requires/Ec-Status/6.1.2"]
    assert valid.request is not None and broken.request is not None
    asked = field(valid.request.tree, "Ec-Ref")
    assert asked is not None and field(valid.tree, "Ec-Status", "Ec-Ref") == asked
    assert field(broken.tree, "Ec-Status", "Ec-Ref") not in (
        None,
        field(broken.request.tree, "Ec-Ref"),
    )
    if not LUAS:
        return
    lines = tmp_path / "lines.txt"
    lines.write_text(
        "".join(
            f"{v.document}\t{v.octets}\t{v.request.octets if v.request else ''}\n"
            for v in found.vectors
        )
    )
    runner = tmp_path / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [LUAS[-1], str(runner), str(CORE), str(tmp_path / "r.lua"), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    for vector, line in zip(found.vectors, done.stdout.splitlines(), strict=True):
        _, *reported = line.split("\t")
        assert sorted(reported) == sorted(
            f"{e.severity} {e.rule}" for e in vector.expected
        ), vector.id


def test_rules_sharing_a_condition_are_broken_one_at_a_time(built):
    """RFC 5778 section 5.1.2 keeps six AVPs out of a Diameter-EAP-Answer
    with DIAMETER_MULTI_ROUND_AUTH: each negative holds the one it breaks
    and none of the other five, which the code keeps out too."""
    kept_out = {
        "Chargeable-User-Identity",
        "MIP-Mobile-Node-Address",
        "MIP6-Agent-Info",
        "MIP6-Feature-Vector",
        "QoS-Resources",
        "Service-Selection",
    }
    broken = {
        v.id.split("/")[-2]: v
        for v in _vectors(built, 7).vectors
        if "/DEA/negative/constraint-absent-if/" in v.id and v.id.endswith("/5.1.2")
    }
    assert set(broken) == kept_out
    for name, vector in broken.items():
        assert {node.name for node in vector.tree} & kept_out == {name}
        assert vector.expected == (
            vectors.Expected(rule="constraint-absent-if", severity="note"),
        )


def test_a_request_holding_an_empty_avp_is_built(built):
    """RFC 4072 section 4.1.4: a Diameter-EAP-Request's EAP-Key-Name holds
    no data, and its answer's is sent only after one. The valid pair's
    request holds it empty."""
    (pair,) = [
        v
        for v in _vectors(built, 5).vectors
        if v.id == "Diameter EAP/DEA/maximal/request/requires/EAP-Key-Name/4.1.4"
    ]
    assert pair.request is not None
    assert [n.data for n in pair.request.tree if n.name == "EAP-Key-Name"] == [""]
    assert any(n.name == "EAP-Key-Name" for n in pair.tree)


def test_a_message_names_its_own_application(s6a, built):
    """A valid message's Auth-Application-Id and Acct-Application-Id, at the
    top and within Vendor-Specific-Application-Id, hold its application's
    id, as ETSI TS 183 017 clause 7 holds Gq's commands to 16777222, so
    that no other print of a command reads 0 there as broken."""

    def named(tree: Sequence[vectors.Node]) -> list[str | None]:
        found = []
        for node in tree:
            if node.name in ("Auth-Application-Id", "Acct-Application-Id"):
                found.append(node.data)
            if node.name == "Vendor-Specific-Application-Id":
                found += named(node.children)
        return found

    for found, application in ((s6a, S6A), (_vectors(built, 16777222), 16777222)):
        held = [
            data
            for v in found.vectors
            if v.kind != "negative"
            for data in named(v.tree)
        ]
        assert held and set(held) == {f"{application:08x}"}


def test_a_value_rule_two_blocks_print_alike_is_broken_with_both(s6a):
    """TS 29.229 reads Integrity-Key as 16 octets wherever the AVP is read
    (clause 6.3.28), and TS 29.272 within its UTRAN-Vector (clause 7.3.58):
    no payload breaks one and keeps the other, so the AIA's negative breaks
    both, expecting a note of each. Confidentiality-Key's 16 octets TS 29.229
    reads in Cx's SIP-Auth-Data-Item alone (clause 6.3.27), Zh carrying a
    2G GBA Kc there, so the AIA's breaks TS 29.272's alone. Neither is
    skipped."""
    broken = {
        v.id.split("/")[-2]: v
        for v in s6a.vectors
        if "/AIA/negative/constraint-length/" in v.id
        and v.id.split("/")[-2] in ("Confidentiality-Key", "Integrity-Key")
    }
    assert set(broken) == {"Confidentiality-Key", "Integrity-Key"}
    note = vectors.Expected(rule="constraint-length", severity="note")
    assert broken["Integrity-Key"].expected == (note,) * 2
    assert broken["Confidentiality-Key"].expected == (note,)
    assert not [
        s
        for s in s6a.skipped
        if s.what.startswith(
            (
                "constraint-length/Confidentiality-Key/",
                "constraint-length/Integrity-Key/",
            )
        )
    ]


def test_an_undefined_bit_a_bits_only_rule_leaves_out_is_still_sent(built):
    """Each of Cx's UAR, LIA and RTR holds one flags AVP, whose table names
    bit 0 alone and whose clause has the undefined bits cleared (TS 29.229
    clauses 6.3.44, 6.3.59, 6.3.69): the negative setting bit 1 is built on
    it, expecting the bits rule's note beside the table's. The SAR's
    maximal message holds no SAR-Flags, which stands only beside two
    Server-Assignment-Types its default is neither of (clause 6.3.63)."""
    found = {
        v.id: v.expected for v in _vectors(built, 16777216).vectors if "/bits/" in v.id
    }
    expected = (
        vectors.Expected(rule="bits", severity="note"),
        vectors.Expected(rule="constraint-bits", severity="note"),
    )
    assert found == {
        f"16777216/{command}/negative/bits/{flags}/1": expected
        for command, flags in (
            ("UAR", "UAR-Flags"),
            ("LIA", "LIA-Flags"),
            ("RTR", "RTR-Flags"),
        )
    }


def test_two_rules_on_one_avp_are_each_broken_beside_the_other_kept(built):
    """Cx's SAA carrying SCSCF-Restoration-Info indicates IMSRestorationInd
    in its own Supported-Features and answers a SAR indicating it (TS 29.229
    clause 7.2), two `requires` rules of one block: placing the AVP to keep
    or break one would break the other, so each pair is built with the
    other's conditions made to hold, and each negative breaks its own
    alone."""
    cx = _vectors(built, 16777216)
    what = "constraint-requires/SCSCF-Restoration-Info/7.2"
    built_ids = [v.id for v in cx.vectors if v.id.startswith("16777216/SAA/")]
    assert built_ids.count(f"16777216/SAA/negative/{what}") == 2
    assert "16777216/SAA/maximal/request/requires/SCSCF-Restoration-Info/7.2" in (
        built_ids
    )
    assert not [s for s in cx.skipped if s.command == "16777216/SAA" and s.what == what]


@pytest.fixture(scope="module")
def sh(built):
    return _vectors(built, 16777217)


def test_a_negative_leaves_out_what_its_breaking_keeps_out(sh):
    """TS 29.328 has a UDA's User-Data a success's alone (clause 6.1.1.1):
    the UDA's negative giving Result-Code a code TS 29.329's clause 6.2
    refuses, and the one leaving out the Failed-AVP RFC 6733 holds to an
    error's answer, leave the User-Data out too, breaking their own rule
    alone."""
    found = {v.id: v for v in sh.vectors}
    for what in (
        "constraint-exclude/Result-Code/6.2",
        "constraint-present-if/Failed-AVP/7.1.5",
    ):
        vector = found[f"16777217/UDA/negative/{what}"]
        assert "User-Data" not in {node.name for node in vector.tree}


def test_a_condition_made_to_fail_takes_a_value_breaking_nothing_else(sh):
    """An SNR's Identity-Set stands beside an IMSPublicIdentity
    Data-Reference alone (TS 29.328 clause 6, table 6.1.3.1), and an
    External Identifier's Data-Reference is one table 7.6.1 gives it a key
    for (table 7.1.1): the negative keeps one of the maximal SNR's two
    Data-References, either meeting the condition, and gives it Charging
    information (16), which asks for no other AVP, so that it breaks the one
    rule."""
    vector = next(
        v
        for v in sh.vectors
        if v.id == "16777217/SNR/negative/constraint-absent-if/Identity-Set/6.1.3"
    )
    assert [
        int(node.data or "", 16)
        for node in vector.tree
        if node.name == "Data-Reference"
    ] == [16]
    assert vector.expected == (
        vectors.Expected(rule="constraint-absent-if", severity="note"),
    )


def test_a_values_rule_is_broken_by_a_value_keeping_the_others(sh):
    """An SNR's Data-Reference beside an MSISDN is one table 7.6.1 gives
    the MSISDN a key for (TS 29.328 table 7.1.1): of the values it refuses,
    RepositoryData would ask for a Service-Indication, so the negative takes
    IMSUserState (11), leaving out the Identity-Set the maximal SNR holds
    for IMSPublicIdentity, and breaks the one rule."""
    vector = next(
        v
        for v in sh.vectors
        if v.id == "16777217/SNR/negative/constraint-values/Data-Reference/7.1"
        and v.breaks is not None
        and "if User-Identity/MSISDN" in v.breaks.rule
    )
    names = [node.name for node in vector.tree]
    assert "Identity-Set" not in names
    assert [
        int(node.data or "", 16)
        for node in vector.tree
        if node.name == "Data-Reference"
    ] == [11]
    assert vector.expected == (
        vectors.Expected(rule="constraint-values", severity="note"),
    )


def test_a_condition_made_to_fail_places_what_a_present_if_asks_for(sh):
    """A UDR's Serving-Node-Indication stands beside a Current-Location
    of DoNotNeedInitiateActiveLocationRetrieval alone (TS 29.328 table
    7.6.1, Note 6), and a LocationInformation Data-Reference asks for a
    Current-Location (table 6.1.1.1): the negative places it, with
    InitiateActiveLocationRetrieval (1), rather than leave it out."""
    vector = next(
        v
        for v in sh.vectors
        if v.id
        == "16777217/UDR/negative/constraint-requires/Serving-Node-Indication/7.6"
    )
    assert [
        int(node.data or "", 16)
        for node in vector.tree
        if node.name == "Current-Location"
    ] == [1]
    assert vector.expected == (
        vectors.Expected(rule="constraint-requires", severity="note"),
    )


def test_a_value_a_values_rule_gives_keeps_the_avps_other_rules(sh):
    """A PUR's Data-Reference is one an External Identifier's key admits
    (TS 29.328 table 7.1.1) and one table 7.6.1 lets Sh-Update update: the
    maximal PUR, whose User-Identity holds an External Identifier, asks for
    SMSRegistrationInfo (24), the first of the values rule's both allow."""
    maximal = next(v for v in sh.vectors if v.id == "16777217/PUR/maximal")
    assert {
        int(node.data or "", 16)
        for node in maximal.tree
        if node.name == "Data-Reference"
    } == {24}


@pytest.fixture(scope="module")
def cx(built):
    return _vectors(built, 16777216)


def test_a_request_pair_settles_what_its_conditions_keep_out_or_ask_for(cx):
    """TS 29.228 has a UAA answering DE_REGISTRATION with DIAMETER_SUCCESS
    return the S-CSCF name and no capabilities (clause 6.1.1.1), and an
    SAA answering a deregistration carry no User-Data (clause 6, table
    6.1.2.2): the pairs keeping and breaking each place the Server-Name the
    maximal answer leaves out, and leave out the Server-Capabilities, and
    the Charging-Information requiring the User-Data, each negative
    breaking its own rule alone."""
    found = {v.id: v for v in cx.vectors}
    for command, what in (
        ("UAA", "present-if/Server-Name/6.1.1.1"),
        ("UAA", "absent-if/Server-Capabilities/6.1.1.1"),
        ("SAA", "absent-if/User-Data/6.1.2.1"),
    ):
        valid = found[f"16777216/{command}/maximal/request/{what}"]
        assert valid.expected == ()
    negative = found["16777216/UAA/negative/constraint-present-if/Server-Name/6.1.1.1"]
    assert negative.expected == (
        vectors.Expected(rule="constraint-present-if", severity="note"),
    )
    names = {node.name for node in negative.tree}
    assert "Server-Name" not in names
    assert "Server-Capabilities" not in names


def test_an_absent_if_on_its_own_bit_keeps_the_instance_made(cx):
    """The LIA's LIA-Flags sets PSI Direct Routing Indication only in a
    success answering a request with no Originating-Request (TS 29.228
    clause 6.1.4.1): the negative carries the LIA-Flags the conditions set
    the bit of, not a fresh one with no bit, and so breaks the rule."""
    found = {v.id: v for v in cx.vectors}
    negative = found["16777216/LIA/negative/constraint-absent-if/LIA-Flags/6.1.4.1"]
    flags = [node for node in negative.tree if node.name == "LIA-Flags"]
    assert flags
    assert int(flags[0].data or "0", 16) & 1


def test_a_negative_mends_the_other_rules_its_breaking_breaks(cx):
    """Breaking a rule may break another whose conditions it does not
    share: the LIA's Server-Name present with LIA-Flags' PSI Direct Routing
    bit (TS 29.228 clause 6.1.4.1), where the bit wants a success, and each
    answer's Supported-Features beside DIAMETER_ERROR_FEATURE_UNSUPPORTED
    (TS 29.229 clause 7.2.1), each built where it was skipped, with the
    other rule kept."""
    built_ids = {v.id for v in cx.vectors}
    assert "16777216/LIA/negative/constraint-present-if/Server-Name/6.1.4.1" in (
        built_ids
    )
    for command in ("UAA", "SAA", "LIA", "MAA", "RTA", "PPA"):
        assert (
            f"16777216/{command}/negative/constraint-present-if/Supported-Features/7.2.1"
            in built_ids
        )


@pytest.mark.parametrize("lua", LUAS or [None])
def test_a_result_code_of_a_document_its_application_is_built_on_is_named(
    built, lua, tmp_path
):
    """S6b's DEA carries MIP6-Agent-Info with DIAMETER_SUCCESS_RELOCATE_HA
    (TS 29.273 clause 9.1.2.1.3), RFC 5778's 2009, which TS 29.273, built on
    RFC 5778 (`; Bases:`), names through it: the negative is built, and the
    plugin of S6b alone draws from it the rule it breaks and no warning of
    an unnamed code."""
    books, model = built
    part = dictionary.build(
        model, application_ids=(16777272,), corpus_version=books.version
    )
    s6b = vectors.build(part, vectors.pages_of(books))
    assert not [s for s in s6b.skipped if s.reason == vectors._UNNAMED_CODE]
    negative = next(
        v
        for v in s6b.vectors
        if v.id
        == "16777272/DEA/negative/constraint-present-if/MIP6-Agent-Info/9.1.2.1.3"
    )
    assert negative.expected == (
        vectors.Expected(rule="constraint-present-if", severity="note"),
    )
    if lua is None:
        return
    rules = tmp_path / "r.lua"
    rules.write_text(
        generator.rules_chunk(
            dictionary.build(model),
            model,
            generator.Places(books),
            application_ids=part.application_ids,
        ).text,
        "utf-8",
    )
    lines = tmp_path / "lines.txt"
    lines.write_text(f"{negative.document}\t{negative.octets}\t\n")
    runner = tmp_path / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(rules), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    _, *found = done.stdout.splitlines()[0].split("\t")
    assert "note constraint-present-if" in found
    assert not [each for each in found if each.split(" ")[-1] == "result-code"]


def test_a_member_only_the_wildcard_admits_is_broken_within_its_grouped_avp(s6a):
    """RFC 8582's OC-Maximum-Rate excludes an OC-Reduction-Percentage within
    an OC-OLR (section 6.5), which RFC 7683's body, the one S6a re-uses,
    admits only through its `* [ AVP ]`: a negative of S6a's answers holds
    both in its OC-OLR, breaking that rule alone."""
    negative = next(
        v
        for v in s6a.vectors
        if v.id.endswith("/negative/constraint-excludes/OC-Maximum-Rate/6.5")
    )
    assert negative.expected == (
        vectors.Expected(rule="constraint-excludes", severity="note"),
    )
    olr = next(node for node in negative.tree if node.name == "OC-OLR")
    names = {child.name for child in olr.children or ()}
    assert {"OC-Maximum-Rate", "OC-Reduction-Percentage"} <= names


def test_a_count_broken_leaves_out_what_the_avp_counted_excludes(s6a):
    """RFC 8582's OC-Maximum-Rate occurs once at most in an OC-OLR (section
    7.2) and excludes an OC-Reduction-Percentage (section 6.5), which a
    maximal OC-OLR holds without it: the negative of S6a's answers holds two
    OC-Maximum-Rate and no OC-Reduction-Percentage, breaking the count
    alone."""
    negative = next(
        v
        for v in s6a.vectors
        if v.id.endswith("/negative/constraint-occurs/OC-Maximum-Rate/7.2")
    )
    assert negative.expected == (
        vectors.Expected(rule="constraint-occurs", severity="note"),
    )
    olr = next(node for node in negative.tree if node.name == "OC-OLR")
    names = [child.name for child in olr.children or ()]
    assert names.count("OC-Maximum-Rate") == 2
    assert "OC-Reduction-Percentage" not in names


def test_an_occurs_rule_naming_two_values_of_its_avp_is_broken_by_two_instances(
    built,
):
    """TS 29.209 has no two of a RAR's loss, recovery and release of a bearer
    combined (clause 6.3.3), read as one Specific-Action at most where two
    of them stand: the negative holds a Specific-Action for each of a pair's
    conditions, INDICATION_OF_LOSS_OF_BEARER (2) and
    INDICATION_OF_RECOVERY_OF_BEARER (3), and expects the one note."""
    gq = _vectors(built, 16777222)
    vector = next(
        v
        for v in gq.vectors
        if v.id.endswith("/RAR/negative/constraint-occurs/Specific-Action/6.3.3")
    )
    assert [
        int(node.data or "", 16)
        for node in vector.tree
        if node.name == "Specific-Action"
    ] == [2, 3]
    assert vector.expected == (
        vectors.Expected(rule="constraint-occurs", severity="note"),
    )


def test_a_member_a_body_prints_twice_holds_the_two_prints_occurrences(built):
    """OMA-DDS-Charging_Data's CCR prints [ AoC-Request-Type ] twice
    (clause 8.2.1), so its maximal CCR, holding two, keeps the body: the
    CCA's rules reading it, its CC-Request-Type the CCR's (clause 8.2.2),
    get a valid pair."""
    oma = _vectors(built, 4)
    found = {v.id: v for v in oma.vectors}
    pair = found["CH-2/CCA/maximal/request/equals/CC-Request-Type/8.2.2"]
    assert pair.request is not None
    assert [node.name for node in pair.request.tree].count("AoC-Request-Type") == 2


def test_a_character_length_is_broken_by_octets_no_utf8_text_holds(built):
    """RFC 5580's Operator-Name is RADIUS Text of two characters at least
    (section 4.1), beside its element's 2 to 253 octets: no shorter text
    breaks the one and keeps the other, so TS 29.234's ACR, printing no
    application id, is sent one of non-UTF-8 octets."""
    books, model = built
    whole = dictionary.build(model, corpus_version=books.version)
    part = whole.model_copy(
        update={
            "applications": [
                each for each in whole.applications if each.application_id is None
            ]
        }
    )
    found = {v.id: v for v in vectors.build(part, vectors.pages_of(books)).vectors}
    broken = found["TS29.234/ACR/negative/constraint-length/Operator-Name/4.1"]
    (name,) = [node for node in broken.tree if node.name == "Operator-Name"]
    assert name.data is not None
    with pytest.raises(UnicodeDecodeError):
        bytes.fromhex(name.data).decode("utf-8")


def test_an_answer_to_a_request_lacking_what_its_rules_ask_for_is_paired(built):
    """ES 283 034's UDA answering a UDR holding neither User-Name nor
    Globally-Unique-Address carries a Result-Code and no Experimental-Result
    (clause 5.2.2.3), and its PNA answering a push holding no
    Logical-Access-ID likewise (clause 5.2.1.3): the pairs are sent with a
    request breaking its own rule on the AVP the answer's rule wants absent
    from it, which is the request's to report, and the answer's negative
    holds an Experimental-Result."""
    e4 = {v.id: v for v in _vectors(built, 16777231).vectors}
    for command, clause, lacking in (
        ("UDA", "5.2.2.3", {"User-Name", "Globally-Unique-Address"}),
        ("PNA", "5.2.1.3", {"Logical-Access-ID"}),
    ):
        what = f"absent-if/Experimental-Result/{clause}"
        valid = e4[f"16777231/{command}/maximal/request/{what}"]
        negative = e4[f"16777231/{command}/negative/constraint-{what}"]
        for vector in (valid, negative):
            assert vector.request is not None
            assert not lacking & {node.name for node in vector.request.tree}
        assert "Experimental-Result" not in {node.name for node in valid.tree}
        assert "Experimental-Result" in {node.name for node in negative.tree}
        assert [e.rule for e in negative.expected] == ["constraint-absent-if"]
