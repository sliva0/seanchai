"""What the Wireshark plugin's rules of one application hold, and what they
hold an application's messages to: a build limited to an application
(`--application`) carries the rules the whole build has for its messages, and
a document's rules hold in its own applications' messages alone, also on an
AVP another's command admits only through its `* [ AVP ]`."""

import shutil
import subprocess
from pathlib import Path

import plugin_rules
import pytest
from click.testing import CliRunner
from seanchai_corpus import CORPUS_DIR

from seanchai import constraints, wireshark
from seanchai.cli import main
from seanchai.corpus import Corpus
from seanchai.dad import parser
from seanchai.dad.ast import DataType
from seanchai.linter import lint

# What the rules RULES hold of the messages of each application listed, one
# line a fact: each candidate command with its rules, the answer-message it
# takes, every reading its bodies, and the AVPs its rules admit, reach, with
# their rules but those of another application, and the bits and values named
# of each. Citations are written as document, clause and page, elements in
# full: their numbers are each build's own.
_FACTS = r"""
local rules = dofile(arg[1])
local function cite(n)
  local c = rules.cites[n]
  return rules.docs[c[1]][1] .. ":" .. tostring(c[2]) .. ":" .. tostring(c[3])
end
local function text(v)
  if type(v) ~= "table" then
    return (tostring(v):gsub("[^%g ]", function(c)
      return string.format("\\%d", c:byte()) end))
  end
  local keys, out = {}, {}
  for key in pairs(v) do keys[#keys + 1] = key end
  table.sort(keys, function(a, b)
    if type(a) == type(b) then return a < b end
    return type(a) == "number"
  end)
  for _, key in ipairs(keys) do
    local value = v[key]
    if key == "at" or (key == "flags_at" and type(value) == "number") then
      value = cite(value)
    elseif key == "flags_at" then
      value = (value.M and "M" .. cite(value.M) or "")
        .. (value.P and "P" .. cite(value.P) or "")
        .. (value.V and "V" .. cite(value.V) or "")
    elseif key == "e" and v.k == "element" then
      value = text(rules.elements[value])
    else
      value = text(value)
    end
    out[#out + 1] = tostring(key) .. "=" .. value
  end
  return "{" .. table.concat(out, ",") .. "}"
end
for application in io.lines(arg[2]) do
  local out, seen = {}, {}
  local walk
  local function here(list)
    local kept = {}
    for _, each in ipairs(list or {}) do
      if each.app == nil or tostring(each.app) == application then
        kept[#kept + 1] = each
      end
    end
    return kept
  end
  -- The readings the rules of `list` admit, and the operands they name.
  local function admitted(value)
    if type(value) ~= "table" then return end
    if type(value.a) == "string" then walk(value.a) end
    if type(value.ar) == "string" then walk(value.ar) end
    for _, key in ipairs({ "avp", "l", "i" }) do
      if type(value[key]) == "string" and not rules.avps[value[key]] then
        out[#out + 1] = "unknown operand " .. value[key]
      end
    end
    for _, each in pairs(value) do admitted(each) end
  end
  walk = function(id)
    if seen[id] then return end
    seen[id] = true
    local avp = rules.avps[id]
    if not avp then
      out[#out + 1] = "missing " .. id
      return
    end
    local plain = {}
    for key, value in pairs(avp) do
      if key ~= "cons" and key ~= "member_cons" then plain[key] = value end
    end
    out[#out + 1] = "avp " .. id .. " " .. text(plain)
    local own = here(avp.cons)
    if #own > 0 then out[#out + 1] = "rules " .. id .. " " .. text(own) end
    admitted(own)
    for name, list in pairs(avp.member_cons or {}) do
      local kept = here(list)
      if #kept > 0 then
        out[#out + 1] = "within " .. id .. " " .. name .. " " .. text(kept)
      end
      admitted(kept)
    end
    local identity = id:match("^[^@]+")
    for _, key in ipairs({ "bits", "values" }) do
      if rules[key][identity] then
        local at = rules[key .. "_at"][identity]
        out[#out + 1] = key .. " " .. identity .. " " .. text(rules[key][identity])
          .. " " .. (at and cite(at) or "-")
      end
    end
    for _, member in ipairs(avp.members or {}) do
      if member.id then walk(member.id) end
    end
  end
  for key, candidates in pairs(rules.commands) do
    if key:match("^([^:]*):") == application then
      for index, each in ipairs(candidates) do
        out[#out + 1] = "command " .. key .. " " .. index .. " " .. text(each)
        local bodies = { each, rules.answers[each.answer or ""] }
        out[#out + 1] = "answer " .. text(bodies[2] or {})
        for _, body in ipairs(bodies) do
          admitted(body.cons)
          admitted(body.wcons)
          for _, member in ipairs(body.members) do
            if member.id then walk(member.id) end
          end
        end
      end
    end
  end
  for key, list in pairs(rules.requests) do
    if key:match("^([^:]*):") == application then
      out[#out + 1] = "requests " .. key .. " " .. text(list)
    end
  end
  -- Those a rule holds on wherever a `* [ AVP ]` of the application's admits
  -- them: its own documents', and those of no application.
  local ids = {}
  for id, avp in pairs(rules.avps) do
    local applies = not avp.apps or avp.apps[tonumber(application)]
    local any = applies and avp.cons and #avp.cons > 0
    for _, list in pairs(avp.member_cons or {}) do
      for _, each in ipairs(list) do
        any = any or tostring(each.app) == application or (applies and not each.app)
      end
    end
    if any then ids[#ids + 1] = id end
  end
  for _, id in ipairs(ids) do walk(id) end
  table.sort(out)
  io.write("= ", application, "\n", table.concat(out, "\n"), "\n")
end
"""


def _facts(tmp_path: Path, rules: Path, applications: list[int]) -> dict[int, set[str]]:
    script = tmp_path / "facts.lua"
    script.write_text(_FACTS, "utf-8")
    listed = tmp_path / "applications.txt"
    listed.write_text("".join(f"{each}\n" for each in applications))
    done = subprocess.run(
        [plugin_rules.LUAS[-1], str(script), str(rules), str(listed)],
        check=True,
        capture_output=True,
        text=True,
    )
    found: dict[int, set[str]] = {}
    held: set[str] = set()
    for line in done.stdout.splitlines():
        if line.startswith("= "):
            held = found.setdefault(int(line[2:]), set())
        else:
            held.add(line)
    return found


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
def test_an_applications_rules_are_those_the_whole_build_holds_for_it(tmp_path):
    # Over the corpus: every application, its own build against the whole.
    books = Corpus.installed()
    whole = tmp_path / "whole.lua"
    whole.write_text(
        wireshark.generate(books, rules_only=True).text, "utf-8", newline="\n"
    )
    applications = sorted(
        {
            int(key)
            for line in whole.read_text("utf-8").splitlines()
            if line.startswith('commands["')
            and (key := line[10:].partition(":")[0]).isdigit()
        }
    )
    assert len(applications) > 60
    expected = _facts(tmp_path, whole, applications)
    for application in applications:
        one = tmp_path / "one.lua"
        one.write_text(
            wireshark.generate(
                books, application_ids=[application], rules_only=True
            ).text,
            "utf-8",
            newline="\n",
        )
        (held,) = _facts(tmp_path, one, [application]).values()
        assert held == expected[application], (
            application,
            [each[:300] for each in sorted(held ^ expected[application])][:6],
        )


def _block(avp: str, line: str, scope: str = "", section: str = "6.2") -> str:
    return (
        f"\n\n; Type: Interpreted Constraints\n; AVP: {avp}\n{scope}"
        f"; Section: {section}\n; Versions: 19.0.0\n> Read.\n    {line}\n"
    )


def _command(name: str, section: str, code: int, application: int, *lines: str) -> str:
    abbreviation = "".join(part[0] for part in name.split("-"))
    flags = "REQ, PXY" if name.endswith("Request") else "PXY"
    lists = "".join(f"        {line}\n" for line in lines)
    return f"""

; Type: Message
; Name: {name}, {abbreviation}
; Section: {section}
<{name}> ::= < Diameter Header: {code}, {flags}, {application} >
        < Session-Id >
        {{ Auth-Session-State }}
        {{ Origin-Host }}
        {{ Origin-Realm }}
        {{ Destination-Realm }}
{lists}        *[ AVP ]
"""


_HERE, _THERE, _OTHER = 16777990, 16777991, 16777992

# Two applications of TS 29.990, 16777990's command listing the AVPs its tables
# rule on and 16777992's listing none; and one of TS 29.991, 16777991, whose
# command admits them through its `* [ AVP ]` alone, with no reading of its
# own.
_HOME = (
    plugin_rules.HEAD
    + _command("Home-Own-Request", "6.1.1", 9, _HERE, "[ Ow-G ]", "[ Ow-A ]")
    + _command("Home-Second-Request", "6.1.2", 10, _OTHER)
    + """

; Type: Grouped AVP
; Name: Ow-G
; Section: 6.2.1
Ow-G ::= < AVP header: 1 10415 >
        [ Ow-A ]
        [ Ow-B ]


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May   M.not
Ow-G              1      6.2.1     Grouped       M,V    -     -
Ow-A              2      6.2.2     Unsigned32    M,V    -     P
Ow-B              3      6.2.3     Unsigned32    V      -     M
"""
)
# The same, its tables leaving the M bit to the sender.
_FREE = _HOME.replace("M,V    -     -", "V      M     -").replace(
    "M,V    -     P", "V      M     P"
)
_AWAY = plugin_rules.HEAD.replace("29.990", "29.991") + _command(
    "Away-Own-Request", "6.1.1", 11, _THERE
)


def _away_rules(tmp_path: Path, home: str, away: str, *options: str) -> Path:
    corpus = tmp_path / "corpus"
    corpus.mkdir(exist_ok=True)
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(home, "utf-8")
    (corpus / "29991-j00.dad").write_text(away, "utf-8")
    out = tmp_path / f"rules{len(options)}.lua"
    done = CliRunner().invoke(
        main,
        [
            *("wireshark-plugin", "--corpus", str(corpus), "--rules-only"),
            *("-o", str(out), *options),
        ],
    )
    assert done.exit_code == 0, (done.output, repr(done.exception))
    return out


def _request(code: int, application: int, *avps: bytes) -> bytes:
    return plugin_rules.message(
        code,
        plugin_rules.R | plugin_rules.P,
        application,
        *plugin_rules.base(),
        *avps,
    )


def _u32(code: int, value: int, flags: int = 0) -> bytes:
    return plugin_rules.avp(code, plugin_rules.u32(value), flags=flags)


_M = plugin_rules.M


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_an_applications_flag_rules_hold_in_its_messages_alone(lua, tmp_path):
    # RFC 6733 sections 2.3 and 4.1: an AVP another's command admits through
    # its `* [ AVP ]` is an optional one, its M bit as the sending
    # application sets it; a P bit is RFC 6733's to warn of.
    rules = _away_rules(tmp_path, _HOME, _AWAY)
    a, b = _u32(2, 1), _u32(3, 1, _M)
    group = plugin_rules.avp(1, a + b, flags=0)
    # Listed at home at any depth; admitted through a `* [ AVP ]` away, or by
    # the document's other application.
    cases = [
        _request(code, application, *avps)
        for code, application in ((9, _HERE), (11, _THERE), (10, _OTHER))
        for avps in ((a,), (group,), (_u32(2, 1, _M | 0x20),))
    ]
    said = [
        sorted((rule, path) for _, rule, path, _ in found.findings)
        for found in plugin_rules.judge(lua, rules, tmp_path, cases)
    ]
    inside = [
        ("flag-must", "Ow-G"),
        ("flag-must", "Ow-G > Ow-A"),
        ("flag-must-not", "Ow-G > Ow-B"),
    ]
    assert said[:3] == [
        [("flag-must", "Ow-A")],
        inside,
        [("flag-must-not", "Ow-A")],
    ]
    assert said[3:] == [[], [], [("flag-p", "Ow-A")]] * 2


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    ("avp", "line", "within", "held"),
    [
        # Each kind, with no scope and within a grouped AVP.
        ("Ow-A", "absent", "", b"A"),
        ("Ow-A", "range 2..3", "", b"A"),
        ("Ow-A", "exclude 1", "", b"A"),
        ("Ow-A", "values 2, 3", "", b"A"),
        ("Ow-A", "length 5 octets", "", b"A"),
        ("Ow-A", "bits clear 0", "", b"A"),
        ("Ow-A", "flag M set", "", b"A"),
        ("Ow-G", "members at-least-one Ow-B", "", b"GA"),
        ("Ow-G", "members total 2..3", "", b"GA"),
        ("Ow-G", "requires Ow-G/Ow-B", "", b"GA"),
        ("Ow-G", "excludes @message/Session-Id", "", b"GA"),
        ("Ow-A", "absent", "Ow-G", b"GA"),
        ("Ow-B", "present", "Ow-G", b"GA"),
        ("Ow-B", "present-if Ow-A", "Ow-G", b"GA"),
        ("Ow-A", "absent-if not Ow-B", "Ow-G", b"GA"),
        ("Ow-A", "requires Ow-B", "Ow-G", b"GA"),
        ("Ow-A", "excludes Ow-A", "Ow-G", b"GA"),
        ("Ow-A", "values 2, 3 if Ow-A", "Ow-G", b"GA"),
        ("Ow-A", "range 2..3 if Ow-A", "Ow-G", b"GA"),
        ("Ow-A", "differs count(Ow-A)", "Ow-G", b"GA"),
        ("Ow-A", "occurs 2", "Ow-G", b"GA"),
        ("Ow-A", "flag M set", "Ow-G", b"GA"),
        ("Ow-A", "unique", "Ow-G", b"GAGA"),
    ],
)
def test_an_applications_interpreted_rules_hold_in_its_messages_alone(
    lua, tmp_path, avp, line, within, held
):
    scope = f"; Within: {within}\n" if within else ""
    home = _FREE.replace("[ Ow-G ]", "*[ Ow-G ]") + _block(avp, line, scope)
    rules = _away_rules(tmp_path, home, _AWAY)
    avps = {
        b"A": [_u32(2, 1)],
        b"GA": [plugin_rules.avp(1, _u32(2, 1), flags=0)],
        b"GAGA": [plugin_rules.avp(1, _u32(2, 1), flags=0)] * 2,
    }[held]
    cases = [
        _request(code, application, *avps)
        for code, application in ((9, _HERE), (11, _THERE), (10, _OTHER))
    ]
    here, there, other = plugin_rules.judge(lua, rules, tmp_path, cases)
    kind = "-".join(line.split()[: 2 if line.startswith("members total") else 1])
    assert [rule for rule, *_ in here.notes()] == [f"constraint-{kind}"], here.findings
    assert there.findings == []
    assert other.findings == []
    if within:
        # Read for the other application: there, and not at home.
        told = home.replace(scope, f"{scope}; Application-ID: {_OTHER}\n")
        rules = _away_rules(tmp_path, told, _AWAY)
        here, there, other = plugin_rules.judge(lua, rules, tmp_path, cases)
        assert (here.notes(), there.notes()) == ([], [])
        assert [rule for rule, *_ in other.notes()] == [f"constraint-{kind}"]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_an_admitted_avp_is_held_to_its_applications_own_reading(lua, tmp_path):
    # TS 29.991 re-uses Ow-A for another command of its application, its M
    # bit clear: that is what its first command's is held to as well.
    away = (
        _AWAY
        + _command("Away-Second-Request", "6.1.2", 12, _THERE, "[ Ow-A ]")
        + """

; Type: Reused AVPs
; Section: 6.3
; Columns: Name   From       M-bit
Ow-A              TS29.990   MUST-NOT
"""
    )
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, _HOME, away, *options)
        clear, as_set = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [_request(11, _THERE, _u32(2, 1)), _request(11, _THERE, _u32(2, 1, _M))],
        )
        assert clear.findings == []
        assert [(rule, path) for _, rule, path, _ in as_set.findings] == [
            ("flag-must-not", "Ow-A")
        ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_an_avp_of_no_application_is_optional_where_a_wildcard_admits_it(lua, tmp_path):
    # TS 29.990 printing no command, as RFC 7683 and RFC 5580: what its table
    # and prose forbid holds in every message, but an M bit its table sets is
    # not asked of an AVP a `* [ AVP ]` admits (RFC 6733 section 2.3). RFC
    # 6733's own AVPs are every application's.
    start = _HOME.index("\n\n; Type: Message")
    home = _HOME[:start] + _HOME[_HOME.index("\n\n; Type: Grouped AVP") :]
    home += _block("Ow-A", "range 2..3") + _block("Ow-B", "flag M set")
    rules = _away_rules(tmp_path, home, _AWAY)
    user = plugin_rules.avp(1, b"someone", vendor=None, flags=0)
    (found,) = plugin_rules.judge(
        lua,
        rules,
        tmp_path,
        [_request(11, _THERE, _u32(2, 1), _u32(3, 1), _u32(3, 1, _M), user)],
    )
    assert [(rule, path) for _, rule, path, _ in found.findings] == [
        ("constraint-range", "Ow-A"),
        ("flag-must-not", "Ow-B[2]"),
        ("flag-must", "User-Name"),
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_an_applications_own_build_reads_what_a_message_path_starts_at(lua, tmp_path):
    # Ow-B, which the command admits through its `* [ AVP ]` alone, read from
    # within Ow-G: the application's own build knows it as the whole does.
    home = _HOME.replace("        [ Ow-B ]\n", "")
    home = home.replace("V      -     M", "V      M     -")
    for line, broken, kept, said in (
        ("requires @message/Ow-B", (), (_u32(3, 1),), "not allowed without {}"),
        ("excludes @message/Ow-B = 1", (_u32(3, 1),), (_u32(3, 2),), None),
        ("at-least @message/Ow-B", (_u32(3, 2),), (_u32(3, 1),), None),
        ("excludes count(@message/Ow-B) = 1", (_u32(3, 1),), (), None),
    ):
        document = home + _block("Ow-A", line, "; Within: Ow-G\n")
        found = [
            each.rule
            for each in lint(parser.parse(document))
            if each.rule.startswith("constraint")
        ]
        assert found == [], line
        group = plugin_rules.avp(1, _u32(2, 1, _M))
        judged = [
            plugin_rules.judge(
                lua,
                _away_rules(tmp_path, document, _AWAY, *options),
                tmp_path,
                [_request(9, _HERE, group, *avps) for avps in (broken, kept)],
            )
            for options in ((), ("--application", str(_HERE)))
        ]
        for breach, clean in judged:
            assert [(r, p) for r, p, _ in breach.notes()] == [
                (f"constraint-{line.split()[0]}", "Ow-G > Ow-A")
            ], line
            if said is not None:
                assert breach.notes()[0][2] == said.format("@message/Ow-B")
            assert clean.findings == [], line
        # Python, of the same AVPs.
        rule = plugin_rules.rule(document, "Ow-A")
        one = constraints.Avp("Ow-A", DataType.UNSIGNED32, plugin_rules.u32(1))
        for avps, holds in ((broken, False), (kept, True)):
            top = tuple(
                constraints.Avp("Ow-B", DataType.UNSIGNED32, each[-4:]) for each in avps
            )
            message = constraints.Message(0x80, 9, _HERE, top)
            python = constraints.holds(rule, "Ow-A", [one], message=message)
            assert python.holds is holds, (line, python)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_result_code_is_the_one_its_rules_document_names(lua, tmp_path):
    # TS 29.338 and TS 29.173 number DIAMETER_ERROR_ABSENT_USER apart, as here
    # TS 29.990, first in the output, and TS 29.991: each rule means its own.
    codes = """

; Type: Value Table
; AVP: Experimental-Result-Code
; Kind: result-codes
; Section: 6.4
Ow_ABSENT = {} ; 6.4.1
"""
    home = _HOME + codes.format(4201)
    answer = _command("Away-Own-Answer", "6.1.2", 11, _THERE)
    away = (
        _AWAY
        + answer.replace("        { Destination-Realm }\n", "")
        + codes.format(5550)
        + _block(
            "Origin-State-Id",
            "absent-if Experimental-Result/Experimental-Result-Code = Ow_ABSENT",
            "; Command: Away-Own-Answer\n",
        )
    )
    experimental = [
        plugin_rules.avp(
            297,
            plugin_rules.avp(266, plugin_rules.u32(10415), vendor=None)
            + plugin_rules.avp(298, plugin_rules.u32(code), vendor=None),
            vendor=None,
        )
        for code in (4201, 5550)
    ]
    state = plugin_rules.avp(278, plugin_rules.u32(1), vendor=None)
    head = plugin_rules.base(realm=False)[:-1]
    cases = [
        plugin_rules.message(11, plugin_rules.P, _THERE, *head, each, state)
        for each in experimental
    ]
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, home, away, *options)
        other, own = plugin_rules.judge(lua, rules, tmp_path, cases)
        assert other.notes() == []
        assert [rule for rule, *_ in own.notes()] == ["constraint-absent-if"]


@pytest.fixture(scope="module")
def whole_rules(tmp_path_factory) -> Path:
    """The plugin's rules of the whole corpus."""
    out = tmp_path_factory.mktemp("whole") / "rules.lua"
    out.write_text(
        wireshark.generate(Corpus.installed(), rules_only=True).text, "utf-8"
    )
    return out


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_corpus_reads_an_interfaces_rules_for_it_alone(lua, tmp_path, whole_rules):
    # TS 29.173 clause 5.2.1.2: the LCS-Capabilities-Sets of an MME "shall be
    # absent over SLh", not in a Tsp SIA, a T4 DTR or an S6c SRA, whose own
    # Serving-Node's `* [ AVP ]` admits it, its M bit clear (RFC 6733 section
    # 2.3). TS 29.336 clause 8.4.36: "the AVP format for the S6t interface",
    # not TS 29.283's User-Identifier (clause 7.3.8).
    def serving(code: int, flags: int) -> bytes:
        members = plugin_rules.avp(2402, b"mme.example.com") + _u32(2404, 16, flags)
        return plugin_rules.avp(code, members)

    lcs = [
        plugin_rules.message(
            code,
            plugin_rules.P | (plugin_rules.R if request else 0),
            application,
            *plugin_rules.base(realm=request),
            serving(2401, _M if application == 16777291 else 0),
            serving(2406, _M if application == 16777291 else 0),
        )
        for code, application, request in (
            (8388622, 16777291, False),
            (8388641, 16777310, False),
            (8388643, 16777311, True),
            (8388647, 16777312, False),
        )
    ]
    identifier = _u32(3168, 0) + plugin_rules.avp(4500, b"mcptt@example.com")
    identifiers = [
        _request(code, application, plugin_rules.avp(3102, identifier))
        for code, application in ((8388728, 16777351), (8388718, 16777345))
    ]
    judged = plugin_rules.judge(lua, whole_rules, tmp_path, lcs + identifiers)
    assert [each.document for each in judged] == [
        "TS29.173",
        "TS29.336",
        "TS29.337",
        "TS29.338",
        "TS29.283",
        "TS29.336",
    ]
    said = [
        [(rule, path) for _, rule, path, _ in each.findings if path.endswith(names)]
        for each in judged
        for names in [(" > LCS-Capabilities-Sets", " > Type-Of-External-Identifier")]
    ]
    assert said == [
        [
            ("constraint-absent-if", "Serving-Node > LCS-Capabilities-Sets"),
            ("constraint-absent-if", "Additional-Serving-Node > LCS-Capabilities-Sets"),
        ],
        [],
        [],
        [],
        [],
        [("constraint-requires", "User-Identifier > Type-Of-External-Identifier")],
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_redirect_max_cache_time_is_asked_where_the_e_bit_is_set(
    lua, tmp_path, whole_rules
):
    # RFC 6733 section 6.14: "in answer messages whose 'E' bit is set".
    cases = [
        plugin_rules.message(
            328,
            flags,
            10,
            plugin_rules.avp(264, b"server.example.com", vendor=None),
            plugin_rules.avp(296, b"example.com", vendor=None),
            plugin_rules.avp(268, plugin_rules.u32(3006), vendor=None),
            plugin_rules.avp(292, b"aaa://proxy.example.com", vendor=None),
            plugin_rules.avp(261, plugin_rules.u32(1), vendor=None),
        )
        for flags in (0, plugin_rules.E)
    ]
    clear, as_set = plugin_rules.judge(lua, whole_rules, tmp_path, cases)
    missing = "missing Redirect-Max-Cache-Time"
    assert not [each for each in clear.notes() if each[2].startswith(missing)]
    assert "e-bit-missing" in {rule for _, rule, *_ in clear.findings}
    assert [each[0] for each in as_set.notes() if each[2].startswith(missing)] == [
        "constraint-present-if"
    ]
