"""The plugin's core reading the compiled rule set (`seanchai.wireshark.
_engine`, APPLICABILITY-2), over the installed corpus: the chunk every Lua
loads, what the core leaves unchecked and why, and its fields in the plugin.
The verdicts themselves are the conformance cases' and the metamorphic
properties'."""

import struct
import subprocess
from pathlib import Path

import plugin_rules
import pytest

from seanchai import ruleset, wireshark
from seanchai.wireshark import _engine

CORE = Path(wireshark.__file__).parent / "core.lua"

pytestmark = pytest.mark.skipif(
    not plugin_rules.LUAS, reason="no Lua interpreter on PATH"
)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    engine = _engine.Engine()
    work = tmp_path_factory.mktemp("engine")
    rules = work / "rules.lua"
    rules.write_text(engine.text(), "utf-8")
    return engine, rules, work


def _avp(code: int, data: bytes, flags: int = 0x40, vendor: int | None = None) -> bytes:
    if vendor is not None:
        header = struct.pack("!IB", code, flags | 0x80) + (12 + len(data)).to_bytes(
            3, "big"
        )
        header += struct.pack("!I", vendor)
    else:
        header = struct.pack("!IB", code, flags) + (8 + len(data)).to_bytes(3, "big")
    body = header + data
    return body + b"\0" * (-len(body) % 4)


def _message(code: int, flags: int, application: int, *avps: bytes) -> bytes:
    body = b"".join(avps)
    return (
        bytes([1])
        + (20 + len(body)).to_bytes(3, "big")
        + bytes([flags])
        + code.to_bytes(3, "big")
        + struct.pack("!III", application, 1, 1)
        + body
    )


# A CCA (RFC 8506 3.2): six of its rules read the request, RFC 6733 6.2's
# three on Session-Id and Proxy-Info and RFC 8506's three on
# Requested-Action (as the conformance case
# qos-final-unit-indication-terminate-alone says).
CCA = _message(
    272,
    0x40,
    4,
    _avp(263, b"client.example.com;1;1"),
    _avp(268, struct.pack("!I", 2001)),
    _avp(264, b"server.example.com"),
    _avp(296, b"example.com"),
    _avp(258, struct.pack("!I", 4)),
    _avp(416, struct.pack("!I", 1)),
    _avp(415, struct.pack("!I", 0)),
)

_RUN = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
for line in io.lines() do
  local result = core.validate(rules, unhex(line), {}, nil)
  local reasons = {}
  for _, reason in ipairs(core.REASON_ORDER or {}) do
    local count = result.unchecked and result.unchecked[reason]
    if count then reasons[#reasons + 1] = reason .. "=" .. count end
  end
  local found = {}
  for _, each in ipairs(result.findings) do found[#found + 1] = each.rule end
  io.write(tostring(result.unchecked_total), "\\t", table.concat(reasons, ","), "\\t",
    table.concat(found, ","), "\\n")
end
"""


def _run(lua: str, rules: Path, work: Path, messages):
    script = work / "run.lua"
    script.write_text(_RUN, "utf-8")
    done = subprocess.run(
        [lua, str(script), str(CORE), str(rules)],
        input="".join(each.hex() + "\n" for each in messages),
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.split("\t") for line in done.stdout.splitlines()]


@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_every_lua_loads_the_rule_set(built, lua):
    engine, rules, _ = built
    script = (
        f"local rules = dofile({str(rules)!r})\n"
        "local rs = rules.rs\n"
        "local function n(t)\n"
        "  local c = 0\n"
        "  for _ in pairs(t) do c = c + 1 end\n"
        "  return c\n"
        "end\n"
        "io.write(#rs.rules, ' ', #rs.prints, ' ', #rs.readings, ' ', #rs.bodies, ' ',"
        " n(rs.forms))\n"
    )
    done = subprocess.run(
        [lua, "-"], input=script, capture_output=True, text=True, check=True
    )
    rs = engine.ruleset
    assert done.stdout.split() == [
        str(len(rs.rules)),
        str(len(rs.prints)),
        str(len(rs.readings)),
        str(len(rs.bodies)),
        str(len(rs.error_forms)),
    ]


@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_rules_on_the_request_are_counted_unchecked_with_their_reason(built, lua):
    """A CCA judged without its CCR: the six rules on the request are not
    checked, each counted under `request-unavailable`, and no finding is
    made of them."""
    _, rules, work = built
    ((total, reasons, found),) = _run(lua, rules, work, [CCA])
    counts = dict(each.split("=") for each in reasons.split(","))
    assert int(counts["request-unavailable"]) == 6
    assert int(total) == sum(int(each) for each in counts.values())
    assert "constraint-present-if" not in found.split(",")


@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_cut_message_says_why_what_it_does_not_hold_went_unchecked(built, lua):
    """The CCA cut inside its Result-Code: what reads the rest is
    truncated, never a finding of absence."""
    _, rules, work = built
    cut = CCA[:56]
    ((_, reasons, found),) = _run(lua, rules, work, [cut])
    assert "avp-missing" not in found.split(",")
    counts = dict(each.split("=") for each in reasons.split(","))
    assert int(counts["truncated"]) > 0
    assert set(counts) <= {
        "truncated",
        "unframed",
        "request-unavailable",
        "flag-scope",
    }


@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_plugin_shows_what_the_core_left_unchecked(built, lua):
    """`seanchai.unchecked` and one `seanchai.unchecked.reason` per reason,
    beside `seanchai.request_missing` for the rules on a request not
    given."""
    _, rules, work = built
    line = f"fields 1 0 10.0.0.1 10.0.0.2 {CCA.hex()} -"
    (shown,) = plugin_rules.dissect(lua, rules, work, [line])
    fields = dict(each.split("=", 1) for each in shown)
    assert int(fields["seanchai.unchecked"]) > 0
    assert any(
        each.startswith("seanchai.unchecked.reason=request-unavailable: ")
        for each in shown
    )
    assert any(each.startswith("seanchai.request_missing=") for each in shown)


def test_every_flag_requirement_cites_a_clause(built):
    """A flag finding names where its cell is written: a table's row, or
    for a prose entry of the registry the clause its quote is in (TS 32.299
    7.2.0's "the 'M' flag shall be set" cites 7.2.0); a print's, an answer's
    with the E bit (`error_flags`) and an error form's alike."""
    engine, _, _ = built
    cites = _engine._Cites(engine.resolved, engine.places)
    rs = engine.ruleset
    placed = [
        *(each.flags for each in rs.prints),
        *(each.error_flags for each in rs.prints),
        *(each.flags for each in rs.error_forms),
    ]
    assert any(each.flags for each in rs.error_forms)
    assert any(each.error_flags for each in rs.prints)
    uncited = {
        fact.requirement.via[-1]
        for flags in placed
        for entries in flags.values()
        for entry in entries
        for fact in (entry.m, entry.p)
        if isinstance(fact.requirement, ruleset.Requirement)
        and cites.row(fact.requirement.via[-1]) is None
    }
    assert uncited == set()


def test_the_plugin_seanchai_writes_holds_the_rule_set(tmp_path):
    """`seanchai wireshark-plugin` writes the rule set's chunk, the core
    reading it: no other rules or engine is shipped."""
    assert not (CORE.parent / "engine.lua").exists()
    text = wireshark.generate(rules_only=True, application_ids=(4,)).text
    assert "local rs = " in text
