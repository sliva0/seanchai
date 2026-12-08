"""The rule set's compiled form (APPLICABILITY-2 3.3, 3.4): every
interpreted rule of the installed corpus lowered to one check of the
operator table (`seanchai.ruleset._lower`) or omitted with its reason, and
the writer (`seanchai.wireshark._lua`) that puts the form into Lua by type
alone, byte for byte under every Lua the tests find."""

import collections
import dataclasses
import subprocess

import pytest
from plugin_rules import LUAS

from seanchai import dictionary, ruleset
from seanchai.corpus import Corpus
from seanchai.model import Model
from seanchai.ruleset import _lower
from seanchai.ruleset._lower import IKey, Wire
from seanchai.wireshark import _lua
from seanchai.wireshark._rules import _Names

# Prints a value as text the Python side writes alike: octets as hex, an
# integer in decimal, a table's keys in the order of their text.
_DUMP = r"""
local function dump(v)
  local t = type(v)
  if t == "string" then
    return "s" .. (v:gsub(".", function(c) return string.format("%02x", c:byte()) end))
  elseif t == "number" then
    return string.format("n%d", v)
  elseif t == "boolean" then
    return tostring(v)
  elseif t == "table" then
    local keys, parts = {}, {}
    for k in pairs(v) do keys[#keys + 1] = k end
    table.sort(keys, function(a, b) return dump(a) < dump(b) end)
    for _, k in ipairs(keys) do parts[#parts + 1] = dump(k) .. "=" .. dump(v[k]) end
    return "{" .. table.concat(parts, ",") .. "}"
  end
  return t
end
"""


def _dump(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return f"n{value}"
    if isinstance(value, bytes):
        return "s" + value.hex()
    if isinstance(value, str):
        return "s" + value.encode().hex()
    assert isinstance(value, dict)
    items = sorted((_dump(k), _dump(v)) for k, v in value.items())
    return "{" + ",".join(f"{k}={v}" for k, v in items) + "}"


def _key(value: int) -> bytes:
    return (value + 2**71).to_bytes(9, "big")


def _in_lua(lua: str, expression: str) -> str:
    script = _DUMP + f"io.write(dump({expression}))\n"
    return subprocess.run(
        [lua, "-"], input=script.encode(), capture_output=True, check=True
    ).stdout.decode()


@dataclasses.dataclass(frozen=True)
class _Record:
    LUA = "rec"
    name: str = dataclasses.field(metadata={"lua": "n"})
    count: int = dataclasses.field(default=0, metadata={"lua": "c"})
    held: tuple[int, ...] = dataclasses.field(default=(), metadata={"lua": "h"})
    gone: str | None = dataclasses.field(default=None, metadata={"lua": "g"})


# Each value and what Lua must hold of it.
_CASES = [
    (b"\x00" + b"1", b"\x001"),
    (bytes(range(256)), bytes(range(256))),
    (b'"\\', b'"\\'),
    ('naïve "q" \\ \x00\x7f', 'naïve "q" \\ \x00\x7f'.encode()),
    (IKey(0), _key(0)),
    (IKey(-1), _key(-1)),
    (IKey(2**63 - 1), _key(2**63 - 1)),
    (IKey(2**63), _key(2**63)),
    (IKey(2**64 - 1), _key(2**64 - 1)),
    (Wire(10415, 628), b"10415:628"),
    (7, 7),
    (2**53, 2**53),
    (-(2**53), -(2**53)),
    ({IKey(2**64 - 1): 1, 3: 2}, {_key(2**64 - 1): 1, 3: 2}),
    (True, True),
    ((3, 1, 2), {1: 3, 2: 1, 3: 2}),
    ({"b": 1, 2: "x", "a": b"\xff"}, {"b": 1, 2: b"x", "a": b"\xff"}),
    (frozenset({Wire(0, 1), Wire(0, 2)}), {b"0:1": True, b"0:2": True}),
    (_Record("x", 2, (1,)), {b"t": b"rec", b"n": b"x", b"c": 2, b"h": {1: 1}}),
    (_Record("y"), {b"t": b"rec", b"n": b"y"}),
]


def test_the_writer_refuses_what_it_cannot_write():
    with pytest.raises(ValueError):
        _lua.write((1, None))
    with pytest.raises(TypeError):
        _lua.write(1.5)
    with pytest.raises(TypeError):
        _lua.write({True: 1})
    with pytest.raises(ValueError):
        _lua.write(IKey(2**64))


def test_review_c_s5_the_writer_refuses_what_a_lua_would_read_otherwise():
    """An integer beyond 2^53, which Lua 5.1 reads as a near double, is
    refused as a value and a key; a key is an integer, an `IKey`, text or a
    `Wire`, two keys written alike refused."""
    for value in (2**53 + 1, -(2**53) - 1):
        with pytest.raises(ValueError):
            _lua.write(value)
        with pytest.raises(ValueError):
            _lua.write({value: 1})
    with pytest.raises(TypeError):
        _lua.write({b"x": 1})
    with pytest.raises(TypeError):
        _lua.write(frozenset({(1, 2)}))
    with pytest.raises(ValueError):
        _lua.write({Wire(0, 1): 1, "0:1": 2})
    with pytest.raises(ValueError):
        _lua.write(frozenset({Wire(0, 1), "0:1"}))


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_every_lua_reads_the_written_values_byte_for_byte(lua):
    written = "{" + ",".join(_lua.write(value) for value, _ in _CASES) + "}"
    expected = _dump({index + 1: held for index, (_, held) in enumerate(_CASES)})
    assert _in_lua(lua, written) == expected


def test_assigned_writes_a_recurring_table_once_and_names_it():
    """`_lua.assigned` (the rules chunk's writer) writes a table recurring
    often enough once, before the first line naming it, and its name where
    it recurs; a table too short to gain, and one written once, inline."""
    long = _Record("a long enough name", 3, (1, 2, 3))
    lines = _lua.assigned(
        [("T[1]", (long, (7,))), ("T[2]", {"k": long}), ("T[3]", (long, (7,)))]
    )
    assert lines[0] == "local S = {}"
    shared = [line for line in lines if line.startswith("S[")]
    assert shared == [
        f"S[1]={_lua.write(long)}",
        "S[2]={S[1],{7}}",
    ]
    assert lines[-3:] == ["T[1]=S[2]", 'T[2]={["k"]=S[1]}', "T[3]=S[2]"]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_every_lua_reads_assigned_values_as_written_ones(lua):
    """Each value `assigned` writes is read as `write` writes it alone: the
    same table, some of its parts one table where they were copies."""
    values: list[object] = [value for value, _ in _CASES]
    values += [(each, each, {"again": each}) for each in values] + values
    assignments = [(f"T[{index + 1}]", value) for index, value in enumerate(values)]
    lines = _lua.assigned(assignments)
    assert any(line.startswith("S[") for line in lines)
    plain = "{" + ",".join(_lua.write(value) for value in values) + "}"
    shared = "(function() local T = {}\n" + "\n".join(lines) + "\nreturn T end)()"
    assert _in_lua(lua, shared) == _in_lua(lua, plain)


@pytest.fixture(scope="module")
def lowered():
    books = Corpus.installed()
    resolved = Model.build(books)
    built = dictionary.build(resolved, corpus_version=books.version)
    lowering = _lower.Lowering(resolved, built, _Names(built, resolved))
    return (
        ruleset.build(books, resolved),
        ruleset.build(books, resolved, lowering=lowering),
    )


def test_every_rule_is_lowered_or_omitted_with_its_reason(lowered):
    plain, rules = lowered
    assert all(rule.check is not None for rule in rules.rules)
    assert all(rule.check is None for rule in plain.rules)
    added = collections.Counter(
        each.reason for each in rules.omitted
    ) - collections.Counter(each.reason for each in plain.omitted)
    assert set(added) <= {"no-number", "element-unchecked", "unsupported-codec"}
    # Nothing but what lowering omits leaves: the same rules otherwise.
    kept = {rule.locator for rule in rules.rules}
    gone = {each.locator for each in rules.omitted} - {
        each.locator for each in plain.omitted
    }
    assert kept | gone == {rule.locator for rule in plain.rules}
    assert not kept & gone


def test_an_element_rule_the_registry_checks_nothing_of_is_omitted(lowered):
    """As today's writer, which writes no check for it."""
    _, rules = lowered
    assert any(each.reason == "element-unchecked" for each in rules.omitted)
    assert any(
        isinstance(rule.check, _lower.Value) and rule.check.kind == "element"
        for rule in rules.rules
    )


def _rule(rules, document, block, index):
    (found,) = [
        rule
        for rule in rules.rules
        if rule.locator.document == document
        and rule.locator.block == block
        and rule.locator.rule == index
    ]
    return found


def test_a_members_rule_lowers_to_the_identities_it_names(lowered):
    _, rules = lowered
    rule = _rule(rules, "RFC8506", "8.58#0", 2)
    assert rule.check == _lower.Members(
        "at-most-one",
        tuple(Wire(0, code) for code in (660, 661, 662, 663, 664)),
        "Subscription-Id-E164, Subscription-Id-IMSI and 3 more",
        "Subscription-Id-E164, Subscription-Id-IMSI, Subscription-Id-SIP-URI, "
        "Subscription-Id-NAI, Subscription-Id-Private",
    )


def test_a_condition_lowers_to_header_tests_and_typed_paths(lowered):
    _, rules = lowered
    check = _rule(rules, "RFC6733", "6.14#0", 0).check
    assert isinstance(check, _lower.Implies)
    assert check.kind == "present-if"
    assert isinstance(check.cond, _lower.All)
    header, code, usage, negated = check.cond.conds
    assert header == _lower.Header("E")
    assert isinstance(code, _lower.Test)
    assert isinstance(usage, _lower.Test)
    assert code.path == _lower.Path("scope", (_lower.Step(Wire(0, 268), "Unsigned32"),))
    assert code.op == "eq"
    assert code.items == _lower.Items((IKey(3006),))
    assert usage.op == "present"
    assert isinstance(negated, _lower.Not)


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_every_lua_reads_every_check_of_the_corpus(lowered, lua):
    _, rules = lowered
    written = "{" + ",".join(_lua.write(rule.check) for rule in rules.rules) + "}"
    script = (
        f"local checks = {written}\n"
        "local kinds = {}\n"
        "for _, c in ipairs(checks) do kinds[c.t] = (kinds[c.t] or 0) + 1 end\n"
        "local keys = {}\n"
        "for k in pairs(kinds) do keys[#keys + 1] = k end\n"
        "table.sort(keys)\n"
        "for _, k in ipairs(keys) do io.write(k, '=', kinds[k], ' ') end\n"
    )
    found = subprocess.run(
        [lua, "-"], input=script.encode(), capture_output=True, check=True
    ).stdout.decode()
    counted = collections.Counter(type(rule.check).LUA for rule in rules.rules)
    assert found == "".join(f"{k}={v} " for k, v in sorted(counted.items()))
