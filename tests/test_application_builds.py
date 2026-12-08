"""What the Wireshark plugin's rules of one application hold, over the corpus:
a build limited to an application (`--application`) carries all the whole build
reads in its messages, so that it says of any of them exactly what the whole
build says, whatever AVP of whichever application it holds; and a build limited
to a document (`--document`) what the whole rule set says under the document's
candidates."""

import re
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

import plugin_rules
import pytest

from seanchai import dictionary, vectors, wireshark
from seanchai.corpus import Corpus
from seanchai.dad.ast import DataType
from seanchai.wireshark import _engine


class _Builds(NamedTuple):
    """The whole corpus's rules, and each application's own."""

    whole: Path
    own: dict[int, Path]
    readings: dict[int, list[dictionary.Avp]]
    engine: _engine.Engine


@pytest.fixture(scope="module")
def builds(tmp_path_factory) -> _Builds:
    """Each build as `seanchai wireshark-plugin --rules-only` writes it, the
    applications' cut out of one rule set and not each read again."""
    books = Corpus.installed()
    engine = _engine.Engine(books, wireshark.EXPLORER)
    whole = engine.built
    work = tmp_path_factory.mktemp("builds")
    applications = sorted(
        {
            each.application_id
            for each in whole.applications
            if each.application_id is not None
        }
    )

    def written(*selected: int) -> Path:
        out = work / f"rules{''.join(f'-{each}' for each in selected)}.lua"
        out.write_text(engine.text(selected), "utf-8", newline="\n")
        return out

    own = {each: written(each) for each in applications}
    # Every reading of each vendor, for what a message may hold.
    readings: dict[int, list[dictionary.Avp]] = {}
    for avp in whole.avps:
        if "@" not in avp.id:
            readings.setdefault(avp.vendor_id, []).append(avp)
    return _Builds(written(), own, readings, engine)


def test_an_applications_rules_are_cut_out_of_the_corpus_as_it_is_generated(
    tmp_path, builds
):
    for application in (None, 16777312):
        generated = wireshark.generate(
            application_ids=() if application is None else (application,),
            rules_only=True,
        )
        kept = builds.whole if application is None else builds.own[application]
        assert generated.text == kept.read_text("utf-8")


# Each build's rules held to the whole build's, in Lua: arg[1] the whole
# build's, then pairs of a build's and the application it is of ("-" for a
# document's). Of each, a line for what it holds otherwise than the whole
# build does, what of its application it leaves out, and every id it names
# and does not hold.
_CUT = r"""
local whole = dofile(arg[1])
local W = whole.rs
local function same(a, b)
  if type(a) ~= "table" or type(b) ~= "table" then
    return a == b
  end
  for key, value in pairs(a) do
    if not same(value, b[key]) then
      return false
    end
  end
  for key in pairs(b) do
    if a[key] == nil then
      return false
    end
  end
  return true
end
for index = 2, #arg, 2 do
  local path, application = arg[index], arg[index + 1]
  local own = dofile(path)
  local O = own.rs
  local found = {}
  local function say(...)
    found[#found + 1] = path .. ": " .. string.format(...)
  end
  for key, ids in pairs(O.by_key) do
    local of = key:match("^([^:]*):")
    if application ~= "-" and of ~= application and of ~= "*" then
      say("by_key %s is another application's", key)
    end
    if application ~= "-" and not same(ids, W.by_key[key]) then
      say("by_key %s differs", key)
    end
  end
  for key in pairs(W.by_key) do
    if key:match("^([^:]*):") == application and not O.by_key[key] then
      say("by_key %s left out", key)
    end
  end
  -- Each entry it holds is the whole build's, a rule's prints and forms
  -- those of the whole build's it holds.
  for _, name in ipairs({ "prints", "forms", "bodies", "readings", "rules" }) do
    for id, entry in pairs(O[name]) do
      local theirs = W[name][id]
      if name == "rules" and theirs then
        local copy, w = {}, {}
        for key, value in pairs(theirs) do
          copy[key] = value
        end
        for key, value in pairs(theirs.w) do
          w[key] = value
        end
        for field, held in pairs({ pr = O.prints, fo = O.forms }) do
          local kept = {}
          for each in pairs(theirs.w[field] or {}) do
            if held[each] then
              kept[each] = true
            end
          end
          w[field] = next(kept) and kept or nil
        end
        copy.w = w
        theirs = copy
      end
      if not same(entry, theirs) then
        say("%s[%s] differs", name, tostring(id))
      end
    end
  end
  for _, name in ipairs({ "defaults", "contested", "grouped", "values", "requests",
    "base_form" }) do
    if not same(O[name], W[name]) then
      say("rs.%s differs", name)
    end
  end
  for _, name in ipairs({ "result_codes", "bits", "bits_at", "values", "values_at",
    "docs", "cites", "elements", "base", "depth", "explorer", "corpus" }) do
    if not same(own[name], whole[name]) then
      say("%s differs", name)
    end
  end
  for id, avp in pairs(own.avps) do
    if not same(avp, whole.avps[id]) then
      say("avps[%s] differs", id)
    end
  end
  for id in pairs(whole.avps) do
    if id:match("^%d+:%d+$") and not own.avps[id] then
      say("avps[%s] left out", id)
    end
  end
  -- Every id it names, it holds.
  local function need(name, id, said)
    if id ~= nil and O[name][id] == nil then
      say("%s names %s[%s]", said, name, tostring(id))
    end
  end
  for key, ids in pairs(O.by_key) do
    for _, id in ipairs(ids) do
      need("prints", id, "by_key " .. key)
    end
  end
  for id, print in pairs(O.prints) do
    need("bodies", print.b, "print " .. id)
    need("forms", print.ef, "print " .. id)
    for _, rule in ipairs(print.r or {}) do
      need("rules", rule, "print " .. id)
    end
    for _, entry in ipairs(print.pr or {}) do
      need("rules", entry.r, "print " .. id)
    end
    for _, reading in pairs(print.adm or {}) do
      need("readings", reading, "print " .. id)
    end
  end
  for id, form in pairs(O.forms) do
    need("bodies", form.b, "form " .. id)
    for _, rule in ipairs(form.r or {}) do
      need("rules", rule, "form " .. id)
    end
  end
  for id, body in pairs(O.bodies) do
    for _, rule in ipairs(body.r or {}) do
      need("rules", rule, "body " .. id)
    end
    for _, slot in ipairs(body.s) do
      need("readings", slot.r, "body " .. id)
    end
  end
  for id, reading in pairs(O.readings) do
    need("bodies", reading.b, "reading " .. id)
    for _, rule in ipairs(reading.r or {}) do
      need("rules", rule, "reading " .. id)
    end
    if own.avps[reading.k] == nil and whole.avps[reading.k] ~= nil then
      say("reading %s's AVP %s left out", id, reading.k)
    end
  end
  for id, rule in pairs(O.rules) do
    need("bodies", rule.rqb, "rule " .. id)
  end
  for identity, reading in pairs(O.defaults) do
    need("readings", reading, "default " .. identity)
  end
  need("forms", O.base_form, "base_form")
  table.sort(found)
  for _, line in ipairs(found) do
    io.write(line, "\n")
  end
end
"""


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_an_applications_rules_are_the_whole_builds_cut_to_what_it_reaches(
    lua, tmp_path, builds
):
    """An application's build, read in Lua, is the whole build's rule set
    cut to what the application's prints reach (`_engine.closure`): of each
    key of the application, and of those printing no id, the whole build's
    candidates; every print, form, body, reading and rule it holds the whole
    build's under the same number (a rule's prints and forms those of them
    it holds); the whole build's indices, value tables, citations and every
    identity's AVP; and no id it names that it does not hold. A document's
    build likewise, but for the candidates, which are its own (an
    obsoleted document's, which the whole build drops)."""
    assert len(builds.own) > 60
    documents = tmp_path / "documents"
    documents.mkdir()
    pairs = [(rules, str(application)) for application, rules in builds.own.items()]
    for reference in ("RFC4006", "TS29.272"):
        rules = documents / f"rules-{reference}.lua"
        rules.write_text(builds.engine.text(documents=(reference,)), "utf-8")
        pairs.append((rules, "-"))
    script = tmp_path / "held.lua"
    script.write_text(_CUT, "utf-8")
    done = subprocess.run(
        [
            lua,
            str(script),
            str(builds.whole),
            *(str(each) for pair in pairs for each in pair),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert done.stdout == "", done.stdout[:3000]


# What RULES say of each message of a file, the result as the plugin shows it:
# every field of every finding, the candidates, the other readings and the
# rules on the request unchecked.
_SAID = r"""
local core, rules = dofile(arg[1]), dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
local function said(value, depth)
  if type(value) ~= "table" then
    return (tostring(value):gsub("[^%g ]", "?"))
  end
  local keys, out = {}, {}
  for key in pairs(value) do
    keys[#keys + 1] = key
  end
  table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
  if #value > 0 then
    keys = {}
    for i = 1, #value do keys[i] = i end
  end
  for _, key in ipairs(keys) do
    out[#out + 1] = key .. "=" .. said(value[key], depth + 1)
  end
  return "{" .. table.concat(out, ",") .. "}"
end
for line in io.lines(arg[3]) do
  local octets, request = line:match("^(%x+)\t(%x*)$")
  local asked = request ~= "" and core.request_values(rules, unhex(request)) or nil
  io.write(said(core.validate(rules, unhex(octets), {}, asked), 0), "\n")
end
"""


def _said(lua: str, tmp_path: Path, rules: Path, lines: Path) -> list[str]:
    script = tmp_path / "said.lua"
    script.write_text(_SAID.replace("\\t", "\t"), "utf-8")
    done = subprocess.run(
        [lua, str(script), str(plugin_rules.CORE), str(rules), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.splitlines()


_SIZES = {
    "Integer32": 4,
    "Unsigned32": 4,
    "Enumerated": 4,
    "Time": 4,
    "Float32": 4,
    "Integer64": 8,
    "Unsigned64": 8,
    "Float64": 8,
    "Address": 6,
}


# How many AVPs a message of `_any_avps` holds.
_HELD = 60


def _any_avps(builds: _Builds, flags: int, value: int) -> list[bytes]:
    """One AVP of each vendor and code the corpus defines, of its type's size,
    and a grouped AVP of each holding its members, or an RFC 6733 one."""

    def made(avp: dictionary.Avp, depth: int) -> bytes:
        if avp.data_type is not DataType.GROUPED:
            data = value.to_bytes(_SIZES.get(avp.data_type.value, 3), "big")
            if avp.data_type is DataType.ADDRESS:
                data = b"\0\1" + data[2:]
        elif depth == 2:
            data = b""
        else:
            data = b"".join(
                made(named[each.avp.partition("@")[0]], depth + 1)
                for each in avp.members
                if each.avp is not None
            ) or plugin_rules.avp(1, b"someone", vendor=None, flags=flags)
        return plugin_rules.avp(
            avp.code, data, flags=flags, vendor=avp.vendor_id or None
        )

    everything = [avp for held in builds.readings.values() for avp in held]
    named = {avp.id: avp for avp in everything}
    return [made(avp, 0) for avp in everything]


def _commands(
    chunk: str, applications: Iterable[int]
) -> dict[int, set[tuple[int, bool]]]:
    """The commands, by code and request, a chunk keys for each application,
    those of any application (`*`) for each of `applications`."""
    commands: dict[int, set[tuple[int, bool]]] = {}
    for found in re.finditer(r'^rs\.by_key\["(\d+|\*):(\d+):([01])"\]', chunk, re.M):
        application, code, request = found.groups()
        for each in [int(application)] if application != "*" else applications:
            commands.setdefault(each, set()).add((int(code), request == "1"))
    return commands


def _contents(builds: _Builds) -> list[list[bytes]]:
    """The AVPs of `_any_avps`, `_HELD` to a message, with M set and value
    zero, and with P set and value five."""
    contents = []
    for flags, value in ((plugin_rules.M, 0), (0x20, 5)):
        avps = _any_avps(builds, flags, value)
        contents.append(
            [b"".join(avps[at : at + _HELD]) for at in range(0, len(avps), _HELD)]
        )
    assert len(contents[0]) > 30
    return contents


def _any_messages(
    application: int,
    commands: Iterable[tuple[int, bool]],
    contents: Sequence[Sequence[bytes]],
) -> list[bytes]:
    """The contents in turn over the application's commands and answers with
    the E bit, one command no document defines among them, half of the
    messages relayed."""
    codes = [
        (code, plugin_rules.R if request else flags)
        for code, request in sorted(commands)
        for flags in ((0,) if request else (0, plugin_rules.E))
    ]
    codes.append((9999, plugin_rules.E))
    named = plugin_rules.avp(258, plugin_rules.u32(application), vendor=None)
    return [
        plugin_rules.message(
            *codes[index % len(codes)],
            0xFFFFFFFF if relayed else application,
            *([named] if relayed else []),
            held[index % 2],
        )
        for index, held in enumerate(zip(*contents, strict=True))
        for relayed in [index % 3 == 1]
    ]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_an_applications_build_says_of_any_avp_what_the_whole_says(
    lua, tmp_path, builds
):
    """One message of each command of each application, and of a command no
    document defines, holding every AVP the corpus defines, whichever
    application's, each bare and grouped, its value zero or not, its M and P
    bits set or clear: what no vector of the application holds, and any
    message of it may."""
    commands = _commands(builds.whole.read_text("utf-8"), builds.own)
    contents = _contents(builds)
    sent = {
        application: _any_messages(application, commands[application], contents)
        for application in builds.own
    }
    _same_said(lua, tmp_path, builds, sent)


def _same_said(
    lua: str,
    tmp_path: Path,
    builds: _Builds,
    sent: Mapping[int, Sequence[bytes | tuple[bytes, bytes]]],
) -> None:
    """Holds each application's build to say of its messages, each a message
    or an answer and its request, what the whole corpus's says."""
    _held_to(lua, tmp_path, builds.whole, builds.own, sent)


def _held_to[K](
    lua: str,
    tmp_path: Path,
    whole: Path,
    own: Mapping[K, Path],
    sent: Mapping[K, Sequence[bytes | tuple[bytes, bytes]]],
) -> None:
    """Holds each selection's rules (`own`) to say of its messages what
    `whole` says, byte for byte."""
    lines = tmp_path / "lines.txt"

    def written(selections: Iterable[K]) -> None:
        with lines.open("w") as out:
            for selection in selections:
                for each in sent[selection]:
                    pdu, request = each if isinstance(each, tuple) else (each, b"")
                    out.write(f"{pdu.hex()}\t{request.hex()}\n")

    written(sent)
    expected = iter(_said(lua, tmp_path, whole, lines))
    for selection, messages in sent.items():
        written([selection])
        said = [next(expected) for _ in messages]
        assert _said(lua, tmp_path, own[selection], lines) == said, selection
    assert next(expected, None) is None


@pytest.fixture(scope="module")
def sent_vectors(builds) -> dict[int, list[tuple[bytes, bytes]]]:
    """Each application's vectors with the request of each, as `seanchai vectors
    --application` builds them."""
    books = Corpus.installed()
    resolved = builds.engine.resolved
    pages = vectors.pages_of(books)
    return {
        application: [
            (
                bytes.fromhex(each.octets),
                bytes.fromhex(each.request.octets) if each.request else b"",
            )
            for each in vectors.build(
                dictionary.build(
                    resolved,
                    application_ids=(application,),
                    corpus_version=books.version,
                ),
                pages,
                builds.engine.ruleset,
            ).vectors
        ]
        for application in builds.own
    }


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_an_applications_build_says_of_its_vectors_what_the_whole_says(
    lua, tmp_path, builds, sent_vectors
):
    """Every corpus vector of every application, its request beside it."""
    assert sum(map(len, sent_vectors.values())) > 11000
    _same_said(lua, tmp_path, builds, sent_vectors)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize("reference", ["RFC4006", "TS29.272"])
def test_a_documents_build_says_of_its_vectors_what_the_whole_says(
    lua, reference, tmp_path, builds
):
    """A document's build (`--document`) says of the document's vectors, as
    `seanchai vectors --document` builds them, each with its request, and of
    a message of each of its commands holding every AVP the corpus defines
    (as `test_an_applications_build_says_of_any_avp_what_the_whole_says`),
    what the whole rule set says under the document's candidates: TS 29.272's
    those of the whole build itself, RFC 4006's its own, the whole build
    holding the commands of an obsoleted document to the newer one (RFC
    8506's)."""
    engine = builds.engine
    own = tmp_path / "own.lua"
    own.write_text(engine.text(documents=(reference,)), "utf-8")
    if reference == "RFC4006":
        whole = tmp_path / "whole.lua"
        whole.write_text(engine.text(documents=(reference,), cut=False), "utf-8")
    else:
        whole = builds.whole
    books = Corpus.installed()
    sent: list[bytes | tuple[bytes, bytes]] = [
        (
            bytes.fromhex(each.octets),
            bytes.fromhex(each.request.octets) if each.request else b"",
        )
        for each in vectors.build(
            dictionary.build(
                engine.resolved,
                documents=(reference,),
                corpus_version=books.version,
            ),
            vectors.pages_of(books),
            engine.ruleset,
        ).vectors
    ]
    assert len(sent) > 50
    chunk = own.read_text("utf-8")
    commands = _commands(chunk, ())
    assert commands
    contents = _contents(builds)
    for application in sorted(commands):
        sent += _any_messages(application, commands[application], contents)
    _held_to(lua, tmp_path, whole, {reference: own}, {reference: sent})
