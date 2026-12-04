"""What the Wireshark plugin's rules of one application hold, over the corpus:
a build limited to an application (`--application`) carries all the whole build
reads in its messages, so that it says of any of them exactly what the whole
build says, whatever AVP of whichever application it holds."""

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


def test_an_applications_rules_are_those_the_whole_build_holds_for_it(builds):
    """An application's build is the whole build's every line, its rule
    set, readings, bodies and tables, but the candidates by header key and
    the prints: of each key of the application, and of those printing no
    id, the whole build's candidates, and the prints those name alone."""
    whole = builds.whole.read_text("utf-8").splitlines()
    keys = re.compile(r"^rs\.by_key\[\"([^\"]*)\"\]=\{([0-9,]*)\}$")
    prints = re.compile(r"^rs\.prints\[([0-9]+)\]=")
    assert len(builds.own) > 60
    for application, rules in builds.own.items():
        own = rules.read_text("utf-8").splitlines()
        cut = [line for line in own if keys.match(line)]
        named = {int(each) for line in cut for each in keys.sub(r"\2", line).split(",")}

        def kept(line: str, named: set[int] = named) -> bool:
            if keys.match(line):
                return False
            print_ = prints.match(line)
            return print_ is None or int(print_[1]) in named

        assert [line for line in own if not keys.match(line)] == [
            line for line in whole if kept(line)
        ], application
        assert cut, application
        for line in cut:
            key = keys.match(line)
            assert key is not None
            assert key[1].split(":")[0] in (str(application), "*"), line[:80]
        assert set(cut) <= set(whole), application
        mine = [
            line
            for line in whole
            if keys.match(line) and line.startswith(f'rs.by_key["{application}:')
        ]
        assert mine == [line for line in cut if not line.startswith('rs.by_key["*')]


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
    -- Each build numbers its citations apart, and its commands' bodies and
    -- rules are the facts' above.
    if key ~= "cite" and key ~= "explore" and key ~= "at" and key ~= "members"
      and key ~= "cons" and key ~= "wcons" then
      keys[#keys + 1] = key
    end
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
    whole = builds.whole.read_text("utf-8")
    commands: dict[int, set[tuple[int, bool]]] = {}
    for found in re.finditer(r'^rs\.by_key\["(\d+|\*):(\d+):([01])"\]', whole, re.M):
        application, code, request = found.groups()
        for each in [int(application)] if application != "*" else builds.own:
            commands.setdefault(each, set()).add((int(code), request == "1"))
    contents = []
    for flags, value in ((plugin_rules.M, 0), (0x20, 5)):
        avps = _any_avps(builds, flags, value)
        contents.append(
            [b"".join(avps[at : at + _HELD]) for at in range(0, len(avps), _HELD)]
        )
    assert len(contents[0]) > 30
    sent = {}
    for application in builds.own:
        # The contents in turn over the application's commands and answers
        # with the E bit, one command no document defines among them, half of
        # the messages relayed.
        codes = [
            (code, plugin_rules.R if request else flags)
            for code, request in sorted(commands[application])
            for flags in ((0,) if request else (0, plugin_rules.E))
        ]
        codes.append((9999, plugin_rules.E))
        named = plugin_rules.avp(258, plugin_rules.u32(application), vendor=None)
        sent[application] = [
            plugin_rules.message(
                *codes[index % len(codes)],
                0xFFFFFFFF if relayed else application,
                *([named] if relayed else []),
                held[index % 2],
            )
            for index, held in enumerate(zip(*contents, strict=True))
            for relayed in [index % 3 == 1]
        ]
    _same_said(lua, tmp_path, builds, sent)


def _same_said(
    lua: str,
    tmp_path: Path,
    builds: _Builds,
    sent: Mapping[int, Sequence[bytes | tuple[bytes, bytes]]],
) -> None:
    """Holds each application's build to say of its messages, each a message
    or an answer and its request, what the whole corpus's says."""
    lines = tmp_path / "lines.txt"

    def written(applications: Iterable[int]) -> None:
        with lines.open("w") as out:
            for application in applications:
                for each in sent[application]:
                    pdu, request = each if isinstance(each, tuple) else (each, b"")
                    out.write(f"{pdu.hex()}\t{request.hex()}\n")

    written(sent)
    expected = iter(_said(lua, tmp_path, builds.whole, lines))
    for application, messages in sent.items():
        written([application])
        whole = [next(expected) for _ in messages]
        assert _said(lua, tmp_path, builds.own[application], lines) == whole, (
            application
        )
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
