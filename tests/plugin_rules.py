"""Interpreted rules of a synthetic document held to messages by the
Wireshark plugin's core: the rules `seanchai wireshark-plugin --rules-only`
writes from the document beside RFC 6733, and `core.lua` under each Lua on
PATH validating the messages encoded here. The tests hold what it reports to
what the document's clauses say of each message."""

import shutil
import struct
import subprocess
from collections.abc import Sequence
from pathlib import Path

from click.testing import CliRunner
from seanchai_corpus import CORPUS_DIR

from seanchai import wireshark
from seanchai.cli import main
from seanchai.dad import ast, parser

CORE = Path(wireshark.__file__).parent / "core.lua"
PLUGIN = CORE.parent / "plugin.lua"
LUAS = [
    name
    for name in ("lua5.1", "lua5.2", "lua5.3", "lua5.4", "lua5.5")
    if shutil.which(name)
]

TGPP = 10415
R, P, E, T = 0x80, 0x40, 0x20, 0x10
V, M = 0x80, 0x40

# The head of a synthetic 3GPP document built on RFC 6733.
HEAD = """\
; Specification: 3GPP TS 29.990
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733
"""


def avp(code: int, data: bytes, *, flags: int = M, vendor: int | None = TGPP) -> bytes:
    """One AVP, padded; `vendor` sets the V bit, None for a base AVP."""
    if vendor is not None:
        flags |= V
        header = struct.pack("!IB", code, flags) + (12 + len(data)).to_bytes(3, "big")
        header += struct.pack("!I", vendor)
    else:
        header = struct.pack("!IB", code, flags) + (8 + len(data)).to_bytes(3, "big")
    body = header + data
    return body + b"\0" * (-len(body) % 4)


def u32(value: int) -> bytes:
    return struct.pack("!I", value)


def base(*, realm: bool = True) -> list[bytes]:
    """Session-Id, Auth-Session-State, Origin-Host, Origin-Realm and, for a
    request, Destination-Realm, for an answer, a Result-Code of success
    (RFC 6733 section 7.6: every answer holds one or an
    Experimental-Result)."""
    found = [
        avp(263, b"client.example.com;1;1", vendor=None),
        avp(277, u32(1), vendor=None),
        avp(264, b"client.example.com", vendor=None),
        avp(296, b"example.com", vendor=None),
    ]
    found.append(
        avp(283, b"example.com", vendor=None)
        if realm
        else avp(268, u32(2001), vendor=None)
    )
    return found


def message(
    code: int, flags: int, application: int, *avps: bytes, hop: int = 1
) -> bytes:
    body = b"".join(avps)
    length = 20 + len(body)
    return (
        bytes([1])
        + length.to_bytes(3, "big")
        + bytes([flags])
        + code.to_bytes(3, "big")
        + struct.pack("!III", application, hop, hop)
        + body
    )


def rules_of(document: str) -> list[ast.InterpretedConstraints]:
    """The interpreted-constraints blocks of a synthetic document."""
    spec = parser.parse(document)
    return [s for s in spec.sections if isinstance(s, ast.InterpretedConstraints)]


def rule(document: str, avp_name: str, index: int = 0) -> ast.ConstraintRule:
    """The `index`th rule of the blocks on `avp_name`."""
    found = [
        r for block in rules_of(document) if block.avp == avp_name for r in block.rules
    ]
    return found[index]


_RUNNER = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
for line in io.lines(arg[3]) do
  local octets, request = line:match("^(%x+)\\t(%x*)$")
  local values = request ~= "" and core.request_values(rules, unhex(request)) or nil
  local result = core.validate(rules, unhex(octets), {}, values)
  local reasons = {}
  for reason, count in pairs(result.unchecked or {}) do
    reasons[#reasons + 1] = reason .. "=" .. count
  end
  table.sort(reasons)
  local parts = { result.command and result.command.document or "-",
    tostring(result.request_unchecked or 0),
    tostring(result.untyped_unchecked or 0),
    #reasons > 0 and table.concat(reasons, ",") or "-" }
  for _, each in ipairs(result.findings) do
    parts[#parts + 1] = each.severity .. "|" .. each.rule .. "|" .. (each.path or "")
      .. "|" .. (each.message or "")
  end
  io.write(table.concat(parts, "\\t"), "\\n")
end
"""


class Judged:
    """What the core reported of one message: the document it was held to,
    how many rules reading the request went unchecked, how many reading a value
    of no known type (`untyped`), how many rules went unchecked for each
    reason (`reasons`, core.lua's REASON_ORDER), and its findings as
    (severity, rule, path, message)."""

    def __init__(self, line: str) -> None:
        document, unchecked, untyped, reasons, *found = line.split("\t")
        self.document = document
        self.unchecked = int(unchecked)
        self.untyped = int(untyped)
        self.reasons = {
            reason: int(count)
            for reason, count in (
                each.split("=") for each in reasons.split(",") if reasons != "-"
            )
        }
        self.findings = [tuple(each.split("|", 3)) for each in found]

    def notes(self) -> list[tuple[str, str, str]]:
        """The interpreted notes, as (rule, path, message)."""
        return [
            (rule, path, text)
            for severity, rule, path, text in self.findings
            if rule.startswith("constraint-")
        ]


def write_rules(tmp_path: Path, document: str) -> Path:
    """The rules `seanchai wireshark-plugin --rules-only` writes of
    `document` beside RFC 6733."""
    corpus = tmp_path / "corpus"
    corpus.mkdir(exist_ok=True)
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(document, "utf-8")
    out = tmp_path / "rules.lua"
    done = CliRunner().invoke(
        main,
        [
            "wireshark-plugin",
            "--corpus",
            str(corpus),
            "--rules-only",
            "-o",
            str(out),
        ],
    )
    assert done.exit_code == 0, done.output
    return out


def judge(
    lua: str,
    rules: Path,
    tmp_path: Path,
    messages: Sequence[bytes | tuple[bytes, bytes]],
) -> list[Judged]:
    """Each message, or (answer, request) pair, as the core judges it."""
    lines = tmp_path / "lines.txt"
    lines.write_text(
        "".join(
            f"{each[0].hex()}\t{each[1].hex()}\n"
            if isinstance(each, tuple)
            else f"{each.hex()}\t\n"
            for each in messages
        )
    )
    runner = tmp_path / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(rules), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    return [Judged(line) for line in done.stdout.splitlines()]


def vectors_of(tmp_path: Path, document: str, application: int = 16777990):
    """The vectors `seanchai vectors` writes of `document` beside RFC 6733,
    and the rules the plugin holds them to."""
    from seanchai import vectors

    corpus = tmp_path / "corpus"
    corpus.mkdir(exist_ok=True)
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    (corpus / "29990-j00.dad").write_text(document, "utf-8")
    options = ["--corpus", str(corpus)]
    for command in (
        [
            "vectors",
            *options,
            "--application",
            str(application),
            "-o",
            str(tmp_path / "v.json"),
        ],
        ["wireshark-plugin", *options, "--rules-only", "-o", str(tmp_path / "r.lua")],
    ):
        done = CliRunner().invoke(main, command)
        assert done.exit_code == 0, (done.output, repr(done.exception))
    found = vectors.Vectors.model_validate_json((tmp_path / "v.json").read_text())
    return found, tmp_path / "r.lua"


def judge_vectors(tmp_path: Path, document: str):
    """`vectors_of` `document`, each vector held by the core under every
    Lua on PATH to exactly what it expects, every Lua reporting the same in
    the same order; the vectors, and what the last Lua reported of each."""
    found, rules = vectors_of(tmp_path, document)
    messages = [
        (bytes.fromhex(v.octets), bytes.fromhex(v.request.octets))
        if v.request
        else bytes.fromhex(v.octets)
        for v in found.vectors
    ]
    outputs = []
    judged: list[Judged] = []
    for lua in LUAS:
        judged = judge(lua, rules, tmp_path, messages)
        outputs.append([each.findings for each in judged])
        for vector, each in zip(found.vectors, judged, strict=True):
            reported = sorted(f"{s} {r}" for s, r, _, _ in each.findings)
            assert reported == sorted(
                f"{e.severity} {e.rule}" for e in vector.expected
            ), (lua, vector.id, each.findings)
    assert all(each == outputs[0] for each in outputs)
    return found, judged


# plugin.lua under stand-ins for the Wireshark API it uses, fed frames: a
# line `frame N VISITED SRC DST HEX PAIRED` dissects one of the PDUs HEX,
# comma-separated, one after the other (PAIRED the frames Wireshark's
# dissector pairs each with, comma-separated, `-` for none, the PDUs' joined
# by `/`, those left out none) and writes `N\tREQUEST\tMISSING\tRULES`, the
# request frame read against, the rules on the request unchecked (`-` for
# either missing) and the rules of the findings; `repeat COUNT FIRST HEX`
# dissects one request in COUNT frames from FIRST, its identifiers and last
# four octets each frame's number; `limit KEPT BYTES` sets the request
# store's bounds; `state` writes `state\tKEPT\tBYTES\tFRAMES`, the requests
# kept, what they cost and the frames indexed; `heap` writes `heap\tKIB` once
# collected.
_PLUGIN_RUNNER = """
local unpack = table.unpack or unpack
core = dofile(arg[1])
RULES = dofile(arg[2])
EXPLORER = ""
local pdus, paired = {}, {}
Proto = function() return { prefs = {} } end
ProtoField = setmetatable({}, { __index = function()
  return function(abbr) return { abbr = abbr } end
end })
base = { NONE = 0 }
ProtoExpert = { new = function(abbr) return { abbr = abbr } end }
local zero = setmetatable({}, { __index = function() return 0 end })
expert = { group = zero, severity = zero }
Pref = { string = function(_, default) return default end,
  bool = function(_, default) return default end }
Field = { new = function(name)
  if name == "diameter" then
    return function() return unpack(pdus) end
  end
  return function()
    local found = {}
    for i, each in ipairs(paired) do found[i] = each end
    return unpack(found)
  end
end }
local proto
register_postdissector = function(p) proto = p end
dofile(arg[3])
local function upvalue(fn, name)
  for i = 1, 200 do
    local found, value = debug.getupvalue(fn, i)
    if found == name then return i, value end
    if not found then break end
  end
  error(name)
end
local _, keep = upvalue(proto.dissector, "keep")
local function Range(bytes, offset, length)
  local r = {}
  function r:bytes()
    return { raw = function() return bytes:sub(offset + 1, offset + length) end }
  end
  function r:range(o, l) return Range(bytes, offset + o, l or length - o) end
  function r:uint()
    local v = 0
    for i = 1, length do v = v * 256 + bytes:byte(offset + i) end
    return v
  end
  function r:len() return length end
  return r
end
local function Item(record)
  local item = {}
  function item:add(field, _, value)
    if type(field) == "table" and field.abbr then
      record[#record + 1] = { field.abbr, value }
    end
    return Item(record)
  end
  function item:append_text() return item end
  function item:set_generated() return item end
  function item:add_proto_expert_info() return item end
  return item
end
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
for line in io.lines(arg[4]) do
  local words = {}
  for word in line:gmatch("%S+") do words[#words + 1] = word end
  if words[1] == "limit" then
    debug.setupvalue(keep, (upvalue(keep, "MAX_KEPT")), tonumber(words[2]))
    debug.setupvalue(keep, (upvalue(keep, "MAX_BYTES")), tonumber(words[3]))
  elseif words[1] == "state" then
    local _, first = upvalue(keep, "kept_first")
    local _, last = upvalue(keep, "kept_last")
    local _, bytes = upvalue(keep, "kept_bytes")
    local _, frames = upvalue(keep, "kept_by_frame")
    local indexed = 0
    for _ in pairs(frames) do indexed = indexed + 1 end
    io.write(string.format("state\\t%d\\t%d\\t%d\\n", last - first + 1, bytes, indexed))
  elseif words[1] == "repeat" then
    -- `repeat COUNT FIRST HEX`: one request in frames FIRST on, its
    -- identifiers and its last four octets each frame's number.
    local first, bytes = tonumber(words[3]), unhex(words[4])
    for number = first, first + tonumber(words[2]) - 1 do
      local four = string.char(math.floor(number / 65536) % 256,
        math.floor(number / 256) % 256, number % 256, 0)
      local pdu = bytes:sub(1, 12) .. four .. four .. bytes:sub(21, -5) .. four
      pdus, paired = { { range = Range(pdu, 0, #pdu), offset = 54 } }, {}
      proto.dissector(nil, { number = number, visited = false, src = "a",
        dst = "b", src_port = 3868, dst_port = 3868,
        cols = { info = { append = function() end } } }, Item({}))
    end
  elseif words[1] == "heap" then
    collectgarbage("collect")
    io.write(string.format("heap\\t%d\\n", math.floor(collectgarbage("count"))))
  else
    local number = tonumber(words[2])
    -- As Wireshark's fields: a PDU's offset in its frame, and a pairing's, its
    -- answer's.
    pdus, paired = {}, {}
    local offset = 54
    for hex in words[6]:gmatch("[^,]+") do
      local bytes = unhex(hex)
      pdus[#pdus + 1] = { range = Range(bytes, 0, #bytes), offset = offset }
      offset = offset + #bytes
    end
    local index = 0
    for frames in words[7]:gmatch("[^/]+") do
      index = index + 1
      for frame in frames:gmatch("%d+") do
        paired[#paired + 1] = { value = tonumber(frame), offset = pdus[index].offset }
      end
    end
    local record = {}
    local pinfo = { number = number, visited = words[3] == "1", src = words[4],
      dst = words[5], src_port = 3868, dst_port = 3868,
      cols = { info = { append = function() end } } }
    proto.dissector(nil, pinfo, Item(record))
    if words[1] == "fields" then
      -- Every field the plugin added, in order: `abbr=value`.
      local shown = {}
      for _, each in ipairs(record) do
        shown[#shown + 1] = each[1] .. "=" .. tostring(each[2])
      end
      io.write(table.concat(shown, "\\t"), "\\n")
    else
      local request, missing, rules = "-", "-", {}
      for _, each in ipairs(record) do
        if each[1] == "seanchai.request_frame" and request == "-" then
          request = tostring(each[2])
        elseif each[1] == "seanchai.request_missing" then
          missing = tostring(each[2])
        elseif each[1] == "seanchai.rule" then
          rules[#rules + 1] = each[2]
        end
      end
      io.write(string.format("%d\\t%s\\t%s\\t%s\\n", number, request, missing,
        table.concat(rules, ",")))
    end
  end
end
"""


def dissect(
    lua: str,
    rules: Path,
    tmp_path: Path,
    script: Sequence[str],
) -> list[list[str]]:
    """`script`'s lines, as `_PLUGIN_RUNNER` reads them, run through
    plugin.lua under `lua` with `rules`; each line written, split. A line
    starting `fields` writes every field the plugin added."""
    lines = tmp_path / "frames.txt"
    lines.write_text("".join(f"{each}\n" for each in script))
    runner = tmp_path / "plugin_runner.lua"
    runner.write_text(_PLUGIN_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(rules), str(PLUGIN), str(lines)],
        check=True,
        capture_output=True,
        text=True,
    )
    return [line.split("\t") for line in done.stdout.splitlines()]
