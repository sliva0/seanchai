"""Interpreted rules of a synthetic document held to messages by the
Wireshark plugin's core: the rules `seanchai wireshark-plugin --rules-only`
writes from the document beside RFC 6733, and `core.lua` under each Lua on
PATH validating the messages encoded here. The tests compare what it reports
with `seanchai.constraints`, so the two checkers agree rule by rule."""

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
LUAS = [name for name in ("lua5.1", "lua5.2", "lua5.3", "lua5.4") if shutil.which(name)]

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
    request, Destination-Realm."""
    found = [
        avp(263, b"client.example.com;1;1", vendor=None),
        avp(277, u32(1), vendor=None),
        avp(264, b"client.example.com", vendor=None),
        avp(296, b"example.com", vendor=None),
    ]
    if realm:
        found.append(avp(283, b"example.com", vendor=None))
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
  local parts = { result.command and result.command.document or "-",
    tostring(result.request_unchecked or 0) }
  for _, each in ipairs(result.findings) do
    parts[#parts + 1] = each.severity .. "|" .. each.rule .. "|" .. (each.path or "")
      .. "|" .. (each.message or "")
  end
  io.write(table.concat(parts, "\\t"), "\\n")
end
"""


class Judged:
    """What the core reported of one message: the document it was held to,
    how many rules reading the request went unchecked, and its findings as
    (severity, rule, path, message)."""

    def __init__(self, line: str) -> None:
        document, unchecked, *found = line.split("\t")
        self.document = document
        self.unchecked = int(unchecked)
        self.findings = [tuple(each.split("|", 3)) for each in found]

    def notes(self) -> list[tuple[str, str, str]]:
        """The interpreted notes, as (rule, path, message)."""
        return [
            (rule, path, text)
            for severity, rule, path, text in self.findings
            if rule.startswith("constraint-")
        ]


def write_rules(tmp_path: Path, document: str, application: int) -> Path:
    """The rules `seanchai wireshark-plugin --rules-only` writes of
    `document` beside RFC 6733, for `application`'s commands."""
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
            "--application",
            str(application),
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
    options = ["--corpus", str(corpus), "--application", str(application)]
    for command in (
        ["vectors", *options, "-o", str(tmp_path / "v.json")],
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
