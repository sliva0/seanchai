"""Conformance cases: messages whose verdict a person wrote from the text of
the specifications, held to the Wireshark plugin's core.

A case is a TOML file under tests/conformance/ (docs in its README.md): the
clauses it rests on, quoted; the corpus it is judged against (the installed
one, or documents of its own beside RFC 6733); the message, built here from
explicit codes, vendors, flags and payloads or given as raw octets; and what
the core must report. Nothing here computes a verdict: this module encodes
messages, runs `core.lua` and compares what it reports with what the case
expects. A case the core gets wrong today says so (`xfail`), and runs as a
strict expected failure, so that it fails the day the core gets it right.
"""

from __future__ import annotations

import dataclasses
import functools
import ipaddress
import shutil
import struct
import subprocess
import tomllib
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from click.testing import CliRunner
from seanchai_corpus import CORPUS_DIR

from seanchai import wireshark
from seanchai.cli import main
from seanchai.corpus import Corpus
from seanchai.wireshark import _engine

CASES = Path(__file__).parent / "conformance"
CORE = Path(wireshark.__file__).parent / "core.lua"
ENGINE = Path(wireshark.__file__).parent / "engine.lua"
# The core the plugin ships, and the rule set's engine on its private path
# (`seanchai.wireshark._engine`), which must get every case right.
CORE_ENGINE, RULESET_ENGINE = "core", "ruleset"
ENGINES = (CORE_ENGINE, RULESET_ENGINE)
# Why a rule set's engine leaves a rule unchecked (engine.lua's
# REASON_ORDER).
UNCHECKED_REASONS = (
    "truncated",
    "unframed",
    "deep",
    "failed",
    "untyped",
    "unreadable",
    "codec",
    "request-unavailable",
    "request-incomplete",
    "flag-scope",
)
LUAS = [name for name in ("lua5.1", "lua5.2", "lua5.3", "lua5.4") if shutil.which(name)]

_AVP_FLAGS = {"V": 0x80, "M": 0x40, "P": 0x20}
_PAYLOADS = ("u32", "u64", "i32", "i64", "utf8", "hex", "avps", "ip")
_AVP_KEYS = frozenset({"name", "code", "vendor", "flags", "length", "raw", *_PAYLOADS})
# What each table of a case file may hold; any other key is a mistake.
_KEYS = {
    "": frozenset({"case", "message", "request", "expect", "document"}),
    "case": frozenset({"id", "quote", "corpus", "application", "pin", "xfail"}),
    "message": frozenset({"header", "avps", "hex", "cut"}),
    "request": frozenset({"header", "avps", "hex", "cut"}),
    "header": frozenset({"code", "application", "flags", "hop", "end"}),
    "expect": frozenset({"findings", "notes", "print", "unchecked", "asked"}),
    "print": frozenset({"document", "section", "form"}),
    "document": frozenset({"file", "text"}),
}
_COMMAND_FLAGS = {"R": 0x80, "P": 0x40, "E": 0x20, "T": 0x10}
# Severities as the core writes them; notes other than those of interpreted
# rules are compared only where a case lists them.
_SEVERITIES = ("error", "warn", "note")


class CaseError(ValueError):
    """A case file that does not say what it must."""


def _flags(letters: str, table: Mapping[str, int], what: str) -> int:
    value = 0
    for letter in letters:
        if letter not in table:
            raise CaseError(f"{what} flag {letter!r} is none of {''.join(table)}")
        value |= table[letter]
    return value


def _payload(spec: Mapping[str, Any]) -> bytes:
    """The octets of one AVP's data, from exactly one payload key."""
    kinds = [key for key in _PAYLOADS if key in spec]
    if len(kinds) != 1:
        raise CaseError(f"an AVP needs exactly one payload, not {kinds}: {spec}")
    kind = kinds[0]
    value = spec[kind]
    if kind == "u32":
        return struct.pack("!I", value)
    if kind == "u64":
        return struct.pack("!Q", value)
    if kind == "i32":
        return struct.pack("!i", value)
    if kind == "i64":
        return struct.pack("!q", value)
    if kind == "utf8":
        return value.encode()
    if kind == "hex":
        return bytes.fromhex(value)
    if kind == "ip":
        address = ipaddress.ip_address(value)
        family = 1 if address.version == 4 else 2
        return struct.pack("!H", family) + address.packed
    return b"".join(encode_avp(each) for each in value)


def encode_avp(spec: Mapping[str, Any]) -> bytes:
    """One AVP, padded. `vendor` (default 0) and `flags` are as given; with no
    `flags`, M is set and V where the vendor is not 0. `length` overrides the
    header's length field (a malformed AVP); `raw` is the whole AVP's octets,
    taken as they are."""
    unknown = set(spec) - _AVP_KEYS
    if unknown:
        raise CaseError(f"an AVP holds no {sorted(unknown)}: {spec}")
    if "raw" in spec:
        return bytes.fromhex(spec["raw"])
    vendor = spec.get("vendor", 0)
    default = "VM" if vendor else "M"
    flags = _flags(spec.get("flags", default), _AVP_FLAGS, "AVP")
    if vendor and not flags & _AVP_FLAGS["V"]:
        # The Vendor-ID would not be written: an AVP of vendor 0 would be
        # sent under the name of another. A malformed AVP is given `raw`.
        raise CaseError(f"vendor {vendor} with no V flag: {spec}")
    data = _payload(spec)
    vendored = bool(flags & _AVP_FLAGS["V"])
    size = (12 if vendored else 8) + len(data)
    length = spec.get("length", size)
    header = struct.pack("!IB", spec["code"], flags) + length.to_bytes(3, "big")
    if vendored:
        header += struct.pack("!I", vendor)
    avp = header + data
    return avp + b"\0" * (-len(avp) % 4)


def encode_message(spec: Mapping[str, Any]) -> bytes:
    """A whole PDU: `hex`, or a `header` and `avps`. `cut` drops that many
    octets from the end and keeps the header's length (what a capture holds
    of a longer message)."""
    if "hex" in spec:
        octets = bytes.fromhex(spec["hex"])
    else:
        header = spec["header"]
        body = b"".join(encode_avp(each) for each in spec.get("avps", ()))
        flags = _flags(header.get("flags", ""), _COMMAND_FLAGS, "command")
        hop = header.get("hop", 1)
        octets = (
            bytes([1])
            + (20 + len(body)).to_bytes(3, "big")
            + bytes([flags])
            + header["code"].to_bytes(3, "big")
            + struct.pack("!III", header["application"], hop, header.get("end", hop))
            + body
        )
    cut = spec.get("cut", 0)
    return octets[: len(octets) - cut] if cut else octets


def _named(avps: Iterable[Mapping[str, Any]]) -> Iterable[tuple[str, str]]:
    """Each (`vendor:code`, name) a case names, at any depth."""
    for each in avps:
        if "name" in each and "code" in each:
            yield f"{each.get('vendor', 0)}:{each['code']}", each["name"]
        yield from _named(each.get("avps", ()))


@dataclasses.dataclass(frozen=True)
class Expected:
    """One finding a case expects: an error, a warning, or a note of an
    interpreted rule, or with `listed` another note that must be there."""

    severity: str
    rule: str
    path: str
    # Whether the finding must say it read the request (`found.request`).
    request: bool | None = None
    # Text the finding's message must contain.
    says: str | None = None


@dataclasses.dataclass(frozen=True)
class Case:
    id: str
    family: str
    path: Path
    quote: tuple[str, ...]
    corpus: str
    documents: tuple[tuple[str, str], ...]
    application: int | None
    pin: str | None
    message: bytes
    request: bytes | None
    findings: tuple[Expected, ...]
    notes: tuple[Expected, ...]
    print: Mapping[str, str]
    unchecked: Mapping[str, int]
    asked: bool | None
    xfail: str | None
    names: tuple[tuple[str, str], ...]

    @property
    def installed(self) -> bool:
        return self.corpus == "installed"


def _expected(items: Sequence[Mapping[str, Any]], where: Path) -> tuple[Expected, ...]:
    found = []
    for each in items:
        unknown = set(each) - {"severity", "rule", "path", "request", "says"}
        if unknown or each.get("severity") not in _SEVERITIES:
            raise CaseError(f"{where}: a finding is severity, rule, path: {each}")
        found.append(
            Expected(
                each["severity"],
                each["rule"],
                each.get("path", ""),
                each.get("request"),
                each.get("says"),
            )
        )
    return tuple(found)


def _known(table: Mapping[str, Any], what: str, path: Path) -> None:
    unknown = set(table) - _KEYS[what]
    if unknown:
        raise CaseError(f"{path}: [{what or 'top'}] holds no {sorted(unknown)}")


def load(path: Path) -> Case:
    """One case file, checked for what every case must say and for any key
    it does not read."""
    data = tomllib.loads(path.read_text("utf-8"))
    _known(data, "", path)
    for what in ("case", "message", "request", "expect"):
        _known(data.get(what, {}), what, path)
    for what in ("message", "request"):
        _known(data.get(what, {}).get("header", {}), "header", path)
    _known(data.get("expect", {}).get("print", {}), "print", path)
    for each in data.get("document", ()):
        _known(each, "document", path)
    unchecked = data.get("expect", {}).get("unchecked", {})
    if not set(unchecked) <= {"request", "untyped", *UNCHECKED_REASONS}:
        raise CaseError(f"{path}: unchecked counts {sorted(unchecked)}")
    case, expect = data.get("case", {}), data.get("expect")
    if expect is None or "message" not in data:
        raise CaseError(f"{path}: a case has [case], [message] and [expect]")
    if case.get("id") != path.stem:
        raise CaseError(f"{path}: the id is the file's name, {path.stem!r}")
    quote = tuple(case.get("quote", ()))
    if not quote or not all(" " in each for each in quote):
        raise CaseError(f"{path}: quote the clauses the verdict rests on")
    corpus = case.get("corpus", "installed")
    documents = tuple((each["file"], each["text"]) for each in data.get("document", ()))
    if (corpus == "installed") == bool(documents) or corpus not in (
        "installed",
        "documents",
    ):
        raise CaseError(f"{path}: corpus is 'installed', or 'documents' with some")
    message, request = data["message"], data.get("request")
    names = tuple(_named(message.get("avps", ())))
    if request is not None:
        names += tuple(_named(request.get("avps", ())))
    octets = encode_message(message)
    application = case.get("application")
    if application is None and len(octets) >= 12:
        application = int.from_bytes(octets[8:12], "big")
    return Case(
        id=path.stem,
        family=path.parent.name,
        path=path,
        quote=quote,
        corpus=corpus,
        documents=documents,
        application=application,
        pin=case.get("pin"),
        message=octets,
        request=None if request is None else encode_message(request),
        findings=_expected(expect.get("findings", ()), path),
        notes=_expected(expect.get("notes", ()), path),
        print=expect.get("print", {}),
        unchecked=expect.get("unchecked", {}),
        asked=expect.get("asked"),
        xfail=case.get("xfail"),
        names=names,
    )


def cases() -> list[Case]:
    found = [load(path) for path in sorted(CASES.rglob("*.toml"))]
    ids = Counter(case.id for case in found)
    if repeated := [id for id, count in ids.items() if count > 1]:
        raise CaseError(f"case ids repeated: {repeated}")
    return found


# One line per message: `PIN \t MESSAGE \t REQUEST` in hex (PIN `-` for none,
# REQUEST empty for none), or `name \t VENDOR:CODE`. Writes per message the
# selected document, section and form, whether the request was read, the
# rules left unchecked for want of a request and of a type, every count of
# rules not checked by reason (the rule set's engine alone says them), and
# each finding as severity|rule|path|request|message; per name, the name the
# rules give it. With a fourth argument, the engine (`engine.lua`) judges,
# standing in for the core.
_RUNNER = """
local core = dofile(arg[1])
if arg[4] and arg[4] ~= "" then
  core = assert(loadfile(arg[4]))(core)
end
local rules = dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
for line in io.lines(arg[3]) do
  local pin, octets, asked = line:match("^(%S+)\\t(%x+)\\t(%x*)$")
  if not pin then
    local identity = line:match("^name\\t(%S+)$")
    local avp = rules.avps[identity]
    io.write(avp and avp.name or "-", "\\n")
  else
    local request = asked ~= "" and core.request_values(rules, unhex(asked)) or nil
    local prefs = { pin = pin ~= "-" and pin or nil }
    local result = core.validate(rules, unhex(octets), prefs, request)
    local command = result.command or {}
    local counts = {}
    for reason, count in pairs(result.unchecked or {}) do
      counts[#counts + 1] = reason .. "=" .. count
    end
    table.sort(counts)
    local parts = { command.document or "-", command.section or "-",
      result.form or "-", tostring(result.asked or false),
      tostring(result.request_unchecked or 0), tostring(result.untyped_unchecked or 0),
      table.concat(counts, ",") }
    for _, each in ipairs(result.findings) do
      parts[#parts + 1] = table.concat({ each.severity, each.rule, each.path or "",
        tostring(each.request or false),
        ((each.message or ""):gsub("[\\t\\n|]", " ")) }, "|")
    end
    io.write(table.concat(parts, "\\t"), "\\n")
  end
end
"""


@dataclasses.dataclass(frozen=True)
class Found:
    severity: str
    rule: str
    path: str
    request: bool
    message: str


@dataclasses.dataclass(frozen=True)
class Judged:
    """What the core reported of one case's message."""

    document: str
    section: str
    form: str
    asked: bool
    request_unchecked: int
    untyped_unchecked: int
    # Every count of rules not checked, by reason (the engine's alone).
    unchecked: tuple[tuple[str, int], ...]
    findings: tuple[Found, ...]

    @classmethod
    def parse(cls, line: str) -> Judged:
        document, section, form, asked, request, untyped, counts, *found = line.split(
            "\t"
        )
        unchecked = []
        for each in filter(None, counts.split(",")):
            reason, _, count = each.partition("=")
            unchecked.append((reason, int(count)))
        findings = []
        for each in found:
            severity, rule, path, request_read, message = each.split("|", 4)
            findings.append(
                Found(severity, rule, path, request_read == "true", message)
            )
        return cls(
            document,
            section,
            form,
            asked == "true",
            int(request),
            int(untyped),
            tuple(unchecked),
            tuple(findings),
        )


def judge_lines(
    lua: str,
    rules: Path,
    work: Path,
    messages: Sequence[tuple[str | None, bytes, bytes | None]],
    identities: Sequence[str] = (),
    engine: str = CORE_ENGINE,
) -> list[str]:
    """What `lua` writes of each (pin, message, request) with `rules`, a
    line each, then the name the rules give each identity; `engine` the one
    judging (`ENGINES`)."""
    lines = work / f"lines-{rules.stem}-{engine}.txt"
    lines.write_text(
        "".join(
            f"{pin or '-'}\t{octets.hex()}\t{request.hex() if request else ''}\n"
            for pin, octets, request in messages
        )
        + "".join(f"name\t{identity}\n" for identity in identities)
    )
    runner = work / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [
            *(lua, str(runner), str(CORE), str(rules), str(lines)),
            str(ENGINE) if engine == RULESET_ENGINE else "",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.splitlines()


def run(
    lua: str,
    rules: Path,
    work: Path,
    cases: Sequence[Case],
    engine: str = CORE_ENGINE,
) -> tuple[list[Judged], dict[str, str]]:
    """Each case's message as `lua` judges it with `rules` and `engine`,
    and the names the rules give every identity the cases name."""
    identities = sorted({identity for case in cases for identity, _ in case.names})
    out = judge_lines(
        lua,
        rules,
        work,
        [(case.pin, case.message, case.request) for case in cases],
        identities,
        engine,
    )
    judged = [Judged.parse(line) for line in out[: len(cases)]]
    names = dict(zip(identities, out[len(cases) :], strict=True))
    return judged, names


def _compared(found: Found) -> bool:
    """Whether a finding is compared exactly: every error and warning, and
    every note of an interpreted rule."""
    return found.severity != "note" or found.rule.startswith("constraint-")


def mismatches(case: Case, judged: Judged, engine: str = CORE_ENGINE) -> list[str]:
    """How what `engine` reported differs from what the case expects."""
    wrong = []
    for key, value in case.print.items():
        got = getattr(judged, key, None)
        if got != value:
            wrong.append(f"print {key}: {got!r}, expected {value!r}")
    reported = Counter(
        (each.severity, each.rule, each.path)
        for each in judged.findings
        if _compared(each)
    )
    expected = Counter((each.severity, each.rule, each.path) for each in case.findings)
    if reported != expected:
        wrong.append(
            f"findings: {sorted(reported.elements())}, expected"
            f" {sorted(expected.elements())}"
        )
    listed = Counter((each.severity, each.rule, each.path) for each in case.notes)
    held = Counter((each.severity, each.rule, each.path) for each in judged.findings)
    # Each listed note exactly as many times as listed (REVIEW-C S6).
    for key, count in listed.items():
        if 0 < held[key] != count:
            wrong.append(f"{key[1]} at {key[2]!r}: {held[key]} times, expected {count}")
    for each in case.findings + case.notes:
        matching = [
            found
            for found in judged.findings
            if (found.severity, found.rule, found.path)
            == (each.severity, each.rule, each.path)
        ]
        if not matching:
            if each in case.notes:
                wrong.append(f"no {each.severity} {each.rule} at {each.path!r}")
            continue
        if each.request is not None and not all(
            found.request == each.request for found in matching
        ):
            wrong.append(f"{each.rule} at {each.path!r}: request is not {each.request}")
        if each.says is not None and not any(
            each.says in found.message for found in matching
        ):
            wrong.append(f"{each.rule} at {each.path!r} does not say {each.says!r}")
    unchecked = {
        "request": judged.request_unchecked,
        "untyped": judged.untyped_unchecked,
        **dict(judged.unchecked),
    }
    # A rule left unchecked for want of a request or of a type, and under
    # the rule set's engine for any of its other reasons, is counted where
    # the case does not say it is: an engine that stops checking fails. The
    # core counts no other reason, so a case's count of one holds the
    # engine alone.
    others = [
        reason
        for reason in UNCHECKED_REASONS
        if reason not in ("request-unavailable", "untyped")
    ]
    stated = {"request": 0, "untyped": 0, **dict.fromkeys(others, 0), **case.unchecked}
    if engine == CORE_ENGINE:
        stated = {key: stated[key] for key in ("request", "untyped")}
    for key, value in stated.items():
        if unchecked.get(key, 0) != value:
            wrong.append(f"unchecked {key}: {unchecked.get(key, 0)}, expected {value}")
    # A reason no case may state is a mismatch, never ignored; a rule on a
    # request not given is the `request` count.
    for key, value in unchecked.items():
        if (
            value
            and key not in stated
            and key != "request-unavailable"
            and engine != CORE_ENGINE
        ):
            wrong.append(f"unchecked {key}: {value}, a reason no case states")
    if case.asked is not None and judged.asked != case.asked:
        wrong.append(f"asked: {judged.asked}, expected {case.asked}")
    return wrong


@functools.cache
def _installed_engine() -> _engine.Engine:
    """The installed corpus's rule set, built once for every build."""
    return _engine.Engine()


def installed_rules(
    work: Path, application: int | None = None, engine: str = CORE_ENGINE
) -> Path:
    """The installed corpus's rules, the whole build's or one
    application's, for `engine`."""
    suffix = "whole" if application is None else str(application)
    out = work / f"rules-{engine}-{suffix}.lua"
    if not out.exists():
        ids = () if application is None else (application,)
        if engine == RULESET_ENGINE:
            text = _installed_engine().text(ids)
        else:
            text = wireshark.generate(rules_only=True, application_ids=ids).text
        out.write_text(text, "utf-8")
    return out


def documents_rules(
    work: Path, case: Case, application: int | None = None, engine: str = CORE_ENGINE
) -> Path:
    """The rules of a case's own documents beside RFC 6733, the whole build's
    or its application's, for `engine`."""
    corpus = work / f"corpus-{case.id}"
    corpus.mkdir(exist_ok=True)
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", corpus / "rfc6733.dad")
    for file, text in case.documents:
        (corpus / file).write_text(text, "utf-8")
    suffix = "whole" if application is None else str(application)
    out = work / f"rules-{case.id}-{engine}-{suffix}.lua"
    if engine == RULESET_ENGINE:
        if not out.exists():
            ids = () if application is None else (application,)
            text = _engine.rules_text(Corpus.load([corpus]), application_ids=ids).text
            out.write_text(text, "utf-8")
        return out
    options = () if application is None else ("--application", str(application))
    done = CliRunner().invoke(
        main,
        [
            *("wireshark-plugin", "--corpus", str(corpus), "--rules-only"),
            *("-o", str(out), *options),
        ],
    )
    if done.exit_code != 0:
        raise CaseError(f"{case.path}: {done.output} {done.exception!r}")
    return out
