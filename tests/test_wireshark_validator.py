"""The Wireshark plugin `seanchai wireshark-plugin` writes: its core under
every Lua found here, and the whole plugin under tshark, over messages encoded
below.

The core is plain Lua for Wireshark 4.2's Lua 5.2, 4.4's 5.4 and 5.0's 5.5
alike; each interpreter on PATH runs it (5.1 standing in for the oldest), and
a test is skipped where none is. The tshark tests run the generated plugin over a pcap
of the same messages, skipped without tshark.
"""

import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from xml.etree import ElementTree

import pytest
from click.testing import CliRunner

from seanchai import corpus, dictionary, model, wireshark
from seanchai.cli import main
from seanchai.dad import ast
from seanchai.wireshark import _engine
from seanchai.wireshark import _rules as generator

CORE = Path(wireshark.__file__).parent / "core.lua"
LUAS = [name for name in ("lua5.1", "lua5.2", "lua5.3", "lua5.5") if shutil.which(name)]
CX = 16777216
RX = 16777236
GX = 16777238
STA = 16777250
TGPP = 10415

R, P, E = 0x80, 0x40, 0x20
V, M = 0x80, 0x40

# CI installs no tshark: the tests running the plugin under one skip there.
_NO_TSHARK = "no tshark on PATH; CI installs none (docs/development.md#tests)"


def avp(code: int, data: bytes, *, flags: int = M, vendor: int | None = None) -> bytes:
    """One AVP, padded; `vendor` sets the V bit."""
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


def _base(*, session: bool = True) -> list[bytes]:
    return [
        *([avp(263, b"hss.example.com;1;2")] if session else []),
        avp(260, avp(266, u32(10415)) + avp(258, u32(CX))),
        avp(277, u32(1)),
        avp(264, b"icscf.example.com"),
        avp(296, b"example.com"),
    ]


def good_uar() -> bytes:
    return message(
        300,
        R | P,
        CX,
        *_base(),
        avp(283, b"example.com"),
        avp(1, b"user@example.com"),
        avp(601, b"sip:user@example.com", vendor=10415, flags=M),
        avp(600, b"example.com", vendor=10415, flags=M),
    )


def bad_uar() -> bytes:
    # Session-Id second, no Public-Identity, Visited-Network-Identifier without
    # the M bit TS 29.229 table 6.3.0.1 puts in Must, a host name with a space,
    # a warning, Auth-Session-State 7, which RFC 6733 section 8.11 does not
    # define.
    session, application, _, _, realm = _base()
    return message(
        300,
        R | P,
        CX,
        application,
        session,
        avp(277, u32(7)),
        avp(264, b"icscf example.com"),
        realm,
        avp(283, b"example.com"),
        avp(1, b"user@example.com"),
        avp(600, b"example.com", vendor=10415, flags=0),
    )


def error_uaa() -> bytes:
    # With the E bit, TS 29.229 clause 7.3.1's answer-message, not UAA's body.
    return message(
        300,
        P | E,
        CX,
        avp(263, b"hss.example.com;1;2"),
        avp(264, b"hss.example.com"),
        avp(296, b"example.com"),
        avp(268, u32(3002)),
    )


def failed_uaa(failed: bytes) -> bytes:
    # RFC 6733 section 7.5: Failed-AVP holds the AVP as received, here a host
    # name no DiameterIdentity is and a copied Result-Code of 2001.
    return message(
        300,
        P | E,
        CX,
        avp(263, b"hss.example.com;1;2"),
        avp(264, b"hss.example.com"),
        avp(296, b"example.com"),
        avp(268, u32(3008)),
        avp(279, failed),
    )


def good_dwr() -> bytes:
    return message(280, R, 0, avp(264, b"peer.example.com"), avp(296, b"example.com"))


def _rules(out: Path, *options: str) -> Path:
    """`seanchai wireshark-plugin` with `options`, written to `out`."""
    done = CliRunner().invoke(main, ["wireshark-plugin", *options, "-o", str(out)])
    assert done.exit_code == 0, done.output
    return out


@pytest.fixture(scope="module")
def rules(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("rules") / "rules.lua"
    return _rules(out, "--rules-only")


@pytest.fixture(scope="module")
def unlinked_rules(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("rules") / "rules.lua"
    return _rules(out, "--rules-only", "--explorer", "")


_RUNNER = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
local function reference(ref)
  if not ref then
    return "-"
  end
  return table.concat({ ref.document, ref.clause, tostring(ref.page),
    tostring(ref.table), ref.url or "-", ref.explorer or "-",
    ref.explorer_place or "-", ref.text }, "\\t")
end
for index = 3, #arg do
  local result = core.validate(rules, unhex(arg[index]), {})
  local command = result.command and result.command.document or "-"
  io.write("message ", command, " ", tostring(result.form), "\\n")
  io.write("ref ", reference(result.reference), "\\n")
  for _, each in ipairs(result.findings) do
    io.write(each.severity, " ", each.rule, " ", each.line, "\\n")
    io.write("ref ", reference(each.reference), "\\n")
  end
end
"""

_REFERENCE = (
    "document",
    "clause",
    "page",
    "table",
    "url",
    "explorer",
    "shows",
    "text",
)


def _reference(text: str) -> dict | None:
    if text == "-":
        return None
    fields = dict(zip(_REFERENCE, text.split("\t"), strict=True))
    return {
        key: None if value in {"nil", "-"} else value for key, value in fields.items()
    }


def _validate(lua: str, rules: Path, tmp_path: Path, *messages: bytes) -> list[dict]:
    runner = tmp_path / "runner.lua"
    runner.write_text(_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(rules)] + [each.hex() for each in messages],
        check=True,
        capture_output=True,
        text=True,
    )
    results: list[dict] = []
    for line in done.stdout.splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "message":
            document, form = rest.split(" ")
            results.append(
                {"document": document, "form": form, "findings": [], "cited": []}
            )
        elif kind == "ref":
            if results[-1]["findings"]:
                results[-1]["cited"].append(_reference(rest))
            else:
                results[-1]["reference"] = _reference(rest)
        else:
            rule, _, text = rest.partition(" ")
            results[-1]["findings"].append((kind, rule, text))
    return results


def _rules_of(result: dict, severity: str = "error") -> set[str]:
    return {rule for kind, rule, _ in result["findings"] if kind == severity}


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_core_judges_each_message_by_its_command_and_form(lua, rules, tmp_path):
    truncated = good_dwr()[:-3]
    overrun = bytearray(good_uar())
    overrun[23] = 0xFF  # inside Session-Id's length, now past the message
    copied = avp(264, b"bad host!") + avp(268, u32(2001))

    uar, dwr, bad, answer, short, long, held, empty = _validate(
        lua,
        rules,
        tmp_path,
        good_uar(),
        good_dwr(),
        bad_uar(),
        error_uaa(),
        truncated,
        bytes(overrun),
        failed_uaa(copied),
        failed_uaa(b""),
    )

    assert uar["form"] == "command"
    assert uar["document"] in {"TS29.229", "3GPP2-X.S0013-006"}
    assert dwr["document"] == "RFC6733"
    for clean in (uar, dwr, answer, held):
        assert _rules_of(clean) == set(), clean
    # With the E bit, the answer-message, not UAA's body.
    assert answer["form"] == "answer-message"
    assert _rules_of(answer, "warn") == _rules_of(held, "warn") == set()
    assert _rules_of(bad) >= {"avp-missing", "avp-position", "flag-must"}
    assert {"enum-value", "diameter-identity"} <= _rules_of(bad, "warn")
    missing = [text for _, rule, text in bad["findings"] if rule == "avp-missing"]
    assert any("Public-Identity" in text for text in missing)
    # Malformed octets are reported, not raised.
    assert "header-length" in _rules_of(short)
    assert "avp-length" in _rules_of(long)
    # Failed-AVP holds what was received, and at least one AVP.
    assert _rules_of(empty) == {"avp-missing"}


def registered_uaa(*extra: bytes) -> bytes:
    """A UAA answering DIAMETER_FIRST_REGISTRATION (TS 29.229 clause 6.2.1.1,
    2001 under the 3GPP vendor id)."""
    return message(
        300,
        P,
        CX,
        *_base(),
        avp(297, avp(266, u32(10415)) + avp(298, u32(2001))),
        *extra,
    )


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_companion_documents_rule_holds_on_the_command_it_describes(
    lua, rules, tmp_path
):
    """TS 29.228 clause 6.1.1.1's rule on the UAA, which TS 29.229 prints:
    no S-CSCF name with DIAMETER_FIRST_REGISTRATION. The message is held to
    TS 29.229's print, the note citing TS 29.228's clause."""
    clean, named = _validate(
        lua,
        rules,
        tmp_path,
        registered_uaa(),
        registered_uaa(avp(602, b"sip:scscf.example.com", vendor=10415)),
    )

    assert clean["document"] == named["document"] == "TS29.229"
    assert [f for f in clean["findings"] if f[0] == "note"] == []
    ((severity, rule, line),) = [f for f in named["findings"] if f[0] == "note"]
    assert (severity, rule) == ("note", "constraint-absent-if")
    assert line.startswith("Server-Name: not allowed with Experimental-Result/")
    assert line.endswith("[TS 29.228 6.1.1.1, interpreted]")
    (cited,) = [
        each
        for each, finding in zip(named["cited"], named["findings"], strict=True)
        if finding[1] == "constraint-absent-if"
    ]
    assert cited["document"] == "TS29.228"
    assert cited["clause"] == "6.1.1.1"


def _pcap(messages: list[bytes]) -> bytes:
    """Ethernet, IPv4 and TCP to port 3868, one message per segment."""
    out = struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    seq = 1000
    for index, payload in enumerate(messages):
        tcp = struct.pack("!HHIIBBHHH", 40000, 3868, seq, 1, 5 << 4, 0x18, 65535, 0, 0)
        seq += len(payload)
        length = 20 + len(tcp) + len(payload)
        ip = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            length,
            index,
            0,
            64,
            6,
            0,
            bytes([10, 0, 0, 1]),
            bytes([10, 0, 0, 2]),
        )
        frame = b"\0\1\2\3\4\5" + b"\0\1\2\3\4\6" + b"\x08\x00" + ip + tcp + payload
        out += struct.pack("!IIII", index, 0, len(frame), len(frame)) + frame
    return out


_TSHARK_FIELDS = (
    "frame.number",
    "seanchai.errors",
    "seanchai.rule",
    "seanchai.document",
    "seanchai.reference",
    "seanchai.url",
    "seanchai.explorer",
    "seanchai.corpus",
)


def _tshark(plugin: Path, capture: Path, *options: str) -> dict[int, dict]:
    """Each frame's seanchai fields, as tshark shows them through `plugin`."""
    fields = [arg for each in _TSHARK_FIELDS for arg in ("-e", each)]
    command = ["tshark", "-n", "-r", str(capture), "-X", f"lua_script:{plugin}"]
    done = subprocess.run(
        [*command, *options, "-T", "json", *fields],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Lua" not in done.stderr, done.stderr
    return {
        int(each["_source"]["layers"]["frame.number"][0]): each["_source"]["layers"]
        for each in json.loads(done.stdout)
    }


@pytest.fixture(scope="module")
def plugin(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("plugin") / "seanchai_diameter.lua"
    return _rules(out)


@pytest.fixture(scope="module")
def capture(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("capture") / "cx.pcap"
    out.write_bytes(_pcap([good_uar(), bad_uar(), error_uaa(), good_dwr()]))
    return out


_DWR_AT = "#rfc6733/5.5.1?name=Device-Watchdog-Request"


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_reports_through_the_plugin(plugin, capture):
    frames = _tshark(plugin, capture)

    assert frames[1]["seanchai.errors"] == ["0"]
    assert int(frames[2]["seanchai.errors"][0]) >= 3
    assert "avp-missing" in frames[2]["seanchai.rule"]
    assert frames[3]["seanchai.errors"] == ["0"]
    assert frames[4]["seanchai.document"] == ["RFC6733"]
    # The command's definition, then each finding's rule, beneath it. Its
    # Auth-Session-State 7 breaks TS 29.229's interpreted range too (clause
    # 5.3), which 3GPP2 X.S0013-006's print of the UAR under the same
    # application reads none of; interpreted rules do not rank one
    # document's print against another's, so the message is held to TS
    # 29.229's, which TS 29.230 allocates 16777216 to, its note counted.
    assert frames[2]["seanchai.document"] == ["TS29.229"]
    assert frames[2]["seanchai.reference"][0].startswith("TS 29.229 clause 6.1.1,")
    assert "constraint-range" in frames[2]["seanchai.rule"]
    assert "RFC 6733 section 4.3.1, page 44" in frames[2]["seanchai.reference"]
    assert frames[2]["seanchai.url"][0].startswith("https://www.etsi.org/")
    assert (
        "https://www.rfc-editor.org/rfc/rfc6733.html#section-4.3.1"
        in frames[2]["seanchai.url"]
    )
    assert frames[4]["seanchai.explorer"] == [wireshark.EXPLORER + _DWR_AT]


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_the_explorer_preference_moves_or_drops_the_site_links(plugin, capture):
    moved = _tshark(
        plugin, capture, "-o", "seanchai.explorer_url:http://example.test/x/"
    )
    dropped = _tshark(plugin, capture, "-o", "seanchai.explorer_url:")

    assert moved[4]["seanchai.explorer"] == ["http://example.test/x/" + _DWR_AT]
    assert all(
        each.startswith("http://example.test/x/#")
        for frame in moved.values()
        for each in frame.get("seanchai.explorer", [])
    )
    assert not any("seanchai.explorer" in frame for frame in dropped.values())
    assert dropped[2]["seanchai.url"] == moved[2]["seanchai.url"]


_EXPLORER_LINE = re.compile(r'^local EXPLORER = "[^"\\]*" -- seanchai:explorer$')


def _marked(text: str) -> list[str]:
    return [line for line in text.splitlines() if _EXPLORER_LINE.match(line)]


def test_the_plugin_holds_one_explorer_line_and_one_versions_line(plugin):
    text = plugin.read_text("utf-8")
    unlinked = wireshark.generate(explorer="").text

    assert _marked(text) == [
        f'local EXPLORER = "{wireshark.EXPLORER}" -- seanchai:explorer'
    ]
    assert _marked(unlinked) == ['local EXPLORER = "" -- seanchai:explorer']
    # Near the top, and nowhere else: the rules leave the address to it.
    head = text.splitlines()[:8]
    assert _marked("\n".join(head))
    assert text.count(wireshark.EXPLORER) == 1
    (versions,) = [line for line in head if line.startswith("-- seanchai:versions ")]
    built = dictionary.build(
        model.Model.installed(), corpus_version=corpus.Corpus.installed().version
    )
    said = f"seanchai {built.seanchai_version}, corpus {built.corpus_version}"
    assert versions == f"-- seanchai:versions {said}"
    assert f"corpus={generator.lua_string(said)}" in text
    assert wireshark.VERSIONS_LINE.findall(text) == [said]
    assert wireshark.EXPLORER_LINE.findall(text) == [wireshark.EXPLORER]


def test_the_plugin_is_written_as_utf8_with_lf_line_endings(plugin):
    # `seanchai wireshark-plugin -o` writes through `Plugin.write`. A CR would
    # keep a tool matching the marked line from finding it.
    data = plugin.read_bytes()

    assert b"\r" not in data
    assert data.decode("utf-8") == plugin.read_text("utf-8")
    assert re.search(rb'^local EXPLORER = "[^"\\]*" -- seanchai:explorer\n', data, re.M)


@pytest.mark.parametrize("address", ['https://x/"', "https://x/\\", "https://x/\n"])
def test_an_explorer_address_the_marked_line_cannot_hold_is_refused(address):
    with pytest.raises(wireshark.PluginError):
        wireshark.generate(explorer=address)

    done = CliRunner().invoke(
        main, ["wireshark-plugin", "--explorer", address, "-o", "out.lua"]
    )
    assert done.exit_code == 2
    assert "--explorer" in done.output


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_rewriting_the_explorer_line_moves_the_links(plugin, capture, tmp_path):
    rewritten = tmp_path / "seanchai_diameter.lua"
    # What a download page does: replace the one line, reading no Lua.
    lines = plugin.read_text("utf-8").splitlines(keepends=True)
    (index,) = [n for n, line in enumerate(lines) if _EXPLORER_LINE.match(line)]
    lines[index] = 'local EXPLORER = "https://mirror.test/e/" -- seanchai:explorer\n'
    rewritten.write_text("".join(lines), "utf-8")

    frames = _tshark(rewritten, capture)

    assert frames[4]["seanchai.explorer"] == ["https://mirror.test/e/" + _DWR_AT]
    assert (
        frames[4]["seanchai.corpus"] == _tshark(plugin, capture)[4]["seanchai.corpus"]
    )


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_diameter_uri_is_read_case_insensitively(lua):
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "for _, uri in ipairs({'AAA://Peer.Example.com:3868;transport=TCP',"
        " 'aaas://peer.example.com;protocol=diameter', 'http://peer'}) do\n"
        "  print(core.uri_problem(uri) or 'ok')\n"
        "end\n"
    )
    done = subprocess.run(
        [lua, "-e", script], check=True, capture_output=True, text=True
    )

    assert done.stdout.splitlines() == [
        "ok",
        "ok",
        "not aaa:// or aaas://",
    ]


def gx_ccr() -> bytes:
    # 3GPP-User-Location-Info with the M bit clear: a 3GPP RADIUS VSA, which
    # TS 29.212 clause 5.4.0 has re-used on Gx "with the exception that the
    # 'M' flag shall be set", over TS 29.061 table 9a's Must not (the carrying
    # document's own statement, BUILD-D ruling 1).
    return message(
        272,
        R | P,
        GX,
        avp(263, b"pcef.example.com;1;2"),
        avp(258, u32(GX)),
        avp(264, b"pcef.example.com"),
        avp(296, b"example.com"),
        avp(283, b"example.com"),
        avp(416, u32(1)),
        avp(415, u32(0)),
        avp(
            22,
            b"\x82\x02\xf8\x10\x00\x01\x02\xf8\x10\x00\x00\x00\x01",
            flags=0,
            vendor=TGPP,
        ),
    )


def rx_asr(destination: bytes = b"af.example.com") -> bytes:
    # No Abort-Cause, which TS 29.214 clause 5.6.7's ASR requires.
    return message(
        274,
        R | P,
        RX,
        avp(263, b"pcrf.example.com;1;2"),
        avp(264, b"pcrf.example.com"),
        avp(296, b"example.com"),
        avp(283, b"example.com"),
        avp(293, destination),
        avp(258, u32(RX)),
    )


def sta_aaa() -> bytes:
    # TS 29.273 clause 5.2.2.3.4's AAA with Subscription-Id under the M bit,
    # which TS 29.273 re-uses from RFC 4006 with "Must not" in table
    # 5.2.3.1/2's M-bit column, where RFC 4006 section 8's AVP table puts M in
    # Must.
    subscription = avp(450, u32(1)) + avp(444, b"user@example.com")
    return message(
        265,
        P,
        STA,
        avp(263, b"aaa.example.com;1;2"),
        avp(258, u32(STA)),
        avp(268, u32(2001)),
        avp(264, b"aaa.example.com"),
        avp(296, b"example.com"),
        avp(274, u32(1)),
        avp(443, subscription),
    )


def _cited(result: dict, rule: str) -> list[dict]:
    return [
        reference
        for (_, each, _), reference in zip(
            result["findings"], result["cited"], strict=True
        )
        if each == rule
    ]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_each_finding_cites_where_its_rule_is_written(lua, rules, tmp_path):
    long_dwr = bytearray(good_dwr())
    long_dwr[3] += 4  # the header claims 4 octets the message lacks

    ccr, asr, dwr, aaa, empty, short = _validate(
        lua,
        rules,
        tmp_path,
        gx_ccr(),
        rx_asr(),
        bytes(long_dwr),
        sta_aaa(),
        rx_asr(destination=b""),
        good_dwr()[:12],
    )

    # A flag rule: the clause of the carrying document stating it.
    (flag,) = _cited(ccr, "flag-must")
    assert flag == {
        "document": "TS29.212",
        "clause": "5.4.0",
        "page": "181",
        "table": None,
        "url": "https://www.etsi.org/deliver/etsi_ts/129200_129299/129212"
        "/19.01.00_60/ts_129212v190100p.pdf#page=181",
        "explorer": "https://sliva0.github.io/seanchai-explorer/#29212-j10/5.4.0"
        "?name=3GPP-User-Location-Info",
        "shows": None,
        "text": "TS 29.212 clause 5.4.0, page 181",
    }
    assert any(
        text.endswith(": M bit clear, must be set [TS 29.212 5.4.0]")
        for _, _, text in ccr["findings"]
    )
    # A flag rule a re-used row's M-bit cell states: that row, not the
    # origin's AVP table, which says the opposite.
    assert aaa["document"] == "TS29.273"
    (m_bit,) = [
        reference
        for (_, rule, text), reference in zip(
            aaa["findings"], aaa["cited"], strict=True
        )
        if rule == "flag-must-not" and text.startswith("Subscription-Id: M bit")
    ]
    assert m_bit is not None
    assert m_bit["document"] == "TS29.273" != "RFC4006"
    assert (m_bit["clause"], m_bit["table"], m_bit["page"]) == (
        "5.2.3.1",
        "5.2.3.1/2",
        "71",
    )
    assert m_bit["text"] == "TS 29.273 clause 5.2.3.1, table 5.2.3.1/2, page 71"
    # A body's rule: the command's ABNF, which the command line cites too.
    assert asr["document"] == "TS29.214"
    missing = _cited(asr, "avp-missing")
    assert missing and all(each == asr["reference"] for each in missing)
    assert asr["reference"] == {
        "document": "TS29.214",
        "clause": "5.6.7",
        "page": "76",
        "table": None,
        "url": "https://www.etsi.org/deliver/etsi_ts/129200_129299/129214"
        "/19.03.00_60/ts_129214v190300p.pdf#page=76",
        "explorer": "https://sliva0.github.io/seanchai-explorer/#29214-j30/5.6.7"
        "?name=AS-Request",
        "shows": None,
        "text": "TS 29.214 clause 5.6.7, page 76",
    }
    # Framing: RFC 6733's section, at its anchor. The corpus places nothing
    # in section 3, so the explorer shows the command's definition instead.
    (length,) = _cited(dwr, "header-length")
    assert length == {
        "document": "RFC6733",
        "clause": "3",
        "page": "34",
        "table": None,
        "url": "https://www.rfc-editor.org/rfc/rfc6733.html#section-3",
        "explorer": wireshark.EXPLORER + _DWR_AT,
        "shows": "Device-Watchdog-Request, RFC 6733 section 5.5.1",
        "text": "RFC 6733 section 3, page 34",
    }
    # With no command to show, the document.
    (truncated,) = _cited(short, "header-truncated")
    assert truncated["explorer"] == wireshark.EXPLORER + "#rfc6733"
    assert truncated["shows"] == "RFC 6733"
    # A data format: RFC 6733 section 4.3.1, which the explorer cannot show,
    # so it shows where the AVP's type is stated.
    (identity,) = _cited(empty, "diameter-identity")
    assert identity == {
        "document": "RFC6733",
        "clause": "4.3.1",
        "page": "44",
        "table": None,
        "url": "https://www.rfc-editor.org/rfc/rfc6733.html#section-4.3.1",
        "explorer": wireshark.EXPLORER + "#rfc6733/6.5?name=Destination-Host",
        "shows": "Destination-Host, RFC 6733 section 6.5",
        "text": "RFC 6733 section 4.3.1, page 44",
    }


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
def test_an_empty_explorer_leaves_its_links_out(unlinked_rules, tmp_path):
    results = _validate(LUAS[-1], unlinked_rules, tmp_path, gx_ccr(), rx_asr())

    references = [
        each
        for result in results
        for each in (result["reference"], *result["cited"])
        if each is not None
    ]
    assert references
    assert all(each["explorer"] is None for each in references)
    assert all(each["url"] for each in references)


@pytest.fixture(scope="module")
def whole() -> tuple[corpus.Corpus, generator.Places, str]:
    """The rules for the whole corpus, with the places they cite."""
    books = corpus.Corpus.installed()
    engine = _engine.Engine(books)
    return books, engine.places, engine.text()


def test_every_reference_has_a_document_url_and_a_real_page(whole):
    _, places, rules = whole

    assert places.citations and places.documents
    for entry, _ in places.documents.values():
        assert entry.spec.link or entry.spec.transcribed, entry.path
    for _, clause, page, _, _ in places.citations:
        assert clause
        assert page is None or (isinstance(page, int) and page > 0)
    # Every reading, command print and error form the rules hold cites a
    # place: an `at` of its own, beside its rules and flag entries. A table
    # whose text recurs is written once, as `S[n]`, and named where it does.
    shared = dict(
        line.split("=", 1) for line in rules.splitlines() if line.startswith("S[")
    )
    for line in rules.splitlines():
        if line.startswith(("avps[", "rs.prints[", "rs.forms[")):
            value = line.split("=", 1)[1]
            value = shared.get(value, value)
            own = value[1:-1]
            while (inner := re.sub(r"\{[^{}]*\}", "", own)) != own:
                own = inner
            assert re.search(r"(^|,)at=\d+(,|$)", own), line[:120]


def test_a_3gpp2_documents_pages_are_its_pdfs_and_linked_so(whole):
    """A 3GPP2 transcription's pages are its PDF's page indexes, as an ETSI
    PDF's are, not the numbers its footers print after front matter numbered
    apart, so its references link `#page=N` as any PDF's do: X.S0013-013's
    clause 5.4.1 prints page 22 and is the PDF's 30th."""
    books, _, _ = whole
    tgpp2 = [each for each in books if each.spec.specification.startswith("3GPP2 ")]
    assert len(tgpp2) == 4
    for entry in tgpp2:
        assert generator._link_kind(entry, str(entry.spec.transcribed)) == "pdf"
    (tx,) = [each for each in tgpp2 if each.spec.specification == "3GPP2 X.S0013-013"]
    pages = {
        section.source.section: section.source.page
        for section in tx.spec.sections
        if section.source is not None
    }
    assert pages["5.4.1"] == 30


_LUA_STRING = r'"((?:[^"\\]|\\.)*)"'
_READING = re.compile(
    r'^avps\["([^"]*)"\]=\{name="([^"]*)",.*?,flags=\{must="([MVP]*)",'
    r'should_not="([MVP]*)",must_not="([MVP]*)"\}'
    r"(?:,at=\d+)?(?:,flags_at=(\d+|\{[^}]*\}))?"
)
_DOC = re.compile(rf"^docs\[(\d+)\]=\{{{_LUA_STRING},{_LUA_STRING},{_LUA_STRING},")
_CITE = re.compile(
    rf"^cites\[(\d+)\]=\{{(\d+),{_LUA_STRING},(\d+|false)(?:,(?:false|{_LUA_STRING}))?"
)
_M_BIT = {"must": "MUST", "must_not": "MUST-NOT"}
_COLUMN = {"must": "must", "must_not": "must_not", "should_not": "should_not"}


def _says(section, name: str, letter: str, rule: str) -> list[bool]:
    """Whether each row of `section` for `name` that places `letter` puts it
    under `rule`, as the `.dad` file prints it."""
    said = []
    for row in section.rows:
        if row.name != name:
            continue
        if isinstance(section, ast.AvpTable):
            columns = [
                column
                for column in ("must", "may", "should_not", "must_not")
                if letter in {flag.value for flag in getattr(row.flag_rules, column)}
            ]
            said += [column == rule for column in columns]
        elif letter == "M" and row.m_bit is not None:
            said.append(row.m_bit.value == _M_BIT.get(rule))
    return said


def test_each_flag_rule_cites_a_place_that_states_it(whole):
    # Read back from the rules' text and checked against the parsed `.dad`
    # files: a cited table's rows for the name agree with every reported
    # rule, an IETF V under Must not no row places cites RFC 6733 section
    # 4.1.1, and anything else cites a clause with no table.
    books, _, rules = whole
    by_stem = {entry.path.stem: entry for entry in books}
    docs: dict[str, corpus.Entry] = {}
    cites: dict[str, tuple[corpus.Entry, str, int | None, str | None]] = {}
    readings = []
    for line in rules.splitlines():
        if found := _DOC.match(line):
            docs[found[1]] = by_stem[found[4]]
        elif found := _CITE.match(line):
            page = None if found[4] == "false" else int(found[4])
            cites[found[1]] = (docs[found[2]], found[3], page, found[5])
        elif line.startswith("avps["):
            found = _READING.match(line)
            assert found, line[:160]
            readings.append(found.groups())
    counts = {"row": 0, "default": 0, "clause": 0}
    for identity, name, must, should_not, must_not, flags_at in readings:
        reported = [
            (letter, rule)
            for rule, letters in (
                ("must", must),
                ("must_not", must_not),
                ("should_not", should_not),
            )
            for letter in letters
        ]
        if not reported:
            continue
        assert flags_at, identity
        if flags_at.startswith("{"):
            numbers = dict(each.split("=") for each in flags_at[1:-1].split(","))
        else:
            numbers = {letter: flags_at for letter, _ in reported}
        for letter, rule in reported:
            entry, clause, page, table = cites[numbers[letter]]
            said = [
                agrees
                for section in entry.spec.sections
                if isinstance(section, ast.AvpTable | ast.ReusedAvps)
                and (section.source.section, section.source.page, section.table)
                == (clause, page, table)
                for agrees in _says(section, name, letter, _COLUMN[rule])
            ]
            where = (identity, letter, rule, entry.reference, clause, table)
            if said:
                assert all(said), where
                counts["row"] += 1
            elif (entry.reference, clause) == ("RFC6733", "4.1.1"):
                assert (letter, rule) == ("V", "must_not"), where
                assert identity.startswith("0:"), where
                counts["default"] += 1
            else:
                assert table is None, where
                counts["clause"] += 1
    assert counts["row"] > 0
    print(f"flag rules cited: {counts}")


def _odd_messages() -> list[bytes]:
    """Messages breaking, between them, most rules the core checks."""
    padded = bytearray(avp(264, b"peer.example.co"))
    padded[-1] = 1  # a nonzero padding octet
    reserved = avp(296, b"example.com", flags=M | 0x01)
    # An answer with the T bit, and the E bit with a Result-Code of success.
    answer_t = message(
        280, E | 0x10, 0, avp(264, b"p.example.com"), avp(268, u32(2001))
    )
    return [
        good_dwr()[:12],
        message(280, R, 0, bytes(padded), reserved, avp(9999, b"", flags=M)),
        message(280, R, 0, avp(9998, b"", flags=0), avp(1, b"\xff")),
        message(999, R, 0),
        answer_t,
        error_uaa()[:-1],
        bad_uar(),
        failed_uaa(b""),
        gx_ccr(),
        rx_asr(destination=b""),
        sta_aaa(),
    ]


# No document defines what these report, so they cite nothing.
_UNCITED = {"unknown-command", "unknown-avp"}


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
def test_every_finding_has_an_explorer_link(rules, tmp_path):
    results = _validate(LUAS[-1], rules, tmp_path, *_odd_messages())

    seen = set()
    for result in results:
        for (_, rule, text), reference in zip(
            result["findings"], result["cited"], strict=True
        ):
            seen.add(rule)
            if rule in _UNCITED:
                assert reference is None, text
                continue
            assert reference and reference["explorer"], (rule, text)
            assert reference["explorer"].startswith(wireshark.EXPLORER + "#")
    assert (
        seen
        >= {
            "header-truncated",
            "header-length",
            "header-t-bit",
            "avp-padding",
            "avp-reserved-flags",
            "avp-missing",
            "unknown-mandatory",
            "utf8",
            "diameter-identity",
            "flag-must",
            "flag-must-not",
            "e-bit-unexpected",
        }
        | _UNCITED
    )


_EVERY_CITE = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local explorer = arg[3]
local missing = 0
local command = { at = nil, name = "X" }
for index = 4, #arg do
  local rule = arg[index]
  local cites = { false }
  for number in pairs(rules.cites) do
    cites[#cites + 1] = number
  end
  for _, cite in ipairs(cites) do
    for _, known in ipairs({ false, true }) do
      local found = { rule = rule, cite = cite or nil, cite_name = "X" }
      local result = { findings = { found } }
      if known then
        command.at = cite or nil
        result.command = command
      end
      core.cited(rules, result, { explorer = explorer })
      if found.reference and not found.reference.explorer then
        missing = missing + 1
        io.write(rule, " ", tostring(cite), "\\n")
      elseif not found.reference and cite then
        io.write("unread ", rule, " ", tostring(cite), "\\n")
      end
    end
  end
end
io.write("missing ", missing, "\\n")
"""


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
def test_no_finding_citing_any_place_lacks_an_explorer_link(whole, tmp_path):
    # Every rule core.lua can report, citing each place the whole corpus's
    # rules hold, or none (a base check fills in its RFC 6733 section), with
    # and without a command: wherever a reference is given, so is an
    # explorer link.
    _, _, chunk = whole
    kinds = sorted(
        set(
            re.findall(
                r'(?:ERROR|WARN|NOTE|severity), "([a-z0-9-]+)"', CORE.read_text()
            )
        )
    )
    assert len(kinds) > 30
    rules = tmp_path / "rules.lua"
    rules.write_text(chunk, "utf-8")
    script = tmp_path / "every.lua"
    script.write_text(_EVERY_CITE, "utf-8")
    done = subprocess.run(
        [LUAS[-1], str(script), str(CORE), str(rules), wireshark.EXPLORER, *kinds],
        check=True,
        capture_output=True,
        text=True,
    )

    assert done.stdout.splitlines() == ["missing 0"]


# TS 29.272's interpreted constraints, as S6a messages break them.
S6A = 16777251


def _s6a_base(origin: bytes) -> list[bytes]:
    return [
        avp(263, origin + b";1;2"),
        avp(260, avp(266, u32(TGPP)) + avp(258, u32(S6A))),
        avp(277, u32(1)),
        avp(264, origin + b".example.com"),
        avp(296, b"example.com"),
    ]


def s6a_ulr(visited: bytes, sgsn: bytes = b"\x21\x43\xf5") -> bytes:
    return message(
        316,
        R | P,
        S6A,
        *_s6a_base(b"mme"),
        avp(283, b"example.com"),
        avp(1, b"001010123456789"),
        avp(1032, u32(1004), vendor=TGPP),
        avp(1405, u32(0), vendor=TGPP),
        avp(1407, visited, vendor=TGPP),
        avp(1489, sgsn, vendor=TGPP),
    )


def s6a_ula(result: int) -> bytes:
    return message(
        316,
        P,
        S6A,
        avp(263, b"mme;1;2"),
        avp(260, avp(266, u32(TGPP)) + avp(258, u32(S6A))),
        avp(268, u32(result)),
        avp(277, u32(1)),
        avp(264, b"hss.example.com"),
        avp(296, b"example.com"),
        avp(1406, u32(0), vendor=TGPP),
    )


def s6a_dsr(flags: int, context: int) -> bytes:
    return message(
        320,
        R | P,
        S6A,
        *_s6a_base(b"hss"),
        avp(293, b"mme.example.com"),
        avp(283, b"example.com"),
        avp(1, b"001010123456789"),
        avp(1421, u32(flags), vendor=TGPP),
        avp(1423, u32(context), vendor=TGPP),
    )


def _constraint_findings(result: dict) -> list[tuple[str, str]]:
    return [
        (rule, text)
        for kind, rule, text in result["findings"]
        if rule.startswith("constraint-") and kind == "note"
    ]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_interpreted_constraints_are_checked_and_cited(lua, rules, tmp_path):
    clean = _validate(
        lua,
        rules,
        tmp_path,
        s6a_ulr(b"\x62\xf2\x10"),
        s6a_ula(2001),
        s6a_dsr(1 << 3, 5),
    )
    broken_plmn, broken_sgsn, failed_ula, broken_dsr = _validate(
        lua,
        rules,
        tmp_path,
        s6a_ulr(b"\x62\xe2\x10"),
        s6a_ulr(b"\x62\xf2\x10", sgsn=b"\x21\xf3\x65"),
        s6a_ula(5001),
        s6a_dsr(1, 0),
    )

    for result in clean:
        assert _constraint_findings(result) == [], result
    ((rule, text),) = _constraint_findings(broken_plmn)
    assert rule == "constraint-encoding"
    assert text == (
        "Visited-PLMN-Id: MNC digit 3 is neither a digit nor the '1111' filler"
        " [TS 29.272 7.3.9, interpreted]"
    )
    cited = _cited(broken_plmn, "constraint-encoding")
    assert [(each["clause"], each["page"]) for each in cited] == [("7.3.9", "103")]
    assert [rule for rule, _ in _constraint_findings(broken_sgsn)] == [
        "constraint-encoding"
    ]
    # RFC 6733 section 7.1.5's Failed-AVP holds in S6a's answers too:
    # DIAMETER_AVP_UNSUPPORTED (5001) without one breaks it.
    failed = dict(_constraint_findings(failed_ula))
    assert sorted(failed) == ["constraint-present-if", "constraint-requires"]
    assert "Result-Code = DIAMETER_SUCCESS" in failed["constraint-requires"]
    assert failed["constraint-present-if"].startswith("ULA: missing Failed-AVP")
    assert sorted(rule for rule, _ in _constraint_findings(broken_dsr)) == [
        "constraint-exclude",
        "constraint-requires",
    ]
    (table,) = {each["table"] for each in _cited(broken_dsr, "constraint-exclude")}
    assert table == "5.2.2.2.1/1"
    # A predicate names the member it is of, the conditions after it.
    assert sorted(text for _, text in _constraint_findings(broken_dsr))[1] == (
        "Context-Identifier: not allowed without DSR-Flags bit"
        ' "PDN subscription contexts Withdrawal" or "PDP contexts Withdrawal"'
        " [TS 29.272 5.2.2.2.1, interpreted]"
    )


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_finding_line_names_its_place_shortened_and_its_source(lua, rules):
    # A path past one parent keeps its last two names; an interpreted rule
    # says so after its source; a list of more than three members is cut
    # short on the line and given whole for the expert info.
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        f"local rules = dofile({json.dumps(str(rules))})\n"
        "local deep = { rule = 'constraint-encoding', severity = 'note',\n"
        "  interpreted = true, message = 'not x', path = 'A > B > C > D' }\n"
        "local near = { rule = 'avp-missing', severity = 'error',\n"
        "  message = 'missing E', path = 'A > B' }\n"
        "local top = { rule = 'avp-truncated', severity = 'error', message = 'm' }\n"
        "local long = { rule = 'constraint-members', severity = 'note',\n"
        "  interpreted = true, message = 'short', detail = 'whole', path = 'G' }\n"
        "local found = { deep, near, top, long }\n"
        "core.cited(rules, { findings = found, label = 'ULR' }, {})\n"
        "for _, each in ipairs({ deep, near, top, long }) do\n"
        "  print(each.line)\n"
        "end\n"
        "print(long.full)\n"
    )
    done = subprocess.run(
        [lua, "-e", script], check=True, capture_output=True, text=True
    )

    assert done.stdout.splitlines() == [
        "… > C > D: not x [interpreted]",
        "A > B: missing E",
        "ULR: m [RFC 6733 4.1]",
        "G: short [interpreted]",
        "G: whole [interpreted]",
    ]


_PLACES = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
for index = 3, #arg do
  local result = core.validate(rules, unhex(arg[index]), {})
  for _, each in ipairs(result.findings) do
    print(table.concat({ each.severity, each.rule, each.offset, each.length,
      each.path, each.line }, "\\t"))
  end
end
"""


def _places(lua: str, rules: Path, tmp_path: Path, pdu: bytes) -> list[tuple]:
    """Each finding of `pdu` as (severity, rule, offset, length, path, line)."""
    runner = tmp_path / "places.lua"
    runner.write_text(_PLACES, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(rules), pdu.hex()],
        check=True,
        capture_output=True,
        text=True,
    )
    return [
        (severity, rule, int(offset), int(length), path, line)
        for severity, rule, offset, length, path, line in (
            each.split("\t") for each in done.stdout.splitlines()
        )
    ]


def _spans(pdu: bytes, first: int = 20, last: int | None = None) -> list[tuple]:
    """The AVPs of a run of `pdu`, each (code, offset, span), its span the
    AVP with its padding, as Wireshark's Diameter tree spans it."""
    last = len(pdu) if last is None else last
    found = []
    while first < last:
        code = int.from_bytes(pdu[first : first + 4])
        length = int.from_bytes(pdu[first + 5 : first + 8])
        span = min(length + -length % 4, last - first)
        found.append((code, first, span))
        first += span
    return found


def _inside(pdu: bytes, span: tuple) -> list[tuple]:
    """The members of the vendor-specific grouped AVP at `span`."""
    _, offset, octets = span
    return _spans(pdu, offset + 12, offset + octets)


def _features(*, vendor_flags: int = M, listed: bool = True, flags: int = 0) -> bytes:
    inner = avp(266, u32(TGPP), flags=vendor_flags) + avp(629, u32(1), vendor=TGPP)
    if listed:
        inner += avp(630, u32(1), vendor=TGPP)
    return avp(628, inner, vendor=TGPP, flags=flags)


def several_uar(origin: bytes = b"icscf.example.com") -> bytes:
    """A UAR with three Supported-Features, the first with a reserved flag,
    the second without its Feature-List, the third's Vendor-Id without the M
    bit; two Public-Identity, one allowed; no User-Name; and the one
    Visited-Network-Identifier without the M bit."""
    session, application, auth, _, realm = _base()
    return message(
        300,
        R | P,
        CX,
        session,
        application,
        auth,
        avp(264, origin),
        realm,
        avp(283, b"example.com"),
        _features(flags=0x01),
        _features(listed=False),
        _features(vendor_flags=0),
        avp(601, b"sip:user@example.com", vendor=TGPP),
        avp(601, b"sip:other@example.com", vendor=TGPP),
        avp(600, b"example.com", vendor=TGPP, flags=0),
    )


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_finding_names_its_instance_and_sits_on_its_octets(lua, rules, tmp_path):
    """Among several AVPs of one identity a path numbers each, from 1, the
    finding's own AVP as its parents; a sole one is named alone. A finding is
    on the octets of the AVP instance it is about, padding and all; one about
    what a grouped AVP lacks on that AVP's, and about what the message lacks
    on the message's."""
    pdu = several_uar()
    found = {
        (rule, path): (offset, length)
        for _, rule, offset, length, path, _ in _places(lua, rules, tmp_path, pdu)
    }
    top = _spans(pdu)
    features = [each for each in top if each[0] == 628]
    identities = [each for each in top if each[0] == 601]
    (visited,) = [each for each in top if each[0] == 600]
    vendor_id = _inside(pdu, features[2])[0]

    def at(span: tuple) -> tuple[int, int]:
        return span[1], span[2]

    assert found[("avp-reserved-flags", "Supported-Features[1]")] == at(features[0])
    assert found[("avp-missing", "Supported-Features[2]")] == at(features[1])
    assert found[("flag-must", "Supported-Features[3] > Vendor-Id")] == at(vendor_id)
    assert found[("avp-occurrences", "Public-Identity[2]")] == at(identities[1])
    assert found[("flag-must", "Visited-Network-Identifier")] == at(visited)
    assert found[("avp-missing", "UAR")] == (0, len(pdu))
    # Every finding's octets are those of an AVP instance of the message, or
    # the message's.
    instances = {at(each) for each in top}
    for each in features:
        instances |= {at(member) for member in _inside(pdu, each)}
    assert set(found.values()) <= instances | {(0, len(pdu))}


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_puts_each_finding_on_its_avps_octets(plugin, tmp_path):
    """Each finding, and its expert info, spans the octets of the AVP
    Wireshark's own Diameter tree draws for the instance, so selecting it marks
    that AVP; one about what the message lacks spans the message. The expert
    info sits on the finding's line or on the item spanning the same octets
    (`test_tshark_puts_expert_info_on_wiresharks_own_items`)."""
    capture = tmp_path / "several.pcap"
    capture.write_bytes(_pcap([several_uar()]))
    done = subprocess.run(
        [
            "tshark",
            "-n",
            "-r",
            str(capture),
            "-X",
            f"lua_script:{plugin}",
            "-T",
            "pdml",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    fields = list(ElementTree.fromstring(done.stdout).iter("field"))

    def span(field: ElementTree.Element) -> tuple[int, int]:
        return int(field.get("pos", "0")), int(field.get("size", "0"))

    avps = {span(each) for each in fields if each.get("name") == "diameter.avp"}
    (pdu,) = [
        (int(each.get("pos", "0")), int(each.get("size", "0")))
        for each in ElementTree.fromstring(done.stdout).iter("proto")
        if each.get("name") == "diameter"
    ]
    findings = [each for each in fields if each.get("name") == "seanchai.finding"]
    # "Error: place: problem [source]", the place holding no ": ".
    places = {each.get("show", "").split(": ")[1]: span(each) for each in findings}
    assert len(findings) >= 6
    held = [span(item) for item, _ in _held(ElementTree.fromstring(done.stdout))]
    assert sorted(held) == sorted(span(each) for each in findings)
    for each in findings:
        assert span(each) in avps | {pdu}, each.get("show")
    assert places["Supported-Features[3] > Vendor-Id"] in avps
    assert places["Supported-Features[2]"] in avps
    assert places["Public-Identity[2]"] in avps
    assert places["UAR"] == pdu


# The plugin's expert infos (`plugin.lua`'s `experts`).
_EXPERTS = {
    "seanchai.violation",
    "seanchai.warning",
    "seanchai.note",
    "seanchai.interpreted",
    "seanchai.flag_preferred",
    "seanchai.other_interpreted",
}

# Whether a post-dissector can walk the tree, found as the plugin finds it.
_NAVIGATION_PROBE = """\
local ok, found = pcall(function() return rawget(TreeItem, "children") ~= nil end)
print((ok and found) and "seanchai-probe: navigable" or "seanchai-probe: flat")
"""


@pytest.fixture(scope="module")
def navigable(tmp_path_factory) -> bool:
    """Whether the tshark on PATH lets a post-dissector walk the tree and add
    to the items another dissector drew (Wireshark 4.7 and later; 5.0 the
    first stable release), found by the methods, as the plugin finds it."""
    work = tmp_path_factory.mktemp("probe")
    probe = work / "probe.lua"
    probe.write_text(_NAVIGATION_PROBE, "utf-8")
    capture = work / "dwr.pcap"
    capture.write_bytes(_pcap([good_dwr()]))
    done = subprocess.run(
        ["tshark", "-n", "-r", str(capture), "-X", f"lua_script:{probe}", "-q"],
        check=True,
        capture_output=True,
        text=True,
    )
    return "seanchai-probe: navigable" in done.stdout


def _held(packet: ElementTree.Element) -> list[tuple[ElementTree.Element, str]]:
    """Each of the plugin's expert infos in `packet`: the item holding it and
    its text."""
    return [
        (item, said.get("showname", ""))
        for item in packet.iter()
        for expert in item
        if expert.get("name") == "_ws.expert"
        for said in expert
        if said.get("name") in _EXPERTS
    ]


def _pdml(
    plugin: Path, capture: Path, *options: str, before: tuple[Path, ...] = ()
) -> ElementTree.Element:
    """The capture's PDML through `plugin`, after the scripts `before`."""
    done = subprocess.run(
        [
            "tshark",
            "-n",
            "-r",
            str(capture),
            *(arg for each in before for arg in ("-X", f"lua_script:{each}")),
            "-X",
            f"lua_script:{plugin}",
            # The cut message is dissected as it stands, not held back for
            # the rest of its octets.
            "-o",
            "tcp.desegment_tcp_streams:FALSE",
            *options,
            "-T",
            "pdml",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Lua" not in done.stderr, done.stderr
    return ElementTree.fromstring(done.stdout)


def nested_ula() -> bytes:
    """An S6a ULA whose Subscription-Data holds two APN-Configurations: the
    first's Priority-Level, five grouped AVPs deep, with a reserved flag set,
    the second without its Service-Selection."""
    arp = avp(
        1034,
        avp(1046, u32(1), vendor=TGPP, flags=0x01)
        + avp(1047, u32(1), vendor=TGPP, flags=0)
        + avp(1048, u32(1), vendor=TGPP, flags=0),
        vendor=TGPP,
        flags=0,
    )
    qos = avp(1431, avp(1028, u32(9), vendor=TGPP) + arp, vendor=TGPP)
    first = avp(
        1430,
        avp(1423, u32(1), vendor=TGPP)
        + avp(1456, u32(0), vendor=TGPP)
        + avp(493, b"internet")
        + qos,
        vendor=TGPP,
    )
    second = avp(
        1430,
        avp(1423, u32(2), vendor=TGPP) + avp(1456, u32(0), vendor=TGPP),
        vendor=TGPP,
    )
    profile = avp(
        1429,
        avp(1423, u32(1), vendor=TGPP)
        + avp(1428, u32(0), vendor=TGPP)
        + first
        + second,
        vendor=TGPP,
    )
    return message(
        316,
        P,
        S6A,
        avp(263, b"mme;1;2"),
        avp(260, avp(266, u32(TGPP)) + avp(258, u32(S6A))),
        avp(268, u32(2001)),
        avp(277, u32(1)),
        avp(264, b"hss.example.com"),
        avp(296, b"example.com"),
        avp(1406, u32(0), vendor=TGPP),
        avp(1400, profile, vendor=TGPP),
    )


def _rows(
    packet: ElementTree.Element,
) -> tuple[dict[tuple[int, int], ElementTree.Element], ElementTree.Element]:
    """The packet's AVP items by their (offset, length), each drawn once,
    and its Diameter message item."""

    def span(field: ElementTree.Element) -> tuple[int, int]:
        return int(field.get("pos", "0")), int(field.get("size", "0"))

    drawn: dict[tuple[int, int], list[ElementTree.Element]] = {}
    for each in packet.iter("field"):
        if each.get("name") == "diameter.avp":
            drawn.setdefault(span(each), []).append(each)
    (message_item,) = [
        each for each in packet.iter("proto") if each.get("name") == "diameter"
    ]
    return {key: items[0] for key, items in drawn.items() if len(items) == 1}, (
        message_item
    )


def _expected_holders(
    packet: ElementTree.Element, navigable: bool
) -> list[ElementTree.Element]:
    """The item each finding's expert info belongs on: its own line where the
    tree cannot be walked; else the Diameter message's item for one spanning
    the message or within its header, the one AVP item spanning its octets,
    or, there being none, its line."""
    rows, message_item = _rows(packet)
    start = int(message_item.get("pos", "0"))
    size = int(message_item.get("size", "0"))
    holders = []
    for each in packet.iter("field"):
        if each.get("name") not in {"seanchai.finding", "seanchai.other_finding"}:
            continue
        at = (int(each.get("pos", "0")), int(each.get("size", "0")))
        if not navigable:
            holders.append(each)
        elif at == (start, size) or at[0] + at[1] <= start + 20:
            holders.append(message_item)
        else:
            holders.append(rows.get(at, each))
    return holders


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_puts_expert_info_on_wiresharks_own_items(plugin, navigable, tmp_path):
    """Where the tshark can walk the tree (Wireshark 4.7 and later), each
    finding's expert info sits on the AVP item Wireshark's own Diameter
    dissector drew for it, matched by its octets: five grouped AVPs deep, on
    the second of two APN-Configurations or Public-Identities and not the
    first, a member's absence on its grouped AVP and the message's on the
    Diameter item, as the header's of a message cut short, whose cut AVP,
    drawn by no item, keeps it on its line. Each expert info is told once,
    and the subtree keeps every finding, its counts and fields as before; the
    preference off keeps the expert info on the lines. Before 4.7 it is on
    the lines, as ever."""
    if not navigable:
        pytest.skip(
            "the tshark on PATH cannot walk the tree (before Wireshark 4.7);"
            " CI installs no tshark (docs/development.md#tests)"
        )
    good = good_uar()
    cut = good[: len(good) - 10]
    capture = tmp_path / "rows.pcap"
    capture.write_bytes(_pcap([nested_ula(), several_uar(), cut]))
    shown = _pdml(plugin, capture)
    flat = _pdml(plugin, capture, "-o", "seanchai.avp_experts:FALSE")
    nested, several, short = shown.iter("packet")

    for packet in (nested, several, short):
        held = [item for item, _ in _held(packet)]
        expected = _expected_holders(packet, navigable=True)
        assert sorted(map(id, held)) == sorted(map(id, expected))
    for packet in flat.iter("packet"):
        held = [item for item, _ in _held(packet)]
        assert sorted(map(id, held)) == sorted(
            map(id, _expected_holders(packet, navigable=False))
        )

    def holder(packet: ElementTree.Element, text: str) -> ElementTree.Element:
        (item,) = [item for item, said in _held(packet) if text in said]
        return item

    def depth(packet: ElementTree.Element, item: ElementTree.Element) -> int:
        parents = {child: parent for parent in packet.iter() for child in parent}
        count = 0
        while item in parents:
            item = parents[item]
            count += item.get("name") == "diameter.avp"
        return count

    def start(packet: ElementTree.Element) -> int:
        return int(_rows(packet)[1].get("pos", "0"))

    pdu = nested_ula()
    (data,) = [each for each in _spans(pdu) if each[0] == 1400]
    (profile,) = _inside(pdu, data)
    configurations = [each for each in _inside(pdu, profile) if each[0] == 1430]

    deep = holder(nested, "Priority-Level: reserved flags set")
    assert deep.get("name") == "diameter.avp"
    assert depth(nested, deep) == 5
    second = holder(nested, "APN-Configuration[2]: missing Service-Selection")
    assert int(second.get("pos", "0")) == start(nested) + configurations[1][1]
    assert int(second.get("size", "0")) == configurations[1][2]

    identities = [each for each in _spans(several_uar()) if each[0] == 601]
    repeated = holder(several, "Public-Identity[2]: occurs 2 times")
    assert int(repeated.get("pos", "0")) == start(several) + identities[1][1]
    lacking = holder(several, "Supported-Features[2]: missing Feature-List")
    assert lacking.get("name") == "diameter.avp"
    assert holder(several, "UAR: missing User-Name").get("name") == "diameter"

    assert (
        holder(short, "Header: length 240, the message holds 230").get("name")
        == "diameter"
    )
    assert holder(short, "past the end of what holds it").get("name") == (
        "seanchai.finding"
    )

    # The subtree is as it was: every finding, count and field.
    def subtree(root: ElementTree.Element) -> list[list[tuple[str, str]]]:
        return [
            [
                (each.get("name", ""), each.get("show", ""))
                for each in proto.iter("field")
                if each.get("name", "").startswith("seanchai.")
                and each.get("name") not in _EXPERTS
            ]
            for proto in root.iter("proto")
            if proto.get("name") == "seanchai"
        ]

    assert subtree(shown) == subtree(flat)
    assert len(subtree(shown)) == 3


# A post-dissector loaded before the plugin's, drawing beneath each Diameter
# message item the AVPs of a byte-for-byte copy of the frame, from the octet
# OFFSET, of LENGTH octets: AVP items of another data source at the octets
# of the frame's own.
_GRAFT = """\
local graft = Proto("seanchai_test_graft", "A copy of the frame's AVPs")
local avps = Dissector.get("diameter_avps")
function graft.dissector(tvb, pinfo, tree)
  for item in tree:children("diameter") do
    local copy = tvb():bytes():tvb("A copy of the frame")
    avps:call(copy(OFFSET, LENGTH):tvb(), pinfo, item)
  end
end
register_postdissector(graft)
"""

# A dissector of TCP port 3868 drawing each message twice, at the top of the
# tree and beneath an item of its own, as a tunnel's would: two Diameter
# message items of one data source, offset and length.
_TWICE = """\
local twice = Proto("seanchai_test_twice", "A message drawn twice")
local diameter = Dissector.get("diameter")
function twice.dissector(tvb, pinfo, tree)
  local node = tree:add(twice, tvb())
  local pdu = tvb(0, tvb(1, 3):uint()):tvb()
  diameter:call(pdu, pinfo, tree)
  diameter:call(pdu, pinfo, node)
end
DissectorTable.get("tcp.port"):set(3868, twice)
"""


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_keeps_an_expert_off_an_item_of_another_data_source(
    plugin, navigable, tmp_path
):
    """REVIEW-M B3: an AVP Wireshark's dictionary draws no item for (a member
    of MDT-Configuration-NR, Event-Threshold-SINR, 128 beyond its 0 to 127),
    beside an item another dissector drew at its octets of a byte-for-byte
    copy of the frame, keeps its expert info on its line: an item of another
    data source is none of the message's, whatever its bytes."""
    if not navigable:
        pytest.skip("the tshark on PATH cannot walk the tree (before Wireshark 4.7)")
    sinr = avp(1721, u32(128), vendor=TGPP, flags=0)
    trace = avp(1458, avp(1720, sinr, vendor=TGPP, flags=0), vendor=TGPP)
    ula = message(
        316,
        P,
        S6A,
        avp(263, b"peer.example;1;2"),
        avp(268, u32(2001)),
        avp(264, b"peer.example"),
        avp(296, b"example.com"),
        avp(277, u32(1)),
        avp(1400, trace, vendor=TGPP, flags=0),
    )
    capture = tmp_path / "copy.pcap"
    capture.write_bytes(_pcap([ula]))
    # The ULA's octets begin after the 54 of Ethernet, IPv4 and TCP.
    offset = 54 + ula.index(sinr)
    graft = tmp_path / "graft.lua"
    graft.write_text(
        _GRAFT.replace("OFFSET", str(offset)).replace("LENGTH", str(len(sinr))),
        "utf-8",
    )
    (packet,) = _pdml(plugin, capture, before=(graft,)).iter("packet")

    drawn = [
        each
        for each in packet.iter("field")
        if each.get("name") == "diameter.avp"
        and (each.get("pos"), each.get("size")) == (str(offset), str(len(sinr)))
    ]
    assert len(drawn) == 1, "the copy's AVP is drawn, the frame's is not"
    (holder,) = [
        item for item, said in _held(packet) if "Event-Threshold-SINR: 128" in said
    ]
    assert holder.get("name") == "seanchai.finding"


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_keeps_the_experts_of_a_message_drawn_twice_on_the_lines(
    plugin, navigable, tmp_path
):
    """REVIEW-M B3: a message drawn twice, at the top of the tree and inside
    a tunnel's item, is no one item: each finding's expert info, both
    readings', stays on its line, none on the top level's message item."""
    if not navigable:
        pytest.skip("the tshark on PATH cannot walk the tree (before Wireshark 4.7)")
    capture = tmp_path / "twice.pcap"
    capture.write_bytes(_pcap([message(280, R, 0, avp(264, b"peer.example.com"))]))
    twice = tmp_path / "twice.lua"
    twice.write_text(_TWICE, "utf-8")
    (packet,) = _pdml(plugin, capture, before=(twice,)).iter("packet")

    assert (
        len([each for each in packet.iter("proto") if each.get("name") == "diameter"])
        == 2
    )
    held = _held(packet)
    assert [said for _, said in held if "missing Origin-Realm" in said]
    assert {item.get("name") for item, _ in held} == {"seanchai.finding"}


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_before_4_7_keeps_expert_info_on_the_lines(plugin, navigable, tmp_path):
    """Where the tshark cannot walk the tree (before Wireshark 4.7), each
    finding's expert info is on its line in the subtree, as it always was."""
    if navigable:
        pytest.skip("the tshark on PATH walks the tree (Wireshark 4.7 or later)")
    good = good_uar()
    capture = tmp_path / "rows.pcap"
    capture.write_bytes(_pcap([nested_ula(), several_uar(), good[: len(good) - 10]]))
    for packet in _pdml(plugin, capture).iter("packet"):
        held = [item for item, _ in _held(packet)]
        assert held
        assert all(item.get("name") == "seanchai.finding" for item in held)
        assert sorted(map(id, held)) == sorted(
            map(id, _expected_holders(packet, navigable=False))
        )


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_framing_finding_numbers_its_avp_among_the_run(lua, rules, tmp_path):
    """A finding parse_avps makes, before the body is read, numbers its AVP
    as the run's other findings do."""
    padded = bytearray(avp(264, b"peer.example.co"))
    padded[-1] = 1
    pdu = message(
        280,
        R,
        0,
        avp(264, b"peer.example.com"),
        bytes(padded),
        avp(296, b"example.com"),
    )
    found = [
        (rule, path, offset)
        for _, rule, offset, _, path, _ in _places(lua, rules, tmp_path, pdu)
    ]
    second = _spans(pdu)[1]

    assert ("avp-padding", "Origin-Host[2]", second[1]) in found


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_host_names_character_alone_is_a_warning(lua, rules, tmp_path):
    """RFC 6733 section 4.3.1 says "FQDN" and never lists its characters, and
    test tools name peers cx_emulator: such a character alone is a warning,
    while an empty label, beside it or not, is still an error, in a
    DiameterIdentity and a DiameterURI's host alike."""
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "for _, text in ipairs({'cx_emulator', 'cx_emulator..example.com',\n"
        "  'example..com'}) do\n"
        "  local problem, weak = core.identity_problem(text)\n"
        "  print(problem, tostring(weak))\n"
        "end\n"
        "for _, uri in ipairs({'aaa://cx_emulator.example.com;transport=tcp',\n"
        "  'aaa://cx_emulator.example.com:99999', 'aaa://a..b'}) do\n"
        "  local problem, weak = core.uri_problem(uri)\n"
        "  print(problem, tostring(weak))\n"
        "end\n"
    )
    done = subprocess.run(
        [lua, "-e", script], check=True, capture_output=True, text=True
    )
    shown = _places(lua, rules, tmp_path, good_uar_from(b"cx_emulator"))

    assert done.stdout.splitlines() == [
        "a character no host name holds\ttrue",
        "an empty label\tnil",
        "an empty label\tnil",
        "host: a character no host name holds\ttrue",
        "port above 65535\tnil",
        "host: an empty label\tnil",
    ]
    assert [(severity, rule, line) for severity, rule, _, _, _, line in shown] == [
        (
            "warn",
            "diameter-identity",
            "Origin-Host: a character no host name holds [RFC 6733 4.3.1]",
        )
    ]


def good_uar_from(origin: bytes) -> bytes:
    """`good_uar` sent by `origin`."""
    session, application, auth, _, realm = _base()
    return message(
        300,
        R | P,
        CX,
        session,
        application,
        auth,
        avp(264, origin),
        realm,
        avp(283, b"example.com"),
        avp(1, b"user@example.com"),
        avp(601, b"sip:user@example.com", vendor=TGPP),
        avp(600, b"example.com", vendor=TGPP),
    )


# TS 29.273's applications, each setting Feature-List-ID to 1 in a clause of
# its own (5.2.3.10 for STa, 7.2.3.2 for SWm).
SWM = 16777264


def _aar(application: int, vendor: int, list_id: int) -> bytes:
    features = (
        avp(266, u32(vendor))
        + avp(629, u32(list_id), vendor=TGPP)
        + avp(630, u32(1), vendor=TGPP)
    )
    return message(
        265,
        R | P,
        application,
        avp(263, b"aaa.example.com;1;2"),
        avp(258, u32(application)),
        avp(264, b"gw.example.com"),
        avp(296, b"example.com"),
        avp(283, b"example.com"),
        avp(1, b"001010123456789@example.com"),
        avp(628, features, vendor=TGPP),
    )


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_a_grouped_avps_rule_read_for_one_application_holds_there(lua, rules, tmp_path):
    """TS 29.273's Feature-List-ID 1, of the 3GPP list alone, is checked
    within Supported-Features in the messages of the application whose clause
    sets it, so an STa and an SWm AAR each break it once, citing their own
    clause, and another vendor's list numbered 2 breaks nothing."""
    sta, swm, vendor = _validate(
        lua,
        rules,
        tmp_path,
        _aar(STA, TGPP, 2),
        _aar(SWM, TGPP, 2),
        _aar(SWM, 9, 2),
    )
    for result, clause in ((sta, "5.2.3.10"), (swm, "7.2.3.2")):
        found = [
            text
            for rule, text in _constraint_findings(result)
            if "Feature-List" in text
        ]
        assert len(found) == 1, found
        assert found[0].startswith(
            "Supported-Features > Feature-List-ID: 2, but only 1"
        )
        assert [each["clause"] for each in _cited(result, "constraint-values")] == [
            clause
        ]
    assert not [text for _, text in _constraint_findings(vendor) if "Feature" in text]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_base_protocols_rules_on_every_answer_hold_in_each(lua, rules, tmp_path):
    """RFC 6733's "MUST NOT be present in answer messages" (section 6.5)
    holds in S6a's ULA, which TS 29.272 prints, and section 7.1.5's
    Failed-AVP in an <answer-message> with the E bit set."""
    destination = message(
        316,
        P,
        S6A,
        avp(263, b"mme;1;2"),
        avp(260, avp(266, u32(TGPP)) + avp(258, u32(S6A))),
        avp(268, u32(2001)),
        avp(277, u32(1)),
        avp(264, b"hss.example.com"),
        avp(296, b"example.com"),
        avp(293, b"mme.example.com"),
        avp(1406, u32(0), vendor=TGPP),
    )
    error = message(
        316,
        P | E,
        S6A,
        avp(263, b"mme;1;2"),
        avp(264, b"hss.example.com"),
        avp(296, b"example.com"),
        avp(268, u32(5004)),
    )
    # Two of them: broken by each alike, said once, without a number.
    twice = message(
        316,
        P,
        S6A,
        avp(263, b"mme;1;2"),
        avp(260, avp(266, u32(TGPP)) + avp(258, u32(S6A))),
        avp(268, u32(2001)),
        avp(277, u32(1)),
        avp(264, b"hss.example.com"),
        avp(296, b"example.com"),
        avp(293, b"mme.example.com"),
        avp(293, b"mme2.example.com"),
        avp(1406, u32(0), vendor=TGPP),
    )
    ula, answer, both = _validate(lua, rules, tmp_path, destination, error, twice)
    for each in (ula, both):
        absent = [f for f in _constraint_findings(each) if f[0] == "constraint-absent"]
        assert absent == [
            (
                "constraint-absent",
                "Destination-Host: not allowed [RFC 6733 6.5, interpreted]",
            )
        ]
    found = [
        text
        for rule, text in _constraint_findings(answer)
        if rule == "constraint-present-if"
    ]
    assert len(found) == 1 and "missing Failed-AVP" in found[0], found
    assert "[RFC 6733 7.1.5, interpreted]" in found[0]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_e_bit_is_held_to_the_result_codes_class(lua, rules, tmp_path):
    """RFC 6733 sections 7.1.3 to 7.2: a protocol error only with the E bit,
    a transient failure and a success only without it, and a permanent
    failure either way, section 7.1.5 letting an <answer-message> carry it
    with the E bit."""

    def answer(flags: int, code: int) -> bytes:
        return message(
            316,
            flags,
            S6A,
            avp(263, b"mme;1;2"),
            avp(264, b"hss.example.com"),
            avp(296, b"example.com"),
            avp(268, u32(code)),
            avp(279, avp(1, b"001010123456789")),
        )

    results = _validate(
        lua,
        rules,
        tmp_path,
        answer(P | E, 5004),
        answer(P, 3002),
        answer(P | E, 3002),
        answer(P | E, 4001),
        answer(P | E, 2001),
    )

    def e_bit(result: dict) -> set[str]:
        return {rule for _, rule, _ in result["findings"] if rule.startswith("e-bit")}

    assert [e_bit(each) for each in results] == [
        set(),
        {"e-bit-missing"},
        set(),
        {"e-bit-transient"},
        {"e-bit-unexpected"},
    ]
    (transient,) = _cited(results[3], "e-bit-transient")
    assert transient["clause"] == "7.1.4"


S6B = 16777272


def s6b_aar(*extra: bytes) -> bytes:
    """An S6b AA-Request, which TS 29.273 prints for PMIPv6, GTPv2 and
    DSMIPv6 (clause 9.2.2.2.1, read in clause 9.1.2.2.1) and for MIPv4 FACoA
    (clause 9.2.2.5.1, read in clause 9.1.2.6.1), their own rules apart."""
    return message(
        265,
        R | P,
        S6B,
        avp(263, b"aaa.example.com;1;2"),
        avp(258, u32(S6B)),
        avp(264, b"pgw.example.com"),
        avp(296, b"example.com"),
        avp(283, b"example.com"),
        avp(274, u32(2)),
        *extra,
    )


# MIP6-Agent-Info holding neither a home agent's address nor its host, which
# clause 9.1.2.2.1 wants one of and clause 9.1.2.6.1 does not. Both clauses
# want Visited-Network-Identifier with it.
_EMPTY_AGENT = avp(486, b"")

_READINGS_RUNNER = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local copies = tonumber(arg[3])
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
-- Each candidate printed `copies` more times, as further clauses, the rules
-- attached to it attached to each copy.
local rs = rules.rs
local copied = {}
for key, list in pairs(rs.by_key) do
  local more = {}
  for _, id in ipairs(list) do
    more[#more + 1] = id
    copied[id] = copied[id] or {}
    for copy = 1, copies do
      local again = copied[id][copy]
      if not again then
        again = {}
        for name, value in pairs(rs.prints[id]) do
          again[name] = value
        end
        again.id = #rs.prints + 1
        again.sec = again.sec .. "." .. copy
        rs.prints[again.id] = again
        for _, rule in pairs(rs.rules) do
          if rule.w.pr and rule.w.pr[id] then
            rule.w.pr[again.id] = true
          end
        end
        copied[id][copy] = again
      end
      more[#more + 1] = again.id
    end
  end
  rs.by_key[key] = more
end
for index = 4, #arg do
  local result = core.validate(rules, unhex(arg[index]), {})
  io.write("message ", result.command.section, " ", result.more_readings, "\\n")
  for _, each in ipairs(result.findings) do
    io.write("finding ", each.severity, " ", each.rule, " ", each.line, "\\n")
  end
  for _, reading in ipairs(result.other_readings) do
    io.write("reading ", reading.candidate.section, " ",
      reading.reference and reading.reference.text or "-", "\\n")
    for _, each in ipairs(reading.findings) do
      io.write("other ", each.severity, " ", each.rule, " ", each.offset, " ",
        each.length, " ", each.reference and each.reference.explorer or "-", " ",
        each.line, "\\n")
    end
  end
end
"""


def _readings(
    lua: str, rules: Path, tmp_path: Path, *messages: bytes, copies: int = 0
) -> list[dict]:
    """Each message's chosen print, its findings and its other readings, each
    candidate printed `copies` more times."""
    runner = tmp_path / "readings.lua"
    runner.write_text(_READINGS_RUNNER, "utf-8")
    done = subprocess.run(
        [lua, str(runner), str(CORE), str(rules), str(copies)]
        + [each.hex() for each in messages],
        check=True,
        capture_output=True,
        text=True,
    )
    results: list[dict] = []
    for line in done.stdout.splitlines():
        kind, _, rest = line.partition(" ")
        if kind == "message":
            section, more = rest.split(" ")
            results.append(
                {"section": section, "more": int(more), "findings": [], "readings": []}
            )
        elif kind == "finding":
            severity, rule, text = rest.split(" ", 2)
            results[-1]["findings"].append((severity, rule, text))
        elif kind == "reading":
            section, reference = rest.split(" ", 1)
            results[-1]["readings"].append(
                {"section": section, "reference": reference, "findings": []}
            )
        else:
            severity, rule, offset, length, explorer, text = rest.split(" ", 5)
            results[-1]["readings"][-1]["findings"].append(
                (severity, rule, int(offset), int(length), explorer, text)
            )
    return results


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_another_prints_interpreted_findings_are_kept_as_its_reading(
    lua, rules, tmp_path
):
    """The message breaks fewer interpreted rules of clause 9.2.2.5.1's print,
    which it is held to; clause 9.2.2.2.1's, which it fits as well but for
    them, is another reading, holding what the choice would hide: its
    members rule on MIP6-Agent-Info, on that AVP's octets, and not its
    Visited-Network-Identifier rules, which say what the chosen print's
    does. A message both prints read alike has none."""
    pdu = s6b_aar(_EMPTY_AGENT)
    plain, empty = _readings(lua, rules, tmp_path, s6b_aar(), pdu)

    assert plain["readings"] == [] and plain["more"] == 0
    assert plain["findings"] == []
    assert empty["section"] == "9.2.2.5.1"
    # The chosen print's findings, so the message's counts, are as before.
    assert [(s, r) for s, r, _ in empty["findings"]] == [
        ("note", "constraint-present-if")
    ]
    assert "missing Visited-Network-Identifier" in empty["findings"][0][2]
    (reading,) = empty["readings"]
    assert reading["section"] == "9.2.2.2.1"
    assert reading["reference"].startswith("TS 29.273 clause 9.2.2.2.1,")
    ((severity, rule, offset, length, explorer, text),) = reading["findings"]
    assert (severity, rule) == ("note", "constraint-members")
    assert (offset, length) == (len(s6b_aar()), len(_EMPTY_AGENT))
    assert text.startswith("MIP6-Agent-Info: none of MIP-Home-Agent-Address,")
    assert text.endswith("[TS 29.273 9.1.2.2.1, interpreted]")
    assert explorer.endswith("/9.1.2.2.1?name=MIP6-Agent-Info")


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
def test_at_most_three_other_readings_are_kept(rules, tmp_path):
    """Of five prints reading the message alike but for interpreted rules,
    the three closest are kept and the rest counted."""
    (result,) = _readings(LUAS[-1], rules, tmp_path, s6b_aar(_EMPTY_AGENT), copies=2)

    assert result["section"] == "9.2.2.5.1"
    assert [each["section"] for each in result["readings"]] == [
        "9.2.2.2.1",
        "9.2.2.2.1.1",
        "9.2.2.2.1.2",
    ]
    assert result["more"] == 0
    (more,) = _readings(LUAS[-1], rules, tmp_path, s6b_aar(_EMPTY_AGENT), copies=4)
    assert len(more["readings"]) == 3
    assert more["more"] == 2


_DOCUMENTS_RUNNER = """
local core = dofile(arg[1])
local rules = dofile(arg[2])
local first = arg[3] == "first"
local function unhex(text)
  return (text:gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
-- Each command printed by another document too, word for word but for the
-- interpreted rules attached to it, which it reads none of: after the
-- corpus's prints, or with `first` before them.
local rs = rules.rs
local made = {}
for key, list in pairs(rs.by_key) do
  local other = {}
  for _, id in ipairs(list) do
    local again = made[id]
    if not again then
      again = {}
      for name, value in pairs(rs.prints[id]) do
        again[name] = value
      end
      again.id = #rs.prints + 1
      again.doc, again.r, again.pr = "OTHER", nil, nil
      rs.prints[again.id] = again
      made[id] = again
    end
    other[#other + 1] = again.id
  end
  local more = {}
  for _, part in ipairs(first and { other, list } or { list, other }) do
    for _, id in ipairs(part) do
      more[#more + 1] = id
    end
  end
  rs.by_key[key] = more
end
for index = 4, #arg do
  local result = core.validate(rules, unhex(arg[index]), {})
  io.write("message ", result.command.document, " ", result.command.section, "\\n")
  for _, each in ipairs(result.findings) do
    io.write("finding ", each.severity, " ", each.rule, "\\n")
  end
  for _, reading in ipairs(result.other_readings) do
    io.write("reading ", reading.candidate.document, " ", reading.candidate.section,
      "\\n")
  end
end
"""


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
@pytest.mark.parametrize("first", [False, True])
def test_interpreted_rules_rank_one_documents_prints_alone(lua, first, rules, tmp_path):
    """Fewer breaches of interpreted rules choose between TS 29.273's two S6b
    AA-Requests, but not between its prints and another document's printing
    the command alike and reading no prose: there the document first in the
    rules' order holds the message, TS 29.273's interpreted findings counted
    where it is first and told as its other readings where not."""
    runner = tmp_path / "documents.lua"
    runner.write_text(_DOCUMENTS_RUNNER, "utf-8")
    done = subprocess.run(
        [
            lua,
            str(runner),
            str(CORE),
            str(rules),
            "first" if first else "after",
            s6b_aar(_EMPTY_AGENT).hex(),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    lines = done.stdout.splitlines()
    readings = [line.split(" ", 1)[1] for line in lines if line.startswith("reading ")]
    noted = [line for line in lines if line.startswith("finding note constraint-")]
    if first:
        assert lines[0].startswith("message OTHER ")
        assert noted == []
        assert readings == ["TS29.273 9.2.2.5.1", "TS29.273 9.2.2.2.1"]
    else:
        assert lines[0] == "message TS29.273 9.2.2.5.1"
        assert noted == ["finding note constraint-present-if"]
        assert readings == ["TS29.273 9.2.2.2.1"]


_FRAME_NUMBERS = ("-T", "fields", "-e", "frame.number")


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_shows_another_reading_apart_from_the_findings(plugin, tmp_path):
    """The other reading is its own item, its findings under their own
    fields, with Chat expert info: the counts, `seanchai.finding`,
    `seanchai.rule` and the notes Expert Information lists are the chosen
    print's alone."""
    capture = tmp_path / "s6b.pcap"
    capture.write_bytes(_pcap([s6b_aar(), s6b_aar(_EMPTY_AGENT)]))
    command = ["tshark", "-n", "-r", str(capture), "-X", f"lua_script:{plugin}"]
    names = (
        "frame.number",
        "seanchai.notes",
        "seanchai.rule",
        "seanchai.path",
        "seanchai.other_reading",
        "seanchai.other_finding",
        "seanchai.other_rule",
        "seanchai.other_path",
    )
    done = subprocess.run(
        [*command, "-T", "json", *(arg for name in names for arg in ("-e", name))],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Lua" not in done.stderr, done.stderr
    plain, empty = (each["_source"]["layers"] for each in json.loads(done.stdout))

    assert "seanchai.other_reading" not in plain
    assert empty["seanchai.notes"] == ["1"]
    assert empty["seanchai.rule"] == ["constraint-present-if"]
    assert empty["seanchai.path"] == ["AAR"]
    assert empty["seanchai.other_reading"] == [
        "AA-Request (AAR) in TS29.273 section 9.2.2.2.1"
    ]
    assert empty["seanchai.other_rule"] == ["constraint-members"]
    assert empty["seanchai.other_path"] == ["MIP6-Agent-Info"]
    (line,) = empty["seanchai.other_finding"]
    assert line.startswith("Note: MIP6-Agent-Info: none of")
    told = subprocess.run(
        [*command, "-q", "-z", "expert"], check=True, capture_output=True, text=True
    ).stdout
    notes, _, chats = told.partition("Chats (1)")
    assert "Notes (1)" in notes and "none of" not in notes
    assert "MIP6-Agent-Info: none of" in chats
    assert "(read as AA-Request (AAR) in TS29.273 section 9.2.2.2.1)" in chats
    filtered = subprocess.run(
        [*command, "-Y", "seanchai.other_interpreted", *_FRAME_NUMBERS],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert filtered.split() == ["2"]


@pytest.mark.skipif(shutil.which("tshark") is None, reason=_NO_TSHARK)
def test_tshark_reports_a_preferred_flag_cell_as_a_note_of_its_own(plugin, tmp_path):
    """FLAGPREC: a flag cell no text decides, held to the document defining
    the interface, broken, is a note with expert info of its own
    (`seanchai.flag_preferred`), counted among the notes and naming the
    document it is preferred to: TS 29.273's STa DEA, its
    APN-Configuration's Service-Selection with the P bit set, which TS
    29.273 asks clear and TS 29.272 takes from RFC 5778, which leaves it
    free; the note names both TS 29.272's table and RFC 5778's section
    (REVIEW-J)."""
    import conformance_cases as conformance

    case = conformance.load(
        Path(__file__).parent
        / "conformance"
        / "flags"
        / "preferred-service-selection-inside-apn-configuration-in-sta-dea-p-set.toml"
    )
    capture = tmp_path / "sta.pcap"
    capture.write_bytes(_pcap([case.message]))
    command = ["tshark", "-n", "-r", str(capture), "-X", f"lua_script:{plugin}"]
    done = subprocess.run(
        [*command, "-T", "json", "-e", "seanchai.notes", "-e", "seanchai.rule"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "Lua" not in done.stderr, done.stderr
    (layers,) = (each["_source"]["layers"] for each in json.loads(done.stdout))
    assert layers["seanchai.rule"] == ["flag-must-not-preferred"]
    assert layers["seanchai.notes"] == ["1"]
    told = subprocess.run(
        [*command, "-q", "-z", "expert"], check=True, capture_output=True, text=True
    ).stdout
    assert "Notes (1)" in told
    assert (
        "TS 29.272 table 7.3.1/2 takes the AVP from RFC 5778 section 6, which says"
        " otherwise and the text does not say which governs"
    ) in told
    filtered = subprocess.run(
        [*command, "-Y", "seanchai.flag_preferred", *_FRAME_NUMBERS],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert filtered.split() == ["1"]
