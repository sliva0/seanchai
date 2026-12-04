"""The codecs and value rules of interpreted constraints, over byte vectors:
`seanchai.constraints` in Python and the Wireshark plugin's `core.lua` under
every Lua on PATH must agree on each."""

import json
import shutil
import struct
import subprocess
from pathlib import Path
from typing import cast

import plugin_rules
import pytest

from seanchai import constraints, wireshark
from seanchai.dad import ast, parser
from seanchai.dad.ast import Codec, DataType

CORE = Path(wireshark.__file__).parent / "core.lua"


def _rule(text: str) -> ast.ConstraintRule:
    """One rule, as an interpreted-constraints block spells it."""
    spec = parser.parse(
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n; Section: 7.3.1\n"
        f"; Versions: *..*\n> Read.\n    {text}\n"
    )
    block = spec.sections[0]
    assert isinstance(block, ast.InterpretedConstraints)
    (rule,) = block.rules
    return rule


LUAS = [name for name in ("lua5.1", "lua5.2", "lua5.3", "lua5.4") if shutil.which(name)]

# (codec, payload, whether the layout holds)
VECTORS = [
    # TS 29.002 TBCD: odd count, "1111" filling the last high nibble.
    pytest.param(Codec.E164_TBCD, b"\x21\x43\xf5", True, id="tbcd-odd"),
    pytest.param(Codec.E164_TBCD, b"\x21\x43\x65", True, id="tbcd-even"),
    pytest.param(Codec.E164_TBCD, b"\xf1", True, id="tbcd-one-digit"),
    pytest.param(Codec.E164_TBCD, b"\x21\xf3\x65", False, id="tbcd-filler-inside"),
    pytest.param(Codec.E164_TBCD, b"\x1f", False, id="tbcd-filler-low"),
    pytest.param(Codec.E164_TBCD, b"\x2a", False, id="tbcd-not-decimal"),
    pytest.param(Codec.E164_TBCD, bytes(8), False, id="tbcd-16-digits"),
    pytest.param(Codec.E164_TBCD, b"\x21" * 7 + b"\xf1", True, id="tbcd-15-digits"),
    pytest.param(Codec.E164_TBCD, b"", False, id="tbcd-empty"),
    # TS 29.272 table 7.3.9/1: MCC 262, MNC 01; MCC 310, MNC 260.
    pytest.param(Codec.PLMN_ID, b"\x62\xf2\x10", True, id="plmn-2-digit-mnc"),
    pytest.param(Codec.PLMN_ID, b"\x13\x00\x62", True, id="plmn-3-digit-mnc"),
    pytest.param(Codec.PLMN_ID, b"\x62\xe2\x10", False, id="plmn-bad-filler"),
    pytest.param(Codec.PLMN_ID, b"\x6a\xf2\x10", False, id="plmn-bad-mcc"),
    pytest.param(Codec.PLMN_ID, b"\x62\xf2\x1b", False, id="plmn-bad-mnc"),
    pytest.param(Codec.PLMN_ID, b"\x62\xf2", False, id="plmn-short"),
    pytest.param(Codec.PLMN_ID, b"\x62\xf2\x10\x00", False, id="plmn-long"),
    pytest.param(Codec.PLMN_ID_PREFIX, b"\x62\xf2\x10\x01\x02\x03", True, id="prefix"),
    pytest.param(Codec.PLMN_ID_PREFIX, b"\x62\xe2\x10\x00", False, id="prefix-bad"),
    pytest.param(Codec.DIGITS, b"35209900176148", True, id="digits"),
    pytest.param(Codec.DIGITS, b"3520990017614a", False, id="digits-letter"),
    pytest.param(Codec.DIGITS, b"", False, id="digits-empty"),
    pytest.param(Codec.DIGITS, b"\xff", False, id="digits-not-utf8"),
    pytest.param(Codec.LABELS, b"ims.mnc001.mcc001.gprs", True, id="labels"),
    pytest.param(Codec.LABELS, b"internet", True, id="labels-one"),
    pytest.param(Codec.LABELS, b"a..b", False, id="labels-empty-label"),
    pytest.param(Codec.LABELS, b".a", False, id="labels-leading-dot"),
    pytest.param(Codec.LABELS, b"*", True, id="labels-star"),
    pytest.param(Codec.APN, b"*", True, id="apn-wild-card"),
    pytest.param(Codec.APN, b"internet.example", True, id="apn"),
    pytest.param(Codec.APN, b"internet.", False, id="apn-trailing-dot"),
    # TS 23.003 clause 9.1.1's APN Network Identifier.
    pytest.param(Codec.APN_NI, b"internet", True, id="apn-ni"),
    pytest.param(Codec.APN_NI, b"Corp-1.Example.com", True, id="apn-ni-domain"),
    pytest.param(Codec.APN_NI, b"a" * 62, True, id="apn-ni-63-octets"),
    pytest.param(Codec.APN_NI, b"a" * 63, False, id="apn-ni-64-octets"),
    pytest.param(Codec.APN_NI, b"*", False, id="apn-ni-wild-card"),
    pytest.param(Codec.APN_NI, b"-internet", False, id="apn-ni-leading-hyphen"),
    pytest.param(Codec.APN_NI, b"internet-", False, id="apn-ni-trailing-hyphen"),
    pytest.param(Codec.APN_NI, b"inter_net", False, id="apn-ni-underscore"),
    pytest.param(Codec.APN_NI, b"a..b", False, id="apn-ni-empty-label"),
    pytest.param(Codec.APN_NI, b"internet.", False, id="apn-ni-trailing-dot"),
    pytest.param(Codec.APN_NI, b"", False, id="apn-ni-empty"),
    pytest.param(Codec.APN_NI, b"RAC12.example", False, id="apn-ni-rac"),
    pytest.param(Codec.APN_NI, b"lacexample", False, id="apn-ni-lac"),
    pytest.param(Codec.APN_NI, b"sgsn1", False, id="apn-ni-sgsn"),
    pytest.param(Codec.APN_NI, b"rnc", False, id="apn-ni-rnc"),
    pytest.param(Codec.APN_NI, b"ims.GPRS", False, id="apn-ni-gprs"),
    pytest.param(Codec.APN_NI, b"gprs", False, id="apn-ni-gprs-alone"),
    pytest.param(Codec.APN_NI, b"gprs.example", True, id="apn-ni-gprs-first"),
    pytest.param(Codec.APN_NI, b"\xff", False, id="apn-ni-not-utf8"),
    pytest.param(
        Codec.PLMN_DOMAIN, b"mnc001.mcc001.3gppnetwork.org", True, id="domain"
    ),
    pytest.param(
        Codec.PLMN_DOMAIN, b"MNC01.MCC001.3gppnetwork.org", True, id="domain-case"
    ),
    pytest.param(
        Codec.PLMN_DOMAIN,
        b"epc.mnc001.mcc001.3gppnetwork.org",
        False,
        id="domain-prefixed",
    ),
    pytest.param(
        Codec.PLMN_DOMAIN, b"mnc1.mcc001.3gppnetwork.org", False, id="domain-short"
    ),
    pytest.param(
        Codec.EPC_PLMN_DOMAIN,
        b"epc.mnc001.mcc001.3gppnetwork.org",
        True,
        id="epc-domain",
    ),
    pytest.param(
        Codec.EPC_PLMN_DOMAIN,
        b"mnc001.mcc001.3gppnetwork.org",
        False,
        id="epc-domain-bare",
    ),
    pytest.param(Codec.IP_ADDRESS, b"\x00\x01" + bytes(4), True, id="ipv4"),
    pytest.param(Codec.IP_ADDRESS, b"\x00\x02" + bytes(16), True, id="ipv6"),
    pytest.param(Codec.IP_ADDRESS, b"\x00\x01" + bytes(16), False, id="ipv4-long"),
    pytest.param(Codec.IP_ADDRESS, b"\x00\x08" + bytes(4), False, id="e164-family"),
    pytest.param(Codec.IP_ADDRESS, b"\x01", False, id="no-family"),
    pytest.param(Codec.TIME_ZONE, b"+8", True, id="zone-ahead"),
    pytest.param(Codec.TIME_ZONE, b"-12", True, id="zone-behind"),
    pytest.param(Codec.TIME_ZONE, b"8", False, id="zone-unsigned"),
    pytest.param(Codec.TIME_ZONE, b"+8:00", False, id="zone-clock"),
    pytest.param(Codec.TIME_ZONE, b"+0", True, id="zone-utc"),
    pytest.param(Codec.TIME_ZONE, b"-0", False, id="zone-negative-zero"),
    pytest.param(Codec.TIME_ZONE, b"-00", False, id="zone-negative-zeros"),
    pytest.param(Codec.TIME_ZONE, b"-10", True, id="zone-behind-ten"),
    pytest.param(Codec.BASE64, b"c2VhbmNoYWk=", True, id="base64"),
    pytest.param(Codec.BASE64, b"c2VhbmNoYQ==", True, id="base64-two-pad"),
    pytest.param(Codec.BASE64, b"c2VhbmNo", True, id="base64-no-pad"),
    pytest.param(Codec.BASE64, b"c2VhbmNoYWk", False, id="base64-short"),
    pytest.param(Codec.BASE64, b"c2Vh=mNo", False, id="base64-inner-pad"),
    pytest.param(Codec.BASE64, b"c2VhbmNo!Wk=", False, id="base64-alphabet"),
    pytest.param(Codec.MAC_ADDRESS, b"00-10-A4-23-19-C0", True, id="mac"),
    pytest.param(Codec.MAC_ADDRESS, b"00-10-a4-23-19-c0", False, id="mac-lower"),
    pytest.param(Codec.MAC_ADDRESS, b"00:10:A4:23:19:C0", False, id="mac-colons"),
    pytest.param(Codec.MAC_ADDRESS, b"00-10-A4-23-19", False, id="mac-short"),
    pytest.param(
        Codec.SESSION_ID, b"accesspoint7.example.com;1876543210;523", True, id="session"
    ),
    pytest.param(
        Codec.SESSION_ID,
        b"accesspoint7.example.com;1876543210;523;mobile@200.1.1.88",
        True,
        id="session-optional",
    ),
    pytest.param(Codec.SESSION_ID, b"aaa.example.com", False, id="session-identity"),
    pytest.param(Codec.SESSION_ID, b"aaa.example.com;", False, id="session-no-rest"),
    pytest.param(Codec.SESSION_ID, b"aaa.example.com;;", True, id="session-semicolon"),
    pytest.param(Codec.SESSION_ID, b";1876543210;523", False, id="session-no-sender"),
    pytest.param(
        Codec.SESSION_ID, b"aaa_1.example.com;1", False, id="session-underscore"
    ),
    pytest.param(Codec.SESSION_ID, b"-aaa.example.com;1", False, id="session-hyphen"),
    pytest.param(
        Codec.SESSION_ID, b"aaa..example.com;1", False, id="session-empty-label"
    ),
    pytest.param(
        Codec.IP_FILTER, b"permit in ip from any to assigned", True, id="filter-in-ok"
    ),
    pytest.param(
        Codec.IP_FILTER,
        b"permit out ip from 2001:db8::/32 to any 1-1023,8080",
        True,
        id="filter-ipv6-ports",
    ),
    pytest.param(
        Codec.IP_FILTER, b"deny in ip from any to assigned", False, id="filter-deny"
    ),
    pytest.param(
        Codec.IP_FILTER,
        b"permit out ip from any to assigned frag",
        False,
        id="filter-option",
    ),
    pytest.param(
        Codec.IP_FILTER, b"permit out ip from !192.0.2.1 to any", False, id="filter-not"
    ),
    pytest.param(
        Codec.IP_FILTER, b"permit out 256 from any to any", False, id="filter-protocol"
    ),
    pytest.param(
        Codec.IP_FILTER,
        b"permit out ip from 192.0.2.1/33 to any",
        False,
        id="filter-mask",
    ),
    pytest.param(
        Codec.IP_FILTER, b"permit out ip from 01.2.3.4 to any", False, id="filter-zero"
    ),
    pytest.param(
        Codec.IP_FILTER, b"permit out ip from 1::2::3 to any", False, id="filter-ipv6"
    ),
    pytest.param(
        Codec.IP_FILTER, b"permit out ip from any to any 70000", False, id="filter-port"
    ),
    pytest.param(
        Codec.IP_FILTER, b"permit up ip from any to any", False, id="filter-direction"
    ),
    pytest.param(Codec.ELEMENT, b"\xff\xff", True, id="element-unchecked"),
]


def _run(
    lua: str, tmp_path: Path, script: str, arguments: list[str]
) -> subprocess.CompletedProcess[str]:
    runner = tmp_path / "runner.lua"
    runner.write_text(script, "utf-8")
    return subprocess.run(
        [lua, str(runner), *arguments], check=True, capture_output=True, text=True
    )


@pytest.mark.parametrize(("codec", "payload", "holds"), VECTORS)
def test_each_codec_reads_its_layout(codec, payload, holds):
    assert (constraints.codec_problem(codec, payload) is None) is holds


# A Session-Id's sender: the character set is checked last, as the weakest
# of a DiameterIdentity's problems (RFC 6733 clause 4.3.1 says "FQDN"
# without spelling out its characters), so a label's problem is said first;
# then the ";" after it, and a remainder after that (clause 8.8).
_SENDERS = [
    (b"cx_emulator;1", "not begun by its sender's: a character no host name holds"),
    (b"cx_emulator..example.com;1", "not begun by its sender's: an empty label"),
    (
        b"-cx_emulator.example.com;1",
        "not begun by its sender's: a label starting or ending in a hyphen",
    ),
    (b"cx_emulator", "not begun by its sender's: a character no host name holds"),
    (b"aaa.example.com", "no ';' after its sender's identity"),
    (b"aaa.example.com;", "nothing after its sender's identity's ';'"),
]


@pytest.mark.parametrize(("payload", "problem"), _SENDERS)
def test_a_senders_label_is_faulted_before_its_characters(payload, problem):
    assert constraints.codec_problem(Codec.SESSION_ID, payload) == problem


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_faults_a_senders_label_first_as_python_does(lua, tmp_path):
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "for index = 1, #arg do\n"
        "  print(core.codec_problem('session-id', arg[index]))\n"
        "end\n"
    )
    done = _run(lua, tmp_path, script, [each.decode() for each, _ in _SENDERS])

    assert done.stdout.splitlines() == [problem for _, problem in _SENDERS]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_reads_each_layout_as_python_does(lua, tmp_path):
    cases = [
        (codec, payload, holds)
        for codec, payload, holds in (
            cast("tuple[Codec, bytes, bool]", each.values) for each in VECTORS
        )
        if codec is not Codec.ELEMENT
    ]
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "for index = 1, #arg, 2 do\n"
        "  print(core.codec_problem(arg[index], unhex(arg[index + 1])) and 'no'"
        " or 'ok')\n"
        "end\n"
    )
    arguments = [part for codec, payload, _ in cases for part in (codec, payload.hex())]
    done = _run(lua, tmp_path, script, arguments)

    assert done.stdout.splitlines() == [
        "ok" if holds else "no" for _, _, holds in cases
    ]


# (an ip-filter's restrictions as a rule spells them, payload, whether it holds)
FILTER_VECTORS = [
    pytest.param(
        "out", b"permit out 17 from 192.0.2.10/32 5060 to assigned", True, id="out"
    ),
    pytest.param("out", b"permit in ip from any to any", False, id="out-in"),
    pytest.param("in", b"permit in ip from any to any", True, id="in"),
    pytest.param("in", b"permit out ip from any to any", False, id="in-out"),
    pytest.param(
        "out from any to assigned",
        b"permit out ip from any 1-1023,8080 to assigned",
        True,
        id="tft",
    ),
    pytest.param(
        "out from any to assigned",
        b"permit out ip from assigned to assigned",
        False,
        id="tft-source-assigned",
    ),
    pytest.param(
        "out from any to assigned",
        b"permit out ip from any to any",
        False,
        id="tft-destination-any",
    ),
    pytest.param(
        "out from any port-or-range to assigned port-or-range",
        b"permit out 17 from 192.0.2.0/24 1000-2000 to assigned 5060",
        True,
        id="flow-description-range",
    ),
    pytest.param(
        "out from any port-or-range to assigned port-or-range",
        b"permit out 17 from any 1000,2000 to assigned",
        False,
        id="flow-description-source-list",
    ),
    pytest.param(
        "out from any port-or-range to assigned port-or-range",
        b"permit out 17 from any to assigned 5060,5062",
        False,
        id="flow-description-destination-list",
    ),
    pytest.param(
        "from any port to any",
        b"permit in 17 from 192.0.2.10 5060 to 198.51.100.7 1-1023,8080",
        True,
        id="rx",
    ),
    pytest.param(
        "from any port to any", b"permit out ip from any to any", True, id="rx-any"
    ),
    pytest.param(
        "from any port to any",
        b"permit out ip from assigned to any",
        False,
        id="rx-assigned",
    ),
    pytest.param(
        "from any port to any",
        b"permit in 17 from any 5060,5062 to any",
        False,
        id="rx-source-list",
    ),
    pytest.param(
        "from any port to any",
        b"permit in 17 from any 5060-5070 to any",
        False,
        id="rx-source-range",
    ),
    pytest.param(
        "from to", b"permit in ip from any to 192.0.2.1", False, id="no-keyword"
    ),
    pytest.param(
        "from to", b"permit in ip from 192.0.2.2 to 192.0.2.1", True, id="addresses"
    ),
]


def _restrictions(text: str) -> ast.IpFilter:
    rule = _rule(f"encoding ip-filter {text}")
    assert isinstance(rule, ast.EncodingRule)
    assert rule.filter is not None
    return rule.filter


@pytest.mark.parametrize(("text", "payload", "holds"), FILTER_VECTORS)
def test_an_ip_filter_reads_its_restrictions(text, payload, holds):
    problem = constraints.codec_problem(Codec.IP_FILTER, payload, _restrictions(text))
    assert (problem is None) is holds


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_reads_an_ip_filters_restrictions_as_python_does(lua, tmp_path):
    from seanchai.ruleset import _lower
    from seanchai.wireshark import _lua

    cases = [cast("tuple[str, bytes, bool]", each.values) for each in FILTER_VECTORS]
    tables = ", ".join(
        _lua.write(_lower._filter(_restrictions(text))) for text, _, _ in cases
    )
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        f"local tables = {{ {tables} }}\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "for index = 1, #arg do\n"
        "  print(core.codec_problem('ip-filter', unhex(arg[index]), tables[index])"
        " and 'no' or 'ok')\n"
        "end\n"
    )
    done = _run(lua, tmp_path, script, [payload.hex() for _, payload, _ in cases])

    assert done.stdout.splitlines() == [
        "ok" if holds else "no" for _, _, holds in cases
    ]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_counts_tbcd_digits_as_python_does(lua, tmp_path):
    payloads = [b"\x21\x43\xf5", b"\x21\x43\x65", b"\xf1"]
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "for index = 1, #arg do\n"
        "  print(core.digit_count('e164-tbcd', unhex(arg[index])))\n"
        "end\n"
    )
    done = _run(lua, tmp_path, script, [each.hex() for each in payloads])

    assert done.stdout.split() == [
        str(constraints.digit_count(Codec.E164_TBCD, each)) for each in payloads
    ]


def _u32(value: int) -> bytes:
    return struct.pack("!I", value)


@pytest.mark.parametrize(
    ("rule", "payload", "data_type", "codec", "holds"),
    [
        pytest.param(
            _rule("length 3 octets"),
            b"abc",
            DataType.OCTET_STRING,
            None,
            True,
            id="octets",
        ),
        pytest.param(
            _rule("length 3 octets"),
            b"ab",
            DataType.OCTET_STRING,
            None,
            False,
            id="short",
        ),
        pytest.param(
            _rule("length 1..* octets"),
            b"",
            DataType.OCTET_STRING,
            None,
            False,
            id="at-least",
        ),
        pytest.param(
            _rule("length *..2 characters"),
            "äö".encode(),
            DataType.UTF8_STRING,
            None,
            True,
            id="characters",
        ),
        pytest.param(
            _rule("length 2..* characters"),
            b"1example\xff",
            DataType.OCTET_STRING,
            None,
            False,
            id="characters-not-utf8",
        ),
        pytest.param(
            _rule("length 14..15 digits"),
            b"35209900176148",
            DataType.UTF8_STRING,
            Codec.DIGITS,
            True,
            id="imei",
        ),
        pytest.param(
            _rule("length 14..15 digits"),
            b"3520990017614",
            DataType.UTF8_STRING,
            Codec.DIGITS,
            False,
            id="imei-short",
        ),
        pytest.param(
            _rule("length 5 digits"),
            b"\x21\x43\xf5",
            DataType.OCTET_STRING,
            Codec.E164_TBCD,
            True,
            id="tbcd-digits",
        ),
        pytest.param(
            _rule("length 5 digits"),
            b"\x21\x43\xf5",
            DataType.OCTET_STRING,
            None,
            None,
            id="digits-without-codec",
        ),
        pytest.param(
            _rule("range 0..255"),
            _u32(255),
            DataType.UNSIGNED32,
            None,
            True,
            id="range",
        ),
        pytest.param(
            _rule("range 0..255"),
            _u32(256),
            DataType.UNSIGNED32,
            None,
            False,
            id="range-above",
        ),
        pytest.param(
            _rule("range -1..*"),
            _u32(0xFFFFFFFF),
            DataType.INTEGER32,
            None,
            True,
            id="range-negative",
        ),
        pytest.param(
            _rule("range -1..*"),
            _u32(0xFFFFFFFE),
            DataType.INTEGER32,
            None,
            False,
            id="range-below",
        ),
        pytest.param(
            _rule("exclude 0"), _u32(0), DataType.UNSIGNED32, None, False, id="zero"
        ),
        pytest.param(
            _rule("exclude 0"), _u32(1), DataType.UNSIGNED32, None, True, id="one"
        ),
        pytest.param(
            _rule("exclude 0"),
            b"\0",
            DataType.UNSIGNED32,
            None,
            None,
            id="exclude-malformed",
        ),
        pytest.param(
            ast.TextOnly(), b"", DataType.OCTET_STRING, None, None, id="text-only"
        ),
        pytest.param(
            _rule("bits at-most-one 3 6"),
            _u32(8),
            DataType.UNSIGNED32,
            None,
            True,
            id="one-bit",
        ),
        pytest.param(
            _rule("bits at-most-one 3 6"),
            _u32(8 | 64),
            DataType.UNSIGNED32,
            None,
            False,
            id="both-bits",
        ),
        pytest.param(
            _rule("bits at-least-one 0 1"),
            _u32(4),
            DataType.UNSIGNED32,
            None,
            False,
            id="no-bit",
        ),
        pytest.param(
            _rule("bits set 1"), _u32(2), DataType.UNSIGNED32, None, True, id="set"
        ),
        pytest.param(
            _rule("bits set 0 1"), _u32(2), DataType.UNSIGNED32, None, False, id="unset"
        ),
        pytest.param(
            _rule("bits clear 0"), _u32(2), DataType.UNSIGNED32, None, True, id="clear"
        ),
        pytest.param(
            _rule("bits clear 0"),
            _u32(3),
            DataType.UNSIGNED32,
            None,
            False,
            id="not-clear",
        ),
        pytest.param(
            _rule("bits only 9"),
            _u32(1 << 9),
            DataType.UNSIGNED32,
            None,
            True,
            id="only",
        ),
        pytest.param(
            _rule("bits only 9"),
            _u32(1 << 9 | 1),
            DataType.UNSIGNED32,
            None,
            False,
            id="not-only",
        ),
        # An OctetString's octets as one big-endian number: TS 29.272 clause
        # 7.3.216's octet, its 4 most significant bits 0.
        pytest.param(
            _rule("bits clear 4 5 6 7"),
            b"\x05",
            DataType.OCTET_STRING,
            None,
            True,
            id="octet-clear",
        ),
        pytest.param(
            _rule("bits clear 4 5 6 7"),
            b"\x15",
            DataType.OCTET_STRING,
            None,
            False,
            id="octet-not-clear",
        ),
        pytest.param(
            _rule("bits set 8"),
            b"\x01\x00",
            DataType.OCTET_STRING,
            None,
            True,
            id="octets",
        ),
        pytest.param(
            _rule("bits clear 0"),
            b"",
            DataType.UTF8_STRING,
            None,
            None,
            id="bits-of-text",
        ),
        pytest.param(
            _rule("default 0"), b"", DataType.UNSIGNED32, None, None, id="default"
        ),
    ],
)
def test_each_value_rule_holds_or_breaks(rule, payload, data_type, codec, holds):
    assert constraints.check(rule, payload, data_type, codec).holds is holds


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_reads_bits_as_python_does(lua, tmp_path):
    cases = [
        (rule, payload, data_type)
        for relation in ast.BitsRelation
        if relation is not ast.BitsRelation.EXACTLY_ONE
        for bits in ((0, 1), (4, 5, 6, 7), (9,), (8,))
        if len(bits) > 1 or relation not in ("at-most-one", "at-least-one")
        for rule in [ast.BitsRule(relation=relation, bits=bits)]
        for payload, data_type in (
            (_u32(0), DataType.UNSIGNED32),
            (_u32(3), DataType.UNSIGNED32),
            (_u32(1 << 9), DataType.UNSIGNED32),
            (_u32(1 << 9 | 1 << 31), DataType.UNSIGNED32),
            (b"\x05", DataType.OCTET_STRING),
            (b"\xf0", DataType.OCTET_STRING),
            (b"\x01\x00", DataType.OCTET_STRING),
            (b"\x02\x00", DataType.OCTET_STRING),
        )
    ]
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "for index = 1, #arg, 4 do\n"
        "  local bits = {}\n"
        "  for each in arg[index + 1]:gmatch('%d+') do\n"
        "    bits[#bits + 1] = tonumber(each)\n"
        "  end\n"
        "  local rule = { r = arg[index], b = bits }\n"
        "  print(core.bits_problem(rule, arg[index + 2], unhex(arg[index + 3]))"
        " and 'no' or 'ok')\n"
        "end\n"
    )
    arguments = [
        part
        for rule, payload, data_type in cases
        for part in (
            rule.relation.value,
            ",".join(map(str, rule.bits)),
            data_type.value,
            payload.hex(),
        )
    ]
    done = _run(lua, tmp_path, script, arguments)

    assert done.stdout.splitlines() == [
        "ok" if constraints.check(rule, payload, data_type).holds else "no"
        for rule, payload, data_type in cases
    ]


def _answer_rule(text: str) -> ast.ConstraintRule:
    """One rule of a block scoped to an answer, which may read its request."""
    spec = parser.parse(
        "; Specification: 3GPP TS 29.999\n; Vendor-ID: 10415\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Example\n"
        "; Command: Example-Answer\n; Section: 7.3.1\n"
        f"; Versions: *..*\n> Read.\n    {text}\n"
    )
    block = spec.sections[0]
    assert isinstance(block, ast.InterpretedConstraints)
    (rule,) = block.rules
    return rule


_FLAGS = constraints.Avp(
    "Example-Flags", DataType.UNSIGNED32, struct.pack("!I", 2), bits={"Asked": 1}
)
_NAME = constraints.Avp("User-Name", DataType.UTF8_STRING, b"alice")


@pytest.mark.parametrize(
    ("text", "scope", "asked", "holds"),
    [
        ("present-if request/Example-Flags bit Asked", [], [_FLAGS], False),
        ("present-if request/Example-Flags bit Asked", ["Example"], [_FLAGS], True),
        ("present-if request/Example-Flags bit 0", [], [_FLAGS], True),
        ("absent-if request/Example-Flags bit 1", ["Example"], [_FLAGS], False),
        ("requires request/User-Name", ["Example"], [], False),
        ("requires request/User-Name", ["Example"], [_NAME], True),
        ("excludes request/Example-Flags = 2", ["Example"], [_FLAGS], False),
        ("values 3 if request/Example-Flags = 2", ["Example"], [_FLAGS], False),
        ("equals request/User-Name", ["Example:alice"], [_NAME], True),
        ("equals request/User-Name", ["Example:bob"], [_NAME], False),
        ("equals request/User-Name", ["Example:bob"], [], True),
        ("absent", ["Example"], [], False),
        ("absent", ["User-Name"], [], True),
        ("present", ["Example"], [], True),
        ("present", ["User-Name"], [], False),
        ("occurs 1..2", ["Example", "Example"], [], True),
        ("occurs 1..2", ["Example", "Example", "Example"], [], False),
        ("occurs 1..2", [], [], False),
        ("occurs 1..* if User-Name", ["User-Name"], [], False),
        ("occurs 1..* if User-Name", [], [], True),
        (
            "present-if request/Example-Flags bit 1 and not request/User-Name",
            [],
            [_FLAGS],
            False,
        ),
        (
            "present-if request/Example-Flags bit 1 and not request/User-Name",
            [],
            [_FLAGS, _NAME],
            True,
        ),
        (
            "requires request/User-Name or request/Example-Flags = 2 and User-Name",
            ["Example", "User-Name"],
            [_FLAGS],
            True,
        ),
        (
            "requires request/User-Name or request/Example-Flags = 2 and User-Name",
            ["Example"],
            [_FLAGS],
            False,
        ),
        ("absent", ["Other"], [], True),
    ],
)
def test_a_rule_on_the_request_holds_of_the_request_given(text, scope, asked, holds):
    rule = _answer_rule(text)
    # Each entry an AVP of the answer, Example the rule's own, `:` giving
    # its payload as text, which a UTF8String holds.
    run = []
    for entry in scope:
        name, _, text_payload = entry.partition(":")
        run.append(
            constraints.Avp(
                name,
                DataType.UNSIGNED32
                if name == "Example" and not text_payload
                else DataType.UTF8_STRING,
                text_payload.encode() if text_payload else struct.pack("!I", 1),
            )
        )
    found = constraints.holds(rule, "Example", run, asked)
    assert (found.holds, found.needs_request) == (holds, False), found
    # With no request, one reading it is not evaluated, and says so.
    missing = constraints.holds(rule, "Example", run)
    if ast.reads_request(rule):
        assert (missing.holds, missing.needs_request) == (None, True)
    else:
        assert missing == found


def test_a_path_reads_the_members_of_the_grouped_avps_it_names():
    rule = _answer_rule(
        "present-if Example-Group/Example-Flags bit 1 and not"
        " request/Example-Group/User-Name"
    )
    group = constraints.Avp("Example-Group", DataType.GROUPED, members=(_FLAGS,))
    asked = constraints.Avp("Example-Group", DataType.GROUPED, members=(_NAME,))
    assert constraints.holds(rule, "Example", [group], []).holds is False
    assert constraints.holds(rule, "Example", [group], [asked]).holds is True
    # Of several, any one meeting it does.
    empty = constraints.Avp("Example-Group", DataType.GROUPED)
    assert constraints.holds(rule, "Example", [empty, group], []).holds is False


def test_a_rule_holds_of_each_instance_a_path_from_its_avp_reads():
    """A rule is checked on each AVP of its name, a path starting at the name
    reading that one: two Multiple-Services-Credit-Control of an initial
    request, one without its Requested-Service-Unit, break RFC 4006 section
    5.2's rule, which any one holding it would have met."""
    rule = _answer_rule("absent-if Kind = 1 and not Example/User-Name")
    kind = constraints.Avp("Kind", DataType.UNSIGNED32, struct.pack("!I", 1))
    full = constraints.Avp("Example", DataType.GROUPED, members=(_NAME,))
    empty = constraints.Avp("Example", DataType.GROUPED)
    assert constraints.holds(rule, "Example", [kind, full, full]).holds is True
    broken = constraints.holds(rule, "Example", [kind, full, empty])
    assert broken.holds is False
    assert constraints.holds(rule, "Example", [kind]).holds is True
    # A path from a sibling still reads any one of its name.
    sibling = _answer_rule("requires Other/User-Name")
    other_full = constraints.Avp("Other", DataType.GROUPED, members=(_NAME,))
    other_empty = constraints.Avp("Other", DataType.GROUPED)
    example = constraints.Avp("Example", DataType.UNSIGNED32, struct.pack("!I", 1))
    assert constraints.holds(
        sibling, "Example", [example, other_empty, other_full]
    ).holds


def test_equals_holds_the_avp_to_every_one_its_path_names():
    """TS 29.336 clause 8.4.5: each Monitoring-Event-Configuration's SCEF-ID
    is the CIR's Origin-Host."""
    rule = _answer_rule("equals Group/User-Name")
    mine = constraints.Avp("Example", DataType.UTF8_STRING, b"alice")
    same = constraints.Avp("Group", DataType.GROUPED, members=(_NAME,))
    other = constraints.Avp(
        "Group",
        DataType.GROUPED,
        members=(constraints.Avp("User-Name", DataType.UTF8_STRING, b"bob"),),
    )
    assert constraints.holds(rule, "Example", [mine, same, same]).holds is True
    assert constraints.holds(rule, "Example", [mine, same, other]).holds is False


def test_check_reads_a_rule_on_the_request_alone_against_the_request():
    assert constraints.check(_answer_rule("absent"), b"x", DataType.OCTET_STRING) == (
        constraints.Check(False, "not allowed")
    )
    rule = _answer_rule("absent-if request/Example-Flags bit 1")
    assert constraints.check(rule, b"x", DataType.OCTET_STRING).needs_request
    broken = constraints.check(rule, b"x", DataType.OCTET_STRING, request=[_FLAGS])
    assert broken == constraints.Check(
        False, "not allowed with request/Example-Flags bit 1"
    )
    assert constraints.check(rule, b"x", DataType.OCTET_STRING, request=[]).holds
    # A rule reading the answer's own AVPs too needs them: unknown.
    both = _answer_rule("requires request/User-Name or Result-Code = 2001")
    assert constraints.check(both, b"x", DataType.OCTET_STRING, request=[]) == (
        constraints.Check(None)
    )


def _flags(*values: int | None) -> list[constraints.Avp]:
    """Example-Flags AVPs of these values, None for one whose value cannot
    be read, its names ONE and TWO."""
    return [
        constraints.Avp(
            "Example-Flags",
            None if value is None else DataType.UNSIGNED32,
            b"" if value is None else struct.pack("!I", value),
            values={"ONE": 1, "TWO": 2},
        )
        for value in values
    ]


@pytest.mark.parametrize(
    ("listed", "chained"),
    [
        (
            "excludes Example-Flags in ONE, 3, 7..9",
            "excludes Example-Flags = ONE or Example-Flags = 3 or Example-Flags = 7"
            " or Example-Flags = 8 or Example-Flags = 9",
        ),
        (
            "excludes not Example-Flags in TWO, 4 and Example-Flags",
            "excludes not Example-Flags = TWO and not Example-Flags = 4"
            " and Example-Flags",
        ),
        (
            "excludes Example-Flags in SIX, 3",
            "excludes Example-Flags = SIX or Example-Flags = 3",
        ),
    ],
)
@pytest.mark.parametrize(
    "values",
    [(), (1,), (2,), (3,), (8,), (10,), (None,), (None, 3), (2, 4), (4, 9)],
)
def test_an_in_condition_holds_as_the_chain_of_its_values_does(listed, chained, values):
    """`Foo in A, B` is `Foo = A or Foo = B`, a range each number in it, a
    name no table gives and an AVP whose value is not read unknown alike,
    and of several AVPs any one meeting it does."""
    run = [constraints.Avp("Example", DataType.UNSIGNED32, struct.pack("!I", 1))]
    run += _flags(*values)
    one = constraints.holds(_answer_rule(listed), "Example", run, [])
    other = constraints.holds(_answer_rule(chained), "Example", run, [])
    assert one.holds == other.holds


# --- Exact integers: keys in the plugin, Python's ints ------------------------

# (an integer, its key: the big-endian octets of the integer plus 2**71)
_KEYS = [
    (0, "800000000000000000"),
    (1, "800000000000000001"),
    (-1, "7fffffffffffffffff"),
    (2**31 - 1, "80000000007fffffff"),
    (-(2**31), "7fffffffff80000000"),
    (2**31, "800000000080000000"),
    (2**32 - 1, "8000000000ffffffff"),
    (2**53, "800020000000000000"),
    (2**53 + 1, "800020000000000001"),
    (-(2**53 + 1), "7fffdfffffffffffff"),
    (2**63 - 1, "807fffffffffffffff"),
    (-(2**63), "7f8000000000000000"),
    (2**63, "808000000000000000"),
    (2**64 - 1, "80ffffffffffffffff"),
]

# Each below the next.
_ORDER = [
    -(2**63),
    -(2**63) + 1,
    -1,
    0,
    2**53,
    2**53 + 1,
    2**63 - 1,
    2**63,
    2**64 - 1,
]


def _key_octets(literal: str) -> bytes:
    """The octets a Lua string of three-digit decimal escapes holds."""
    assert literal.startswith('"') and literal.endswith('"')
    escapes = literal[1:-1].split("\\")[1:]
    assert all(len(each) == 3 and each.isdigit() for each in escapes)
    return bytes(int(each) for each in escapes)


@pytest.mark.parametrize(("value", "key"), _KEYS)
def test_an_integers_key_is_its_octets_past_two_to_the_71(value, key):
    from seanchai.wireshark import _rules

    assert _key_octets(_rules.integer_key(value)).hex() == key


@pytest.mark.parametrize("value", [2**64, -(2**63) - 1])
def test_no_key_is_written_beyond_every_integer_type(value):
    from seanchai.wireshark import _rules

    with pytest.raises(ValueError, match="beyond every integer type"):
        _rules.integer_key(value)


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_orders_and_prints_keys_exactly(lua, tmp_path):
    from seanchai.wireshark import _rules

    keys = [_key_octets(_rules.integer_key(value)).hex() for value in _ORDER]
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "local printed, keys = tonumber(arg[1]), {}\n"
        "for index = 2, printed + 1 do\n"
        "  print(core.ikey_decimal(unhex(arg[index])))\n"
        "end\n"
        "for index = printed + 2, #arg do keys[#keys + 1] = unhex(arg[index]) end\n"
        "for i = 1, #keys do\n"
        "  for j = 1, #keys do\n"
        "    io.write(core.ikey_less(keys[i], keys[j]) and '<' or '-')\n"
        "  end\n"
        "  io.write('\\n')\n"
        "end\n"
    )
    arguments = [str(len(_KEYS))] + [key for _, key in _KEYS] + keys
    done = _run(lua, tmp_path, script, arguments).stdout.splitlines()

    assert done[: len(_KEYS)] == [str(value) for value, _ in _KEYS]
    assert done[len(_KEYS) :] == [
        "".join("<" if i < j else "-" for j in range(len(keys)))
        for i in range(len(keys))
    ]


# (data type, payload, the integer it holds or None)
_INTEGER_PAYLOADS = [
    (DataType.UNSIGNED32, b"\xff\xff\xff\xff", 2**32 - 1),
    (DataType.INTEGER32, b"\xff\xff\xff\xff", -1),
    (DataType.ENUMERATED, b"\x80\x00\x00\x00", -(2**31)),
    (DataType.UNSIGNED64, (2**64 - 1).to_bytes(8, "big"), 2**64 - 1),
    (DataType.UNSIGNED64, (2**53 + 1).to_bytes(8, "big"), 2**53 + 1),
    (DataType.INTEGER64, b"\x80" + bytes(7), -(2**63)),
    (DataType.INTEGER64, (2**63 - 1).to_bytes(8, "big"), 2**63 - 1),
    *(
        (data_type, bytes(size), None)
        for data_type in (
            DataType.UNSIGNED32,
            DataType.INTEGER32,
            DataType.ENUMERATED,
            DataType.UNSIGNED64,
            DataType.INTEGER64,
        )
        for size in (3, 5, 7, 9)
    ),
]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_reads_each_integer_type_as_python_does(lua, tmp_path):
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "for index = 1, #arg, 2 do\n"
        "  local key = core.integer_value(arg[index], unhex(arg[index + 1]))\n"
        "  print(key and core.ikey_decimal(key) or 'none')\n"
        "end\n"
    )
    arguments = [
        part
        for data_type, payload, _ in _INTEGER_PAYLOADS
        for part in (data_type.value, payload.hex())
    ]
    done = _run(lua, tmp_path, script, arguments).stdout.splitlines()

    assert done == [
        "none" if value is None else str(value) for _, _, value in _INTEGER_PAYLOADS
    ]
    assert [
        constraints.integer_value(data_type, payload)
        for data_type, payload, _ in _INTEGER_PAYLOADS
    ] == [value for _, _, value in _INTEGER_PAYLOADS]


def test_a_times_era_follows_its_top_bit():
    """RFC 6733 clause 4.3.1 with RFC 4330 clause 3: 0x7fffffff is in era 1,
    after 0x80000000 of era 0, and 0 (2036-02-07 06:28:16) after 0xffffffff
    (06:28:15)."""
    era1, era0 = (
        constraints.time_value(bytes.fromhex(h)) for h in ("7fffffff", "80000000")
    )
    assert era1 is not None and era0 is not None and era1 > era0
    later, earlier = (
        constraints.time_value(bytes.fromhex(h)) for h in ("00000000", "ffffffff")
    )
    assert later is not None and earlier is not None and later == earlier + 1
    assert constraints.time_value(bytes(5)) is None
    assert constraints.ordered(DataType.TIME, bytes(4)) == 2**32
    assert constraints.ordered(DataType.FLOAT32, bytes(4)) is None


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_reads_a_times_era_as_python_does(lua, tmp_path):
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "local a, b = core.time_key(unhex(arg[1])), core.time_key(unhex(arg[2]))\n"
        "local c, d = core.time_key(unhex(arg[3])), core.time_key(unhex(arg[4]))\n"
        "print(core.ikey_less(b, a), core.ikey_less(d, c), core.ikey_decimal(a))\n"
        "print(core.time_key(unhex(arg[5])) == nil)\n"
    )
    arguments = ["7fffffff", "80000000", "00000000", "ffffffff", "0000000000"]
    done = _run(lua, tmp_path, script, arguments).stdout.splitlines()

    assert done == [
        f"true\ttrue\t{constraints.time_value(bytes.fromhex('7fffffff'))}",
        "true",
    ]


@pytest.mark.parametrize(
    ("relation", "bits", "data_type", "payload", "problem"),
    [
        (
            ast.BitsRelation.ONLY,
            (0,),
            DataType.INTEGER32,
            b"\xff\xff\xff\xff",
            "bits " + ", ".join(map(str, range(1, 32))) + " are set, not only 0",
        ),
        (
            ast.BitsRelation.SET,
            (63,),
            DataType.UNSIGNED64,
            (2**63).to_bytes(8, "big"),
            None,
        ),
        (
            ast.BitsRelation.SET,
            (63,),
            DataType.UNSIGNED64,
            (2**63 - 1).to_bytes(8, "big"),
            "bits 63 are clear",
        ),
        (ast.BitsRelation.SET, (31,), DataType.UNSIGNED32, b"\x80\x00\x00\x00", None),
        (ast.BitsRelation.CLEAR, (32,), DataType.UNSIGNED32, b"\xff\xff\xff\xff", None),
    ],
)
def test_bits_are_read_from_the_octets_unsigned(
    relation, bits, data_type, payload, problem
):
    value = constraints.bits_value(data_type, payload)
    assert value is not None
    assert constraints.bits_problem(relation, bits, value, 8 * len(payload)) == problem
    found = constraints.check(
        ast.BitsRule(relation=relation, bits=bits), payload, data_type
    )
    assert found == constraints.Check(problem is None, problem)


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_the_plugin_reads_bits_from_the_octets_unsigned(lua, tmp_path):
    cases = [
        ("only", "0", DataType.INTEGER32, b"\xff\xff\xff\xff"),
        ("set", "63", DataType.UNSIGNED64, (2**63).to_bytes(8, "big")),
        ("set", "63", DataType.UNSIGNED64, (2**63 - 1).to_bytes(8, "big")),
        ("set", "31", DataType.UNSIGNED32, b"\x80\x00\x00\x00"),
        ("set", "31", DataType.INTEGER32, b"\x80\x00\x00\x00"),
        ("clear", "31", DataType.INTEGER64, b"\xff" * 8),
        ("set", "0", DataType.INTEGER32, b"\xff\xff\xff"),
    ]
    script = (
        f"local core = dofile({json.dumps(str(CORE))})\n"
        "local function unhex(text)\n"
        "  return (text:gsub('..', function(pair)\n"
        "    return string.char(tonumber(pair, 16)) end))\n"
        "end\n"
        "for index = 1, #arg, 4 do\n"
        "  local rule = { r = arg[index], b = { tonumber(arg[index + 1]) } }\n"
        "  print(core.bits_problem(rule, arg[index + 2], unhex(arg[index + 3]))"
        " or 'ok')\n"
        "end\n"
    )
    arguments = [
        part
        for relation, bit, data_type, payload in cases
        for part in (relation, bit, data_type.value, payload.hex())
    ]
    done = _run(lua, tmp_path, script, arguments).stdout.splitlines()

    assert done == [
        "bits " + ", ".join(map(str, range(1, 32))) + " set, only 0 may be",
        "ok",
        "bit 63 clear, must be set",
        "ok",
        "ok",
        "bit 31 set, must be clear",
        # An Integer32 of 3 octets is no integer: not checked.
        "ok",
    ]
    held = [False, True, False, True, True, False, None]
    for (relation, bit, data_type, payload), holds in zip(cases, held, strict=True):
        rule = ast.BitsRule(relation=ast.BitsRelation(relation), bits=(int(bit),))
        assert constraints.check(rule, payload, data_type).holds is holds


_NUMBERS = (
    plugin_rules.HEAD
    + """

; Type: Message
; Name: Number-Request, NUR
; Section: 6.1.1
<Number-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Nu-Wide ]
        [ Nu-Listed ]
        [ Nu-All ]
        [ Nu-Signed ]
        [ Nu-Flag ]
        *[ AVP ]


; Type: Interpreted Constraints
; AVP: Nu-Wide
; Section: 6.2.1
; Versions: 19.0.0
> At most 2^53.
    range 0..9007199254740992


; Type: Interpreted Constraints
; AVP: Nu-Listed
; Command: Number-Request
; Section: 6.1.1
; Versions: 19.0.0
> One above 2^53 beside a flag.
    values 9007199254740993 if Nu-Flag


; Type: Interpreted Constraints
; AVP: Nu-All
; Section: 6.2.3
; Versions: 19.0.0
> Never all ones.
    exclude 18446744073709551615


; Type: Interpreted Constraints
; AVP: Nu-Signed
; Section: 6.2.4
; Versions: 19.0.0
> Negative.
    range -9223372036854775808..-1


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type         Must
Nu-Wide           1      6.2.1     Unsigned64   M,V
Nu-Listed         2      6.2.2     Unsigned64   M,V
Nu-All            3      6.2.3     Unsigned64   M,V
Nu-Signed         4      6.2.4     Integer64    M,V
Nu-Flag           5      6.2.5     Unsigned32   M,V
"""
)


def _nur(*avps: bytes) -> bytes:
    return plugin_rules.message(
        9, plugin_rules.R | plugin_rules.P, 16777990, *plugin_rules.base(), *avps
    )


def _u64(value: int) -> bytes:
    return value.to_bytes(8, "big", signed=value < 0)


# (the AVP's code, its payload, the note the plugin gives or None)
_NUMBERED = [
    (
        1,
        _u64(2**53 + 1),
        ("constraint-range", "9007199254740993, not 0 to 9007199254740992"),
    ),
    (1, _u64(2**53), None),
    (3, _u64(2**64 - 1), ("constraint-exclude", "18446744073709551615 is excluded")),
    (3, _u64(2**64 - 2), None),
    (4, _u64(-(2**63)), None),
    (4, _u64(0), ("constraint-range", "0, not -9223372036854775808 to -1")),
    *((code, bytes(size), None) for code in (1, 3, 4) for size in (3, 5, 7, 9)),
]


@pytest.mark.skipif(not LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", LUAS)
def test_64_bit_rules_are_exact_in_both_checkers(lua, tmp_path):
    rules = plugin_rules.write_rules(tmp_path, _NUMBERS, 16777990)
    messages = [_nur(plugin_rules.avp(code, payload)) for code, payload, _ in _NUMBERED]
    # 2^53 against `values 9007199254740993 if Nu-Flag`, the flag present.
    flag = plugin_rules.avp(5, _u32(1))
    messages.append(_nur(plugin_rules.avp(2, _u64(2**53)), flag))
    messages.append(_nur(plugin_rules.avp(2, _u64(2**53 + 1)), flag))
    judged = plugin_rules.judge(lua, rules, tmp_path, messages)

    names = {1: "Nu-Wide", 3: "Nu-All", 4: "Nu-Signed"}
    types = {1: DataType.UNSIGNED64, 3: DataType.UNSIGNED64, 4: DataType.INTEGER64}
    for (code, payload, expected), found in zip(_NUMBERED, judged, strict=False):
        notes = [(rule, text) for rule, _, text in found.notes()]
        assert notes == ([] if expected is None else [expected]), (code, payload)
        python = constraints.check(
            plugin_rules.rule(_NUMBERS, names[code]), payload, types[code]
        )
        if len(payload) != 8:
            assert python.holds is None
        else:
            assert python == constraints.Check(
                expected is None, None if expected is None else expected[1]
            )
    listed = plugin_rules.rule(_NUMBERS, "Nu-Listed")
    for found, value, breached in (
        (judged[-2], 2**53, True),
        (judged[-1], 2**53 + 1, False),
    ):
        said = (
            [
                (
                    "constraint-values",
                    f"{value}, but only 9007199254740993 with Nu-Flag",
                )
            ]
            if breached
            else []
        )
        assert [(rule, text) for rule, _, text in found.notes()] == said
        run = [
            constraints.Avp("Nu-Listed", DataType.UNSIGNED64, _u64(value)),
            constraints.Avp("Nu-Flag", DataType.UNSIGNED32, _u32(1)),
        ]
        assert constraints.holds(listed, "Nu-Listed", run) == constraints.Check(
            not breached, said[0][1] if breached else None
        )
