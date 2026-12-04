"""Whose messages an application's rules hold in, and of which AVPs, as the
rule set says (APPLICABILITY-2): a rule naming its command or messages on
those prints, one on what an AVP is (`; Holds: format`, or the defining
document's unscoped value rule) wherever a `* [ AVP ]` admits it, every
other where every step down to its AVP is listed, each on an AVP's vendor
and code and never its name; a document's flag rows in its own messages,
never another's at a position its `* [ AVP ]` alone admits; and a build
limited to an application (`--application`) says of its messages what the
whole build does. The corpus's builds are test_application_builds.py's."""

import shutil
from pathlib import Path

import plugin_rules
import pytest
from click.testing import CliRunner
from seanchai_corpus import CORPUS_DIR

from seanchai import constraints, wireshark
from seanchai.cli import main
from seanchai.dad import parser
from seanchai.dad.ast import DataType
from seanchai.linter import lint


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
def test_a_documents_flag_rules_hold_in_its_messages_alone(lua, tmp_path):
    # RFC 6733 sections 2.3 and 4.1: an AVP another document's command admits
    # through its `* [ AVP ]` is an optional one, its M bit as the sending
    # application sets it; a P bit is RFC 6733's to warn of. The defining
    # document's table holds in its own messages wherever they carry the AVP,
    # the second application's too; never at a position another document's
    # `* [ AVP ]` alone admits (BUILD-D ruling 1).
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
    assert said[3:6] == [[], [], [("flag-p", "Ow-A")]]
    assert said[6:] == said[:3]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    "table", ["V M P", "V M,P -", "M,V - P", "M,P,V - -", "V - M,P"]
)
def test_a_foreign_tables_flag_rules_neither_make_nor_hide_a_finding(
    lua, tmp_path, table
):
    # RFC 6733 sections 2.3 and 4.1. Whatever another application's table says
    # of an AVP's M and P bits, at the top level and inside a grouped AVP: M
    # set or clear is nothing to warn of, a P bit RFC 6733's warning.
    must, may, must_not = table.split()
    home = _HOME.replace(
        "Unsigned32    M,V    -     P", f"Unsigned32    {must}    {may}     {must_not}"
    )
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, home, _AWAY, *options)
        cases = [
            _request(11, _THERE, held)
            for flags in (0, _M, 0x20, _M | 0x20)
            for avp in (_u32(2, 1, flags),)
            for held in (avp, plugin_rules.avp(1, avp, flags=0))
        ]
        said = [
            [(rule, path) for _, rule, path, _ in found.findings]
            for found in plugin_rules.judge(lua, rules, tmp_path, cases)
        ]
        warned = [[("flag-p", "Ow-A")], [("flag-p", "Ow-G > Ow-A")]]
        assert said == [[], []] * 2 + warned * 2, options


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
        ("Ow-A", "encoding digits", "", b"A"),
        ("Ow-A", "range 2..3 if Ow-A = 1", "", b"A"),
        ("Ow-A", "range 2..3 if @message/Session-Id", "", b"A"),
        ("Ow-A", "range 2..3 if @header/R", "", b"A"),
        ("Ow-A", "differs count(Ow-A)", "", b"A"),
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
def test_which_of_an_applications_interpreted_rules_hold_in_others_messages(
    lua, tmp_path, avp, line, within, held
):
    # Of an AVP another's command admits through its `* [ AVP ]`: a block with
    # no scope says what the AVP's own value is wherever it goes; all else is
    # the application's.
    general = not within and (
        line.split()[0] in {"range", "exclude", "values", "length", "bits", "encoding"}
        and "@" not in line
    )
    scope = f"; Within: {within}\n" if within else ""
    home = _FREE.replace("[ Ow-G ]", "*[ Ow-G ]") + _block(avp, line, scope)
    if not within:
        # What Python says of the rule, by the one definition there is.
        rule = plugin_rules.rule(home, avp)
        assert constraints.general(rule) is general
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
    assert there.findings == (here.findings if general else [])
    assert other.findings == there.findings
    if general:
        # Inside a grouped AVP of the same application alike.
        inside = plugin_rules.avp(1, avps[0], flags=0)
        (deep,) = plugin_rules.judge(
            lua, rules, tmp_path, [_request(11, _THERE, inside)]
        )
        assert [(r, p) for r, p, _ in deep.notes()] == [
            (f"constraint-{kind}", "Ow-G > Ow-A")
        ]
    for application, code in ((_HERE, 9), (_THERE, 11), (_OTHER, 10)):
        own = _away_rules(tmp_path, home, _AWAY, "--application", str(application))
        (alone,) = plugin_rules.judge(
            lua, own, tmp_path, [_request(code, application, *avps)]
        )
        whole = {_HERE: here, _THERE: there, _OTHER: other}[application]
        assert alone.findings == whole.findings
        assert alone.unchecked == whole.unchecked
    # Read for the other application, within the grouped AVP or with no
    # scope (a sentence naming an interface), whose command now lists the
    # AVPs: there, and not at home, the application's own build saying so
    # too. A rule on what the AVP is holds there as it did; any other where
    # the command lists the AVP (APPLICABILITY-2: a carried rule holds where
    # every step down to its subject is listed).
    header = f"; AVP: {avp}\n{scope}"
    told = home.replace(header, f"{header}; Application-ID: {_OTHER}\n").replace(
        _command("Home-Second-Request", "6.1.2", 10, _OTHER),
        _command("Home-Second-Request", "6.1.2", 10, _OTHER, "*[ Ow-G ]", "[ Ow-A ]"),
    )
    assert told.count(f"; Application-ID: {_OTHER}") == 1
    found = {each.rule for each in lint(parser.parse(told))}
    assert "constraint-command-unknown" not in found
    rules = _away_rules(tmp_path, told, _AWAY)
    here, there, other = plugin_rules.judge(lua, rules, tmp_path, cases)
    assert (here.notes(), there.notes()) == ([], [])
    assert [rule for rule, *_ in other.notes()] == [f"constraint-{kind}"]
    for application, code in ((_HERE, 9), (_THERE, 11), (_OTHER, 10)):
        own = _away_rules(tmp_path, told, _AWAY, "--application", str(application))
        (alone,) = plugin_rules.judge(
            lua, own, tmp_path, [_request(code, application, *avps)]
        )
        whole = {_HERE: here, _THERE: there, _OTHER: other}[application]
        assert alone.findings == whole.findings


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
@pytest.mark.parametrize("reached", [False, True])
def test_an_avp_of_no_application_is_optional_where_a_wildcard_admits_it(
    lua, tmp_path, reached
):
    # TS 29.990 printing no command, as RFC 7683 and RFC 5580: what its prose
    # says of the AVP's own value holds in every message, and a rule within
    # its grouped AVP where the block says it holds wherever the AVP goes
    # (`; Holds: format`, BUILD-D ruling 2), also where another application's
    # command lists the AVP (`reached`); an unmarked one is carried, holding
    # where every step down to it is listed alone; and no M bit rule, of its
    # table or prose, is asked of an AVP a `* [ AVP ]` admits (RFC 6733
    # section 2.3), nor RFC 6733's own, unless the carrying document re-uses
    # the AVP: its re-used row, empty, reaches TS 29.990's (BUILD-D ruling 1).
    start = _HOME.index("\n\n; Type: Message")
    home = _HOME[:start] + _HOME[_HOME.index("\n\n; Type: Grouped AVP") :]
    home = home.replace("10415>\n        [ Ow-A ]", "10415>\n        *[ Ow-A ]")
    within = "; Within: Ow-G\n; Holds: format\n"
    home += (
        _block("Ow-A", "range 2..3")
        + _block("Ow-B", "flag M set")
        + _block("Ow-B", "present-if Ow-A", within)
        + _block("Ow-A", "exclude 2", within)
    )
    away = _AWAY
    if reached:
        away += (
            _command("Other-Own-Request", "6.1.2", 12, _OTHER, "[ Ow-G ]", "[ Ow-B ]")
            + """

; Type: Reused AVPs
; Section: 6.3
; Columns: Name   From
Ow-G              TS29.990
Ow-A              TS29.990
Ow-B              TS29.990
"""
        )
    user = plugin_rules.avp(1, b"someone", vendor=None, flags=0)
    group = plugin_rules.avp(1, _u32(2, 2), flags=0)
    sent = _request(11, _THERE, _u32(2, 1), _u32(3, 1), _u32(3, 1, _M), user, group)
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, home, away, *options)
        (found,) = plugin_rules.judge(lua, rules, tmp_path, [sent])
        reused = [
            ("flag-must", "Ow-A"),
            ("flag-must", "Ow-G"),
            ("flag-must", "Ow-G > Ow-A"),
            ("flag-must-not", "Ow-B[2]"),
        ]
        assert sorted((rule, path) for _, rule, path, _ in found.findings) == [
            ("constraint-exclude", "Ow-G > Ow-A"),
            ("constraint-present-if", "Ow-G"),
            ("constraint-range", "Ow-A"),
            *(reused if reached else []),
        ], options
    unmarked = _away_rules(tmp_path, home.replace("; Holds: format\n", ""), away)
    (found,) = plugin_rules.judge(lua, unmarked, tmp_path, [sent])
    assert [
        (rule, path) for _, rule, path, _ in found.findings if "constraint" in rule
    ] == [("constraint-range", "Ow-A")]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_the_base_protocols_table_asks_no_m_bit_of_an_optional_avp(lua, tmp_path):
    # RFC 6733 sections 1.3 and 2.3: Session-Timeout (27), M in section 4.5's
    # table, and Vendor-Specific-Application-Id (260), its members too, where
    # the command's `* [ AVP ]` alone admits them; a listed Origin-Realm's M
    # bit is asked all the same, and what RFC 6733's prose says of the value.
    inner = plugin_rules.avp(266, plugin_rules.u32(10415), vendor=None, flags=0)
    inner += plugin_rules.avp(258, plugin_rules.u32(_THERE), vendor=None, flags=0)
    optional = [
        plugin_rules.avp(27, plugin_rules.u32(60), vendor=None, flags=0),
        plugin_rules.avp(260, inner, vendor=None, flags=0),
    ]
    head = [
        plugin_rules.avp(263, b"client.example.com;1;1", vendor=None),
        plugin_rules.avp(277, plugin_rules.u32(1), vendor=None),
        plugin_rules.avp(264, b"client.example.com", vendor=None),
        plugin_rules.avp(296, b"example.com", vendor=None, flags=0),
        plugin_rules.avp(283, b"example.com", vendor=None),
    ]
    listed = plugin_rules.message(
        11, plugin_rules.R | plugin_rules.P, _THERE, *head, *optional
    )
    zero = plugin_rules.avp(265, plugin_rules.u32(0), vendor=None, flags=0)
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, _FREE, _AWAY, *options)
        clean, asked, value = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [_request(11, _THERE, *optional), listed, _request(11, _THERE, zero)],
        )
        assert clean.findings == []
        assert [(rule, path) for _, rule, path, _ in asked.findings] == [
            ("flag-must", "Origin-Realm")
        ]
        assert [(rule, path) for _, rule, path, _ in value.findings] == [
            ("constraint-exclude", "Supported-Vendor-Id")
        ]


_EXTENSION = """

; Type: AVP Table
; Section: 6.2
; Columns: Name        Code   Section   Type          Must   May   M.not
Away-Extension         77     6.2.1     Unsigned32    V      M     -
Away-Group             78     6.2.2     Grouped       V      M     -


; Type: Grouped AVP
; Name: Away-Group
; Section: 6.2.2
Away-Group ::= < AVP header: 78 10415 >
        [ Away-Extension ]
        *[ AVP ]
"""


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize("deep", [False, True])
@pytest.mark.parametrize(
    ("line", "scope", "broken"),
    [
        # Each rule comparing a Grouped value, on two Ow-G beside each other,
        # or on the top level's Ow-A: whether the octets agree or differ.
        ("unique", "; Within: Ow-G\n", "same"),
        ("unique", "; Command: Home-Own-Request\n; Within: Ow-G\n", "same"),
        ("equals @message/Ow-A", "; Within: Ow-G\n", "other"),
        ("excludes Ow-A = @message/Ow-A", "; Within: Ow-G\n", "same"),
        ("requires Ow-A = @message/Ow-A", "; Within: Ow-G\n", "other"),
    ],
)
def test_a_grouped_value_is_compared_whatever_application_types_its_content(
    lua, tmp_path, line, scope, broken, deep
):
    # Ow-A holds through its `*[ AVP ]` an AVP another application's table
    # types, here alone, there within that application's grouped AVP: that it
    # frames is the corpus's to say in either build.
    home = (
        _FREE.replace("[ Ow-G ]", "*[ Ow-G ]")
        .replace("6.2.2     Unsigned32", "6.2.2     Grouped   ")
        .replace("        [ Ow-B ]\n", "        *[ AVP ]\n")
        + "\n\n; Type: Grouped AVP\n; Name: Ow-A\n; Section: 6.2.2\n"
        "Ow-A ::= < AVP header: 2 10415 >\n        *[ AVP ]\n"
        + _block("Ow-A", line, scope)
    )
    away = _AWAY + _EXTENSION
    assert [e.rule for e in lint(parser.parse(home)) if "constraint" in e.rule] == []

    def value(number: int) -> bytes:
        held = _u32(77, number)
        return plugin_rules.avp(78, held, flags=0) if deep else held

    def message(first: int, second: int) -> bytes:
        one = plugin_rules.avp(2, value(first), flags=0)
        two = plugin_rules.avp(2, value(second), flags=0)
        if line == "unique":
            return _request(
                9,
                _HERE,
                plugin_rules.avp(1, one, flags=0),
                plugin_rules.avp(1, two, flags=0),
            )
        return _request(9, _HERE, one, plugin_rules.avp(1, two, flags=0))

    cases = [message(1, 1), message(1, 2)]
    told = [
        plugin_rules.judge(
            lua, _away_rules(tmp_path, home, away, *options), tmp_path, cases
        )
        for options in ((), ("--application", str(_HERE)))
    ]
    for same, other in told:
        bad, good = (same, other) if broken == "same" else (other, same)
        assert [rule for _, rule, *_ in bad.findings] == [
            f"constraint-{line.split()[0]}"
        ]
        assert good.findings == []


_SAME_NAME = """

; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May   M.not
Ow-A              77     6.2.1     Unsigned32    V      M     -
"""


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize("scope", ["command", "path", "within", "messages"])
@pytest.mark.parametrize(
    "line",
    [
        *("range 2..3", "exclude 1", "values 2, 3", "length 5 octets"),
        *("bits clear 0", "encoding digits", "absent", "occurs 2..3", "flag M set"),
        *("excludes Ow-A", "excludes Session-Id", "differs count(Ow-A)"),
        *("range 2..3 if Ow-A", "values 2, 3 if Ow-A = 1", "requires Ow-B"),
    ],
)
def test_a_rule_holds_of_an_avps_code_and_vendor_never_its_name(
    lua, tmp_path, line, scope
):
    # TS 29.991 names its AVP 77 Ow-A as TS 29.990 names its AVP 2: a rule of
    # TS 29.990 on Ow-A, which the body admits only through its `* [ AVP ]`,
    # is on 2 alone, whichever of them is sent.
    home = _FREE.replace("    [ Ow-A ]\n        *[ AVP ]", "    *[ AVP ]")
    home = home.replace("        [ Ow-A ]\n        [ Ow-B ]\n", "        *[ AVP ]\n")
    extension = _SAME_NAME
    if line.startswith(("length", "encoding")):
        home = home.replace("6.2.2     Unsigned32 ", "6.2.2     OctetString")
        extension = extension.replace("Unsigned32 ", "OctetString")
    inside = scope in ("path", "within")
    if not inside:
        line = line.replace("requires Ow-B", "requires Ow-G")
    elif "Session-Id" in line:
        line = "excludes @message/Session-Id"
    home += _block(
        "Ow-A",
        line,
        {
            "command": "; Command: Home-Own-Request\n",
            "path": "; Command: Home-Own-Request\n; Within: Ow-G\n",
            "within": "; Within: Ow-G\n",
            "messages": "; Messages: requests\n",
        }[scope],
    )
    assert [e.rule for e in lint(parser.parse(home)) if "constraint" in e.rule] == []

    def sent(*avps: bytes) -> bytes:
        if inside:
            return _request(9, _HERE, plugin_rules.avp(1, b"".join(avps), flags=0))
        return _request(9, _HERE, *avps)

    own, foreign = _u32(2, 1), _u32(77, 1)
    for options in ((), ("--application", str(_HERE))):
        rules = _away_rules(tmp_path, home, _AWAY + extension, *options)
        neither, theirs, ours, both = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [sent(), sent(foreign), sent(own), sent(foreign, own)],
        )
        # The other's is as none, and beside its own nothing more. A rule
        # within Ow-G naming no command is carried: it does not reach a member
        # Ow-G's `* [ AVP ]` alone admits (APPLICABILITY-2).
        kind = f"constraint-{line.split()[0]}"
        assert [rule for rule, *_ in ours.notes()] == (
            [] if scope == "within" else [kind]
        ), options
        assert both.findings == ours.findings, options
        assert theirs.findings == neither.findings, options
        assert neither.findings == [] or kind == "constraint-occurs", options


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    "line",
    [
        "absent-if Ow-A",
        "absent-if Ow-A = 1",
        "absent-if count(Ow-A) = 1",
        "absent-if @message/Ow-A",
        "absent-if Ow-G/Ow-A",
        "absent-if Ow-G[Ow-A]",
        "absent-if Ow-G[Ow-A = 1]",
        "absent-if Session-Id and Ow-A in 1, 2",
    ],
)
def test_an_operand_is_an_avps_code_and_vendor_never_its_name(lua, tmp_path, line):
    home = _FREE.replace("    [ Ow-A ]\n        *[ AVP ]", "    *[ AVP ]")
    home = home.replace("        [ Ow-A ]\n        [ Ow-B ]\n", "        *[ AVP ]\n")
    top = "@message" in line
    if top:
        # Ow-B listed in Ow-G, the rule within it being carried there alone.
        header = "< AVP header: 1 10415 >\n"
        assert f"{header}        *[ AVP ]" in home
        home = home.replace(header, f"{header}        [ Ow-B ]\n")
    home += _block(
        "Ow-B", line, "; Within: Ow-G\n" if top else "; Command: Home-Own-Request\n"
    )
    grouped = "Ow-G" in line
    b = _u32(3, 1)
    sent = [
        _request(
            9,
            _HERE,
            plugin_rules.avp(1, held, flags=0) if grouped else held,
            plugin_rules.avp(1, b, flags=0) if top else b,
        )
        for held in (_u32(2, 1), _u32(77, 1))
    ]
    for options in ((), ("--application", str(_HERE))):
        rules = _away_rules(tmp_path, home, _AWAY + _SAME_NAME, *options)
        own, other = plugin_rules.judge(lua, rules, tmp_path, sent)
        assert [rule for rule, *_ in own.notes()] == ["constraint-absent-if"], options
        assert other.findings == [], options


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize("listed", [True, False])
def test_a_rule_of_every_message_is_on_the_avp_its_own_document_means(
    lua, tmp_path, listed
):
    # TS 29.991 is built on TS 29.990, whose rule holds in every request, and
    # prints an Ow-A of its own: the rule is on TS 29.990's AVP 2, which its
    # command admits where it lists its own 77, or does not.
    home = _FREE + _block("Ow-A", "absent", "; Messages: requests\n")
    away = _AWAY.replace("; Bases: RFC6733", "; Bases: TS29.990, RFC6733")
    if listed:
        away = away.replace("        *[ AVP ]", "        [ Ow-A ]\n        *[ AVP ]")
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, home, away + _SAME_NAME, *options)
        own, theirs = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [_request(11, _THERE, _u32(77, 1)), _request(11, _THERE, _u32(2, 1))],
        )
        assert own.findings == []
        assert [rule for rule, *_ in theirs.notes()] == (
            [] if listed else ["constraint-absent"]
        )


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
def test_a_grouped_avps_rule_is_not_carried_to_anothers_member_of_the_name(
    lua, tmp_path
):
    # TS 29.991 prints TS 29.990's Ow-G again with an Ow-A of its own in it:
    # TS 29.990's rule within Ow-G on Ow-A is not on that one; on Ow-B, which
    # both mean alike, it is.
    home = _FREE + _block("Ow-A", "exclude 1", "; Within: Ow-G\n")
    home += _block("Ow-B", "exclude 1", "; Within: Ow-G\n")
    away = (
        _AWAY.replace("; Bases: RFC6733", "; Bases: TS29.990, RFC6733").replace(
            "        *[ AVP ]", "        [ Ow-G ]\n        *[ AVP ]"
        )
        + _SAME_NAME
        + "Ow-G              1      6.2.2     Grouped       V      M     -\n"
        + """

; Type: Grouped AVP
; Name: Ow-G
; Section: 6.2.2
Ow-G ::= < AVP header: 1 10415 >
        [ Ow-A ]
        [ Ow-B ]
"""
    )
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, home, away, *options)
        (found,) = plugin_rules.judge(
            lua,
            rules,
            tmp_path,
            [_request(11, _THERE, plugin_rules.avp(1, _u32(77, 1) + _u32(3, 1)))],
        )
        assert [(r, p) for r, p, _ in found.notes()] == [
            ("constraint-exclude", "Ow-G > Ow-B")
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
    out.write_text(wireshark.generate(rules_only=True).text, "utf-8")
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
def test_an_extension_is_held_to_what_its_document_says_it_is(
    lua, tmp_path, whole_rules
):
    # In an S6c SRR, which admits each through its `* [ AVP ]`, in both
    # builds: RFC 7683 section 7.2 reserves zero of OC-Feature-Vector, though
    # other applications' commands list it; TS 29.272 clause 7.3.59's Kc is 8
    # octets wherever it goes; RFC 6733's Session-Binding and Multi-Round-Time-Out,
    # M in its table, are optional here (section 2.3). TS 29.272 clause
    # 7.3.37's QCI "cannot be sent over S6a/S6d", which S6c is not.
    def feature(value: int) -> bytes:
        held = plugin_rules.avp(622, value.to_bytes(8, "big"), vendor=None, flags=0)
        return plugin_rules.avp(621, held, vendor=None, flags=0)

    def sent(*avps: bytes) -> bytes:
        return plugin_rules.message(
            8388647,
            plugin_rules.R | plugin_rules.P,
            16777312,
            *plugin_rules.base(),
            *avps,
        )

    timeout = [
        plugin_rules.avp(code, plugin_rules.u32(1), vendor=None, flags=0)
        for code in (272, 270)
    ]
    priority = plugin_rules.avp(1034, _u32(1046, 1), flags=0)
    qos = plugin_rules.avp(1431, _u32(1028, 1) + priority, flags=0)
    cases = [sent()] + [
        sent(each)
        for each in (
            feature(1),
            plugin_rules.avp(1453, b"12345678", flags=0),
            *timeout,
            qos,
            feature(0),
            plugin_rules.avp(1453, b"x", flags=0),
        )
    ]
    own = tmp_path / "s6c.lua"
    own.write_text(
        wireshark.generate(application_ids=[16777312], rules_only=True).text, "utf-8"
    )
    for rules in (whole_rules, own):
        bare, *judged = plugin_rules.judge(lua, rules, tmp_path, cases)
        added = [
            [found[1:3] for found in each.findings if found not in bare.findings]
            for each in judged
        ]
        assert added[:5] == [[]] * 5
        assert added[5:] == [
            [("constraint-exclude", "OC-Supported-Features > OC-Feature-Vector")],
            [("constraint-length", "Kc")],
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


_PLAIN = [
    "absent",
    "range 2..3",
    "exclude 1",
    "values 2, 3",
    "length 5 octets",
    "bits clear 0",
    "encoding digits",
    "range 2..3 if Ow-A = 1",
    "range 2..3 if @header/R",
    "absent-if @header/Command-Code in 11, 12",
    "excludes @message/Session-Id",
    "differs count(@message/Session-Id)",
    "flag M set",
]
# Every kind of rule of TS 29.990 on an AVP it defines, in each scope of no
# command, each broken by Ow-A = 1 alone in Ow-G or at the top level.
_PROCEDURES = [
    *(("Ow-A", line, "") for line in _PLAIN),
    ("Ow-G", "members at-least-one Ow-B", ""),
    ("Ow-G", "members total 2..3", ""),
    ("Ow-G", "requires Ow-G/Ow-B", ""),
    *(
        (avp, line, "; Within: Ow-G\n")
        for avp, line in (
            *(("Ow-A", line) for line in _PLAIN if "Session-Id" not in line),
            ("Ow-A", "requires Ow-B"),
            ("Ow-A", "occurs 2"),
            ("Ow-B", "present"),
            ("Ow-B", "present-if Ow-A"),
        )
    ),
]


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("value", ["", "here", "there"])
@pytest.mark.parametrize(("avp", "line", "scope"), _PROCEDURES)
def test_another_commands_listing_imports_no_rule(tmp_path, avp, line, scope, value):
    """TS 29.991 re-uses TS 29.990's AVPs and lists them in its command 12: its
    command 11, which admits them through its `* [ AVP ]` alone, is held to what
    their values are and to nothing else TS 29.990 asks of them, as it is with
    no such command, whatever value rule TS 29.991 reads for them itself, of
    the AVP (`here`) or in its command 12 (`there`). Command 12 is held to it
    all."""
    home = _FREE + _block(avp, line, scope)
    reused = """

; Type: Reused AVPs
; Section: 6.3
; Columns: Name   From
Ow-A              TS29.990
Ow-B              TS29.990
Ow-G              TS29.990
"""
    away = _AWAY + _command(
        "Away-Second-Request", "6.1.2", 12, _THERE, "[ Ow-G ]", "[ Ow-A ]"
    )
    away += reused
    if value:
        command = "; Command: Away-Second-Request\n" if value == "there" else ""
        away += _block("Ow-A", "range 0..9", command, "6.3")
    general = (
        scope == ""
        and avp == "Ow-A"
        and constraints.general(plugin_rules.rule(home, avp))
    )
    # Its own rule on the AVP is read in place of TS 29.990's of it alone.
    replaced = value == "here" and (avp, scope) == ("Ow-A", "")
    group = plugin_rules.avp(1, _u32(2, 1), flags=0)
    inside = avp == "Ow-G" or scope != ""
    held = group if inside else _u32(2, 1)
    kind = "-".join(line.split()[: 2 if line.startswith("members total") else 1])
    cases = [_request(code, _THERE, held) for code in (11, 12)]
    for options in ((), ("--application", str(_THERE))):
        rules = _away_rules(tmp_path, home, away, *options)
        outputs = []
        for lua in plugin_rules.LUAS:
            by_wildcard, listed = plugin_rules.judge(lua, rules, tmp_path, cases)
            assert [r for r, *_ in by_wildcard.notes()] == (
                [f"constraint-{kind}"] if general and not replaced else []
            )
            assert [r for r, *_ in listed.notes()] == (
                [] if replaced else [f"constraint-{kind}"]
            )
            outputs.append((by_wildcard.findings, listed.findings))
        assert all(each == outputs[0] for each in outputs)


@pytest.mark.skipif(not plugin_rules.LUAS, reason="no Lua interpreter on PATH")
@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(
    ("line", "scope", "table"),
    [
        # Each table with no value rule and with one; each rule with one table.
        *(
            (line, "", table)
            for line in ("", "range 1..3")
            for table in ("V M P", "V M,P -", "M,V - P", "M,V P -", "V - M,P")
        ),
        ("exclude 9", "", "M,V P -"),
        ("values 1", "", "M,V P -"),
        ("bits set 0", "", "M,V P -"),
        ("range 1..3", "; Command: Away-Own-Request\n", "M,V P -"),
        ("range 1..3", "; Command: Away-Second-Request\n", "M,V P -"),
        ("absent-if Ow-B", "; Command: Away-Own-Request\n", "M,V P -"),
        ("range 1..3", "; Messages: requests\n", "M,V P -"),
    ],
)
def test_a_value_rule_asks_no_flag_of_another_documents_table(
    lua, tmp_path, line, scope, table
):
    """TS 29.991 reads a value rule for TS 29.990's Ow-A, anywhere: that says
    nothing of its M and P bits. Its re-used row does, the cells it leaves
    empty TS 29.990's row's (BUILD-D ruling 1: a delegation reaching a
    statement), and a `flag` rule does."""
    must, may, must_not = table.split()
    home = _HOME.replace(
        "Unsigned32    M,V    -     P", f"Unsigned32    {must}    {may}     {must_not}"
    )
    second = _command("Away-Second-Request", "6.1.2", 12, _THERE, "[ Ow-A ]")
    reused = """

; Type: Reused AVPs
; Section: 6.3
; Columns: Name   From       M-bit
Ow-A              TS29.990   {}
"""
    block = _block("Ow-A", line, scope, "6.3") if line else ""
    flags = (0, _M, 0x20, _M | 0x20)
    cases = [_request(11, _THERE, _u32(2, 1, each)) for each in flags]

    def asked(m_bit: str) -> list[list[tuple[str, str]]]:
        # The re-used row's M cell, else TS 29.990's; TS 29.990's P cell.
        cell = m_bit if m_bit != "-" else "MUST" if "M" in must else "-"
        if m_bit == "-" and "M" in must_not:
            cell = "MUST-NOT"
        found = []
        for each in flags:
            said = []
            if cell == "MUST" and not each & _M:
                said.append(("flag-must", "Ow-A"))
            if cell == "MUST-NOT" and each & _M:
                said.append(("flag-must-not", "Ow-A"))
            if "P" in must_not and each & 0x20:
                said.append(("flag-must-not", "Ow-A"))
            found.append(said)
        return found

    for options in ((), ("--application", str(_THERE))):

        def said(away, options=options, listed=False):
            rules = _away_rules(tmp_path, home, away, *options)
            sent = cases
            if listed:
                sent = [_request(12, _THERE, _u32(2, 1, each)) for each in flags]
            return [
                [(rule, path) for _, rule, path, _ in found.findings]
                for found in plugin_rules.judge(lua, rules, tmp_path, sent)
            ]

        for m_bit in ("-", "MUST", "MUST-NOT"):
            assert said(_AWAY + second + reused.format(m_bit) + block) == asked(
                m_bit
            ), m_bit
        # A `flag` rule is carried: it holds where the command lists Ow-A, not
        # where the `* [ AVP ]` alone admits it (APPLICABILITY-2).
        rule = _block("Ow-A", "flag M set", "", "6.3")
        note = ("constraint-flag", "Ow-A")
        away = _AWAY + second + reused.format("-") + block + rule
        assert said(away) == asked("-")
        assert said(away, listed=True) == [
            [*each, *([] if sent & _M else [note])]
            for each, sent in zip(asked("-"), flags, strict=True)
        ]
