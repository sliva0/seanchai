"""What neither checker reads: anything below a grouped AVP that does not frame,
or held by more grouped AVPs than `constraints.MAX_DEPTH`; a group as its own
duplicate; and a value with another reading's type. Each is held over every kind
of rule and every place a rule reads, by the Wireshark plugin's core in both
builds under every Lua, and by `seanchai.constraints`."""

import plugin_rules
import pytest
import test_application_rules as applications

from seanchai import constraints, corpus, wireshark
from seanchai.dad import parser
from seanchai.dad.ast import DataType
from seanchai.linter import lint

_HERE, _THERE = applications._HERE, applications._THERE
_block, _command = applications._block, applications._command
_request, _u32 = applications._request, applications._u32
_M = plugin_rules.M
_GROUPED, _UNSIGNED = DataType.GROUPED, DataType.UNSIGNED32

pytestmark = pytest.mark.skipif(
    not plugin_rules.LUAS, reason="no Lua interpreter on PATH"
)


def _group(code: int, *members: bytes, flags: int = 0) -> bytes:
    return plugin_rules.avp(code, b"".join(members), flags=flags)


def _builds(tmp_path, home, away, application=_HERE):
    """The rules of the whole and of the application's own build."""
    return [
        applications._away_rules(tmp_path, home, away, *options)
        for options in ((), ("--application", str(application)))
    ]


def _clean(*documents: str) -> None:
    """Nothing the linter says of the documents' interpreted rules."""
    for document in documents:
        found = [e for e in lint(parser.parse(document)) if "constraint" in e.rule]
        assert found == []


# Ow-Top holds Ow-G, Ow-G holds Ow-Inner, and each rule is on what Ow-Inner holds
# or reads it: as its subject, with no scope, within Ow-Inner and on the
# command's path; as an operand, a step, a selector's test, a count, a member of
# a value compared; or by what Ow-Inner's body prints.
_DEEP = (
    plugin_rules.HEAD
    + _command("Home-Own-Request", "6.1.1", 9, _HERE, "[ Ow-Top ]", "[ Ow-H ]")
    + """

; Type: Grouped AVP
; Name: Ow-Top
; Section: 6.2.1
Ow-Top ::= < AVP header: 6 10415 >
        [ Ow-G ]


; Type: Grouped AVP
; Name: Ow-H
; Section: 6.2.1
Ow-H ::= < AVP header: 9 10415 >
        [ Ow-K ]


; Type: Grouped AVP
; Name: Ow-G
; Section: 6.2.1
Ow-G ::= < AVP header: 1 10415 >
        *[ Ow-Inner ]


; Type: Grouped AVP
; Name: Ow-Inner
; Section: 6.2.1
Ow-Inner ::= < AVP header: 4 10415 >
        { Ow-A }
        { Ow-E }
        *[ AVP ]


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May   M.not
Ow-G              1      6.2.1     Grouped       V      M     -
Ow-Inner          4      6.2.1     Grouped       V      M     -
Ow-Top            6      6.2.1     Grouped       V      M     -
Ow-H              9      6.2.1     Grouped       V      M     -
Ow-K              10     6.2.1     Unsigned32    V      M     -
Ow-A              2      6.2.2     Unsigned32    M,V    -     -
Ow-B              3      6.2.3     Unsigned32    V      M     -
Ow-C              5      6.2.4     Unsigned32    V      M     -
Ow-D              8      6.2.4     Unsigned32    V      M     -
Ow-E              7      6.2.4     Unsigned32    V      M     -
"""
)
_INNER = "Ow-Top/Ow-G/Ow-Inner"
_SCOPES = {
    "none": "",
    "within": "; Within: Ow-Inner\n",
    "path": f"; Command: Home-Own-Request\n; Within: {_INNER}\n",
}
_VALUES = [
    ("Ow-A", line)
    for line in (
        "range 2..3",
        "exclude 1",
        "values 2, 3",
        "bits clear 0",
        "length 5 octets",
        "range 2..3 if @header/R",
        "absent-if @header/R",
        "excludes @message/Session-Id",
        "differs count(@message/Ow-Top)",
        "flag M set",
        "absent",
    )
]
_SIBLINGS = [
    ("Ow-A", "requires Ow-E"),
    ("Ow-A", "values 2, 3 if Ow-B"),
    ("Ow-A", "differs count(Ow-A)"),
    ("Ow-A", "occurs 2..3"),
    ("Ow-A", "unique"),
    ("Ow-E", "present"),
    ("Ow-E", "present-if Ow-A"),
]
_OPERANDS = [
    ("Ow-C", "requires not Ow-Top/Ow-G/Ow-Inner/Ow-A"),
    ("Ow-C", "excludes Ow-Top/Ow-G/Ow-Inner/Ow-A = 1"),
    ("Ow-C", "excludes Ow-Top/Ow-G/Ow-Inner/Ow-A bit 0"),
    ("Ow-C", "excludes Ow-Top/Ow-G/Ow-Inner[Ow-A = 1]"),
    ("Ow-C", "excludes Ow-Top/Ow-G/Ow-Inner[not Ow-E]"),
    ("Ow-C", "excludes count(Ow-Top/Ow-G/Ow-Inner/Ow-A) = 2"),
    ("Ow-C", "excludes not Ow-Top/Ow-G/Ow-Inner/Ow-E"),
    ("Ow-K", "excludes @message/Ow-Top = @message/Ow-Top"),
    ("Ow-K", "excludes @message/Ow-Top/Ow-G/Ow-Inner = @message/Ow-Top/Ow-G/Ow-Inner"),
    ("Ow-C", "differs Ow-Top/Ow-G/Ow-Inner/Ow-A"),
    ("Ow-C", "below Ow-Top/Ow-G/Ow-Inner/Ow-A"),
    ("Ow-C", "equals count(Ow-Top/Ow-G/Ow-Inner/Ow-A)"),
    ("Ow-C", "range 5 if Ow-Top/Ow-G/Ow-Inner/Ow-A"),
    ("Ow-D", "present-if Ow-Top/Ow-G/Ow-Inner/Ow-A"),
    ("Ow-D", "present-if not Ow-Top/Ow-G/Ow-Inner/Ow-E"),
]


def _operand_scope(avp: str) -> str:
    return "; Within: Ow-H\n" if avp == "Ow-K" else "; Command: Home-Own-Request\n"


_INSIDE = [
    ("Ow-Inner", "members at-least-one Ow-E", "; Within: Ow-G\n"),
    ("Ow-Inner", "members total 5", ""),
    ("Ow-Inner", "requires Ow-Inner/Ow-E", "; Within: Ow-G\n"),
    ("Ow-Top", "flag M clear deep", "; Command: Home-Own-Request\n"),
]
_ALL = (
    [(avp, line, _SCOPES["none"]) for avp, line in _VALUES]
    + [
        (avp, line, _SCOPES[scope])
        for scope in ("within", "path")
        for avp, line in (*_VALUES, *_SIBLINGS)
        if (avp, line) != ("Ow-A", "absent")
    ]
    + [(avp, line, _operand_scope(avp)) for avp, line in _OPERANDS]
    + _INSIDE
)


def _kind(line: str) -> str:
    return "-".join(line.split()[: 2 if line.startswith("members total") else 1])


@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize("bad", ["after", "past", "unpadded", "first"])
def test_nothing_below_a_group_that_does_not_frame_is_read(lua, tmp_path, bad):
    """Whichever of the grouped AVPs holding it does not frame, and however: the
    framing is all that is said, by no rule of any kind and no check of a
    body, a flag, a type or an occurrence."""
    home = _DEEP + "".join(
        _block(avp, line, scope, f"6.2.{10 + index}")
        for index, (avp, line, scope) in enumerate(_ALL)
    )
    # The M bit set is `flag M clear deep`'s to say, clear its table's.
    leaf = _u32(2, 1) + plugin_rules.avp(3, b"123", flags=_M)
    broken = {
        "after": lambda data: data + b"bad!",
        "past": lambda data: data + _u32(3, 1)[:-4],
        "unpadded": lambda data: data + plugin_rules.avp(3, b"12345")[:-3],
        "first": lambda data: b"\0\0\0\7\x40\0\0\4" + data,
    }[bad]

    def sent(where: str) -> bytes:
        def held(code: int, data: bytes) -> bytes:
            if where == {6: "top", 1: "group", 4: "inner"}[code]:
                # No padding outside: the length says how much it holds.
                data = broken(data)
            return plugin_rules.avp(code, data, flags=0)

        top = held(6, held(1, held(4, leaf) * 2))
        return _request(9, _HERE, top, _u32(5, 1), _group(9, _u32(10, 1)))

    for rules in _builds(tmp_path, home, applications._AWAY):
        cases = [sent(where) for where in ("", "top", "group", "inner")]
        control, *judged = plugin_rules.judge(lua, rules, tmp_path, cases)
        # Every one of the rules is broken where everything frames.
        said = {rule for rule, *_ in control.notes()}
        assert said == {f"constraint-{_kind(line)}" for _, line, _ in _ALL}
        assert {rule for _, rule, *_ in control.findings} - said == {
            "avp-missing",
            "data-length",
            "flag-must",
        }
        for found, paths in zip(
            judged,
            (["Ow-Top"], ["Ow-Top > Ow-G"], ["Ow-Top > Ow-G > Ow-Inner"] * 2),
            strict=True,
        ):
            assert {severity for severity, *_ in found.findings} == {"error"}
            assert {rule for _, rule, *_ in found.findings} <= {
                "avp-truncated",
                "avp-length",
                "avp-padding",
            }, found.findings
            assert len(found.findings) == len(paths)
            for (_, _, path, _), start in zip(found.findings, paths, strict=True):
                assert path.replace("[1]", "").replace("[2]", "").startswith(start)


@pytest.mark.parametrize("lua", plugin_rules.LUAS)
@pytest.mark.parametrize(("avp", "line"), _OPERANDS)
def test_both_checkers_leave_unknown_what_a_broken_ancestor_holds(
    lua, tmp_path, avp, line
):
    """Each operand alone: broken where everything frames, and unknown to
    Python, silent in the plugin, where any grouped AVP on its way does not."""
    home = _DEEP + _block(avp, line, _operand_scope(avp))
    _clean(home)
    rule = plugin_rules.rule(home, avp)
    octets = plugin_rules.u32(1)
    cases, python = [], []
    for where in (None, 6, 1, 4):
        data, held = _u32(2, 1), (constraints.Avp("Ow-A", _UNSIGNED, octets),)
        for code, name in ((4, "Ow-Inner"), (1, "Ow-G"), (6, "Ow-Top")):
            times = 2 if code == 4 else 1
            framed = where != code
            data += b"" if framed else b"bad!"
            group = constraints.Avp(name, _GROUPED, data, held, framed=framed)
            data, held = plugin_rules.avp(code, data, flags=0) * times, (group,) * times
        run = [*held]
        cases.append(_request(9, _HERE, data, _u32(5, 1), _group(9, _u32(10, 1))))
        run.append(constraints.Avp("Ow-C", _UNSIGNED, octets))
        message = constraints.Message(0x80, 9, _HERE, run)
        if avp == "Ow-K":
            run = [constraints.Avp("Ow-K", _UNSIGNED, octets)]
        python.append(constraints.holds(rule, avp, run, message=message).holds)
    assert python == [False, None, None, None]
    for rules in _builds(tmp_path, home, applications._AWAY):
        judged = plugin_rules.judge(lua, rules, tmp_path, cases)
        kinds = [
            [r for r, *_ in found.notes() if r == f"constraint-{_kind(line)}"]
            for found in judged
        ]
        assert kinds == [[f"constraint-{_kind(line)}"], [], [], []]


# Ow-A within Ow-G in two blocks, of which either alone is the rule; Ow-G
# lists Ow-A, as a rule within it holds on its listed members alone.
_TWICE = applications._FREE.replace("[ Ow-G ]", "*[ Ow-G ]").replace(
    "        [ Ow-A ]\n        [ Ow-B ]\n", "        *[ Ow-A ]\n        *[ AVP ]\n"
)


@pytest.mark.parametrize(
    "scopes",
    [
        ("; Within: Ow-G\n",) * 2,
        ("; Within: Ow-G\n",) * 3,
        ("; Command: Home-Own-Request\n; Within: Ow-G\n",) * 2,
        ("; Within: Ow-G\n", f"; Within: Ow-G\n; Application-ID: {_HERE}\n"),
        (f"; Within: Ow-G\n; Application-ID: {_HERE}\n",) * 2,
        ("; Within: Ow-G\n", "; Command: Home-Own-Request\n; Within: Ow-G\n"),
    ],
)
def test_a_group_is_never_its_own_duplicate(tmp_path, scopes):
    """However many blocks hold its member unique: one scope's are refused by
    the linter, and to the core each block is its own rule (a rule set holds
    a block's rules once per block), each noting the same duplicate."""
    home = _TWICE + "".join(
        _block("Ow-A", "unique", scope, f"6.2.{5 + index}")
        for index, scope in enumerate(scopes)
    )
    refused = [
        (e.rule, e.severity) for e in lint(parser.parse(home)) if "constraint" in e.rule
    ]
    # A path's own beside the grouped AVP's is another scope, told already.
    apart = scopes[0] != scopes[1] and "Command" in scopes[1]
    if apart:
        assert refused == [("constraint-duplicate", "note")]
    else:
        assert refused == [("constraint-unique-twice", "error")] * (len(scopes) - 1)
    one, two = _u32(2, 1), _u32(2, 2)
    cases = [
        _request(9, _HERE, *(_group(1, *held) for held in groups))
        for groups in (
            ((one,),),
            ((one, one),),
            ((one,), (two,)),
            ((one, two), ()),
            ((one,), (one,)),
            ((one,), (two,), (one,)),
        )
    ]
    for rules in _builds(tmp_path, home, applications._AWAY):
        for lua in plugin_rules.LUAS:
            judged = plugin_rules.judge(lua, rules, tmp_path, cases)
            assert [found.findings for found in judged[:4]] == [[]] * 4
            for found, path in zip(
                judged[4:], ("Ow-G[2] > Ow-A", "Ow-G[3] > Ow-A"), strict=True
            ):
                assert [(r, p) for r, p, _ in found.notes()] == [
                    ("constraint-unique", path)
                ] * len(scopes)
    value = constraints.Avp("Ow-A", _UNSIGNED, plugin_rules.u32(1))
    alone = constraints.Avp("Ow-G", _GROUPED, members=(value, value))
    assert constraints.unique("Ow-A", [alone]).holds is True


def test_a_block_says_unique_once():
    document = _TWICE + _block("Ow-A", "unique\n    unique", "; Within: Ow-G\n")
    with pytest.raises(parser.DadParseError, match="unique is written once"):
        parser.parse(document)


def test_the_paths_of_two_groups_beside_each_other_are_two_scopes(tmp_path):
    """Ow-A of an Ow-G and of an Ow-Top beside it are not held apart."""
    home = _TWICE.replace("*[ Ow-G ]", "*[ Ow-G ]\n        *[ Ow-Top ]", 1)
    home += "Ow-Top            6      6.2.4     Grouped       V      M     -\n"
    home += """

; Type: Grouped AVP
; Name: Ow-Top
; Section: 6.2.4
Ow-Top ::= < AVP header: 6 10415 >
        [ Ow-A ]
"""
    for name in ("Ow-G", "Ow-Top"):
        home += _block(
            "Ow-A", "unique", f"; Command: Home-Own-Request\n; Within: {name}\n"
        )
    _clean(home)
    held = _u32(2, 1)
    cases = [
        _request(9, _HERE, _group(1, held), _group(6, held)),
        _request(9, _HERE, _group(1, held), _group(6, held), _group(6, held)),
    ]
    for rules in _builds(tmp_path, home, applications._AWAY):
        for lua in plugin_rules.LUAS:
            apart, beside = plugin_rules.judge(lua, rules, tmp_path, cases)
            assert apart.findings == []
            assert [path for _, path, _ in beside.notes()] == ["Ow-Top[2] > Ow-A"]


def _chain(
    depth: int, leaf: bytes, model: constraints.Avp
) -> tuple[bytes, constraints.Avp]:
    """`leaf` held by `depth` Ow-G, and as Python reads it."""
    for _ in range(depth):
        model = constraints.Avp("Ow-G", _GROUPED, leaf, (model,), flags=0x80)
        leaf = _group(1, leaf)
    return leaf, model


_NEST = applications._FREE.replace("[ Ow-G ]", "*[ Ow-G ]").replace(
    "        [ Ow-A ]\n        [ Ow-B ]\n", "        *[ AVP ]\n"
)
# A rule within Ow-G holds on what Ow-G's `* [ AVP ]` admits, Ow-G nested in
# Ow-G and Ow-A at the leaf, only as a format fact of Ow-A or Ow-G.
_WITHIN = "; Within: Ow-G\n; Holds: format\n"
_OWN = "; Command: Home-Own-Request\n"


@pytest.mark.parametrize(
    ("avp", "line", "scope", "reads"),
    [
        # How many grouped AVPs at most hold the leaf the finding rests on.
        ("Ow-G", "flag M clear deep", _OWN, 32),
        # A `flag` rule is never a format fact: within Ow-G it holds on a
        # listed Ow-A alone, and Ow-G cannot list itself.
        ("Ow-A", "range 2..3", _WITHIN, 32),
        ("Ow-A", "range 2..3", "", 32),
        ("Ow-A", "absent", _WITHIN, 32),
        ("Ow-G", "members at-least-one Ow-B", "", 32),
        ("Ow-G", "members total 2", "", 32),
        ("Ow-G", "requires Ow-G[not Ow-A]", _WITHIN, 32),
        ("Ow-G", "excludes Ow-G/Ow-A", _WITHIN, 32),
        # A value compared frames to full depth.
        ("Ow-B", "excludes Ow-G = request/Ow-G", "; Command: Home-Own-Answer\n", 32),
        ("Ow-G", "equals request/Ow-G", "; Command: Home-Own-Answer\n", 32),
    ],
)
def test_both_checkers_read_to_one_depth(tmp_path, avp, line, scope, reads):
    assert reads == constraints.MAX_DEPTH
    home = _NEST
    answer = _command(
        "Home-Own-Answer", "6.1.3", 9, _HERE, "*[ Ow-G ]", "[ Ow-B ]"
    ).replace("        { Destination-Realm }\n", "")
    home += answer + _block(avp, line, scope)
    if "members at" in line:
        home = home.replace(
            "10415 >\n        *[ AVP ]", "10415 >\n        [ Ow-B ]\n        *[ AVP ]"
        )
    rule = plugin_rules.rule(home, avp)
    kind = f"constraint-{_kind(line)}"
    asked = "request/" in line
    cases, python = [], []
    for depth in range(reads - 1, reads + 4):
        leaf = constraints.Avp("Ow-A", _UNSIGNED, plugin_rules.u32(1), flags=0xC0)
        packed, model = _chain(depth, _u32(2, 1, _M), leaf)
        if asked:
            head = plugin_rules.base(realm=False)
            b = _u32(3, 1)
            message = plugin_rules.message(9, plugin_rules.P, _HERE, *head, packed, b)
            # Broken by what is the same in the request, or by what is not.
            number = 2 if line.startswith("equals") else 1
            other = constraints.Avp("Ow-A", _UNSIGNED, plugin_rules.u32(number))
            sent, theirs = _chain(depth, _u32(2, number, _M), other)
            cases.append((message, _request(9, _HERE, sent)))
            run = [model, constraints.Avp("Ow-B", _UNSIGNED, plugin_rules.u32(1))]
            broken = constraints.holds(rule, avp, run, [theirs]).holds is False
        else:
            cases.append(_request(9, _HERE, packed))
            broken = False
            # Each run the scope names, with the depth it is at.
            at, held = 0, model
            runs = []
            while True:
                if scope == "" or (at == 0) == (scope == _OWN):
                    runs.append((at, held))
                if not held.members or at == constraints.MAX_DEPTH:
                    break
                (held,), at = held.members, at + 1
            for at, each in runs:
                placed = constraints.dataclasses.replace(each, depth=at)
                if placed.name != avp:
                    continue
                if line.startswith("members at"):
                    # `members` is the plugin's alone; it reads as a total does.
                    total = plugin_rules.rule(
                        _NEST + _block("Ow-G", "members total 2"), "Ow-G"
                    )
                    found = constraints.holds(total, avp, [placed])
                elif line.startswith("range"):
                    found = constraints.check(rule, placed.payload, _UNSIGNED)
                else:
                    found = constraints.holds(rule, avp, [placed])
                broken = broken or found.holds is False
        python.append(broken)
    # Deeper, a rule on each grouped AVP is broken by those above the leaf.
    by_leaf = line in (
        "flag M clear deep",
        "flag M clear",
        "range 2..3",
        "absent",
        "excludes Ow-G/Ow-A",
        "requires Ow-G[not Ow-A]",
    )
    if by_leaf or asked:
        assert python == [True, True, False, False, False]
    for rules in _builds(tmp_path, home, applications._AWAY):
        outputs = []
        for lua in plugin_rules.LUAS:
            judged = plugin_rules.judge(lua, rules, tmp_path, cases)
            told = [any(r == kind for r, *_ in found.notes()) for found in judged]
            assert told == python, (lua, rules.name)
            for found in judged:
                for _, _, path, _ in found.findings:
                    assert path.count(" > ") <= reads
            outputs.append([found.findings for found in judged])
        assert all(each == outputs[0] for each in outputs)


# Ow-A, 10415:2, is an Unsigned32 to TS 29.990, which lists it in its command and
# in Ow-G, and a UTF8String to TS 29.991, whose reading the identity's own is.
_TYPED = applications._FREE.replace("[ Ow-G ]", "*[ Ow-G ]").replace(
    "        [ Ow-A ]\n        *[ AVP ]",
    "        *[ Ow-A ]\n        *[ Ow-B ]\n        *[ AVP ]",
)
_OTHER_TYPE = (
    applications._AWAY.replace("        *[ AVP ]", "        [ Ow-A ]\n        *[ AVP ]")
    + """

; Type: AVP Table
; Section: 6.2
; Columns: Name Code Section Type Must May
Ow-A 2 6.2.1 UTF8String V M
"""
)


@pytest.mark.parametrize(
    ("avp", "line", "scope", "broken", "kept"),
    [
        # As the rule's subject, its type the reading's its body lists: each
        # kind reading a value.
        *(
            ("Ow-A", line, _OWN, (("A", 1),), (("A", 2),))
            for line in (
                "values 2",
                "range 2..3",
                "exclude 1",
                "bits set 1",
                "values 2 if Ow-B or Ow-A",
                "excludes Ow-A = 1",
                "excludes Ow-A in 0..1",
                "excludes Ow-A bit 0",
                "requires Ow-A = 2",
                "differs count(Ow-A)",
            )
        ),
        ("Ow-A", "values 2", "", (("A", 1),), (("A", 2),)),
        ("Ow-A", "excludes Ow-A = 1", "", (("A", 1),), (("A", 2),)),
        ("Ow-A", "values 2", "; Within: Ow-G\n", (("GA", 1),), (("GA", 2),)),
        (
            "Ow-A",
            "values 2",
            "; Command: Home-Own-Request\n; Within: Ow-G\n",
            (("GA", 1),),
            (("GA", 2),),
        ),
        (
            "Ow-A",
            "unique",
            "; Within: Ow-G\n",
            (("GA", 1),) * 2,
            (("GA", 1), ("GA", 2)),
        ),
        # As an operand of its run, of the top level, of a step its body lists.
        ("Ow-B", "excludes Ow-A = 1", _OWN, (("A", 1),), (("A", 2),)),
        ("Ow-B", "at-least Ow-A", _OWN, (("A", 2),), (("A", 1),)),
        ("Ow-B", "equals Ow-A", _OWN, (("A", 2),), (("A", 1),)),
        ("Ow-B", "excludes Ow-G/Ow-A = 1", _OWN, (("GA", 1),), (("GA", 2),)),
        ("Ow-B", "excludes Ow-G[Ow-A = 1]", _OWN, (("GA", 1),), (("GA", 2),)),
        ("Ow-B", "below Ow-G/Ow-A", _OWN, (("GA", 1),), (("GA", 2),)),
        (
            "Ow-B",
            "excludes @message/Ow-A = 1",
            "; Within: Ow-G\n",
            (("A", 1), ("GB", 1)),
            (("A", 2), ("GB", 1)),
        ),
    ],
)
def test_a_value_is_read_as_the_selected_readings_type(
    tmp_path, avp, line, scope, broken, kept
):
    home = _TYPED + _block(avp, line, scope)
    _clean(home)
    b = () if avp == "Ow-A" else (_u32(3, 1),)
    wire = {
        "A": lambda n: _u32(2, n),
        "GA": lambda n: _group(1, _u32(2, n)),
        "GB": lambda n: _group(1, _u32(3, n)),
    }
    cases = [
        _request(9, _HERE, *b, *(wire[what](n) for what, n in sent))
        for sent in (broken, kept)
    ]
    for rules in _builds(tmp_path, home, _OTHER_TYPE):
        for lua in plugin_rules.LUAS:
            bad, good = plugin_rules.judge(lua, rules, tmp_path, cases)
            assert [r for r, *_ in bad.notes()] == [f"constraint-{_kind(line)}"], lua
            assert good.findings == []
            assert (bad.untyped, good.untyped) == (0, 0)


@pytest.mark.parametrize(
    ("avp", "line", "scope", "held"),
    [
        # A step, a selector's test and a member a `* [ AVP ]` admits.
        ("Ow-B", "excludes Ow-G/Ow-A = 1", _OWN, "GA"),
        ("Ow-B", "excludes Ow-G/Ow-A in 1, 2", _OWN, "GA"),
        ("Ow-B", "excludes Ow-G/Ow-A bit 0", _OWN, "GA"),
        ("Ow-B", "excludes not Ow-G/Ow-A = 2", _OWN, "GA"),
        ("Ow-B", "excludes Ow-G[Ow-A = 1]", _OWN, "GA"),
        ("Ow-B", "differs Ow-G/Ow-A", _OWN, "GA"),
        ("Ow-B", "range 2 if Ow-G/Ow-A = 1", _OWN, "GA"),
        ("Ow-B", "values 2 if Ow-G/Ow-A = 1", _OWN, "GA"),
        ("Ow-B", "flag M set if Ow-G/Ow-A = 1", _OWN, "GA"),
        ("Ow-B", "occurs 2 if Ow-G/Ow-A = 1", _OWN, "GA"),
        ("Ow-G", "members total 2 if Ow-G/Ow-A = 1", _OWN, "GA"),
        ("Ow-G", "members at-least-one Ow-B if Ow-G/Ow-A = 1", _OWN, "GA"),
        ("Ow-G", "requires Ow-G/Ow-A = 2", "", "GA"),
        # The command's, which holds on what a `* [ AVP ]` admits (a rule
        # carried within Ow-G holds on a listed Ow-A alone).
        ("Ow-A", "unique", f"{_OWN}; Within: Ow-G\n", "GAGA"),
        # The request's, read as its print lists it (REVIEW-C S1): what a
        # `* [ AVP ]` admits within a grouped AVP it lists.
        ("Ow-B", "excludes request/Ow-G/Ow-A = 1", "answer", "GA"),
    ],
)
def test_a_value_whose_type_is_not_known_leaves_its_rule_counted(
    tmp_path, avp, line, scope, held
):
    """Where no body the message is held to says which reading's type the value
    has, the rule is never held to another's: it is unchecked, and the message
    says so, once."""
    home = _TYPED.replace("10415 >\n        [ Ow-A ]\n", "10415 >\n        *[ AVP ]\n")
    if "members at" not in line:
        home = home.replace("        [ Ow-B ]\n", "")
    avps = [_u32(3, 1)] + {
        "A": [_u32(2, 1)],
        "GA": [_group(1, _u32(2, 1))],
        "GAGA": [_group(1, _u32(2, 1))] * 2,
    }[held]
    if scope == "answer":
        home += _command("Home-Own-Answer", "6.1.3", 9, _HERE, "[ Ow-B ]").replace(
            "        { Destination-Realm }\n", ""
        )
        answer = plugin_rules.message(
            9, plugin_rules.P, _HERE, *plugin_rules.base(realm=False), _u32(3, 1)
        )
        cases = [(answer, _request(9, _HERE, *avps[1:]))]
        scope = "; Command: Home-Own-Answer\n"
    else:
        cases = [_request(9, _HERE, *avps)]
    home += _block(avp, line, scope)
    for away, untyped in ((_OTHER_TYPE, True), (applications._AWAY, False)):
        for rules in _builds(tmp_path, home, away):
            for lua in plugin_rules.LUAS:
                (found,) = plugin_rules.judge(lua, rules, tmp_path, cases)
                kinds = [r for r, *_ in found.notes()]
                # With one type alone it is read, and broken.
                assert kinds == ([] if untyped else [f"constraint-{_kind(line)}"]), lua
                assert found.untyped == (1 if untyped else 0), (lua, line)


@pytest.mark.parametrize(
    ("line", "unchecked"),
    [
        ("values 2", 1),
        ("range 2..3", 1),
        ("excludes Ow-A = 1", 1),
        # Neither reads the value: the M bit and the AVP's being there are
        # the same of either type.
        ("flag M set", 0),
        ("absent", 0),
    ],
)
def test_a_rule_carried_to_a_reading_of_another_type_is_counted(
    tmp_path, line, unchecked
):
    """TS 29.991 prints Ow-G again, with the Ow-A it types otherwise in it: TS
    29.990's rule within Ow-G is not read of that type's value; its M bit and
    that the AVP is there are the same of either."""
    home = _TYPED + _block("Ow-A", line, "; Within: Ow-G\n")
    away = (
        _OTHER_TYPE.replace("; Bases: RFC6733", "; Bases: TS29.990, RFC6733").replace(
            "        [ Ow-A ]\n        *[ AVP ]", "        [ Ow-G ]\n        *[ AVP ]"
        )
        + "Ow-G 1 6.2.2 Grouped V M\n"
        + """

; Type: Grouped AVP
; Name: Ow-G
; Section: 6.2.2
Ow-G ::= < AVP header: 1 10415 >
        [ Ow-A ]
"""
    )
    group = _group(1, plugin_rules.avp(2, b"\0\0\0\1", flags=0))
    for rules in _builds(tmp_path, home, away, _THERE):
        carried = "st=" in rules.read_text("utf-8").split('avps["10415:1"]=')[1][:2000]
        for lua in plugin_rules.LUAS:
            (found,) = plugin_rules.judge(
                lua, rules, tmp_path, [_request(11, _THERE, group)]
            )
            assert len(found.notes()) == 1 - unchecked
            assert found.untyped == (unchecked if carried else 0)
            assert carried


@pytest.mark.parametrize("data_type", ["UTF8String ", "Grouped    "])
def test_a_compared_group_frames_whatever_type_its_member_is_of(tmp_path, data_type):
    """Ow-A, which Ow-G admits through its `*[ AVP ]`, an Unsigned32 to one
    document: to another another type that is octets all the same, or one whose
    octets may not frame, so that two equal Ow-G are not known to be."""
    home = _TYPED.replace("10415 >\n        [ Ow-A ]\n", "10415 >\n        *[ AVP ]\n")
    home += _command("Home-Own-Answer", "6.1.3", 9, _HERE, "[ Ow-G ]").replace(
        "        { Destination-Realm }\n", ""
    ) + _block(
        "Session-Id", "excludes Ow-G = request/Ow-G", "; Command: Home-Own-Answer\n"
    )
    group = _group(1, _u32(2, 1))
    answer = plugin_rules.message(
        9, plugin_rules.P, _HERE, *plugin_rules.base(realm=False), group
    )
    away = _OTHER_TYPE.replace("UTF8String", data_type)
    known = data_type.strip() != "Grouped"
    for rules in _builds(tmp_path, home, away):
        for lua in plugin_rules.LUAS:
            (found,) = plugin_rules.judge(
                lua, rules, tmp_path, [(answer, _request(9, _HERE, group))]
            )
            assert [r for r, *_ in found.notes()] == ["constraint-excludes"] * known
            assert found.untyped == (0 if known else 1)


def test_python_reads_a_value_as_the_type_its_caller_gives():
    rule = plugin_rules.rule(_TYPED + _block("Ow-A", "values 2", _OWN), "Ow-A")
    octets = plugin_rules.u32(1)
    for data_type, holds in (
        (_UNSIGNED, False),
        (DataType.UTF8_STRING, None),
        (None, None),
    ):
        run = [constraints.Avp("Ow-A", data_type, octets)]
        assert constraints.holds(rule, "Ow-A", run).holds is holds


def test_the_limit_is_one_number():
    """The core has none of its own."""
    core = plugin_rules.CORE.read_text("utf-8")
    assert str(constraints.MAX_DEPTH) not in [
        word for line in core.splitlines() if "depth" in line for word in line.split()
    ]


def test_no_rule_of_the_corpus_reads_a_value_of_two_types():
    """Framed-IPX-Network is the one AVP two documents type in two ways, and the
    rules on it say it is absent: one that reads its value is checked as
    docs/wireshark-plugin.md#what-is-not-read says, and the vectors, which know
    nothing of that, would have to."""
    rules = wireshark.generate(rules_only=True).text
    contested = [
        line for line in rules.splitlines() if line.startswith("rs.contested=")
    ]
    assert contested == ['rs.contested={["0:23"]=true}']
    on = [
        line
        for line in rules.splitlines()
        if line.startswith("rs.rules[") and ',on="0:23",' in line
    ]
    assert len(on) == 3
    assert all(',k="absent",' in line for line in on)
    # Nor does it hold one AVP unique twice in a scope.
    found = [
        each
        for entry in corpus.Corpus.installed()
        for each in lint(entry.spec)
        if each.rule == "constraint-unique-twice"
    ]
    assert found == []
