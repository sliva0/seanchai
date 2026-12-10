"""Interpreted constraints: the block's grammar, the interpretations file
(`.dadx`) that writes it, its merge into a corrected file and the quote check
against the source document."""

import re
from pathlib import Path
from typing import cast

import pytest
from conftest import _ROOT

from seanchai.dad import ast, corrections, formatter, interpretations, parser
from seanchai.dad.corrections import CorrectionError

_HEADER = "; Specification: 3GPP TS 29.999\n; Version: 19.0.0\n; Vendor-ID: 10415\n"


def _dad(*lines: str) -> str:
    return _HEADER + "\n\n" + "\n".join(lines) + "\n"


def _block(*body: str, scope: tuple[str, ...] = ()) -> str:
    return _dad(
        "; Type: Interpreted Constraints",
        "; AVP: Example",
        *scope,
        "; Section: 6.3.2",
        "; Versions: 19.0.0",
        *body,
    )


# Every kind and form, in canonical spelling.
_EVERY_RULE = _dad(
    "; Type: Interpreted Constraints",
    "; AVP: Context-Identifier",
    "; Command: Delete-Subscriber-Data-Request",
    "; Application-ID: 16777251",
    "; Command-Section: 7.2.27",
    "; Section: 5.2.2.2.1",
    "; Table: 5.2.2.2.1/1",
    "; Page: 43",
    "; Versions: 19.0.0..19.6.0",
    '> It shall be present only if the "X" bit is set.',
    '    requires DSR-Flags bit "PDN subscription contexts Withdrawal" or'
    " DSR-Flags bit 6",
    "> First. ;; two sentences, one reading",
    ">",
    "> Second.",
    "    exclude 0, -1",
    "    range -1..*",
    "    range *..255",
    "    range 7",
    "    length 14..15 digits",
    "    length 3 octets",
    "    length 1..* characters",
    "    encoding plmn-id",
    '    encoding element TS24.008 10.5.5.32 "Extended DRX parameter"',
    "    encoding element TS29.002",
    "    encoding ip-filter",
    "    encoding ip-filter out from any port-or-range to assigned port-or-range",
    "    encoding ip-filter from any port to any",
    "    encoding ip-filter in from",
    '    present-if Result-Code = DIAMETER_SUCCESS or Mode = "a b" or Other',
    "    absent-if Mode = 1 and not Other or not Level bit 2 and Kind and Level = 3",
    "    absent-if Emergency-Services bit Emergency-Indication",
    "    excludes Level = -1",
    "    default FALSE",
    "    default 0",
    "    bits at-most-one 3 6",
    "    bits at-least-one 0 1",
    "    bits set 1",
    "    bits clear 4 5 6 7",
    "    bits only 9",
    "    members at-least-one SCEF-Reference-ID SCEF-Reference-ID-Ext",
    "    members only IMEI",
    '    values 1, 2 if Monitoring-Type = UE_REACHABILITY or Flags bit "A b"',
    "> Third.",
    "    text-only",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Service-Selection",
    "; Within: APN-Configuration",
    "; Section: 7.3.35",
    "; Versions: 19.0.0",
    "> Unique.",
    "    unique",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Non-3GPP-User-Data",
    "; Command: Server-Assignment-Answer",
    "; Request-Section: 8.2.2.3",
    "; Section: 8.1.2.2.2.1",
    "; Versions: 19.0.0",
    "> As the request asked.",
    "    present-if request/Server-Assignment-Type = REGISTRATION",
    "    absent-if request/Emergency-Services bit Emergency-Indication",
    "    requires request/QoS-Capability or Result-Code = request/Result-Code",
    "    equals request/User-Name",
    "    excludes request/Terminal-Information/IMEI = request/User-Name or"
    " MIP6-Agent-Info/MIP-Home-Agent-Host/Destination-Host",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Auth-Session-State",
    "; Command: Diameter-EAP-Request",
    "; Section: 5.2.4",
    "; Versions: 19.0.0",
    "> Shall not include the Auth-Session-State AVP.",
    "    absent",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: EAP-Payload",
    "; Command: Diameter-EAP-Request",
    "; Section: 5.2.4",
    "; Versions: 19.0.0",
    "> Shall include the EAP-Payload AVP.",
    "    present",
)


def test_every_rule_reads_and_writes_back():
    spec, comments = parser.parse_with_comments(_EVERY_RULE)

    block, unique_block, asked, never, always = spec.sections
    assert isinstance(never, ast.InterpretedConstraints)
    assert never.body[1:] == (ast.AbsentRule(),)
    assert isinstance(always, ast.InterpretedConstraints)
    assert always.body[1:] == (ast.PresentRule(),)
    assert isinstance(asked, ast.InterpretedConstraints)
    assert asked.request_section == "8.2.2.3"
    present, _, requires, equals, deep = asked.readings[0].rules
    assert isinstance(deep, ast.PredicateRule)
    ((echo,), (host,)) = deep.conditions
    assert echo.path == ("Terminal-Information", "IMEI")
    assert echo.value == ast.Reference(root=ast.Root.REQUEST, path=("User-Name",))
    assert (host.root, host.avp) == (None, "Destination-Host")
    assert present == ast.PredicateRule(
        kind=ast.PredicateKind.PRESENT_IF,
        conditions=(
            (
                ast.Condition(
                    root=ast.Root.REQUEST,
                    path=("Server-Assignment-Type",),
                    value="REGISTRATION",
                ),
            ),
        ),
    )
    assert isinstance(requires, ast.PredicateRule)
    assert requires.conditions[1][0].value == ast.Reference(
        root=ast.Root.REQUEST, path=("Result-Code",)
    )
    assert equals == ast.EqualsRule(
        reference=ast.Reference(root=ast.Root.REQUEST, path=("User-Name",))
    )
    assert all(ast.reads_request(rule) for rule in asked.readings[0].rules)
    assert isinstance(block, ast.InterpretedConstraints)
    assert isinstance(unique_block, ast.InterpretedConstraints)
    assert unique_block.body[1:] == (ast.UniqueRule(),)
    assert (block.command, block.application_id, block.command_section) == (
        "Delete-Subscriber-Data-Request",
        16777251,
        "7.2.27",
    )
    first, second, third = block.readings
    assert first.quotes == ('It shall be present only if the "X" bit is set.',)
    (rule,) = first.rules
    assert isinstance(rule, ast.PredicateRule)
    assert rule.kind is ast.PredicateKind.REQUIRES
    assert [condition.bit for (condition,) in rule.conditions] == [
        "PDN subscription contexts Withdrawal",
        6,
    ]
    assert second.quotes == ("First.", "Second.")
    assert second.rules[1] == ast.RangeRule(low=-1, high=None)
    assert second.rules[3] == ast.RangeRule(low=7, high=7)
    assert second.rules[5] == ast.LengthRule(unit=ast.LengthUnit.OCTETS, low=3, high=3)
    filters = list(second.rules[10:14])
    assert all(isinstance(rule, ast.EncodingRule) for rule in filters)
    assert [cast("ast.EncodingRule", rule).filter for rule in filters] == [
        None,
        ast.IpFilter(
            direction=ast.IpFilterDirection.OUT,
            source=ast.IpFilterEnd(
                keywords=(ast.IpFilterKeyword.ANY,),
                ports=ast.IpFilterPorts.PORT_OR_RANGE,
            ),
            destination=ast.IpFilterEnd(
                keywords=(ast.IpFilterKeyword.ASSIGNED,),
                ports=ast.IpFilterPorts.PORT_OR_RANGE,
            ),
        ),
        ast.IpFilter(
            source=ast.IpFilterEnd(
                keywords=(ast.IpFilterKeyword.ANY,), ports=ast.IpFilterPorts.PORT
            ),
            destination=ast.IpFilterEnd(keywords=(ast.IpFilterKeyword.ANY,)),
        ),
        ast.IpFilter(
            direction=ast.IpFilterDirection.IN,
            source=ast.IpFilterEnd(keywords=()),
        ),
    ]
    compound = second.rules[15]
    assert isinstance(compound, ast.PredicateRule)
    assert [
        [(each.avp, each.negated) for each in conjunction]
        for conjunction in compound.conditions
    ] == [
        [("Mode", False), ("Other", True)],
        [("Level", True), ("Kind", False), ("Level", False)],
    ]
    assert second.rules[-10:] == (
        ast.DefaultRule(value="FALSE"),
        ast.DefaultRule(value=0),
        ast.BitsRule(relation=ast.BitsRelation.AT_MOST_ONE, bits=(3, 6)),
        ast.BitsRule(relation=ast.BitsRelation.AT_LEAST_ONE, bits=(0, 1)),
        ast.BitsRule(relation=ast.BitsRelation.SET, bits=(1,)),
        ast.BitsRule(relation=ast.BitsRelation.CLEAR, bits=(4, 5, 6, 7)),
        ast.BitsRule(relation=ast.BitsRelation.ONLY, bits=(9,)),
        ast.MembersRule(
            relation=ast.BitsRelation.AT_LEAST_ONE,
            members=("SCEF-Reference-ID", "SCEF-Reference-ID-Ext"),
        ),
        ast.MembersRule(relation=ast.BitsRelation.ONLY, members=("IMEI",)),
        ast.ValuesRule(
            values=(1, 2),
            conditions=(
                (ast.Condition(path=("Monitoring-Type",), value="UE_REACHABILITY"),),
                (ast.Condition(path=("Flags",), bit="A b"),),
            ),
        ),
    )
    assert third.rules == (ast.TextOnly(),)
    assert formatter.format_spec(spec, comments) == _EVERY_RULE


def test_a_condition_names_every_value_a_table_holds():
    # The shapes the corpus's value names take beside an identifier: one
    # beginning with a digit (TS 29.212's 3GPP_PS_DATA_OFF_CHANGE), one of
    # digits only, which a bare number would read, and one needing quotes
    # (TS 29.212's "H(E)NB_LOCAL_IP_ADDRESS_CHANGE"), its `and` and `or`
    # inside the quotes no join.
    text = _block(
        "> Q.",
        "    present-if Event-Trigger = 3GPP_PS_DATA_OFF_CHANGE"
        ' or Event-Trigger = "16" and Kind = 2G-AND-3G'
        ' or Event-Trigger = "H(E)NB_LOCAL_IP_ADDRESS_CHANGE"'
        ' or Mode = "Send and Listen"',
        "    default 3GPP-EPS",
        '    default "16"',
        "    default 16",
    )
    spec, comments = parser.parse_with_comments(text)
    (block,) = spec.sections
    assert isinstance(block, ast.InterpretedConstraints)
    rule, *defaults = block.readings[0].rules
    assert isinstance(rule, ast.PredicateRule)
    assert [[each.value for each in each_and] for each_and in rule.conditions] == [
        ["3GPP_PS_DATA_OFF_CHANGE"],
        ["16", "2G-AND-3G"],
        ["H(E)NB_LOCAL_IP_ADDRESS_CHANGE"],
        ["Send and Listen"],
    ]
    assert defaults == [
        ast.DefaultRule(value="3GPP-EPS"),
        ast.DefaultRule(value="16"),
        ast.DefaultRule(value=16),
    ]
    assert formatter.format_spec(spec, comments) == text


def test_a_grouped_avps_block_may_name_the_application_it_holds_in():
    # TS 29.273's Feature-List-ID within Supported-Features, set to 1 "for
    # the SWm application" in a clause of its own: Application-ID follows
    # the Within it narrows.
    text = _block(
        "> Q.",
        "    values 1 if Vendor-Id = 10415",
        scope=("; Within: Supported-Features", "; Application-ID: 16777264"),
    )
    spec, comments = parser.parse_with_comments(text)
    (block,) = spec.sections
    assert isinstance(block, ast.InterpretedConstraints)
    assert (block.within, block.application_id) == ("Supported-Features", 16777264)
    assert formatter.format_spec(spec, comments) == text


def test_a_block_with_no_scope_may_name_its_application_and_hold_format():
    # TS 29.272 7.3.37: QCI 1 to 4 "cannot be sent over S6a/S6d", read in
    # EPS-Subscribed-QoS-Profile's definition clause: a format fact of S6a's.
    text = _block(
        "> Q.",
        "    exclude 1, 2, 3, 4",
        scope=("; Application-ID: 16777251", "; Holds: format"),
    )
    spec, comments = parser.parse_with_comments(text)
    (block,) = spec.sections
    assert isinstance(block, ast.InterpretedConstraints)
    assert (block.application_id, block.holds) == (16777251, ast.Holds.FORMAT)
    assert formatter.format_spec(spec, comments) == text


@pytest.mark.parametrize(
    ("scope", "line", "said"),
    [
        (("; Command: Example-Request",), "range 1..2", "names a command"),
        (("; Messages: answers",), "range 1..2", "names a command or messages"),
        ((), "flag M set", "holds a flag rule"),
        # REVIEW-B B3: `unique` compares the holder's siblings, outside it.
        (("; Within: Example-Group",), "unique", "holds a unique rule"),
        ((), "present-if @message/Session-Id", "reads @message/Session-Id"),
        ((), "present-if @header/R", "reads @header/R"),
        ((), "range 1..2", None),
        (("; Within: Example-Group",), "excludes Example-Other", None),
    ],
)
def test_the_linter_holds_a_format_block_to_its_avp(scope, line, said):
    from seanchai import linter

    text = _block("> Q.", f"    {line}", scope=(*scope, "; Holds: format"))
    found = [
        finding.message
        for finding in linter.lint(parser.parse(text))
        if finding.rule == "holds-format-reads-outside"
    ]
    if said is None:
        assert found == []
    else:
        (message,) = found
        assert said in message


def test_a_block_with_no_scope_names_an_application_the_file_prints():
    from seanchai import linter

    text = _block("> Q.", "    range 1..2", scope=("; Application-ID: 16777999",))
    (message,) = [
        finding.message
        for finding in linter.lint(parser.parse(text))
        if finding.rule == "constraint-command-unknown"
    ]
    assert "names application 16777999" in message


def test_a_block_may_hold_in_every_answer():
    # RFC 6733 section 6.2: "If the Session-Id is present in the request, it
    # MUST be included in the answer", of every answer of any application.
    text = _block(
        "> Q.",
        "    present-if request/Session-Id",
        "    equals request/Session-Id",
        scope=("; Messages: answers",),
    )
    spec, comments = parser.parse_with_comments(text)
    (block,) = spec.sections
    assert isinstance(block, ast.InterpretedConstraints)
    assert block.messages is ast.Messages.ANSWERS
    assert formatter.format_spec(spec, comments) == text
    for scope, fact in (
        (("; Messages: requests",), "no answer"),
        (("; Messages: answers", "; Command: Example-Answer"), "of no command"),
        (("; Messages: replies",), "answers or requests"),
    ):
        with pytest.raises(parser.DadParseError, match=fact):
            parser.parse(
                _block(
                    "> Q.",
                    "    present-if request/Session-Id",
                    scope=scope,
                )
            )


@pytest.mark.parametrize(
    ("text", "lineno", "fact"),
    [
        pytest.param(
            _block("> Q.", "    length 3 bytes"), 11, "unknown unit", id="unit"
        ),
        pytest.param(
            _block("> Q.", "    encoding tbcd"), 11, "unknown codec", id="codec"
        ),
        pytest.param(
            _block("> Q.", "    length 5..3 octets"), 11, "inverted", id="inverted"
        ),
        pytest.param(
            _block("> Q.", "    encoding plmn-id TS29.002"),
            11,
            "takes no document",
            id="codec-document",
        ),
        pytest.param(
            _block("> Q.", "    encoding ip-filter from any assigned ports"),
            11,
            "restrict something",
            id="ip-filter-nothing",
        ),
        pytest.param(
            _block("> Q.", "    encoding ip-filter sideways"),
            11,
            "restrictions are a direction",
            id="ip-filter-direction",
        ),
        pytest.param(
            _block("> Q.", "    encoding element"),
            11,
            "names the document",
            id="element-document",
        ),
        pytest.param(
            _block("> Q.", "    requires X = 1 bit 2"),
            11,
            "malformed condition",
            id="value-and-bit",
        ),
        pytest.param(
            _block("> Q.", "    must-have X"), 11, "malformed rule", id="kind"
        ),
        pytest.param(
            _block("> Q.", "    bits exactly-one 1 2"),
            11,
            "unknown relation",
            id="bits-relation",
        ),
        pytest.param(
            _block("> Q.", "    bits at-most-one 2 2"),
            11,
            "names a bit twice",
            id="bits-twice",
        ),
        pytest.param(
            _block("> Q.", "    bits at-least-one 2"),
            11,
            "names two bits or more",
            id="bits-one",
        ),
        pytest.param(
            _block("> Q.", "    members set A B"),
            11,
            "unknown relation",
            id="members-relation",
        ),
        pytest.param(
            _block("> Q.", "    members only A A"),
            11,
            "names a member twice",
            id="members-twice",
        ),
        pytest.param(
            _block("> Q.", "    values 1 if"), 11, "malformed rule", id="values-bare"
        ),
        pytest.param(
            _block("> Q.", "    values 1, 1 if Mode = 2"),
            11,
            "names a value twice",
            id="values-twice",
        ),
        pytest.param(
            _block("> Q.", "    unique"),
            6,
            "unique holds among the grouped AVPs Within names",
            id="unique-unscoped",
        ),
        pytest.param(_block("> Q.", "length 3 octets"), 11, "indented", id="flush"),
        pytest.param(
            _block("> Q.", "    text-only", "    range 1"),
            6,
            "text-only is a reading's only rule",
            id="text-only-alone",
        ),
        pytest.param(
            _block("    range 1", "> Q."), 6, "opens with the quote", id="rule-first"
        ),
        pytest.param(
            _block("> Q.", "    range 1", "> R."), 6, "followed by", id="quote-last"
        ),
        pytest.param(
            _block("> Q.", "    range 1", scope=("; Holds: always",)),
            8,
            "Holds is format",
            id="holds-not-format",
        ),
        pytest.param(
            _block(
                "> Q.",
                "    range 1",
                scope=("; Messages: answers", "; Application-ID: 1"),
            ),
            6,
            "Messages holds a block in every answer or request",
            id="application-with-messages",
        ),
        pytest.param(
            _block("> Q.", "    range 1", scope=("; Command-Section: 6.1.1",)),
            6,
            "Command-Section",
            id="command-section-without-command",
        ),
        pytest.param(
            _block(
                "> Q.",
                "    range 1",
                # A path within the command (`; Within:` after `; Command:`)
                # takes no `; Messages:`.
                scope=(
                    "; Command: Example-Request",
                    "; Within: Example-Group",
                    "; Messages: answers",
                ),
            ),
            # At the directive's own line.
            10,
            "Messages takes no Within path",
            id="two-scopes",
        ),
        pytest.param(
            _block(
                "> Q.",
                "    range 1",
                scope=("; Command: Example-Answer", "; Request-Section: 6.1.1"),
            ),
            6,
            "Request-Section names the request no rule reads",
            id="request-section-unread",
        ),
        pytest.param(
            _block(
                "> Q.",
                "    requires request/Example-Flags",
                scope=("; Within: Example-Group",),
            ),
            6,
            "reads the request in a block scoped to no answer",
            id="request-within",
        ),
        pytest.param(
            _block("> Q.", "    requires Example = Other/Flags"),
            11,
            "malformed condition",
            id="value-from-unrooted",
        ),
        pytest.param(
            _block("> Q.", "    equals"), 11, "malformed rule", id="equals-bare"
        ),
        pytest.param(
            _block("> Q.", "    requires A and"),
            11,
            "malformed condition",
            id="and-bare",
        ),
        pytest.param(
            _block("> Q.", "    requires not not A"),
            11,
            "malformed condition",
            id="not-twice",
        ),
        pytest.param(
            _block('"Q."', "    range 1"), 10, "not in double quotes", id="old-quote"
        ),
        pytest.param(
            _block(">Q.", "    range 1"), 10, "one space after the '>'", id="no-space"
        ),
        pytest.param(
            _block(">  Q.", "    range 1"),
            10,
            "one space after the '>'",
            id="two-spaces",
        ),
        pytest.param(
            _block("> Q.  R.", "    range 1"),
            10,
            "whitespace collapsed",
            id="double-space",
        ),
        pytest.param(
            _block("> Q.\tR.", "    range 1"), 10, "whitespace collapsed", id="tab"
        ),
        pytest.param(
            _block("> Q.", "> ", "    range 1"), 11, "trailing whitespace", id="empty"
        ),
        pytest.param(
            _block(">", "> Q.", "    range 1"),
            10,
            "no quote is before it",
            id="break-first",
        ),
        pytest.param(
            _block("> Q.", ">", "    range 1"),
            11,
            "no quote follows it",
            id="break-before-rule",
        ),
        pytest.param(
            _block("> Q.", ">", ">", "> R.", "    range 1"),
            11,
            "no quote follows it",
            id="break-twice",
        ),
        pytest.param(
            _block("> Q.", "    range 1", ">", "> R.", "    range 2"),
            12,
            "no quote is before it",
            id="break-after-rule",
        ),
        pytest.param(
            _block("> Q.", "    range 1", "> R."), 6, "followed by", id="break-last"
        ),
        pytest.param(
            _block("> Q.", "    partial"),
            6,
            "a reading with none is text-only",
            id="partial-alone",
        ),
        pytest.param(
            _block("> Q.", "    text-only", "    partial"),
            6,
            "text-only checks nothing",
            id="partial-text-only",
        ),
        pytest.param(
            _block("> Q.", "    range 1", "    partial", "    range 2"),
            6,
            "partial is a reading's last rule line",
            id="partial-not-last",
        ),
        pytest.param(
            _block("> Q.", "    range 1", "    partial", "    partial"),
            6,
            "partial is written once in a reading",
            id="partial-twice",
        ),
        pytest.param(
            _block("> Q.", "    range 1", "    partial now"),
            12,
            "malformed rule",
            id="partial-and-more",
        ),
        pytest.param(
            _block("> Q.", "        1, 2", "    range 1"),
            11,
            "a continued line follows no rule",
            id="quote-continued",
        ),
    ],
)
def test_a_malformed_block_is_refused_at_its_line(text, lineno, fact):
    with pytest.raises(parser.DadParseError) as error:
        parser.parse(text)

    assert error.value.lineno == lineno
    assert fact in str(error.value)


# A word no line holds with another: 79 characters, the `> ` counted past 80.
_LONG_WORD = "https://example.com/" + "a" * 59
# The canonical spelling: each line filled to 80 columns at a space, a
# hyphenated word moved whole, the long word alone, `"` and `\` literal, a
# line beginning with `>` the quote's own, a bare `>` between two quotes.
_WRAPPED = _block(
    '> The "Example" AVP holds a \\ and its value shall be present when',
    "> Non-IP-PDN-Type-Indicator is set; see",
    f"> {_LONG_WORD}",
    "> for the value, which the sender sets as its clause says, and which is always:",
    "> > 5.",
    ">",
    "> A second quote.",
    "    range 6..*",
    "> A second reading.",
    "    text-only",
)
_FIRST = (
    'The "Example" AVP holds a \\ and its value shall be present when'
    f" Non-IP-PDN-Type-Indicator is set; see {_LONG_WORD} for the value, which"
    " the sender sets as its clause says, and which is always: > 5."
)


def test_a_quote_is_wrapped_at_spaces_to_80_columns():
    spec, comments = parser.parse_with_comments(_WRAPPED)

    (block,) = spec.sections
    assert isinstance(block, ast.InterpretedConstraints)
    first, second = block.readings
    assert first.quotes == (_FIRST, "A second quote.")
    assert second.quotes == ("A second reading.",)
    assert formatter.format_spec(spec, comments) == _WRAPPED
    assert all(
        len(line) <= 80 for line in _WRAPPED.splitlines() if line != f"> {_LONG_WORD}"
    )


def test_a_quote_reads_the_same_however_it_is_wrapped():
    # One long line, as an older file or a hand edit writes it, and lines
    # broken anywhere a space is: the same quote, which the formatter wraps.
    for lines in (
        (f"> {_FIRST}",),
        tuple(f"> {word}" for word in _FIRST.split(" ")),
    ):
        text = _block(
            *lines,
            ">",
            "> A second quote.",
            "    range 6..*",
            "> A second reading.",
            "    text-only",
        )
        spec, comments = parser.parse_with_comments(text)
        assert spec == parser.parse(_WRAPPED)
        assert formatter.format_spec(spec, comments) == _WRAPPED


def test_partial_ends_a_reading_whose_quote_states_more_than_its_rules():
    text = _block(
        "> It is one to three, and the node chooses which.",
        "    range 1..3",
        "    partial ;; the choice is the node's",
        "> It is never four.",
        "    exclude 4",
    )
    spec, comments = parser.parse_with_comments(text)

    (block,) = spec.sections
    assert isinstance(block, ast.InterpretedConstraints)
    first, second = block.readings
    assert (first.partial, second.partial) == (True, False)
    assert first.rules == (ast.RangeRule(low=1, high=3),)
    assert block.rules == (ast.RangeRule(low=1, high=3), ast.ExcludeRule(values=(4,)))
    assert isinstance(block.body[2], ast.Partial)
    assert formatter.format_spec(spec, comments) == text


def test_a_quote_is_at_its_first_line_and_a_break_is_the_quote_before_it():
    # A comment beside a bare `>` is the quote's before it, which keeps each
    # quote at its own first line.
    text = (
        _INTERPRETS
        + "\n\n"
        + _written(
            "> First line", "> goes on.", "> ;; between", "> Second.", "    text-only"
        )
    )
    tree, lines = parser.parse_interpretations(text)
    assert tree.sections[0].readings[0].quotes == ("First line goes on.", "Second.")
    assert (lines[("sections", 0, "body", 0)], lines[("sections", 0, "body", 1)]) == (
        9,
        12,
    )
    tree, comments = parser.parse_interpretations_with_comments(text)
    assert comments.trailing == {("sections", 0, "body", 0): ["between"]}
    assert formatter.format_interpretations(tree, comments) == (
        _INTERPRETS
        + "\n\n"
        + _written(
            "> First line goes on. ;; between", ">", "> Second.", "    text-only"
        )
        + "\n"
    )


# --- the interpretations file ----------------------------------------------

_INTERPRETS = "; Interprets: 3GPP TS 29.999\n"


def _written(
    *body: str,
    id: str = "example-number-layout",
    avp: str = "Example-Number",
    section: str = "6.3.2",
    scope: tuple[str, ...] = (),
    versions: str | None = "19.0.0",
) -> str:
    """One block of an interpretations file, as a person writes it; with no
    `versions`, an RFC's, no `; Versions:`."""
    return "\n".join(
        (
            "; Type: Interpreted Constraints",
            f"; Id: {id}",
            f"; AVP: {avp}",
            *scope,
            f"; Section: {section}",
            *(() if versions is None else (f"; Versions: {versions}",)),
            *(body or ("> It is a number.", "    encoding e164-tbcd")),
        )
    )


def _dadx(*blocks: str) -> str:
    return _INTERPRETS + "".join(f"\n\n{block}\n" for block in blocks)


_FILE = (
    "; Interprets: 3GPP TS 29.999\n"
    ";; Read in clause order.\n"
    "\n"
    "\n"
    "; Type: Interpreted Constraints\n"
    "; Id: example-flags-in-request\n"
    "; AVP: Example-Number\n"
    "; Command: Example-Request\n"
    "; Application-ID: 99\n"
    "; Section: 6.1.1\n"
    "; Table: 6.1.1/1\n"
    "; Versions: 19.0.0 ;; widened by hand\n"
    "> Only with the flag.\n"
    "    requires Example-Flags bit 0\n"
    "\n"
    "\n"
    ";; The AVP's own clause.\n"
    "; Type: Interpreted Constraints\n"
    "; Id: example-number-layout\n"
    "; AVP: Example-Number\n"
    "; Section: 6.3.2\n"
    "; Versions: 18.0.0..19.0.0\n"
    "> It is a number.\n"
    "    encoding e164-tbcd\n"
)


def test_an_interpretations_file_reads_and_writes_back():
    tree, comments = parser.parse_interpretations_with_comments(_FILE)
    _, declared = interpretations.parse(_FILE, Path("TS29.999.dadx"))

    assert tree.interprets == "3GPP TS 29.999"
    assert [block.id for block in tree.sections] == [
        "example-flags-in-request",
        "example-number-layout",
    ]
    assert formatter.format_interpretations(tree, comments) == _FILE
    first, second = declared
    assert first.lines == (5, 13, 14)
    assert first.cited == "TS29.999.dadx#example-flags-in-request"
    assert first.at(0) == "TS29.999.dadx:13: example-flags-in-request"
    # The corrected file prints the block without its id.
    assert first.node == ast.InterpretedConstraints(
        avp="Example-Number",
        command="Example-Request",
        application_id=99,
        table="6.1.1/1",
        source=ast.SourceRef(section="6.1.1"),
        versions="19.0.0",
        body=(
            ast.Quote(text="Only with the flag."),
            ast.PredicateRule(
                kind=ast.PredicateKind.REQUIRES,
                conditions=((ast.Condition(path=("Example-Flags",), bit=0),),),
            ),
        ),
    )
    assert "; Id:" not in formatter.format_spec(
        ast.Specification(
            specification="3GPP TS 29.999", vendor_id=10415, sections=(second.node,)
        )
    )


@pytest.mark.parametrize(
    ("text", "lineno", "fact"),
    [
        pytest.param(
            _dadx(_written()).replace("; Id: example-number-layout\n", ""),
            4,
            "missing directive 'Id'",
            id="no-id",
        ),
        pytest.param(
            _dadx(_written(id="Not_Kebab")), 5, "should match pattern", id="id"
        ),
        pytest.param(
            _dadx(_written(), _written(section="6.3.3")),
            14,
            "names the block at line 4 too",
            id="id-twice",
        ),
        pytest.param(
            _dadx(_written().replace("; Versions:", "; Page: 13\n; Versions:")),
            8,
            "a page is not written",
            id="page",
        ),
        pytest.param(
            _dadx(_written(), _written(id="earlier", section="6.3.1")),
            13,
            "clause 6.3.1 comes before clause 6.3.2",
            id="clause-order",
        ),
        pytest.param(
            _dadx(_written("> Q.")),
            4,
            "at least 2 items",
            id="nothing-read",
        ),
        pytest.param(
            _dadx(_written(scope=("; Holds: always",))),
            7,
            "Holds is format",
            id="holds-not-format",
        ),
        pytest.param(
            _dadx("; Type: Undefined AVP\n; Name: X\n; Section: 6.3.2"),
            4,
            "Interpreted Constraints blocks only",
            id="other-block",
        ),
        pytest.param(
            _dadx(_written()).replace("; Interprets:", "; Specification:"),
            1,
            "missing directive 'Interprets'",
            id="header",
        ),
        pytest.param(
            _dadx(_written()).replace("3GPP TS 29.999", "Nothing"),
            1,
            "does not name a supported document",
            id="document",
        ),
    ],
)
def test_a_malformed_interpretations_file_is_refused_at_its_line(text, lineno, fact):
    with pytest.raises(parser.DadParseError) as error:
        parser.parse_interpretations(text)

    assert error.value.lineno == lineno
    assert fact in str(error.value)


def test_a_document_reads_its_own_interpretations_file_and_no_other(tmp_path):
    (tmp_path / "TS29.999.dadx").write_text(_dadx(_written()), encoding="utf-8")
    (tmp_path / "TS29.998.dadx").write_text(_dadx(_written()), encoding="utf-8")

    (item,) = interpretations.load(tmp_path, "3GPP TS 29.999")
    assert item.cited == "TS29.999.dadx#example-number-layout"
    assert interpretations.load(tmp_path, "3GPP TS 29.997") == []
    assert interpretations.load(None, "3GPP TS 29.999") == []
    with pytest.raises(CorrectionError, match=r"interprets '3GPP TS 29\.999'"):
        interpretations.load(tmp_path, "3GPP TS 29.998")
    (tmp_path / "TS29.997.dadx").write_text("; Interprets: x\n", encoding="utf-8")
    with pytest.raises(CorrectionError, match=r"TS29\.997\.dadx: line 1:"):
        interpretations.load(tmp_path, "3GPP TS 29.997")


# --- the declaration ---------------------------------------------------------

_RAW = _dad(
    "; Type: Message",
    "; Name: Example-Request, EXR",
    "; Section: 6.1.1",
    "<Example-Request> ::= < Diameter Header: 9, REQ, 99 >",
    "        < Session-Id >",
    "        [ Example-Number ]",
    "        [ Example-Flags ]",
    "",
    "",
    "; Type: AVP Table",
    "; Section: 6.3.1",
    "; Columns: Name Code Section Type Must",
    "Example-Number 1 6.3.2 OctetString V",
    "Example-Flags 2 6.3.4 Unsigned32 V",
    "Example-Group 3 6.3.5 Grouped V",
    "",
    "",
    "; Type: Grouped AVP",
    "; Name: Example-Group",
    "; Section: 6.3.5",
    "Example-Group ::= < AVP header: 3 10415 >",
    "        [ Example-Number ]",
)


def _interpret(
    *body: str,
    path: Path | None = None,
    id: str = "example-number-layout",
    avp: str = "Example-Number",
    section: str = "6.3.2",
    scope: tuple[str, ...] = (),
    versions: str | None = "19.0.0",
) -> interpretations.Interpretation:
    """One block, as an interpretations file at `path` writes it."""
    text = _dadx(
        _written(*body, id=id, avp=avp, section=section, scope=scope, versions=versions)
    )
    _, (item,) = interpretations.parse(text, path)
    return item


def test_an_interpretation_applies_only_in_a_release_its_range_spans():
    """Release 18, which the correction's range spans, takes no Release 19
    interpretation; each is offered to it, and to Release 17 too, while its
    own range does not span the release, whatever the others' ranges, and
    not past a copy the document has between."""
    correction = corrections.Correction(
        id="spelling",
        target=corrections.definition("Example-Number"),
        field="name",
        expect="Example-Numbr",
        replace="Example-Number",
        reason="typo",
        versions="18.0.0..19.0.0",
    )
    module = [correction, _interpret()]

    assert corrections.in_release(module, "19.0.0") == module
    assert corrections.in_release(module, "18.1.0") == [correction]
    assert corrections.offered(module, "18.1.0") == [_interpret()]
    assert corrections.offered(module, "17.0.0") == [_interpret()]
    assert corrections.offered(module, "19.0.0") == []
    widened = _interpret(id="reviewed", versions="18.1.0..19.0.0")
    assert corrections.offered([*module, widened], "18.1.0") == [_interpret()]
    assert corrections.offered([*module, widened], "17.0.0") == [
        _interpret(),
        widened,
    ]
    # With a Release 18 copy between, only the block already reaching it is
    # offered to Release 17; a Release 20 copy is no neighbour of either.
    assert corrections.offered([*module, widened], "17.0.0", {18, 19, 20}) == [widened]
    assert corrections.offered([*module, widened], "20.0.0", {17, 18, 19}) == [
        _interpret(),
        widened,
    ]
    assert corrections.in_release([*module, widened], "18.1.0") == [
        correction,
        widened,
    ]


def test_an_interpretation_names_a_range_only_where_its_document_has_versions():
    """An RFC has one edition and no `; Version:`, and its file's blocks no
    `; Versions:`, which reads and writes back as absent; a 3GPP document's
    block naming none, or an RFC's naming one, is refused."""
    unversioned = _interpret(versions=None, path=Path("TS29.999.dadx"))
    tree, _ = interpretations.parse(_dadx(_written(versions=None)))
    assert tree.sections[0].versions is None
    assert "; Versions:" not in formatter.format_interpretations(tree)

    assert corrections.in_release([unversioned], None) == [unversioned]
    with pytest.raises(CorrectionError, match="names no '; Versions:'"):
        corrections.in_release([unversioned], "19.0.0")
    with pytest.raises(CorrectionError, match="one edition and no version"):
        corrections.in_release([_interpret()], None)


def test_an_interpretation_stands_beside_the_clause_it_reads():
    spec, comments = parser.parse_with_comments(_RAW)
    declared = [
        _interpret(path=Path("TS29.999.dadx")),
        _interpret(
            "> Only with the flag.",
            "    requires Example-Flags bit 0",
            id="example-flags-in-request",
            scope=("; Command: Example-Request",),
            section="6.1.1",
        ),
        _interpret(
            "> Never zero.",
            "    text-only",
            id="example-number-in-group",
            scope=("; Within: Example-Group",),
            section="6.3.5",
        ),
    ]

    corrected, _, notes = corrections.apply_with_comments(spec, comments, declared)

    kinds = [(section.type, section.source.section) for section in corrected.sections]
    assert kinds == [
        ("Message", "6.1.1"),
        ("Interpreted Constraints", "6.1.1"),
        ("AVP Table", "6.3.1"),
        ("Interpreted Constraints", "6.3.2"),
        ("Grouped AVP", "6.3.5"),
        ("Interpreted Constraints", "6.3.5"),
    ]
    text = formatter.format_spec(corrected, notes)
    assert (
        "; Type: Interpreted Constraints ;; interpreted:"
        " (TS29.999.dadx#example-number-layout)"
    ) in text
    assert parser.parse(text) == corrected


@pytest.mark.parametrize(
    ("declared", "message"),
    [
        pytest.param(
            [_interpret(avp="Example-Missing")],
            "the file holds no AVP 'Example-Missing'",
            id="avp",
        ),
        pytest.param(
            [_interpret("> Q.", "    requires Example-Missing")],
            "the file holds no AVP 'Example-Missing'",
            id="condition",
        ),
        pytest.param(
            [_interpret(scope=("; Command: Example-Answer",))],
            "0 commands 'Example-Answer' match",
            id="command",
        ),
        pytest.param(
            [_interpret(avp="Example-Flags", scope=("; Within: Example-Group",))],
            "the body of Example-Group does not hold Example-Flags",
            id="member",
        ),
        pytest.param(
            [_interpret(), _interpret(id="again")],
            "already holds constraints on Example-Number",
            id="twice",
        ),
    ],
)
def test_an_interpretation_expects_what_it_names(declared, message):
    with pytest.raises(CorrectionError, match=message):
        corrections.apply(parser.parse(_RAW), declared)


# The command printed a second time under its one application, as TS 29.273
# prints Diameter-EAP-Request for STa and SWd.
_TWICE = _RAW + "\n".join(
    (
        "",
        "",
        "; Type: Message",
        "; Name: Example-Request, EXR",
        "; Section: 6.1.2",
        "<Example-Request> ::= < Diameter Header: 9, REQ, 99 >",
        "        < Session-Id >",
        "        [ Example-Flags ]",
        "",
    )
)


def test_an_interpretation_chooses_a_print_of_its_command_by_its_clause():
    chosen = _interpret(
        "> Only with the flag.",
        "    requires Example-Flags bit 0",
        id="example-number-in-first",
        scope=("; Command: Example-Request", "; Command-Section: 6.1.1"),
        section="6.1.1",
    )

    corrected, _ = corrections.apply(parser.parse(_TWICE), [chosen])

    (block,) = [
        section
        for section in corrected.sections
        if isinstance(section, ast.InterpretedConstraints)
    ]
    assert block.command_section == "6.1.1"
    for scope, message in (
        (("; Command: Example-Request",), "2 commands 'Example-Request' match"),
        (
            ("; Command: Example-Request", "; Command-Section: 6.1.2"),
            "the body of Example-Request does not hold Example-Number",
        ),
        (
            ("; Command: Example-Request", "; Command-Section: 6.1.3"),
            "0 commands 'Example-Request' match",
        ),
    ):
        with pytest.raises(CorrectionError, match=re.escape(message)):
            corrections.apply(
                parser.parse(_TWICE),
                [_interpret(id="example-number-in-request", scope=scope)],
            )


def _scoped(clause: str, application_id: int) -> tuple[str, ...]:
    """An application's scope, its request and its answer, printed with no
    application id, as TS 29.212 prints Gx's and Gxx's CC-Request."""
    return (
        "; Type: Application Scope",
        f"; Name: App{application_id}",
        f"; Section: {clause}",
        f"; Application-ID: {application_id}",
        f"; Applies-To: {clause}.*",
        "",
        "",
        "; Type: Message",
        "; Name: Example-Request, EXR",
        f"; Section: {clause}.1",
        "<Example-Request> ::= < Diameter Header: 9, REQ >",
        "        < Session-Id >",
        "        [ Example-Flags ]",
        "",
        "",
        "; Type: Message",
        "; Name: Example-Answer, EXA",
        f"; Section: {clause}.2",
        "<Example-Answer> ::= < Diameter Header: 9 >",
        "        < Session-Id >",
        "        [ Example-Number ]",
        "",
        "",
    )


def test_an_interpretation_names_a_print_by_its_scopes_application():
    """`; Application-ID:` resolves a print whose header names none through
    the application scope covering its clause, and an answer's rules read
    the request printed under that application."""
    text = _dad(
        *_scoped("6.1", 98),
        *_scoped("6.2", 99),
        "; Type: AVP Table",
        "; Section: 6.3.1",
        "; Columns: Name Code Section Type Must",
        "Example-Number 1 6.3.2 OctetString V",
        "Example-Flags 2 6.3.4 Unsigned32 V",
    )
    chosen = _interpret(
        "> Only when the request asks.",
        "    requires request/Example-Flags bit 0",
        scope=("; Command: Example-Answer", "; Application-ID: 99"),
    )

    corrected, _ = corrections.apply(parser.parse(text), [chosen])

    (block,) = [
        section
        for section in corrected.sections
        if isinstance(section, ast.InterpretedConstraints)
    ]
    assert block.application_id == 99
    answers, requests = ast.request_prints(corrected.sections, block)
    assert [each.source.section for each in answers] == ["6.2.2"]
    assert [each.source.section for each in requests] == ["6.2.1"]
    assert ast.request_section(corrected.sections, block) == "6.2.1"
    with pytest.raises(CorrectionError, match="2 commands 'Example-Answer' match"):
        corrections.apply(
            parser.parse(text),
            [_interpret(id="unscoped", scope=("; Command: Example-Answer",))],
        )


def test_a_quote_is_held_to_its_clause_and_its_page_read_from_the_copy():
    declared = [
        _interpret(
            "> It is a number.",
            ">",
            "> Encoded as TBCD.",
            "    encoding e164-tbcd",
            path=Path("TS29.999.dadx"),
        )
    ]
    clauses = {
        "6.3.2": ["The AVP is of type OctetString. It is a number.", "Encoded as TBCD."]
    }

    interpretations.check_quotes(declared, clauses)
    with pytest.raises(
        CorrectionError,
        match=r"^TS29\.999\.dadx:11: example-number-layout: clause 6\.3\.2 does not"
        r" print 'Encoded as TBCD\.'$",
    ):
        interpretations.check_quotes(declared, {"6.3.2": ["It is a number."]})
    with pytest.raises(
        CorrectionError, match=r"^TS29\.999\.dadx:4: .* has no clause 6\.3\.2$"
    ):
        interpretations.check_quotes(declared, {})
    (item,) = declared
    assert interpretations.paged(item, {"6.3.2": 13}).node.source.page == 13
    assert interpretations.paged(item, {}).page is None
    assert interpretations.paged(item, None) is item


def test_an_in_list_reads_and_wraps_at_its_commas():
    """A condition testing one AVP for several values, numbers, names and
    ranges, wrapped past 80 columns after a comma, eight spaces in, and
    read back whole; a value listed twice, or inside a listed range, is
    refused."""
    rule = (
        "    absent-if Example-Result/Example-Code in DIAMETER_ERROR_ONE,"
        ' DIAMETER_ERROR_TWO, 3GPP_X, "16", 5000..5999 or not Example-Kind in 1, 2'
    )
    text = _dadx(_written("> Q.", rule))
    tree, _ = interpretations.parse(text)
    (_, read) = tree.sections[0].body
    assert isinstance(read, ast.PredicateRule)
    (codes,), (kind,) = read.conditions
    assert codes.values == (
        "DIAMETER_ERROR_ONE",
        "DIAMETER_ERROR_TWO",
        "3GPP_X",
        "16",
        ast.ValueRange(low=5000, high=5999),
    )
    assert (kind.values, kind.negated) == ((1, 2), True)
    written = formatter.format_interpretations(tree)
    assert (
        "    absent-if Example-Result/Example-Code in DIAMETER_ERROR_ONE,\n"
        '        DIAMETER_ERROR_TWO, 3GPP_X, "16", 5000..5999 or not Example-Kind'
        " in 1, 2\n"
    ) in written
    reread, (item,) = interpretations.parse(written)
    assert reread == tree
    # The wrapped rule is at its first line, where its kind opens.
    lines = written.splitlines()
    assert lines[item.lines[2] - 1].startswith("    absent-if ")
    assert lines[item.lines[2]].startswith("        DIAMETER_ERROR_TWO")
    for listed, fact in (
        ("1, 2, 1", "lists a value once"),
        ("1, 0..5", "is in range"),
        ("0..5, 4..9", "overlap"),
    ):
        with pytest.raises(parser.DadParseError, match=fact):
            interpretations.parse(
                _dadx(_written("> Q.", f"    requires Foo in {listed}"))
            )


def test_a_quote_may_be_what_a_clause_above_prints_for_its_subclauses():
    """RFC 6733 clause 10 gives the symbols clause 10.1's table uses: a
    block reading the table quotes both, and a block reading clause 10
    quotes nothing of 10.1."""
    clauses = {
        "10": ["0 The AVP MUST NOT be present in the message."],
        "10.1": ["Example-Number |0 |"],
    }
    table = _interpret(
        "> 0 The AVP MUST NOT be present in the message.",
        ">",
        "> Example-Number |0 |",
        "    text-only",
        section="10.1",
    )
    above = _interpret("> Example-Number |0 |", "    text-only", section="10")

    interpretations.check_quotes([table], clauses)
    with pytest.raises(CorrectionError, match="clause 10 does not print"):
        interpretations.check_quotes([above], clauses)


@pytest.mark.sources
def test_a_quote_the_document_does_not_print_fails_against_the_source():
    """The real document's clause, as the regenerate step reads it."""
    from seanchai.extractor import tgpp_docx

    texts = tgpp_docx.clause_texts(
        _ROOT / "specifications/3gpp/Rel-19/TS_29.272/29272-j60.docx",
        _ROOT / "edits/sources",
    )
    printed = _interpret(
        "> It may also include a 15th digit.",
        "    length 14..15 digits",
        avp="IMEI",
        section="7.3.4",
    )
    misread = _interpret(
        "> It may also include a 16th digit.",
        "    length 14..16 digits",
        avp="IMEI",
        section="7.3.4",
    )

    interpretations.check_quotes([printed], texts)
    with pytest.raises(CorrectionError, match="16th digit"):
        interpretations.check_quotes([misread], texts)


# --- the linter, the model and the dictionary ---------------------------------

_BROKEN = _dad(
    "; Type: Message",
    "; Name: Example-Request, EXR",
    "; Section: 6.1.1",
    "<Example-Request> ::= < Diameter Header: 9, REQ, 99 >",
    "        < Session-Id >",
    "        [ Example-Number ]",
    "        [ Example-Flags ]",
    "        [ Example-Mode ]",
    "        [ Example-Text ]",
    "",
    "",
    "; Type: AVP Table",
    "; Section: 6.3.1",
    "; Columns: Name Code Section Type Must",
    "Example-Number 1 6.3.2 OctetString V",
    "Example-Flags 2 6.3.4 Unsigned32 V",
    "Example-Mode 3 6.3.5 Enumerated V",
    "Example-Text 5 6.3.7 OctetString V",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Number",
    "; Section: 6.3.2",
    "; Versions: 19.0.0",
    "> Q.",
    "    range 0..5",
    "    encoding plmn-id",
    "    length 4 octets",
    "    encoding e164-tbcd",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Text",
    "; Section: 6.3.7",
    "; Versions: 19.0.0",
    "> Q.",
    "    encoding ip-filter in",
    "    encoding ip-filter out from any to assigned",
    "",
    "",
    "; Type: Value Table",
    "; AVP: Example-Flags",
    "; Kind: bits",
    "; Section: 6.3.4",
    "Known = 0",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Flags",
    "; Command: Example-Request",
    "; Section: 6.3.4",
    "; Versions: 19.0.0",
    "> Q.",
    "    requires Example-Mode = NOPE or Example-Flags bit 40 or Example-Flags"
    " bit Unknown or Example-Number = 3 or Missing",
    "",
    "",
    "; Type: Enumerated AVP",
    "; Name: Example-Mode",
    "; Section: 6.3.5",
    "Example-Mode ::= < Enumerated AVP header: 3 10415 >",
    "        ON  = 0",
    "        OFF = 1",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Mode",
    "; Command: Other-Request",
    "; Section: 6.3.5",
    "; Versions: 19.0.0",
    "> Q.",
    "    range 2..3",
    "    exclude 2, 3",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Mode",
    "; Within: Example-Group",
    "; Section: 6.3.6",
    "; Versions: 19.0.0",
    "> Q.",
    "    length 4 characters",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Mode",
    "; Section: 6.3.5",
    "; Versions: 19.0.0",
    "> Q.",
    "    default MAYBE",
    "    bits at-most-one 1 2",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Flags",
    "; Section: 6.3.4",
    "; Versions: 19.0.0",
    "> Q.",
    "    bits at-least-one 0 7",
    "    default -1",
    "    bits set 0",
    "    bits clear 0",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Text",
    "; Command: Example-Request",
    "; Section: 6.3.7",
    "; Versions: 19.0.0",
    "> Q.",
    "    members only Example-Flags",
    "    values 300 if Example-Mode = ON",
    "",
    "",
    "; Type: Grouped AVP",
    "; Name: Example-Group",
    "; Section: 6.3.6",
    "Example-Group ::= < AVP header: 4 10415 >",
    "        [ Example-Mode ]",
    "",
    "",
    "; Type: Interpreted Constraints",
    "; AVP: Example-Group",
    "; Section: 6.3.6",
    "; Versions: 19.0.0",
    "> Q.",
    "    members at-least-one Example-Mode Example-Flags",
)


def test_a_wide_range_beside_an_exclude_is_not_listed_value_by_value():
    """RFC 5777's Day-Of-Month-Mask holds 0 to 2147483647: whether an
    exclude covers the range is told by counting, not by listing the
    range's values."""
    from seanchai import linter

    spec = parser.parse(
        _dad(
            "; Type: AVP Table",
            "; Section: 6.3.1",
            "; Columns: Name Code Section Type Must",
            "Example-Flags 2 6.3.4 Unsigned32 V",
            "",
            "",
            "; Type: Interpreted Constraints",
            "; AVP: Example-Flags",
            "; Section: 6.3.4",
            "; Versions: 19.0.0",
            "> Q.",
            "    range 0..4294967295",
            "    exclude 0, 1",
        )
    )

    assert not [
        finding
        for finding in linter.lint(spec)
        if finding.rule == "constraint-contradiction"
    ]


def test_the_linter_reports_what_cannot_hold():
    from seanchai import linter

    found = sorted(
        (finding.rule, finding.message)
        for finding in linter.lint(parser.parse(_BROKEN))
        if finding.rule.startswith("constraint-")
    )

    assert found == [
        (
            "constraint-avp-unknown",
            "Example-Flags in Example-Request: the file holds no AVP Missing",
        ),
        (
            "constraint-command-unknown",
            "Example-Mode in Other-Request: names command Other-Request, which"
            " the file does not print",
        ),
        (
            "constraint-contradiction",
            "Example-Flags in Example-Request: bit 0 is both set and clear",
        ),
        (
            "constraint-contradiction",
            "Example-Flags: bit 0 is both set and clear",
        ),
        (
            "constraint-contradiction",
            "Example-Mode in Other-Request: exclude leaves no value of the range",
        ),
        (
            "constraint-contradiction",
            "Example-Number: encodings e164-tbcd, plmn-id cannot both hold",
        ),
        (
            "constraint-contradiction",
            "Example-Number: the lengths in octets leave none",
        ),
        (
            "constraint-contradiction",
            "Example-Text in Example-Request: ip-filter directions in and out"
            " cannot both hold",
        ),
        (
            "constraint-contradiction",
            "Example-Text: ip-filter directions in and out cannot both hold",
        ),
        (
            "constraint-not-member",
            "Example-Group: a members rule names Example-Flags, which the body of"
            " Example-Group does not hold",
        ),
        (
            "constraint-type-mismatch",
            "Example-Flags in Example-Request: Example-Flags has no bit 40",
        ),
        (
            "constraint-type-mismatch",
            "Example-Flags in Example-Request: a condition tests a value of"
            " Example-Number, of type OctetString",
        ),
        (
            "constraint-type-mismatch",
            "Example-Flags: -1 is beyond what Unsigned32 holds",
        ),
        (
            "constraint-type-mismatch",
            "Example-Mode in Example-Group: a character length needs text, not"
            " Enumerated",
        ),
        (
            "constraint-type-mismatch",
            "Example-Mode: a bits rule needs an unsigned integer or an octet"
            " string, not Enumerated",
        ),
        (
            "constraint-type-mismatch",
            "Example-Number: a range needs an integer, not OctetString",
        ),
        (
            "constraint-type-mismatch",
            "Example-Text in Example-Request: a members rule needs a grouped"
            " AVP, not OctetString",
        ),
        (
            "constraint-type-mismatch",
            "Example-Text in Example-Request: a values rule needs an integer,"
            " not OctetString",
        ),
        (
            "constraint-value-unknown",
            "Example-Flags in Example-Request: Example-Flags names no bit 'Unknown'",
        ),
        (
            "constraint-value-unknown",
            "Example-Flags in Example-Request: Example-Mode names no value 'NOPE'",
        ),
        (
            "constraint-value-unknown",
            "Example-Flags: Example-Flags's bit table names no bit 7",
        ),
        (
            "constraint-value-unknown",
            "Example-Mode: Example-Mode names no value 'MAYBE'",
        ),
    ]


_ORIGIN = """\
; Specification: 3GPP TS 29.998
; Version: 19.0.0
; Vendor-ID: 10415


; Type: AVP Table
; Section: 6.3.1
; Columns: Name     Code   Section   Type          Must
Example-Number      1      6.3.2     OctetString   V
"""

_CITING = """\
; Specification: 3GPP TS 29.999
; Version: 19.0.0
; Vendor-ID: 10415


; Type: Message
; Name: Example-Request, EXR
; Section: 6.1.1
<Example-Request> ::= < Diameter Header: 9, REQ, 99 >
        < Session-Id >
        [ Example-Group ]
        [ Example-Number ]


; Type: Interpreted Constraints
; AVP: Example-Number
; Command: Example-Request
; Section: 6.1.1
; Versions: 19.0.0
> Only with a group.
    requires Example-Group


; Type: AVP Table
; Section: 6.3.1
; Columns: Name     Code   Section   Type     Must
Example-Group       2      6.3.3     Grouped  V


; Type: Reused AVPs
; Section: 6.3.1
; Columns: Name     From
Example-Number      TS29.998


; Type: Interpreted Constraints
; AVP: Example-Number
; Section: 6.3.2
; Versions: 19.0.0
> Three octets.
    length 3 octets


; Type: Grouped AVP
; Name: Example-Group
; Section: 6.3.3
Example-Group ::= < AVP header: 2 10415 >
        [ Example-Number ]


; Type: Interpreted Constraints
; AVP: Example-Number
; Within: Example-Group
; Section: 6.3.3
; Versions: 19.0.0
> Never zero.
    exclude 0
"""


def test_the_model_and_the_dictionary_carry_the_reading_documents_constraints(
    tmp_path,
):
    from seanchai import dictionary
    from seanchai.corpus import Corpus
    from seanchai.model import Grouped, HolePolicy, Model

    for name, text in (("29998-j00.dad", _ORIGIN), ("29999-j00.dad", _CITING)):
        (tmp_path / name).write_text(text, "utf-8")
    built = Model.build(Corpus.load(tmp_path), holes=HolePolicy.ANY)

    cited = built.resolve("TS29.999", "Example-Number")
    origin = built.resolve("TS29.998", "Example-Number")
    group = built.resolve("TS29.999", "Example-Group")
    (message,) = built.messages("TS29.999")
    assert cited is not None and origin is not None
    assert isinstance(group, Grouped)
    assert [each.rules for each in cited.constraints] == [
        (ast.LengthRule(unit=ast.LengthUnit.OCTETS, low=3, high=3),)
    ]
    assert all(each.interpreted for each in cited.constraints)
    assert origin.constraints == ()
    assert [each.within for each in group.member_constraints] == ["Example-Group"]
    assert [each.avp for each in message.constraints] == ["Example-Number"]
    assert len(built.constraints("TS29.999")) == 3

    output = dictionary.build(built, documents=["TS29.999"], application_ids=[99])
    (command,) = output.applications[0].commands
    (scoped,) = command.constraints
    # TS 29.999 reads TS 29.998's AVP with rules of its own, so its reading
    # is read through it, apart from TS 29.998's, which carries none.
    through = "10415:1@TS29.999 in TS29.998"
    assert (scoped.interpreted, scoped.avp_ids) == (True, (through,))
    assert scoped.readings[0].rules[0].kind == "requires"
    assert [(each.avp, each.within, each.avp_ids) for each in output.constraints] == [
        ("Example-Number", None, (through,)),
        ("Example-Number", "Example-Group", ("10415:2",)),
    ]
    assert cited.read_through == "TS29.999" and origin.read_through == "TS29.998"


_GROUP_ORIGIN = """\
; Specification: 3GPP TS 29.998
; Version: 19.0.0
; Vendor-ID: 10415


; Type: AVP Table
; Section: 6.3.1
; Columns: Name     Code   Section   Type         Must
Example-Group       2      6.3.3     Grouped      V
Example-Number      1      6.3.4     Unsigned32   V
Example-Flags       3      6.3.5     Unsigned32   V


; Type: Grouped AVP
; Name: Example-Group
; Section: 6.3.3
Example-Group ::= < AVP header: 2 10415 >
        [ Example-Number ]
        [ Example-Flags ]


; Type: Interpreted Constraints
; AVP: Example-Number
; Within: Example-Group
; Section: 6.3.3
; Versions: 19.0.0
> The number is never zero.
    exclude 0


; Type: Interpreted Constraints
; AVP: Example-Flags
; Within: Example-Group
; Section: 6.3.3
; Versions: 19.0.0
> The flags are never zero.
    exclude 0
"""

_GROUP_CITING = """\
; Specification: 3GPP TS 29.999
; Version: 19.0.0
; Vendor-ID: 10415


; Type: Message
; Name: Example-Request, EXR
; Section: 6.1.1
<Example-Request> ::= < Diameter Header: 9, REQ, 99 >
        < Session-Id >
        [ Example-Group ]


; Type: Reused AVPs
; Section: 6.3.1
; Columns: Name     From
Example-Group       TS29.998


; Type: Interpreted Constraints
; AVP: Example-Flags
; Within: Example-Group
; Section: 6.3.1
; Versions: 19.0.0
> Within the group the flags are 1 to 3.
    range 1..3
"""


def test_a_document_reading_a_member_sets_aside_its_origins_reading_of_it_alone(
    tmp_path,
):
    """TS 29.999 reads Example-Flags within TS 29.998's Example-Group, and
    not Example-Number: its reading of the flags replaces the origin's, and
    the origin's of the number holds in it still."""
    from seanchai.corpus import Corpus
    from seanchai.model import Grouped, HolePolicy, Model

    for name, text in (
        ("29998-j00.dad", _GROUP_ORIGIN),
        ("29999-j00.dad", _GROUP_CITING),
    ):
        (tmp_path / name).write_text(text, "utf-8")
    built = Model.build(Corpus.load(tmp_path), holes=HolePolicy.ANY)

    cited = built.resolve("TS29.999", "Example-Group")
    origin = built.resolve("TS29.998", "Example-Group")
    assert isinstance(cited, Grouped) and isinstance(origin, Grouped)
    assert [
        (each.reference, each.avp, each.rules) for each in cited.member_constraints
    ] == [
        ("TS29.998", "Example-Number", (ast.ExcludeRule(values=(0,)),)),
        ("TS29.999", "Example-Flags", (ast.RangeRule(low=1, high=3),)),
    ]
    assert [each.avp for each in origin.member_constraints] == [
        "Example-Number",
        "Example-Flags",
    ]


def test_the_linter_asks_a_command_printed_twice_for_its_clause():
    from seanchai import linter

    def found(*scope: str) -> list[str]:
        text = _TWICE + "\n".join(
            (
                "",
                "",
                "; Type: Interpreted Constraints",
                "; AVP: Example-Flags",
                *scope,
                "; Section: 6.3.4",
                "; Versions: 19.0.0",
                "> Q.",
                "    bits only 0",
                "",
            )
        )
        return [
            finding.message
            for finding in linter.lint(parser.parse(text))
            if finding.rule == "constraint-command-unknown"
        ]

    assert found("; Command: Example-Request") == [
        "Example-Flags in Example-Request: names command Example-Request, which"
        " the file prints at clauses 6.1.1, 6.1.2; Command-Section names one"
    ]
    assert found("; Command: Example-Request", "; Command-Section: 6.1.2") == []
    assert found("; Command: Example-Request", "; Command-Section: 6.1.3") == [
        "Example-Flags in Example-Request: names command Example-Request at"
        " clause 6.1.3, which the file does not print there"
    ]


_ASKED = _dad(
    "; Type: Message",
    "; Name: Example-Request, EXR",
    "; Section: 6.1.1",
    "<Example-Request> ::= < Diameter Header: 9, REQ, 99 >",
    "        < Session-Id >",
    "        [ Example-Flags ]",
    "        [ Example-Text ]",
    "",
    "",
    "; Type: Message",
    "; Name: Example-Answer, EXA",
    "; Section: 6.1.2",
    "<Example-Answer> ::= < Diameter Header: 9, 99 >",
    "        < Session-Id >",
    "        [ Example-Number ]",
    "        [ Example-Flags ]",
    "",
    "",
    "; Type: AVP Table",
    "; Section: 6.3.1",
    "; Columns: Name Code Section Type Must",
    "Example-Number 1 6.3.2 OctetString V",
    "Example-Flags 2 6.3.4 Unsigned32 V",
    "Example-Text 5 6.3.7 UTF8String V",
)


def _asked(*scope_and_rules: str, twice: bool = False) -> list[tuple[str, str]]:
    from seanchai import linter

    scope = [line for line in scope_and_rules if line.startswith(";")]
    rules = [line for line in scope_and_rules if not line.startswith(";")]
    again = (
        [
            "",
            "",
            "; Type: Message",
            "; Name: Example-Request, EXR",
            "; Section: 6.1.3",
            "<Example-Request> ::= < Diameter Header: 9, REQ, 99 >",
            "        < Session-Id >",
        ]
        if twice
        else []
    )
    text = _ASKED + "\n".join(
        (
            *again,
            "",
            "",
            "; Type: Interpreted Constraints",
            "; AVP: Example-Number",
            *scope,
            "; Section: 6.3.2",
            "; Versions: 19.0.0",
            "> Q.",
            *rules,
            "",
        )
    )
    return sorted(
        (finding.rule, finding.message)
        for finding in linter.lint(parser.parse(text))
        if finding.rule.startswith("constraint-")
    )


def test_the_linter_holds_a_rule_on_the_request_to_the_answers_request():
    answer = "; Command: Example-Answer"
    assert _asked(answer, "    requires request/Example-Flags bit 0") == []
    assert _asked(answer, "    equals request/Example-Text") == [
        (
            "constraint-type-mismatch",
            "Example-Number in Example-Answer: a rule compares Example-Number,"
            " of type OctetString, with Example-Text, of type UTF8String",
        )
    ]
    assert _asked(answer, "    requires request/Example-Number") == [
        (
            "constraint-not-member",
            "Example-Number in Example-Answer: a rule reads"
            " request/Example-Number, which the body of the request does not hold",
        )
    ]
    assert _asked(
        "; Command: Example-Request", "    requires request/Example-Flags"
    ) == [
        (
            "constraint-not-member",
            "Example-Number in Example-Request: the body of Example-Request does"
            " not hold Example-Number",
        ),
        (
            "constraint-request-unknown",
            "Example-Number in Example-Request: reads the request, but"
            " Example-Request is a request",
        ),
    ]
    assert _asked(answer, "    requires request/Example-Flags", twice=True) == [
        (
            "constraint-request-unknown",
            "Example-Number in Example-Answer: reads the request of"
            " Example-Answer, which the file prints at clauses 6.1.1, 6.1.3;"
            " Request-Section names one",
        )
    ]
    chosen = (answer, "; Request-Section: 6.1.1", "    requires request/Example-Flags")
    assert _asked(*chosen, twice=True) == []
    assert _asked(
        answer, "; Request-Section: 6.1.9", "    requires request/Example-Flags"
    ) == [
        (
            "constraint-request-unknown",
            "Example-Number in Example-Answer: reads the request, which"
            " Request-Section names at clause 6.1.9, where the file prints no"
            " request of Example-Answer",
        )
    ]


def test_the_model_resolves_the_request_an_answers_rules_read(tmp_path):
    from seanchai import dictionary
    from seanchai.corpus import Corpus
    from seanchai.model import HolePolicy, Model

    text = _ASKED + "\n".join(
        (
            "",
            "",
            "; Type: Interpreted Constraints",
            "; AVP: Example-Number",
            "; Command: Example-Answer",
            "; Section: 6.3.2",
            "; Versions: 19.0.0",
            "> Q.",
            "    present-if request/Example-Flags bit 0",
            "",
        )
    )
    (tmp_path / "29999-j00.dad").write_text(text, "utf-8")
    built = Model.build(Corpus.load(tmp_path), holes=HolePolicy.ANY)
    (constraint,) = built.constraints("TS29.999")
    assert constraint.request_section == "6.1.1"
    output = dictionary.build(built, documents=["TS29.999"], application_ids=[99])
    answer = next(c for c in output.applications[0].commands if not c.is_request)
    (scoped,) = answer.constraints
    assert scoped.request_section == "6.1.1"
    ((condition,),) = scoped.readings[0].rules[0].conditions
    assert (condition.root, condition.path, condition.bit) == (
        "request",
        ("Example-Flags",),
        0,
    )


def test_the_linter_takes_an_avp_the_wildcard_admits_and_refuses_absent_required():
    def found(avp: str, *rules: str) -> list[tuple[str, str]]:
        from seanchai import linter

        text = _ASKED + "\n".join(
            (
                "",
                "",
                "; Type: Message",
                "; Name: Other-Request, OTR",
                "; Section: 6.1.4",
                "<Other-Request> ::= < Diameter Header: 10, REQ, 99 >",
                "        < Session-Id >",
                "        { Example-Flags }",
                "      * [ AVP ]",
                "",
                "",
                "; Type: Interpreted Constraints",
                f"; AVP: {avp}",
                "; Command: Other-Request",
                "; Section: 6.3.2",
                "; Versions: 19.0.0",
                "> Q.",
                *rules,
                "",
            )
        )
        return sorted(
            (finding.rule, finding.message)
            for finding in linter.lint(parser.parse(text))
            if finding.rule.startswith("constraint-")
        )

    # Example-Number is no member, but `* [ AVP ]` admits it.
    assert found("Example-Number", "    absent") == []
    assert found("Example-Number", "    requires Example-Text") == []
    assert found("Example-Flags", "    absent") == [
        (
            "constraint-contradiction",
            "Example-Flags in Other-Request: absent, but the body of"
            " Other-Request requires Example-Flags",
        )
    ]
    assert found("Example-Flags", "    occurs 2..3") == [
        (
            "constraint-contradiction",
            "Example-Flags in Other-Request: occurs 2..3, but the body of"
            " Other-Request holds 1..1",
        )
    ]
    assert found("Example-Flags", "    occurs 1..3") == []
    assert found("Example-Number", "    present") == []
    assert found("Example-Number", "    present", "    absent") == [
        (
            "constraint-contradiction",
            "Example-Number in Other-Request: present, and absent",
        )
    ]


def test_counting_rules_read_and_write_back():
    text = _dad(
        "; Type: Interpreted Constraints",
        "; AVP: Codec-Data",
        "; Within: Media-Component-Description",
        "; Section: 7.3.26",
        "; Versions: 19.0.0",
        "> Zero, one or two.",
        "    occurs 0..2",
        "    occurs 1..* if Media-Type = 1 and not Flow-Status",
        "",
        "",
        "; Type: Interpreted Constraints",
        "; AVP: Vendor-Specific-Application-Id",
        "; Section: 6.11",
        "; Versions: 19.0.0",
        "> Exactly one.",
        "    members exactly-one Auth-Application-Id Acct-Application-Id",
        "    members at-most-one Auth-Application-Id",
        "    members only Auth-Application-Id if"
        " Vendor-Specific-Application-Id/Vendor-Id = 10415",
    )
    spec, comments = parser.parse_with_comments(text)
    counted, members = spec.sections
    assert isinstance(counted, ast.InterpretedConstraints)
    assert isinstance(members, ast.InterpretedConstraints)
    plain, conditional = counted.readings[0].rules
    assert plain == ast.OccursRule(low=0, high=2)
    assert isinstance(conditional, ast.OccursRule)
    assert (conditional.low, conditional.high) == (1, None)
    assert [c.avp for (c, _) in conditional.conditions] == ["Media-Type"]
    exactly, most, conditional_only = members.readings[0].rules
    assert isinstance(conditional_only, ast.MembersRule)
    assert conditional_only.members == ("Auth-Application-Id",)
    (((condition,),),) = (conditional_only.conditions,)
    assert condition.path == ("Vendor-Specific-Application-Id", "Vendor-Id")
    assert exactly == ast.MembersRule(
        relation=ast.BitsRelation.EXACTLY_ONE,
        members=("Auth-Application-Id", "Acct-Application-Id"),
    )
    assert isinstance(most, ast.MembersRule)
    assert most.relation is ast.BitsRelation.AT_MOST_ONE
    assert formatter.format_spec(spec, comments) == text


@pytest.mark.parametrize(
    ("rule", "fact"),
    [
        ("occurs 0", "occurs 0 is absent"),
        ("occurs *..2", "low bound is a number"),
        ("occurs 0..1 if request/User-Name", "read no request"),
        ("members only Codec-Data if request/User-Name", "read no request"),
    ],
)
def test_a_counting_rule_that_cannot_be_is_refused(rule, fact):
    text = _dad(
        "; Type: Interpreted Constraints",
        "; AVP: Codec-Data",
        "; Command: AA-Answer",
        "; Section: 7.3.26",
        "; Versions: 19.0.0",
        "> Q.",
        f"    {rule}",
    )
    with pytest.raises(parser.DadParseError, match=fact):
        parser.parse(text)


def test_present_holds_in_a_scope():
    text = _dad(
        "; Type: Interpreted Constraints",
        "; AVP: User-Name",
        "; Section: 5.2.4",
        "; Versions: 19.0.0",
        "> Shall include the User-Name AVP.",
        "    present",
    )
    with pytest.raises(parser.DadParseError, match="present holds in a scope"):
        parser.parse(text)
    counted = text.replace("    present", "    occurs 1..2")
    with pytest.raises(parser.DadParseError, match="occurs holds in a scope"):
        parser.parse(counted)


_DEEP = _ASKED + "\n".join(
    (
        "",
        "",
        "; Type: Grouped AVP",
        "; Name: Example-Group",
        "; Section: 6.3.8",
        "Example-Group ::= < AVP header: 8 10415 >",
        "        [ Example-Flags ]",
        "",
        "",
        "; Type: Message",
        "; Name: Grouped-Request, GRR",
        "; Section: 6.1.5",
        "<Grouped-Request> ::= < Diameter Header: 11, REQ, 99 >",
        "        < Session-Id >",
        "        [ Example-Group ]",
        "        [ Example-Number ]",
        "",
    )
)


def test_the_linter_follows_a_path_through_the_grouped_avps_it_names():
    from seanchai import linter

    def found(rule: str, scope: str = "; Command: Grouped-Request") -> list[str]:
        text = _DEEP + "\n".join(
            (
                "",
                "",
                "; Type: Interpreted Constraints",
                "; AVP: Example-Number" if scope else "; AVP: Example-Group",
                *([scope] if scope else []),
                "; Section: 6.3.2",
                "; Versions: 19.0.0",
                "> Q.",
                rule,
                "",
            )
        )
        return [
            finding.message
            for finding in linter.lint(parser.parse(text))
            if finding.rule.startswith("constraint-")
        ]

    assert found("    requires Example-Group/Example-Flags bit 0") == []
    assert found("    requires Example-Group/Example-Text") == [
        "Example-Number in Grouped-Request: a rule reads"
        " Example-Group/Example-Text, but the body of Example-Group does not"
        " hold Example-Text"
    ]
    # With no scope, a path starts at the block's AVP.
    assert found("    requires Example-Group/Example-Flags", "") == []
    assert found("    requires Example-Number/Example-Flags", "") == [
        "Example-Group: a rule reads Example-Number/Example-Flags: with no"
        " scope, a path starts at Example-Group"
    ]
    # A bare name too, which no sibling answers.
    assert found("    requires Example-Flags", "") == [
        "Example-Group: a rule reads Example-Flags: with no scope, a path"
        " starts at Example-Group"
    ]
    assert (
        found("    members only Example-Flags if Example-Group/Example-Flags", "") == []
    )


def _features(*blocks: str) -> str:
    """Two applications, each a feature list 1 naming "Shared" a bit of its
    own, the second's clause also numbering a list 2."""
    return _dad(
        "; Type: Message",
        "; Name: Alpha-Request, AAR",
        "; Section: 6.1.1",
        "<Alpha-Request> ::= < Diameter Header: 9, REQ, 98 >",
        "        < Session-Id >",
        "        [ Supported-Features ]",
        "",
        "",
        "; Type: Message",
        "; Name: Beta-Request, BBR",
        "; Section: 7.1.1",
        "<Beta-Request> ::= < Diameter Header: 9, REQ, 99 >",
        "        < Session-Id >",
        "        [ Supported-Features ]",
        "",
        "",
        "; Type: AVP Table",
        "; Section: 6.3.1",
        "; Columns: Name Code Section Type Must",
        "Supported-Features 628 6.3.2 Grouped V",
        "Feature-List-ID 629 6.3.3 Unsigned32 V",
        "Feature-List 630 6.3.4 Unsigned32 V",
        "",
        "",
        "; Type: Grouped AVP",
        "; Name: Supported-Features",
        "; Section: 6.3.2",
        "Supported-Features ::= < AVP header: 628 10415 >",
        "        { Vendor-Id }",
        "        { Feature-List-ID }",
        "        { Feature-List }",
        "",
        "",
        "; Type: Value Table",
        "; AVP: Feature-List",
        "; Kind: features",
        "; Feature-List-ID: 1",
        "; Application: Alpha",
        "; Section: 6.4",
        "Shared = 0 ; O",
        "",
        "",
        "; Type: Value Table",
        "; AVP: Feature-List",
        "; Kind: features",
        "; Feature-List-ID: 1",
        "; Application: Beta",
        "; Section: 7.4",
        "Shared = 3 ; O",
        "",
        "",
        "; Type: Value Table",
        "; AVP: Feature-List",
        "; Kind: features",
        "; Feature-List-ID: 2",
        "; Application: Beta",
        "; Section: 7.4",
        "Shared = 5 ; O",
        *blocks,
    )


def _feature_block(*lines: str) -> tuple[str, ...]:
    return (
        "",
        "",
        "; Type: Interpreted Constraints",
        "; AVP: Feature-List",
        "; Within: Supported-Features",
        *lines[:-1],
        "; Section: 7.4",
        "; Versions: 19.0.0",
        "> Q.",
        f"    {lines[-1]}",
    )


def test_a_features_name_is_read_in_the_feature_list_of_its_application():
    """A feature's name stands for its bit in the feature lists of the
    block's application, and of the Feature-List-ID beside it; one the lists
    name for several bits, or none, is refused (TS 29.273 names "P-CSCF
    Restoration for WLAN" bit 3 for SWx and bit 0 for S6b)."""
    from seanchai import linter

    spec = parser.parse(
        _features(
            *_feature_block("; Application-ID: 98", "excludes Feature-List bit Shared"),
            *_feature_block(
                "; Application-ID: 99",
                "excludes Feature-List-ID = 1 and Feature-List bit Shared",
            ),
            *_feature_block("; Application-ID: 99", "excludes Feature-List bit Shared"),
            *_feature_block("excludes Feature-List-ID = 2 and Feature-List bit Shared"),
            *_feature_block("excludes Feature-List bit Shared"),
            *_feature_block("; Application-ID: 98", "excludes Feature-List bit Other"),
        )
    )

    found = [
        finding.message
        for finding in linter.lint(spec)
        if finding.rule == "constraint-value-unknown"
    ]

    assert found == [
        "Feature-List in Supported-Features: Feature-List's feature 'Shared' is"
        " bit 3 or 5 in the feature lists of the block's application: say which"
        " list with `; Application-ID:` or a Feature-List-ID condition beside"
        " it, or name the bit by number",
        "Feature-List in Supported-Features: Feature-List's feature 'Shared' is"
        " bit 0 or 3 or 5 in the document's feature lists: say which list with"
        " `; Application-ID:` or a Feature-List-ID condition beside it, or name"
        " the bit by number",
        "Feature-List in Supported-Features: Feature-List names no feature"
        " 'Other' in the feature lists of the block's application",
    ]


@pytest.mark.parametrize(
    ("codecs", "contradiction"),
    [
        (("apn-ni", "labels"), False),
        (("apn-ni", "apn"), False),
        (("labels", "apn"), False),
        (("apn-ni", "digits"), True),
    ],
)
def test_a_codec_another_implies_is_no_contradiction(codecs, contradiction):
    from seanchai import linter

    text = _ASKED + "\n".join(
        (
            "",
            "",
            "; Type: Interpreted Constraints",
            "; AVP: Example-Text",
            "; Section: 6.3.2",
            "; Versions: 19.0.0",
            "> Q.",
            *(f"    encoding {codec}" for codec in codecs),
            "",
        )
    )
    found = [
        finding.message
        for finding in linter.lint(parser.parse(text))
        if finding.rule == "constraint-contradiction"
    ]
    assert bool(found) is contradiction, found


# A procedures document printing no command, its information-element table
# describing the protocol document's Example-Answer, as TS 29.228's tables
# describe TS 29.229's Cx commands.
_PROCEDURES = "\n".join(
    (
        "; Specification: 3GPP TS 29.998",
        "; Version: 19.0.0",
        "; Vendor-ID: 10415",
        "",
        "",
        "; Type: Information Elements",
        "; Command: Example-Answer",
        "; From: TS29.999",
        "; Section: 6.1",
        "; Table: 6.1.2",
        "; Columns: Name AVP Cat",
        '"Number" Example-Number C',
        '"Flags" Example-Flags O',
        "",
    )
)


def _companion(*rules: str, avp: str = "Example-Number") -> str:
    return _PROCEDURES + "\n".join(
        (
            "",
            "; Type: Interpreted Constraints",
            f"; AVP: {avp}",
            "; Command: Example-Answer",
            "; Section: 6.1",
            "; Versions: 19.0.0",
            "> Q.",
            *rules,
            "",
        )
    )


def test_a_companions_block_holds_on_the_protocol_documents_command(tmp_path):
    """A block naming a command its file prints none of, which its table
    describes, holds on the print the table finds in the document it cites,
    as that document's own, its request that document's; the dictionary's
    command carries it, citing the companion."""
    from seanchai import dictionary
    from seanchai.corpus import Corpus
    from seanchai.model import HolePolicy, Model

    (tmp_path / "29999-j00.dad").write_text(_ASKED, "utf-8")
    (tmp_path / "29998-j00.dad").write_text(
        _companion("    present-if request/Example-Flags bit 0"), "utf-8"
    )
    built = Model.build(Corpus.load(tmp_path), holes=HolePolicy.ANY)
    (answer,) = [m for m in built.messages("TS29.999") if not m.flags]
    (constraint,) = answer.constraints
    assert (constraint.reference, constraint.command, constraint.section) == (
        "TS29.998",
        "Example-Answer",
        "6.1",
    )
    assert constraint.request_section == "6.1.1"
    output = dictionary.build(built, documents=["TS29.999"], application_ids=[99])
    command = next(c for c in output.applications[0].commands if not c.is_request)
    (scoped,) = command.constraints
    assert (scoped.reference, scoped.request_section) == ("TS29.998", "6.1.1")


def test_merging_takes_a_command_the_files_tables_describe():
    """The merge holds a companion's block to the AVPs its file holds, the
    rest to the protocol document, which the linter reads; a command no
    table names is still refused."""
    spec = parser.parse(_PROCEDURES)
    merged, _ = corrections.apply(
        spec,
        [
            _interpret(
                "> Q.",
                "    requires Example-Other",
                scope=("; Command: Example-Answer",),
            )
        ],
    )
    (block,) = [s for s in merged.sections if isinstance(s, ast.InterpretedConstraints)]
    assert ast.companion_tables(merged.sections, block)
    with pytest.raises(CorrectionError, match="0 commands 'Example-Request' match"):
        corrections.apply(spec, [_interpret(scope=("; Command: Example-Request",))])


def test_the_linter_reads_a_companions_block_in_the_protocol_documents_print(
    tmp_path,
):
    """With the corpus, a companion's block is held to the protocol
    document's print, its AVPs and its blocks there: a member its body
    lacks, a contradiction beside its blocks, a duplicate of one. Alone,
    only its AVP is judged."""
    from seanchai import linter
    from seanchai.corpus import Corpus

    protocol = _ASKED + "\n".join(
        (
            "",
            "",
            "; Type: Interpreted Constraints",
            "; AVP: Example-Number",
            "; Command: Example-Answer",
            "; Section: 6.3.2",
            "; Versions: 19.0.0",
            "> Q.",
            "    length 3 octets",
            "",
        )
    )
    (tmp_path / "29999-j00.dad").write_text(protocol, "utf-8")

    def found(*rules: str, avp: str = "Example-Number") -> list[tuple[str, str]]:
        text = _companion(*rules, avp=avp)
        (tmp_path / "29998-j00.dad").write_text(text, "utf-8")
        books = Corpus.load(tmp_path)
        entry = next(e for e in books if e.reference == "TS29.998")
        return sorted(
            (finding.rule, finding.message)
            for finding in linter.lint_with_corpus(entry.spec, books)
            if finding.rule.startswith("constraint-")
        )

    assert found("    requires Example-Flags bit 0") == []
    assert found("    length 3 octets") == [
        (
            "constraint-duplicate",
            "Example-Number in Example-Answer: 3GPP TS 29.999 clause 6.3.2 holds"
            " the same rules on Example-Number in Example-Answer",
        )
    ]
    assert found("    length 4 octets") == [
        (
            "constraint-contradiction",
            "Example-Number in Example-Answer: the lengths in octets leave none",
        )
    ]
    assert found("    requires Example-Text") == [
        (
            "constraint-not-member",
            "Example-Number in Example-Answer: a rule reads Example-Text, which"
            " the body of Example-Answer does not hold",
        )
    ]
    alone = [
        finding.rule
        for finding in linter.lint(parser.parse(_companion("    requires Nothing")))
        if finding.rule.startswith("constraint-")
    ]
    assert alone == []


# A procedures document whose table describes TS 29.999's Beta-Request,
# whose application numbers feature lists 1 and 2, the procedures document
# printing none: as TS 29.328's blocks on TS 29.329's PUA.
_FEATURED_PROCEDURES = "\n".join(
    (
        "; Specification: 3GPP TS 29.998",
        "; Version: 19.0.0",
        "; Vendor-ID: 10415",
        "",
        "",
        "; Type: Information Elements",
        "; Command: Beta-Request",
        "; From: TS29.999",
        "; Section: 7.1",
        "; Table: 7.1.1",
        "; Columns: Name AVP Cat",
        '"Features" Supported-Features O',
        "",
        "",
        "; Type: Interpreted Constraints",
        "; AVP: Feature-List",
        "; Command: Beta-Request",
        "; Within: Supported-Features",
        "; Section: 7.1",
        "; Versions: 19.0.0",
        "> Q.",
        "    excludes Feature-List-ID = 2 and Feature-List bit {name}",
        "",
    )
)


def test_a_companions_feature_name_is_read_in_the_commands_document(tmp_path):
    """A feature's name in a block on another document's command, whose own
    document prints no feature list, is read in the feature lists of the
    document printing the command, by the linter and the rule set alike, so
    that a name the linter accepts is checked: bit 5, Beta's list 2's
    "Shared", where the rule set omitted it (`no-number`) and the vectors
    left it unresolved. A name neither document prints is refused."""
    import shutil

    from seanchai_corpus import CORPUS_DIR

    from seanchai import dictionary, linter, ruleset, vectors
    from seanchai.corpus import Corpus
    from seanchai.model import HolePolicy, Model
    from seanchai.ruleset import _lower
    from seanchai.wireshark._engine import _Names

    (tmp_path / "29999-j00.dad").write_text(_features(), "utf-8")
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")

    def built(name: str):
        text = _FEATURED_PROCEDURES.format(name=name)
        (tmp_path / "29998-j00.dad").write_text(text, "utf-8")
        return Corpus.load(tmp_path)

    def refused(name: str) -> list[str]:
        books = built(name)
        entry = next(e for e in books if e.reference == "TS29.998")
        return [
            finding.message
            for finding in linter.lint_with_corpus(entry.spec, books)
            if finding.rule == "constraint-value-unknown"
        ]

    assert refused("Shared") == []
    assert refused("Other") == [
        "Feature-List in Beta-Request > Supported-Features: Feature-List"
        " names no feature 'Other' in the feature lists of the block's"
        " application"
    ]
    books = built("Shared")
    resolved = Model.build(books, holes=HolePolicy.ANY)
    whole = dictionary.build(resolved)
    rules = ruleset.build(
        books,
        resolved,
        lowering=_lower.Lowering(resolved, whole, _Names(whole, resolved)),
    )
    assert not [each for each in rules.omitted if each.locator.document == "TS29.998"]
    (rule,) = [each for each in rules.rules if each.locator.document == "TS29.998"]
    assert "bit=5" in repr(rule.check)
    command = next(
        command
        for application in vectors._own_numbers(whole).applications
        for command in application.commands
        if command.name == "Beta-Request"
    )
    (constraint,) = command.constraints
    (reading,) = constraint.readings
    (excluded,) = reading.rules
    assert [condition.bit for condition in excluded.conditions[0]] == [None, 5]


def test_a_feature_name_no_document_numbers_is_refused():
    """A feature's name where no document the block is read in prints a
    feature list of its AVP stands for no bit the rule set can read, so
    the linter refuses it, where it lint clean and was never checked."""
    assert _asked(
        "; Command: Example-Answer", "    requires request/Example-Flags bit Shared"
    ) == [
        (
            "constraint-value-unknown",
            "Example-Number in Example-Answer: Example-Flags names no feature"
            " 'Shared': no document the block is read in prints a feature list"
            " of it; name the bit by number",
        )
    ]
    assert (
        _asked("; Command: Example-Answer", "    requires request/Example-Flags bit 3")
        == []
    )


@pytest.mark.parametrize(
    "rule",
    [
        "flag M clear if request/Example-Flags bit Shared",
        "length 4 octets if request/Example-Flags bit Shared",
    ],
)
def test_a_feature_name_no_document_numbers_is_refused_after_if(rule):
    """REVIEW-K: a rule after `if` of any kind names a feature as a
    predicate does, and is refused alike where no document numbers it, a
    `flag` rule's too, which lint clean."""
    assert _asked("; Command: Example-Answer", f"    {rule}") == [
        (
            "constraint-value-unknown",
            "Example-Number in Example-Answer: Example-Flags names no feature"
            " 'Shared': no document the block is read in prints a feature list"
            " of it; name the bit by number",
        )
    ]


@pytest.mark.parametrize(
    ("code", "refused"),
    [
        ("DIAMETER_ERROR_TOO_MUCH_DATA", False),
        ("DIAMETER_ERROR_TOO_MUCH_DATAX", True),
    ],
)
def test_a_result_code_name_no_table_gives_is_refused(code, refused):
    """A result code's name on a member of another document's grouped AVP,
    which the documents read leave unjudged (Experimental-Result-Code in
    RFC 6733's Experimental-Result, in TS 29.328's block on TS 29.329's
    UDA), is refused where no result-code table of the corpus gives it,
    standing for no number a checker reads, where it lint clean."""
    from seanchai import linter
    from seanchai.corpus import Corpus

    books = Corpus.installed()
    entry = next(each for each in books.newest() if each.reference == "TS29.328")
    text = entry.path.read_text("utf-8")
    rule = "    absent-if Result-Code and not Result-Code = DIAMETER_SUCCESS\n"
    assert text.count(rule) == 1
    text = text.replace(
        rule,
        f"    absent-if Experimental-Result/Experimental-Result-Code = {code}\n",
    )
    found = [
        finding.message
        for finding in linter.lint_with_corpus(parser.parse(text), books)
        if finding.rule == "constraint-value-unknown"
    ]
    assert found == (
        [
            "User-Data in User-Data-Answer: Experimental-Result-Code names no"
            f" value {code!r}: no table of the corpus gives it"
        ]
        if refused
        else []
    )


def test_a_result_code_the_linted_file_defines_is_its_own():
    """REVIEW-K S3: a working copy of TS 29.328 whose own result-code table
    gives DIAMETER_ERROR_REVIEW_K, named in its block on TS 29.329's UDA,
    lints clean against the installed corpus, which does not hold it: once
    added to the corpus the name is the number its table gives, as the
    runtime reads it. It was refused ("no table of the corpus gives it")."""
    from seanchai import linter
    from seanchai.corpus import Corpus

    books = Corpus.installed()
    entry = next(each for each in books.newest() if each.reference == "TS29.328")
    text = entry.path.read_text("utf-8")
    rule = "    absent-if Result-Code and not Result-Code = DIAMETER_SUCCESS\n"
    assert text.count(rule) == 1
    text = text.replace(
        rule,
        "    absent-if Experimental-Result/Experimental-Result-Code ="
        " DIAMETER_ERROR_REVIEW_K\n",
    ) + (
        "\n\n; Type: Value Table\n; AVP: Experimental-Result-Code\n"
        "; Kind: result-codes\n; Section: 6.2\nDIAMETER_ERROR_REVIEW_K = 5991\n"
    )
    found = [
        finding.message
        for finding in linter.lint_with_corpus(parser.parse(text), books)
        if finding.rule == "constraint-value-unknown"
    ]
    assert found == []


def test_an_interpretation_names_a_result_code_the_copy_it_holds_in_defines():
    """REVIEW-K S3, in an interpretations file: a block on TS 29.329's UDA
    spanning TS 29.328 V18.2.0 alone names DIAMETER_ERROR_REVIEW_K, which
    that copy's own result-code table gives and the newest copy does not:
    the copy the block is merged into gives it, so it is not refused,
    where only the corpus's newest copies were read; a name no copy gives
    still is."""
    from seanchai import linter
    from seanchai.corpus import Corpus, Entry
    from seanchai.dad import interpretations

    installed = Corpus.installed()
    table = (
        "\n\n; Type: Value Table\n; AVP: Experimental-Result-Code\n"
        "; Kind: result-codes\n; Section: 6.2\nDIAMETER_ERROR_REVIEW_K = 5991\n"
    )
    entries = [
        Entry(
            path=each.path,
            spec=parser.parse(each.path.read_text("utf-8") + table),
        )
        if each.path.name == "29328-i20.dad"
        else each
        for each in installed
    ]
    books = Corpus(
        entries,
        installed.record,
        installed.version,
        installed.rules,
        installed.interfaces,
    )

    def found(name: str) -> list[str]:
        tree, declared = interpretations.parse(
            "; Interprets: 3GPP TS 29.328\n\n\n"
            "; Type: Interpreted Constraints\n; Id: uda-review-k\n"
            "; AVP: User-Data\n; Command: User-Data-Answer\n"
            "; Section: 6.1.1.1\n; Versions: 18.2.0\n> Q.\n"
            "    absent-if Experimental-Result/Experimental-Result-Code ="
            f" {name}\n"
        )
        return [
            finding.message
            for _, findings in linter.lint_interpretations(
                tree.interprets, declared, books
            )
            for finding in findings
            if finding.rule == "constraint-value-unknown"
        ]

    assert found("DIAMETER_ERROR_REVIEW_K") == []
    assert len(found("DIAMETER_ERROR_REVIEW_KX")) == 1


def test_a_command_path_through_a_scalar_is_refused():
    """A step the file types otherwise than Grouped is no grouped AVP the
    path passes through, whatever body the file prints for it."""
    spec = parser.parse(
        _RAW.replace(
            "        [ Example-Flags ]\n",
            "        [ Example-Flags ]\n        [ Example-Group ]\n",
        )
    )
    item = _interpret(
        "> Read.",
        "    values 1",
        scope=("; Command: Example-Request", "; Within: Example-Flags/Example-Group"),
    )
    with pytest.raises(
        CorrectionError,
        match="Example-Flags, the path's step 1, is of type Unsigned32, not Grouped",
    ):
        corrections.apply(spec, [item])
