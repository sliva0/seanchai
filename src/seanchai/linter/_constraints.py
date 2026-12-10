"""Interpreted constraints against what the documents print: the AVPs and
commands a block names, whether its rules fit the AVP's type, the values and
bits its conditions name, and rules that cannot all hold."""

from __future__ import annotations

import itertools
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .. import constraints as checks
from .. import elements
from ..dad import ast, formatter
from ._elements import _application_id, _grouped
from ._findings import Finding, Severity
from ._index import _Index

# The rules this module reports; with a corpus, the documents the file cites
# answer for what it re-uses, and these replace the single-file findings.
CONSTRAINT_RULES = frozenset(
    {
        "constraint-avp-unknown",
        "constraint-command-unknown",
        "constraint-not-member",
        "constraint-type-mismatch",
        "constraint-value-unknown",
        "constraint-contradiction",
        "constraint-element-unknown",
        "constraint-request-unknown",
        "constraint-duplicate",
        "constraint-unique-twice",
        "holds-format-reads-outside",
    }
)

_Cited = Callable[[str], ast.Specification | None]


def _held(spec: ast.Specification) -> set[str]:
    """Every AVP name `spec` holds: defined, tabulated, re-used, declared
    undefined, or named by a body or an information element."""
    held: set[str] = set()
    for section in spec.sections:
        if isinstance(section, ast.GroupedAvp | ast.EnumeratedAvp | ast.UndefinedAvp):
            held.add(section.name)
        if isinstance(section, ast.Message | ast.GroupedAvp | ast.AnswerMessage):
            held.update(rule.name for rule in section.avps)
        elif isinstance(section, ast.AvpTable | ast.ReusedAvps):
            held.update(row.name for row in section.rows)
        elif isinstance(section, ast.InformationElements):
            held.update(name for row in section.rows for name in row.avps)
    held.discard("AVP")
    return held


@dataclass
class _Facts:
    """What the documents print of one AVP: its type and the names of its
    values and bits, None where no document read says."""

    data_type: ast.DataType | None = None
    values: set[str] | None = None
    bits: dict[str, int] | None = None
    # An Enumerated's reserved and void ranges, which no value may take.
    withheld: tuple[tuple[int, int], ...] = ()
    # Its AVP table's flag rules, None where no table read states them.
    flag_rules: ast.AvpFlagRules | None = None


def _documents(spec: ast.Specification, name: str, cited: _Cited | None) -> list:
    """`spec`, then the document its re-used row cites for `name`, then its
    bases, as far as `cited` reads them."""
    found = [spec]
    if cited is None:
        return found
    origins = [
        row.origin
        for section in spec.sections
        if isinstance(section, ast.ReusedAvps)
        for row in section.rows
        if row.name == name
    ]
    for reference in (*origins[:1], *spec.bases):
        document = cited(reference)
        if document is not None:
            found.append(document)
    return found


def _facts(spec: ast.Specification, name: str, cited: _Cited | None) -> _Facts:
    facts = _Facts()
    # A document's result codes add to its bases' (TS 29.212's tables of
    # clause 5.5 beside RFC 6733's DIAMETER_SUCCESS), so they name every
    # value only where every base is read too, as the model resolves them.
    result_codes = False
    bases_read = cited is not None and all(
        cited(reference) is not None for reference in spec.bases
    )
    for document in _documents(spec, name, cited):
        for section in document.sections:
            if isinstance(section, ast.EnumeratedAvp) and section.name == name:
                facts.data_type = facts.data_type or ast.DataType.ENUMERATED
                if section.values and facts.values is None:
                    facts.values = {
                        value.name
                        for value in section.values
                        if isinstance(value, ast.EnumValue)
                    }
                    facts.withheld = tuple(
                        (value.first, value.last)
                        for value in section.values
                        if isinstance(value, ast.ReservedValues | ast.VoidValues)
                    )
            elif ast.defines(section) and getattr(section, "name", None) == name:
                facts.data_type = facts.data_type or ast.DataType.GROUPED
            elif isinstance(section, ast.AvpTable):
                for row in section.rows:
                    if row.name == name and row.data_type is not None:
                        facts.data_type = facts.data_type or row.data_type
                    if row.name == name and facts.flag_rules is None:
                        facts.flag_rules = row.flag_rules
            elif isinstance(section, ast.ValueTable) and section.avp == name:
                if section.kind is ast.ValueKind.BITS and facts.bits is None:
                    facts.bits = {row.name: row.value for row in section.rows}
                elif section.kind in (
                    ast.ValueKind.RESULT_CODES,
                    ast.ValueKind.VALUES,
                ):
                    result_codes |= section.kind is ast.ValueKind.RESULT_CODES
                    facts.values = (facts.values or set()) | {
                        row.name for row in section.rows
                    }
        if facts.data_type is not None and document is not spec:
            break
    if result_codes and not bases_read:
        facts.values = None
    return facts


def _feature_lists(
    spec: ast.Specification, block: ast.InterpretedConstraints, name: str
) -> list[tuple[int | None, dict[str, int]]]:
    """The feature lists `spec` numbers `name`'s bits in, each its
    Feature-List-ID and its features, of the block's application where it
    has one: a table in the interface clause of a command of that
    application, failing which every table, as the model reads a table
    whose caption names no application it knows."""
    tables = [
        section
        for section in spec.sections
        if isinstance(section, ast.ValueTable)
        and section.kind is ast.ValueKind.FEATURES
        and section.avp == name
    ]
    application = block.application_id
    if application is None and block.command is not None:
        application = next(
            (
                ast.application_id_of(spec.sections, section)
                for section in spec.sections
                if isinstance(section, ast.Message) and section.name == block.command
            ),
            None,
        )
    if application is not None:
        clauses = {
            ast.interface_clause(section.source.section)
            for section in spec.sections
            if isinstance(section, ast.Message)
            and ast.application_id_of(spec.sections, section) == application
        }
        tables = [
            table
            for table in tables
            if ast.interface_clause(table.source.section) in clauses
        ] or tables
    return [
        (table.feature_list_id, {row.name: row.value for row in table.rows})
        for table in tables
    ]


def _value_names(
    block: ast.InterpretedConstraints,
    rules: Iterable[ast.ConstraintRule],
    conditions: Iterable[ast.Condition],
) -> list[tuple[str, str]]:
    """Each value `block` names by name, with the AVP it names it of: a
    condition's, and a values, exclude or default rule's of the block's
    AVP, once each."""
    found: list[tuple[str, str]] = []
    for condition in conditions:
        if condition.count:
            continue
        for each in (condition.value, *condition.values):
            if isinstance(each, str):
                found.append((condition.avp, each))
    for rule in rules:
        if isinstance(rule, ast.ValuesRule | ast.ExcludeRule):
            found += [
                (block.avp, each) for each in rule.values if isinstance(each, str)
            ]
        elif isinstance(rule, ast.DefaultRule) and isinstance(rule.value, str):
            found.append((block.avp, rule.value))
    return list(dict.fromkeys(found))


def _features_read(
    spec: ast.Specification,
    block: ast.InterpretedConstraints,
    home: ast.Specification | None,
    scoped: ast.InterpretedConstraints,
    name: str,
) -> list[tuple[int | None, dict[str, int]]]:
    """The feature lists a feature's name in `block` is read in: `spec`'s,
    else, where `spec` prints none of `name` and the block is on another
    document's command, `home`'s, that document's (`_companion`), the block
    as it names the command there (`scoped`), as the rule set reads them
    (`dictionary.feature_bit`)."""
    return _feature_lists(spec, block, name) or (
        [] if home is None else _feature_lists(home, scoped, name)
    )


def _body(
    spec: ast.Specification, block: ast.InterpretedConstraints, cited: _Cited | None
) -> tuple[tuple[ast.AvpRule, ...] | None, str | None]:
    """The printed body scoping `block`, and why there is none: an unknown
    command (a message) or none to read (None)."""
    if block.command is not None:
        found = [
            section
            for section in spec.sections
            if isinstance(section, ast.Message)
            and section.name == block.command
            and block.application_id in (None, _application_id(spec, section))
            and block.command_section in (None, section.source.section)
        ]
        if len(found) == 1:
            return found[0].avps, None
        if not found and block.command_section is not None:
            return None, (
                f"names command {block.command} at clause"
                f" {block.command_section}, which the file does not print there"
            )
        if not found:
            return None, f"names command {block.command}, which the file does not print"
        ids = sorted({_application_id(spec, each) or 0 for each in found})
        if len(ids) == 1:
            sections = ", ".join(each.source.section for each in found)
            return None, (
                f"names command {block.command}, which the file prints at"
                f" clauses {sections}; Command-Section names one"
            )
        return None, (
            f"names command {block.command}, which the file prints under"
            f" applications {', '.join(map(str, ids))}; Application-ID names one"
        )
    if block.within is not None:
        grouped = _grouped(_documents(spec, block.within, cited), block.within)
        body = None if grouped is None else grouped.avps
        if block.application_id is not None and not any(
            isinstance(section, ast.Message)
            and _application_id(spec, section) == block.application_id
            for section in spec.sections
        ):
            return body, (
                f"names application {block.application_id}, under which the file"
                " prints no command"
            )
        return body, None
    if block.application_id is not None and not any(
        isinstance(section, ast.Message)
        and _application_id(spec, section) == block.application_id
        for section in spec.sections
    ):
        return None, (
            f"names application {block.application_id}, under which the file"
            " prints no command"
        )
    return None, None


def _outside(block: ast.InterpretedConstraints) -> str | None:
    """Why `block`, marked `; Holds: format`, is no format fact: it names a
    command or messages, holds a `flag` rule (RFC 6733 section 4.1: the M
    bit is the using application's), a `unique` rule (which compares the
    instances beside its grouped AVP, in the run holding them) or reads past
    the AVP, or past its `; Within:` grouped AVP (a path from the request,
    the header or the message's top level). None where it is one."""
    if block.command is not None or block.messages is not None:
        return "names a command or messages; a format fact holds wherever the AVP goes"
    if any(str(rule.kind) == "flag" for rule in block.rules):
        return "holds a flag rule; the M bit is the using application's"
    if any(str(rule.kind) == "unique" for rule in block.rules):
        return (
            "holds a unique rule, which compares the instances beside"
            f" {block.within or block.avp}, outside it"
        )
    for rule in block.rules:
        for reference in ast.references_of(rule):
            if reference.root is not None:
                return (
                    f"reads {reference.root}/{'/'.join(reference.path)}, outside"
                    f" {block.within or block.avp}"
                )
    return None


def _reused(spec: ast.Specification) -> set[str]:
    """The names `spec`'s re-used tables take from another document."""
    return {
        row.name
        for section in spec.sections
        if isinstance(section, ast.ReusedAvps)
        for row in section.rows
    }


def _based(spec: ast.Specification, name: str, cited: _Cited | None) -> bool:
    """Whether a base document of `spec` holds `name`, as far as `cited`
    reads them."""
    return cited is not None and any(
        name in _held(document)
        for reference in spec.bases
        if (document := cited(reference)) is not None
    )


def _companion(
    spec: ast.Specification, block: ast.InterpretedConstraints, cited: _Cited | None
) -> ast.Specification | None:
    """The document printing the command `block` is scoped to where `spec`'s
    information-element tables describe another document's
    (`ast.companion_tables`): the one a table says specifies it (`; From:`),
    else the first of `spec`'s bases printing it, as `cited` reads them, as
    the model finds the command a table describes. None where `cited` reads
    none, or `block` is no such block."""
    tables = ast.companion_tables(spec.sections, block)
    if cited is None or not tables or block.command is None:
        return None
    folded = block.command.casefold()
    origins = [table.origin for table in tables if table.origin is not None]
    for reference in dict.fromkeys((*origins, *spec.bases)):
        document = cited(reference)
        if document is not None and any(
            isinstance(section, ast.Message) and section.name.casefold() == folded
            for section in document.sections
        ):
            return document
    return None


def _named(
    spec: ast.Specification, block: ast.InterpretedConstraints
) -> ast.InterpretedConstraints:
    """`block` naming its command as `spec` prints it, its case."""
    if block.command is None:
        return block
    folded = block.command.casefold()
    name = next(
        (
            section.name
            for section in spec.sections
            if isinstance(section, ast.Message) and section.name.casefold() == folded
        ),
        block.command,
    )
    return block.model_copy(update={"command": name})


def _request_body(
    spec: ast.Specification, block: ast.InterpretedConstraints
) -> tuple[tuple[ast.AvpRule, ...] | None, str | None]:
    """The printed body of the request `block`'s rules read, and why there
    is none: the block's command is no answer, or the file prints no such
    request, or several with no `; Request-Section:` choosing one."""
    answers, requests = ast.request_prints(spec.sections, block)
    if len(answers) != 1:
        # The command itself is unknown or ambiguous: reported as such.
        return None, None
    answer = answers[0]
    if block.request_section is not None and not requests:
        return None, (
            f"reads the request, which Request-Section names at clause"
            f" {block.request_section}, where the file prints no request of"
            f" {block.command}"
        )
    if not requests:
        return None, (
            f"reads the request of {block.command}, command {answer.command_code},"
            " which the file does not print"
        )
    if len(requests) > 1:
        sections = ", ".join(each.source.section for each in requests)
        return None, (
            f"reads the request of {block.command}, which the file prints at"
            f" clauses {sections}; Request-Section names one"
        )
    return requests[0].avps, None


def _is_request(spec: ast.Specification, block: ast.InterpretedConstraints) -> bool:
    """Whether every print of the command `block` is scoped to is a request."""
    found = [
        section
        for section in spec.sections
        if isinstance(section, ast.Message) and section.name == block.command
    ]
    return bool(found) and all(ast.CommandFlag.REQUEST in each.flags for each in found)


# Integer kinds a value or a bit can be read from.
_INTEGERS = frozenset(
    {
        ast.DataType.INTEGER32,
        ast.DataType.INTEGER64,
        ast.DataType.UNSIGNED32,
        ast.DataType.UNSIGNED64,
        ast.DataType.ENUMERATED,
    }
)
_BITS = {ast.DataType.UNSIGNED32: 32, ast.DataType.UNSIGNED64: 64}
_SIZED = frozenset(
    {
        ast.DataType.OCTET_STRING,
        ast.DataType.UTF8_STRING,
        ast.DataType.DIAMETER_IDENTITY,
        ast.DataType.DIAMETER_URI,
        ast.DataType.ADDRESS,
        ast.DataType.IP_FILTER_RULE,
        ast.DataType.QOS_FILTER_RULE,
    }
)
_TEXTUAL = frozenset(
    {
        ast.DataType.OCTET_STRING,
        ast.DataType.UTF8_STRING,
        ast.DataType.DIAMETER_IDENTITY,
        ast.DataType.DIAMETER_URI,
        ast.DataType.IP_FILTER_RULE,
        ast.DataType.QOS_FILTER_RULE,
    }
)


def _type_problems(rule: ast.ConstraintRule, data_type: ast.DataType) -> Iterable[str]:
    """Why `rule` cannot hold of an AVP of `data_type`."""
    match rule:
        case ast.ExcludeRule() | ast.ValuesRule():
            yield from _items_problems(rule.kind, rule.values, data_type)
        case ast.RangeRule():
            bounds = checks.integer_bounds(data_type)
            if bounds is None:
                yield f"a {rule.kind} needs an integer, not {data_type}"
                return
            for number in (rule.low, rule.high):
                if number is not None and not bounds[0] <= number <= bounds[1]:
                    yield f"{number} is beyond what {data_type} holds"
        case ast.LengthRule(unit=ast.LengthUnit.OCTETS):
            if data_type not in _SIZED:
                yield f"an octet length needs an octet string, not {data_type}"
        case ast.LengthRule(unit=ast.LengthUnit.CHARACTERS):
            if data_type not in _TEXTUAL:
                yield f"a character length needs text, not {data_type}"
        case ast.EncodingRule():
            if data_type not in checks.CODEC_TYPES[rule.codec]:
                yield f"{rule.codec} does not encode {data_type}"
            entry = elements.of_rule(rule)
            types = None if entry is None else elements.data_types(entry)
            if entry is not None and types is not None and data_type not in types:
                yield f"element {entry.cited()} is checked as no {data_type}"
        case ast.DefaultRule():
            bounds = checks.integer_bounds(data_type)
            if bounds is None:
                yield f"a default needs an integer, not {data_type}"
            elif isinstance(rule.value, int) and not (
                bounds[0] <= rule.value <= bounds[1]
            ):
                yield f"{rule.value} is beyond what {data_type} holds"
        case ast.BitsRule():
            width = _BITS.get(data_type)
            if width is None and data_type is not ast.DataType.OCTET_STRING:
                yield (
                    "a bits rule needs an unsigned integer or an octet string,"
                    f" not {data_type}"
                )
            elif width is not None and any(each >= width for each in rule.bits):
                yield f"{data_type} has no bit {max(rule.bits)}"
        case ast.MembersRule():
            if data_type is not ast.DataType.GROUPED:
                yield f"a members rule needs a grouped AVP, not {data_type}"
        case ast.MembersTotalRule():
            if data_type is not ast.DataType.GROUPED:
                yield f"a members total rule needs a grouped AVP, not {data_type}"
        case _:
            pass


def _items_problems(
    what: str, items: Sequence[ast.Item], data_type: ast.DataType
) -> Iterable[str]:
    """Why a list's items cannot be met by an AVP of `data_type`: octet
    literals on an octet type (`constraints.OCTET_TYPES`), numbers, names
    and ranges on an integer one, each number within the type."""
    if items and isinstance(items[0], ast.OctetLiteral):
        if data_type not in checks.OCTET_TYPES:
            yield f"{what} lists octets, which no {data_type} holds"
        return
    bounds = checks.integer_bounds(data_type)
    if bounds is None:
        rule = "a values rule" if what == "values" else f"a {what}"
        yield f"{rule} needs an integer, not {data_type}"
        return
    for each in items:
        numbers = (each.low, each.high) if isinstance(each, ast.ValueRange) else (each,)
        for number in numbers:
            if isinstance(number, int) and not bounds[0] <= number <= bounds[1]:
                yield f"{number} is beyond what {data_type} holds"


def _beyond(
    items: Iterable[ast.Item | ast.ValueRef], data_type: ast.DataType | None
) -> Iterable[str]:
    """The numbers among `items` an integer `data_type` cannot hold; none
    for another type or one not known."""
    bounds = None if data_type is None else checks.integer_bounds(data_type)
    if bounds is None:
        return
    for each in items:
        numbers = (each.low, each.high) if isinstance(each, ast.ValueRange) else (each,)
        for number in numbers:
            if isinstance(number, int) and not bounds[0] <= number <= bounds[1]:
                yield f"{number} is beyond what {data_type} holds"


def _intersection(
    ranges: Iterable[tuple[int | None, int | None]],
) -> tuple[int | None, int | None]:
    low: int | None = None
    high: int | None = None
    for each_low, each_high in ranges:
        if each_low is not None:
            low = each_low if low is None else max(low, each_low)
        if each_high is not None:
            high = each_high if high is None else min(high, each_high)
    return low, high


def _empty(bounds: tuple[int | None, int | None]) -> bool:
    return bounds[0] is not None and bounds[1] is not None and bounds[0] > bounds[1]


# The codecs every payload of a codec's layout also meets: an APN Network
# Identifier is labels, and labels an APN.
_IMPLIED = {
    ast.Codec.APN_NI: frozenset({ast.Codec.LABELS, ast.Codec.APN}),
    ast.Codec.LABELS: frozenset({ast.Codec.APN}),
}


# The value rules that take conditions after `if`.
_GUARDED = (
    ast.LengthRule,
    ast.RangeRule,
    ast.ExcludeRule,
    ast.EncodingRule,
    ast.BitsRule,
    ast.EqualsRule,
    ast.RelationRule,
)


def _guarded(rule: ast.ConstraintRule) -> bool:
    """Whether `rule` is a value rule after `if`, holding only where one of
    its conditions does."""
    return isinstance(rule, _GUARDED) and bool(rule.conditions)


def _contradictions(
    rules: Sequence[ast.ConstraintRule],
    exclusive: Callable[[ast.EncodingRule, ast.EncodingRule], bool] | None = None,
) -> Iterable[str]:
    """Why `rules`, all holding of one AVP in one place, cannot all hold: the
    rules holding always; each value rule after `if` beside them, whose
    conditions could then never hold; and two encodings after `if` of
    different codecs, unless `exclusive` shows their conditions never hold
    together."""
    plain = [rule for rule in rules if not _guarded(rule)]
    guarded = [rule for rule in rules if _guarded(rule)]
    # A digit length counts with a digit-carrying codec that applies, which
    # one after `if` may be.
    carrying = {
        rule.codec
        for rule in guarded
        if isinstance(rule, ast.EncodingRule) and checks.codec_digits(rule.codec)
    }
    yield from _plain_contradictions(plain, bool(carrying))
    for rule in guarded:
        yield from _plain_contradictions([*plain, rule], bool(carrying))
    encodings = [
        rule
        for rule in guarded
        if isinstance(rule, ast.EncodingRule) and rule.codec is not ast.Codec.ELEMENT
    ]
    for at, one in enumerate(encodings):
        for other in encodings[at + 1 :]:
            if (
                one.codec == other.codec
                or one.codec in _IMPLIED.get(other.codec, ())
                or other.codec in _IMPLIED.get(one.codec, ())
                or (exclusive is not None and exclusive(one, other))
            ):
                continue
            yield (
                f"encodings {', '.join(sorted((one.codec, other.codec)))} cannot"
                " both hold: their conditions are not shown exclusive"
            )


def _relation_problems(
    rule: ast.EqualsRule | ast.RelationRule,
    avp: str,
    held: Any,
    fact: Callable[[str], _Facts],
) -> Iterable[str]:
    """A relation whose two sides compare nothing (`checks.relation_type`):
    an `equals` of a header number or a count, or another word, with what
    the AVP's type cannot be compared to. An `equals` of two AVPs is judged
    by their types, as before."""
    reference = rule.reference
    counted = reference.root is ast.Root.HEADER or reference.count
    if rule.kind == "equals" and not counted:
        return
    if avp not in held or (not counted and reference.avp not in held):
        return
    mine = fact(avp).data_type
    theirs: ast.DataType | str | None = (
        checks.NUMBER if counted else fact(reference.avp).data_type
    )
    if mine is None or theirs is None:
        return
    if checks.relation_type(rule.kind, mine, theirs) is None:
        said = (
            "a header number"
            if reference.root is ast.Root.HEADER
            else "a count"
            if reference.count
            else theirs
        )
        yield f"{rule.kind} cannot compare {mine} with {said}"


def _tested(rule: ast.EncodingRule) -> ast.Condition | None:
    """The one condition an encoding after `if` holds under where it is a
    single test, not negated, of a sibling's value against `=` or `in`;
    None otherwise."""
    if len(rule.conditions) != 1 or len(rule.conditions[0]) != 1:
        return None
    (condition,) = rule.conditions[0]
    if (
        condition.negated
        or condition.root is not None
        or condition.bit is not None
        or isinstance(condition.value, ast.Reference)
        or (condition.value is None and not condition.values)
    ):
        return None
    return condition


def _meets(one: ast.Item, other: ast.Item) -> bool:
    """Whether a value may meet both items, as far as their words show:
    one number, a number in a range, overlapping ranges, one name, octets
    one literal's and the other's; a name beside a number, or items of two
    kinds, may."""
    if isinstance(one, ast.OctetLiteral) and isinstance(other, ast.OctetLiteral):
        a, b = one.octets, other.octets
        if one.starts and other.starts:
            return a.startswith(b) or b.startswith(a)
        if one.starts:
            return b.startswith(a)
        if other.starts:
            return a.startswith(b)
        return a == b
    if isinstance(one, ast.ValueRange) and isinstance(other, ast.ValueRange):
        return (other.high is None or one.low <= other.high) and (
            one.high is None or other.low <= one.high
        )
    if isinstance(one, ast.ValueRange) and type(other) is int:
        return one.holds(other)
    if isinstance(other, ast.ValueRange) and type(one) is int:
        return other.holds(one)
    if type(one) is int and type(other) is int:
        return one == other
    if isinstance(one, str) and isinstance(other, str):
        return one == other
    return True


def _exclusive(
    spec: ast.Specification,
    block: ast.InterpretedConstraints,
    cited: _Cited | None,
    one: ast.EncodingRule,
    other: ast.EncodingRule,
) -> bool:
    """Whether two encodings after `if` of one block never hold together:
    each a single test of the same sibling path, which the scope's body
    holds at most once, against values no one value meets both of."""
    first, second = _tested(one), _tested(other)
    if first is None or second is None or first.path != second.path:
        return False
    if block.messages is not None:
        return False
    if block.command is None and block.within is None:
        # No scope: a path from the AVP itself, to one of its members.
        if len(first.path) != 2 or first.path[0] != block.avp:
            return False
        grouped = _grouped(_documents(spec, block.avp, cited), block.avp)
        body = None if grouped is None else grouped.avps
    else:
        if len(first.path) != 1:
            return False
        body, _ = _body(spec, block, cited)
    lines = [line for line in body or () if line.name == first.path[-1]]
    if len(lines) != 1 or lines[0].max_occurs != 1:
        return False
    items = (first.value,) if first.value is not None else first.values
    others = (second.value,) if second.value is not None else second.values
    return not any(
        _meets(a, b)
        for a in items
        for b in others
        if not isinstance(a, ast.Reference) and not isinstance(b, ast.Reference)
    )


def _plain_contradictions(
    rules: Sequence[ast.ConstraintRule], carried: bool = False
) -> Iterable[str]:
    """`_contradictions` of rules that all hold together; `carried`, where a
    digit-carrying encoding after `if` stands beside them."""
    named = {
        rule.codec
        for rule in rules
        if isinstance(rule, ast.EncodingRule) and rule.codec is not ast.Codec.ELEMENT
    }
    # A codec another's layout implies adds nothing that cannot hold beside it.
    codecs = {
        codec
        for codec in named
        if not any(codec in _IMPLIED.get(other, ()) for other in named)
    }
    if len(codecs) > 1:
        yield f"encodings {', '.join(sorted(codecs))} cannot both hold"
    directions = {
        rule.filter.direction
        for rule in rules
        if isinstance(rule, ast.EncodingRule)
        and rule.filter is not None
        and rule.filter.direction is not None
    }
    if len(directions) > 1:
        yield "ip-filter directions in and out cannot both hold"
    for unit in ast.LengthUnit:
        bounds = [
            (rule.low, rule.high)
            for rule in rules
            if isinstance(rule, ast.LengthRule) and rule.unit is unit
        ]
        if unit is ast.LengthUnit.OCTETS:
            bounds += [
                found for codec in codecs if (found := checks.codec_octets(codec))
            ]
        if unit is ast.LengthUnit.DIGITS:
            carrying = [
                found for codec in codecs if (found := checks.codec_digits(codec))
            ]
            if bounds and not carrying and not carried:
                yield "a digit length with no encoding carrying digits"
            bounds += carrying
        if _empty(_intersection(bounds)):
            yield f"the lengths in {unit} leave none"
    related = {
        (rule.kind, formatter.reference(rule.reference))
        for rule in rules
        if isinstance(rule, ast.EqualsRule | ast.RelationRule)
    }
    for kind, target in sorted(related):
        for one, other in (("equals", "differs"), ("below", "at-least")):
            if kind == one and (other, target) in related:
                yield f"{one} {target} and {other} {target} cannot both hold"
    bits = [rule for rule in rules if isinstance(rule, ast.BitsRule)]
    required = {
        each
        for rule in bits
        if rule.relation is ast.BitsRelation.SET
        for each in rule.bits
    }
    for rule in bits:
        if rule.relation is ast.BitsRelation.CLEAR and required & set(rule.bits):
            yield f"bit {min(required & set(rule.bits))} is both set and clear"
        elif rule.relation is ast.BitsRelation.ONLY and required - set(rule.bits):
            yield f"bit {min(required - set(rule.bits))} is set, and not among only"
    ranges = [
        (rule.low, rule.high) for rule in rules if isinstance(rule, ast.RangeRule)
    ]
    low, high = _intersection(ranges)
    if _empty((low, high)):
        yield "the ranges leave no value"
    elif low is not None and high is not None and ranges:
        excluded = {
            value
            for rule in rules
            if isinstance(rule, ast.ExcludeRule)
            for value in rule.values
            if type(value) is int
        }
        # Counted before it is listed: a range may span 2**32 values.
        if high - low < len(excluded) and excluded >= set(range(low, high + 1)):
            yield "exclude leaves no value of the range"
    # A values rule holding always leaves its own items: none of them may
    # be one a range or an exclude forbids.
    for rule in rules:
        if not isinstance(rule, ast.ValuesRule) or rule.conditions:
            continue
        numbers = [each for each in rule.values if type(each) is int]
        literals = [each for each in rule.values if isinstance(each, ast.OctetLiteral)]
        if (
            numbers
            and len(numbers) == len(rule.values)
            and not any(
                (low is None or number >= low) and (high is None or number <= high)
                for number in numbers
            )
        ):
            yield "the range leaves none of the values"
        excluded_items = [
            each
            for other in rules
            if isinstance(other, ast.ExcludeRule)
            for each in other.values
        ]
        if (
            numbers
            and len(numbers) == len(rule.values)
            and all(
                any(
                    each == number
                    or (isinstance(each, ast.ValueRange) and each.holds(number))
                    for each in excluded_items
                )
                for number in numbers
            )
        ):
            yield "exclude excludes every value the values rule lists"
        if literals and all(
            any(_excludes(each, literal) for each in excluded_items)
            for literal in literals
        ):
            yield "exclude excludes every value the values rule lists"


def _flagged(
    spec: ast.Specification,
    name: str,
    deep: bool,
    cited: _Cited | None,
    fact: Callable[[str], _Facts],
) -> Iterable[tuple[str, ast.AvpFlagRules]]:
    """The AVP table's flag rules of `name` and, `deep`, of every member of
    its grouped body down through the grouped AVPs the documents read
    define, each name once; a name no table read places is left out."""
    seen: set[str] = set()
    queue = [name]
    while queue:
        current = queue.pop(0)
        if current in seen or current == "AVP":
            continue
        seen.add(current)
        rules = fact(current).flag_rules
        if rules is not None:
            yield current, rules
        if deep and len(seen) < 64:
            grouped = _grouped(_documents(spec, current, cited), current)
            if grouped is not None:
                queue.extend(rule.name for rule in grouped.avps)


def _flag_against(
    rule: ast.FlagRule, name: str, rules: ast.AvpFlagRules
) -> tuple[str | None, str | None]:
    """A flag rule against `name`'s AVP table: the contradiction where the
    table says the other, the duplicate where it says the same."""
    mandatory = ast.AvpFlag.MANDATORY
    said = "set" if rule.set else "clear"
    if rule.set and mandatory in rules.must_not:
        return f"flag M set, but the AVP table says M must not for {name}", None
    if not rule.set and mandatory in rules.must:
        return f"flag M clear, but the AVP table says M must for {name}", None
    if (rule.set and mandatory in rules.must) or (
        not rule.set and mandatory in rules.must_not
    ):
        return None, f"flag M {said}: the AVP table says so of {name} already"
    return None, None


def _total_against(
    rule: ast.MembersTotalRule, name: str, grouped: ast.GroupedAvp
) -> Iterable[str]:
    """A members total rule against the body of `name`: fewer members than
    the body requires, or more than it admits."""
    said = (
        str(rule.low)
        if rule.low == rule.high
        else f"{rule.low}..{'*' if rule.high is None else rule.high}"
    )
    # An optional line (`[ X ]`) keeps its occurrence's low bound, 1.
    required = sum(
        each.min_occurs
        for each in grouped.avps
        if each.presence is not ast.Presence.OPTIONAL
    )
    if rule.high is not None and rule.high < required:
        yield (
            f"members total {said}, but the body of {name} requires"
            f" {required} member{'s' if required != 1 else ''}"
        )
    highs = [each.max_occurs for each in grouped.avps]
    if None not in highs and rule.low > sum(h for h in highs if h is not None):
        yield (
            f"members total {said}, but the body of {name} admits"
            f" {sum(h for h in highs if h is not None)} members at most"
        )


def _excludes(item: ast.Item, literal: ast.OctetLiteral) -> bool:
    """Whether an exclude's `item` excludes every payload `literal` meets."""
    if not isinstance(item, ast.OctetLiteral):
        return False
    if item.starts:
        return literal.octets.startswith(item.octets)
    return not literal.starts and item.octets == literal.octets


def _constraints(
    spec: ast.Specification,
    index: _Index,
    cited: _Cited | None,
    codes: Mapping[str, frozenset[str]] | None = None,
) -> list[Finding]:
    """Check each Interpreted Constraints block of `spec`; `cited` resolves a
    document the file cites, None for a single file; `codes` names, per
    AVP, the result codes and values the corpus's tables give it, None for a
    single file.

    `constraint-avp-unknown` (error): a name the block constrains, scopes or
    conditions on that the file does not hold. `constraint-command-unknown`
    (error): a command the file does not print, or prints for several
    applications with no `; Application-ID:`. `constraint-not-member`
    (error): an AVP, or one a rule reads, the printed body of its command or
    grouped AVP does not hold, or a `request/` name the request's body does
    not. `constraint-request-unknown` (error): a rule reading the request in
    a block scoped to a request, or to an answer whose request the file
    prints not once under its application with no `; Request-Section:`
    choosing one. `constraint-type-mismatch` (error): a rule no value of the
    AVP's type can meet, as a range on an OctetString or a codec for another
    type, a condition testing a value or bit of an AVP that has none, or two
    AVPs a rule compares of two types.
    `constraint-value-unknown` (error): a condition naming a value or bit
    the AVP's values, result codes or bit table do not name, and a default
    or bits rule naming a value or bit the AVP's own do not; where the
    documents read do not settle the AVP's values (a base unread, a member
    of another document's grouped AVP), a name no table of `codes` gives an
    AVP the corpus's result-code tables number, which stands for no number
    a checker reads (`seanchai.wireshark._rules._Names.value`). A members rule
    naming a member the grouped AVP's body does not hold is
    `constraint-not-member`.
    `constraint-contradiction` (error): rules on one AVP in one place that
    cannot all hold. `constraint-element-unknown` (note): an `encoding
    element` rule naming an element the element registry
    (`seanchai.elements`) has no entry for, which nothing checks; another
    document's interpretations may name elements the registry has yet to
    learn. `constraint-unique-twice` (error): a second block holding one AVP
    `unique` in one scope. `holds-format-reads-outside` (error): a block
    marked `; Holds: format` naming a command or messages, holding a `flag`
    rule, or reading past its AVP or its `; Within:` grouped AVP.
    `constraint-duplicate` (note): a block on another document's
    command (`ast.companion_tables`) holding exactly the rules a block of
    that document holds on the AVP in the command. Such a block is read in
    that document's print, as `cited` finds it (`_companion`), its rules in
    one place with that document's on the AVP there; alone, only its AVP is
    judged. A type, value or bit no document read states is not judged."""
    findings: list[Finding] = []
    own_held = _held(spec)
    held = own_held
    doc = spec
    # Each block on another document's command, as it names it there, with
    # that document.
    homes: list[
        tuple[ast.InterpretedConstraints, ast.InterpretedConstraints, ast.Specification]
    ] = []
    blocks = [
        section
        for section in spec.sections
        if isinstance(section, ast.InterpretedConstraints)
    ]

    def found(rule: str, block: ast.InterpretedConstraints, message: str) -> None:
        findings.append(
            Finding(
                Severity.ERROR,
                rule,
                f"{_scope(block)}: {message}",
                block.source.section,
                paths=(index.path(block),),
            )
        )

    for block in blocks:
        for rule in block.rules:
            if (
                isinstance(rule, ast.EncodingRule)
                and rule.codec is ast.Codec.ELEMENT
                and elements.of_rule(rule) is None
            ):
                findings.append(
                    Finding(
                        Severity.NOTE,
                        "constraint-element-unknown",
                        f"{_scope(block)}: the element registry has no"
                        f" {_element_text(rule)}; nothing checks it",
                        block.source.section,
                        paths=(index.path(block),),
                    )
                )

    for block in blocks:
        if block.holds is ast.Holds.FORMAT and (why := _outside(block)):
            found("holds-format-reads-outside", block, f"Holds format, but {why}")

    facts: dict[tuple[int, str], _Facts] = {}

    def fact(name: str) -> _Facts:
        if (id(doc), name) not in facts:
            facts[id(doc), name] = _facts(doc, name, cited)
        return facts[id(doc), name]

    for block in blocks:
        # A block on another document's command, which the file's tables
        # describe, is read in that document's print, as the model holds it,
        # the names its rules read held there too; linted alone, or where
        # the corpus lacks that document, only its AVP is judged.
        companion = bool(ast.companion_tables(spec.sections, block))
        home = _companion(spec, block, cited) if companion else None
        doc = spec if home is None else home
        scoped = block if home is None else _named(home, block)
        lenient = companion and home is None
        held = own_held if home is None else own_held | _held(home)
        if home is not None:
            homes.append((block, scoped, home))
        rules = list(block.rules)
        # A header field is no AVP: `_header_problems` judges its tests.
        conditions = [
            condition
            for rule in rules
            for condition in ast.conditions_of(rule)
            if condition.root is not ast.Root.HEADER
        ]
        # A selector's tests, on the members of its step's AVP: their names
        # members of its body, their values and bits its own.
        selectors = [
            (reference, selected)
            for rule in rules
            for reference in ast.references_of(rule)
            for selected in reference.where
        ]
        conditions += [test for _, selected in selectors for test in selected.tests]
        for reference, selected in selectors:
            owner = reference.path[selected.step]
            grouped = _grouped(_documents(doc, owner, cited), owner)
            if grouped is None:
                continue
            members = {line.name for line in grouped.avps}
            for test in selected.tests:
                if not {test.avp, "AVP"} & members:
                    found(
                        "constraint-not-member",
                        block,
                        f"a selector on {owner} tests {test.avp}, which its body"
                        " does not hold",
                    )
        references = [
            reference
            for rule in rules
            for reference in ast.references_of(rule)
            if reference.root is not ast.Root.HEADER
        ]
        for rule in rules:
            for problem in _header_problems(rule):
                found("constraint-type-mismatch", block, problem)
        listed = [
            name
            for rule in block.rules
            if isinstance(rule, ast.MembersRule)
            for name in rule.members
        ]
        # A member a members rule names may be the grouped AVP's as another
        # document prints it (IMEI in TS 29.272's Terminal-Information, which
        # TS 29.273 re-uses): held, or the body read holds it.
        owner = (
            _grouped(_documents(doc, block.avp, cited), block.avp)
            if listed and block.avp in held
            else None
        )
        owned = set() if owner is None else {rule.name for rule in owner.avps}
        # Alone, a file cannot say what a grouped AVP it re-uses holds.
        unread = owner is None and cited is None and block.avp in _reused(doc)
        names = dict.fromkeys(
            [
                block.avp,
                *(block.within_path or ([block.within] if block.within else [])),
            ]
            + [reference.path[0] for reference in references]
            + [name for name in listed if name not in owned and not unread]
        )
        if lenient:
            names = {block.avp: None}
        body, unknown = (None, None) if lenient else _body(doc, scoped, cited)
        # A path within the command: each grouped AVP a member of the body
        # before it, by name or through `* [ AVP ]`; the rules are on the
        # last one's members, its body the scope.
        where = block.command or block.within
        # Whether a step's body is printed by no document read, so that what
        # follows it is not read, nor known to be absent.
        unread = False
        for step, name in enumerate(block.within_path):
            if body is None:
                unread = True
                break
            if not {name, "AVP"} & {rule.name for rule in body}:
                found(
                    "constraint-not-member",
                    block,
                    f"Within: the body of {where} does not hold {name}, step"
                    f" {step + 1} of the path",
                )
                body = None
                break
            grouped = _grouped(_documents(doc, name, cited), name)
            typed = fact(name).data_type
            if grouped is None and typed not in (None, ast.DataType.GROUPED):
                # A member the documents read type otherwise: no grouped
                # AVP, which no path passes through.
                found(
                    "constraint-not-member",
                    block,
                    f"Within: {name}, step {step + 1} of the path, is of type"
                    f" {typed}, not Grouped",
                )
                body = None
                break
            body = None if grouped is None else grouped.avps
            unread = unread or grouped is None
            where = name
        # A top-level AVP `@message/` names, which a base document may
        # define (RFC 6733's Origin-Host beside RFC 8583's Load).
        topmost = {
            reference.path[0]
            for reference in references
            if reference.root is ast.Root.MESSAGE
        }
        for name in names:
            # The AVP a command's `* [ AVP ]` admits may be one only a base
            # document defines: RFC 6733's Authorization-Lifetime in TS
            # 29.273's SWx commands.
            admitted = (
                name == block.avp
                and body is not None
                and any(rule.name == "AVP" for rule in body)
                and (cited is None or _based(doc, name, cited))
            )
            # A sibling within a grouped AVP is a member of its body, as the
            # document defining it prints it: RFC 6733's Vendor-Id within TS
            # 29.229's Supported-Features, which TS 29.273 re-uses.
            member = (
                block.within is not None
                and name != block.avp
                and (
                    any(rule.name == name for rule in body)
                    if body is not None
                    else cited is None and block.within in _reused(doc)
                )
            )
            # A step of a path within the command, a member of the body
            # before it, and the AVP a member of the last's, whichever
            # document defines them: RFC 5777's Filter-Rule within TS
            # 29.273's QoS-Resources.
            pathed = (
                bool(block.within_path)
                and (name in block.within_path or name == block.avp)
                and (
                    unread
                    or (
                        body is not None
                        and (
                            name in block.within_path
                            or bool({name, "AVP"} & {rule.name for rule in body})
                        )
                    )
                )
            )
            based = name in topmost and (cited is None or _based(doc, name, cited))
            if (
                name not in held
                and not admitted
                and not member
                and not pathed
                and not based
            ):
                found("constraint-avp-unknown", block, f"the file holds no AVP {name}")
        if unknown is not None:
            found("constraint-command-unknown", block, unknown)
        request: tuple[ast.AvpRule, ...] | None = None
        if any(each.root is ast.Root.REQUEST for each in references):
            if _is_request(doc, scoped):
                found(
                    "constraint-request-unknown",
                    block,
                    f"reads the request, but {block.command} is a request",
                )
            elif unknown is None:
                request, problem = (
                    (None, None) if lenient else _request_body(doc, scoped)
                )
                if problem is not None:
                    found("constraint-request-unknown", block, problem)
        if body is not None and block.avp in held:
            members = {rule.name for rule in body}
            # The `* [ AVP ]` wildcard admits any AVP as a member.
            if block.avp not in members and "AVP" not in members:
                where = (
                    block.within if block.within_path else block.command or block.within
                )
                found(
                    "constraint-not-member",
                    block,
                    f"the body of {where} does not hold {block.avp}",
                )
        for reference in dict.fromkeys(references):
            first = reference.path[0]
            if first not in held:
                continue
            if reference.root is ast.Root.REQUEST:
                # One its `* [ AVP ]` admits is read as one it lists, as a
                # sibling is.
                if request is not None and not {first, "AVP"} & {
                    r.name for r in request
                }:
                    found(
                        "constraint-not-member",
                        block,
                        f"a rule reads {formatter.reference(reference)}, which"
                        " the body of the request does not hold",
                    )
            elif reference.root is ast.Root.MESSAGE:
                tops = _tops(doc, block, cited)
                if tops and not any(
                    {first, "AVP"} & {r.name for r in top} for top in tops
                ):
                    # Another document's print may hold it at its top level.
                    findings.append(
                        Finding(
                            Severity.NOTE,
                            "constraint-not-member",
                            f"{_scope(block)}: a rule reads"
                            f" {formatter.reference(reference)}, which no"
                            " command the file prints holding"
                            f" {block.within or block.avp} holds at its top level",
                            block.source.section,
                            paths=(index.path(block),),
                        )
                    )
            elif body is not None and not {first, "AVP"} & {r.name for r in body}:
                found(
                    "constraint-not-member",
                    block,
                    f"a rule reads {first}, which the body of"
                    f" {block.command or block.within} does not hold",
                )
            elif (
                body is None
                and block.command is None
                and block.within is None
                and block.messages is None
                and first != block.avp
            ):
                # A bare name too: with no scope there is no sibling to read.
                found(
                    "constraint-not-member",
                    block,
                    f"a rule reads {formatter.reference(reference)}: with no"
                    f" scope, a path starts at {block.avp}",
                )
            # On through the grouped AVPs the path names, as the documents
            # read print their bodies.
            for parent, name in itertools.pairwise(reference.path):
                grouped = _grouped(_documents(doc, parent, cited), parent)
                if grouped is None:
                    break
                if not {name, "AVP"} & {rule.name for rule in grouped.avps}:
                    found(
                        "constraint-not-member",
                        block,
                        f"a rule reads {formatter.reference(reference)}, but the"
                        f" body of {parent} does not hold {name}",
                    )
                    break
        if listed and block.avp in held:
            grouped = owner
            members = owned
            for name in dict.fromkeys(listed):
                if grouped is not None and name not in members:
                    found(
                        "constraint-not-member",
                        block,
                        f"a members rule names {name}, which the body of"
                        f" {block.avp} does not hold",
                    )
        own = fact(block.avp) if block.avp in held else _Facts()
        data_type = own.data_type
        for rule in block.rules:
            if data_type is not None:
                for problem in _type_problems(rule, data_type):
                    found("constraint-type-mismatch", block, problem)
            if (
                isinstance(rule, ast.DefaultRule)
                and isinstance(rule.value, str)
                and own.values is not None
                and rule.value not in own.values
            ):
                found(
                    "constraint-value-unknown",
                    block,
                    f"{block.avp} names no value {rule.value!r}",
                )
            if isinstance(rule, ast.ValuesRule):
                for each in rule.values:
                    if type(each) is int and any(
                        first <= each <= last for first, last in own.withheld
                    ):
                        found(
                            "constraint-contradiction",
                            block,
                            f"values names {each}, which {block.avp} reserves or voids",
                        )
                    elif (
                        isinstance(each, str)
                        and own.values is not None
                        and each not in own.values
                    ):
                        found(
                            "constraint-value-unknown",
                            block,
                            f"{block.avp} names no value {each!r}",
                        )
            if isinstance(rule, ast.FlagRule):
                if rule.deep and data_type not in (None, ast.DataType.GROUPED):
                    found(
                        "constraint-type-mismatch",
                        block,
                        f"flag {rule.flag} deep needs a grouped AVP, not {data_type}",
                    )
                for name, rules in _flagged(doc, block.avp, rule.deep, cited, fact):
                    problem, duplicate = _flag_against(rule, name, rules)
                    if problem is not None:
                        found("constraint-contradiction", block, problem)
                    if duplicate is not None:
                        findings.append(
                            Finding(
                                Severity.NOTE,
                                "constraint-duplicate",
                                f"{_scope(block)}: {duplicate}",
                                block.source.section,
                                paths=(index.path(block),),
                            )
                        )
            if isinstance(rule, ast.MembersTotalRule) and block.avp in held:
                grouped = _grouped(_documents(doc, block.avp, cited), block.avp)
                if grouped is not None:
                    for problem in _total_against(rule, block.avp, grouped):
                        found("constraint-contradiction", block, problem)
            if isinstance(rule, ast.ExcludeRule) and own.values is not None:
                for each in rule.values:
                    if isinstance(each, str) and each not in own.values:
                        found(
                            "constraint-value-unknown",
                            block,
                            f"{block.avp} names no value {each!r}",
                        )
            if isinstance(rule, ast.BitsRule) and own.bits is not None:
                numbered = set(own.bits.values())
                for each in rule.bits:
                    if each not in numbered:
                        found(
                            "constraint-value-unknown",
                            block,
                            f"{block.avp}'s bit table names no bit {each}",
                        )
        # A result code's name the documents read leave unjudged: one no
        # table of the corpus gives its AVP stands for no number.
        for avp, name in _value_names(block, block.rules, conditions) if codes else ():
            listed = codes.get(avp) if codes else None
            if (
                listed is not None
                and name not in listed
                and (fact(avp) if avp in held else _Facts()).values is None
            ):
                found(
                    "constraint-value-unknown",
                    block,
                    f"{avp} names no value {name!r}: no table of the corpus gives it",
                )
        for condition in conditions:
            # A count is a number of AVPs, not their values.
            if condition.avp not in held or condition.count:
                continue
            known = fact(condition.avp)
            literals = [
                each
                for each in (condition.value, *condition.values)
                if isinstance(each, ast.OctetLiteral)
            ]
            if literals:
                if (
                    known.data_type is not None
                    and known.data_type not in checks.OCTET_TYPES
                ):
                    found(
                        "constraint-type-mismatch",
                        block,
                        f"a condition tests the octets of {condition.avp}, of"
                        f" type {known.data_type}",
                    )
                continue
            if condition.values:
                # Each listed value, as `=` would test it.
                if known.data_type is not None and known.data_type not in _INTEGERS:
                    found(
                        "constraint-type-mismatch",
                        block,
                        f"a condition tests the values of {condition.avp}, of"
                        f" type {known.data_type}",
                    )
                else:
                    if known.values is not None:
                        for listed in condition.values:
                            if isinstance(listed, str) and listed not in known.values:
                                found(
                                    "constraint-value-unknown",
                                    block,
                                    f"{condition.avp} names no value {listed!r}",
                                )
                    # A number the type cannot hold, which no value meets.
                    for problem in _beyond(condition.values, known.data_type):
                        found("constraint-type-mismatch", block, problem)
            if condition.value is not None and not isinstance(
                condition.value, ast.Reference
            ):
                if known.data_type is not None and known.data_type not in _INTEGERS:
                    found(
                        "constraint-type-mismatch",
                        block,
                        f"a condition tests a value of {condition.avp}, of type"
                        f" {known.data_type}",
                    )
                elif (
                    isinstance(condition.value, str)
                    and known.values is not None
                    and condition.value not in known.values
                ):
                    found(
                        "constraint-value-unknown",
                        block,
                        f"{condition.avp} names no value {condition.value!r}",
                    )
                elif isinstance(condition.value, int):
                    for problem in _beyond((condition.value,), known.data_type):
                        found("constraint-type-mismatch", block, problem)
            if condition.bit is not None:
                width = None if known.data_type is None else _BITS.get(known.data_type)
                if known.data_type is not None and width is None:
                    found(
                        "constraint-type-mismatch",
                        block,
                        f"a condition tests a bit of {condition.avp}, of type"
                        f" {known.data_type}",
                    )
                elif isinstance(condition.bit, int):
                    if width is not None and condition.bit >= width:
                        found(
                            "constraint-type-mismatch",
                            block,
                            f"{condition.avp} has no bit {condition.bit}",
                        )
                elif (
                    known.bits is not None
                    and condition.bit not in known.bits
                    and not _features_read(spec, block, home, scoped, condition.avp)
                ):
                    found(
                        "constraint-value-unknown",
                        block,
                        f"{condition.avp} names no bit {condition.bit!r}",
                    )
        # A feature's name, read in the feature lists of the block's
        # application and the Feature-List-ID beside it: its own document's,
        # else, for a block on another document's command, that document's,
        # as the rule set reads it (`dictionary.feature_bit`). Where neither
        # prints one and the AVP's bits are named nowhere read, nothing reads
        # the name: refused, but where what the AVP is was not read (a
        # re-used AVP, the file linted alone) or the block is linted alone
        # and its command's document is not read.
        # Every kind taking conditions, a predicate's or one after `if`
        # (REVIEW-K: a `flag` rule's too), of the block (`rules` names a flag
        # rule's AVPs' flag rules above).
        for rule in block.rules:
            if isinstance(
                rule,
                ast.DefaultRule
                | ast.UniqueRule
                | ast.AbsentRule
                | ast.PresentRule
                | ast.TextOnly,
            ):
                continue
            for conjunction in rule.conditions:
                for condition in conjunction:
                    if (
                        not isinstance(condition.bit, str)
                        or condition.avp not in held
                        or condition.root is ast.Root.HEADER
                    ):
                        continue
                    known = fact(condition.avp)
                    if known.bits is not None and condition.bit in known.bits:
                        continue
                    lists = _features_read(spec, block, home, scoped, condition.avp)
                    if not lists:
                        if (
                            known.bits is None
                            and known.data_type is not None
                            and not lenient
                        ):
                            found(
                                "constraint-value-unknown",
                                block,
                                f"{condition.avp} names no feature"
                                f" {condition.bit!r}: no document the block is"
                                " read in prints a feature list of it; name the"
                                " bit by number",
                            )
                        continue
                    where = (
                        "the feature lists of the block's application"
                        if block.application_id is not None or block.command
                        else "the document's feature lists"
                    )
                    numbers = checks.feature_bits(
                        condition.bit,
                        lists,
                        checks.feature_list_id(conjunction, condition),
                    )
                    if not numbers:
                        found(
                            "constraint-value-unknown",
                            block,
                            f"{condition.avp} names no feature {condition.bit!r}"
                            f" in {where}",
                        )
                    elif len(numbers) > 1:
                        found(
                            "constraint-value-unknown",
                            block,
                            f"{condition.avp}'s feature {condition.bit!r} is bit"
                            f" {' or '.join(map(str, numbers))} in {where}:"
                            " say which list"
                            " with `; Application-ID:` or a Feature-List-ID"
                            " condition beside it, or name the bit by number",
                        )
        if body is not None and any(isinstance(rule, ast.AbsentRule) for rule in rules):
            required = [
                rule
                for rule in body
                if rule.name == block.avp and rule.presence is not ast.Presence.OPTIONAL
            ]
            if required:
                found(
                    "constraint-contradiction",
                    block,
                    f"absent, but the body of {block.command or block.within}"
                    f" requires {block.avp}",
                )
        if any(isinstance(rule, ast.PresentRule) for rule in rules) and any(
            isinstance(rule, ast.AbsentRule) for rule in rules
        ):
            found("constraint-contradiction", block, "present, and absent")
        printed = [rule for rule in body or () if rule.name == block.avp]
        for rule in rules:
            if not isinstance(rule, ast.OccursRule) or rule.conditions or not printed:
                continue
            # What the body's occurrences allow, an optional member's none.
            lowest = min(
                0 if each.presence is ast.Presence.OPTIONAL else each.min_occurs
                for each in printed
            )
            highest = (
                None
                if any(each.max_occurs is None for each in printed)
                else sum(each.max_occurs or 0 for each in printed)
            )
            if (highest is not None and rule.low > highest) or (
                rule.high is not None and rule.high < lowest
            ):
                found(
                    "constraint-contradiction",
                    block,
                    f"{formatter.constraint_rule(rule)}, but the body of"
                    f" {block.command or block.within} holds"
                    f" {lowest}..{'*' if highest is None else highest}",
                )
        # Two AVPs a rule compares hold values of one type; integers of two
        # integer types compare as integers.
        pairs = [
            (block.avp, rule.reference.avp)
            for rule in rules
            if isinstance(rule, ast.EqualsRule)
            and rule.reference.root is not ast.Root.HEADER
            and not rule.reference.count
            and not (
                block.avp in held
                and rule.reference.avp in held
                and checks.relation_type(
                    "equals",
                    fact(block.avp).data_type,
                    fact(rule.reference.avp).data_type,
                )
                == "int"
            )
        ] + [
            (condition.avp, condition.value.avp)
            for condition in conditions
            if isinstance(condition.value, ast.Reference)
        ]
        for rule in rules:
            if not isinstance(rule, ast.EqualsRule | ast.RelationRule):
                continue
            for problem in _relation_problems(rule, block.avp, held, fact):
                found("constraint-type-mismatch", block, problem)
        for one, other in pairs:
            if one not in held or other not in held:
                continue
            first, second = fact(one).data_type, fact(other).data_type
            if first is not None and second is not None and first != second:
                found(
                    "constraint-type-mismatch",
                    block,
                    f"a rule compares {one}, of type {first}, with {other}, of"
                    f" type {second}",
                )
    # Rules on one AVP in one place: its blocks there, with those holding
    # wherever the document reads it.
    places: dict[tuple[Any, ...], list] = {}
    for block in blocks:
        places.setdefault(
            (
                block.avp,
                block.command,
                block.application_id,
                block.command_section,
                block.within,
                block.messages,
                block.within_path,
            ),
            [],
        ).append(block)
    for (avp, command, application, _, within, _messages, path), here in places.items():
        rules = [rule for block in here for rule in block.rules]
        if command is not None or within is not None:
            rules += [
                rule
                for block in places.get((avp, None, None, None, None, None, ()), ())
                for rule in block.rules
            ]
        if path:
            # A rule on a path adds to those holding there: the grouped
            # AVP's own on the member, which one restating adds nothing to.
            theirs = [
                rule
                for key, blocks_there in places.items()
                if key[0] == avp and key[1] is None and key[4] == within
                for block in blocks_there
                for rule in block.rules
            ]
            mine = [rule for block in here for rule in block.rules]
            for rule in mine:
                if rule in theirs or rule in [
                    r
                    for b in places.get((avp, None, None, None, None, None, ()), ())
                    for r in b.rules
                ]:
                    findings.append(
                        Finding(
                            Severity.NOTE,
                            "constraint-duplicate",
                            f"{_scope(here[0])}: {formatter.constraint_rule(rule)}"
                            f" already holds on {avp} there",
                            here[0].source.section,
                            paths=(index.path(here[0]),),
                        )
                    )
            rules += theirs
        if within is not None and application is not None and not path:
            # Those holding in every application's commands hold in this one's.
            rules += [
                rule
                for block in places.get((avp, None, None, None, within, None, ()), ())
                for rule in block.rules
            ]
        unique = [
            block
            for block in here
            if any(isinstance(rule, ast.UniqueRule) for rule in block.rules)
        ]
        # The scope's grouped AVPs are held apart on the member once, by the
        # one of two blocks it is.
        for block in unique[1:] or (
            unique
            if application is not None
            and not path
            and any(
                isinstance(rule, ast.UniqueRule)
                for other in places.get((avp, None, None, None, within, None, ()), ())
                for rule in other.rules
            )
            else ()
        ):
            found(
                "constraint-unique-twice",
                block,
                f"another block holds {avp} unique there already",
            )
        owner = {id(rule): block for block in here for rule in block.rules}

        def exclusive(
            one: ast.EncodingRule,
            other: ast.EncodingRule,
            owner: dict[int, ast.InterpretedConstraints] = owner,
        ) -> bool:
            block = owner.get(id(one))
            return (
                block is not None
                and owner.get(id(other)) is block
                and _exclusive(spec, block, cited, one, other)
            )

        for problem in dict.fromkeys(_contradictions(rules, exclusive)):
            found("constraint-contradiction", here[0], problem)
    # A block on another document's command holds there beside that
    # document's own on the AVP in the command, and those holding wherever it
    # reads the AVP: the two are one specification in two parts, so their
    # rules must all hold, and a block saying exactly what one of its own
    # says adds nothing.
    for block, scoped, home in homes:
        theirs = [
            section
            for section in home.sections
            if isinstance(section, ast.InterpretedConstraints)
            and section.avp == block.avp
            and section.within is None
            and section.messages is None
            and (
                section.command is None
                or (
                    section.command == scoped.command
                    and section.application_id in (None, block.application_id)
                    and section.command_section in (None, block.command_section)
                )
            )
        ]
        mine = list(block.rules)
        said = sorted(map(formatter.constraint_rule, mine))
        for other in theirs:
            if other.command is not None and said == sorted(
                formatter.constraint_rule(rule) for rule in other.rules
            ):
                findings.append(
                    Finding(
                        Severity.NOTE,
                        "constraint-duplicate",
                        f"{_scope(block)}: {home.specification} clause"
                        f" {other.source.section} holds the same rules on"
                        f" {block.avp} in {other.command}",
                        block.source.section,
                        paths=(index.path(block),),
                    )
                )
        rules = mine + [rule for other in theirs for rule in other.rules]
        for problem in dict.fromkeys(_contradictions(rules)):
            found("constraint-contradiction", block, problem)
    return findings


# The numbers each header field holds: a 32-bit application id and a 24-bit
# command code (RFC 6733 section 3).
_HEADER_BOUNDS = {"Application-ID": 2**32 - 1, "Command-Code": 2**24 - 1}


def _header_problems(rule: ast.ConstraintRule) -> Iterable[str]:
    """A header number's test naming a number the field cannot hold."""
    for condition in ast.conditions_of(rule):
        if condition.root is not ast.Root.HEADER:
            continue
        highest = _HEADER_BOUNDS.get(condition.path[0])
        if highest is None:
            continue
        numbers = [
            number
            for listed in (condition.value, *condition.values)
            if listed is not None
            for number in (
                (listed.low, listed.high)
                if isinstance(listed, ast.ValueRange)
                else (listed,)
            )
            if isinstance(number, int)
        ]
        for number in numbers:
            if not 0 <= number <= highest:
                yield (
                    f"{number} is beyond what @header/{condition.path[0]} holds,"
                    f" 0 to {highest}"
                )


def _tops(
    spec: ast.Specification, block: ast.InterpretedConstraints, cited: _Cited | None
) -> list[tuple[ast.AvpRule, ...]]:
    """The top-level bodies of the commands `spec` prints that reach the
    grouped AVP a block is within, or with no scope its AVP, at any depth
    through the grouped AVPs the documents read define: what a `@message/`
    path may name. None reached, none: another document's command may."""
    target = block.within or block.avp
    reached: dict[str, bool] = {}

    def reaches(rules: Iterable[ast.AvpRule], depth: int) -> bool:
        for rule in rules:
            if rule.name == target:
                return True
            if depth >= 8:
                continue
            if rule.name not in reached:
                reached[rule.name] = False
                grouped = _grouped(_documents(spec, rule.name, cited), rule.name)
                reached[rule.name] = grouped is not None and reaches(
                    grouped.avps, depth + 1
                )
            if reached[rule.name]:
                return True
        return False

    return [
        section.avps
        for section in spec.sections
        if isinstance(section, ast.Message) and reaches(section.avps, 0)
    ]


def _element_text(rule: ast.EncodingRule) -> str:
    """The element as the rule writes it: `TS29.002 17.7.8 "E-UTRAN-CGI"`."""
    parts = [str(rule.document)]
    if rule.clause is not None:
        parts.append(rule.clause)
    if rule.element is not None:
        parts.append(f'"{rule.element}"')
    return " ".join(parts)


def _scope(block: ast.InterpretedConstraints) -> str:
    where = block.command or block.within
    if block.within_path:
        where = f"{block.command} > {'/'.join(block.within_path)}"
    if block.messages is not None:
        where = f"every {block.messages.value[:-1]}"
    return f"{block.avp} in {where}" if where else block.avp
