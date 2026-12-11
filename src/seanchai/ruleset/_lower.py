"""Operators: each interpreted rule lowered to the one check the core
evaluates (APPLICABILITY-2 3.3), its paths to the identities they step
through and the types they read, its literals typed (`IKey`, octets) and its
words for the findings, once, at compile time.

The check is plain data the serializer (`seanchai.wireshark._lua`) writes as
it is: each class's `LUA` tag and fields' `lua` names are the table the core
reads (`core.lua`). A rule the core cannot check is not lowered: the
reason is the rule set's `Omitted` (`no-number`: a value or bit name stands
for no number, or a relation compares nothing; `element-unchecked`: the
element registry checks nothing of it; `unsupported-codec`: a codec the core
does not read; `unresolved-name`: a member a `members` rule names is no
member of its AVP)."""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol

from .. import constraints, dictionary, elements, model
from ..dad import ast, formatter
from ..errors import SeanchaiError
from ._ir import OmittedReason


def lua(key: str, default: Any = dataclasses.MISSING) -> Any:
    """A field written under `key` in the core's table."""
    if default is dataclasses.MISSING:
        return field(metadata={"lua": key})
    return field(default=default, metadata={"lua": key})


class IKey(int):
    """An integer the core compares as its 9-octet key (core.lua's
    `ikey_less`), never as a Lua number."""

    __slots__ = ()


@dataclass(frozen=True, order=True)
class Wire:
    """An AVP's identity as the core keys it: `"vendor:code"`."""

    vendor: int
    code: int

    def __str__(self) -> str:
        return f"{self.vendor}:{self.code}"


def wire(identity: tuple[int, int]) -> Wire:
    return Wire(identity[0], identity[1])


# --- literals -------------------------------------------------------------


@dataclass(frozen=True)
class Octets:
    """An octet literal: the octets, whether a prefix, and its words."""

    data: bytes = lua("o")
    text: str = lua("t")
    prefix: bool = lua("s", False)


@dataclass(frozen=True)
class KeyRange:
    low: IKey = lua("lo")
    high: IKey | None = lua("hi", None)


@dataclass(frozen=True)
class Items:
    """What a list of a rule or condition holds: integers' keys and ranges
    of them, or octet literals."""

    keys: tuple[IKey, ...] = lua("v", ())
    ranges: tuple[KeyRange, ...] = lua("rs", ())
    octets: tuple[Octets, ...] = lua("x", ())


@dataclass(frozen=True)
class IpFilter:
    """An `ip-filter`'s restrictions, as core.lua's `ip_filter_problem`
    reads its `f`."""

    direction: str | None = lua("d", None)
    source_keywords: str | None = lua("sk", None)
    source_ports: str | None = lua("sp", None)
    destination_keywords: str | None = lua("dk", None)
    destination_ports: str | None = lua("dp", None)


# --- paths and conditions -------------------------------------------------


@dataclass(frozen=True)
class Step:
    """One name of a path: the identity, the type read there (Grouped for
    every step a path goes on from), and the selector on its instances."""

    id: Wire = lua("i")
    expect: str = lua("e")
    where: Cond | None = lua("w", None)


@dataclass(frozen=True)
class Path:
    """Where a path starts: `self` (the instance the rule is on, its first
    step), `scope` (the holder's run), `message`, `request`, or `kids` (the
    members of the instance a selector tests); then its steps."""

    root: str = lua("r")
    steps: tuple[Step, ...] = lua("s")


@dataclass(frozen=True)
class Test:
    """A condition on a path: `present`; `eq` and `in` (a value among
    `items`); `bit`; `same` (a value equal to one `other` names); `count`
    (how many instances, among `items`)."""

    LUA: ClassVar[str] = "test"
    path: Path = lua("p")
    op: str = lua("o")
    items: Items | None = lua("v", None)
    bit: int | None = lua("b", None)
    other: Path | None = lua("q", None)


@dataclass(frozen=True)
class Header:
    """A condition on a header field: a flag (`R`, `P`, `E`, `T`), or a
    number (`app`, `code`) among `items`."""

    LUA: ClassVar[str] = "hdr"
    field: str = lua("f")
    items: Items | None = lua("v", None)


@dataclass(frozen=True)
class Not:
    LUA: ClassVar[str] = "not"
    cond: Cond = lua("c")


@dataclass(frozen=True)
class All:
    LUA: ClassVar[str] = "and"
    conds: tuple[Cond, ...] = lua("cs")


@dataclass(frozen=True)
class AnyOf:
    LUA: ClassVar[str] = "or"
    conds: tuple[Cond, ...] = lua("cs")


type Cond = Test | Header | Not | All | AnyOf


# --- checks ---------------------------------------------------------------


@dataclass(frozen=True)
class Value:
    """A value rule on each instance of the subject (`length`, `range`,
    `exclude`, `values`, `bits`, `encoding`, `element`), read as `type`,
    under `guard`."""

    LUA: ClassVar[str] = "value"
    kind: str = lua("k")
    type: str = lua("ty")
    guard: Cond | None = lua("g", None)
    said: str | None = lua("gt", None)
    unit: str | None = lua("u", None)
    low: int | None = lua("lo", None)
    high: int | None = lua("hi", None)
    items: Items | None = lua("v", None)
    listed: str | None = lua("lt", None)
    relation: str | None = lua("r", None)
    bits: tuple[int, ...] = lua("b", ())
    codec: str | None = lua("codec", None)
    filter: IpFilter | None = lua("f", None)
    element: int | None = lua("e", None)


@dataclass(frozen=True)
class Count:
    """`present`, `absent`, `occurs lo..hi`: the subject's instances in the
    holder's run."""

    LUA: ClassVar[str] = "count"
    kind: str = lua("k")
    low: int | None = lua("lo", None)
    high: int | None = lua("hi", None)
    guard: Cond | None = lua("g", None)
    said: str | None = lua("gt", None)


@dataclass(frozen=True)
class Implies:
    """`present-if`, `absent-if`, `requires`, `excludes`: presence tied to
    `cond`. `binds`: the condition reads the instance it is on, so each
    instance is its own."""

    LUA: ClassVar[str] = "implies"
    kind: str = lua("k")
    cond: Cond = lua("c")
    said: str = lua("ct")
    binds: bool = lua("bd", False)


@dataclass(frozen=True)
class Members:
    """`members at-least-one/at-most-one/exactly-one/only N...` over each
    instance's immediate members."""

    LUA: ClassVar[str] = "members"
    relation: str = lua("r")
    members: tuple[Wire, ...] = lua("m")
    short: str = lua("ms")
    full: str = lua("ma")
    guard: Cond | None = lua("g", None)
    said: str | None = lua("gt", None)


@dataclass(frozen=True)
class Total:
    """`members total lo..hi`: every immediate member of each instance."""

    LUA: ClassVar[str] = "total"
    low: int | None = lua("lo", None)
    high: int | None = lua("hi", None)
    guard: Cond | None = lua("g", None)
    said: str | None = lua("gt", None)


@dataclass(frozen=True)
class Unique:
    """`unique`: the member `member`'s values, read as `type`, differ
    across the holder's instances of one parent run."""

    LUA: ClassVar[str] = "unique"
    member: Wire = lua("i")
    type: str = lua("ty")


@dataclass(frozen=True)
class Relation:
    """`equals`, `differs`, `at-most`, `at-least`, `below`: the instance's
    value against every value `target` names, a header number (`header`)
    or a count (`target` with `count`), compared as `mode` (None: octet for
    octet; `int`, `time`, `addr`)."""

    LUA: ClassVar[str] = "relation"
    word: str = lua("k")
    said: str = lua("tt")
    type: str = lua("ty")
    target: Path | None = lua("p", None)
    header: str | None = lua("h", None)
    count: bool = lua("n", False)
    mode: str | None = lua("mo", None)
    guard: Cond | None = lua("g", None)
    guard_said: str | None = lua("gt", None)


@dataclass(frozen=True)
class Flag:
    """`flag M set/clear [deep]` on each instance."""

    LUA: ClassVar[str] = "flag"
    set: bool = lua("set")
    deep: bool = lua("deep", False)
    guard: Cond | None = lua("g", None)
    said: str | None = lua("gt", None)


type Check = Value | Count | Implies | Members | Total | Unique | Relation | Flag

# The codecs core.lua's `codec_problem` reads; `element` is the registry's.
CODECS = frozenset(
    {
        "e164-tbcd",
        "plmn-id",
        "plmn-id-prefix",
        "digits",
        "labels",
        "apn",
        "apn-ni",
        "plmn-domain",
        "epc-plmn-domain",
        "ip-address",
        "ip-address-ipv6-prefix",
        "ip-address-ipv6-interface-id",
        "imsi-root-nai",
        "time-zone",
        "mac-address",
        "mac-address-any-case",
        "ip-filter",
        "base64",
        "session-id",
    }
)

_HEADER = {
    "R": "R",
    "P": "P",
    "E": "E",
    "T": "T",
    "Application-ID": "app",
    "Command-Code": "code",
}

_ROOTS = {
    None: "scope",
    ast.Root.REQUEST: "request",
    ast.Root.MESSAGE: "message",
}


class Values(Protocol):
    """The numbers names stand for (`seanchai.wireshark._rules._Names`):
    an Enumerated's values, result codes, bits, an element's number."""

    document: tuple[str, str | None]

    def value(self, avp: str | None, name: str, value: int | str) -> int | None: ...

    def bit(self, avp: str | None, which: int | str) -> int | None: ...

    def element(self, entry: elements.Element) -> int: ...


class Unlowered(SeanchaiError):
    """A rule the core cannot check, with the rule set's reason."""

    def __init__(self, reason: OmittedReason) -> None:
        super().__init__(reason)
        self.reason: OmittedReason = reason


def conditions_text(alternatives: Sequence[Sequence[ast.Condition]]) -> str:
    """The alternatives in words, as core.lua's `conditions_text` writes
    them: a bit of the AVP the one before names by its name alone."""
    parts, prefix = [], None
    for conjunction in alternatives:
        text = " and ".join(formatter.condition(each) for each in conjunction)
        own = None
        if len(conjunction) == 1 and ' bit "' in text:
            own = text[: text.index(' bit "') + len(" bit ")]
        if own is not None and own == prefix:
            text = text[len(own) :]
        prefix = own
        parts.append(text)
    return " or ".join(parts)


def _members_text(names: Sequence[str]) -> tuple[str, str]:
    """Up to three names, else the first two and how many more; and all."""
    every = ", ".join(names)
    if len(names) <= 3:
        return every, every
    return f"{names[0]}, {names[1]} and {len(names) - 2} more", every


# Finds the AVP a name of a path's first step is (by the root it starts at),
# or a member name of a grouped AVP is; None where none.
type First = Callable[[ast.Root | None, str], model.Avp | None]
type Member = Callable[[model.Avp, str], model.Avp | None]


class Lowering:
    """Lowers the rules of one block in one binding context."""

    def __init__(
        self,
        resolved: model.Model,
        built: dictionary.Dictionary,
        values: Values,
    ) -> None:
        self.model = resolved
        self.built = built
        self.values = values

    def key(self, avp: model.Avp | None) -> str | None:
        return None if avp is None else dictionary.avp_id(self.model, avp)

    def lower(
        self,
        block: model.Constraint,
        rule: ast.ConstraintRule,
        subject: model.Avp,
        first: First,
        member: Member,
        *,
        scoped: bool,
        printed: tuple[str, str | None] | None = None,
    ) -> Check:
        """`rule` of `block`, on `subject`, its names read by `first` and
        `member`; `scoped` where its unrooted paths start at the scope's
        run (a `; Command:`, `; Within:` or `; Messages:` block), else at
        the AVP itself; `printed` the document and version of the print it
        is attached to, whose feature lists a feature's name is read in
        where the block's document prints none. Raises `Unlowered`."""
        self.values.document = (block.reference, block.version)
        context = _Context(self, block, subject, first, member, scoped, printed)
        return context.check(rule)


@dataclasses.dataclass
class _Context:
    lowering: Lowering
    block: model.Constraint
    subject: model.Avp
    first: First
    member: Member
    scoped: bool
    printed: tuple[str, str | None] | None = None

    # --- paths ----------------------------------------------------------

    def avps(self, reference: ast.Reference) -> list[model.Avp]:
        """The AVP each step of `reference` names."""
        root = None if reference.root is None else ast.Root(reference.root)
        found = self.first(root, reference.path[0])
        if found is None:
            raise Unlowered("unresolved-name")
        avps = [found]
        for name in reference.path[1:]:
            inner = self.member(avps[-1], name)
            if inner is None:
                raise Unlowered("unresolved-name")
            avps.append(inner)
        return avps

    def path(self, reference: ast.Reference) -> tuple[Path, list[model.Avp]]:
        avps = self.avps(reference)
        selected = {each.step: each.tests for each in reference.where}
        steps = []
        for index, avp in enumerate(avps):
            where = None
            if index in selected:
                where = self.selector(avp, selected[index])
            steps.append(Step(wire(avp.identity), avp.data_type.value, where))
        root = reference.root
        if root is None and not self.scoped:
            name = "self"
            if avps[0].identity != self.subject.identity:
                # A path from a member of the AVP: the AVP itself first.
                steps.insert(
                    0, Step(wire(self.subject.identity), self.subject.data_type.value)
                )
        else:
            name = _ROOTS[None if root is None else ast.Root(root)]
        return Path(name, tuple(steps)), avps

    def selector(self, avp: model.Avp, tests: Sequence[ast.Condition]) -> Cond:
        inner = _Context(
            self.lowering,
            self.block,
            avp,
            lambda root, name: self.member(avp, name),
            self.member,
            True,
            self.printed,
        )
        lowered = [inner.condition(test, (), kids=True) for test in tests]
        return lowered[0] if len(lowered) == 1 else All(tuple(lowered))

    # --- literals -------------------------------------------------------

    def items(self, listed: Sequence[ast.Item], avp: model.Avp, name: str) -> Items:
        """`listed` as `Items`, its names read as `avp`'s values (`name` as
        the rule spells the AVP, a result code's by it)."""
        values = self.lowering.values
        reading = self.lowering.key(avp)
        literals = tuple(
            Octets(each.octets, formatter.listed(each), each.starts)
            for each in listed
            if isinstance(each, ast.OctetLiteral)
        )
        if literals:
            return Items(octets=literals)
        keys = []
        for each in listed:
            if isinstance(each, int | str) and not isinstance(each, ast.ValueRange):
                number = values.value(reading, name, each)
                if number is None:
                    raise Unlowered("no-number")
                keys.append(IKey(number))
        ranges = tuple(
            KeyRange(IKey(each.low), None if each.high is None else IKey(each.high))
            for each in listed
            if isinstance(each, ast.ValueRange)
        )
        return Items(tuple(keys), ranges)

    # --- conditions -----------------------------------------------------

    def condition(
        self,
        condition: ast.Condition,
        conjunction: Sequence[ast.Condition],
        *,
        kids: bool = False,
    ) -> Cond:
        lowered = self._condition(condition, conjunction, kids=kids)
        return Not(lowered) if condition.negated else lowered

    def _numbers(self, condition: ast.Condition) -> Items:
        if condition.values:
            return Items(
                tuple(IKey(each) for each in condition.values if type(each) is int),
                tuple(
                    KeyRange(
                        IKey(each.low), None if each.high is None else IKey(each.high)
                    )
                    for each in condition.values
                    if isinstance(each, ast.ValueRange)
                ),
            )
        assert type(condition.value) is int
        return Items((IKey(condition.value),))

    def _condition(
        self,
        condition: ast.Condition,
        conjunction: Sequence[ast.Condition],
        *,
        kids: bool,
    ) -> Cond:
        if condition.root == ast.Root.HEADER:
            field_ = _HEADER[condition.path[0]]
            if field_ in ("app", "code"):
                return Header(field_, self._numbers(condition))
            return Header(field_)
        path, avps = self.path(condition)
        if kids:
            path = dataclasses.replace(path, root="kids")
        last = avps[-1]
        if condition.count:
            return Test(path, "count", self._numbers(condition))
        if isinstance(condition.value, ast.Reference):
            other, _ = self.path(condition.value)
            return Test(path, "same", other=other)
        if isinstance(condition.value, ast.OctetLiteral):
            return Test(path, "in", self.items((condition.value,), last, condition.avp))
        if condition.values:
            return Test(path, "in", self.items(condition.values, last, condition.avp))
        if condition.value is not None:
            return Test(path, "eq", self.items((condition.value,), last, condition.avp))
        if condition.bit is not None:
            number = self.lowering.values.bit(self.lowering.key(last), condition.bit)
            if number is None:
                number = dictionary.feature_bit(
                    self.lowering.built,
                    self.block,
                    conjunction,
                    condition,
                    self.printed,
                )
            if number is None:
                raise Unlowered("no-number")
            return Test(path, "bit", bit=number)
        return Test(path, "present")

    def alternatives(
        self, alternatives: Sequence[Sequence[ast.Condition]]
    ) -> tuple[Cond | None, str | None]:
        if not alternatives:
            return None, None
        ors = []
        for conjunction in alternatives:
            ands = [self.condition(each, conjunction) for each in conjunction]
            ors.append(ands[0] if len(ands) == 1 else All(tuple(ands)))
        lowered = ors[0] if len(ors) == 1 else AnyOf(tuple(ors))
        return lowered, conditions_text(alternatives)

    def binds(self, alternatives: Sequence[Sequence[ast.Condition]]) -> bool:
        """Whether a condition reads the instance the rule is on: a path
        from the AVP's name onwards, a selector on it, a test of its value,
        or its value as the one another is compared with (core.lua's
        `binds`)."""
        own = self.subject.identity
        for conjunction in alternatives:
            for each in conjunction:
                if each.root is None:
                    try:
                        avps = self.avps(each)
                    except Unlowered:
                        continue
                    if avps[0].identity == own and (
                        len(each.path) > 1
                        or each.where
                        or each.value is not None
                        or each.values
                        or each.bit is not None
                    ):
                        return True
                other = each.value
                if isinstance(other, ast.Reference) and other.root is None:
                    try:
                        avps = self.avps(other)
                    except Unlowered:
                        continue
                    if avps[0].identity == own:
                        return True
        return False

    # --- rules ----------------------------------------------------------

    def check(self, rule: ast.ConstraintRule) -> Check:
        kind = str(rule.kind)
        subject_type = self.subject.data_type.value
        if isinstance(rule, ast.LengthRule):
            guard, said = self.alternatives(rule.conditions)
            return Value(
                "length",
                subject_type,
                guard,
                said,
                unit=rule.unit.value,
                low=rule.low,
                high=rule.high,
            )
        if isinstance(rule, ast.RangeRule):
            guard, said = self.alternatives(rule.conditions)
            return Value(
                "range",
                subject_type,
                guard,
                said,
                low=None if rule.low is None else IKey(rule.low),
                high=None if rule.high is None else IKey(rule.high),
            )
        if isinstance(rule, ast.ExcludeRule):
            guard, said = self.alternatives(rule.conditions)
            return Value(
                "exclude",
                subject_type,
                guard,
                said,
                items=self.items(rule.values, self.subject, self.block.avp),
            )
        if isinstance(rule, ast.ValuesRule):
            guard, said = self.alternatives(rule.conditions)
            return Value(
                "values",
                subject_type,
                guard,
                said,
                items=self.items(rule.values, self.subject, self.block.avp),
                listed=", ".join(formatter.listed(each) for each in rule.values),
            )
        if isinstance(rule, ast.BitsRule):
            guard, said = self.alternatives(rule.conditions)
            return Value(
                "bits",
                subject_type,
                guard,
                said,
                relation=rule.relation.value,
                bits=tuple(rule.bits),
            )
        if isinstance(rule, ast.EncodingRule):
            guard, said = self.alternatives(rule.conditions)
            if rule.codec is ast.Codec.ELEMENT:
                assert rule.document is not None
                entry = elements.lookup(rule.document, rule.clause, rule.element)
                if entry is None or not entry.checks:
                    raise Unlowered("element-unchecked")
                return Value(
                    "element",
                    subject_type,
                    guard,
                    said,
                    element=self.lowering.values.element(entry),
                )
            if rule.codec.value not in CODECS:
                raise Unlowered("unsupported-codec")
            return Value(
                "encoding",
                subject_type,
                guard,
                said,
                codec=rule.codec.value,
                filter=_filter(rule.filter),
            )
        if isinstance(rule, ast.PresentRule | ast.AbsentRule):
            return Count(kind)
        if isinstance(rule, ast.OccursRule):
            guard, said = self.alternatives(rule.conditions)
            return Count("occurs", rule.low, rule.high, guard, said)
        if isinstance(rule, ast.PredicateRule):
            cond, said = self.alternatives(rule.conditions)
            assert cond is not None and said is not None
            return Implies(kind, cond, said, self.binds(rule.conditions))
        if isinstance(rule, ast.MembersRule):
            guard, said = self.alternatives(rule.conditions)
            identities = []
            for name in rule.members:
                found = self.member(self.subject, name)
                if found is None:
                    raise Unlowered("unresolved-name")
                identities.append(wire(found.identity))
            short, full = _members_text(rule.members)
            return Members(
                rule.relation.value, tuple(identities), short, full, guard, said
            )
        if isinstance(rule, ast.MembersTotalRule):
            guard, said = self.alternatives(rule.conditions)
            return Total(rule.low, rule.high, guard, said)
        if isinstance(rule, ast.UniqueRule):
            return Unique(wire(self.subject.identity), subject_type)
        if isinstance(rule, ast.EqualsRule | ast.RelationRule):
            return self.relation(rule)
        if isinstance(rule, ast.FlagRule):
            guard, said = self.alternatives(rule.conditions)
            return Flag(rule.set, rule.deep, guard, said)
        raise ValueError(f"no check for a {kind} rule")

    def relation(self, rule: ast.EqualsRule | ast.RelationRule) -> Relation:
        reference = rule.reference
        target: Path | None = None
        header = None
        if reference.root == ast.Root.HEADER:
            header = _HEADER[reference.path[0]]
            target_type: ast.DataType | str | None = constraints.NUMBER
        else:
            target, avps = self.path(reference)
            target_type = constraints.NUMBER if reference.count else avps[-1].data_type
        mode = constraints.relation_type(
            str(rule.kind), self.subject.data_type, target_type
        )
        if mode is None:
            raise Unlowered("no-number")
        guard, said = self.alternatives(rule.conditions)
        return Relation(
            str(rule.kind),
            formatter.reference(reference),
            self.subject.data_type.value,
            target,
            header,
            reference.count,
            None if mode == "oct" else mode,
            guard,
            said,
        )


def _filter(restrictions: ast.IpFilter | None) -> IpFilter | None:
    if restrictions is None:
        return None
    default = ast.IpFilterEnd()

    def keywords(end: ast.IpFilterEnd) -> str | None:
        if end.keywords == default.keywords:
            return None
        return " ".join(each.value for each in end.keywords)

    def ports(end: ast.IpFilterEnd) -> str | None:
        return None if end.ports is ast.IpFilterPorts.PORTS else end.ports.value

    return IpFilter(
        None if restrictions.direction is None else restrictions.direction.value,
        keywords(restrictions.source),
        ports(restrictions.source),
        keywords(restrictions.destination),
        ports(restrictions.destination),
    )
