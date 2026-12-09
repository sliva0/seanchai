"""The rule set the plugin judges by (APPLICABILITY-2): the compiled rule
set (`seanchai.ruleset`) as plain data beside the corpus's readings
(`_rules.rules_chunk`), which `core.lua` reads.

`Engine(books)` builds the model, the dictionary and the rule set once;
`text` writes the chunk `seanchai wireshark-plugin` puts in the plugin: the
prints, readings, bodies, rules with their checks, flag entries, error forms
and the candidates per header key, every index 1-based, every value written
by `_lua.assigned` (each table recurring among them written once), and
beside them what an AVP is (its name, the V bit's rule, values, where it is
written), the value tables, element entries and citations. The chunk is the
whole corpus's: there is one plugin build."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .. import corpus, dictionary, model, ruleset
from ..ruleset import _lower
from ..ruleset._ir import (
    FlagEntry,
    FlagFact,
    Preferred,
    Print,
    Requirement,
    RowRef,
    Rule,
    RuleSet,
    Undecided,
)
from ..ruleset._lower import Wire, lua, wire
from . import _lua
from ._rules import Places, _candidates, _Names, rules_chunk, versions


@dataclass(frozen=True)
class LSlot:
    name: str = lua("n")
    presence: str = lua("p")
    min: int = lua("lo")
    max: int = lua("hi")
    id: Wire | None = lua("i", None)
    reading: int | None = lua("r", None)
    hole: str | None = lua("u", None)


@dataclass(frozen=True)
class LWild:
    min: int = lua("lo")
    max: int = lua("hi")


@dataclass(frozen=True)
class LValues:
    values: frozenset[int] = lua("x")
    open: bool = lua("open", False)


@dataclass(frozen=True)
class LBody:
    slots: tuple[LSlot, ...] = lua("s")
    wild: LWild | None = lua("w", None)
    rules: tuple[int, ...] = lua("r", ())


@dataclass(frozen=True)
class LReading:
    key: str = lua("k")
    id: Wire = lua("i")
    name: str = lua("n")
    type: str = lua("ty")
    body: int | None = lua("b", None)
    rules: tuple[int, ...] = lua("r", ())


@dataclass(frozen=True)
class LFact:
    """One bit's fact: the cell required here, where it is written, why it
    is undecided; whether the cell is held by precedence alone
    (`Preferred`), and then where the document it is preferred to writes
    its own and, where that row takes the AVP from another document, where
    that one states the bit; for P whether a row permits it (or that is
    undecided) and whether RFC 6733 4.1's default applies."""

    cell: str | None = lua("c", None)
    at: int | None = lua("at", None)
    undecided: str | None = lua("u", None)
    permitted: bool = lua("pm", False)
    permitted_undecided: bool = lua("pu", False)
    default: bool = lua("d", False)
    preferred: bool = lua("pf", False)
    over: int | None = lua("ov", None)
    source: int | None = lua("os", None)


@dataclass(frozen=True)
class LEntry:
    position: str = lua("pos")
    m: LFact = lua("m")
    p: LFact = lua("p")
    below: Wire | None = lua("bl", None)


@dataclass(frozen=True)
class LWhere:
    authority: str = lua("a")
    application: int | None = lua("app", None)
    prints: frozenset[int] = lua("pr", frozenset())
    forms: frozenset[int] = lua("fo", frozenset())


@dataclass(frozen=True)
class LRule:
    id: int = lua("id")
    locator: str = lua("loc")
    on: Wire = lua("on")
    said: str = lua("k")
    where: LWhere = lua("w")
    anchor: str = lua("an")
    check: _lower.Check = lua("c")
    holder: Wire | None = lua("ho", None)
    reads_request: bool = lua("rq", False)
    at: int | None = lua("at", None)
    asked: int | None = lua("rqb", None)


@dataclass(frozen=True)
class LPathRule:
    ids: tuple[Wire, ...] = lua("ids")
    rule: int = lua("r")


@dataclass(frozen=True)
class LPrint:
    id: int = lua("id")
    document: str = lua("doc")
    section: str = lua("sec")
    name: str = lua("n")
    abbreviation: str = lua("ab")
    code: int = lua("code")
    request: bool = lua("req")
    proxiable: bool = lua("pxy")
    body: int = lua("b")
    version: str | None = lua("ver", None)
    application: int | None = lua("app", None)
    effective: int | None = lua("eff", None)
    error_form: int | None = lua("ef", None)
    at: int | None = lua("at", None)
    rules: tuple[int, ...] = lua("r", ())
    paths: tuple[LPathRule, ...] = lua("pr", ())
    flags: Mapping[Wire, tuple[LEntry, ...]] = lua("fl", None)
    admitted: Mapping[Wire, int] = lua("adm", None)
    # An answer's flag entries over its E-bit form, where they are not the
    # form's own (`LForm.flags`): each that differs from `flags`', `False`
    # where `flags` has one and the form's position none.
    error_flags: Mapping[Wire, tuple[LEntry, ...] | bool] | None = lua("efl", None)


@dataclass(frozen=True)
class LForm:
    document: str = lua("doc")
    section: str = lua("sec")
    body: int = lua("b")
    rules: tuple[int, ...] = lua("r", ())
    at: int | None = lua("at", None)
    flags: Mapping[Wire, tuple[LEntry, ...]] = lua("fl", None)


class _Cites:
    """Where a rule or a flag row is written, as `Places` numbers it."""

    def __init__(self, resolved: model.Model, places: Places) -> None:
        self.model = resolved
        self.places = places
        self._blocks: dict[tuple[str, str | None], dict[str, list]] = {}

    def rule(self, rule: Rule) -> int | None:
        locator = rule.locator
        key = (locator.document, locator.version)
        if key not in self._blocks:
            clauses: dict[str, list] = defaultdict(list)
            for each in self.model.constraints(
                locator.document, version=locator.version
            ):
                clauses[each.section].append(each)
            self._blocks[key] = clauses
        section, _, index = locator.block.rpartition("#")
        blocks = self._blocks[key].get(section, [])
        if not index.isdigit() or int(index) >= len(blocks):
            return None
        return self.places.constraint(blocks[int(index)])

    def row(self, ref: RowRef) -> int | None:
        document = ref.document + ("" if ref.version is None else f" V{ref.version}")
        if ref.kind == "prose":
            return self.places.quoted(document, ref.section)
        if ref.table is None:
            return self.places.clause(document, ref.section)
        return self.places.flag_table(document, ref.section, ref.table)


def _fact(fact: FlagFact, cites: _Cites) -> LFact:
    requirement = fact.requirement
    cell = at = undecided = over = source = None
    preferred = False
    if isinstance(requirement, Requirement):
        cell = requirement.cell.value
        at = cites.row(requirement.via[-1]) if requirement.via else None
    elif isinstance(requirement, Preferred):
        # Held by precedence alone, whatever it holds: one requiring nothing
        # checks nothing, RFC 6733 4.1's P default being one of the two
        # readings only.
        preferred = True
        held = requirement.held
        if held is not None:
            cell = held.value
            at = cites.row(requirement.via[-1]) if requirement.via else None
            if requirement.over:
                # The other document's row, and where it takes the AVP from
                # another, the row stating the bit there (TS 29.272 table
                # 7.3.1/2's Service-Selection, from RFC 5778 section 6).
                first, last = requirement.over[0], requirement.over[-1]
                over = cites.row(first)
                if last.document != first.document:
                    source = cites.row(last)
    elif isinstance(requirement, Undecided):
        undecided = requirement.why or "undecided"
    return LFact(
        cell,
        at,
        undecided,
        fact.permitted is True,
        isinstance(fact.permitted, Undecided),
        fact.default,
        preferred,
        over,
        source,
    )


def _entry(entry: FlagEntry, cites: _Cites) -> LEntry:
    return LEntry(
        entry.position.kind,
        _fact(entry.m, cites),
        _fact(entry.p, cites),
        None if entry.position.below is None else wire(entry.position.below),
    )


def _messages(resolved: model.Model) -> list[tuple[model.Application, model.Message]]:
    """Every print, in the order `ruleset.build` numbers them."""
    return [
        (application, message)
        for reference in resolved.references()
        for application in resolved.applications(reference)
        for message in application.messages
    ]


def _requests(rs: RuleSet) -> dict[str, set[Wire]]:
    """The request identities each request key's answers' rules read, by
    "app:code" ("*" for a print with no id): what the core keeps of a
    request."""
    found: dict[str, set[Wire]] = defaultdict(set)

    def first(cond: object, into: set[Wire]) -> None:
        if isinstance(cond, _lower.Test):
            for path in (cond.path, cond.other):
                if path is not None and path.root == "request":
                    into.add(path.steps[0].id)
            return
        for each in getattr(cond, "conds", ()):
            first(each, into)
        inner = getattr(cond, "cond", None)
        if inner is not None:
            first(inner, into)

    for each in rs.prints:
        if each.request:
            continue
        held: set[Wire] = set()
        ids = [*each.rules, *(rule for _, rule in each.path_rules)]
        # An answer with the E bit takes its error form, else RFC 6733's.
        form = each.error_form if each.error_form is not None else rs.base_error_form
        if form is not None:
            ids += list(rs.error_forms[form].rules)
        for index in ids:
            check = rs.rules[index].check
            if check is None or not rs.rules[index].reads_request:
                continue
            for name in ("guard", "cond"):
                cond = getattr(check, name, None)
                if cond is not None:
                    first(cond, held)
            target = getattr(check, "target", None)
            if target is not None and target.root == "request":
                held.add(target.steps[0].id)
        if held:
            app = "*" if each.application is None else str(each.application)
            found[f"{app}:{each.code}"].update(held)
    return found


class Engine:
    """One corpus's rule set and readings, built once: `text` writes the
    chunk."""

    def __init__(self, books: corpus.Corpus | None = None, explorer: str = "") -> None:
        if books is None:
            books = corpus.Corpus.installed()
        self.resolved = model.Model.build(books)
        self.built = dictionary.build(self.resolved, corpus_version=books.version)
        self.names = _Names(self.built, self.resolved)
        self.ruleset = ruleset.build(
            books,
            self.resolved,
            lowering=_lower.Lowering(self.resolved, self.built, self.names),
        )
        self.places = Places(books)
        self.explorer = explorer
        self.versions = versions(self.built)

    def text(self) -> str:
        """The chunk the core reads."""
        keyed = _keyed(self.ruleset, self.resolved, self.built)
        lines = _rs_lines(self.ruleset, self.resolved, self.places, keyed)
        return rules_chunk(
            self.built,
            self.places,
            self.names,
            self.explorer,
            before=lines,
            returned=["rs=rs"],
        )


def _keyed(
    rs: RuleSet, resolved: model.Model, built: dictionary.Dictionary
) -> list[tuple[str, tuple[int, ...]]]:
    """The candidates per header key, as today's are chosen and ordered, by
    1-based print id."""
    messages = _messages(resolved)
    assert len(messages) == len(rs.prints)
    index_of = {
        (
            application.reference,
            application.version,
            application.clause,
            application.application_id,
            message.defined_in,
            message.section,
            message.command_code,
            message.is_request,
        ): number
        for number, (application, message) in enumerate(messages)
    }
    assert len(index_of) == len(messages), "two prints share a key"
    keyed: list[tuple[str, tuple[int, ...]]] = []
    for key, entries in sorted(_candidates(built.applications, resolved).items()):
        ids: list[int] = []
        for application, command in entries:
            ids.append(
                index_of[
                    (
                        application.reference,
                        application.version,
                        application.clause,
                        application.application_id,
                        command.defined_in,
                        command.section,
                        command.command_code,
                        command.is_request,
                    )
                ]
                + 1
            )
        keyed.append((key, tuple(ids)))
    return keyed


def _rs_lines(
    rs: RuleSet,
    resolved: model.Model,
    places: Places,
    keyed: list[tuple[str, tuple[int, ...]]],
) -> list[str]:
    """The rule set as Lua lines, `keyed` the candidates per header key."""
    cites = _Cites(resolved, places)
    messages = _messages(resolved)
    assert len(messages) == len(rs.prints)
    lines = [
        "local rs = {prints={}, readings={}, bodies={}, rules={}, forms={},"
        " by_key={}, requests={}}"
    ]

    # Every value assigned, written at the end: each table recurring among
    # them once (`_lua.assigned`).
    assignments: list[tuple[str, object]] = []

    def put(table: str, key: object, value: object) -> None:
        assignments.append((f"rs.{table}[{_lua.write(key)}]", value))

    def ids(found: Iterable[int]) -> frozenset[int]:
        """1-based."""
        return frozenset(each + 1 for each in found)

    for reading in rs.readings:
        value = LReading(
            reading.key,
            wire(reading.identity),
            reading.name,
            reading.type.value,
            None if reading.body is None else reading.body + 1,
            tuple(each + 1 for each in reading.rules),
        )
        put("readings", reading.id + 1, value)
    for index, body in enumerate(rs.bodies):
        value = LBody(
            tuple(
                LSlot(
                    slot.name,
                    slot.presence,
                    slot.min,
                    slot.max,
                    None if slot.identity is None else wire(slot.identity),
                    None if slot.reading is None else slot.reading + 1,
                    slot.hole,
                )
                for slot in body.slots
            ),
            None if body.wildcard is None else LWild(*body.wildcard),
            tuple(each + 1 for each in body.rules),
        )
        put("bodies", index + 1, value)
    for rule in rs.rules:
        assert rule.check is not None, rule.locator
        value = LRule(
            rule.id + 1,
            str(rule.locator),
            wire(rule.on),
            rule.said,
            LWhere(
                rule.where.authority.value,
                rule.where.application,
                ids(rule.where.prints or ()),
                ids(rule.where.forms),
            ),
            rule.anchor,
            rule.check,
            None if rule.holder is None else wire(rule.holder),
            rule.reads_request,
            cites.rule(rule),
            None if rule.request_body is None else rule.request_body + 1,
        )
        put("rules", rule.id + 1, value)

    def flag_map(
        flags: Mapping[tuple[int, int], tuple[FlagEntry, ...]],
    ) -> dict[Wire, tuple[LEntry, ...]]:
        return {
            wire(identity): tuple(_entry(entry, cites) for entry in entries)
            for identity, entries in flags.items()
        }

    form_flags = [flag_map(form.flags) for form in rs.error_forms]

    def error_flags(
        each: Print,
        own: dict[Wire, tuple[LEntry, ...]],
        flags: dict[Wire, tuple[LEntry, ...]],
    ) -> dict[Wire, tuple[LEntry, ...] | bool] | None:
        # None where the core reads the form's own (the print's error form,
        # else the base form); else what differs from the print's own
        # entries, most of them alike.
        if each.request:
            return None
        form = each.error_form if each.error_form is not None else rs.base_error_form
        if form is None or flags == form_flags[form]:
            return None
        delta: dict[Wire, tuple[LEntry, ...] | bool] = {
            identity: entries
            for identity, entries in flags.items()
            if own.get(identity) != entries
        }
        delta.update((identity, False) for identity in own if identity not in flags)
        return delta

    for each, (_, message) in zip(rs.prints, messages, strict=True):
        assert (each.document, each.section, each.code, each.request) == (
            message.defined_in,
            message.section,
            message.command_code,
            message.is_request,
        )
        own_flags = flag_map(each.flags)
        value = LPrint(
            each.id + 1,
            each.document,
            each.section,
            each.name,
            message.abbreviation,
            each.code,
            each.request,
            each.proxiable,
            each.body + 1,
            each.version,
            each.application,
            each.effective_application,
            None if each.error_form is None else each.error_form + 1,
            places.clause(message.defined_in, message.section, message.name),
            tuple(rule + 1 for rule in each.rules),
            tuple(
                LPathRule(tuple(wire(i) for i in ids), rule + 1)
                for ids, rule in each.path_rules
            ),
            own_flags,
            {
                wire(identity): reading + 1
                for identity, reading in each.admitted.items()
            },
            error_flags(each, own_flags, flag_map(each.error_flags)),
        )
        put("prints", each.id + 1, value)
    for form in rs.error_forms:
        value = LForm(
            form.document,
            form.section,
            form.body + 1,
            tuple(each + 1 for each in form.rules),
            places.clause(form.document, form.section),
            form_flags[form.id],
        )
        put("forms", form.id + 1, value)
    for key, found in keyed:
        put("by_key", key, found)
    # A request is kept by its own "app:code" and by "*:code", which answers
    # of any document may name, and whether one is kept is part of what the
    # core says of its answer (`asked`).
    for key, identities in sorted(_requests(rs).items()):
        put("requests", key, tuple(sorted(identities)))
    assignments.append(
        ("rs.defaults", {wire(k): v + 1 for k, v in rs.defaults.items()})
    )
    assignments.append(("rs.contested", frozenset(map(wire, rs.contested))))
    # The identities some reading of the whole corpus types Grouped: a member
    # of no settled reading frames unless it may be one (`may_group`).
    assignments.append(
        (
            "rs.grouped",
            frozenset(
                wire(reading.identity)
                for reading in rs.readings
                if reading.type.value == "Grouped"
            ),
        )
    )
    # An Enumerated AVP's values as the registry reads its texts (BUILD-D
    # ruling 4): `x` the definition's and its extensions', `open` where a
    # value none lists is no finding.
    assignments.append(
        (
            "rs.values",
            {
                wire(identity): LValues(found.values, found.open)
                for identity, found in rs.values.items()
            },
        )
    )
    if rs.base_error_form is not None:
        assignments.append(("rs.base_form", rs.base_error_form + 1))
    return lines + _lua.assigned(assignments)


__all__: Iterable[str] = ("Engine",)
