"""The rule set's engine on a private test path (APPLICABILITY-2 step 4):
the compiled rule set (`seanchai.ruleset`) as plain data beside today's
rules, and `engine.lua`, which judges a message by it.

Nothing public reads this: no command, no option, no second supported
generator. Tests and the engine diff build it with `rules_text` or
`plugin_text`; the plugin `seanchai wireshark-plugin` writes stays the one
`core.lua` judges by (docs/development.md).

The chunk is today's (`_rules.rules_chunk`, the whole corpus's readings,
value tables, element entries and citations, which the engine reads for what
an AVP is and where a rule is written) with `rs` beside them: the prints,
readings, bodies, rules with their checks, flag entries, error forms and the
candidates per header key, every index 1-based, every value written by
`_lua.write`. An application's chunk keeps the whole corpus's tables and the
application's prints alone (with those printing no id): a commands-only
projection."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .. import corpus, dictionary, model, ruleset
from ..dad import ast
from ..ruleset import _lower
from ..ruleset._ir import (
    FlagEntry,
    FlagFact,
    Requirement,
    RowRef,
    Rule,
    RuleSet,
    Undecided,
)
from ..ruleset._lower import Wire, lua, wire
from . import _lua
from ._rules import Places, _candidates, _Names, lua_string, rules_chunk

_HERE = Path(__file__).resolve().parent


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
    is undecided; for P whether a row permits it (or that is undecided) and
    whether RFC 6733 4.1's default applies."""

    cell: str | None = lua("c", None)
    at: int | None = lua("at", None)
    undecided: str | None = lua("u", None)
    permitted: bool = lua("pm", False)
    permitted_undecided: bool = lua("pu", False)
    default: bool = lua("d", False)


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


@dataclass(frozen=True)
class LForm:
    document: str = lua("doc")
    section: str = lua("sec")
    body: int = lua("b")
    rules: tuple[int, ...] = lua("r", ())
    at: int | None = lua("at", None)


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
        if ref.kind == "prose" or ref.table is None:
            return self.places.clause(document, ref.section)
        return self.places.flag_table(document, ref.section, ref.table)


def _fact(fact: FlagFact, cites: _Cites) -> LFact:
    requirement = fact.requirement
    cell = at = undecided = None
    if isinstance(requirement, Requirement):
        cell = requirement.cell.value
        at = cites.row(requirement.via[-1]) if requirement.via else None
    elif isinstance(requirement, Undecided):
        undecided = requirement.why or "undecided"
    return LFact(
        cell,
        at,
        undecided,
        fact.permitted is True,
        isinstance(fact.permitted, Undecided),
        fact.default,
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
    "app:code" ("*" for a print with no id): what the engine keeps of a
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
        if each.error_form is not None:
            ids += list(rs.error_forms[each.error_form].rules)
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


@dataclass(frozen=True)
class Built:
    """The chunk, and what it was made from."""

    text: str
    ruleset: RuleSet


class Engine:
    """One corpus's rule set and today's tables, built once: `text` writes
    the chunk of the whole build or of some applications'."""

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

    def text(self, application_ids: Sequence[int] = ()) -> str:
        """The chunk the engine reads, the whole corpus's or with
        `application_ids` a commands-only projection."""
        lines = _rs_lines(
            self.ruleset, self.resolved, self.built, self.places, application_ids
        )
        return rules_chunk(
            self.built,
            self.resolved,
            self.places,
            self.explorer,
            names=self.names,
            before=lines,
            returned=["rs=rs"],
        ).text


def rules_text(
    books: corpus.Corpus | None = None,
    *,
    application_ids: Sequence[int] = (),
    explorer: str = "",
) -> Built:
    """The rules chunk the engine reads, the whole corpus's or with
    `application_ids` a commands-only projection (`Built.ruleset` is the
    whole rule set either way)."""
    engine = Engine(books, explorer)
    return Built(engine.text(application_ids), engine.ruleset)


def _rs_lines(
    rs: RuleSet,
    resolved: model.Model,
    built: dictionary.Dictionary,
    places: Places,
    application_ids: Sequence[int],
) -> list[str]:
    cites = _Cites(resolved, places)
    messages = _messages(resolved)
    assert len(messages) == len(rs.prints)
    lines = [
        "local rs = {prints={}, readings={}, bodies={}, rules={}, forms={},"
        " by_key={}, requests={}}"
    ]

    def put(table: str, key: object, value: object) -> None:
        lines.append(f"rs.{table}[{_lua.write(key)}]={_lua.write(value)}")

    for reading in rs.readings:
        put(
            "readings",
            reading.id + 1,
            LReading(
                reading.key,
                wire(reading.identity),
                reading.name,
                reading.type.value,
                None if reading.body is None else reading.body + 1,
                tuple(each + 1 for each in reading.rules),
            ),
        )
    for index, body in enumerate(rs.bodies):
        put(
            "bodies",
            index + 1,
            LBody(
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
            ),
        )
    for rule in rs.rules:
        assert rule.check is not None, rule.locator
        put(
            "rules",
            rule.id + 1,
            LRule(
                rule.id + 1,
                str(rule.locator),
                wire(rule.on),
                rule.said,
                LWhere(
                    rule.where.authority.value,
                    rule.where.application,
                    frozenset(each + 1 for each in rule.where.prints or ()),
                    frozenset(each + 1 for each in rule.where.forms),
                ),
                rule.anchor,
                rule.check,
                None if rule.holder is None else wire(rule.holder),
                rule.reads_request,
                cites.rule(rule),
                None if rule.request_body is None else rule.request_body + 1,
            ),
        )
    for each, (application, message) in zip(rs.prints, messages, strict=True):
        assert (each.document, each.section, each.code, each.request) == (
            message.defined_in,
            message.section,
            message.command_code,
            message.is_request,
        )
        put(
            "prints",
            each.id + 1,
            LPrint(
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
                {
                    wire(identity): tuple(_entry(entry, cites) for entry in entries)
                    for identity, entries in each.flags.items()
                },
                {
                    wire(identity): reading + 1
                    for identity, reading in each.admitted.items()
                },
            ),
        )
        del application
    for form in rs.error_forms:
        put(
            "forms",
            form.id + 1,
            LForm(
                form.document,
                form.section,
                form.body + 1,
                tuple(each + 1 for each in form.rules),
                places.clause(form.document, form.section),
            ),
        )
    # The candidates per header key, as today's are chosen and ordered.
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
    for key, entries in sorted(_candidates(built.applications, resolved).items()):
        ids = []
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
        if application_ids:
            app = key.partition(":")[0]
            if app != "*" and int(app) not in application_ids:
                continue
        put("by_key", key, tuple(ids))
    for key, identities in sorted(_requests(rs).items()):
        put("requests", key, tuple(sorted(identities)))
    lines.append(
        f"rs.defaults={_lua.write({wire(k): v + 1 for k, v in rs.defaults.items()})}"
    )
    lines.append(f"rs.contested={_lua.write(frozenset(map(wire, rs.contested)))}")
    # An Enumerated AVP's values as the registry reads its texts (BUILD-D
    # ruling 4): `x` the definition's and its extensions', `open` where a
    # value none lists is no finding.
    lines.append(
        "rs.values="
        + _lua.write(
            {
                wire(identity): LValues(found.values, found.open)
                for identity, found in rs.values.items()
            }
        )
    )
    if rs.base_error_form is not None:
        lines.append(f"rs.base_form={rs.base_error_form + 1}")
    lines.append(f"rs.relay={lua_string(ast.BASE_PROTOCOL)}")
    return lines


def engine_source() -> str:
    """`engine.lua`, a chunk taking `core` as its argument."""
    return (_HERE / "engine.lua").read_text("utf-8")


def plugin_text(built: Built, said: str, explorer: str = "") -> str:
    """A whole plugin judging by the engine: the rules, `core.lua`, then
    `engine.lua` standing in for it, and `plugin.lua`."""
    core = (_HERE / "core.lua").read_text("utf-8")
    glue = (_HERE / "plugin.lua").read_text("utf-8")
    return (
        "-- Seanchaí Diameter validation, the rule set's engine (private build).\n"
        f"-- seanchai:versions {said}\n"
        f"local EXPLORER = {lua_string(explorer)} -- seanchai:explorer\n\n"
        "local RULES = (function()\n"
        f"{built.text}"
        "end)()\n\n"
        "local core = (function()\n"
        f"{core}"
        "end)()\n\n"
        "core = (function(...)\n"
        f"{engine_source()}"
        "end)(core)\n\n"
        f"{glue}"
    )


def write_rules(path: Path, built: Built) -> None:
    path.write_text(built.text, "utf-8", newline="\n")


__all__: Iterable[str] = (
    "Built",
    "Engine",
    "engine_source",
    "plugin_text",
    "rules_text",
)
