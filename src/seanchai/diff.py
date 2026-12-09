"""What changed between two versions of a document, or two corpora, for a
Diameter stack: not the text, but the commands, members, AVPs, flags, types
and values a codec or a validator holds.

`compare` takes two dictionaries (`seanchai.dictionary.build`) and lists their
differences as `Change`s. Commands match by application id, command code and
direction, AVPs by `(vendor-id, code)` and the reading (its dictionary `id`
and the document defining it, or the copies it is read through), members by
the AVP they name, values by number, so a rename is a rename and not a
removal and an addition. A statement of a document, an interpreted
constraint or a hole, matches by the copy stating it, then a constraint by
its AVP, its scope, its clause and its readings, and each of its readings
and rules is a change of its own. Each change says whether it breaks the
wire (`breaking`), keeps old peers working (`compatible`) or changes only
words (`editorial`), and the command paths it affects.

`diff` builds both dictionaries from two models. Given each side's raw mirror,
it also says where a change comes from: the `document` (the raw files differ
the same way, across versions), our `extraction` (they differ, the version
being the same) or our `corrections` (they do not differ).

`overlay` reads one document's file in place of a corpus's copy, for diffing
an older version the corpus does not hold.
"""

from __future__ import annotations

import dataclasses
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

import pydantic
from pydantic.json_schema import models_json_schema

from . import __version__, dictionary, model
from .corpus import Corpus, Entry, Rules
from .dad import ast

__all__ = [
    "FORMAT_VERSION",
    "Change",
    "Diff",
    "Side",
    "Where",
    "compare",
    "diff",
    "dumps",
    "json_schema",
    "overlay",
    "render",
]

# Changes when a reader would have to.
FORMAT_VERSION = 1

type Impact = Literal["breaking", "compatible", "editorial"]
type Origin = Literal["document", "corrections", "extraction"]
type Kind = Literal[
    "application-added",
    "application-removed",
    "command-added",
    "command-removed",
    "command-renamed",
    "command-flags",
    "member-added",
    "member-removed",
    "member-presence",
    "member-occurrence",
    "member-order",
    "avp-added",
    "avp-removed",
    "avp-renamed",
    "avp-kind",
    "avp-type",
    "avp-flags",
    "avp-encrypt",
    "value-added",
    "value-removed",
    "value-renamed",
    "value-voided",
    "value-range",
    "row-added",
    "row-removed",
    "row-renamed",
    "element-added",
    "element-removed",
    "element-renamed",
    "element-category",
    "result-code-added",
    "result-code-removed",
    "constraint-added",
    "constraint-removed",
    "constraint-changed",
    "hole-added",
    "hole-removed",
]
_IMPACTS: tuple[Impact, ...] = ("breaking", "compatible", "editorial")


class _Model(pydantic.BaseModel):
    model_config = pydantic.ConfigDict(frozen=True, extra="forbid")


class Where(_Model):
    """Where a side states what changed: the document, its version and the
    clause."""

    reference: str
    version: str | None
    section: str | None


class Change(_Model):
    """One difference. `subject` names what changed, as `S6a/ULR` for a
    command, `ULR-Flags (10415:1405)` for an AVP (the reading's dictionary
    `id`, `Experimental-Result (0:297@RFC6733 in 3GPP2-X.S0013-013)` for
    another than the defining one), the member path from the command down,
    or a constraint's AVP and scope (`MIP-Home-Agent-Address in Diameter
    Mobile IPv4/HAA` for a command's); `field` the part of it, where there
    is one; `before` and `after` each side's value as text, null where a
    side has none. `impact` is `breaking` where a peer built on one side
    rejects or misreads what the other sends, `compatible` where old peers
    keep working (an optional member, a new value), `editorial` where only a
    name or a description changed. `origin` is null where `diff` had no raw
    mirrors to tell. `old` and `new` locate it on each side: for an AVP, the
    document defining the reading, or the one stating the field changed
    (`Avp.completed_by`), its clause null. `paths` are the command paths it
    affects, from the side holding it (the new one where both do), at most
    `_PATHS` of them."""

    kind: Kind
    impact: Impact
    origin: Origin | None
    subject: str
    field: str | None
    before: str | None
    after: str | None
    old: Where | None
    new: Where | None
    paths: tuple[str, ...]


class Side(_Model):
    """What one side was built from: the corpus version where installed, the
    3GPP release the corpus was read at, and each selected document's copy."""

    corpus_version: str | None
    release: int | None
    documents: tuple[dictionary.Document, ...]


class Diff(_Model):
    """`seanchai diff --json`: both sides, the number of changes by impact,
    and the changes, breaking first, each kind in a fixed order."""

    format_version: Annotated[int, pydantic.Field(ge=FORMAT_VERSION, le=FORMAT_VERSION)]
    seanchai_version: str
    old: Side
    new: Side
    counts: dict[str, int]
    changes: tuple[Change, ...]


# How many paths a change lists.
_PATHS = 8


# --- comparing two dictionaries -----------------------------------------


@dataclasses.dataclass(frozen=True)
class _Found:
    """A change with what matches it against another diff: its kind, the
    subject's identity and the field, and both values."""

    key: tuple[Any, ...]
    change: Change


def compare(old: dictionary.Dictionary, new: dictionary.Dictionary) -> list[Change]:
    """Every difference between `old` and `new`, in the order `render` lists
    them, without origins."""
    return [found.change for found in _ordered(_Comparison(old, new).run())]


def _ordered(found: Iterable[_Found]) -> list[_Found]:
    kinds = Kind.__value__.__args__  # pyright: ignore[reportAttributeAccessIssue]
    return sorted(
        found,
        key=lambda each: (
            _IMPACTS.index(each.change.impact),
            kinds.index(each.change.kind),
            each.change.subject,
            each.change.field or "",
            each.change.before or "",
            each.change.after or "",
        ),
    )


type _Identity = tuple[int, int]
# One copy of a document: its reference and version.
type _Copy = tuple[str, str | None]
# A reading of an identity by the copies it is read through and defined in
# and the document whose citation reached it across releases.
type _Reading = tuple[int, int, _Copy, _Copy, str | None]

# A document spelled with the version of an older copy, `TS29.061 V19.1.0`.
_SPELLED = re.compile(r"^(?P<reference>\S+) V(?P<version>\S+)$")


def _version_order(version: str | None) -> tuple[int, ...]:
    if version is None:
        return ()
    return tuple(int(part) if part.isdigit() else 0 for part in version.split("."))


def _newest(
    reference: str, versions: Iterable[str | None], release: int | None
) -> str | None:
    """The copy of `reference` a dictionary read at `release` spells without
    a version: its newest of those it read, a 3GPP one of that release or an
    earlier one."""
    held = [version for version in versions if version is not None]
    if (
        release is not None
        and not reference.startswith("RFC")
        and not ast.is_external(reference)
    ):
        held = [
            version for version in held if _version_order(version)[:1] <= (release,)
        ]
    return max(held, key=_version_order, default=None)


def _unversioned(built: dictionary.Dictionary) -> set[str]:
    """The documents `built` spells without a version somewhere, meaning
    their newest copy: one only read at an older copy, or at a later
    release's, it always spells with that copy's."""
    found: set[str] = set()
    for avp in built.avps:
        if _SPELLED.match(avp.read_through) is None:
            found.add(avp.read_through)
        if avp.version is None:
            found.add(avp.defined_in)
    for hole in built.holes:
        if _SPELLED.match(hole.id[: -len(hole.name) - 1]) is None:
            found.add(hole.reference)
    for answer in built.answer_messages:
        if answer.version is None:
            found.add(answer.read_through)
        if answer.defined_version is None:
            found.add(answer.defined_in)
    found.update(
        application.reference
        for application in built.applications
        if application.version is None
    )
    for each in (*built.value_tables, *built.constraints):
        if each.version is None:
            found.add(each.reference)
    return found


class _Side:
    """One dictionary, indexed."""

    def __init__(self, built: dictionary.Dictionary) -> None:
        self.built = built
        self.avps = {avp.id: avp for avp in built.avps}
        self.readings: dict[_Identity, list[dictionary.Avp]] = {}
        for avp in built.avps:
            self.readings.setdefault((avp.vendor_id, avp.code), []).append(avp)
        self.applications: dict[tuple[str, int | None], list[dictionary.Application]]
        self.applications = {}
        for application in built.applications:
            self.applications.setdefault(
                (application.reference, application.application_id), []
            ).append(application)
        self.paths = _paths(built)
        copies: dict[str, list[str | None]] = {}
        for document in built.resolved:
            copies.setdefault(document.reference, []).append(document.version)
        # The copy each document spelled without a version names: the one
        # copy read, else the newest of those read, where the dictionary
        # spells the document so. One read at several copies, none spelled
        # so, has none.
        unversioned = _unversioned(built)
        self.newest = {
            reference: versions[0]
            if len(versions) == 1
            else _newest(reference, versions, built.release)
            for reference, versions in copies.items()
            if len(versions) == 1 or reference in unversioned
        }
        # The constraints the dictionary lists once, as `_listed` tells them.
        self.listed = {_listed(constraint) for constraint in built.constraints}

    def copy(self, spelled: str, version: str | None = None) -> _Copy:
        """The copy `spelled` names: the version it is spelled with, else
        `version`, else the newest copy, which the dictionary spells
        without one."""
        found = _SPELLED.match(spelled)
        if found is not None:
            return (found["reference"], found["version"])
        return (spelled, self.newest.get(spelled) if version is None else version)

    def reading(self, avp: dictionary.Avp) -> _Reading:
        """The copies `avp` is read through and defined in and the citation
        reaching it: one copy spelled two ways, as Release 18's `TS29.061
        V19.1.0` and Release 19's `TS29.061`, is one copy."""
        return (
            avp.vendor_id,
            avp.code,
            self.copy(avp.read_through),
            self.copy(avp.defined_in, avp.version),
            None if avp.across_releases is None else avp.across_releases.citing,
        )

    def located(self, where: Where | None) -> Where | None:
        if where is None or where.version is not None:
            return where
        return where.model_copy(update={"version": self.newest.get(where.reference)})

    def member_key(self, member: dictionary.Member) -> tuple[Any, ...]:
        if member.kind == "avp" and member.avp is not None:
            avp = self.avps[member.avp]
            return ("avp", avp.vendor_id, avp.code)
        return (member.kind, member.name)

    def where_avp(self, avp: dictionary.Avp, field: str | None = None) -> Where:
        """Where `avp` is defined, or, for a `field` another document states
        (`Avp.completed_by`), that document, its clause unknown."""
        stating = dict(avp.completed_by).get(field) if field is not None else None
        if stating is not None:
            reference, version = self.copy(stating)
            return Where(reference=reference, version=version, section=None)
        return Where(
            reference=avp.defined_in,
            version=self.copy(avp.defined_in, avp.version)[1],
            section=avp.section,
        )


def _application_name(application: dictionary.Application) -> str:
    return application.name or (
        f"{application.reference} {application.application_id}"
        if application.application_id is not None
        else application.reference
    )


def _command_name(
    application: dictionary.Application, command: dictionary.Command
) -> str:
    return f"{_application_name(application)}/{command.abbreviation}"


def _answer_name(answer: dictionary.AnswerMessage) -> str:
    return f"<answer-message> {answer.id}"


def _matched[T](
    olds: Sequence[T],
    news: Sequence[T],
    same: Callable[[T], Any],
    copies: tuple[Callable[[T], Any], Callable[[T], Any]],
) -> tuple[list[tuple[T, T]], list[T], list[T]]:
    """`olds` and `news` paired by `same`, and each also with every one of the
    other side denoting the same copies (`copies`, each side's): Release 18's
    reading through `TS29.061 V19.1.0` and Release 19's through `TS29.061`
    read one copy, which Release 19's also reads in place of Release 18's
    `TS29.061`. Then those of each side paired with none."""
    keys = [same(new) for new in news]
    found: list[tuple[int, int]] = []
    for i, old in enumerate(olds):
        key = same(old)
        taken = {j for _, j in found}
        j = next(
            (j for j, other in enumerate(keys) if other == key and j not in taken),
            None,
        )
        if j is not None:
            found.append((i, j))
    before = [copies[0](old) for old in olds]
    after = [copies[1](new) for new in news]
    for i, key in enumerate(before):
        for j, other in enumerate(after):
            if key == other and (i, j) not in found:
                found.append((i, j))
    paired_old = {i for i, _ in found}
    paired_new = {j for _, j in found}
    return (
        [(olds[i], news[j]) for i, j in found],
        [old for i, old in enumerate(olds) if i not in paired_old],
        [new for j, new in enumerate(news) if j not in paired_new],
    )


def _paths(built: dictionary.Dictionary) -> dict[str, list[str]]:
    """Every command path reaching each reading, by its `id`, as `S6a/ULR >
    Subscription-Data > AMBR`, breadth first, at most `_PATHS` each; then
    those through an answer's `<answer-message>`, as `S6a/ULA error answer >
    Failed-AVP`."""
    avps = {avp.id: avp for avp in built.avps}
    answers = {answer.id: answer for answer in built.answer_messages}
    found: dict[str, list[str]] = {}
    roots = [
        (_command_name(application, command), command.members)
        for application in built.applications
        for command in application.commands
    ]
    roots += [
        (f"{_command_name(application, command)} error answer", answer.members)
        for application in built.applications
        for command in application.commands
        if command.answer_message is not None
        and (answer := answers.get(command.answer_message)) is not None
    ]
    for name, body in roots:
        queue: list[tuple[str, tuple[dictionary.Member, ...], frozenset[str]]] = [
            (name, body, frozenset())
        ]
        while queue:
            prefix, members, seen = queue.pop(0)
            for member in members:
                if member.avp is None:
                    continue
                avp = avps[member.avp]
                path = f"{prefix} > {avp.name}"
                listed = found.setdefault(avp.id, [])
                if len(listed) < _PATHS and path not in listed:
                    listed.append(path)
                if avp.members and avp.id not in seen:
                    queue.append((path, avp.members, seen | {avp.id}))
    return found


def _flags(rules: dictionary.FlagRules, flag: ast.AvpFlag) -> str:
    """Where a flag's rule places it: `must`, `may`, `should not`, `must
    not`, `application` or `unstated`."""
    for column, name in (
        (rules.must, "must"),
        (rules.may, "may"),
        (rules.should_not, "should not"),
        (rules.must_not, "must not"),
        (rules.application_defined, "application"),
    ):
        if flag in column:
            return name
    return "unstated"


def _occurs(member: dictionary.Member) -> str:
    high = "*" if member.max_occurs is None else str(member.max_occurs)
    return f"{member.min_occurs}..{high}"


def _value_text(value: dictionary.Value) -> str:
    if value.kind == "value":
        return f"{value.name} ({value.value})"
    return f"{value.kind} {value.first}..{value.last}"


def _rule_text(rule: dictionary.Rule) -> str:
    return json.dumps(
        _alike(rule).model_dump(mode="json", exclude_defaults=True), sort_keys=True
    )


def _condition_text(condition: dictionary.Condition) -> str:
    return json.dumps(_plain(condition), sort_keys=True)


def _alike(rule: dictionary.Rule) -> dictionary.Rule:
    """`rule` with the alternatives that each test one AVP for a value
    (`Foo = 1 or Foo = 2`, `Foo in 1, 2`) merged into one `in` alternative
    per path, its values sorted, and the tests each alternative joins with
    `and` in one order, so that two spellings of one rule compare alike."""
    if not rule.conditions:
        return rule
    merged: dict[tuple[Any, ...], list[Any]] = {}
    kept: list[tuple[dictionary.Condition, ...]] = []
    for conjunction in rule.conditions:
        (only, *more) = conjunction
        tested = only.values or (
            (only.value,)
            if only.value is not None
            and not isinstance(only.value, dictionary.Reference)
            else ()
        )
        # A count's or a selector's test stays as written.
        if more or only.negated or not tested or only.count or only.where:
            kept.append(tuple(sorted(conjunction, key=_condition_text)))
            continue
        merged.setdefault((only.root, only.path), []).extend(tested)
    for (root, path), values in merged.items():
        unique = {json.dumps(_plain(value), sort_keys=True): value for value in values}
        kept.append(
            (
                dictionary.Condition(
                    root=root,
                    path=path,
                    value=None,
                    bit=None,
                    values=tuple(unique[key] for key in sorted(unique)),
                    negated=False,
                ),
            )
        )
    kept.sort(key=lambda each: json.dumps([_plain(c) for c in each], sort_keys=True))
    return rule.model_copy(update={"conditions": tuple(kept)})


def _plain(value: Any) -> Any:
    return (
        value.model_dump(mode="json")
        if isinstance(value, pydantic.BaseModel)
        else value
    )


class _Comparison:
    def __init__(self, old: dictionary.Dictionary, new: dictionary.Dictionary) -> None:
        self.old = _Side(old)
        self.new = _Side(new)
        self.found: list[_Found] = []

    def add(
        self,
        kind: Kind,
        impact: Impact,
        subject: str,
        key: tuple[Any, ...],
        *,
        field: str | None = None,
        before: str | None = None,
        after: str | None = None,
        old: Where | None = None,
        new: Where | None = None,
        where: Mapping[str, Where | None] | None = None,
        paths: Sequence[str] = (),
    ) -> None:
        if where is not None:
            old, new = where["old"], where["new"]
        self.found.append(
            _Found(
                (kind, *key, field, before, after),
                Change(
                    kind=kind,
                    impact=impact,
                    origin=None,
                    subject=subject,
                    field=field,
                    before=before,
                    after=after,
                    old=self.old.located(old),
                    new=self.new.located(new),
                    paths=tuple(paths[:_PATHS]),
                ),
            )
        )

    def run(self) -> list[_Found]:
        self.applications()
        self.answer_messages()
        self.avps()
        self.value_tables()
        self.constraints()
        self.holes()
        return self.found

    def by_copy[T](
        self,
        reference: str,
        olds: Sequence[T],
        news: Sequence[T],
        copy: Callable[[_Side, T], _Copy],
    ) -> list[tuple[list[T], list[T]]]:
        """`olds` and `news`, statements of `reference`, grouped by the copy
        stating them, as the groups to compare: a copy both sides read with
        itself; each side's newest copy, where they differ, with the other's
        (the document read at another version); any other copy with nothing.
        Release 18's TS 29.061 V18.1.0 and V19.1.0 against Release 19's
        V19.1.0 compare V19.1.0 with itself and V18.1.0 with V19.1.0."""
        before: dict[_Copy, list[T]] = {}
        after: dict[_Copy, list[T]] = {}
        for each in olds:
            before.setdefault(copy(self.old, each), []).append(each)
        for each in news:
            after.setdefault(copy(self.new, each), []).append(each)
        newest = (
            (reference, self.old.newest.get(reference)),
            (reference, self.new.newest.get(reference)),
        )
        found = [
            (before[each], after[each])
            for each in sorted(before.keys() & after.keys(), key=_copy_order)
        ]
        # Each side's newest copy, where the document moved, with the
        # other's, and not again with nothing.
        moved = (
            {newest[0], newest[1]}
            if newest[0] != newest[1]
            and reference in self.old.newest
            and reference in self.new.newest
            else set()
        )
        if moved:
            found.append((before.get(newest[0], []), after.get(newest[1], [])))
        found += [
            (before[each], [])
            for each in sorted(before.keys() - after.keys() - moved, key=_copy_order)
        ]
        found += [
            ([], after[each])
            for each in sorted(after.keys() - before.keys() - moved, key=_copy_order)
        ]
        return found

    # Commands.

    def applications(self) -> None:
        for key in sorted(
            self.old.applications.keys() | self.new.applications.keys(),
            key=lambda key: (key[0], -1 if key[1] is None else key[1]),
        ):
            olds = self.old.applications.get(key, [])
            news = self.new.applications.get(key, [])
            if not olds or not news:
                application = (olds or news)[0]
                added = not olds
                self.add(
                    "application-added" if added else "application-removed",
                    "compatible" if added else "breaking",
                    _application_name(application),
                    ("application", *key),
                    old=None if added else _application_where(application),
                    new=_application_where(application) if added else None,
                )
            self.commands(olds, news, key)

    def commands(
        self,
        olds: list[dictionary.Application],
        news: list[dictionary.Application],
        application: tuple[str, int | None],
    ) -> None:
        def indexed(
            applications: list[dictionary.Application],
        ) -> dict[tuple[int, bool, int], tuple[dictionary.Application, Any]]:
            found: dict[tuple[int, bool, int], tuple[dictionary.Application, Any]] = {}
            for each in applications:
                for command in each.commands:
                    ordinal = 0
                    while (command.command_code, command.is_request, ordinal) in found:
                        ordinal += 1
                    found[command.command_code, command.is_request, ordinal] = (
                        each,
                        command,
                    )
            return found

        before, after = indexed(olds), indexed(news)
        for key in sorted(before.keys() | after.keys()):
            identity = ("command", *application, *key)
            if key not in after or key not in before:
                holder, command = before.get(key) or after[key]
                added = key not in before
                subject = _command_name(holder, command)
                if olds and news:
                    self.add(
                        "command-added" if added else "command-removed",
                        "compatible" if added else "breaking",
                        subject,
                        identity,
                        old=None if added else _command_where(holder, command),
                        new=_command_where(holder, command) if added else None,
                    )
                # Its own rules, each a change of its own.
                own = [c for c in command.constraints if c.messages is None]
                self.constraint_sets(
                    [] if added else own, own if added else [], subject, identity
                )
                continue
            (old_application, old), (new_application, new) = before[key], after[key]
            subject = _command_name(new_application, new)
            where = {
                "old": _command_where(old_application, old),
                "new": _command_where(new_application, new),
            }
            if (old.name, old.abbreviation) != (new.name, new.abbreviation):
                self.add(
                    "command-renamed",
                    "editorial",
                    subject,
                    identity,
                    before=f"{old.name} ({old.abbreviation})",
                    after=f"{new.name} ({new.abbreviation})",
                    where=where,
                )
            if old.flags != new.flags:
                self.add(
                    "command-flags",
                    "breaking",
                    subject,
                    identity,
                    before=", ".join(old.flags) or "none",
                    after=", ".join(new.flags) or "none",
                    where=where,
                )
            self.members(old.members, new.members, subject, identity, where, [subject])
            self.elements(old, new, subject, identity, where)
            self.result_codes(old, new, subject, identity)
            # Its own blocks; those holding in every answer or request the
            # dictionary lists once.
            self.constraint_sets(
                [c for c in old.constraints if c.messages is None],
                [c for c in new.constraints if c.messages is None],
                subject,
                identity,
            )

    def answer_messages(self) -> None:
        """Each `<answer-message>` by its `id`, and by the copies it is read
        through and printed in: its members, and the rules holding in every
        answer the dictionary does not list once."""

        def copies(
            side: _Side,
        ) -> Callable[[dictionary.AnswerMessage], tuple[Any, ...]]:
            return lambda answer: (
                side.copy(answer.read_through, answer.version),
                side.copy(answer.defined_in, answer.defined_version),
                answer.section,
            )

        pairs, gone, came = _matched(
            self.old.built.answer_messages,
            self.new.built.answer_messages,
            lambda answer: answer.id,
            (copies(self.old), copies(self.new)),
        )
        for was, now in [
            *pairs,
            *((answer, None) for answer in gone),
            *((None, answer) for answer in came),
        ]:
            answer = now or was
            assert answer is not None
            subject = _answer_name(answer)
            identity = ("answer-message", answer.id)
            where = {
                "old": None if was is None else _answer_where(was),
                "new": None if now is None else _answer_where(now),
            }
            self.members(
                () if was is None else was.members,
                () if now is None else now.members,
                subject,
                identity,
                where,
                [subject],
            )
            self.constraint_sets(
                ()
                if was is None
                else [c for c in was.constraints if _listed(c) not in self.old.listed],
                ()
                if now is None
                else [c for c in now.constraints if _listed(c) not in self.new.listed],
                subject,
                identity,
            )

    def result_codes(
        self,
        old: dictionary.Command,
        new: dictionary.Command,
        subject: str,
        identity: tuple[Any, ...],
    ) -> None:
        """The codes the tables of a command's result codes list, by name:
        a list no table says is all an answer carries, so a code added or
        removed is editorial; a code whose number or vendor changed is the
        old one removed and the new one added, and breaks."""
        before = {code.name: code for code in old.result_codes}
        after = {code.name: code for code in new.result_codes}
        for name in sorted(before.keys() | after.keys()):
            was, now = before.get(name), after.get(name)
            if was is not None and now is not None:
                if (was.value, was.vendor_id) == (now.value, now.vendor_id):
                    continue
                changes = [(was, None), (None, now)]
                impact: Impact = "breaking"
            else:
                changes = [(was, now)]
                impact = "editorial"
            for gone, came in changes:
                self.add(
                    "result-code-added" if gone is None else "result-code-removed",
                    impact,
                    f"{subject} result code {name}",
                    (*identity, "result-code", name),
                    before=None if gone is None else _code_text(gone, was, now),
                    after=None if came is None else _code_text(came, was, now),
                    where={
                        "old": None if was is None else _code_where(was),
                        "new": None if now is None else _code_where(now),
                    },
                )

    def members(
        self,
        olds: Sequence[dictionary.Member],
        news: Sequence[dictionary.Member],
        subject: str,
        identity: tuple[Any, ...],
        where: Mapping[str, Where | None],
        paths: Sequence[str],
    ) -> None:
        """A body's members, matched by the AVP each names. A member naming
        another reading of its AVP, one of other copies, is the member of the
        old reading removed and the member of the new one added."""

        def keyed(
            side: _Side, members: Sequence[dictionary.Member]
        ) -> dict[tuple[Any, ...], dictionary.Member]:
            found: dict[tuple[Any, ...], dictionary.Member] = {}
            for member in members:
                key = side.member_key(member)
                while key in found:
                    key = (*key, "again")
                found[key] = member
            return found

        before, after = keyed(self.old, olds), keyed(self.new, news)
        # A name one side completes and the other leaves a hole is one member;
        # the holes say what changed.
        by_name = {
            member.name: key for key, member in after.items() if key not in before
        }
        for key, member in list(before.items()):
            other = by_name.get(member.name)
            if key not in after and other is not None and "hole" in (key[0], other[0]):
                after[key] = after.pop(other)
        wildcard = any(member.kind == "wildcard" for member in news)
        for key in [*before, *(key for key in after if key not in before)]:
            old, new = before.get(key), after.get(key)
            present = new or old
            assert present is not None
            named = f"{subject} > {present.name}"
            member_identity = (*identity, *key)
            member_paths = [f"{path} > {present.name}" for path in paths]
            if old is None or new is None:
                optional = present.presence == "optional"
                if new is None:
                    impact: Impact = (
                        "compatible" if optional and wildcard else "breaking"
                    )
                else:
                    impact = "compatible" if optional else "breaking"
                self.add(
                    "member-added" if old is None else "member-removed",
                    impact,
                    named,
                    member_identity,
                    before=None if old is None else _member_text(old),
                    after=None if new is None else _member_text(new),
                    paths=member_paths,
                    where=where,
                )
                continue
            if self.switched(old, new):
                assert old.avp is not None and new.avp is not None
                for gone, came in ((old, None), (None, new)):
                    self.add(
                        "member-added" if gone is None else "member-removed",
                        "breaking",
                        named,
                        member_identity,
                        field="reading",
                        before=None
                        if gone is None
                        else f"{_member_text(gone)} {old.avp}",
                        after=None
                        if came is None
                        else f"{_member_text(came)} {new.avp}",
                        paths=member_paths,
                        where=where,
                    )
            if old.presence != new.presence:
                self.add(
                    "member-presence",
                    "breaking",
                    named,
                    member_identity,
                    field="presence",
                    before=old.presence,
                    after=new.presence,
                    paths=member_paths,
                    where=where,
                )
            elif (old.min_occurs, old.max_occurs) != (new.min_occurs, new.max_occurs):
                self.add(
                    "member-occurrence",
                    "breaking",
                    named,
                    member_identity,
                    field="occurrence",
                    before=_occurs(old),
                    after=_occurs(new),
                    paths=member_paths,
                    where=where,
                )
        fixed_before = [
            self.old.member_key(member) for member in olds if member.presence == "fixed"
        ]
        fixed_after = [
            self.new.member_key(member) for member in news if member.presence == "fixed"
        ]
        common = set(fixed_before) & set(fixed_after)
        if [key for key in fixed_before if key in common] != [
            key for key in fixed_after if key in common
        ]:
            self.add(
                "member-order",
                "breaking",
                subject,
                (*identity, "order"),
                field="fixed members",
                before=", ".join(m.name for m in olds if m.presence == "fixed"),
                after=", ".join(m.name for m in news if m.presence == "fixed"),
                paths=paths,
                where=where,
            )

    def switched(self, old: dictionary.Member, new: dictionary.Member) -> bool:
        """Whether two members of one AVP name readings of other copies,
        not one reading spelled two ways."""
        if old.avp is None or new.avp is None:
            return False
        was, now = self.old.avps[old.avp], self.new.avps[new.avp]
        return was.id != now.id and self.old.reading(was) != self.new.reading(now)

    def elements(
        self,
        old: dictionary.Command,
        new: dictionary.Command,
        subject: str,
        identity: tuple[Any, ...],
        where: Mapping[str, Where],
    ) -> None:
        """Information-element rows, matched by the AVPs each maps to (or its
        printed cell where it names none), the grouped AVP whose members
        their table describes and those the row is set off under. An
        element's name holds its citation, "(See 3GPP TS 29.229 [9])", which
        a document rewords."""

        def keyed(command: dictionary.Command) -> dict[tuple[Any, ...], Any]:
            found: dict[tuple[Any, ...], dictionary.Element] = {}
            for each in command.elements:
                key = (
                    each.within or "",
                    *each.parents,
                    *(each.avps or (each.printed or each.name or "",)),
                )
                while key in found:
                    key = (*key, "again")
                found[key] = each
            return found

        before, after = keyed(old), keyed(new)
        for key in sorted(before.keys() | after.keys()):
            was, now = before.get(key), after.get(key)
            element = now or was
            assert element is not None
            within = [*([element.within] if element.within else []), *element.parents]
            named = (
                f"{subject} element "
                + (", ".join(element.avps) or element.printed or element.name or "")
                + (f" within {' > '.join(within)}" if within else "")
            )
            element_where = {
                "old": None if was is None else _element_where(was),
                "new": None if now is None else _element_where(now),
            }
            if was is None or now is None:
                self.add(
                    "element-added" if was is None else "element-removed",
                    "editorial",
                    named,
                    (*identity, "element", *key),
                    before=None if was is None else str(was.category),
                    after=None if now is None else str(now.category),
                    where=element_where,
                )
            if was is not None and now is not None and was.name != now.name:
                self.add(
                    "element-renamed",
                    "editorial",
                    named,
                    (*identity, "element", *key),
                    before=was.name,
                    after=now.name,
                    where=element_where,
                )
            if was is not None and now is not None and was.category != now.category:
                self.add(
                    "element-category",
                    "breaking"
                    if ast.Category.MANDATORY in (was.category, now.category)
                    else "compatible",
                    named,
                    (*identity, "element", *key),
                    field="category",
                    before=str(was.category),
                    after=str(now.category),
                    where=element_where,
                )

    # AVPs.

    def avps(self) -> None:
        """Readings by `id` and the document defining them, and each also with
        every reading of the other side through the same copies (`_matched`);
        any other is removed or added, a hole closed or opened beside it."""
        for identity in sorted(self.old.readings.keys() | self.new.readings.keys()):
            olds = sorted(self.old.readings.get(identity, []), key=lambda avp: avp.id)
            news = sorted(self.new.readings.get(identity, []), key=lambda avp: avp.id)
            pairs, gone, came = _matched(
                olds,
                news,
                lambda avp: (avp.id, avp.defined_in),
                (self.old.reading, self.new.reading),
            )
            for old in gone:
                self.add(
                    "avp-removed",
                    "breaking",
                    _avp_subject(old),
                    ("avp", old.id),
                    old=self.old.where_avp(old),
                    paths=self.old.paths.get(old.id, ()),
                )
            for new in came:
                self.add(
                    "avp-added",
                    "compatible",
                    _avp_subject(new),
                    ("avp", new.id),
                    new=self.new.where_avp(new),
                    paths=self.new.paths.get(new.id, ()),
                )
            # A reading compared with two names the other's.
            twice = Counter(new.id for _, new in pairs)
            for old, new in pairs:
                self.avp(
                    old, new, old if twice[new.id] > 1 and old.id != new.id else new
                )

    def avp(
        self, old: dictionary.Avp, new: dictionary.Avp, named: dictionary.Avp
    ) -> None:
        subject = _avp_subject(named)
        key = ("avp", named.id)
        paths = self.new.paths.get(new.id, ())

        def add(
            kind: Kind, impact: Impact, stated: str | None = None, **fields: Any
        ) -> None:
            where = {
                "old": self.old.where_avp(old, stated),
                "new": self.new.where_avp(new, stated),
            }
            self.add(kind, impact, subject, key, paths=paths, where=where, **fields)

        if old.name != new.name:
            add("avp-renamed", "editorial", before=old.name, after=new.name)
        if old.kind != new.kind:
            add("avp-kind", "breaking", before=old.kind, after=new.kind)
        if old.data_type != new.data_type:
            add(
                "avp-type",
                "breaking" if old.basic_type != new.basic_type else "compatible",
                "data_type",
                field="data type",
                before=old.data_type,
                after=new.data_type,
            )
        for flag in ast.AvpFlag:
            was = _flags(old.flag_rules, flag)
            now = _flags(new.flag_rules, flag)
            if was != now:
                add(
                    "avp-flags",
                    "breaking"
                    if flag in (ast.AvpFlag.MANDATORY, ast.AvpFlag.VENDOR)
                    else "compatible",
                    "flag_rules",
                    field=f"{flag} bit",
                    before=was,
                    after=now,
                )
        if old.may_encrypt != new.may_encrypt:
            add(
                "avp-encrypt",
                "editorial",
                "flag_rules",
                before=str(old.may_encrypt),
                after=str(new.may_encrypt),
            )
        where = {"old": self.old.where_avp(old), "new": self.new.where_avp(new)}
        self.members(old.members, new.members, subject, key, where, paths or [subject])
        self.values(old, new, subject, key, where, paths)

    def values(
        self,
        old: dictionary.Avp,
        new: dictionary.Avp,
        subject: str,
        key: tuple[Any, ...],
        where: Mapping[str, Where],
        paths: Sequence[str],
    ) -> None:
        """An enumerated AVP's values by number, their descriptions, its
        ranges and the reference naming where its values are defined. A
        value voided is that, and not also a void range added."""
        olds, news = old.values, new.values
        before = {v.value: v for v in olds if v.kind == "value"}
        after = {v.value: v for v in news if v.kind == "value"}
        voided = [v for v in news if v.kind in ("void", "reserved")]

        def withdrawn(number: int | None) -> bool:
            return number is not None and any(
                v.first is not None
                and v.last is not None
                and v.first <= number <= v.last
                for v in voided
            )

        def add(kind: Kind, impact: Impact, **fields: Any) -> None:
            self.add(kind, impact, subject, key, paths=paths, where=where, **fields)

        gone: set[int] = set()
        came: set[int] = set()
        for number in sorted(
            number for number in before.keys() | after.keys() if number is not None
        ):
            was, now = before.get(number), after.get(number)
            field = f"value {number}"
            if was is not None and now is None:
                gone.add(number)
                add(
                    "value-voided" if withdrawn(number) else "value-removed",
                    "breaking",
                    field=field,
                    before=_value_text(was),
                )
            elif was is None and now is not None:
                came.add(number)
                add("value-added", "compatible", field=field, after=_value_text(now))
            elif was is not None and now is not None:
                if was.name != now.name:
                    add(
                        "value-renamed",
                        "editorial",
                        field=field,
                        before=was.name,
                        after=now.name,
                    )
                if was.description != now.description:
                    add(
                        "value-renamed",
                        "editorial",
                        field=f"{field} description",
                        before=was.description,
                        after=now.description,
                    )

        def changed(
            values: Sequence[dictionary.Value],
            others: Sequence[dictionary.Value],
            counted: set[int],
        ) -> bool:
            """Whether `values` hold a range `others` do not, other than a void
            or reserved one holding only values counted above."""
            left = Counter(_value_text(v) for v in others if v.kind != "value")
            for v in values:
                if v.kind == "value":
                    continue
                if left[_value_text(v)]:
                    left[_value_text(v)] -= 1
                elif not (
                    v.kind in ("void", "reserved")
                    and v.first is not None
                    and v.last is not None
                    and v.last - v.first < len(counted)
                    and all(n in counted for n in range(v.first, v.last + 1))
                ):
                    return True
            return False

        if changed(news, olds, gone) or changed(olds, news, came):
            add(
                "value-range",
                "compatible",
                field="ranges",
                before=", ".join(
                    sorted(_value_text(v) for v in olds if v.kind != "value")
                )
                or None,
                after=", ".join(
                    sorted(_value_text(v) for v in news if v.kind != "value")
                )
                or None,
            )
        if old.values_source != new.values_source:
            add(
                "value-renamed",
                "editorial",
                field="values source",
                before=old.values_source,
                after=new.values_source,
            )

    # Value tables, constraints and holes.

    def value_tables(self) -> None:
        """Tables by kind, AVP, vendor, document, application and feature
        list, then by the copy printing them (`by_copy`), and within those
        by rows, clause and the most rows shared (`_paired`); rows by
        number."""

        def grouped(
            built: dictionary.Dictionary,
        ) -> dict[tuple[Any, ...], list[dictionary.ValueTable]]:
            found: dict[tuple[Any, ...], list[dictionary.ValueTable]] = {}
            for table in built.value_tables:
                found.setdefault(
                    (
                        table.kind,
                        table.avp,
                        table.vendor_id,
                        table.reference,
                        table.application,
                        table.feature_list_id,
                    ),
                    [],
                ).append(table)
            return found

        before, after = grouped(self.old.built), grouped(self.new.built)
        for key in sorted(before.keys() | after.keys(), key=repr):
            for olds, news in self.by_copy(
                key[3],
                before.get(key, []),
                after.get(key, []),
                lambda side, table: side.copy(table.reference, table.version),
            ):
                pairs, gone, came = _paired(
                    olds,
                    news,
                    [lambda t: (t.section, _rows(t)), _rows, lambda t: t.section],
                    similar=lambda a, b: len(set(_rows(a)) & set(_rows(b))),
                )
                for was, now in [
                    *pairs,
                    *((t, None) for t in gone),
                    *((None, t) for t in came),
                ]:
                    self.value_table(was, now, ("table", *key))

    def value_table(
        self,
        was: dictionary.ValueTable | None,
        now: dictionary.ValueTable | None,
        key: tuple[Any, ...],
    ) -> None:
        table = now or was
        assert table is not None
        subject = f"{table.kind} {table.avp} in {table.reference}" + (
            f" ({table.application})" if table.application else ""
        )
        where = {
            "old": None if was is None else _table_where(was),
            "new": None if now is None else _table_where(now),
        }
        rows_before = {row.value: row for row in was.rows} if was else {}
        rows_after = {row.value: row for row in now.rows} if now else {}
        for number in sorted(rows_before.keys() | rows_after.keys()):
            old_row, new_row = rows_before.get(number), rows_after.get(number)
            field = f"{number}"
            if old_row is None and new_row is not None:
                self.add(
                    "row-added",
                    "compatible",
                    subject,
                    key,
                    field=field,
                    after=new_row.name,
                    where=where,
                )
            elif new_row is None and old_row is not None:
                self.add(
                    "row-removed",
                    "breaking",
                    subject,
                    key,
                    field=field,
                    before=old_row.name,
                    where=where,
                )
            elif (
                old_row is not None
                and new_row is not None
                and (old_row.name, old_row.mark) != (new_row.name, new_row.mark)
            ):
                self.add(
                    "row-renamed",
                    "editorial",
                    subject,
                    key,
                    field=field,
                    before=old_row.name + (f" {old_row.mark}" if old_row.mark else ""),
                    after=new_row.name + (f" {new_row.mark}" if new_row.mark else ""),
                    where=where,
                )

    def constraints(self) -> None:
        """The constraints the dictionary lists, those no command carries as
        its own."""
        self.constraint_sets(self.old.built.constraints, self.new.built.constraints)

    def constraint_sets(
        self,
        olds: Sequence[dictionary.Constraint],
        news: Sequence[dictionary.Constraint],
        command: str | None = None,
        identity: tuple[Any, ...] = (),
    ) -> None:
        """Interpreted constraints, grouped by document, AVP and scope, then by
        the copy stating them (`by_copy`), and within those matched by
        clause and readings, then by the most quotes and rules shared
        (`_paired`): two blocks on one AVP in one scope from two clauses are
        two constraints. `command` names the command or `<answer-message>`
        carrying them, with its `identity`, which match already: its blocks
        are grouped without the command's name and clauses."""

        def scoped(
            constraints: Sequence[dictionary.Constraint],
        ) -> dict[tuple[Any, ...], list[dictionary.Constraint]]:
            found: dict[tuple[Any, ...], list[dictionary.Constraint]] = {}
            for c in constraints:
                found.setdefault(
                    (
                        c.reference,
                        c.avp,
                        *(
                            ()
                            if command is not None
                            else (
                                c.command,
                                c.application_id,
                                c.command_section,
                                c.request_section,
                            )
                        ),
                        c.within,
                        c.messages,
                        *((c.within_path,) if c.within_path else ()),
                    ),
                    [],
                ).append(c)
            return found

        before, after = scoped(olds), scoped(news)
        for key in sorted(before.keys() | after.keys(), key=repr):
            for were, are in self.by_copy(
                key[0],
                before.get(key, []),
                after.get(key, []),
                lambda side, c: side.copy(c.reference, c.version),
            ):
                pairs, gone, came = _paired(
                    were,
                    are,
                    [
                        lambda c: (c.section, _constraint_content(c)),
                        _constraint_content,
                        lambda c: c.section,
                    ],
                    similar=_constraint_shared,
                )
                for was, now in [
                    *pairs,
                    *((c, None) for c in gone),
                    *((None, c) for c in came),
                ]:
                    self.constraint(was, now, (*identity, "constraint", *key), command)

    def constraint_paths(
        self, constraint: dictionary.Constraint, side: _Side, command: str | None
    ) -> list[str]:
        """The command paths reaching the readings carrying `constraint`,
        those of `command` where it names one."""
        found: list[str] = []
        for avp in constraint.avp_ids:
            for path in side.paths.get(avp, ()):
                if (command is None or path.startswith(f"{command} >")) and (
                    path not in found
                ):
                    found.append(path)
        return found or ([command] if command is not None else [])

    def constraint(
        self,
        was: dictionary.Constraint | None,
        now: dictionary.Constraint | None,
        key: tuple[Any, ...],
        command: str | None = None,
    ) -> None:
        """One constraint's readings, matched by their quotes and rules, and
        each reading's rules: a rule added, removed, turned into another or
        moved to another reading, and a reading's quotes or its `partial`
        changed, is a change each; a reading added or removed is its rules,
        its quotes and its `partial`."""
        constraint = now or was
        assert constraint is not None
        scope = command or constraint.command or constraint.within
        if constraint.within_path:
            scope = f"{scope} > {'/'.join(constraint.within_path)}"
        if constraint.messages is not None:
            scope = f"every {constraint.messages[:-1]}" + (
                f" ({command})" if command else ""
            )
        subject = constraint.avp + (f" in {scope}" if scope else "")
        where = {
            "old": None if was is None else _constraint_where(was),
            "new": None if now is None else _constraint_where(now),
        }
        identity = (*key, constraint.section)
        paths = (
            self.constraint_paths(now, self.new, command)
            if now is not None
            else self.constraint_paths(constraint, self.old, command)
        )

        def add(kind: Kind, impact: Impact, **fields: Any) -> None:
            self.add(
                kind, impact, subject, identity, where=where, paths=paths, **fields
            )

        pairs, gone, came = _paired(
            () if was is None else was.readings,
            () if now is None else now.readings,
            [_reading_content, lambda r: r.quotes, _reading_rules],
            similar=_reading_shared,
        )
        # Each reading pair with the rules it drops and puts.
        readings: list[
            tuple[
                dictionary.Reading | None,
                dictionary.Reading | None,
                list[str],
                list[str],
            ]
        ] = []
        for old, new in [
            *pairs,
            *((reading, None) for reading in gone),
            *((None, reading) for reading in came),
        ]:
            rules_before = Counter(_reading_rules(old))
            rules_after = Counter(_reading_rules(new))
            readings.append(
                (
                    old,
                    new,
                    sorted((rules_before - rules_after).elements()),
                    sorted((rules_after - rules_before).elements()),
                )
            )
        # A rule one reading drops and another puts is a rule moved between
        # them, which checks the same: one change, naming both readings.
        for source in readings:
            for rule in list(source[2]):
                target = next(
                    (t for t in readings if t is not source and rule in t[3]), None
                )
                if target is None:
                    continue
                source[2].remove(rule)
                target[3].remove(rule)
                assert source[0] is not None and target[1] is not None
                add(
                    "constraint-changed",
                    "editorial",
                    field="reading",
                    before=_placed(source[0], rule),
                    after=_placed(target[1], rule),
                )
        for old, new, dropped, put in readings:
            # One rule of a reading turned into another, of the same kind
            # first, is one change.
            turned: list[tuple[str, str]] = []
            if old is not None and new is not None:
                for same_kind in (True, False):
                    for rule in list(dropped):
                        other = next(
                            (
                                each
                                for each in put
                                if not same_kind or _rule_kind(each) == _rule_kind(rule)
                            ),
                            None,
                        )
                        if other is not None:
                            turned.append((rule, other))
                            dropped.remove(rule)
                            put.remove(other)
            for rule, other in turned:
                add(
                    "constraint-changed",
                    _turned(rule, other),
                    field="rule",
                    before=rule,
                    after=other,
                )
            for rule in put:
                add("constraint-added", _read(rule), after=rule)
            for rule in dropped:
                add("constraint-removed", _read(rule), before=rule)
            if old is None or new is None:
                reading = old or new
                assert reading is not None
                kind: Kind = "constraint-added" if old is None else "constraint-removed"
                text = " / ".join(reading.quotes)
                add(
                    kind,
                    "editorial",
                    field="quotes",
                    before=None if old is None else text,
                    after=None if new is None else text,
                )
                if reading.partial:
                    add(
                        kind,
                        "editorial",
                        field="partial",
                        before=None if old is None else "true",
                        after=None if new is None else "true",
                    )
                continue
            if old.quotes != new.quotes:
                add(
                    "constraint-changed",
                    "editorial",
                    field="quotes",
                    before=" / ".join(old.quotes),
                    after=" / ".join(new.quotes),
                )
            if old.partial != new.partial:
                add(
                    "constraint-changed",
                    "editorial",
                    field="partial",
                    before=str(old.partial).lower(),
                    after=str(new.partial).lower(),
                )

    def holes(self) -> None:
        """Holes by document and name, then by the copy leaving them
        (`by_copy`): a name left a hole in two copies is two holes. A hole
        both sides leave is compared: each field it misses (`requirement`)
        and the type and flag rules it states; one stating another code or
        vendor is removed and added."""

        def grouped(
            built: dictionary.Dictionary,
        ) -> dict[tuple[str, str], list[dictionary.Hole]]:
            found: dict[tuple[str, str], list[dictionary.Hole]] = {}
            for hole in built.holes:
                found.setdefault((hole.reference, hole.name), []).append(hole)
            return found

        before, after = grouped(self.old.built), grouped(self.new.built)
        for key in sorted(before.keys() | after.keys()):
            for olds, news in self.by_copy(
                key[0],
                before.get(key, []),
                after.get(key, []),
                lambda side, hole: side.copy(hole.reference, hole.version),
            ):
                for index in range(max(len(olds), len(news))):
                    self.hole(
                        olds[index] if index < len(olds) else None,
                        news[index] if index < len(news) else None,
                        key,
                    )

    def hole(
        self,
        was: dictionary.Hole | None,
        now: dictionary.Hole | None,
        key: tuple[str, str],
    ) -> None:
        hole = now or was
        assert hole is not None
        subject = f"{hole.name} in {hole.reference}"
        where = {
            "old": None if was is None else _hole_where(was),
            "new": None if now is None else _hole_where(now),
        }
        if (
            was is not None
            and now is not None
            and any(
                None not in (a, b) and a != b
                for a, b in ((was.vendor_id, now.vendor_id), (was.code, now.code))
            )
        ):
            self.hole(was, None, key)
            self.hole(None, now, key)
            return
        if was is None or now is None:
            self.add(
                "hole-added" if was is None else "hole-removed",
                "breaking" if was is None else "compatible",
                subject,
                ("hole", *key),
                field="missing",
                before=None if was is None else ", ".join(was.missing),
                after=None if now is None else ", ".join(now.missing),
                where=where,
            )
            return
        for missing in sorted(set(was.missing) - set(now.missing)):
            self.add(
                "hole-removed",
                "compatible",
                subject,
                ("hole", *key),
                field="requirement",
                before=missing,
                where=where,
            )
        for missing in sorted(set(now.missing) - set(was.missing)):
            self.add(
                "hole-added",
                "breaking",
                subject,
                ("hole", *key),
                field="requirement",
                after=missing,
                where=where,
            )
        # A field one side misses is a requirement above.
        if None not in (was.data_type, now.data_type) and (
            was.data_type != now.data_type
        ):
            self.add(
                "avp-type",
                "breaking",
                subject,
                ("hole", *key),
                field="data type",
                before=None if was.data_type is None else str(was.data_type),
                after=None if now.data_type is None else str(now.data_type),
                where=where,
            )
        if None not in (was.flag_rules, now.flag_rules) and (
            was.flag_rules != now.flag_rules
        ):
            for flag in ast.AvpFlag:
                rules = [
                    None if each is None else _flags(each, flag)
                    for each in (was.flag_rules, now.flag_rules)
                ]
                if rules[0] != rules[1]:
                    self.add(
                        "avp-flags",
                        "breaking"
                        if flag in (ast.AvpFlag.MANDATORY, ast.AvpFlag.VENDOR)
                        else "compatible",
                        subject,
                        ("hole", *key),
                        field=f"{flag} bit",
                        before=rules[0],
                        after=rules[1],
                        where=where,
                    )


def _avp_subject(avp: dictionary.Avp) -> str:
    """The AVP by name and `id`: `vendor:code` for the defining reading, the
    reading's document and citation after it for another."""
    return f"{avp.name} ({avp.id})"


def _member_text(member: dictionary.Member) -> str:
    return f"{member.presence} {_occurs(member)}"


def _code_text(
    code: dictionary.ResultCode,
    was: dictionary.ResultCode | None,
    now: dictionary.ResultCode | None,
) -> str:
    """A code's number, and its vendor where the two sides' differ."""
    text = str(code.value)
    if was is not None and now is not None and was.vendor_id != now.vendor_id:
        text += f" (vendor {code.vendor_id})"
    return text


def _copy_order(copy: _Copy) -> tuple[str, tuple[int, ...]]:
    return (copy[0], _version_order(copy[1]))


def _application_where(application: dictionary.Application) -> Where:
    return Where(
        reference=application.reference,
        version=application.version,
        section=application.clause,
    )


def _command_where(
    application: dictionary.Application, command: dictionary.Command
) -> Where:
    return Where(
        reference=command.defined_in,
        version=application.version
        if command.defined_in == application.reference
        else None,
        section=command.section,
    )


def _answer_where(answer: dictionary.AnswerMessage) -> Where:
    return Where(
        reference=answer.defined_in,
        version=answer.defined_version,
        section=answer.section,
    )


def _element_where(element: dictionary.Element) -> Where:
    return Where(
        reference=element.reference, version=element.version, section=element.section
    )


def _code_where(code: dictionary.ResultCode) -> Where:
    return Where(reference=code.reference, version=code.version, section=code.section)


def _table_where(table: dictionary.ValueTable) -> Where:
    return Where(
        reference=table.reference, version=table.version, section=table.section
    )


def _hole_where(hole: dictionary.Hole) -> Where:
    return Where(reference=hole.reference, version=hole.version, section=hole.section)


def _constraint_where(constraint: dictionary.Constraint) -> Where:
    return Where(
        reference=constraint.reference,
        version=constraint.version,
        section=constraint.section,
    )


def _rows(table: dictionary.ValueTable) -> tuple[tuple[Any, ...], ...]:
    return tuple(sorted((row.value, row.name, row.mark or "") for row in table.rows))


def _listed(constraint: dictionary.Constraint) -> tuple[Any, ...]:
    """A constraint holding in every answer or request as the dictionary
    lists it once, and as an `<answer-message>` carries it."""
    return (
        constraint.reference,
        constraint.version,
        constraint.section,
        constraint.avp,
        constraint.messages,
        _constraint_content(constraint),
    )


def _text_only(rule: str) -> bool:
    return _rule_kind(rule) == "text-only"


def _read(rule: str) -> Impact:
    """A rule read or dropped: compatible, a `text-only` one editorial."""
    return "editorial" if _text_only(rule) else "compatible"


def _turned(rule: str, other: str) -> Impact:
    """One rule turned into another: breaking, since the new one checks what
    the old did not; turned into `text-only`, a rule dropped; between two
    `text-only` ones, editorial."""
    if _text_only(other):
        return "editorial" if _text_only(rule) else "compatible"
    return "breaking"


def _placed(reading: dictionary.Reading, rule: str) -> str:
    """A rule as one reading holds it, for a rule moved between readings."""
    return json.dumps(
        {"quotes": list(reading.quotes), "rule": json.loads(rule)}, sort_keys=True
    )


def _constraint_rules(constraint: dictionary.Constraint | None) -> Counter[str]:
    """Each rule of `constraint`, as `_rule_text`, as often as its readings
    hold it."""
    if constraint is None:
        return Counter()
    return Counter(
        _rule_text(rule) for reading in constraint.readings for rule in reading.rules
    )


def _reading_rules(reading: dictionary.Reading | None) -> tuple[str, ...]:
    if reading is None:
        return ()
    return tuple(sorted(_rule_text(rule) for rule in reading.rules))


def _reading_content(reading: dictionary.Reading) -> tuple[Any, ...]:
    return (reading.quotes, _reading_rules(reading), reading.partial)


def _reading_shared(old: dictionary.Reading, new: dictionary.Reading) -> int:
    """How many quotes and rules two readings share."""
    return len(set(old.quotes) & set(new.quotes)) + sum(
        (Counter(_reading_rules(old)) & Counter(_reading_rules(new))).values()
    )


def _constraint_content(constraint: dictionary.Constraint) -> tuple[Any, ...]:
    """A constraint's readings in no order: the comparison of two pairs them
    by their content."""
    return tuple(sorted(_reading_content(reading) for reading in constraint.readings))


def _constraint_shared(old: dictionary.Constraint, new: dictionary.Constraint) -> int:
    """How many quotes and rules two constraints share."""
    return sum(
        len(set(a.quotes) & set(b.quotes)) for a in old.readings for b in new.readings
    ) + sum((_constraint_rules(old) & _constraint_rules(new)).values())


def _rule_kind(rule: str) -> str:
    return json.loads(rule)["kind"]


# How many of either side `_assigned` pairs exactly; with more on both sides,
# the closest pairs first.
_EXACT = 10


def _paired[T](
    olds: Sequence[T],
    news: Sequence[T],
    keys: Sequence[Callable[[T], Any]],
    *,
    similar: Callable[[T, T], int] | None = None,
) -> tuple[list[tuple[T, T]], list[T], list[T]]:
    """`olds` and `news` paired, and those of each side left unpaired. By each
    of `keys` in turn, each unpaired old pairs with the first unpaired new the
    key finds equal; then, with `similar`, those left so that the pairs
    share the most in all (`_assigned`), each pair sharing something."""
    left_old, left_new = list(olds), list(news)
    pairs: list[tuple[T, T]] = []
    for key in keys:
        found = [key(new) for new in left_new]
        kept = []
        for old in left_old:
            wanted = key(old)
            index = next((i for i, each in enumerate(found) if each == wanted), None)
            if index is None:
                kept.append(old)
            else:
                pairs.append((old, left_new.pop(index)))
                found.pop(index)
        left_old = kept
    if similar is not None and left_old and left_new:
        chosen = _assigned(
            [[similar(old, new) for new in left_new] for old in left_old]
        )
        pairs += [(left_old[i], left_new[j]) for i, j in chosen]
        taken_old = {i for i, _ in chosen}
        taken_new = {j for _, j in chosen}
        left_old = [old for i, old in enumerate(left_old) if i not in taken_old]
        left_new = [new for j, new in enumerate(left_new) if j not in taken_new]
    return pairs, left_old, left_new


def _assigned(scores: Sequence[Sequence[int]]) -> list[tuple[int, int]]:
    """The rows and columns of `scores` paired, each once, each pair scoring
    above nothing, so that the scores paired add up to the most: one pair's
    best match may not take a better one from another. Exact with at most
    `_EXACT` on one side; else the highest scores first."""
    rows = len(scores)
    columns = len(scores[0]) if rows else 0
    if not rows or not columns:
        return []
    if columns > _EXACT and rows <= _EXACT:
        flipped = [[scores[r][c] for r in range(rows)] for c in range(columns)]
        return sorted((r, c) for c, r in _assigned(flipped))
    if columns > _EXACT:
        found: list[tuple[int, int]] = []
        for _, r, c in sorted(
            (-scores[r][c], r, c)
            for r in range(rows)
            for c in range(columns)
            if scores[r][c] > 0
        ):
            if all(r != i and c != j for i, j in found):
                found.append((r, c))
        return sorted(found)
    # The best pairs of the rows so far, by the columns they take.
    best: dict[int, tuple[int, tuple[tuple[int, int], ...]]] = {0: (0, ())}
    for r in range(rows):
        following = dict(best)
        for taken, (total, chosen) in best.items():
            for c in range(columns):
                if scores[r][c] > 0 and not taken & 1 << c:
                    candidate = (total + scores[r][c], (*chosen, (r, c)))
                    held = following.get(taken | 1 << c)
                    if held is None or candidate[0] > held[0]:
                        following[taken | 1 << c] = candidate
        best = following
    return list(max(best.values(), key=lambda each: each[0])[1])


# --- two models -----------------------------------------------------------


def diff(
    old: model.Model,
    new: model.Model,
    *,
    documents: Sequence[str] = (),
    application_ids: Sequence[int] = (),
    raw: tuple[Corpus, Corpus] | None = None,
    corpus_versions: tuple[str | None, str | None] = (None, None),
) -> Diff:
    """The changes from `old` to `new` in the dictionaries of `documents`
    and `application_ids` (`dictionary.build`; nothing selected is
    everything). With `raw`, each side's raw mirror, each change gets its
    `origin`: the raw models differ the same way, or the raw files' blocks
    in the clause stating it differ, or neither."""
    built_old = dictionary.build(
        old, documents=documents, application_ids=application_ids
    )
    built_new = dictionary.build(
        new, documents=documents, application_ids=application_ids
    )
    found = _Comparison(built_old, built_new).run()
    if raw is not None:
        raw_models = [
            model.Model.build(books, holes=model.HolePolicy.ANY) for books in raw
        ]
        keys = {
            each.key
            for each in _Comparison(
                *(
                    dictionary.build(
                        built, documents=documents, application_ids=application_ids
                    )
                    for built in raw_models
                )
            ).run()
        }
        clauses = [_clauses(books) for books in raw]
        found = [
            dataclasses.replace(
                each,
                change=each.change.model_copy(
                    update={
                        "origin": _origin(each, keys, clauses, built_old, built_new)
                    }
                ),
            )
            for each in found
        ]
    changes = tuple(each.change for each in _ordered(found))
    return Diff(
        format_version=FORMAT_VERSION,
        seanchai_version=__version__,
        old=_side(built_old, corpus_versions[0]),
        new=_side(built_new, corpus_versions[1]),
        counts={
            impact: sum(1 for change in changes if change.impact == impact)
            for impact in _IMPACTS
        },
        changes=changes,
    )


def _clauses(books: Corpus) -> dict[tuple[str, str], set[str]]:
    """Each newest copy's blocks by reference and clause, as JSON, pages
    left out."""
    found: dict[tuple[str, str], set[str]] = {}
    for entry in books.newest():
        for section in entry.spec.sections:
            found.setdefault((entry.reference, section.source.section), set()).add(
                json.dumps(
                    section.model_dump(mode="json", exclude={"source": {"page"}}),
                    sort_keys=True,
                )
            )
    return found


def _origin(
    found: _Found,
    raw: set[tuple[Any, ...]],
    clauses: Sequence[dict[tuple[str, str], set[str]]],
    old: dictionary.Dictionary,
    new: dictionary.Dictionary,
) -> Origin:
    """Whether the raw mirrors differ the same way: `corrections` where they
    do not, else `document` where the version of the document stating it
    moved and `extraction` where not.

    The raw diff answers where it sees the change, or another change to the
    same subject (then the raw files agree on this one). Where it sees nothing
    of the subject, as an information-element row only a correction ties to
    its command, the raw blocks of the clauses stating it answer."""
    if found.key not in raw:
        subjects = {key[1:-3] for key in raw}
        places = {
            (where.reference, where.section)
            for where in (found.change.old, found.change.new)
            if where is not None and where.section is not None
        }
        if found.key[1:-3] in subjects or all(
            clauses[0].get(place) == clauses[1].get(place) for place in places
        ):
            return "corrections"
    where = found.change.new or found.change.old
    reference = None if where is None else where.reference
    versions = [
        {
            document.version
            for document in side.resolved
            if document.reference == reference
        }
        for side in (old, new)
    ]
    return "extraction" if versions[0] == versions[1] else "document"


def _side(built: dictionary.Dictionary, corpus_version: str | None) -> Side:
    selected = set(built.documents) or {
        application.reference for application in built.applications
    }
    return Side(
        corpus_version=corpus_version,
        release=built.release,
        documents=tuple(
            document for document in built.resolved if document.reference in selected
        ),
    )


# --- a file in place of a corpus's copy -------------------------------------


def overlay(base: Corpus, files: Iterable[Path], *, raw: bool = False) -> Corpus:
    """`base` reading each of `files` in place of its copies of the same
    document in that release or later, as a corpus holding an older version
    would. Rules keyed by a replaced copy are read as the file's, and the
    record of holes is dropped, since it speaks for the copies replaced: build
    the model with `HolePolicy.ANY`."""
    from .dad import parser

    added = []
    for path in files:
        added.append(
            Entry(path=path, spec=parser.parse(path.read_text(encoding="utf-8")))
        )
    replaced: dict[tuple[str, str], str] = {}
    entries = []
    for entry in base:
        overriding = next(
            (
                each
                for each in added
                if each.reference == entry.reference
                and _release(entry.spec.version) >= _release(each.spec.version)
            ),
            None,
        )
        if overriding is None:
            entries.append(entry)
        else:
            replaced[entry.reference, entry.spec.version or ""] = (
                overriding.spec.version or ""
            )
    del raw  # Raw or not, the files are read as given.
    return Corpus(
        [*entries, *added],
        rules=_rekeyed(base.rules, replaced),
        interfaces=base.interfaces,
    )


def _release(version: str | None) -> int:
    if version is None:
        return 0
    head = version.split(".")[0]
    return int(head) if head.isdigit() else 0


def _rekeyed(rules: Rules, replaced: Mapping[tuple[str, str], str]) -> Rules:
    """`rules` with every entry a replaced copy keys moved to its replacement."""

    def moved[V](entries: Mapping[tuple[str, str, str], V]) -> dict:
        return {
            (citing, replaced.get((citing, version), version), cited): value
            for (citing, version, cited), value in entries.items()
        }

    return dataclasses.replace(
        rules,
        cited_versions=moved(rules.cited_versions),
        latest_editions=moved(rules.latest_editions),
        cited_revisions=moved(rules.cited_revisions),
        stand_ins=moved(rules.stand_ins),
        release_stand_ins=moved(rules.release_stand_ins),
        release_fills=moved(rules.release_fills),
    )


# --- output -----------------------------------------------------------------


def render(found: Diff) -> str:
    """The human report: a summary line, then each impact's changes."""
    lines = [
        f"{_sides_text(found.old, found.new)}: "
        + ", ".join(f"{found.counts.get(i, 0)} {i}" for i in _IMPACTS)
    ]
    for impact in _IMPACTS:
        changes = [c for c in found.changes if c.impact == impact]
        if not changes:
            continue
        lines += ["", impact]
        for change in changes:
            lines.append(f"  {change.kind:<18} {_change_text(change)}")
            for path in change.paths[:3]:
                lines.append(f"      at {path}")
            if len(change.paths) > 3:
                lines.append(f"      and {len(change.paths) - 3} more paths")
    return "\n".join(lines) + "\n"


# How many documents at another version the summary line names; more are
# counted. `--json` lists every side's documents.
_NAMED = 5


def _sides_text(old: Side, new: Side) -> str:
    """Both sides for the summary line: two releases, or two corpora, by name
    with the documents read at another version, else each side's
    documents."""
    if (
        old.release is not None
        and new.release is not None
        and old.release != new.release
    ):
        names = f"Release {old.release} -> Release {new.release}"
    elif old.corpus_version is not None and new.corpus_version is not None:
        names = f"corpus {old.corpus_version} -> corpus {new.corpus_version}"
    else:
        return f"{_side_text(old)} -> {_side_text(new)}"
    versions: dict[str, tuple[list[str], list[str]]] = {}
    for index, side in enumerate((old, new)):
        for document in side.documents:
            versions.setdefault(document.reference, ([], []))[index].append(
                document.version or "-"
            )
    moved = {
        reference: (", ".join(sorted(before)) or "-", ", ".join(sorted(after)) or "-")
        for reference, (before, after) in versions.items()
        if sorted(before) != sorted(after)
    }
    if not moved:
        return names
    if len(moved) > _NAMED:
        return f"{names}, {len(moved)} documents at another version"
    return (
        names
        + ", "
        + ", ".join(
            f"{reference} {before} -> {after}"
            for reference, (before, after) in sorted(moved.items())
        )
    )


def _side_text(side: Side) -> str:
    return (
        ", ".join(
            document.reference
            + ("" if document.version is None else f" {document.version}")
            for document in side.documents
        )
        or "nothing"
    )


def _change_text(change: Change) -> str:
    text = change.subject
    if change.field:
        text += f" {change.field}"
    if change.before is not None or change.after is not None:
        text += f": {change.before or '-'} -> {change.after or '-'}"
    where = change.new or change.old
    notes: list[str] = [change.origin] if change.origin else []
    if where is not None and where.section:
        notes.append(f"{where.reference} {where.section}")
    return text + (f"  [{', '.join(notes)}]" if notes else "")


def json_schema() -> dict[str, Any]:
    """The JSON Schema of `Diff`."""
    _, schema = models_json_schema([(Diff, "serialization")], title="seanchai diff")
    return schema


def dumps(found: Diff) -> str:
    """`found` as JSON, indented, keys sorted."""
    return (
        json.dumps(
            found.model_dump(mode="json"), ensure_ascii=False, sort_keys=True, indent=1
        )
        + "\n"
    )
