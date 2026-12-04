"""The model compiled to a `RuleSet`: documents, prints, readings, bodies,
every interpreted rule's binding and class, the rules left out and why, and
the flag entries of each print (APPLICABILITY-2 3.1). Step 2 builds it in
shadow: nothing reads it but its tests and the explain dump."""

from __future__ import annotations

import dataclasses
from collections import defaultdict
from collections.abc import Iterable, Sequence

from .. import corpus, dictionary, model
from ..dad import ast
from . import _classify, _flags, _sources
from ._ir import (
    Authority,
    Body,
    Document,
    FlagEntry,
    Identity,
    Locator,
    Omitted,
    OmittedReason,
    Print,
    Reading,
    Root,
    Rule,
    RuleSet,
    Slot,
    Where,
)

BASE_PROTOCOL = ast.BASE_PROTOCOL
# The kinds a rule holds on its holder's run, not on each instance of its
# subject: presence and counts.
_ON_HOLDER = frozenset(
    {"present-if", "absent-if", "present", "absent", "occurs", "unique"}
)
_ROOTS = {
    ast.Root.REQUEST: Root.REQUEST,
    ast.Root.MESSAGE: Root.MESSAGE,
    ast.Root.HEADER: Root.HEADER,
}


def _blockless(block: model.Constraint) -> model.Constraint:
    """`block` as its document holds it, without what a command's copy adds
    (the request's clause)."""
    return dataclasses.replace(block, request_section=None)


class _Compiler:
    def __init__(
        self,
        books: corpus.Corpus,
        resolved: model.Model,
        registry: _sources.Registry,
    ) -> None:
        self.books = books
        self.model = resolved
        self.registry = registry
        self.readings: list[Reading] = []
        self.reading_of: dict[str, int] = {}
        self.bodies: list[Body] = []
        self.body_of: dict[Body, int] = {}
        self.rules: list[Rule] = []
        self.rule_of: dict[Locator, int] = {}
        self.omitted: dict[Locator, Omitted] = {}
        self.attached: dict[Locator, set[int]] = defaultdict(set)
        self._blocks: dict[
            tuple[str, str | None], dict[str, list[model.Constraint]]
        ] = {}
        self._definitions: dict[Identity, str | None] = {}

    # --- blocks and rules -------------------------------------------------

    def locate(self, block: model.Constraint) -> str:
        """`block`'s "<section>#<n>" among its copy's blocks of that clause."""
        key = (block.reference, block.version)
        if key not in self._blocks:
            clauses: dict[str, list[model.Constraint]] = defaultdict(list)
            for each in self.model.constraints(block.reference, version=block.version):
                clauses[each.section].append(_blockless(each))
            self._blocks[key] = clauses
        plain = _blockless(block)
        for n, each in enumerate(self._blocks[key].get(block.section, ())):
            if each == plain:
                return f"{block.section}#{n}"
        return f"{block.section}#?"

    def defining(self, identity: Identity) -> str | None:
        if identity not in self._definitions:
            found = self.model.definition(identity)
            self._definitions[identity] = None if found is None else found.defined_in
        return self._definitions[identity]

    def name(
        self, block: model.Constraint, name: str, also: str | None = None
    ) -> Identity | None:
        """`name` as `block`'s document reads it; else as `also`, the
        document of the print the block is attached to, reads it (a
        companion's block, TS 29.228's on TS 29.229's commands, reads the
        command's names); else the one identity the corpus gives the name."""
        avp = self.model.resolve(block.reference, name, version=block.version)
        if avp is None and also is not None:
            avp = self.model.resolve(also, name)
        if avp is not None:
            return avp.identity
        identities = {each.identity for each in self.model.readings(name)}
        return identities.pop() if len(identities) == 1 else None

    def block_rules(
        self,
        block: model.Constraint,
        holder: Identity | None,
        also: str | None = None,
    ) -> list[int]:
        """The ids of `block`'s rules, compiling each the first time; `also`
        is the document of the print it is attached to."""
        where = self.locate(block)
        found = []
        subject = self.name(block, block.avp, also)
        for index, rule in enumerate(block.rules):
            locator = Locator(block.reference, block.version, where, index)
            if locator in self.rule_of:
                found.append(self.rule_of[locator])
                continue
            if locator in self.omitted:
                continue
            reason = self.omit(block, rule, subject)
            if reason is not None:
                self.omitted[locator] = Omitted(locator, reason)
                continue
            assert subject is not None
            names = {block.avp: subject}
            scoped = (
                block.command is not None
                or block.within is not None
                or block.messages is not None
            )
            reads = {Root.SELF} if str(rule.kind) not in _ON_HOLDER else set()
            unresolved = False
            for reference in ast.references_of(rule):
                if reference.root is ast.Root.HEADER:
                    reads.add(Root.HEADER)
                    continue
                if reference.root is None:
                    reads.add(Root.SCOPE if scoped else Root.SELF)
                else:
                    reads.add(_ROOTS[reference.root])
                for step in reference.path:
                    if step not in names:
                        identity = self.name(block, step, also)
                        if identity is None:
                            unresolved = True
                            break
                        names[step] = identity
            if unresolved:
                self.omitted[locator] = Omitted(locator, "unresolved-name")
                continue
            authority = _classify.authority(block, rule, self.defining(subject))
            self.rule_of[locator] = len(self.rules)
            self.rules.append(
                Rule(
                    len(self.rules),
                    locator,
                    subject,
                    str(rule.kind),
                    Where(authority, block.reference, None, block.application_id),
                    "holder" if str(rule.kind) in _ON_HOLDER else "subject",
                    holder,
                    frozenset(reads),
                    ast.reads_request(rule),
                    names,
                )
            )
            found.append(self.rule_of[locator])
        return found

    def omit(
        self,
        block: model.Constraint,
        rule: ast.ConstraintRule,
        subject: Identity | None,
    ) -> OmittedReason | None:
        if str(rule.kind) == "text-only":
            return "text-only"
        if str(rule.kind) == "default":
            return "default"
        if subject is None:
            return "unresolved-name"
        del block
        return None

    # --- readings and bodies ------------------------------------------------

    def body(
        self,
        members: Sequence[model.Member],
        rules: Iterable[int] = (),
    ) -> int:
        slots = []
        wildcard = None
        for member in members:
            maximum = -1 if member.max_occurs is None else member.max_occurs
            if member.avp is None and member.hole is None and member.name == "AVP":
                wildcard = (member.min_occurs, maximum)
                continue
            avp = member.avp
            slots.append(
                Slot(
                    None if avp is None else avp.identity,
                    None if avp is None else self.reading(avp),
                    member.name,
                    member.rule.presence.value,
                    member.min_occurs,
                    maximum,
                    None
                    if member.hole is None
                    else ",".join(each.value for each in member.hole.missing),
                )
            )
        made = Body(tuple(slots), wildcard, tuple(sorted(set(rules))))
        if made not in self.body_of:
            self.body_of[made] = len(self.bodies)
            self.bodies.append(made)
        return self.body_of[made]

    def reading(self, avp: model.Avp) -> int:
        key = dictionary.avp_id(self.model, avp)
        if key in self.reading_of:
            return self.reading_of[key]
        index = len(self.readings)
        self.reading_of[key] = index
        # A placeholder while its body, which may hold it, is compiled.
        self.readings.append(
            Reading(
                index,
                key,
                avp.identity,
                avp.name,
                avp.defined_in,
                avp.read_through,
                avp.data_type,
                None,
                (),
            )
        )
        rules = [
            rule for block in avp.constraints for rule in self.block_rules(block, None)
        ]
        body = None
        if isinstance(avp, model.Grouped):
            inner = [
                rule
                for block in avp.member_constraints
                for rule in self.block_rules(
                    block, avp.identity if block.within is not None else None
                )
            ]
            body = self.body(avp.members, inner)
        self.readings[index] = dataclasses.replace(
            self.readings[index], body=body, rules=tuple(rules)
        )
        return index


def _attached(
    compiler: _Compiler,
    blocks: Iterable[model.Constraint],
    at: int,
    document: str,
):
    """The ids of `blocks`' rules, recorded as attached to print `at`; the
    path rules apart, with their paths."""
    top, pathed = [], []
    for block in blocks:
        holder = None
        path: tuple[Identity, ...] = ()
        if block.within_path:
            steps = [compiler.name(block, each, document) for each in block.within_path]
            if all(each is not None for each in steps):
                path = tuple(each for each in steps if each is not None)
                holder = path[-1]
        for rule in compiler.block_rules(block, holder, document):
            compiler.attached[compiler.rules[rule].locator].add(at)
            if block.within_path:
                pathed.append((path, rule))
            else:
                top.append(rule)
    return tuple(top), tuple(pathed)


def build(
    books: corpus.Corpus,
    resolved: model.Model,
    registry: _sources.Registry | None = None,
) -> RuleSet:
    """The rule set of the whole corpus `resolved` was built from."""
    registry = registry or _sources.registry()
    compiler = _Compiler(books, resolved, registry)
    everything = dictionary.every_reading(resolved)
    for avp in sorted(everything, key=lambda each: dictionary.avp_id(resolved, each)):
        compiler.reading(avp)
    documents = []
    messages: list[tuple[model.Application, model.Message]] = []
    for reference in resolved.references():
        applications = resolved.applications(reference)
        documents.append(
            Document(
                reference,
                resolved.version(reference),
                frozenset(
                    each.application_id
                    for each in applications
                    if each.application_id is not None
                ),
                any(each.messages for each in applications),
            )
        )
        messages.extend(
            (application, message)
            for application in applications
            for message in application.messages
        )
    # The error forms: each document's `<answer-message>`, by its key.
    answers: dict[tuple[str, str, str], model.AnswerMessage] = {}
    form_of: dict[str, tuple[str, str, str]] = {}
    for reference in resolved.references():
        answer = resolved.answer_message(reference)
        if answer is not None:
            key = (answer.defined_in, answer.section, answer.read_through)
            form_of[reference] = key
            answers.setdefault(key, answer)
    anchors = {
        reference: _flags.anchors(resolved, registry, reference)
        for reference in resolved.references()
    }
    places = []
    drafts = []
    for index, (application, message) in enumerate(messages):
        top, pathed = _attached(
            compiler, message.constraints, index, message.defined_in
        )
        places.append(
            _flags.PrintPlace(
                index,
                message.defined_in,
                message.section,
                message.command_code,
                message.is_request,
                _flags.listed(message.avps, anchors[message.defined_in]),
            )
        )
        drafts.append((application, message, top, pathed))
    # The rules every answer's error form holds, attached to every answer of
    # a document taking the form.
    forms: dict[tuple[str, str, str], int] = {}
    for key, answer in answers.items():
        answering = [
            index
            for index, (_, message) in enumerate(messages)
            if not message.is_request and form_of.get(message.defined_in) == key
        ]
        held = [
            rule
            for block in answer.constraints
            for rule in compiler.block_rules(block, None)
        ]
        for rule in held:
            compiler.attached[compiler.rules[rule].locator].update(answering)
        forms[key] = compiler.body(answer.avps, held)
    rows = _flags.read_rows(books, resolved, places, registry)
    resolver = _flags.Resolver(rows, resolved)
    admitted = _admitted(compiler, resolved)
    prints = []
    by_key: dict[tuple[int | None, int, bool], list[int]] = defaultdict(list)
    for index, (application, message, top, pathed) in enumerate(drafts):
        flags: dict[Identity, tuple[FlagEntry, ...]] = _flags.entries(
            resolver, places[index]
        )
        prints.append(
            Print(
                index,
                message.defined_in,
                application.version or resolved.version(message.defined_in),
                message.section,
                message.name,
                message.command_code,
                message.is_request,
                ast.CommandFlag.PROXIABLE in message.flags,
                message.header_application_id,
                frozenset(
                    {message.defined_in}
                    | {element.reference for element in message.elements}
                ),
                compiler.body(message.avps),
                None
                if message.is_request or message.defined_in not in form_of
                else forms[form_of[message.defined_in]],
                top,
                pathed,
                flags,
                admitted.get(message.defined_in, {}),
            )
        )
        by_key[message.application_id, message.command_code, message.is_request].append(
            index
        )
    rules = [
        dataclasses.replace(
            rule,
            where=dataclasses.replace(
                rule.where, prints=frozenset(compiler.attached.get(rule.locator, ()))
            ),
        )
        if rule.where.authority is Authority.ATTACHED
        else rule
        for rule in compiler.rules
    ]
    types: dict[Identity, set[ast.DataType]] = defaultdict(set)
    for avp in everything:
        types[avp.identity].add(avp.data_type)
    defaults = {}
    for identity in types:
        found = resolved.definition(identity)
        if found is not None:
            defaults[identity] = compiler.reading(found)
    base = form_of.get(BASE_PROTOCOL)
    return RuleSet(
        documents=tuple(documents),
        prints=tuple(prints),
        readings=tuple(compiler.readings),
        bodies=tuple(compiler.bodies),
        rules=tuple(rules),
        omitted=tuple(sorted(compiler.omitted.values(), key=lambda each: each.locator)),
        rows=tuple(rows.all()),
        defaults=defaults,
        contested=frozenset(
            identity for identity, found in types.items() if len(found) > 1
        ),
        base_error_form=None if base is None else forms[base],
        by_key={key: tuple(found) for key, found in by_key.items()},
        sources_used=frozenset(rows.used),
    )


def _admitted(
    compiler: _Compiler, resolved: model.Model
) -> dict[str, dict[Identity, int]]:
    """Per document, the reading a `* [ AVP ]` occurrence of an identity is
    held to where it is not the definition's: the document's own meaning of
    a name it defines, tabulates or re-uses."""
    found: dict[str, dict[Identity, int]] = {}
    for reference in resolved.references():
        mine = {}
        for avp in resolved.avps(reference):
            definition = resolved.definition(avp.identity)
            if definition is not None and dictionary.avp_id(
                resolved, avp
            ) != dictionary.avp_id(resolved, definition):
                mine[avp.identity] = compiler.reading(avp)
        if mine:
            found[reference] = mine
    return found
