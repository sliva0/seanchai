"""The model compiled to a `RuleSet`: documents, prints, readings, bodies,
every interpreted rule's binding and class, the rules left out and why, and
the flag entries of each print (APPLICABILITY-2 3.1). Step 2 builds it in
shadow: nothing reads it but its tests and the explain dump."""

from __future__ import annotations

import dataclasses
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence

from .. import corpus, dictionary, model
from ..dad import ast
from . import _classify, _flags, _lower, _sources
from ._ir import (
    Authority,
    BlockKey,
    Body,
    Document,
    ErrorForm,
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
    ValueSet,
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


# A run a name is read in: its explicit slots by the name they print.
type _Run = Mapping[str, model.Avp]


def _run(members: Sequence[model.Member]) -> _Run:
    return {member.name: member.avp for member in members if member.avp is not None}


def _members(avp: model.Avp | None) -> _Run | None:
    return _run(avp.members) if isinstance(avp, model.Grouped) else None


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
        lowering: _lower.Lowering | None = None,
    ) -> None:
        self.books = books
        self.model = resolved
        self.registry = registry
        # Where given, each rule's check (`_lower`); a rule it cannot lower
        # is omitted with its reason.
        self.lowering = lowering
        # The error forms each ATTACHED rule is attached to.
        self.form_attached: dict[int, set[int]] = defaultdict(set)
        self.readings: list[Reading] = []
        self.reading_of: dict[str, int] = {}
        self.bodies: list[Body] = []
        self.body_of: dict[Body, int] = {}
        self.rules: list[Rule] = []
        # A rule per binding: one locator read in two contexts that bind its
        # names apart is two rules.
        self.rule_of: dict[tuple, int] = {}
        self.omitted: dict[tuple[Locator, OmittedReason], Omitted] = {}
        self.attached: dict[int, set[int]] = defaultdict(set)
        # Each compiled rule's class, by block and index (`RuleSet.classes`).
        self.classes: dict[tuple[BlockKey, int], set[Authority]] = defaultdict(set)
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
        self,
        block: model.Constraint,
        name: str,
        also: str | None = None,
        run: _Run | None = None,
    ) -> model.Avp | None:
        """`name` as the run it is read in lists it (`run`, the body of the
        command, the request or the grouped AVP the block's scope selects);
        else as `block`'s document reads it; else as `also`, the document of
        the print the block is attached to, reads it (a companion's block,
        TS 29.228's on TS 29.229's commands, reads the command's names).
        None where none of them does: no identity is guessed from the
        corpus."""
        if run is not None and name in run:
            return run[name]
        avp = self.model.resolve(block.reference, name, version=block.version)
        if avp is None and also is not None:
            avp = self.model.resolve(also, name)
        return avp

    def omit_at(self, locator: Locator, reason: OmittedReason) -> None:
        self.omitted.setdefault((locator, reason), Omitted(locator, reason))

    def block_rules(
        self,
        block: model.Constraint,
        holder: Identity | None,
        also: str | None = None,
        *,
        scope: _Run | None = None,
        message: _Run | None = None,
        request: _Run | None = None,
        request_body: int | None = None,
        printed: tuple[str, str | None] | None = None,
    ) -> list[int]:
        """The ids of `block`'s rules bound in a context: `also` is the
        document of the print it is attached to, `printed` that document
        and its version (None for its newest copy), whose feature lists a
        feature's name is read in where the block's document prints none
        (`dictionary.feature_bit`); `scope` the run its
        unrooted names are read in (the grouped AVP of `; Within:`, the
        command's body), `message` and `request` those of `@message/` and
        `@request/`, `request_body` the request's body. Each path is bound
        step by step, a selector's tests
        in the members of their step and a `members` rule's names in the
        subject's (`Rule.paths`). A rule whose names its context does not
        resolve is omitted there; one bound apart in two contexts is two
        rules."""
        where = self.locate(block)
        found = []
        scoped = (
            block.command is not None
            or block.within is not None
            or block.messages is not None
        )
        subject_avp = self.name(block, block.avp, also, scope if scoped else None)
        subject = None if subject_avp is None else subject_avp.identity
        for index, rule in enumerate(block.rules):
            locator = Locator(block.reference, block.version, where, index)
            reason = self.omit(block, rule, subject)
            if reason is not None:
                self.omit_at(locator, reason)
                continue
            assert subject is not None
            reads = {Root.SELF} if str(rule.kind) not in _ON_HOLDER else set()
            paths = self.paths(
                block,
                rule,
                subject_avp,
                also,
                reads,
                scoped=scoped,
                scope=scope,
                message=message,
                request=request,
            )
            if paths is None:
                self.omit_at(locator, "unresolved-name")
                continue
            reads_request = ast.reads_request(rule)
            request_section = block.request_section if reads_request else None
            asked_body = request_body if reads_request else None
            check = None
            if self.lowering is not None:
                assert subject_avp is not None
                try:
                    check = self.lower(
                        block,
                        rule,
                        subject_avp,
                        also,
                        scoped=scoped,
                        scope=scope,
                        message=message,
                        request=request,
                        printed=printed,
                    )
                except _lower.Unlowered as missed:
                    self.omit_at(locator, missed.reason)
                    continue
            # One rule per effective check: two contexts binding a rule's
            # names to readings whose types or values differ give two
            # (REVIEW-C B3), the lowered check carrying both.
            key = (
                locator,
                subject,
                holder,
                tuple(sorted(paths.items())),
                request_section,
                asked_body,
                check,
            )
            if key in self.rule_of:
                found.append(self.rule_of[key])
                continue
            authority = _classify.authority(block, rule, self.defining(subject))
            self.classes[_classify.block_key(block), index].add(authority)
            self.rule_of[key] = len(self.rules)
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
                    paths,
                    request_section,
                    check,
                    asked_body,
                )
            )
            found.append(self.rule_of[key])
        return found

    def paths(
        self,
        block: model.Constraint,
        rule: ast.ConstraintRule,
        subject: model.Avp | None,
        also: str | None,
        reads: set[Root],
        *,
        scoped: bool,
        scope: _Run | None,
        message: _Run | None,
        request: _Run | None,
    ) -> dict[str, tuple[Identity, ...]] | None:
        """Every path `rule` reads, as written, with the identity of each
        step, adding to `reads` the roots it reads; None where a name is
        not resolved in the run it is read in."""
        assert subject is not None
        paths: dict[str, tuple[Identity, ...]] = {block.avp: (subject.identity,)}
        for reference in ast.references_of(rule):
            if reference.root is ast.Root.HEADER:
                reads.add(Root.HEADER)
                continue
            if reference.root is None:
                reads.add(Root.SCOPE if scoped else Root.SELF)
                run = scope if scoped else _members(subject)
                written = ""
            else:
                reads.add(_ROOTS[reference.root])
                run = request if reference.root is ast.Root.REQUEST else message
                written = f"{reference.root}/"
            selected = {each.step: each.tests for each in reference.where}
            steps: list[Identity] = []
            for at, step in enumerate(reference.path):
                avp = self.name(block, step, also, run)
                if avp is None:
                    return None
                steps.append(avp.identity)
                written += step
                run = _members(avp)
                for test in selected.get(at, ()):
                    member = self.name(block, test.avp, also, run)
                    if member is None:
                        return None
                    paths[f"{written}[{test.avp}]"] = (*steps, member.identity)
                written += "/"
            paths[written.removesuffix("/")] = tuple(steps)
        if isinstance(rule, ast.MembersRule):
            for name in rule.members:
                member = self.name(block, name, also, _members(subject))
                if member is None:
                    return None
                paths[f"{block.avp}/{name}"] = (subject.identity, member.identity)
        return paths

    def lower(
        self,
        block: model.Constraint,
        rule: ast.ConstraintRule,
        subject: model.Avp,
        also: str | None,
        *,
        scoped: bool,
        scope: _Run | None,
        message: _Run | None,
        request: _Run | None,
        printed: tuple[str, str | None] | None = None,
    ) -> _lower.Check:
        """`rule`'s check, its names read as `block_rules` binds them."""
        assert self.lowering is not None

        def first(root: ast.Root | None, name: str) -> model.Avp | None:
            if root is None:
                run = scope if scoped else _members(subject)
            elif root is ast.Root.REQUEST:
                run = request
            else:
                run = message
            return self.name(block, name, also, run)

        def member(avp: model.Avp, name: str) -> model.Avp | None:
            return self.name(block, name, also, _members(avp))

        return self.lowering.lower(
            block, rule, subject, first, member, scoped=scoped, printed=printed
        )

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
                    f"{member.hole.document}/{member.hole.name}"
                    if member.hole is not None
                    else "undefined"
                    if avp is None
                    else None,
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
                    block,
                    avp.identity if block.within is not None else None,
                    scope=_run(avp.members) if block.within is not None else None,
                )
            ]
            body = self.body(avp.members, inner)
        self.readings[index] = dataclasses.replace(
            self.readings[index], body=body, rules=tuple(rules)
        )
        return index


def _attached(
    compiler: _Compiler,
    message: model.Message,
    at: int,
    requests: Mapping[tuple[str, str], model.Message],
    paired: model.Message | None,
):
    """The ids of `message`'s rules, bound in its body and recorded as
    attached to print `at`; the path rules apart, with their paths. A rule
    reading the request is bound in the request its block names
    (`; Request-Section:`, REVIEW-B S7), else in `paired`, the one request
    the answer's document prints for its code and application. A block whose
    `; Within:` path the body does not resolve is omitted there."""
    top, pathed = [], []
    document = message.defined_in
    body = _run(message.avps)
    for block in message.constraints:
        request = paired
        if block.request_section is not None:
            request = requests.get((document, block.request_section))
        asked = None if request is None else _run(request.avps)
        asked_body = None if request is None else compiler.body(request.avps)
        holder = None
        path: tuple[Identity, ...] = ()
        scope: _Run | None = body
        if block.within_path:
            steps = []
            for each in block.within_path:
                avp = compiler.name(block, each, document, scope)
                if avp is None:
                    break
                steps.append(avp.identity)
                scope = _members(avp)
            if len(steps) != len(block.within_path):
                where = compiler.locate(block)
                for index in range(len(block.rules)):
                    compiler.omit_at(
                        Locator(block.reference, block.version, where, index),
                        "unresolved-name",
                    )
                continue
            path = tuple(steps)
            holder = path[-1]
        for rule in compiler.block_rules(
            block,
            holder,
            document,
            scope=scope,
            message=body,
            request=asked,
            request_body=asked_body,
            printed=(document, message.version),
        ):
            compiler.attached[rule].add(at)
            if block.within_path:
                pathed.append((path, rule))
            else:
                top.append(rule)
    return tuple(top), tuple(pathed)


def build(
    books: corpus.Corpus,
    resolved: model.Model,
    registry: _sources.Registry | None = None,
    *,
    lowering: _lower.Lowering | None = None,
) -> RuleSet:
    """The rule set of the whole corpus `resolved` was built from. With
    `lowering`, each rule carries its check (`Rule.check`), and a rule the
    core cannot check is omitted with its reason."""
    registry = registry or _sources.registry()
    compiler = _Compiler(books, resolved, registry, lowering)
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
    requests = {
        (message.defined_in, message.section): message
        for _, message in messages
        if message.is_request
    }
    # Per answer's document, code and application, the requests printed
    # for it: one pairs with a block naming no `; Request-Section:`.
    asking: dict[tuple[str, int, int | None], list[model.Message]] = defaultdict(list)
    for _, message in messages:
        if message.is_request:
            key = (message.defined_in, message.command_code, message.application_id)
            asking[key].append(message)
    for index, (application, message) in enumerate(messages):
        paired = None
        if not message.is_request:
            found = asking.get(
                (message.defined_in, message.command_code, message.application_id), []
            )
            paired = found[0] if len(found) == 1 else None
        top, pathed = _attached(compiler, message, index, requests, paired)
        positions, defining, bodies, clauses, unadopted = _flags.listed(
            message.avps,
            anchors[message.defined_in],
            message.defined_in,
            _flags.selections(resolved, registry, message.defined_in, message.section),
        )
        places.append(
            _flags.PrintPlace(
                index,
                message.defined_in,
                message.section,
                message.command_code,
                message.is_request,
                positions,
                defining,
                bodies,
                clauses,
                unadopted,
            )
        )
        drafts.append((application, message, top, pathed))
    # The error forms, each with the rules its blocks attach to it: apart
    # from the prints' (REVIEW-B B2), held on an E-bit answer alone.
    forms: dict[tuple[str, str, str], int] = {}
    error_forms: list[ErrorForm] = []
    for key, answer in answers.items():
        form = _run(answer.avps)
        held = tuple(
            dict.fromkeys(
                rule
                for block in answer.constraints
                for rule in compiler.block_rules(
                    block, None, answer.defined_in, scope=form, message=form
                )
            )
        )
        forms[key] = len(error_forms)
        for rule in held:
            compiler.form_attached[rule].add(forms[key])
        error_forms.append(
            ErrorForm(
                forms[key],
                answer.defined_in,
                answer.section,
                compiler.body(answer.avps),
                held,
            )
        )
    rows = _flags.read_rows(books, resolved, places, registry)
    resolver = _flags.Resolver(rows, resolved, books, registry)
    # Each error form's flag entries, in no print (REVIEW-E B1): what the
    # defining rows say of the AVPs it lists.
    form_avps = {forms[key]: answer.avps for key, answer in answers.items()}
    error_forms = [
        dataclasses.replace(
            form,
            flags=_flags.entries(
                resolver, _form_place(-1, form.document, form_avps[form.id], anchors)
            ),
        )
        for form in error_forms
    ]
    base = form_of.get(BASE_PROTOCOL)
    base_form = None if base is None else forms[base]
    admitted = _admitted(compiler, resolved)
    prints = []
    by_key: dict[tuple[int | None, int, bool], list[int]] = defaultdict(list)
    for index, (application, message, top, pathed) in enumerate(drafts):
        flags: dict[Identity, tuple[FlagEntry, ...]] = _flags.entries(
            resolver, places[index]
        )
        error_form = (
            None
            if message.is_request or message.defined_in not in form_of
            else forms[form_of[message.defined_in]]
        )
        # An E-bit answer's form placed in this print: the print's
        # document's rows and the defining ones over what that form lists.
        held_form = error_form if error_form is not None else base_form
        error_flags = (
            {}
            if message.is_request or held_form is None
            else _flags.entries(
                resolver,
                _form_place(index, message.defined_in, form_avps[held_form], anchors),
            )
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
                compiler.body(message.avps),
                error_form,
                top,
                pathed,
                flags,
                admitted.get(message.defined_in, {}),
                message.application_id,
                error_flags,
            )
        )
        by_key[message.application_id, message.command_code, message.is_request].append(
            index
        )
    rules = [
        dataclasses.replace(
            rule,
            where=dataclasses.replace(
                rule.where,
                prints=frozenset(compiler.attached.get(rule.id, ())),
                forms=frozenset(compiler.form_attached.get(rule.id, ())),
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
    values = _values(resolved, everything, registry)
    return RuleSet(
        documents=tuple(documents),
        prints=tuple(prints),
        readings=tuple(compiler.readings),
        bodies=tuple(compiler.bodies),
        rules=tuple(rules),
        omitted=tuple(
            sorted(
                compiler.omitted.values(),
                key=lambda each: (each.locator, each.reason),
            )
        ),
        rows=tuple(rows.all()),
        defaults=defaults,
        contested=frozenset(
            identity for identity, found in types.items() if len(found) > 1
        ),
        base_error_form=base_form,
        error_forms=tuple(error_forms),
        by_key={key: tuple(found) for key, found in by_key.items()},
        sources_used=frozenset(rows.used)
        | frozenset(each.name for each in values.values()),
        untargeted=tuple(sorted(rows.untargeted, key=str)),
        values=values,
        classes={key: frozenset(found) for key, found in compiler.classes.items()},
    )


def _form_place(
    print_id: int,
    document: str,
    avps: Iterable[model.Member],
    anchors: Mapping[str, frozenset[Identity]],
) -> _flags.PrintPlace:
    """An error form's body as flag resolution reads it: in the print
    `print_id` of `document` (-1: in none), its listed positions the
    form's."""
    positions, defining, bodies, clauses, _ = _flags.listed(
        avps, anchors.get(document, frozenset()), document
    )
    return _flags.PrintPlace(
        print_id, document, "", 0, False, positions, defining, bodies, clauses
    )


def _values(
    resolved: model.Model,
    everything: Iterable[model.Avp],
    registry: _sources.Registry,
) -> dict[Identity, ValueSet]:
    """The registry's `[[values]]` entries, each on the identity its
    document defines `avp` as, of the edition held: the definition's values
    and those of every reading of the identity a document extending it
    defines."""
    found: dict[Identity, ValueSet] = {}
    for entry in registry.values:
        if entry.edition != resolved.version(entry.document):
            continue
        definition = resolved.resolve(entry.document, entry.avp)
        if not isinstance(definition, model.Enumerated):
            raise model.ModelError(
                f"{entry.name}: {entry.document} defines no Enumerated {entry.avp}"
            )
        numbers = set(_numbers(definition))
        for avp in everything:
            if (
                avp.identity == definition.identity
                and avp.defined_in in entry.extended_by
                and isinstance(avp, model.Enumerated)
            ):
                numbers.update(_numbers(avp))
        found[definition.identity] = ValueSet(
            frozenset(numbers), entry.open, entry.document, entry.cites, entry.name
        )
    return found


def _numbers(avp: model.Enumerated) -> Iterable[int]:
    return (each.value for each in avp.values if isinstance(each, ast.EnumValue))


def _admitted(
    compiler: _Compiler, resolved: model.Model
) -> dict[str, dict[Identity, int]]:
    """Per document, the reading a `* [ AVP ]` occurrence of an identity is
    held to where it is not the definition's: the document's own meaning of
    a name it defines, tabulates or re-uses, else of a name its commands
    list, as it resolves it through the documents it cites (RFC 4072's
    Framed-IPX-Network is its [NASREQ]'s, RFC 4005's: BUILD-D ruling 7)."""
    found: dict[str, dict[Identity, int]] = {}

    def differs(avp: model.Avp) -> bool:
        definition = resolved.definition(avp.identity)
        return definition is not None and dictionary.avp_id(
            resolved, avp
        ) != dictionary.avp_id(resolved, definition)

    for reference in resolved.references():
        mine = {}
        for avp in resolved.avps(reference):
            if differs(avp):
                mine[avp.identity] = compiler.reading(avp)
        held = {avp.identity for avp in resolved.avps(reference)}
        for name in sorted(_listed_names(resolved, reference)):
            try:
                avp = resolved.resolve(reference, name)
            except model.ModelError:
                continue
            if avp is None or avp.identity in held or avp.identity in mine:
                continue
            if differs(avp):
                mine[avp.identity] = compiler.reading(avp)
        if mine:
            found[reference] = mine
    return found


def _listed_names(resolved: model.Model, reference: str) -> set[str]:
    """Every name the commands of `reference` list, at any depth."""
    names: set[str] = set()
    seen: set[int] = set()

    def walk(members: Sequence[model.Member]) -> None:
        for member in members:
            if member.avp is None:
                continue
            names.add(member.name)
            if isinstance(member.avp, model.Grouped) and id(member.avp) not in seen:
                seen.add(id(member.avp))
                walk(member.avp.members)

    for application in resolved.applications(reference):
        for message in application.messages:
            walk(message.avps)
    return names
