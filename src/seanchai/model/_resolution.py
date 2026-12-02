"""`_Resolver`, `Model`'s base: indexes the corpus per copy and resolves
names.

A name's readings are tried in order: the local definition, the re-used
origin, the local AVP-table row, the `; Bases:` documents, and last an
`Undefined AVP` block. The first reading wins and later ones fill only
what it leaves unstated. docs/consumers.md describes the order for
consumers.
"""

from __future__ import annotations

import difflib
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path

from .. import corpus, oracle
from ..corpus import Missing
from ..dad import ast
from ._draft import _Draft
from ._errors import ModelError
from ._flags import _overlay, _stated
from ._types import (
    Alias,
    Avp,
    Constraint,
    Enumerated,
    Grouped,
    Hole,
    Member,
    Placeholder,
    Supplied,
    SupplyKey,
    Undefined,
    UndefinedPolicy,
    ValueTable,
    _identity,
    _placed,
    is_cut,
)
from ._view import _folded, _View

# Marks a resolution stack entry as an `Alias` being followed, beside the
# `(path, name)` entries of the names being resolved.
_ALIASED = object()


def _names_beside(
    constraint: Constraint, roots: Iterable[ast.Root | None] = (None,)
) -> set[str]:
    """The name `constraint` is on and those its rules' paths from `roots`
    start at, its own siblings where not given."""
    return {constraint.avp} | {
        reference.path[0]
        for rule in constraint.rules
        for reference in ast.references_of(rule)
        if reference.root in roots
    }


class _Resolver:
    """The corpus indexed per copy, with memoised resolution of every name.
    `Model.build` sets up the state; `Model`'s queries read it."""

    def _index(
        self,
        books: corpus.Corpus,
        wireshark: oracle.Oracle | None,
        undefined: UndefinedPolicy,
        supply: Mapping[SupplyKey, Supplied | Alias] | None,
    ) -> None:
        self._books = books
        self._wireshark = wireshark
        self._policy = undefined
        self._supply: dict[SupplyKey, Supplied | Alias] = dict(supply or {})
        self._known: dict[tuple[str, str], corpus.KnownHole] = (
            {} if books.record is None else books.record.at(books.release)
        )
        # Supplied readings, by the copy declaring the name, built once.
        self._supplied: dict[tuple[Path, str], Avp] = {}
        # One view per copy, and per reference the newest in the corpus's
        # release view, which every reference-level query answers from: the
        # corpus sorts candidates newest first. Any other copy (TS 32.299
        # V11.20.0, or Release 19's in a Release 18 view) is read only where
        # a citation resolves to it (`corpus.Corpus.resolution`).
        self._copies: dict[Path, _View] = {
            entry.path: _View.index(entry) for entry in books
        }
        self._views: dict[str, _View] = {
            entry.reference: self._copies[entry.path] for entry in books.newest()
        }
        self._spellings = {_folded(each): each for each in self._views}
        # Memo of resolved readings, keyed by the copy that reads the name.
        self._resolved: dict[tuple[Path, str], _Draft | None] = {}
        # The identity each reading still being resolved has settled, which
        # `_through` compares a cut member against: a key is resolved once,
        # so an entry is read only while its key is on the stack.
        self._settled: dict[tuple[Path, str], tuple[int, int]] = {}

    def references(self) -> tuple[str, ...]:
        """Every specification the model holds, spelled `TS29.229`, sorted.
        Queries accept any spelling: "TS 29.229", "ts29.229", "3GPP TS
        29.229"."""
        return tuple(sorted(self._views))

    def canonical(self, reference: str) -> str:
        """`reference` in canonical spelling (`TS29.229` for "ts 29.229").
        Raises `ModelError`, suggesting close matches, if none is held."""
        if reference in self._views:
            return reference
        folded = _folded(str(reference))
        found = self._spellings.get(folded)
        if found is not None:
            return found
        close = difflib.get_close_matches(folded, self._spellings, n=3)
        hint = (
            f"; did you mean {', '.join(self._spellings[each] for each in close)}?"
            if close
            else "; Model.references() lists what it holds"
        )
        raise ModelError(f"the corpus holds no copy of {reference}{hint}")

    def _tables(self, view: _View) -> list[ValueTable]:
        """`view`'s value tables, each in the vendor space of the AVP it
        numbers as `view` resolves it (`_placed`)."""
        placed = []
        for table in view.value_tables:
            found = self._final(view, table.avp)
            placed.append(_placed(table, getattr(found, "vendor_id", None)))
        return placed

    def _view(self, reference: str, version: str | None = None) -> _View:
        reference = self.canonical(reference)
        if version is None:
            return self._views[reference]
        for view in self._copies.values():
            if view.entry.reference == reference and view.entry.spec.version == version:
                return view
        held = ", ".join(self._books.versions(reference))
        raise ModelError(
            f"the corpus holds no copy of {reference} V{version}; it holds {held}"
        )

    # --- resolution ---------------------------------------------------------

    @staticmethod
    def _names(view: _View) -> dict[str, None]:
        """Every name `view` defines, tabulates, re-uses or declares
        undefined, in that order."""
        return dict.fromkeys(
            (*view.defined, *view.tabled, *view.reused, *view.undefined)
        )

    def _final(self, view: _View, name: str, stack: tuple = ()) -> Avp | Hole:
        draft = self._resolve(view, name, stack)
        if draft is None:
            return self._on_record(
                Hole(
                    view.entry.reference,
                    name,
                    (Missing.DEFINITION,),
                    version=self._older(view),
                )
            )
        found = draft.final
        if (
            isinstance(found, Hole)
            and found.undefined is not None
            and self._policy is UndefinedPolicy.SUPPLY
        ):
            answered = self._answered(found.undefined, stack)
            if answered is None:
                return self._on_record(found)
            if answered.supplied is not None and found.across_releases is not None:
                # The supplied definition is the declaring document's; the
                # citation that reached it is this reading's, as it is for
                # any field a reading takes across releases.
                return replace(answered, across_releases=found.across_releases)
            return answered
        return self._on_record(found) if isinstance(found, Hole) else found

    def _on_record(self, hole: Hole) -> Hole:
        """`hole` with its recorded reason, if the record lists it exactly."""
        entry = self._known.get((hole.document, hole.name))
        if entry is None or entry.missing != hole.missing:
            return hole
        return replace(hole, recorded=entry.reason)

    def _undefined_of(self, view: _View, block: ast.UndefinedAvp) -> Undefined:
        return Undefined(
            reference=view.entry.reference,
            name=block.name,
            section=block.source.section,
            page=block.source.page,
            note=block.note,
            cited_in=view.cited_in(block.name),
            version=self._older(view),
        )

    def _declaring(self, undefined: Undefined) -> _View:
        """The copy whose block `undefined` is."""
        return next(
            view
            for view in self._copies.values()
            if view.entry.reference == undefined.reference
            and self._older(view) == undefined.version
        )

    def _answer(self, undefined: Undefined) -> Supplied | Alias | None:
        """What `supply` says of a declared name, a document key first."""
        answer = self._supply.get((undefined.reference, undefined.name))
        return self._supply.get(undefined.name) if answer is None else answer

    def _answered(self, undefined: Undefined, stack: tuple) -> Avp | None:
        """`supply`'s answer for a declared name: the `Supplied` definition
        read in the declaring document, the AVP an `Alias` names, or None."""
        answer = self._answer(undefined)
        if answer is None:
            return None
        if isinstance(answer, Alias):
            # The stack carries each alias being followed, so one leading
            # back to a name already being answered is refused rather than
            # followed forever.
            mark = (_ALIASED, undefined.reference, undefined.version, undefined.name)
            if mark in stack:
                chain = [each for each in stack if each[0] is _ALIASED]
                cycle = [*chain[chain.index(mark) :], mark]
                raise ModelError(
                    "supply aliases form a cycle: "
                    + " -> ".join(f"{each[1]} {each[3]}" for each in cycle)
                )
            found = self._final(
                self._view(answer.reference), answer.name, (*stack, mark)
            )
            return found if isinstance(found, Avp) else None
        view = self._declaring(undefined)
        key = (view.entry.path, undefined.name)
        if key in self._supplied:
            return self._supplied[key]
        kind = {
            ast.DataType.GROUPED: Grouped,
            ast.DataType.ENUMERATED: Enumerated,
        }.get(answer.data_type, Avp)
        draft = _Draft(
            kind,
            undefined.name,
            undefined.reference,
            undefined.version,
            vendor_id=answer.vendor_id,
            vendor_stated=True,
            code=answer.code,
            data_type=answer.data_type,
            flag_rules=answer.flag_rules.columns(),
            may_encrypt=answer.may_encrypt,
            section=undefined.section,
            values=answer.values,
            supplied=answer.source,
        )
        if kind is Grouped:
            # A member that is itself declared undefined follows the
            # policy, and the name among its own members is cut.
            members = self._body(view, answer.members, (*stack, key))
            draft.members, draft.dropped = self._split(members)
        if self._wireshark is not None:
            draft.wireshark_name = self._wireshark.name_for(
                answer.vendor_id, answer.code, undefined.name, answer.data_type
            )
        found = draft.final
        assert isinstance(found, Avp)
        self._supplied[key] = found
        return found

    def _older(self, view: _View) -> str | None:
        """`view`'s version if it is a copy read only for citations, older or
        of a release after the one viewed; None for the copy in view."""
        if view is self._views[view.entry.reference]:
            return None
        return view.entry.spec.version

    def _document(self, view: _View) -> str:
        """`view`'s reference, spelled as `Hole.document`."""
        version = self._older(view)
        return view.entry.reference + ("" if version is None else f" V{version}")

    def _resolve(self, view: _View, name: str, stack: tuple) -> _Draft | None:
        key = (view.entry.path, name)
        if key in self._resolved:
            return self._resolved[key]
        if key in stack:
            # A grouped AVP among its own descendants. No real specification
            # does this; stopping here keeps a defective one from recursing.
            return None
        result = self._resolve_here(view, name, (*stack, key))
        self._resolved[key] = result
        return result

    def _resolve_here(self, view: _View, name: str, stack: tuple) -> _Draft | None:
        """The first reading in resolution order, filled from the later ones.

        For a re-used name, flag rules rank: the citing document's AVP-table
        cells (`_own_flags`), then the M-bit cell of its re-used row
        (`_own_m_bit`), then the other readings, which supply only flags left
        unplaced. A grouped AVP defined elsewhere keeps its defining body,
        but members this document describes are read through it
        (`_through`).
        """
        own = self._own_flags(view, name)
        own_encrypt = self._own_encrypt(view, name)
        m_bit = self._own_m_bit(view, name)
        found: _Draft | None = None
        for reading in self._readings(view, name, stack, own is None):
            found = reading if found is None else found.fill(reading)
            if found.complete or found.conflict is not None:
                break
        if found is not None and found.kind is not None:
            rules = found.flag_rules
            if m_bit is not None and (
                rules is not None or found.vendor_id == ast.IETF_VENDOR
            ):
                # Over an IETF reading stating no flags, RFC 6733's V rule
                # completes the M-bit (`_ietf_rules`); anywhere else an M
                # alone would complete rules nothing else states.
                rules = _overlay(m_bit, rules)
            if own is not None:
                rules = _overlay(own, rules)
            encrypt = found.may_encrypt if own_encrypt is None else own_encrypt
            completed = found.completed_by
            if (
                rules is not None
                and found.flag_rules is None
                and found.reference != view.entry.reference
            ):
                completed += ((Missing.FLAG_RULES, view.entry.reference),)
            found = replace(
                found,
                flag_rules=rules,
                may_encrypt=encrypt,
                completed_by=completed,
                read_through=(
                    self._document(view)
                    if rules != found.flag_rules or encrypt != found.may_encrypt
                    else found.read_through
                ),
            )
            if found.kind is Grouped and not isinstance(
                view.defined.get(name), ast.GroupedAvp
            ):
                self._settle(stack[-1], found.vendor_id, found.code)
                members = self._through(view, found.members, stack)
                if members != found.members:
                    found.read_through = self._document(view)
                found.members = members
        if found is not None and found.kind is Avp:
            tables = tuple(
                _placed(table, found.vendor_id)
                for table in view.value_tables
                if table.avp == found.name
            )
            found = replace(found, value_tables=tables or found.value_tables)
        if found is not None and found.kind is not None:
            # As value tables: the reading document's, or the origin's.
            own = tuple(
                each
                for each in view.constraints
                if each.avp == found.name
                and each.command is None
                and each.within is None
                and each.messages is None
            )
            # A block on a command's path holds in that command alone.
            members = tuple(
                each
                for each in view.constraints
                if each.within == found.name and each.command is None
            )
            printed = view.defined.get(name)
            if found.reference == view.entry.reference and isinstance(
                printed, ast.GroupedAvp
            ):
                # The document's own print: the blocks within the same AVP of
                # the documents it extends or that extend it hold here too.
                members += self._kin_members(
                    view, printed, {each.avp for each in members}
                )
            # A member the reading document reads is read as it says, the
            # origin's reading of it set aside; the origin's of the other
            # members stand: TS 32.299 reads Vendor-Id within RFC 6733's
            # Vendor-Specific-Application-Id, and RFC 6733's own rule on its
            # Auth-Application-Id holds there still.
            read = {each.avp for each in members}
            found = replace(
                found,
                constraints=own or found.constraints,
                member_constraints=(
                    *(
                        each
                        for each in found.member_constraints
                        if each.avp not in read
                    ),
                    *members,
                ),
            )
            if (own or members) and found.reference != view.entry.reference:
                # A document's readings of an AVP it re-uses hold where it
                # reads the AVP, not wherever the definition is read: TS
                # 29.272 clause 7.3.43 on RFC 4004's MIP-Home-Agent-Host
                # binds TS 29.272's S6a, not RFC 4004's AMR.
                found.read_through = self._document(view)
        if (
            found is not None
            and self._wireshark is not None
            and found.vendor_id is not None
            and found.code is not None
        ):
            # Looked up once the identity is final: a reading filled through
            # may take its code from the next document.
            wireshark_name = self._wireshark.name_for(
                found.vendor_id, found.code, found.name, found.data_type
            )
            found = replace(found, wireshark_name=wireshark_name)
        return found

    def _kin_members(
        self, view: _View, printed: ast.GroupedAvp, read: set[str]
    ) -> tuple[Constraint, ...]:
        """The blocks within `printed`, `view`'s document's own grouped AVP,
        that other documents printing the AVP of its code and vendor write:
        the document its re-used row names the AVP's origin and each it is
        built on (`; Bases:`), and each built on it, or naming it the origin,
        that defines no command, an extension of its AVPs, which every
        command carrying the AVP carries its members to. A member a nearer
        document reads, `view`'s own first, then its bases in order, sets
        aside the others' blocks on it: RFC 8581's SourceID within OC-OLR
        holds in RFC 7683's OC-OLR, which the applications re-use, and RFC
        4006's Tariff-Change-Usage within Multiple-Services-Credit-Control
        in TS 32.299's."""
        identity = (printed.code, printed.vendor_id or 0)

        def same(other: _View) -> bool:
            found = other.defined.get(printed.name)
            return (
                isinstance(found, ast.GroupedAvp)
                and found.defines
                and (found.code, found.vendor_id or 0) == identity
            )

        def extends(one: _View, other: _View) -> bool:
            # Built on it, or naming it the origin of the AVP it prints
            # again: TS 32.299's OC-OLR, its re-used row RFC 7683's.
            return other.entry.reference in (
                *one.entry.spec.bases,
                *filter(None, [one.reused.get(printed.name)]),
            )

        kin: list[_View] = []
        origin = view.reused.get(printed.name)
        for base in dict.fromkeys((*filter(None, [origin]), *view.entry.spec.bases)):
            cited, _ = self._cited(view, base)
            if cited is not None and cited is not view and same(cited):
                kin.append(cited)
        for reference in sorted(self._views):
            other = self._views[reference]
            if (
                other is not view
                and extends(other, view)
                and not other.messages
                and same(other)
                and other not in kin
            ):
                kin.append(other)
        found: list[Constraint] = []
        seen = set(read)
        for other in kin:
            theirs = [
                each
                for each in other.constraints
                if each.within == printed.name and each.command is None
            ]
            found.extend(
                each
                for each in theirs
                if each.avp not in seen and self._same_named(view, printed, other, each)
            )
            seen.update(each.avp for each in theirs)
        return tuple(found)

    def _same_named(
        self,
        view: _View,
        printed: ast.GroupedAvp,
        other: _View,
        constraint: Constraint,
    ) -> bool:
        """Whether the AVPs `constraint`, a block of `other` within the AVP
        `view` prints again as `printed`, is on and reads beside it are, where
        `printed` lists their names, the ones `other` means: a rule is on an
        AVP's vendor and code, which a name alone does not tell."""
        listed = {each.name for each in printed.avps}
        return all(
            mine is None or theirs is None or mine == theirs
            for name in listed & _names_beside(constraint)
            for mine in [self._printed_identity(view, name)]
            for theirs in [self._printed_identity(other, name)]
        )

    def _printed_identity(
        self, view: _View, name: str, seen: tuple[Path, ...] = ()
    ) -> tuple[int, int] | None:
        """The vendor and code `view` gives `name`, from its definition, its
        table, or the documents it re-uses the name from or is built on; None
        where none prints them. It resolves no body, so it may be asked while
        one is being resolved."""
        definition = view.defined.get(name)
        if definition is not None and definition.code is not None:
            return (definition.vendor_id or ast.IETF_VENDOR, definition.code)
        for row in view.tabled.get(name, ())[:1]:
            found = self._from_row(view, name, row, None)
            if found.vendor_id is not None and found.code is not None:
                return (found.vendor_id, found.code)
        origin = view.reused.get(name)
        for reference in (*filter(None, [origin]), *view.entry.spec.bases):
            cited, _ = self._cited(view, reference)
            if cited is not None and cited.entry.path not in (*seen, view.entry.path):
                theirs = self._printed_identity(cited, name, (*seen, view.entry.path))
                if theirs is not None:
                    return theirs
        return None

    def _own_flags(self, view: _View, name: str) -> ast.AvpFlagRules | None:
        """The flag rules `view`'s AVP-table rows state for a name it
        re-uses, or None if it re-uses no such name or the rows place no
        flag.

        RFC 6733 sections 4.1 and 4.5 leave flag rules to the using
        application, so the citing table's rules win over the origin's. Each
        flag is taken from the first row that places it. A file citing
        itself re-uses nothing."""
        rows = view.tabled.get(name)
        origin = view.reused.get(name)
        if origin is None or rows is None:
            return None
        if self._cited(view, origin)[0] is view:
            return None
        rules = rows[0].flag_rules
        for row in rows[1:]:
            rules = _overlay(rules, row.flag_rules)
        return rules if _stated(rules) else None

    def _own_encrypt(self, view: _View, name: str) -> bool | None:
        """The Encrypt cell of the first of `view`'s AVP-table rows for a name
        it re-uses that states one, or None. As the flag rules beside it
        (`_own_flags`), it belongs to the application using the AVP."""
        origin = view.reused.get(name)
        if origin is None or self._cited(view, origin)[0] is view:
            return None
        return next(
            (
                row.may_encrypt
                for row in view.tabled.get(name, ())
                if row.may_encrypt is not None
            ),
            None,
        )

    def _own_m_bit(self, view: _View, name: str) -> ast.AvpFlagRules | None:
        """The M rule from the first of `view`'s re-used rows for `name` whose
        M-bit cell states one, as flag rules placing M alone, or None.

        It outranks the origin's rule and ranks below `_own_flags`. Rows with
        a dash or blank cell, and rows citing `view` itself, are skipped."""
        for row in view.reused_rows.get(name, ()):
            if row.m_bit is None or self._cited(view, row.origin)[0] is view:
                continue
            if row.m_bit is ast.MBitOverride.MUST:
                return ast.AvpFlagRules(must=frozenset({ast.AvpFlag.MANDATORY}))
            return ast.AvpFlagRules(must_not=frozenset({ast.AvpFlag.MANDATORY}))
        return None

    def _through(
        self, view: _View, members: tuple[Member, ...], stack: tuple
    ) -> tuple[Member, ...]:
        """A body another document resolved, with each member `view` defines,
        tabulates or re-uses read through `view` instead, so `view`'s flag
        rules apply inside the grouped AVP too.

        A member is replaced only when `view`'s reading has the same known
        `(vendor-id, code)`; otherwise the defining document's reading stays,
        since a name alone is no identity. Nested grouped members are read
        the same way. A member already being resolved through `view` is cut
        as `_body` cuts it, but only if its settled identity (`_settled`)
        matches."""
        says = view.defined.keys() | view.tabled.keys() | view.reused.keys()
        read = []
        for member in members:
            mine = member
            if member.name in says:
                mine = self._member(view, member.rule, stack)
                identity = (
                    self._settled.get((view.entry.path, member.name))
                    if is_cut(mine)
                    else _identity(mine)
                )
                if identity is None or identity != _identity(member):
                    mine = member
            read.append(mine)
        return tuple(read)

    def _settle(
        self, key: tuple[Path, str], vendor_id: int | None, code: int | None
    ) -> None:
        """Record the identity of the reading under `key`, if known, before
        its members are read."""
        if vendor_id is not None and code is not None:
            self._settled[key] = (vendor_id, code)

    def _readings(
        self, view: _View, name: str, stack: tuple, own_flags: bool = True
    ) -> Iterator[_Draft]:
        """Every reading of `name`, lazily, in resolution order.

        Without `own_flags` the local readings carry no flag rules, so the
        flags the caller overlays (`_own_flags`) neither fill nor conflict
        with another document's."""
        rows = view.tabled.get(name)
        origin = view.reused.get(name)
        theirs, across = (None, None) if origin is None else self._cited(view, origin)
        unread = origin if theirs is None else None
        definition = view.defined.get(name)
        if definition is not None:
            draft = self._from_definition(view, definition, rows, unread, stack)
            yield draft if own_flags else replace(draft, flag_rules=None)
        if theirs is not None and (found := self._resolve(theirs, name, stack)):
            yield found if across is None else replace(found, across=across)
            assert origin is not None
            if (later := self._later_release(view, origin, name, stack)) is not None:
                yield later
        if rows is not None and definition is None:
            draft = self._from_row(view, name, rows[0], unread)
            yield draft if own_flags else replace(draft, flag_rules=None)
        for base in view.entry.spec.bases:
            cited, across = self._cited(view, base)
            if cited is not None and (found := self._resolve(cited, name, stack)):
                yield found if across is None else replace(found, across=across)
        if unread is not None:
            yield _Draft(
                None, name, view.entry.reference, self._older(view), origin=unread
            )
        if (block := view.undefined.get(name)) is not None:
            # Last: it explains the failure and defines nothing.
            yield _Draft(
                None,
                name,
                view.entry.reference,
                self._older(view),
                section=block.source.section,
                undefined=self._undefined_of(view, block),
            )

    def _later_release(
        self, view: _View, origin: str, name: str, stack: tuple
    ) -> _Draft | None:
        """A later release's reading of `name` for a citation of `origin`, per
        a `corpus.Rules.release_fills` entry. It carries only the entry's
        fields, each credited to that copy in `completed_by`; its code must
        still agree (`_Draft.fill`) and it states no vendor."""
        found = self._books.release_fill(origin, like=view.entry.spec)
        if found is None or name not in found[1].names:
            return None
        entry, fill, crossing = found
        later = self._resolve(self._copies[entry.path], name, stack)
        if later is None:
            return None
        stating = f"{later.reference} V{entry.spec.version}"
        return replace(
            later,
            vendor_stated=False,
            data_type=later.data_type if Missing.DATA_TYPE in fill.fields else None,
            flag_rules=later.flag_rules if Missing.FLAG_RULES in fill.fields else None,
            across=crossing,
            completed_by=tuple((each, stating) for each in fill.fields),
            read_through=None,
        )

    def _cited(
        self, view: _View, reference: str
    ) -> tuple[_View | None, corpus.CrossRelease | None]:
        """The copy `reference` means when cited from `view`, or None, and
        the `CrossRelease` if it lies outside `view`'s release
        (`corpus.Corpus.resolution`)."""
        entry, across = self._books.resolution(reference, like=view.entry.spec)
        return (None, None) if entry is None else (self._copies[entry.path], across)

    def _from_row(
        self, view: _View, name: str, row: ast.AvpTableRow, unread: str | None
    ) -> _Draft:
        file_vendor = view.entry.spec.vendor_id
        stated = row.stated_vendor(file_vendor)
        return _Draft(
            Avp,
            name,
            view.entry.reference,
            self._older(view),
            vendor_id=file_vendor if stated is None else stated,
            vendor_stated=stated is not None,
            code=row.code,
            data_type=row.data_type,
            flag_rules=row.flag_rules if _stated(row.flag_rules) else None,
            may_encrypt=row.may_encrypt,
            section=row.section,
            origin=unread,
        )

    def _from_definition(
        self,
        view: _View,
        definition: ast.GroupedAvp | ast.EnumeratedAvp,
        rows: list[ast.AvpTableRow] | None,
        unread: str | None,
        stack: tuple,
    ) -> _Draft:
        flag_rules = None if rows is None else rows[0].flag_rules
        draft = _Draft(
            Grouped if isinstance(definition, ast.GroupedAvp) else Enumerated,
            definition.name,
            view.entry.reference,
            self._older(view),
            # A definition written with no vendor-id is IETF-space; the wire
            # format calls that vendor 0.
            vendor_id=(
                ast.IETF_VENDOR
                if definition.vendor_id is None
                else definition.vendor_id
            ),
            vendor_stated=True,
            code=definition.code,
            flag_rules=(
                flag_rules if flag_rules is not None and _stated(flag_rules) else None
            ),
            may_encrypt=None if rows is None else rows[0].may_encrypt,
            section=definition.source.section,
            origin=unread,
        )
        if isinstance(definition, ast.GroupedAvp):
            draft.data_type = ast.DataType.GROUPED
            self._settle(stack[-1], draft.vendor_id, draft.code)
            draft.members, draft.dropped = self._split(
                self._body(view, definition.avps, stack)
            )
        else:
            draft.data_type = ast.DataType.ENUMERATED
            draft.values = definition.values
            draft.values_source = definition.values_source
        return draft

    def _body(
        self, view: _View, rules: tuple[ast.AvpRule, ...], stack: tuple = ()
    ) -> tuple[Member, ...]:
        return tuple(self._member(view, rule, stack) for rule in rules)

    def _member(self, view: _View, rule: ast.AvpRule, stack: tuple) -> Member:
        """One body line, its name read through `view`."""
        # `AVP` is RFC 6733's any-AVP wildcard — grammar, not a name.
        if rule.name == "AVP" or (view.entry.path, rule.name) in stack:
            return Member(rule=rule, avp=None)
        found = self._final(view, rule.name, stack)
        if isinstance(found, Avp):
            return Member(rule=rule, avp=found, alias=self._alias(view, rule.name))
        if found.undefined is not None and self._policy is UndefinedPolicy.PLACEHOLDER:
            return Member(rule=rule, avp=None, placeholder=Placeholder(found.undefined))
        return Member(rule=rule, avp=None, hole=found)

    def _alias(self, view: _View, name: str) -> Alias | None:
        """The `Alias` `name` resolves through in `view`, if it does."""
        if self._policy is not UndefinedPolicy.SUPPLY:
            return None
        draft = self._resolved.get((view.entry.path, name))
        hole = None if draft is None else draft.final
        if not isinstance(hole, Hole) or hole.undefined is None:
            return None
        answer = self._answer(hole.undefined)
        return answer if isinstance(answer, Alias) else None

    def _split(
        self, members: tuple[Member, ...]
    ) -> tuple[tuple[Member, ...], tuple[Member, ...]]:
        """A body's members split into kept and, under
        `UndefinedPolicy.DROP`, dropped undefined ones."""
        if self._policy is not UndefinedPolicy.DROP:
            return members, ()
        kept: list[Member] = []
        dropped: list[Member] = []
        for member in members:
            undefined = member.hole is not None and member.hole.undefined is not None
            (dropped if undefined else kept).append(member)
        return tuple(kept), tuple(dropped)
