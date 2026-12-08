"""An interpreted rule's class (`Authority`), decided from its source once,
at compile time: never from what it reads."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from .. import constraints, model
from ..dad import ast
from ._ir import Authority, BlockKey


class _Quoted(Protocol):
    @property
    def quotes(self) -> tuple[str, ...]: ...


class Sourced(Protocol):
    """An interpreted-constraints block as the model or a dictionary holds
    it (`model.Constraint`, `dictionary.Constraint`)."""

    @property
    def reference(self) -> str: ...
    @property
    def version(self) -> str | None: ...
    @property
    def section(self) -> str: ...
    @property
    def avp(self) -> str: ...
    @property
    def command(self) -> str | None: ...
    @property
    def application_id(self) -> int | None: ...
    @property
    def command_section(self) -> str | None: ...
    @property
    def within(self) -> str | None: ...
    @property
    def within_path(self) -> tuple[str, ...]: ...
    @property
    def messages(self) -> str | None: ...
    @property
    def readings(self) -> Sequence[_Quoted]: ...


def block_key(block: Sourced) -> BlockKey:
    """What tells a block from every other in the corpus, read alike from
    the model's block and a dictionary's copy of it (which drops `; Holds:`
    and the request's clause): its document, edition, clause, subject,
    scope and quotes."""
    return (
        block.reference,
        block.version,
        block.section,
        block.avp,
        block.command,
        block.application_id,
        block.command_section,
        block.within,
        tuple(block.within_path),
        block.messages,
        tuple(tuple(reading.quotes) for reading in block.readings),
    )


def authority(
    block: model.Constraint, rule: ast.ConstraintRule, defining: str | None
) -> Authority:
    """The class of `rule`, of `block`, on an AVP whose definition reading
    is `defining`'s (None where the corpus completes none).

    ATTACHED: the block names its command (`; Command:`, with or without
    `; Within:`) or its messages (`; Messages:`), and the model distributes
    it to exact prints. FORMAT: a block marked `; Holds: format`, or an
    unscoped block of the defining document, the rule saying what the AVP's
    own value is and its conditions reading nothing but the AVP
    (`constraints.general`); a `flag` rule never is, nor a `unique` rule,
    which compares the instances beside the grouped AVP, nor one reading
    the request, the header or the message's top level (REVIEW-B B3: the
    linter refuses all of these under `; Holds: format`).
    CARRIED: every other rule, which holds where a listing adopts the
    occurrence."""
    if block.command is not None or block.messages is not None:
        return Authority.ATTACHED
    if (
        block.holds == "format"
        and str(rule.kind) not in ("flag", "unique")
        and all(each.root is None for each in ast.references_of(rule))
    ):
        return Authority.FORMAT
    if (
        block.within is None
        and defining is not None
        and block.reference == defining
        and constraints.general(rule)
    ):
        return Authority.FORMAT
    return Authority.CARRIED
