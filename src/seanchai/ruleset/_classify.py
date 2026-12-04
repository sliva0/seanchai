"""An interpreted rule's class (`Authority`), decided from its source once,
at compile time: never from what it reads."""

from __future__ import annotations

from .. import constraints, model
from ..dad import ast
from ._ir import Authority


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
