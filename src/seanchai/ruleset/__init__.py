"""The resolved rule set: which interpreted rules and flag cells hold where,
compiled once from the model, with the flag cells' provenance and the
registry of what tables do not state (`sources.toml`).

The Wireshark plugin (`seanchai.wireshark`) judges messages by it and
`seanchai.vectors` builds on it; `python -m seanchai.ruleset` dumps it for a
developer (no public command)."""

from ._applies import applies
from ._classify import block_key
from ._compile import build
from ._explain import explain, totals
from ._ir import (
    Authority,
    Bit,
    BlockKey,
    Body,
    Cell,
    FlagEntry,
    FlagFact,
    FlagRow,
    Locator,
    Occurrence,
    Position,
    Preferred,
    Print,
    Requirement,
    RowRef,
    Rule,
    RuleSet,
    Stance,
    Undecided,
    ValueSet,
    Where,
)

__all__ = [
    "Authority",
    "Bit",
    "BlockKey",
    "Body",
    "Cell",
    "FlagEntry",
    "FlagFact",
    "FlagRow",
    "Locator",
    "Occurrence",
    "Position",
    "Preferred",
    "Print",
    "Requirement",
    "RowRef",
    "Rule",
    "RuleSet",
    "Stance",
    "Undecided",
    "ValueSet",
    "Where",
    "applies",
    "block_key",
    "build",
    "explain",
    "totals",
]
