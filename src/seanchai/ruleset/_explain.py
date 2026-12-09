"""The rule set in words, for a developer (`python -m seanchai.ruleset`):
what each print holds of each identity's flags and why, each rule's class
and where it holds, the rules left out; and the totals
`tests/fixtures/applicability-totals.json` pins."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from typing import Any

from ._ir import (
    FlagFact,
    Identity,
    Preferred,
    Print,
    Requirement,
    Rule,
    RuleSet,
    Stance,
    Undecided,
)


def _identity(identity: Identity | None) -> str:
    return "-" if identity is None else f"{identity[0]}:{identity[1]}"


def parse_identity(text: str) -> Identity:
    """`v:c` as an identity."""
    vendor, _, code = text.partition(":")
    return (int(vendor), int(code))


def _requirement(found: Requirement | Preferred | Undecided | None) -> str:
    if found is None:
        return "nothing"
    if isinstance(found, Preferred):
        held = "nothing" if found.cell is None else str(found.cell)
        via = f" via {'; '.join(map(str, found.via))}" if found.via else ""
        return (
            f"preferred {held}{via}, over {'; '.join(map(str, found.over))}"
            " (no text says which governs)"
        )
    if isinstance(found, Undecided):
        if found.via:
            return f"undecided ({found.why}) of {'; '.join(map(str, found.via))}"
        return f"undecided ({found.why})"
    return f"{found.cell} via {'; '.join(map(str, found.via))}"


def _fact(bit: str, fact: FlagFact) -> str:
    said = f"{bit} {_requirement(fact.requirement)}"
    if bit == "P":
        permitted = fact.permitted
        if isinstance(permitted, Undecided):
            said += f", permitted undecided ({permitted.why})"
        elif permitted:
            said += f", permitted via {'; '.join(map(str, fact.permitted_via))}"
        if fact.default:
            said += ", RFC 6733 4.1 default"
    return said


def _print(each: Print) -> str:
    edition = "" if each.version is None else f" V{each.version}"
    kind = "request" if each.request else "answer"
    application = f"application {each.application}"
    if each.effective_application != each.application:
        application += f", effective {each.effective_application}"
    return (
        f"print {each.id} {each.document}{edition} {each.section} {each.name}"
        f" ({each.code} {kind}, {application})"
    )


def _rule(rule: Rule) -> str:
    where = rule.where
    said = (
        f"rule {rule.locator} {rule.said} on {_identity(rule.on)}:"
        f" {where.authority} by {where.author}"
    )
    if where.application is not None:
        said += f", application {where.application}"
    if where.prints is not None:
        said += f", {len(where.prints)} prints"
    if where.forms:
        said += f", {len(where.forms)} error forms"
    if rule.holder is not None:
        said += f", within {_identity(rule.holder)}"
    if rule.reads_request:
        said += ", reads the request"
        if rule.request is not None:
            said += f" of {rule.request}"
    return said


def explain(
    rules: RuleSet,
    *,
    application: int | None = None,
    document: str | None = None,
    identity: Identity | None = None,
) -> Iterator[str]:
    """Lines saying, per print the filters keep, its flag entries with the
    rows they rest on and its attached rules; then every rule's class and
    the rules left out."""
    shown = [
        each
        for each in rules.prints
        if (
            application is None
            or application in (each.application, each.effective_application)
        )
        and (document is None or each.document == document)
    ]
    kept = {each.id for each in shown}
    for each in shown:
        yield _print(each)
        for on, entries in sorted(each.flags.items()):
            if identity is not None and on != identity:
                continue
            for entry in entries:
                yield (
                    f"  flag {_identity(on)} at {entry.position}:"
                    f" {_fact('M', entry.m)}; {_fact('P', entry.p)}"
                )
        for index in (*each.rules, *(rule for _, rule in each.path_rules)):
            rule = rules.rules[index]
            if identity is None or rule.on == identity:
                yield "  " + _rule(rule)
    for rule in rules.rules:
        if identity is not None and rule.on != identity:
            continue
        if document is not None and rule.where.author != document:
            continue
        if (
            application is not None
            and rule.where.prints is not None
            and not rule.where.prints & kept
        ):
            continue
        yield _rule(rule)
    for left in rules.omitted:
        if document is None or left.locator.document == document:
            yield f"omitted {left.locator}: {left.reason}"
    for table_document, table, clause in rules.untargeted:
        if document is None or table_document == document:
            yield (
                f"untargeted {table_document} table {table or '-'} ({clause}):"
                " its clause holds no print, the document's other flag tables"
                " sit with their commands"
            )


def totals(rules: RuleSet) -> dict[str, Any]:
    """The counts the totals file pins: every change to applicability shows
    as a change of one of these."""
    by_class = Counter(str(rule.where.authority) for rule in rules.rules)
    stance: Counter[str] = Counter()
    rows: Counter[str] = Counter()
    for row in rules.rows:
        rows[row.ref.kind] += 1
        if row.origin_kind is not None:
            rows[f"origin {row.origin_kind}"] += 1
        if row.scope.undecided:
            rows["undecided somewhere"] += 1
        for bit, said in row.stance.items():
            stance[f"{bit} {said}"] += 1
            if said is Stance.STATED:
                stance[f"{bit} {row.cells[bit]}"] += 1
    # Each bit's undecided requirements, and P's undecided permissions,
    # counted apart, none dropped where zero: a P cell requiring nothing may
    # still leave its permission undecided, a P bit set there unchecked
    # (REVIEW-J).
    entries: Counter[str] = Counter(
        dict.fromkeys(("M undecided", "P undecided", "P permitted undecided"), 0)
    )
    for each in rules.prints:
        for entry_list in each.flags.values():
            for entry in entry_list:
                entries[f"at {entry.position.kind}"] += 1
                for bit, fact in (("M", entry.m), ("P", entry.p)):
                    found = fact.requirement
                    if isinstance(found, Undecided):
                        entries[f"{bit} undecided"] += 1
                    elif isinstance(found, Preferred):
                        held = "nothing" if found.cell is None else found.cell
                        entries[f"{bit} preferred {held}"] += 1
                    elif found is not None:
                        entries[f"{bit} {found.cell}"] += 1
                if isinstance(entry.p.permitted, Undecided):
                    entries["P permitted undecided"] += 1
                elif entry.p.permitted:
                    entries["P permitted"] += 1
                if entry.p.default:
                    entries["P default"] += 1
    return {
        "documents": len(rules.documents),
        "prints": len(rules.prints),
        "readings": len(rules.readings),
        "bodies": len(rules.bodies),
        "contested": len(rules.contested),
        "rules": dict(sorted(by_class.items())),
        "rules with an application": sum(
            1 for rule in rules.rules if rule.where.application is not None
        ),
        "rules reading the request": sum(
            1 for rule in rules.rules if rule.reads_request
        ),
        "attached rules on no print": sum(
            1
            for rule in rules.rules
            if rule.where.prints is not None
            and not rule.where.prints
            and not rule.where.forms
        ),
        "error forms": len(rules.error_forms),
        "error form rules": sum(len(each.rules) for each in rules.error_forms),
        "omitted": dict(sorted(Counter(each.reason for each in rules.omitted).items())),
        "flag rows": dict(sorted(rows.items())),
        "flag stances": dict(sorted(stance.items())),
        "flag entries": dict(sorted(entries.items())),
        "prints with flag entries": sum(1 for each in rules.prints if each.flags),
        "untargeted tables": len(rules.untargeted),
        "sources used": sorted(rules.sources_used),
    }
