"""The resolved rule set (`seanchai.ruleset`), compiled in shadow from the
installed corpus: the registry, the flag evidence of the named cases, each
rule's class, `applies`, the explain dump and the pinned totals
(`tests/fixtures/applicability-totals.json`). Nothing in the package's
generators reads the rule set yet; the last test holds that.

Regenerate the totals with `python -m seanchai.ruleset totals`."""

import json
import re
from pathlib import Path

import pytest

from seanchai import ruleset
from seanchai.corpus import Corpus
from seanchai.model import Model
from seanchai.ruleset import _flags, _sources
from seanchai.ruleset._ir import (
    ANY,
    NOTHING_M,
    NOTHING_P,
    USES,
    FlagFact,
    Occurrence,
    Position,
    Print,
    Root,
    Where,
)

ROOT = Path(__file__).parent.parent
TOTALS = Path(__file__).parent / "fixtures" / "applicability-totals.json"

FILTER_ID = (0, 11)
ACCOUNTING_INPUT_OCTETS = (0, 363)
CC_INPUT_OCTETS = (0, 412)
PROXY_HOST = (0, 280)
PROXY_INFO = (0, 284)
FLOWS = (10415, 510)
CHARGING_ID = (10415, 2)
IMSI = (10415, 1)
FEATURE_LIST_ID = (10415, 629)
FINAL_UNIT_INDICATION = (0, 430)
MSCC = (0, 456)


@pytest.fixture(scope="module")
def built() -> tuple[Model, ruleset.RuleSet]:
    books = Corpus.installed()
    resolved = Model.build(books)
    return resolved, ruleset.build(books, resolved)


@pytest.fixture(scope="module")
def rules(built) -> ruleset.RuleSet:
    return built[1]


def _print(rules: ruleset.RuleSet, document: str, section: str, request: bool) -> Print:
    (found,) = [
        each
        for each in rules.prints
        if each.document == document
        and each.section == section
        and each.request == request
    ]
    return found


def _facts(place: Print, identity, at: Position) -> tuple[FlagFact, FlagFact]:
    """What the core takes for an occurrence at `at`: the entry of its
    position, falling back from `below` to `uses` to `any` to nothing."""
    entries = {entry.position: entry for entry in place.flags.get(identity, ())}
    order = {
        "below": [at, USES, ANY],
        "uses": [USES, ANY],
        "any": [ANY],
    }[at.kind]
    for each in order:
        if each in entries:
            return entries[each].m, entries[each].p
    return NOTHING_M, NOTHING_P


def _cell(fact: FlagFact) -> str | None:
    found = fact.requirement
    if isinstance(found, ruleset.Requirement):
        return str(found.cell)
    return None if found is None else "undecided"


# --- the registry -----------------------------------------------------------


def test_the_registry_parses_and_cites_every_entry():
    registry = _sources.registry()
    assert registry.columns and registry.tables and registry.prose
    for column in registry.columns.values():
        assert column.source
    for prose in registry.prose:
        assert prose.source and prose.name


@pytest.mark.parametrize(
    ("text", "said"),
    [
        (
            '[[column]]\ndocument = "X"\ncolumn = "C"\nmeaning = "sometimes"\n'
            'source = "s"\n',
            "meaning",
        ),
        (
            '[[column]]\ndocument = "X"\ncolumn = "C"\nmeaning = "uses"\n'
            'source = "s"\n',
            "names its command",
        ),
        ('[[column]]\ndocument = "X"\ncolumn = "C"\nmeaning = "none"\n', "source"),
        ("[[other]]\n", "unknown sections"),
        (
            '[[prose]]\nname = "n"\nkind = "override"\ndocument = "X"\n'
            'identities = { tabled_in = "Y" }\nposition = "uses"\nsource = "s"\n',
            "states cells",
        ),
    ],
)
def test_the_registry_refuses_what_it_cannot_read(text, said):
    with pytest.raises(_sources.RegistryError, match=said):
        _sources.parse(text)


def test_every_mark_column_of_a_flag_table_is_registered():
    """The registry is closed: a mark column it does not name would leave
    its rows undecided, so every one the corpus prints in a table stating
    flags is named."""
    books = Corpus.installed()
    registry = _sources.registry()
    missing = set()
    for entry in books:
        for table in _flags._tables(entry):
            if not table.states_flags:
                continue
            for column in table.marks:
                if (entry.reference, column) not in registry.columns:
                    missing.add((entry.reference, column))
    assert missing == set()


def test_every_registry_entry_is_used(rules):
    """Each entry places or states something in the installed corpus."""
    registry = _sources.registry()
    named = (
        {each.name for each in registry.columns.values()}
        | {each.name for each in registry.tables.values()}
        | {each.name for each in registry.reference_points.values()}
        | {each.name for each in registry.prose}
    )
    assert named - rules.sources_used == set()


# --- flags: the named cases --------------------------------------------------


def test_b1_filter_id_admitted_in_an_ro_ccr_is_held_to_nothing(rules):
    """RECHECK-6 B1: TS 32.299 table 7.1.0.1 marks Filter-Id `-` in CCR,
    "not used"; its re-used row is a correction's insertion. A wildcard
    Filter-Id in a CCR is held to no M cell and P's default."""
    ccr = _print(rules, "TS32.299", "6.4.2", True)
    m, p = _facts(ccr, FILTER_ID, ANY)
    assert (m, p) == (NOTHING_M, NOTHING_P)
    rows = [
        each
        for each in rules.rows
        if each.ref.document == "TS32.299" and each.identity == FILTER_ID
    ]
    assert {each.origin_kind for each in rows if each.ref.kind == "reused"} == {
        "editorial"
    }


def test_b1_controls_filter_id_used_in_a_cca(rules):
    """Filter-Id listed in the CCA's Final-Unit-Indication is a use: the
    table's CCA `OC` and Must `M` ask the M bit."""
    cca = _print(rules, "TS32.299", "6.4.3", False)
    m, _ = _facts(cca, FILTER_ID, USES)
    assert _cell(m) == "must"


@pytest.mark.parametrize(
    ("section", "is_request", "identity"),
    [
        ("6.4.3", False, ACCOUNTING_INPUT_OCTETS),
        ("6.2.2", True, CC_INPUT_OCTETS),
    ],
)
def test_b1_twins_are_held_to_nothing(rules, section, is_request, identity):
    place = _print(rules, "TS32.299", section, is_request)
    m, _ = _facts(place, identity, ANY)
    assert m == NOTHING_M


def test_b2_flows_admitted_in_an_ro_ccr(rules):
    """RECHECK-6 B2: Flows' CCR mark is the listed use within MSCC; a
    standalone Flows extension is asked no M, and TS 29.214's row, reached
    by delegation, permits P for the command."""
    ccr = _print(rules, "TS32.299", "6.4.2", True)
    m, p = _facts(ccr, FLOWS, ANY)
    assert m.requirement is None
    assert p.permitted is True and not p.default
    listed_m, listed_p = _facts(ccr, FLOWS, USES)
    assert _cell(listed_m) == "must"
    assert listed_p.permitted is True
    assert isinstance(listed_m.requirement, ruleset.Requirement)
    via = listed_m.requirement.via
    assert {each.document for each in via} == {"TS32.299", "TS29.214"}


def test_charging_id_in_ro_is_held_to_m_by_ts_32_299_7_2_0(rules):
    """DESIGN-REVIEW 1: "Where 3GPP RADIUS VSAs are re-used ... the 'M' flag
    shall be set" wins over TS 29.061 table 9a's `M.not M`."""
    ccr = _print(rules, "TS32.299", "6.4.2", True)
    m, _ = _facts(ccr, CHARGING_ID, USES)
    assert _cell(m) == "must"
    assert isinstance(m.requirement, ruleset.Requirement)
    assert m.requirement.via[0].kind == "prose"


def test_charging_id_in_gi_is_held_to_m_must_not(rules):
    """The control: TS 29.061's own Gi/SGi prints, row `Gi, Sgi`."""
    aar = _print(rules, "TS29.061", "16a.4.1", True)
    for at in (ANY, USES):
        m, _ = _facts(aar, CHARGING_ID, at)
        assert _cell(m) == "must_not"


def test_oma_proxy_host_within_proxy_info_is_held_to_p_must_not(rules):
    acr = _print(rules, "OMA-DDS-Charging_Data", "8.1.1", True)
    _, p = _facts(acr, PROXY_HOST, USES)
    assert _cell(p) == "must_not"
    _, wildcard = _facts(acr, PROXY_HOST, ANY)
    assert wildcard.requirement is None


def test_feature_list_id_in_sh_is_held_at_any_position(rules):
    """TS 29.329's table has no usage columns: it rules on every occurrence
    in its commands, admitted ones too."""
    udr = _print(rules, "TS29.329", "6.1.1", True)
    m, _ = _facts(udr, FEATURE_LIST_ID, ANY)
    assert _cell(m) == "must_not"


def test_a_single_reference_point_is_undecided_in_shared_prints(rules):
    """TS 29.061 16a's prints are both Gi's and SGi's; a row marking one
    of them alone cannot be placed."""
    rows = [
        each
        for each in rules.rows
        if each.ref.document == "TS29.061"
        and each.ref.table == "9a"
        and any(
            why == "a reference point of several" for _, _, why in each.scope.undecided
        )
    ]
    assert rows


def test_rfc_6733_table_covers_its_own_commands(rules):
    """RFC 6733 section 4.5's table sits apart from its commands, as no
    table of the document sits with them: it covers every print."""
    cer = _print(rules, "RFC6733", "5.3.1", True)
    m, _ = _facts(cer, (0, 264), USES)  # Origin-Host
    assert _cell(m) == "must"


# --- classification ------------------------------------------------------------


_VALUE_KINDS = {"length", "range", "exclude", "encoding", "bits", "values"}


def test_every_rule_has_the_class_its_source_gives(built):
    """ATTACHED rules hold on the prints the model attached them to; a
    FORMAT rule is a value rule of its identity's defining document; every
    class has rules."""
    resolved, rules = built
    seen = {str(each): 0 for each in ruleset.Authority}
    for rule in rules.rules:
        seen[str(rule.where.authority)] += 1
        attached = rule.where.authority is ruleset.Authority.ATTACHED
        assert (rule.where.prints is not None) is attached, rule
        if rule.where.authority is ruleset.Authority.FORMAT:
            definition = resolved.definition(rule.on)
            assert definition is not None
            assert rule.where.author == definition.defined_in, rule
            assert rule.said in _VALUE_KINDS, rule
            assert Root.SCOPE not in rule.reads, rule
    assert all(seen.values()), seen


def _rules_of(rules: ruleset.RuleSet, document: str, avp, said: str):
    return [
        rule
        for rule in rules.rules
        if rule.locator.document == document and rule.on == avp and rule.said == said
    ]


def test_rfc_6733_6_14_is_attached_to_answers(rules):
    (rule,) = _rules_of(rules, "RFC6733", (0, 262), "present-if")
    assert rule.where.authority is ruleset.Authority.ATTACHED
    assert rule.where.prints
    assert all(not rules.prints[each].request for each in rule.where.prints)
    assert rule.anchor == "holder"


def test_rfc_8506_8_58_is_carried_until_marked(rules):
    """Subscription-Id-Extension's `members at-most-one`: a definition
    clause's sentence, but no value rule; carried until step 3 marks it."""
    (rule,) = _rules_of(rules, "RFC8506", (0, 659), "members")
    assert rule.where.authority is ruleset.Authority.CARRIED


def test_ts_29_214_5_3_16_is_carried(rules):
    """The AA-Answer rejection procedure read within Acceptable-Service-Info
    holds where a listing adopts it, never as a format fact."""
    found = [
        rule
        for rule in rules.rules
        if rule.locator.document == "TS29.214"
        and rule.locator.block.startswith("5.3.16#")
    ]
    assert found
    assert {rule.where.authority for rule in found} == {ruleset.Authority.CARRIED}


# --- applies -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("authority", "prints", "application", "occurrence", "held"),
    [
        ("attached", {1}, None, (1, 4, False), True),
        ("attached", {1}, None, (2, 4, True), False),
        ("attached", {1}, 5, (1, 4, True), False),
        ("format", None, None, (7, 4, False), True),
        ("format", None, 16777251, (7, 4, False), False),
        ("format", None, 16777251, (7, 16777251, False), True),
        ("carried", None, None, (7, 4, True), True),
        ("carried", None, None, (7, 4, False), False),
        ("carried", None, 4, (7, None, True), False),
    ],
)
def test_applies(authority, prints, application, occurrence, held):
    where = Where(
        ruleset.Authority(authority),
        "X",
        None if prints is None else frozenset(prints),
        application,
    )
    assert ruleset.applies(where, Occurrence(*occurrence)) is held


# --- the dump, the totals, the shadow --------------------------------------------


def test_the_explain_dump_says_why(rules):
    lines = list(ruleset.explain(rules, document="TS32.299", identity=FLOWS))
    flows = [line for line in lines if "flag 10415:510 at uses" in line]
    assert flows and "TS29.214" in flows[0]
    assert any(line.startswith("print ") for line in lines)


def test_the_totals_are_pinned(rules):
    """Every change to applicability shows here; regenerate with
    `python -m seanchai.ruleset totals` and review the diff."""
    assert ruleset.totals(rules) == json.loads(TOTALS.read_text("utf-8"))


def test_nothing_reads_the_rule_set_yet():
    """Step 2 builds it in shadow: no module outside the package imports
    it, so the plugin's output cannot depend on it."""
    importing = [
        path.relative_to(ROOT)
        for path in (ROOT / "src" / "seanchai").rglob("*.py")
        if "ruleset" not in path.parts
        and re.search(
            r"^\s*(from|import)\s.*\bruleset\b", path.read_text("utf-8"), re.M
        )
    ]
    assert importing == []
