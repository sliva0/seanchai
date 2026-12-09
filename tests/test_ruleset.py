"""The resolved rule set (`seanchai.ruleset`), compiled in shadow from the
installed corpus: the registry, the flag evidence of the named cases, each
rule's class, `applies`, the explain dump and the pinned totals
(`tests/fixtures/applicability-totals.json`). Nothing in the package's
generators reads the rule set yet; the last test holds that.

Regenerate the totals with `python -m seanchai.ruleset totals`."""

import dataclasses
import json
import re
import shutil
from pathlib import Path
from typing import Any, Literal, cast

import conformance_cases as conformance
import pytest
from seanchai_corpus import CORPUS_DIR

from seanchai import ruleset
from seanchai.corpus import Corpus
from seanchai.dad import ast
from seanchai.model import Model, ModelError
from seanchai.ruleset import _flags, _sources
from seanchai.ruleset._ir import (
    ANY,
    NOTHING_M,
    NOTHING_P,
    USES,
    Bit,
    Cell,
    FlagFact,
    FlagRow,
    Occurrence,
    Position,
    Print,
    Requirement,
    Root,
    RowRef,
    Scope,
    Stance,
    Undecided,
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
SGSN_MCC_MNC = (10415, 18)
CHARGING_CHARACTERISTICS = (10415, 13)
SELECTION_MODE = (10415, 12)
ORIGIN_STATE_ID = (0, 278)
FRAMED_IPV6_PREFIX = (0, 97)
AF_APPLICATION_IDENTIFIER = (10415, 504)
CC_TIME = (0, 420)
EVENT_TRIGGER = (10415, 1006)
SUPPORTED_FEATURES = (10415, 628)
QCI = (10415, 1028)
VENDOR_ID = (0, 266)
AN_TRUSTED = (10415, 1503)
RAT_TYPE = (10415, 1032)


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
        "inside": [at, USES, ANY],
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
    if isinstance(found, ruleset.Preferred):
        return f"preferred {found.cell}"
    return None if found is None else "undecided"


# --- the registry -----------------------------------------------------------


def test_the_registry_parses_and_cites_every_entry():
    registry = _sources.registry()
    assert registry.columns and registry.tables and registry.prose
    for column in registry.columns.values():
        assert column.source
    for prose in registry.prose:
        assert prose.source and prose.name
    assert registry.rows
    for entry in registry.entries():
        # An RFC has one edition: a `[[values]]` entry of one names none.
        assert entry.source and (entry.edition or isinstance(entry, _sources.Values)), (
            entry
        )


def test_every_registry_entry_cites_the_edition_the_corpus_holds(built):
    """An entry is read in the edition it names: a newer copy in the corpus
    is to be read again before the entry is carried to it."""
    resolved, _ = built
    stale = {
        (entry.name, entry.edition, resolved.version(entry.document))
        for entry in _sources.registry().entries()
        if entry.edition != resolved.version(entry.document)
    }
    assert stale == set()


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
            'edition = "1"\nsource = "s"\n',
            "names its command",
        ),
        ('[[column]]\ndocument = "X"\ncolumn = "C"\nmeaning = "none"\n', "source"),
        ("[[other]]\n", "unknown sections"),
        (
            '[[column]]\ndocument = "X"\ncolumn = "C"\nmeaning = "uses"\n'
            'command = [1, true]\nedition = "1"\nsource = "s"\n',
            "marks of a use",
        ),
        (
            '[[tables]]\ndocument = "X"\nprints = "document"\ntables = ["7.1"]\n'
            'source = "s"\n',
            "edition",
        ),
        (
            '[[tables]]\ndocument = "X"\nedition = "1"\nprints = "clauses"\n'
            'tables = ["7.1"]\ncites = "4.2.3"\nsource = "s"\n',
            "clauses lists non-empty strings",
        ),
        (
            '[[tables]]\ndocument = "X"\nedition = "1"\nprints = "clauses"\n'
            'tables = ["7.1"]\nclauses = ["4"]\nsource = "s"\n',
            "cites must be a non-empty string",
        ),
        (
            '[[tables]]\ndocument = "X"\nedition = "1"\nprints = "document"\n'
            'tables = ["7.1"]\nclauses = ["4"]\nsource = "s"\n',
            "reads no",
        ),
        (
            '[[tables]]\ndocument = "X"\nedition = "1"\nprints = "interface"\n'
            'tables = ["7.1"]\nsource = "s"\n',
            "prints must be 'document' or 'clauses'",
        ),
        (
            '[[row]]\nname = "n"\ndocument = "X"\nedition = "1"\ntable = "1"\n'
            'names = []\ncomplete = true\nsource = "s"\n',
            "names lists non-empty strings",
        ),
        (
            '[[row]]\nname = "n"\ndocument = "X"\nedition = "1"\ntable = "1"\n'
            'names = ["A"]\ncomplete = false\nsource = "s"\n',
            "states cells or is complete",
        ),
        (
            '[[row]]\nname = "n"\ndocument = "X"\nedition = "1"\ntable = "1"\n'
            'names = ["A"]\ncells = { M = "sometimes" }\ncomplete = true\n'
            'source = "s"\n',
            "sometimes",
        ),
        (
            '[[row]]\nname = "n"\ndocument = "X"\nedition = "1"\ntable = "1"\n'
            'names = ["A"]\ncomplete = true\nsource = "s"\n'
            '[[row]]\nname = "m"\ndocument = "X"\nedition = "1"\ntable = "1"\n'
            'names = ["A"]\ncomplete = true\nsource = "s"\n',
            "twice",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "adoption"\ndocument = "X"\n'
            'edition = "1"\nidentities = { tabled_in = "Y" }\nposition = "uses"\n'
            'source = "s"\n',
            "an adoption an origin",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "override"\ndocument = "X"\n'
            'identities = { tabled_in = "Y" }\nsource = "s"\n',
            "states cells",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "override"\ndocument = "X"\n'
            'edition = "1"\ncites = "1"\nidentities = { tabled_in = "Y" }\n'
            'cells = { M = "must" }\notherwise = ["Z 1"]\nsource = "s"\n',
            "only a default yields to otherwise",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "default"\ndocument = "X"\n'
            'edition = "1"\ncites = "1"\nidentities = { tabled_in = "Y" }\n'
            'cells = { M = "must" }\notherwise = []\nsource = "s"\n',
            "otherwise lists non-empty strings",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "default"\ndocument = "X"\n'
            'edition = "1"\ncites = "1"\nidentities = { tabled_in = "Y" }\n'
            'cells = { M = "must" }\notherwise = ["Z"]\nsource = "s"\n',
            "otherwise names tables",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "default"\ndocument = "X"\n'
            'edition = "1"\ncites = "1"\nidentities = { tabled_in = "Y" }\n'
            'cells = { M = "must" }\nmembers = { G = [] }\nsource = "s"\n',
            "members names, per grouped AVP, the members applicable",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "default"\ndocument = "X"\n'
            'edition = "1"\ncites = "1"\nidentities = { tabled_in = "Y" }\n'
            'cells = { M = "must" }\nmembers = { G = ["A"] }\nsource = "s"\n',
            "members are an interface's",
        ),
        (
            '[[precedence]]\nname = "n"\ndocument = "X"\nedition = "1"\n'
            'tables = ["7.3.1/2"]\nbits = ["M"]\nsource = "s"\n',
            "cites",
        ),
        (
            '[[precedence]]\nname = "n"\ndocument = "X"\nedition = "1"\n'
            'tables = ["7.3.1/2"]\nbits = ["V"]\ncites = "7.3.1"\nsource = "s"\n',
            "not a valid Bit",
        ),
        (
            '[[precedence]]\nname = "n"\ndocument = "X"\nedition = "1"\n'
            'tables = ["1"]\nbits = ["M"]\ncites = "1"\nsource = "s"\n'
            '[[precedence]]\nname = "m"\ndocument = "X"\nedition = "1"\n'
            'tables = ["1"]\nbits = ["M"]\ncites = "1"\nsource = "s"\n',
            "twice",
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
    named = {each.name for each in _sources.registry().entries()}
    assert named - rules.sources_used == set()


def test_every_registry_row_states_a_row_of_its_table(rules):
    """A `[[row]]` entry names rows of one table; each is a row the corpus
    prints there, so the cells reach the row they transcribe."""
    registry = _sources.registry()
    cited = [
        (each.ref.document, each.ref.table, each.ref.cited)
        for each in rules.rows
        if each.ref.cited is not None
    ]
    for entry in dict.fromkeys(registry.rows.values()):
        held = cited.count((entry.document, entry.table, entry.name))
        assert held == len(entry.names), entry.name


def test_every_registry_tables_entry_names_tables_and_clauses_of_its_document(
    built,
):
    """A `[[tables]]` entry names flag tables its document's newest copy
    prints, and, giving them to interface clauses, clauses holding prints
    of the document: a name it misspells would place nothing, and a clause
    holding none would say nothing."""
    resolved, rules = built
    books = Corpus.installed()
    printed: dict[str, set[str | None]] = {}
    for entry in books:
        try:
            reference = resolved.canonical(entry.reference)
        except ModelError:
            continue
        if entry.spec.version != resolved.version(reference):
            continue
        printed.setdefault(reference, set()).update(
            table.label
            for table in _flags._tables(entry, reference)
            if table.states_flags
        )
    clauses: dict[str, set[str]] = {}
    for place in rules.prints:
        clauses.setdefault(place.document, set()).add(
            ast.interface_clause(place.section)
        )
    for each in dict.fromkeys(_sources.registry().tables.values()):
        assert each.tables <= printed.get(each.document, set()), each.name
        if each.clauses is not None:
            assert each.clauses <= clauses.get(each.document, set()), each.name


def test_every_registry_precedence_entry_names_re_used_tables_stating_its_bits(
    rules,
):
    """A `[[precedence]]` entry names re-used AVP tables of its edition of its
    document whose rows, as read, state each bit it names: a table it
    misspells, or one stating none of them, would settle nothing."""
    stated: dict[tuple[str, str | None, str | None], set[str]] = {}
    for row in rules.rows:
        if row.ref.kind != "reused":
            continue
        key = (row.ref.document, row.ref.version, row.ref.table)
        stated.setdefault(key, set()).update(
            str(bit) for bit, said in row.stance.items() if said is Stance.STATED
        )
    entries = dict.fromkeys(_sources.registry().precedence.values())
    assert entries
    for each in entries:
        for table in each.tables:
            found = stated.get((each.document, each.edition, table))
            assert found is not None, (each.name, table)
            assert {str(bit) for bit in each.bits} <= found, (each.name, table)


def test_every_registry_default_names_tables_of_the_documents_it_yields_to(built):
    """A default's `otherwise` names tables of the newest copies of their
    documents whose rows, as read, the rule set holds: a table it misspells
    would be no statement it yields to (REVIEW-J)."""
    resolved, rules = built
    held = {(row.ref.document, row.ref.version, row.ref.table) for row in rules.rows}
    named = [
        (entry.name, document, table)
        for entry in _sources.registry().prose
        for document, table in sorted(entry.otherwise)
    ]
    assert named
    for name, document, table in named:
        assert (document, resolved.version(document), table) in held, (name, table)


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


# --- flags: REVIEW-A's blockers ------------------------------------------------


def test_review_a_b1_gx_holds_re_used_vsas_to_m(rules):
    """REVIEW-A B1: TS 29.212 5.4.0, "Unless otherwise stated, 3GPP RADIUS
    VSAs re-used ... shall be translated to Diameter AVPs as described in
    TS 29.061 [12] ... with the exception that the 'M' flag shall be set and
    the 'P' flag may be set": a Gx CCR's 3GPP-SGSN-MCC-MNC is asked M set,
    not TS 29.061 table 9a's `M.not M` for Gi/SGi."""
    for section in ("5.6.2", "5.6.3"):
        place = _print(rules, "TS29.212", section, section == "5.6.2")
        m, p = _facts(place, SGSN_MCC_MNC, ANY)
        assert _cell(m) == "must"
        assert p.permitted is True
        assert isinstance(m.requirement, ruleset.Requirement)
        (cited, *_) = m.requirement.via
        assert cited.cited == "TS29.212 5.4.0 Gx re-used 3GPP RADIUS VSAs"


def test_review_a_b1_gx_rows_stating_m_cleared_win_over_the_default(rules):
    """ "Otherwise stated": table 5.4.0.1 says of 3GPP-Charging-
    Characteristics and 3GPP-Selection-Mode "This AVP shall have the 'M'
    bit cleared"."""
    ccr = _print(rules, "TS29.212", "5.6.2", True)
    for identity in (CHARGING_CHARACTERISTICS, SELECTION_MODE):
        m, _ = _facts(ccr, identity, ANY)
        assert _cell(m) == "must_not", identity


def test_review_a_b1_control_rx_states_sgsn_mcc_mnc_m_cleared(rules):
    """TS 29.214 table 5.4.0.1 states the M bit of 3GPP-SGSN-MCC-MNC
    cleared in Rx: the document's statement wins over its default."""
    aar = _print(rules, "TS29.214", "5.6.1", True)
    m, _ = _facts(aar, SGSN_MCC_MNC, ANY)
    assert _cell(m) == "must_not"


def test_review_a_b1_gx_base_protocol_avps_keep_rfc_6733s_flags(rules):
    """TS 29.212 5.4.0: "The AVPs from Diameter base protocol are not
    included in table 5.4.0.1, but they are re-used for the Gx reference
    point": RFC 6733's table, at the uses Gx prints."""
    ccr = _print(rules, "TS29.212", "5.6.2", True)
    m, _ = _facts(ccr, ORIGIN_STATE_ID, USES)
    assert _cell(m) == "must"


def test_review_a_b2_a_documents_own_columns_win_over_the_origin(rules):
    """REVIEW-A B2: ETSI ES 283 034 table 11 prints Framed-IPv6-Prefix's M
    and P "in the context of the present document" blank and its M `May`
    columns as the user's: no M is asked of it, whatever RFC 7155's table
    says; AF-Application-Identifier's own `M` is asked."""
    udr = _print(rules, "ETSI-ES283.034", "7.1.1", True)
    for at in (ANY, USES):
        m, p = _facts(udr, FRAMED_IPV6_PREFIX, at)
        assert m.requirement is None
        assert p.requirement is None
    m, _ = _facts(udr, AF_APPLICATION_IDENTIFIER, ANY)
    assert _cell(m) == "must"


def test_review_a_b2_every_transcribed_etsi_row_is_its_documents(rules):
    """Each row of the registry's ETSI tables decides its bits by the
    document's own cells: none is handed to its origin."""
    for each in rules.rows:
        if each.ref.cited and each.ref.document.startswith("ETSI-"):
            assert set(each.stance.values()) <= {Stance.STATED, Stance.SILENT}, each


@pytest.mark.parametrize("document", ["RFC4006", "RFC8506"])
def test_review_a_b3_the_credit_control_table_asks_only_what_ccr_lists(rules, document):
    """REVIEW-A B3: RFC 4006's (and RFC 8506's) section 8 table sits apart
    from its commands; it covers CC-Time where a body lists it (in
    Used-Service-Unit), not a top-level CC-Time the CCR's `* [ AVP ]` admits
    (RFC 6733 2.3: "Implementations MAY add arbitrary optional AVPs with the
    M-bit cleared ... but only if the command's CCF syntax specification
    allows for it")."""
    ccr = _print(rules, document, "3.1", True)
    m, _ = _facts(ccr, CC_TIME, ANY)
    assert m.requirement is None
    m, _ = _facts(ccr, CC_TIME, USES)
    assert _cell(m) == "must"


def test_review_a_b3_rfc_6733_asks_nothing_of_an_admitted_proxy_host(rules):
    """A Proxy-Host at the top level of a CER is admitted by `* [ AVP ]`,
    listed nowhere there: RFC 6733's table asks nothing of it."""
    cer = _print(rules, "RFC6733", "5.3.1", True)
    m, _ = _facts(cer, PROXY_HOST, ANY)
    assert m.requirement is None
    m, _ = _facts(cer, VENDOR_ID, USES)
    assert _cell(m) == "must"


def test_review_a_s1_a_self_citing_row_reads_its_documents_own_table(rules):
    """TS 29.212's Gxx table re-uses Event-Trigger "from" TS 29.212 itself:
    the row reads the Gx AVP table's M, not nothing."""
    rar = _print(rules, "TS29.212", "5a.6.4", True)
    m, _ = _facts(rar, EVENT_TRIGGER, ANY)
    assert _cell(m) == "must"


def test_review_a_s1_an_override_does_not_hold_where_the_row_is_dashed(rules):
    """TS 32.299 7.2.0's VSA override is placed by the document's rows of
    each VSA: it asks nothing of 3GPP-Charging-Id in a CCA, where
    table 7.2.0.1 marks it `-`. Where the CCA lists it, the definition's
    row holds, last (BUILD-D ruling 1): TS 29.061 table 9a's."""
    cca = _print(rules, "TS32.299", "6.4.3", False)
    (entry,) = cca.flags[CHARGING_ID]
    assert entry.position == USES
    assert isinstance(entry.m.requirement, Requirement)
    assert [row.document for row in entry.m.requirement.via] == ["TS29.061"]


def test_review_a_s1_a_local_row_wins_over_the_origin_it_cites(rules):
    """TS 32.299 table 7.2.0.1 prints Supported-Features' M `M`: its own
    cell decides, no origin's row is read for it."""
    ccr = _print(rules, "TS32.299", "6.4.2", True)
    m, _ = _facts(ccr, SUPPORTED_FEATURES, USES)
    assert _cell(m) == "must"
    assert isinstance(m.requirement, ruleset.Requirement)
    assert {each.document for each in m.requirement.via} == {"TS32.299"}


def test_review_a_sgmb_re_used_vsas_are_held_to_m(rules):
    """TS 29.061 20.5: "Where RADIUS VSAs are re-used, they shall be
    translated ... with the exception that the 'M' flag shall be set"."""
    for place in rules.prints:
        if place.document == "TS29.061" and place.section.startswith("20."):
            for entry in place.flags.get((10415, 6), ()):
                assert _cell(entry.m) == "must", place


def test_swa_prints_take_the_sta_tables_ts_29_273_4_2_3_gives_them(rules):
    """TS 29.273 4.2.3: "The information elements of SWa are the same as the
    IEs defined for the STa interface described in the clause 5.2.3". The
    SWa DEA's AN-Trusted is held to table 5.2.3.1/1's M, where every table
    of the document was read at once (STa's and SWd's M, SWx's M cleared)
    and the bit left undecided; an SWa DER's RAT-Type to its P must-not,
    where TS 29.212's definition permitted P; and a wildcard occurrence in
    an SWa print to the tables, as in an STa print."""
    dea = _print(rules, "TS29.273", "4.2.2.1.2", False)
    m, p = _facts(dea, AN_TRUSTED, USES)
    assert (_cell(m), _cell(p)) == ("must", "must_not")
    assert isinstance(m.requirement, Requirement)
    assert [(row.document, row.table) for row in m.requirement.via] == [
        ("TS29.273", "5.2.3.1/1")
    ]
    assert _facts(dea, AN_TRUSTED, ANY) == (m, p)
    der = _print(rules, "TS29.273", "4.2.2.1.1", True)
    m, p = _facts(der, RAT_TYPE, USES)
    assert (_cell(m), _cell(p)) == ("must_not", "must_not")
    sta = _print(rules, "TS29.273", "5.2.2.1.1", True)
    assert _facts(der, RAT_TYPE, ANY) == _facts(sta, RAT_TYPE, ANY)


def test_a_table_given_to_no_interface_of_the_print_leaves_it_undecided(rules):
    """No clause gives S6b the STa, SWd or SWx table, so the S6b AAA's
    AN-Trusted, listed and of no S6b table, is read by its definition, every
    table of TS 29.273 at once, which differ: undecided, as the text leaves
    it; and so in the documents re-using it from TS 29.273 (TS 29.215's S9
    CCA), whose own text names no table of the origin."""
    aaa = _print(rules, "TS29.273", "9.2.2.2.2", False)
    m, _ = _facts(aaa, AN_TRUSTED, USES)
    assert isinstance(m.requirement, Undecided)
    assert m.requirement.why == "rows differ: must, must_not"
    s9 = _print(rules, "TS29.215", "5.5.3", False)
    m, _ = _facts(s9, AN_TRUSTED, USES)
    assert isinstance(m.requirement, Undecided)


def test_flagprec_a_re_using_documents_own_wording_decides_the_origins_tables(
    rules,
):
    """FLAGPREC tier 1: the RADIUS VSAs TS 29.215's S9 commands name, TS
    29.061's tables 9a and 10 differing on some, take the M bit TS 29.215
    5.4.0 gives them through TS 29.212's ("the 'M' flag shall be set"),
    also inside Gx's Event-Report-Indication, where TS 29.212's own 5.4.0
    says the same; those TS 29.212's Gx table states otherwise of keep its
    statement ("This AVP shall have the 'M' bit cleared"), S9 re-using them
    as Gx does."""
    s9 = _print(rules, "TS29.215", "5.5.3", False)
    event = Position("inside", (10415, 1033))
    for identity in ((10415, 6), (10415, 18), (10415, 22)):
        for at in (USES, event):
            m, _ = _facts(s9, identity, at)
            assert isinstance(m.requirement, Requirement), (identity, at)
            assert m.requirement.cell is Cell.MUST
            assert m.requirement.via[0].cited == (
                "TS29.215 5.4.0 S9 re-uses Gx's re-used 3GPP RADIUS VSAs"
            )
    # 3GPP-GGSN-Address: TS 29.212's Gx table clears its M bit.
    m, _ = _facts(s9, (10415, 7), USES)
    assert _cell(m) == "must_not"
    np = _print(rules, "TS29.217", "5.6.1", True)
    m, _ = _facts(np, (10415, 22), ANY)
    assert _cell(m) == "must"


def test_review_j_s9a_re_uses_no_member_its_table_leaves_out(rules):
    """REVIEW-J blocker 1: TS 29.215 table A.7.4.1.1 names three members of
    Event-Report-Indication applicable at S9a (UE-Local-IP-Address,
    HeNB-Local-IP-Address, UDP-Source-Port) and seven of QoS-Rule-Install,
    so A.7.4.1's M set of re-used RADIUS VSAs reaches none of the five the
    group's body lists besides (SGSN addresses, SGSN-MCC-MNC, User-Location-
    Info, MS-TimeZone), nor does TS 29.212 5.4.0's default, which speaks of
    Gx: the bits are undecided there, in the S9a CCA and RAR. A member the
    table names keeps its cells (UE-Local-IP-Address, TS 29.212's M clear;
    3GPP-GGSN-Address inside QoS-Rule-Install, TS 29.212's Gx table's), as
    does a member TS 29.212 states a cell of (RAT-Type), and S9, whose 5.4.0
    re-uses all of Gx's AVPs, keeps M set."""
    event = Position("inside", (10415, 1033))
    install = Position("inside", (10415, 1051))
    left = ((10415, 6), (10415, 15), (10415, 18), (10415, 22), (10415, 23))
    for section, request in (("A.7.6.3", False), ("A.7.6.4", True)):
        s9a = _print(rules, "TS29.215", section, request)
        for identity in left:
            m, p = _facts(s9a, identity, event)
            assert isinstance(m.requirement, Undecided), (section, identity)
            assert "A.7.4.1" in m.requirement.why
            assert isinstance(p.requirement, Undecided), (section, identity)
            assert isinstance(p.permitted, Undecided), (section, identity)
            assert USES not in {each.position for each in s9a.flags[identity]}
        m, _ = _facts(s9a, (10415, 2805), event)
        assert _cell(m) == "must_not"
        m, _ = _facts(s9a, (10415, 1032), event)
        assert _cell(m) == "must_not"
    cca = _print(rules, "TS29.215", "A.7.6.3", False)
    m, _ = _facts(cca, (10415, 7), install)
    assert _cell(m) == "must_not"
    s9 = _print(rules, "TS29.215", "5.5.4", True)
    for identity in left:
        m, _ = _facts(s9, identity, event)
        assert _cell(m) == "must", identity


def test_review_j_a_default_yields_to_its_interfaces_tables_bit_by_bit(rules):
    """REVIEW-J: a default's "unless otherwise stated" is read per bit and
    of the tables it names. TS 29.215's S9 re-uses Gx's AVPs "as specified
    in clauses 5.4.0 and 5a.4.0 of 3GPP TS 29.212": table 5.4.0.1 clearing
    3GPP-GGSN-Address's M bit stops the S9 default's M there and nothing
    else, its P "may" holding (where TS 29.061's table 9a permitted P). TS
    29.212's Gxx default names no table besides its own clause's, which
    lists no 3GPP-GGSN-Address: the Gx table states the bit for another
    interface, so the M bit is undecided in a Gxx CCA (where TS 29.061's
    Gi/SGi table cleared it), its P bit the Gxx default's."""
    ggsn = (10415, 7)
    s9 = _print(rules, "TS29.215", "5.5.3", False)
    m, p = _facts(s9, ggsn, USES)
    assert _cell(m) == "must_not"
    assert p.permitted is True
    assert [row.cited for row in p.permitted_via] == [
        "TS29.215 5.4.0 S9 re-uses Gx's re-used 3GPP RADIUS VSAs"
    ]
    gxx = _print(rules, "TS29.212", "5a.6.3", False)
    m, p = _facts(gxx, ggsn, USES)
    assert isinstance(m.requirement, Undecided)
    assert "table 5.4.0.1" in m.requirement.why
    assert p.permitted is True
    assert [row.cited for row in p.permitted_via] == [
        "TS29.212 5a.4.0 Gxx re-used RADIUS VSAs"
    ]
    gx = _print(rules, "TS29.212", "5.6.3", False)
    m, _ = _facts(gx, ggsn, USES)
    assert _cell(m) == "must_not"


def test_tables_apart_from_prints_holding_tables_cover_no_print(rules):
    """TS 29.273 11.2.3.1/1 and TS 29.561 17.4-1 sit in clauses holding no
    print, while the documents' other flag tables sit with their commands:
    their rows cover nothing, and the rule set lists them."""
    documents = {document for document, _, _ in rules.untargeted}
    assert documents == {"TS29.273", "TS29.561"}


# --- classification ------------------------------------------------------------


_VALUE_KINDS = {"length", "range", "exclude", "encoding", "bits", "values"}


def _marked(resolved: Model, rules: ruleset.RuleSet) -> set[tuple[str, str]]:
    """The (document, "<clause>#<n>") of every block marked `; Holds: format`
    in the copies the rule set reads, numbered as its locators are."""
    found = set()
    for document in sorted({rule.locator.document for rule in rules.rules}):
        clauses: dict[str, list] = {}
        for block in resolved.constraints(document):
            held = clauses.setdefault(block.section, [])
            plain = dataclasses.replace(block, request_section=None)
            n = held.index(plain) if plain in held else len(held)
            held.append(plain)
            if block.holds == "format":
                found.add((document, f"{block.section}#{n}"))
    return found


def _block(rule: ruleset.Rule) -> tuple[str, str]:
    return rule.locator.document, rule.locator.block


def test_every_rule_has_the_class_its_source_gives(built):
    """ATTACHED rules hold on the prints the model attached them to; a
    FORMAT rule is a marked block's, or a value rule of its identity's
    defining document; every class has rules."""
    resolved, rules = built
    marked = _marked(resolved, rules)
    seen = {str(each): 0 for each in ruleset.Authority}
    for rule in rules.rules:
        seen[str(rule.where.authority)] += 1
        attached = rule.where.authority is ruleset.Authority.ATTACHED
        assert (rule.where.prints is not None) is attached, rule
        if _block(rule) in marked:
            assert rule.where.authority is ruleset.Authority.FORMAT, rule
            assert rule.said != "flag", rule
        elif rule.where.authority is ruleset.Authority.FORMAT:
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


def test_the_marked_blocks_are_format(built):
    """The blocks marked `; Holds: format`: RFC 8506 8.52, 8.58 and 8.64's
    "Exactly one ... MUST be included", TS 29.336 6.4.2's "it shall not be
    empty" and TS 29.272 7.3.37's QCI values, which "cannot be sent over
    S6a/S6d", held in S6a/S6d's messages alone; and BUILD-D ruling 2's."""
    resolved, rules = built
    assert _marked(resolved, rules) == {
        ("RFC8506", "8.52#0"),
        ("RFC8506", "8.52#1"),
        ("RFC8506", "8.52#2"),
        ("RFC8506", "8.52#3"),
        ("RFC8506", "8.52#4"),
        ("RFC8506", "8.58#0"),
        ("RFC8506", "8.64#1"),
        ("TS29.336", "6.4.2#0"),
        ("TS29.272", "7.3.37#0"),
        # BUILD-D ruling 2: each quote states what the AVP holds wherever it
        # appears and reads nothing outside it.
        ("RFC8581", "6.2.4#1"),
        ("RFC8581", "7.2#0"),
        ("RFC8582", "6.5#1"),
        ("RFC8582", "7.2#0"),
        ("RFC6733", "6.11#0"),
        ("RFC6733", "6.11#1"),
        ("TS29.273", "8.2.3.13#0"),
        ("TS29.273", "8.2.3.13#1"),
        ("TS29.273", "5.2.3.24#1"),
        ("TS29.273", "5.2.3.24#2"),
        ("TS29.273", "5.2.3.24#3"),
        ("TS29.273", "5.2.3.24#4"),
        ("TS29.273", "5.2.3.24#5"),
        ("TS29.273", "5.2.3.26#1"),
        ("TS29.273", "5.2.3.26#2"),
        ("TS29.336", "8.4.36#0"),
        # Build E, on the same ruling: "the Feature-List-ID AVP value shall be
        # set to 1 for the STa/SWa application" (and SWm's, SWx's, S6b's), the
        # value wherever the application's messages carry Supported-Features.
        ("TS29.273", "5.2.3.10#0"),
        ("TS29.273", "7.2.3.2#0"),
        ("TS29.273", "8.2.3.15#0"),
        ("TS29.273", "9.2.3.4#0"),
        # And RFC 8583 6.1.1's Load members, as RFC 8581's SourceID: "The
        # Diameter endpoint MUST include its own DiameterIdentity in the
        # SourceID AVP included in the Load AVP".
        ("RFC8583", "6.1.1#0"),
    }
    (rule,) = _rules_of(rules, "RFC8506", (0, 665), "members-total")
    assert rule.where.authority is ruleset.Authority.FORMAT
    assert rule.where.application is None
    assert ruleset.applies(rule.where, Occurrence(0, 16777238, False))
    (rule,) = [
        each
        for each in _rules_of(rules, "TS29.272", QCI, "exclude")
        if _block(each) == ("TS29.272", "7.3.37#0")
    ]
    assert rule.where.authority is ruleset.Authority.FORMAT
    assert rule.where.application == 16777251
    assert ruleset.applies(rule.where, Occurrence(0, 16777251, False))
    assert not ruleset.applies(rule.where, Occurrence(0, 16777238, True))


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


# --- binding (REVIEW-A S3) -------------------------------------------------------


def test_a_path_is_read_through_the_grouped_avp_it_names(built):
    """TS 29.128 5.2.1's `User-Identifier/MSISDN`: MSISDN is the member
    User-Identifier's body lists, a name TS 29.128 does not define."""
    resolved, rules = built
    user = resolved.definition((10415, 3102))
    assert user is not None
    members = {each.name: each.avp.identity for each in user.members if each.avp}
    (rule,) = [
        each
        for each in rules.rules
        if each.locator.document == "TS29.128"
        and each.locator.block == "5.2.1#0"
        and each.locator.rule == 0
    ]
    assert rule.paths["User-Identifier/MSISDN"] == ((10415, 3102), members["MSISDN"])
    assert rule.paths["User-Identifier/External-Identifier"] == (
        (10415, 3102),
        members["External-Identifier"],
    )


_29990 = """\
; Specification: 3GPP TS 29.990
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Grouped AVP
; Name: H1
; Section: 6.2.1
H1 ::= < AVP header: 1 10415 >
        [ X ]
      * [ AVP ]


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May   M.not
H1                1      6.2.1     Grouped       V      M     -
X                 10     6.2.2     Unsigned32    V      M     -
"""

_29991 = """\
; Specification: 3GPP TS 29.991
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Grouped AVP
; Name: H2
; Section: 6.2.1
H2 ::= < AVP header: 2 10415 >
        [ X ]
      * [ AVP ]


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May   M.not
H2                2      6.2.1     Grouped       V      M     -
X                 20     6.2.2     Unsigned32    V      M     -
"""

_29992 = """\
; Specification: 3GPP TS 29.992
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: Message
; Name: Home-Request, HOR
; Section: 6.1.1
<Home-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ H1 ]
        [ H2 ]
      * [ AVP ]


; Type: Reused AVPs
; Section: 6.3
; Columns: Name From
H1 TS29.990
H2 TS29.991
X TS29.991


; Type: Interpreted Constraints
; AVP: H2
; Command: Home-Request
; Section: 6.1.1
; Versions: 19.0.0
> Read.
    requires H1/X


; Type: Interpreted Constraints
; AVP: H1
; Command: Home-Request
; Section: 6.1.1
; Versions: 19.0.0
> Read.
    requires H1/X and H2/X
"""


def test_a_name_is_bound_by_the_body_it_is_read_in(tmp_path):
    """TS 29.992 (synthetic) re-uses X from TS 29.991, and lists TS 29.990's
    H1, whose body holds TS 29.990's own X: `H1/X` is that X, not the one
    TS 29.992's name means."""
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    for name, text in (
        ("29990-j00.dad", _29990),
        ("29991-j00.dad", _29991),
        ("29992-j00.dad", _29992),
    ):
        (tmp_path / name).write_text(text, "utf-8")
    books = Corpus.load([tmp_path])
    built = ruleset.build(books, Model.build(books))
    (rule,) = [
        each
        for each in built.rules
        if each.locator.document == "TS29.992" and each.locator.block == "6.1.1#0"
    ]
    assert rule.paths["H1/X"] == ((10415, 1), (10415, 10))


def test_no_identity_is_guessed_from_the_corpus(rules):
    """TS 29.229 6.3.43 reads Wildcarded-IMPU, which its table prints with
    no code: no name is bound to the one identity the corpus spells so
    elsewhere, and the rule is omitted, said so."""
    left = {
        (each.locator.document, each.locator.block, each.reason)
        for each in rules.omitted
    }
    assert ("TS29.229", "6.3.43#0", "unresolved-name") in left


def test_a_request_reading_rule_names_its_request(rules):
    """RFC 6733 6.2's rules read the request: on RFC 4006's CCA each binding
    names the clause of the CCR, the request the model pairs with it."""
    cca = _print(rules, "RFC4006", "3.2", False)
    held = [
        rules.rules[index] for index in cca.rules if rules.rules[index].reads_request
    ]
    assert {rule.locator.document for rule in held} == {"RFC4006", "RFC6733"}
    assert {rule.request for rule in held} == {"3.1"}


def test_every_path_rule_has_its_path(rules):
    """A `; Within:` path a print's body does not resolve leaves the block's
    rules omitted there, never held on an empty path."""
    for place in rules.prints:
        for path, _ in place.path_rules:
            assert path, place


# --- REVIEW-A S6: RECHECK-6 B1 to B3 as compiled pairs -------------------------


def _case_rules(tmp_path: Path, case_id: str) -> ruleset.RuleSet:
    """The rule set of a conformance case's own documents beside RFC
    6733."""
    (case,) = [each for each in conformance.cases() if each.id == case_id]
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    for name, text in case.documents:
        (tmp_path / name).write_text(text, "utf-8")
    books = Corpus.load([tmp_path])
    return ruleset.build(books, Model.build(books))


def test_recheck_6_b3_a_foreign_within_rule_holds_where_listed_alone(tmp_path):
    """TS 29.990's procedure on Ow-A within Ow-G, naming no command, is
    carried: TS 29.991's request, whose Ow-G's `* [ AVP ]` admits Ow-A, is
    not held to it; a body listing Ow-A down from the top level would be."""
    built = _case_rules(tmp_path, "b3-foreign-procedure-on-wildcard-child")
    (rule,) = [each for each in built.rules if each.on == (10415, 2)]
    assert rule.where.authority is ruleset.Authority.CARRIED
    (away,) = [each for each in built.prints if each.document == "TS29.991"]
    assert not ruleset.applies(rule.where, Occurrence(away.id, 16777991, False))
    assert ruleset.applies(rule.where, Occurrence(away.id, 16777991, True))


def test_recheck_6_b3_the_own_procedure_holds_where_attached(tmp_path):
    """The control: the same procedure in a block naming TS 29.990's
    command holds on that command's Ow-A within Ow-G, which a `* [ AVP ]`
    admits, and on no other print."""
    built = _case_rules(tmp_path, "b3-own-procedure-in-own-request")
    (rule,) = [each for each in built.rules if each.on == (10415, 2)]
    assert rule.where.authority is ruleset.Authority.ATTACHED
    home = next(each for each in built.prints if each.name == "Home-Own-Request")
    away = next(each for each in built.prints if each.document == "TS29.991")
    assert ruleset.applies(rule.where, Occurrence(home.id, 16777990, False))
    assert not ruleset.applies(rule.where, Occurrence(away.id, 16777991, False))


@pytest.mark.parametrize(
    ("identity", "dash", "listed"),
    [
        # B1: table 7.1.0.1's `-` under CCR, its `OC` under CCA.
        (FILTER_ID, ("6.4.2", True), ("6.4.3", False)),
        # B2: Flows' P, permitted by TS 29.214 for an admitted Flows as for
        # the one MSCC lists; its M asked of the listed one alone.
        (FLOWS, ("6.4.2", True), ("6.4.2", True)),
    ],
)
def test_recheck_6_b1_b2_a_wildcard_occurrence_and_its_listed_twin(
    rules, identity, dash, listed
):
    """The same identity admitted by `* [ AVP ]` and listed: the table's
    cell is asked of the listed one alone."""
    wildcard, _ = _facts(_print(rules, "TS32.299", *dash), identity, ANY)
    named, _ = _facts(_print(rules, "TS32.299", *listed), identity, USES)
    assert wildcard.requirement is None
    assert _cell(named) == "must"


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


def test_the_dump_filters_by_the_effective_application(rules):
    """REVIEW-A S4: Gx's commands print no application id in the header
    line; `--application 16777238` still shows them."""
    lines = list(ruleset.explain(rules, application=16777238))
    assert any(
        line.startswith("print ") and "TS29.212" in line and " 5.6.2 " in line
        for line in lines
    )


def test_the_totals_are_pinned(rules):
    """Every change to applicability shows here; regenerate with
    `python -m seanchai.ruleset totals` and review the diff."""
    assert ruleset.totals(rules) == json.loads(TOTALS.read_text("utf-8"))


def test_the_totals_count_p_requirements_and_permissions_undecided_apart(rules):
    """REVIEW-J: P permissions are undecided beyond the P requirements (TS
    29.061 16a's reference points of several, where the core leaves a P bit
    set unchecked; the requirements only S9a's members table A.7.4.1.1 leaves
    out): the totals say both, a zero kept, so that no count reads as every P
    cell decided."""
    entries = ruleset.totals(rules)["flag entries"]
    assert {"M undecided", "P undecided", "P permitted undecided"} <= set(entries)
    assert entries["P permitted undecided"] > entries["P undecided"]


def test_the_plugin_and_the_vectors_alone_read_the_rule_set():
    """The plugin's chunk (`wireshark._engine`, `wireshark._lua`, which
    `seanchai wireshark-plugin` writes) and the vectors' flags (`seanchai
    vectors`) read the rule set; no other module imports it."""
    private = {"_engine", "_lua"}
    importing = sorted(
        str(path.relative_to(ROOT / "src" / "seanchai"))
        for path in (ROOT / "src" / "seanchai").rglob("*.py")
        if "ruleset" not in path.parts
        and path.stem not in private
        and re.search(
            r"^\s*(from|import)\s.*\b(ruleset|_engine|_lua)\b",
            path.read_text("utf-8"),
            re.M,
        )
    )
    assert importing == ["cli/_consumer.py", "vectors.py", "wireshark/__init__.py"]


# --- REVIEW-B -------------------------------------------------------------------
# B1: a complete row silent on a bit disagrees with one stating it.


def _row(
    row: int,
    stance: Stance,
    cell: Cell | None = None,
    *,
    kind: Literal["avp-table", "reused"] = "avp-table",
    origin_kind: Literal["self"] | None = None,
    places: frozenset = frozenset({(0, ANY)}),
) -> FlagRow:
    return FlagRow(
        RowRef("TS29.990", "19.0.0", kind, "6.2", "6.2", row),
        (10415, 10),
        {Bit.M: stance},
        {} if cell is None else {Bit.M: cell},
        None,
        origin_kind,
        Scope(places),
    )


def _resolver(*rows: FlagRow) -> _flags.Resolver:
    """A resolver of `rows` alone: no model or corpus is read, the rows
    citing nothing outside their document."""
    held = _flags.Rows()
    for each in rows:
        held.by[each.ref.document, each.identity].append(each)
        held.copies[each.ref.document, each.ref.version, each.identity].append(each)
    return _flags.Resolver(held, cast(Any, None), cast(Any, None))


def test_review_b_b1_a_silent_row_beside_a_stating_one_is_undecided():
    """Two complete rows of one document covering a print, one stating M
    must and one silent on M: the rows disagree, and no requirement is
    imposed."""
    resolver = _resolver(_row(0, Stance.STATED, Cell.MUST), _row(1, Stance.SILENT))
    found = resolver.requirement(0, "TS29.990", (10415, 10), ANY, Bit.M)
    assert isinstance(found, Undecided)
    assert "silent" in found.why


def test_review_b_b1_rows_alike_still_agree():
    agreeing = _resolver(
        _row(0, Stance.STATED, Cell.MUST), _row(1, Stance.STATED, Cell.MUST)
    )
    found = agreeing.requirement(0, "TS29.990", (10415, 10), ANY, Bit.M)
    assert isinstance(found, Requirement)
    assert found.cell is Cell.MUST
    silent = _resolver(_row(0, Stance.SILENT), _row(1, Stance.SILENT))
    assert silent.requirement(0, "TS29.990", (10415, 10), ANY, Bit.M) is None


def test_review_b_b1_a_delegation_to_rows_differing_by_silence_is_undecided():
    """A re-used row handing M to its own document's AVP-table rows
    (`origin self`), one stating M must-not and one silent on M."""
    reused = _row(0, Stance.DELEGATED, kind="reused", origin_kind="self")
    stating = _row(1, Stance.STATED, Cell.MUST_NOT, places=frozenset())
    silent = _row(2, Stance.SILENT, places=frozenset())
    found = _resolver(reused, stating, silent).requirement(
        0, "TS29.990", (10415, 10), ANY, Bit.M
    )
    assert isinstance(found, Undecided)
    assert "silent" in found.why


# B2: an error form's rules are its own, held on an E-bit answer alone.


def test_review_b_b2_the_base_error_forms_rules_hold_on_an_e_bit_answer(rules):
    """RFC 6733's `<answer-message>` holds its rules on an E-bit answer of a
    code no print defines, where there is no print."""
    assert rules.base_error_form is not None
    form = rules.error_forms[rules.base_error_form]
    assert form.document == "RFC6733"
    assert form.rules
    for index in form.rules:
        rule = rules.rules[index]
        occurrence = Occurrence(None, None, True, form=form.id)
        assert ruleset.applies(rule.where, occurrence), rule.locator


def test_review_b_b2_an_error_form_adds_no_print_to_a_rule(rules):
    """A rule holds on a print's own body only where the model attached it
    to that print: its rules or its path rules, never because the print's
    E-bit answers take an error form holding it."""
    attached = {index: set() for index in range(len(rules.rules))}
    for place in rules.prints:
        for index in (*place.rules, *(rule for _, rule in place.path_rules)):
            attached[index].add(place.id)
    for rule in rules.rules:
        if rule.where.authority is ruleset.Authority.ATTACHED:
            assert rule.where.prints == frozenset(attached[rule.id]), rule.locator
    for form in rules.error_forms:
        for index in form.rules:
            assert form.id in rules.rules[index].where.forms


# S1: a members rule's names and a selector's tests are bound.


def test_review_b_s1_a_members_rules_names_are_bound(rules):
    """TS 29.336 6.4.2: User-Identifier holds at least one of four
    members; each is bound in its body."""
    (rule,) = [
        each
        for each in rules.rules
        if each.locator.document == "TS29.336"
        and each.locator.block == "6.4.2#0"
        and each.locator.rule == 0
    ]
    assert rule.paths["User-Identifier/User-Name"] == (
        (10415, 3102),
        (0, 1),
    )
    assert rule.paths["User-Identifier/LMSI"] == (
        (10415, 3102),
        (10415, 2400),
    )


_29993 = _29992.replace(
    """    requires H1/X and H2/X
""",
    """    requires H1/X and H2/X


; Type: Interpreted Constraints
; AVP: H2
; Command: Home-Request
; Section: 6.1.1
; Versions: 19.0.0
> Read.
    requires H1[X = 1]
""",
)


def test_review_b_s1_s2_names_are_bound_per_path_and_selector(tmp_path):
    """REVIEW-B S2: `H1/X` and `H2/X` read two Xs, each bound in the body
    of the grouped AVP its path steps through, where one spelling for the
    whole rule omitted the rule. S1: a selector's test of X reads H1's."""
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    for name, text in (
        ("29990-j00.dad", _29990),
        ("29991-j00.dad", _29991),
        ("29992-j00.dad", _29993),
    ):
        (tmp_path / name).write_text(text, "utf-8")
    books = Corpus.load([tmp_path])
    built = ruleset.build(books, Model.build(books))
    found = {
        each.locator.block: each
        for each in built.rules
        if each.locator.document == "TS29.992"
    }
    assert found["6.1.1#1"].paths["H1/X"] == ((10415, 1), (10415, 10))
    assert found["6.1.1#1"].paths["H2/X"] == ((10415, 2), (10415, 20))
    assert found["6.1.1#2"].paths["H1[X]"] == ((10415, 1), (10415, 10))
    assert [each for each in built.omitted if each.locator.document == "TS29.992"] == []


# S4: an entry read in another edition is not applied.


def test_review_b_s4_no_entry_of_another_edition_is_applied(built):
    resolved, _ = built
    registry = _sources.registry()
    stale = _sources.Registry(
        {k: dataclasses.replace(v, edition="0") for k, v in registry.columns.items()},
        {k: dataclasses.replace(v, edition="0") for k, v in registry.tables.items()},
        {
            k: dataclasses.replace(v, edition="0")
            for k, v in registry.reference_points.items()
        },
        tuple(dataclasses.replace(v, edition="0") for v in registry.prose),
        {k: dataclasses.replace(v, edition="0") for k, v in registry.rows.items()},
    )
    books = Corpus.installed()
    assert ruleset.build(books, resolved, stale).sources_used == frozenset()


# S5: the registry parses strictly and is read-only.


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("[[column]\n", "not TOML"),
        (
            '[[values]]\nname = "n"\ndocument = "X"\navp = "A"\nopen = "yes"\n'
            'cites = "1"\nsource = "s"\n',
            "open is true or false",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "override"\ndocument = "X"\n'
            'edition = "1"\nclauses = "5"\nidentities = { tabled_in = "Y" }\n'
            'cells = { M = "must" }\nsource = "s"\n',
            "reads no",
        ),
        (
            '[[tables]]\ndocument = "X"\nedition = "1"\ntables = ["1"]\n'
            'prints = "document"\nsource = "s"\n' * 2,
            "twice",
        ),
        (
            '[[tables]]\ndocument = "X"\nedition = "1"\ntables = ["1", "2"]\n'
            'prints = "document"\nsource = "s"\n'
            '[[tables]]\ndocument = "X"\nedition = "1"\ntables = ["2"]\n'
            'prints = "clauses"\nclauses = ["4"]\ncites = "4"\nsource = "s"\n',
            "tables X 2 twice",
        ),
        (
            '[[reference_points]]\ndocument = "X"\nedition = "1"\nclause = "5"\n'
            'points = ["Gi"]\nsource = "s"\n' * 2,
            "twice",
        ),
        (
            '[[tables]]\ndocument = "X"\nedition = "1"\ntables = "7.1"\n'
            'prints = "document"\nsource = "s"\n',
            "lists non-empty strings",
        ),
        (
            '[[reference_points]]\ndocument = "X"\nedition = "1"\nclause = "5"\n'
            'points = []\nsource = "s"\n',
            "lists non-empty strings",
        ),
        (
            '[[column]]\ndocument = "X"\nedition = "1"\ncolumn = "C"\n'
            'meaning = "uses"\nmarks = ["M"]\ncommand = [true, true]\n'
            'source = "s"\n',
            "command is",
        ),
        (
            '[[prose]]\nname = "n"\nkind = "default"\ndocument = "X"\n'
            'edition = "1"\nidentities = { tabled_in = "Y" }\nposition = "uses"\n'
            'cells = { M = "must" }\nsource = "s"\n',
            "names none",
        ),
    ],
)
def test_review_b_s5_the_registry_refuses_what_it_does_not_read(text, said):
    with pytest.raises(_sources.RegistryError, match=said):
        _sources.parse(text)


def test_review_b_s5_the_shared_registry_is_read_only():
    registry = _sources.registry()
    with pytest.raises(TypeError):
        cast(Any, registry.columns)[("X", "Y")] = None


# S6: a `below` column says nothing of a print listing no use below it.


def test_review_b_s6_a_below_column_holds_where_the_print_lists_its_anchor(rules):
    """OMA's SI column marks uses below Service-Information; OMA's ACA lists
    no Service-Information, so no row is placed below it there, and its
    flags hold no entry the SI column gave."""
    (aca,) = [
        each
        for each in rules.prints
        if each.document == "OMA-DDS-Charging_Data"
        and each.code == 271
        and not each.request
    ]
    service_information = (10415, 873)
    for row in rules.rows:
        if row.ref.document == "OMA-DDS-Charging_Data":
            assert (aca.id, Position("below", service_information)) not in (
                row.scope.cases
            ), row.ref
    (acr,) = [
        each
        for each in rules.prints
        if each.document == "OMA-DDS-Charging_Data"
        and each.code == 271
        and each.request
    ]
    assert any(
        (acr.id, Position("below", service_information)) in row.scope.cases
        for row in rules.rows
        if row.ref.document == "OMA-DDS-Charging_Data"
    )


# B3: a `unique` rule reads the holder's siblings, never only its AVP.


def test_review_b_b3_a_unique_rule_of_a_format_block_is_carried():
    from types import SimpleNamespace

    from seanchai.dad import ast
    from seanchai.ruleset import _classify

    block = SimpleNamespace(
        command=None,
        messages=None,
        holds="format",
        within="Example-Group",
        reference="TS29.990",
    )
    said = _classify.authority(cast(Any, block), ast.UniqueRule(), "TS29.990")
    assert said is ruleset.Authority.CARRIED
    ranged = _classify.authority(
        cast(Any, block), ast.RangeRule(low=1, high=2), "TS29.990"
    )
    assert ranged is ruleset.Authority.FORMAT


# --- BUILD-D --------------------------------------------------------------------

SESSION_ID = (0, 263)
VISITED_NETWORK_IDENTIFIER = (10415, 600)
SPECIFIC_APN_INFO = (10415, 1472)
TERMINATION_CAUSE = (0, 295)
FRAMED_APPLETALK_LINK = (0, 37)


def test_build_d_r1_a_listed_avp_holds_its_definitions_row_last(rules):
    """BUILD-D ruling 1: RFC 5866's RAR lists Session-Id and RFC 5866 states
    nothing of its bits: RFC 6733's row, its definition's, holds where it is
    listed ("definition", the last tier)."""
    rar = _print(rules, "RFC5866", "5.5", True)
    m, _ = _facts(rar, SESSION_ID, USES)
    assert _cell(m) == "must"
    assert isinstance(m.requirement, ruleset.Requirement)
    (row,) = m.requirement.via
    assert (row.document, row.section) == ("RFC6733", "4.5")


def test_build_d_r1_the_definition_tier_never_holds_at_a_wildcard(rules):
    """An occurrence `* [ AVP ]` alone admits is asked nothing by the
    definition's row: no entry at `any` comes of it."""
    rar = _print(rules, "RFC5866", "5.5", True)
    assert all(entry.position != ANY for entry in rar.flags.get(SESSION_ID, ()))


def test_build_d_r6_a_nested_position_two_documents_rule_on_is_undecided(rules):
    """BUILD-D ruling 6: inside TS 29.272's Specific-APN-Info, which TS 29.273's
    STa DEA carries, TS 29.272 table 7.3.1/2 asks Visited-Network-Identifier
    M clear and TS 29.273 table 5.2.3.1/1 M set: the cell is undecided, while
    at the DEA's own uses TS 29.273's row holds. FLAGPREC leaves it so: held
    to TS 29.273 (tier 2), every valid vector of the prints carrying the
    group drew a note (`_flags._UNPREFERRED`)."""
    dea = _print(rules, "TS29.273", "5.2.2.1.2", False)
    inside = Position("inside", SPECIFIC_APN_INFO)
    m, _ = _facts(dea, VISITED_NETWORK_IDENTIFIER, inside)
    assert isinstance(m.requirement, Undecided)
    assert {row.document for row in m.requirement.via} == {"TS29.272", "TS29.273"}
    m, _ = _facts(dea, VISITED_NETWORK_IDENTIFIER, ANY)
    assert isinstance(m.requirement, Requirement)
    assert m.requirement.via[-1].document == "TS29.273"


def test_flagprec_a_precedence_note_settles_a_nested_position(rules):
    """FLAGPREC tier 1: inside TS 29.336's Monitoring-Event-Config-Status,
    which TS 29.272's NOR carries, TS 29.272 table 7.3.1/2 asks
    SCEF-Reference-ID M "Must not set" and the group's TS 29.336 M set, as
    its definition does; the table's NOTE 1 says its M-bit
    settings "override those of the defining specifications that are
    referenced": TS 29.272's row decides, citing the note. Likewise TS 29.338
    6.3.3.1's External-Identifier inside TS 29.336's User-Identifier, and TS
    29.212 5.4.0's "Unless otherwise stated", its table clearing
    Trace-Reference's M bit inside TS 29.272's Trace-Data."""
    cases = [
        (
            "TS29.272",
            "7.2.17",
            True,
            (10415, 3124),
            (10415, 3142),
            "TS29.272 7.3.1 NOTE 1",
        ),
        (
            "TS29.338",
            "6.3.2.3",
            True,
            (10415, 3111),
            (10415, 3102),
            "TS29.338 5.3.3.1 and 6.3.3.1 NOTE 1",
        ),
        (
            "TS29.212",
            "5.6.2",
            True,
            (10415, 1459),
            (10415, 1458),
            "TS29.212 5.4.0 re-used AVPs unless otherwise stated",
        ),
    ]
    for document, section, request, identity, group, name in cases:
        place = _print(rules, document, section, request)
        m, _ = _facts(place, identity, Position("inside", group))
        assert isinstance(m.requirement, Requirement), (document, identity)
        assert m.requirement.cell is Cell.MUST_NOT
        assert m.requirement.via[0].cited == name
        assert m.requirement.via[-1].kind == "reused"


_PRECEDENCE_REFERENCED = """\
; Specification: 3GPP TS 29.992
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: RFC6733


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May   M.not
Pr-X              30     6.2.1     Unsigned32    M,V    P     -
"""

# TS 29.991 defines Pr-G holding TS 29.992's Pr-X, its table of re-used AVPs
# setting Pr-X's M bit (`MUST`) or leaving it to TS 29.992 (`-`).
_PRECEDENCE_GROUP = """\
; Specification: 3GPP TS 29.991
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: TS29.992, RFC6733


; Type: Grouped AVP
; Name: Pr-G
; Section: 6.2.2
Pr-G ::= < AVP header: 20 10415 >
        [ Pr-X ]


; Type: AVP Table
; Section: 6.2
; Columns: Name   Code   Section   Type          Must   May   M.not
Pr-G              20     6.2.2     Grouped       M,V    P     -


; Type: Reused AVPs
; Section: 6.3
; Table: 6.3/1
; Columns: Name   From       M-bit
Pr-X              TS29.992   {m}
"""

# TS 29.990's command carries Pr-G; its table of re-used AVPs clears Pr-X's M
# bit, and a `[[precedence]]` entry says its settings override those of the
# specifications its rows reference.
_PRECEDENCE_PRINT = """\
; Specification: 3GPP TS 29.990
; Version: 19.0.0
; Vendor-ID: 10415
; Bases: TS29.991, TS29.992, RFC6733


; Type: Message
; Name: Home-Request, HR
; Section: 6.1.1
<Home-Request> ::= < Diameter Header: 9, REQ, PXY, 16777990 >
        < Session-Id >
        { Auth-Session-State }
        { Origin-Host }
        { Origin-Realm }
        { Destination-Realm }
        [ Pr-G ]
        *[ AVP ]


; Type: Reused AVPs
; Section: 6.3
; Table: 6.3/1
; Columns: Name   From       M-bit
Pr-X              TS29.992   MUST-NOT
"""

_PRECEDENCE_ENTRY = """\
[[precedence]]
name = "TS29.990 6.3 NOTE 1"
document = "TS29.990"
edition = "19.0.0"
tables = ["6.3/1"]
bits = ["M"]
cites = "6.3"
source = "The M-bit settings for re-used AVPs override those of the defining\
 specifications that are referenced."
"""


@pytest.mark.parametrize(("m", "settled"), [("-", True), ("MUST", False)])
def test_review_j_precedence_overrides_the_referenced_specifications_statement(
    tmp_path, m, settled
):
    """REVIEW-J: a `[[precedence]]` entry says a document's re-used rows
    override "the defining specifications that are referenced". Inside a
    group of another document, the row settles the bit over the group's
    document only where what the group's document says is the referenced
    specification's statement, its rows: TS 29.991 leaving Pr-X's M bit to
    TS 29.992 (`-`), TS 29.990's M clear decides. Where TS 29.991 sets it of
    its own (`MUST`), coming to what TS 29.992 says but not resting on it,
    the note does not reach it: the cell is held by preference alone."""
    shutil.copy(CORPUS_DIR / "rfc" / "rfc6733.dad", tmp_path / "rfc6733.dad")
    for name, text in (
        ("29990-j00.dad", _PRECEDENCE_PRINT),
        ("29991-j00.dad", _PRECEDENCE_GROUP.format(m=m)),
        ("29992-j00.dad", _PRECEDENCE_REFERENCED),
    ):
        (tmp_path / name).write_text(text, "utf-8")
    books = Corpus.load([tmp_path])
    built = ruleset.build(books, Model.build(books), _sources.parse(_PRECEDENCE_ENTRY))
    place = _print(built, "TS29.990", "6.1.1", True)
    m_fact, _ = _facts(place, (10415, 30), Position("inside", (10415, 20)))
    found = m_fact.requirement
    if settled:
        assert isinstance(found, Requirement)
        assert found.cell is Cell.MUST_NOT
        assert found.via[0].cited == "TS29.990 6.3 NOTE 1"
    else:
        assert isinstance(found, ruleset.Preferred)
        assert found.held is Cell.MUST_NOT
        assert found.over[0].document == "TS29.991"


def test_flagprec_a_cell_no_text_decides_is_preferred_to_the_carrying_document(
    rules,
):
    """FLAGPREC tier 2: inside TS 29.272's APN-Configuration, which TS
    29.273's STa DEA carries, TS 29.273 table 5.2.3.1/1 asks Service-Selection
    P "Must not" and TS 29.272 takes it from RFC 5778, whose section 6 puts
    P in its May column; no text says which governs:
    TS 29.273's, the document defining the interface, is preferred, the
    other's rows kept beside it. Inside TS 29.229's Supported-Features, which
    TS 32.299's ACR carries, its table 7.2.0.1 asks Feature-List M set where
    TS 29.229 clears it; inside TS 29.212's Fixed-User-Location-Info TS 32.299
    leaves Logical-Access-ID free where TS 29.212 clears it: preferred and
    checking nothing."""
    dea = _print(rules, "TS29.273", "5.2.2.1.2", False)
    _, p = _facts(dea, (0, 493), Position("inside", (10415, 1430)))
    assert isinstance(p.requirement, ruleset.Preferred)
    assert p.requirement.held is Cell.MUST_NOT
    assert {row.document for row in p.requirement.via} == {"TS29.273"}
    assert p.requirement.over[0].document == "TS29.272"
    assert p.requirement.over[-1].document == "RFC5778"
    assert p.requirement.via[-1].table == "5.2.3.1/1"
    acr = _print(rules, "TS32.299", "6.2.2", True)
    m, _ = _facts(acr, (10415, 629), Position("inside", (10415, 628)))
    assert isinstance(m.requirement, ruleset.Preferred)
    assert m.requirement.held is Cell.MUST
    assert m.requirement.via[-1].document == "TS32.299"
    assert m.requirement.over[-1].document == "TS29.229"
    m, _ = _facts(acr, (13019, 302), Position("inside", (10415, 2825)))
    assert isinstance(m.requirement, ruleset.Preferred)
    assert m.requirement.cell is Cell.MAY
    assert m.requirement.held is None


def test_flagprec_rows_that_agree_either_way_decide_an_unplaced_row(rules):
    """A row the registry cannot place decides nothing unless what holds is
    the same with it and without it: TS 32.299's CCA leaves Logical-Access-
    ID's cell blank, and its table 7.1.0.1 row, holding or not, is what the
    listed occurrence is read by (the definition's, the same row): M set."""
    cca = _print(rules, "TS32.299", "6.4.3", False)
    for identity in ((10415, 2711), (10415, 2712)):
        m, _ = _facts(cca, identity, USES)
        assert _cell(m) == "must", identity


def test_flagprec_the_engine_marks_a_preferred_cell_and_cites_the_other():
    """The core's fact for a preferred cell holds its cell, `pf` and where
    the document it is preferred to writes its own (`ov`), and where that
    row takes the AVP from another document, where that one states the bit
    (`os`, REVIEW-J: TS 29.272 table 7.3.1/2's Service-Selection, from RFC
    5778 section 6); one preferred free or silent checks nothing, and keeps
    `pf` so that the core does not hold it to RFC 6733 4.1's P default,
    one of its two readings only (REVIEW-J)."""
    from seanchai.wireshark import _engine

    class Cites:
        def row(self, ref):
            return {"A": 1, "B": 2, "C": 3}[ref.document]

    mine = RowRef("A", "1", "avp-table", "t", "1", 0)
    other = RowRef("B", "1", "reused", "u", "2", 0)
    source = RowRef("C", None, "avp-table", None, "6", 0)
    fact = FlagFact(ruleset.Preferred(Cell.MUST, (mine,), (other,)))
    found = _engine._fact(fact, cast(Any, Cites()))
    assert (found.cell, found.at, found.preferred, found.over) == ("must", 1, True, 2)
    assert found.source is None
    fact = FlagFact(ruleset.Preferred(Cell.MUST_NOT, (mine,), (other, source)))
    found = _engine._fact(fact, cast(Any, Cites()))
    assert (found.cell, found.over, found.source) == ("must_not", 2, 3)
    for held in (Cell.MAY, None):
        fact = FlagFact(ruleset.Preferred(held, (mine,), (other,)))
        found = _engine._fact(fact, cast(Any, Cites()))
        assert (found.cell, found.preferred, found.over) == (None, True, None)


def test_build_d_r4_termination_cause_takes_rfc_4005s_values_and_is_open(rules):
    """BUILD-D ruling 4: RFC 6733 8.15 leaves Termination-Cause's values to
    the IANA registry, open to new ones (11.3.4), and RFC 4005 9.3.5
    "extends the definitions": its 11 to 32 are values of the AVP."""
    found = rules.values[TERMINATION_CAUSE]
    assert found.open
    assert {1, 8, 11, 32} <= found.values
    assert found.cites == "11.3.4"


def test_build_d_r7_a_wildcard_reads_the_prints_documents_meaning(rules):
    """BUILD-D ruling 7: RFC 4072's DER admits Framed-AppleTalk-Link by
    `* [ AVP ]`; RFC 4072 means it as its [NASREQ], RFC 4005, whose reading
    (and spelling) the occurrence is held to, not RFC 7155's definition."""
    der = _print(rules, "RFC4072", "3.1", True)
    reading = rules.readings[der.admitted[FRAMED_APPLETALK_LINK]]
    assert (reading.name, reading.read_through) == (
        "Framed-AppleTalk-Link",
        "RFC4005",
    )
