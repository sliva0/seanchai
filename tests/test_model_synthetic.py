"""Model rules no committed document shows, over the smallest fixture corpus
that does.

Each case says why the corpus cannot show it: no pair of documents
disagrees that way, or a defective file would be needed. Everything the
corpus does show is in `test_model.py`.
"""

from pathlib import Path

import pytest
from conftest import _RULES

from seanchai import corpus, dictionary, model
from seanchai.dad import ast
from seanchai.model import AvpFlag, DataType, FlagRules

_M = frozenset({AvpFlag.MANDATORY})
_V = frozenset({AvpFlag.VENDOR})
_MUST = ast.MBitOverride.MUST
_MUST_NOT = ast.MBitOverride.MUST_NOT


def _spec(specification, *sections, vendor_id=10415, bases=()) -> ast.Specification:
    ietf = specification.startswith("RFC")
    return ast.Specification(
        specification=specification,
        version=None if ietf else "18.1.0",
        vendor_id=0 if ietf else vendor_id,
        bases=tuple(bases),
        sections=sections,
    )


def _model(*specs: ast.Specification) -> model.Model:
    return model.Model.build(
        corpus.Corpus(
            (corpus.Entry(Path(f"{n}.dad"), spec) for n, spec in enumerate(specs)),
            rules=_RULES,
        ),
        holes=model.HolePolicy.ANY,
    )


def _rule(name: str) -> ast.AvpRule:
    return ast.AvpRule(name=name, presence=ast.Presence.OPTIONAL)


def _grouped(name, code, *members, vendor_id=10415) -> ast.GroupedAvp:
    return ast.GroupedAvp(
        name=name,
        source=ast.SourceRef(section="6.3.1"),
        code=code,
        vendor_id=vendor_id,
        avps=tuple(map(_rule, members)),
    )


def _table(*rows: ast.AvpTableRow, flagless=False) -> ast.AvpTable:
    columns = tuple(ast.AvpColumn)
    if flagless:
        # RFC 5777's shape: Name, Code, Section and Type.
        columns = (
            ast.AvpColumn.NAME,
            ast.AvpColumn.CODE,
            ast.AvpColumn.SECTION,
            ast.AvpColumn.TYPE,
        )
    return ast.AvpTable(
        source=ast.SourceRef(section="6.3.0"), columns=columns, rows=rows
    )


def _row(
    name, code, data_type: DataType | None = DataType.UNSIGNED32, **flags
) -> ast.AvpTableRow:
    """A row placing `flags`; without any, its flag cells are dashes."""
    return ast.AvpTableRow(
        name=name,
        code=code,
        data_type=data_type,
        flag_rules=ast.AvpFlagRules(**flags),
    )


def _reused(origin: str, *rows: tuple[str, ast.MBitOverride | None]) -> ast.ReusedAvps:
    return ast.ReusedAvps(
        table="1",
        source=ast.SourceRef(section="6.3.0"),
        rows=tuple(
            ast.ReusedAvpRow(name=name, origin=origin, m_bit=m_bit)
            for name, m_bit in rows
        ),
    )


def _message(*members: str, application_id: int | None = 16777216) -> ast.Message:
    return ast.Message(
        name="Test-Request",
        abbreviation="TR",
        source=ast.SourceRef(section="5.6.2"),
        command_code=300,
        flags=frozenset({ast.CommandFlag.REQUEST}),
        application_id=application_id,
        avps=tuple(map(_rule, members)),
    )


# TS 29.800's `Bundle` holds `Feature`; both put V in Must and M in Must not.
_ORIGIN = _spec(
    "3GPP TS 29.800",
    _grouped("Bundle", 1, "Feature"),
    _table(
        _row("Bundle", 1, DataType.GROUPED, must=_V, must_not=_M),
        _row("Feature", 2, must=_V, must_not=_M),
    ),
)


@pytest.mark.parametrize(
    ("citing", "expected"),
    [
        # A citing table's cell outranks the re-used row's M-bit.
        (
            [_table(_row("Feature", 2, must=_V, may=_M)), ("Feature", _MUST)],
            FlagRules(must=_V, may=_M),
        ),
        # The M-bit fills the M a citing row leaves, ahead of the origin.
        (
            [_table(_row("Feature", 2, must=_V)), ("Feature", _MUST)],
            FlagRules(must=_M | _V),
        ),
        # Each flag is the first citing row's placing it; the M-bit ranks
        # below both rows.
        (
            [
                _table(_row("Feature", 2, must=_V)),
                _table(_row("Feature", 2, must=_M, may=_V)),
                ("Feature", _MUST_NOT),
            ],
            FlagRules(must=_M | _V),
        ),
        # A flag nothing of the citing document places is the origin's.
        (
            [_table(_row("Feature", 2, must=_V)), ("Feature", None)],
            FlagRules(must=_V, must_not=_M),
        ),
    ],
    ids=["cell-over-m-bit", "m-bit-over-origin", "first-row-each", "origin-last"],
)
def test_a_citing_documents_flags_rank_cells_then_m_bit_then_origin(citing, expected):
    """No committed document both tabulates a re-used AVP and marks its
    M-bit otherwise; TS 29.272's RAT-Type shows the M-bit over the origin."""
    sections = [
        each if isinstance(each, ast.AvpTable) else _reused("TS29.800", each)
        for each in citing
    ]

    found = _model(_ORIGIN, _spec("3GPP TS 29.900", *sections)).resolve(
        "TS29.900", "Feature"
    )

    assert found is not None and found.flag_rules == expected


def test_a_file_citing_itself_reads_its_own_rules():
    """TS 29.212's Gxx tables re-use TS 29.212's own AVPs; none marks an
    M-bit against its own table."""
    spec = _spec(
        "3GPP TS 29.900",
        _table(_row("Feature", 2, must=_M | _V)),
        _reused("TS29.900", ("Feature", _MUST_NOT)),
    )

    found = _model(spec).resolve("TS29.900", "Feature")

    assert found is not None and found.flag_rules == FlagRules(must=_M | _V)


def test_an_m_bit_alone_completes_no_vendor_avp():
    """Over an IETF reading RFC 6733's V rule completes it (TS 29.273's Key);
    a vendor reading stating no flags stays a hole."""
    origin = _spec("3GPP TS 29.800", _table(_row("Feature", 2), flagless=True))
    citing = _spec("3GPP TS 29.900", _reused("TS29.800", ("Feature", _MUST)))

    hole = _model(origin, citing).hole("TS29.900", "Feature")

    assert hole is not None and hole.missing == (model.Missing.FLAG_RULES,)


def test_an_untyped_origin_takes_the_citing_tables_type_and_stays_a_hole():
    """RFC 4590 types none of its attributes; its corrections now type the
    Digest AVPs TS 29.229 re-uses. Uncorrected, TS 29.229's table typed them,
    and its flags differing from the origin's are no conflict."""
    origin = _spec(
        "RFC4590", _table(_row("Digest-Qop", 110, None, may=_M, must_not=_V))
    )
    citing = _spec(
        "3GPP TS 29.900",
        _table(_row("Digest-Qop", 110, DataType.UTF8_STRING, must=_M, must_not=_V)),
        _reused("RFC4590", ("Digest-Qop", None)),
    )
    built = _model(origin, citing)

    found = built.resolve("TS29.900", "Digest-Qop")

    assert found is not None
    assert (found.defined_in, found.data_type) == ("RFC4590", DataType.UTF8_STRING)
    assert found.flag_rules == FlagRules(must=_M, must_not=_V)
    hole = built.hole("RFC4590", "Digest-Qop")
    assert hole is not None and hole.missing == (model.Missing.DATA_TYPE,)


@pytest.mark.parametrize(
    ("theirs", "ours", "expected"),
    [
        # Two codes for one name.
        (
            _spec("3GPP TS 29.901", _table(_row("Thing", 2, must=_V))),
            _spec("3GPP TS 29.900", _table(_row("Thing", 1, None), flagless=True)),
            ("data_type", "flag_rules"),
        ),
        # (10415, 1) and (999, 1) are two AVPs, whatever the name says.
        (
            _spec(
                "3GPP TS 29.901",
                _grouped("Thing", 1, "A", vendor_id=999),
                _table(_row("Thing", 1, DataType.GROUPED, must=_V)),
                vendor_id=999,
            ),
            _spec(
                "3GPP TS 29.900",
                _grouped("Thing", 1, "A"),
                _reused("TS29.901", ("Thing", None)),
            ),
            ("flag_rules",),
        ),
        # A Time row with blank flag cells takes no flags from an Unsigned32
        # reading of its code.
        (
            _spec("3GPP TS 29.901", _table(_row("Thing", 1, must=_V))),
            _spec("3GPP TS 29.900", _table(_row("Thing", 1, DataType.TIME))),
            ("flag_rules",),
        ),
    ],
    ids=["code", "vendor", "type"],
)
def test_readings_that_disagree_fill_nothing_and_leave_a_hole_naming_both(
    theirs, ours, expected
):
    """The committed corpus holds no such pair: the linter reports them,
    and the corrections settle each."""
    if not any(isinstance(each, ast.ReusedAvps) for each in ours.sections):
        ours = ours.model_copy(update={"bases": ("TS29.901",)})

    hole = _model(theirs, ours).hole("TS29.900", "Thing")

    assert hole is not None
    assert (hole.missing, hole.conflict) == (expected, "TS29.901")
    assert str(hole).endswith("TS29.901's reading, which states it, disagrees")


@pytest.mark.parametrize(
    ("theirs", "vendor_id"),
    [
        # The same type and code: the blank row takes the flags.
        (_row("Thing", 1, DataType.TIME, must=_V), 10415),
        # A row placing V nowhere fixed claims no vendor, so its file's
        # `; Vendor-ID:` is no claim against the citing file's.
        (_row("Thing", 1, DataType.TIME, may=_V), 999),
    ],
    ids=["same-type", "vendor-unstated"],
)
def test_readings_that_agree_fill_each_other(theirs, vendor_id):
    base = _spec("3GPP TS 29.901", _table(theirs), vendor_id=vendor_id)
    ours = _spec(
        "3GPP TS 29.900", _table(_row("Thing", 1, DataType.TIME)), bases=["TS29.901"]
    )

    found = _model(base, ours).resolve("TS29.900", "Thing")

    assert found is not None and found.identity == (10415, 1)
    assert found.flag_rules == FlagRules.printed(theirs.flag_rules)


def test_a_row_printing_no_type_takes_the_body_another_document_defines():
    """No committed row lacks a type its name's definition states."""
    base = _spec("3GPP TS 29.901", _grouped("Thing", 1, "A"))
    ours = _spec(
        "3GPP TS 29.900",
        _table(_row("Thing", 1, None, must=_V)),
        bases=["TS29.901"],
    )

    found = _model(base, ours).resolve("TS29.900", "Thing")

    assert isinstance(found, model.Grouped)
    assert [member.name for member in found.members] == ["A"]


def test_a_citing_row_stating_no_code_does_not_replace_the_origins_member():
    """Through TS 32.299, M2M-Information keeps oneM2M's Originator because
    the two codes differ; a citing row with no code is no evidence either
    way, so the origin's member stays."""
    citing = _spec(
        "3GPP TS 29.900",
        _table(_row("Feature", None, must=_M | _V)),
        _reused("TS29.800", ("Bundle", None)),
    )
    built = _model(_ORIGIN, citing)

    bundle = built.resolve("TS29.900", "Bundle")

    assert isinstance(bundle, model.Grouped)
    assert bundle.members[0].avp is built.resolve("TS29.800", "Feature")


# --- a body among its own descendants ----------------------------------------
# No specification does this; resolution cuts the recursion so a defective
# file cannot loop.


def test_a_grouped_avp_holding_itself_is_cut_and_walked_past():
    spec = _spec(
        "3GPP TS 29.900",
        _grouped("Loop", 1, "Loop", "AVP", "Missing"),
        _table(_row("Loop", 1, DataType.GROUPED, must=_V)),
        _message("Loop", "AVP"),
    )
    built = _model(spec)

    loop = built.resolve("TS29.900", "Loop")
    (message,) = built.messages("TS29.900")

    assert isinstance(loop, model.Grouped)
    assert (loop.members[0].avp, loop.members[0].hole) == (None, None)
    walked = message.walk()
    assert [member.name for member in walked] == ["Loop", "AVP", "Missing"]
    assert walked[2].hole is not None


@pytest.mark.parametrize("own_ping", [False, True], ids=["both-reused", "own-ping"])
def test_a_body_read_through_a_citing_document_is_cut_where_it_recurs(own_ping):
    """`Ping` holds `Pong` and `Pong` holds `Ping`. Read through the citing
    document, the inner `Ping` is the one being resolved, so it is cut,
    whether the citing document re-uses `Ping` too or defines its own."""
    ping = _grouped("Ping", 1, "Pong")
    origin = _spec(
        "3GPP TS 29.800",
        *([] if own_ping else [ping]),
        _grouped("Pong", 2, "Ping"),
        _table(
            _row("Ping", 1, DataType.GROUPED, must=_V, must_not=_M),
            _row("Pong", 2, DataType.GROUPED, must=_V, must_not=_M),
        ),
    )
    if own_ping:
        citing = _spec(
            "3GPP TS 29.900",
            ping,
            _table(_row("Ping", 1, DataType.GROUPED, must=_V, must_not=_M)),
            _reused("TS29.800", ("Pong", _MUST)),
        )
    else:
        citing = _spec(
            "3GPP TS 29.900", _reused("TS29.800", ("Ping", _MUST), ("Pong", _MUST))
        )

    found = _model(origin, citing).resolve("TS29.900", "Ping")

    assert isinstance(found, model.Grouped)
    pong = found.members[0].avp
    assert isinstance(pong, model.Grouped)
    assert pong.flag_rules == FlagRules(must=_M | _V)
    assert (pong.members[0].avp, pong.members[0].hole) == (None, None)


def test_a_cut_does_not_replace_another_avp_of_the_name():
    """The citing document's own `Feature` (10415, 3) holds the re-used
    `Bundle`, whose `Feature` is oneM2M's (45687, 2): the name recurs, the
    AVP does not, so the body keeps oneM2M's member."""
    origin = _spec(
        "oneM2M TS-0004",
        _grouped("Bundle", 1, "Feature", vendor_id=45687),
        _table(
            _row("Bundle", 1, DataType.GROUPED, must=_M | _V),
            _row("Feature", 2, must=_M | _V),
        ),
        vendor_id=45687,
    )
    citing = _spec(
        "3GPP TS 29.900",
        _grouped("Feature", 3, "Bundle"),
        _table(_row("Feature", 3, DataType.GROUPED, must=_V, must_not=_M)),
        _reused("oneM2M-TS-0004", ("Bundle", None)),
    )
    built = _model(origin, citing)

    feature = built.resolve("TS29.900", "Feature")

    assert isinstance(feature, model.Grouped)
    bundle = feature.members[0].avp
    assert isinstance(bundle, model.Grouped)
    assert bundle.members[0].avp is built.resolve("oneM2M-TS-0004", "Feature")


# --- commands ----------------------------------------------------------------


def test_a_header_keeps_its_own_id_against_an_application_scope():
    """No committed header disagrees with its block; the linter's
    application-header-mismatch reports one that does."""
    spec = _spec(
        "3GPP TS 29.900",
        ast.ApplicationScope(
            name="Gx",
            source=ast.SourceRef(section="1.1"),
            application_id=16777238,
            applies_to=("5.*",),
        ),
        _message(application_id=16777266),
    )

    (application,) = _model(spec).applications("TS29.900")

    assert (application.application_id, application.name) == (16777266, None)


def test_no_answer_message_where_neither_a_document_nor_its_bases_print_one():
    """Every committed document reaches RFC 6733's."""
    assert _model(_spec("3GPP TS 29.900")).answer_message("TS29.900") is None


def test_an_error_answer_a_base_gives_names_the_copy_the_base_resolved_to():
    """A Release 18 document printing no `<answer-message>` takes its Release
    18 base's, not the newer copy the corpus also holds. No committed base
    resolves to an older copy for an error answer: every document's comes
    from RFC 6733 or from TS 29.229 and 3GPP2 X.S0013-006, held once."""
    answer = ast.AnswerMessage(
        source=ast.SourceRef(section="7.3.1"), avps=(_rule("Session-Id"),)
    )
    older = _spec("3GPP TS 29.800", answer)
    newer = older.model_copy(update={"version": "19.0.0"})
    reply = _message().model_copy(update={"name": "Test-Answer", "flags": frozenset()})
    citing = _spec("3GPP TS 29.900", reply, bases=("TS29.800",))
    built = _model(older, newer, citing)

    taken = built.answer_message("TS29.900")
    assert taken is not None
    assert (taken.defined_in, taken.defined_version) == ("TS29.800", "18.1.0")
    assert taken.document == "TS29.800 V18.1.0"

    written = dictionary.build(built, documents=("TS29.900",))
    (entry,) = written.answer_messages
    assert entry.id == "TS29.900/TS29.800 V18.1.0:7.3.1"
    copies = {(each.reference, each.version) for each in written.resolved}
    assert ("TS29.800", "18.1.0") in copies
    assert ("TS29.800", "19.0.0") not in copies


def test_a_bit_table_a_vendor_document_prints_for_an_ietf_avp_is_in_the_ietf():
    """TS 29.273 numbers bits of RFC 5447's MIP6-Feature-Vector in prose no
    extractor reads, so no committed vendor document prints a bits table for
    an IETF AVP: the table is the AVP's, in its vendor space, while the
    document's experimental result codes stay in its own."""
    rfc = _spec(
        "RFC 5447",
        _table(_row("MIP6-Feature-Vector", 124, DataType.UNSIGNED64)),
    )
    bits = ast.ValueTable(
        avp="MIP6-Feature-Vector",
        kind=ast.ValueKind.BITS,
        source=ast.SourceRef(section="5.2.3.3"),
        rows=(ast.ValueRow(name="GTPv2_SUPPORTED", value=46),),
    )
    codes = ast.ValueTable(
        avp="Experimental-Result-Code",
        kind=ast.ValueKind.RESULT_CODES,
        source=ast.SourceRef(section="5.2.4"),
        rows=(ast.ValueRow(name="DIAMETER_ERROR_USER_UNKNOWN", value=5001),),
    )
    citing = _spec(
        "3GPP TS 29.900",
        ast.ReusedAvps(
            source=ast.SourceRef(section="5.2.3.1"),
            rows=(ast.ReusedAvpRow(name="MIP6-Feature-Vector", origin="RFC5447"),),
        ),
        bits,
        codes,
    )
    built = _model(rfc, citing)

    placed = {table.avp: table.vendor_id for table in built.value_tables("TS29.900")}
    assert placed == {"MIP6-Feature-Vector": 0, "Experimental-Result-Code": 10415}
    avp = built.resolve("TS29.900", "MIP6-Feature-Vector")
    assert avp is not None and avp.value_table is not None
    assert avp.value_table.vendor_id == 0


def _parsed(text: str) -> ast.Specification:
    from seanchai.dad import parser

    return parser.parse(text)


_KIN_TABLE = """
; Type: AVP Table
; Section: 4
; Columns: Name     Code   Section   Type          Must
Ex-Group   9001  4.1  Grouped      M
Ex-A       9002  4.2  OctetString  M
Ex-B       9003  4.3  OctetString  M
"""


def test_a_block_within_a_grouped_avp_reaches_its_kins_prints():
    """A block `; Within:` a grouped AVP holds in the same AVP as the
    documents its own is built on print it, and in the base's print where
    its own document defines no command, an extension of its AVPs: RFC
    8581's SourceID within RFC 7683's OC-OLR. A nearer document's blocks on
    a member set aside the others'; a document extending the extension is
    one hop further, and not reached."""
    base = _parsed(
        "; Specification: RFC 9901\n; Vendor-ID: 0\n\n\n"
        "; Type: Grouped AVP\n; Name: Ex-Group\n; Section: 4.1\n"
        "Ex-Group ::= < AVP header: 9001 >\n        [ Ex-A ]\n      * [ AVP ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Ex-A\n; Within: Ex-Group\n"
        '; Section: 4.1\n"A is short."\n    length 1..4 octets\n' + _KIN_TABLE
    )
    extension = _parsed(
        "; Specification: RFC 9902\n; Vendor-ID: 0\n; Bases: RFC9901\n\n\n"
        "; Type: Grouped AVP\n; Name: Ex-Group\n; Section: 4.1\n"
        "Ex-Group ::= < AVP header: 9001 >\n        [ Ex-A ]\n        [ Ex-B ]\n"
        "      * [ AVP ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Ex-B\n; Within: Ex-Group\n"
        '; Section: 4.1\n"B goes with A."\n    requires Ex-A\n' + _KIN_TABLE
    )
    derived = _parsed(
        "; Specification: RFC 9903\n; Vendor-ID: 0\n; Bases: RFC9901\n\n\n"
        "; Type: Message\n; Name: Ex-Request, EXR\n; Section: 3.1\n"
        "<Ex-Request> ::= < Diameter Header: 9, REQ, 99 >\n"
        "        [ Ex-Group ]\n\n\n"
        "; Type: Grouped AVP\n; Name: Ex-Group\n; Section: 4.1\n"
        "Ex-Group ::= < AVP header: 9001 >\n        [ Ex-A ]\n        [ Ex-B ]\n\n\n"
        "; Type: Interpreted Constraints\n; AVP: Ex-B\n; Within: Ex-Group\n"
        '; Section: 4.1\n"B is long."\n    length 8 octets\n' + _KIN_TABLE
    )
    built = _model(base, extension, derived)

    def held(reference: str) -> set[tuple[str, str]]:
        found = built.resolve(reference, "Ex-Group")
        assert isinstance(found, model.Grouped)
        return {(each.reference, each.avp) for each in found.member_constraints}

    # The extension's block reaches the base's print, beside the base's own.
    assert held("RFC9901") == {("RFC9901", "Ex-A"), ("RFC9902", "Ex-B")}
    assert held("RFC9902") == {("RFC9901", "Ex-A"), ("RFC9902", "Ex-B")}
    # A document with commands reads its own Ex-B, and takes the base's Ex-A.
    assert held("RFC9903") == {("RFC9901", "Ex-A"), ("RFC9903", "Ex-B")}
