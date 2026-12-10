"""`seanchai diff` and `seanchai.diff`: what changed for a stack, over two
versions of a private document read in the installed corpus."""

import json
from typing import Any

import pytest
from click.testing import CliRunner
from conftest import _CORPUS_DIR

from seanchai import diff
from seanchai.cli import main
from seanchai.corpus import Corpus, Rules
from seanchai.model import HolePolicy, Model

_OLD = """\
; Specification: Private ACME-HSS
; Version: 4.2
; Vendor-ID: 99999
; Bases: RFC6733


; Type: Message
; Name: ACME-Probe-Request, APR
; Section: 1
<ACME-Probe-Request> ::= < Diameter Header: 9999, REQ, 4242 >
        < Session-Id >
        { ACME-Token }
        [ ACME-Mode ]
        [ ACME-Group ]
        * [ AVP ]


; Type: Message
; Name: ACME-Probe-Answer, APA
; Section: 1
<ACME-Probe-Answer> ::= < Diameter Header: 9999, 4242 >
        < Session-Id >
        { Result-Code }


; Type: Grouped AVP
; Name: ACME-Group
; Section: 2.3
ACME-Group ::= < AVP header: 3 99999 >
        { ACME-Token }


; Type: Enumerated AVP
; Name: ACME-Mode
; Section: 2.2
ACME-Mode ::= < Enumerated AVP header: 2 99999 >
        FAST = 0
        SLOW = 1
        GONE = 2


; Type: AVP Table
; Section: 2
; Columns: Name   Code   Type          Must   May   S.not   M.not
ACME-Token        1      OctetString   M,V    -     -       -
ACME-Mode         2      Enumerated    M,V    -     -       -
ACME-Group        3      Grouped       M,V    -     -       -
"""

_NEW = (
    _OLD.replace("; Version: 4.2", "; Version: 4.3")
    .replace("        [ ACME-Mode ]\n", "        { ACME-Mode }\n")
    .replace("        SLOW = 1\n", "        SLOWER = 1\n")
    .replace("        GONE = 2\n", "        ZIPPY = 3\n")
    .replace(
        "ACME-Token        1      OctetString   M,V",
        "ACME-Token        1      OctetString   V  ",
    )
    .replace(
        "ACME-Group ::= < AVP header: 3 99999 >\n        { ACME-Token }\n",
        "ACME-Group ::= < AVP header: 3 99999 >\n        { ACME-Token }\n"
        "        [ ACME-Mode ]\n",
    )
)


def _write(directory, text, name):
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _built(base, path):
    return Model.build(diff.overlay(base, [path]), holes=HolePolicy.ANY)


@pytest.fixture(scope="module")
def changes(tmp_path_factory):
    directory = tmp_path_factory.mktemp("diff")
    base = Corpus.installed()
    old = _write(directory, _OLD, "old/acme.dad")
    new = _write(directory, _NEW, "new/acme.dad")
    return diff.diff(
        _built(base, old), _built(base, new), documents=["Private-ACME-HSS"]
    )


def _found(changes, kind):
    return [
        (c.subject, c.field, c.before, c.after, c.impact)
        for c in changes.changes
        if c.kind == kind
    ]


def test_a_member_made_required_breaks_and_says_where(changes):
    (presence,) = [c for c in changes.changes if c.kind == "member-presence"]
    assert (presence.subject, presence.before, presence.after, presence.impact) == (
        "Private-ACME-HSS 4242/APR > ACME-Mode",
        "optional",
        "required",
        "breaking",
    )
    assert presence.paths == ("Private-ACME-HSS 4242/APR > ACME-Mode",)
    assert presence.new is not None and presence.new.version == "4.3"


def test_an_m_bit_change_breaks_on_the_wire(changes):
    assert _found(changes, "avp-flags") == [
        ("ACME-Token (99999:1)", "M bit", "must", "unstated", "breaking")
    ]
    (flags,) = [c for c in changes.changes if c.kind == "avp-flags"]
    assert "Private-ACME-HSS 4242/APR > ACME-Token" in flags.paths
    assert "Private-ACME-HSS 4242/APR > ACME-Group > ACME-Token" in flags.paths


def test_values_are_matched_by_number(changes):
    assert _found(changes, "value-renamed") == [
        ("ACME-Mode (99999:2)", "value 1", "SLOW", "SLOWER", "editorial")
    ]
    assert _found(changes, "value-removed") == [
        ("ACME-Mode (99999:2)", "value 2", "GONE (2)", None, "breaking")
    ]
    assert _found(changes, "value-added") == [
        ("ACME-Mode (99999:2)", "value 3", None, "ZIPPY (3)", "compatible")
    ]


def test_an_optional_member_added_to_a_grouped_avp_is_compatible(changes):
    assert _found(changes, "member-added") == [
        (
            "ACME-Group (99999:3) > ACME-Mode",
            None,
            None,
            "optional 0..1",
            "compatible",
        )
    ]


def test_the_diff_counts_orders_and_validates_as_its_schema(changes):
    assert changes.counts == {"breaking": 3, "compatible": 2, "editorial": 1}
    assert [c.impact for c in changes.changes] == sorted(
        (c.impact for c in changes.changes),
        key=["breaking", "compatible", "editorial"].index,
    )
    assert diff.Diff.model_validate_json(diff.dumps(changes)) == changes
    assert "Diff" in json.dumps(diff.json_schema())
    assert diff.render(changes).splitlines()[0] == (
        "Private-ACME-HSS 4.2 -> Private-ACME-HSS 4.3: 3 breaking, 2 compatible,"
        " 1 editorial"
    )


def test_the_command_says_where_each_change_comes_from(tmp_path):
    """Beside each file its raw mirror, as `corpus regenerate -o` writes it:
    the M bit moved in the raw file too, the value's name only in the
    corrected one."""
    raw_old = _OLD.replace("SLOW = 1", "SLOWER = 1")
    raw_new = _NEW
    old = _write(tmp_path, _OLD, "old/private/acme.dad")
    new = _write(tmp_path, _NEW, "new/private/acme.dad")
    _write(tmp_path, raw_old, "old/raw/private/acme.raw.dad")
    _write(tmp_path, raw_new, "new/raw/private/acme.raw.dad")

    result = CliRunner().invoke(main, ["diff", str(old), str(new), "--json"])

    assert result.exit_code == 0, result.output
    found = diff.Diff.model_validate_json(result.output)
    origins = {change.kind: change.origin for change in found.changes}
    assert origins["avp-flags"] == "document"
    assert origins["value-renamed"] == "corrections"
    again = CliRunner().invoke(main, ["diff", str(old), str(new), "--json"])
    assert again.output == result.output


def test_two_corpora_or_two_files_but_not_one_of_each(tmp_path):
    path = _write(tmp_path, _OLD, "acme.dad")
    result = CliRunner().invoke(main, ["diff", str(path), str(tmp_path)])
    assert result.exit_code == 2
    assert "two .dad files or two corpus directories" in result.output


def test_two_releases_of_the_corpus_compare_as_one_stack_sees_them():
    """oneM2M TS-0004 reaches TS 32.299 V11.20.0, whose citations Release 19's
    copies answer in either release, spelled `TS29.229 V19.1.0` in Release
    18's reading and `TS29.229` in Release 19's: one copy, so no change. TS
    29.329 gains a Data-Reference value in Release 19, and TS 29.328's
    readings of its commands, V18.2.0 against V19.2.0, change with it: the
    excluded Data-Reference values of the SNR and UDR (clause 7.6) gain it,
    and the UDA's User-Data rule of clause 6.1.1.1 is read anew, beside a
    new `text-only` reading of its NOTE 2."""
    books = Corpus.installed()
    older, newer = (
        Model.build(books, release=release, holes=HolePolicy.ANY)
        for release in (18, 19)
    )

    unchanged = diff.diff(older, newer, documents=["oneM2M-TS-0004"])
    gained = diff.diff(older, newer, documents=["TS29.329"])

    assert (unchanged.old.release, unchanged.new.release) == (18, 19)
    assert unchanged.changes == ()
    assert gained.counts == {"breaking": 3, "compatible": 1, "editorial": 5}

    def where(side):
        return None if side is None else (side.reference, side.version, side.section)

    def text(value: str | None) -> Any:
        if value is None or not value.startswith("{"):
            return value
        rule = json.loads(value)
        return (rule["kind"], rule["values"]) if rule["kind"] == "exclude" else rule

    found = [
        (
            c.kind,
            c.impact,
            c.subject,
            c.field,
            text(c.before),
            text(c.after),
            where(c.old),
            where(c.new),
            c.paths,
        )
        for c in gained.changes
    ]
    excluded = [14, 15, 17, 20, 24, 26, 27, 30, 31, 32]
    clause = ("TS29.328", "18.2.0", "7.6"), ("TS29.328", "19.2.0", "7.6")
    assert found[:2] == [
        (
            "constraint-changed",
            "breaking",
            f"Data-Reference in TS29.329 16777217/{command}",
            "rule",
            ("exclude", values),
            ("exclude", [*values, 36]),
            *clause,
            (f"TS29.329 16777217/{command} > Data-Reference",),
        )
        for command, values in (("SNR", excluded), ("UDR", [20, 25]))
    ]
    uda = ("TS29.328", "18.2.0", "6.1.1.1"), ("TS29.328", "19.2.0", "6.1.1.1")
    (kind, impact, subject, field, before, after, *places, paths) = found[2]
    assert (kind, impact, subject, field, *places, paths) == (
        "constraint-changed",
        "breaking",
        "User-Data in TS29.329 16777217/UDA",
        "rule",
        *uda,
        ("TS29.329 16777217/UDA > User-Data",),
    )
    assert before["kind"] == after["kind"] == "absent-if"
    assert [len(each) for each in after["conditions"]] == [2]
    assert found[3][:6] == (
        "value-added",
        "compatible",
        "Data-Reference (10415:703)",
        "value 36",
        None,
        "ASRegistrationInfo (36)",
    )
    assert found[3][6:8] == (
        ("TS29.329", "18.0.0", "6.3.4"),
        ("TS29.329", "19.1.0", "6.3.4"),
    )
    assert [each[:4] + each[6:8] for each in found[4:6]] == [
        (
            "constraint-added",
            "editorial",
            "User-Data in TS29.329 16777217/UDA",
            field,
            *uda,
        )
        for field in (None, "quotes")
    ]
    assert found[4][5]["kind"] == "text-only"
    assert found[5][5].startswith("NOTE 2: If the requested data pertains")
    assert [each[:4] + each[6:8] for each in found[6:]] == [
        (
            "constraint-changed",
            "editorial",
            subject,
            "quotes",
            *places,
        )
        for subject, places in (
            ("Data-Reference in TS29.329 16777217/SNR", clause),
            ("Data-Reference in TS29.329 16777217/UDR", clause),
            ("User-Data in TS29.329 16777217/UDA", uda),
        )
    ]
    assert found[6][5] == found[6][4] + " / ASRegistrationInfo"
    assert "If there is an error in any of the above steps" in found[8][4]
    assert "If there is an error in any of the above steps" not in found[8][5]


def _side(release, version, *documents):
    from seanchai import dictionary

    return diff.Side(
        corpus_version=version,
        release=release,
        documents=tuple(
            dictionary.Document(reference=reference, version=copy)
            for reference, copy in documents
        ),
    )


def test_two_releases_or_corpora_are_named_with_the_documents_that_moved():
    def summary(old, new):
        found = diff.Diff(
            format_version=diff.FORMAT_VERSION,
            seanchai_version="0",
            old=old,
            new=new,
            counts={"breaking": 1},
            changes=(),
        )
        return diff.render(found).splitlines()[0]

    held = [("RFC6733", None), ("TS29.061", "19.1.0")]
    assert summary(
        _side(18, "2026.11.12", *held, ("TS29.061", "18.1.0"), ("TS29.272", "18.7.0")),
        _side(19, "2026.11.12", *held, ("TS29.272", "19.6.0")),
    ) == (
        "Release 18 -> Release 19, TS29.061 18.1.0, 19.1.0 -> 19.1.0, TS29.272"
        " 18.7.0 -> 19.6.0: 1 breaking, 0 compatible, 0 editorial"
    )
    assert summary(_side(19, "2026.11.11", *held), _side(19, "2026.11.12", *held)) == (
        "corpus 2026.11.11 -> corpus 2026.11.12: 1 breaking, 0 compatible, 0 editorial"
    )
    many = [(f"TS29.{n}", "18.0.0") for n in range(6)]
    assert summary(
        _side(18, None, *many), _side(19, None, *[(r, "19.0.0") for r, _ in many])
    ).startswith("Release 18 -> Release 19, 6 documents at another version: ")


# TS 32.299's shape: a command's AVPs named by their AVP cells, a grouped
# AVP's members set off under it.
_ELEMENTS = """

; Type: Information Elements
; Command: ACME-Probe-Request
; Section: 1
; Table: 1.1
; Columns: AVP     Cat
Session-Id         M
ACME-Group         OC
    ACME-Token     {token}
"""


def test_an_element_set_off_under_a_grouped_avp_is_matched_there(tmp_path):
    base = Corpus.installed()
    old = _write(tmp_path, _OLD + _ELEMENTS.format(token="OC"), "old/acme.dad")
    new = _write(tmp_path, _OLD + _ELEMENTS.format(token="M"), "new/acme.dad")

    found = diff.diff(
        _built(base, old), _built(base, new), documents=["Private-ACME-HSS"]
    )

    assert _found(found, "element-category") == [
        (
            "Private-ACME-HSS 4242/APR element ACME-Token within ACME-Group",
            "category",
            "OC",
            "M",
            "breaking",
        )
    ]


def test_a_reading_marked_partial_is_an_editorial_change(tmp_path):
    block = (
        "\n\n; Type: Interpreted Constraints\n; AVP: ACME-Mode\n; Section: 2.2\n"
        "; Versions: 4.2\n> It is fast or slow, as the node chooses.\n"
        "    exclude 2\n"
    )
    base = Corpus.installed()
    old = _write(tmp_path, _OLD + block, "old/acme.dad")
    new = _write(tmp_path, _OLD + block + "    partial\n", "new/acme.dad")
    changes = diff.diff(
        _built(base, old), _built(base, new), documents=["Private-ACME-HSS"]
    )
    assert [(c.kind, c.field, c.impact) for c in changes.changes] == [
        ("constraint-changed", "partial", "editorial")
    ]


# Interpreted constraints: each block, each of its readings and each rule a
# consumer sees is a change of its own, however many blocks share the AVP,
# its scope or its document.


def _block(section, *lines, scope=(), quote="It says so."):
    head = "; Type: Interpreted Constraints\n; AVP: ACME-Mode\n"
    head += "".join(f"{line}\n" for line in scope)
    head += f"; Section: {section}\n; Versions: 4.2\n"
    return "\n\n" + head + f"> {quote}\n" + "".join(f"    {each}\n" for each in lines)


def _diff_blocks(tmp_path, old_blocks, new_blocks):
    base = Corpus.installed()
    old = _write(tmp_path, _OLD + "".join(old_blocks), "old/acme.dad")
    new = _write(tmp_path, _OLD + "".join(new_blocks), "new/acme.dad")
    return diff.diff(
        _built(base, old), _built(base, new), documents=["Private-ACME-HSS"]
    )


def _section(change):
    where = change.new or change.old
    assert where is not None
    return where.section


def _rule_kinds(found):
    """Each change, a rule by its kind, a reading's quotes or `partial` as
    written."""

    def text(value, field):
        if value is None or field in ("quotes", "partial"):
            return value
        return json.loads(value)["kind"]

    return [
        (
            c.kind,
            c.subject,
            c.field,
            text(c.before, c.field),
            text(c.after, c.field),
            c.impact,
            _section(c),
        )
        for c in found.changes
    ]


_COMMAND = ("; Command: ACME-Probe-Request",)
_FORMAT = ("; Holds: format",)


def test_a_commands_block_removed_beside_one_of_another_clause_is_its_change(
    tmp_path,
):
    """RFC 4004's Home-Agent-MIP-Answer reads MIP-Home-Agent-Address in
    clauses 3.2 and 7.4: removing either block is that block's rule and
    quote removed, which neither the command's constraints nor the clause
    told apart."""
    blocks = [
        _block("1", "text-only", scope=_COMMAND),
        _block("2.2", "exclude 2", scope=_COMMAND),
    ]
    for gone, rule, impact, section in [
        (0, "text-only", "editorial", "1"),
        (1, "exclude", "compatible", "2.2"),
    ]:
        kept = [b for i, b in enumerate(blocks) if i != gone]
        found = _diff_blocks(tmp_path / str(gone), blocks, kept)
        assert _rule_kinds(found) == [
            (
                "constraint-removed",
                "ACME-Mode in Private-ACME-HSS 4242/APR",
                field,
                before,
                None,
                impact,
                section,
            )
            for field, before, impact in [
                (None, rule, impact),
                ("quotes", "It says so.", "editorial"),
            ]
        ]


def test_two_format_blocks_of_one_avp_are_two_constraints(tmp_path):
    blocks = [
        _block("2", "text-only", scope=_FORMAT),
        _block("2.2", "exclude 2", scope=_FORMAT),
    ]
    removed = _diff_blocks(tmp_path / "removed", blocks, blocks[1:])
    changed = _diff_blocks(
        tmp_path / "changed",
        blocks,
        [blocks[0], _block("2.2", "exclude 1", scope=_FORMAT)],
    )
    assert _rule_kinds(removed) == [
        ("constraint-removed", "ACME-Mode", None, "text-only", None, "editorial", "2"),
        (
            "constraint-removed",
            "ACME-Mode",
            "quotes",
            "It says so.",
            None,
            "editorial",
            "2",
        ),
    ]
    assert _rule_kinds(changed) == [
        (
            "constraint-changed",
            "ACME-Mode",
            "rule",
            "exclude",
            "exclude",
            "breaking",
            "2.2",
        )
    ]


def test_each_reading_of_a_block_is_its_own(tmp_path):
    """Two readings of one block, each `text-only`: one turned into a rule is
    that rule replacing it, one removed is its rule and its quote removed,
    and one requoted its quotes, each one change."""
    two = "> Another sentence.\n    text-only\n"
    block = _block("2.2", "text-only") + two
    turned = _block("2.2", "text-only") + "> Another sentence.\n    exclude 2\n"
    requoted = _block("2.2", "text-only") + "> Another word.\n    text-only\n"
    assert _rule_kinds(_diff_blocks(tmp_path / "t", [block], [turned])) == [
        (
            "constraint-changed",
            "ACME-Mode",
            "rule",
            "text-only",
            "exclude",
            "breaking",
            "2.2",
        )
    ]
    assert _rule_kinds(
        _diff_blocks(tmp_path / "r", [block], [_block("2.2", "text-only")])
    ) == [
        (
            "constraint-removed",
            "ACME-Mode",
            None,
            "text-only",
            None,
            "editorial",
            "2.2",
        ),
        (
            "constraint-removed",
            "ACME-Mode",
            "quotes",
            "Another sentence.",
            None,
            "editorial",
            "2.2",
        ),
    ]
    (quotes,) = _diff_blocks(tmp_path / "q", [block], [requoted]).changes
    assert (quotes.kind, quotes.field, quotes.before, quotes.after) == (
        "constraint-changed",
        "quotes",
        "Another sentence.",
        "Another word.",
    )


def test_one_rule_read_in_two_scopes_changes_in_the_one(tmp_path):
    within = ("; Within: ACME-Group",)
    blocks = [
        _block("2.2", "exclude 2", scope=_COMMAND),
        _block("2.2", "exclude 2", scope=within),
    ]
    command = _diff_blocks(
        tmp_path / "c", blocks, [_block("2.2", "exclude 1", scope=_COMMAND), blocks[1]]
    )
    member = _diff_blocks(
        tmp_path / "m", blocks, [blocks[0], _block("2.2", "exclude 1", scope=within)]
    )
    assert [c.subject for c in command.changes] == [
        "ACME-Mode in Private-ACME-HSS 4242/APR"
    ]
    assert [c.subject for c in member.changes] == ["ACME-Mode in ACME-Group"]


def test_the_rfc_4004_block_of_clause_3_2_removed_is_its_change(tmp_path):
    text = (_CORPUS_DIR / "rfc" / "rfc4004.dad").read_text(encoding="utf-8")
    blocks = text.split("\n\n")
    kept = [
        block
        for block in blocks
        if "; AVP: MIP-Home-Agent-Address\n; Command: Home-Agent-MIP-Answer\n"
        "; Section: 3.2\n" not in block
    ]
    assert len(kept) == len(blocks) - 1
    base = Corpus.installed()
    old = _write(tmp_path, text, "old/rfc4004.dad")
    new = _write(tmp_path, "\n\n".join(kept), "new/rfc4004.dad")

    found = diff.diff(_built(base, old), _built(base, new), documents=["RFC4004"])

    assert [
        (c.kind, c.subject, c.field, c.impact, _section(c)) for c in found.changes
    ] == [
        (
            "constraint-removed",
            "MIP-Home-Agent-Address in Diameter Mobile IPv4/HAA",
            field,
            "editorial",
            "3.2",
        )
        for field in (None, "quotes")
    ]


# Readings and holes: an identity read twice through one document, as
# RFC 6733's Experimental-Result and its copy in 3GPP2 X.S0013-013, is two
# readings, and a name left a hole in two copies of a document two holes.


@pytest.fixture(scope="module")
def whole():
    from seanchai import dictionary

    return dictionary.build(Model.build(Corpus.installed(), holes=HolePolicy.ANY))


def test_each_reading_through_one_document_is_compared_with_its_own(whole):
    readings = [
        avp
        for avp in whole.avps
        if (avp.vendor_id, avp.code) == (0, 297) and avp.read_through == "RFC6733"
    ]
    assert len(readings) >= 2
    for avp in readings:
        changed = avp.model_copy(update={"may_encrypt": not avp.may_encrypt})
        new = whole.model_copy(
            update={"avps": tuple(changed if a.id == avp.id else a for a in whole.avps)}
        )
        assert [(c.kind, c.subject) for c in diff.compare(whole, new)] == [
            ("avp-encrypt", f"Experimental-Result ({avp.id})")
        ]


def test_a_name_left_a_hole_in_another_copy_too_is_another_hole(whole):
    hole = whole.holes[0]
    other = hole.model_copy(
        update={"version": "0.0.1", "id": f"{hole.reference} V0.0.1/{hole.name}"}
    )
    new = whole.model_copy(update={"holes": (*whole.holes, other)})
    assert [(c.kind, c.subject) for c in diff.compare(whole, new)] == [
        ("hole-added", f"{hole.name} in {hole.reference}")
    ]


def test_a_reading_removed_beside_another_through_its_document_is_removed(whole):
    """RFC 8581's OC-OLR, read through RFC 7683 beside RFC 7683's own: each
    reading no body names removed is that reading removed, not another
    through the same document compared with it."""
    named = {
        member.avp
        for holder in (
            *(c for a in whole.applications for c in a.commands),
            *whole.avps,
            *whole.answer_messages,
        )
        for member in (*holder.members, *holder.dropped)
    }
    through: dict[tuple[int, int, str], int] = {}
    for avp in whole.avps:
        key = (avp.vendor_id, avp.code, avp.read_through)
        through[key] = through.get(key, 0) + 1
    removable = [
        avp
        for avp in whole.avps
        if avp.id not in named
        and through[avp.vendor_id, avp.code, avp.read_through] > 1
    ]
    assert "0:623@RFC7683 in RFC8581" in [avp.id for avp in removable]
    for avp in removable:
        new = whole.model_copy(
            update={"avps": tuple(a for a in whole.avps if a.id != avp.id)}
        )
        assert [(c.kind, c.subject) for c in diff.compare(whole, new)] == [
            ("avp-removed", f"{avp.name} ({avp.id})")
        ]


# The fixes of REVIEW-I: each reproduction the review gives, over corpora
# built from the files below, read at the copies and releases it names.


def _dictionary(texts, documents, rules=None, release=None):
    """The dictionary of `documents` in a corpus of `texts` and RFC 6733."""
    from pathlib import Path

    from seanchai import dictionary
    from seanchai.corpus import Entry
    from seanchai.dad import parser

    entries = [
        Entry(Path(f"{index}.dad"), parser.parse(text))
        for index, text in enumerate(
            [*texts, (_CORPUS_DIR / "rfc" / "rfc6733.dad").read_text(encoding="utf-8")]
        )
    ]
    built = Model.build(
        Corpus(entries, rules=rules), holes=HolePolicy.ANY, release=release
    )
    return dictionary.build(built, documents=documents)


def _changes(old, new):
    """Each change as kind, impact, subject, field, before, after and where
    each side states it."""

    def where(side):
        return None if side is None else (side.reference, side.version, side.section)

    return [
        (
            c.kind,
            c.impact,
            c.subject,
            c.field,
            c.before,
            c.after,
            where(c.old),
            where(c.new),
        )
        for c in diff.compare(old, new)
    ]


def _ts(number, version, body, bases="RFC6733", vendor=10415):
    return (
        f"; Specification: 3GPP TS 29.{number}\n; Version: {version}\n"
        f"; Vendor-ID: {vendor}\n; Bases: {bases}\n\n\n{body}"
    )


def _request(name, abbreviation, code, application, *members):
    return (
        f"; Type: Message\n; Name: {name}, {abbreviation}\n; Section: 1\n"
        f"<{name}> ::= < Diameter Header: {code}, REQ, {application} >\n"
        "        < Session-Id >\n"
        + "".join(f"        {member}\n" for member in members)
        + "        * [ AVP ]\n\n\n"
    )


def _enumerated(name, code, vendor, *values):
    return (
        f"; Type: Enumerated AVP\n; Name: {name}\n; Section: 2.2\n"
        f"{name} ::= < Enumerated AVP header: {code} {vendor} >\n"
        + "".join(f"        {value}\n" for value in values)
        + "\n\n"
    )


def _avp_table(*rows, section="2"):
    return (
        f"; Type: AVP Table\n; Section: {section}\n"
        "; Columns: Name   Code   Type          Must   May   S.not   M.not\n"
        + "".join(f"{row}\n" for row in rows)
        + "\n\n"
    )


def _rfc(number, body, bases="RFC6733"):
    return (
        f"; Specification: RFC {number}\n; Vendor-ID: 0\n; Bases: {bases}\n\n\n{body}"
    )


def _private(name, vendor, *rows):
    return (
        f"; Specification: Private {name}\n; Version: 1\n; Vendor-ID: {vendor}\n\n\n"
        + _avp_table(*rows, section="1")
    )


# TS 29.999 at two copies reading RFC 9998's ACME-Mode, its flags left to
# the RFC's row, and TS 29.998 whose request names it, its citation pinned to
# V18.0.0: two readings, `10415:2@RFC9998 in TS29.999` and `... V18.0.0`.
_RFC9998 = _rfc(
    9998,
    _enumerated("ACME-Mode", 2, 10415, "FAST = 0", "SLOW = 1", "GONE = 2")
    + _avp_table("ACME-Mode 2 Enumerated M,V - - -"),
)
_TS998 = _ts(
    "998",
    "18.0.0",
    _request("ACME-Probe-Request", "APR", 9999, 4242, "[ ACME-Mode ]"),
    bases="RFC6733, TS29.999",
)
_PINNED = Rules(
    releases=(18,), cited_versions={("TS29.998", "18.0.0", "TS29.999"): "18.0.0"}
)


def _ts999(version, gone="GONE = 2", flags="-  ", bases="RFC9998"):
    return _ts(
        "999",
        version,
        _enumerated("ACME-Mode", 2, 10415, "FAST = 0", "SLOW = 1", gone)
        + _avp_table(f"ACME-Mode 2 Enumerated {flags} - - -"),
        bases=bases,
    )


def test_two_readings_defined_in_two_copies_are_each_compared_with_its_own():
    """Finding 1: the readings share the documents read through and cited
    and differ in the copy defining them; one changing is that one's
    change."""
    documents = ["TS29.998", "TS29.999"]
    old = _dictionary(
        [_RFC9998, _ts999("18.0.0"), _ts999("18.1.0"), _TS998], documents, _PINNED
    )
    new = _dictionary(
        [_RFC9998, _ts999("18.0.0"), _ts999("18.1.0", "GONE = 3"), _TS998],
        documents,
        _PINNED,
    )

    assert sorted(avp.id for avp in old.avps if avp.vendor_id == 10415) == [
        "10415:2@RFC9998 in TS29.999",
        "10415:2@RFC9998 in TS29.999 V18.0.0",
    ]
    subject = "ACME-Mode (10415:2@RFC9998 in TS29.999)"
    where = ("TS29.999", "18.1.0", "2.2")
    assert _changes(old, new) == [
        (
            "value-removed",
            "breaking",
            subject,
            "value 2",
            "GONE (2)",
            None,
            where,
            where,
        ),
        (
            "value-added",
            "compatible",
            subject,
            "value 3",
            None,
            "GONE (3)",
            where,
            where,
        ),
    ]


def test_a_flag_another_document_states_is_located_there():
    """SHOULD 1: the readings take ACME-Mode's flags from RFC 9998's row
    (`Avp.completed_by`); its M bit changing is located in the RFC, each
    reading's change its own."""
    documents = ["TS29.998", "TS29.999"]
    texts = [_ts999("18.0.0"), _ts999("18.1.0"), _TS998]
    old = _dictionary([_RFC9998, *texts], documents, _PINNED)
    rfc = _RFC9998.replace("ACME-Mode 2 Enumerated M,V", "ACME-Mode 2 Enumerated V  ")
    new = _dictionary([rfc, *texts], documents, _PINNED)

    found = diff.compare(old, new)
    assert [(c.kind, c.subject, c.before, c.after) for c in found] == [
        ("avp-flags", f"ACME-Mode ({each})", "must", "unstated")
        for each in (
            "10415:2@RFC9998 in TS29.999 V18.0.0",
            "10415:2@RFC9998 in TS29.999",
        )
    ]
    for change in found:
        assert (
            change.old
            == change.new
            == diff.Where(reference="RFC9998", version=None, section=None)
        )
    assert found[0].paths == ("TS29.998 4242/APR > ACME-Mode",)


def _ts999_own(version, gone):
    return _ts(
        "999",
        version,
        _enumerated("ACME-Mode", 2, 10415, "FAST = 0", "SLOW = 1", gone)
        + _avp_table("ACME-Mode 2 Enumerated M,V - - -"),
    )


def test_a_historical_reading_dropped_is_removed_and_not_compared():
    """Finding 2: TS 29.998's citation of TS 29.999 is unpinned. Its reading
    of V18.0.0 is gone, and its request names the defining reading; the
    defining reading, V18.1.0's, is unchanged."""
    texts = [_ts999_own("18.0.0", "GONE = 2"), _ts999_own("18.1.0", "GONE = 3"), _TS998]
    documents = ["TS29.998", "TS29.999"]
    old = _dictionary(texts, documents, _PINNED)
    new = _dictionary(texts, documents, Rules(releases=(18,)))

    member = "TS29.998 4242/APR > ACME-Mode"
    command = ("TS29.998", "18.0.0", "1")
    assert _changes(old, new) == [
        (
            "member-added",
            "breaking",
            member,
            "reading",
            None,
            "optional 0..1 10415:2",
            command,
            command,
        ),
        (
            "member-removed",
            "breaking",
            member,
            "reading",
            "optional 0..1 10415:2@TS29.999 V18.0.0",
            None,
            command,
            command,
        ),
        (
            "avp-removed",
            "breaking",
            "ACME-Mode (10415:2@TS29.999 V18.0.0)",
            None,
            None,
            None,
            ("TS29.999", "18.0.0", "2.2"),
            None,
        ),
    ]
    (removed,) = [c for c in diff.compare(old, new) if c.kind == "avp-removed"]
    assert removed.paths == (member,)


def test_an_avp_defined_in_another_document_is_removed_and_added():
    """Finding 2: vendor 9001's Token, code 1, moves from Private Alpha to
    Private Beta, which no Bases relate: one reading removed, one added."""
    old = _dictionary(
        [
            _private("Alpha", 9001, "Token 1 OctetString M,V - - -"),
            _private("Beta", 9001, "Filler 6 OctetString M,V - - -"),
        ],
        [],
    )
    new = _dictionary(
        [
            _private("Alpha", 9001, "Filler2 5 OctetString M,V - - -"),
            _private(
                "Beta",
                9001,
                "Token 1 OctetString M,V - - -",
                "Filler 6 OctetString M,V - - -",
            ),
        ],
        [],
    )
    assert [
        (kind, subject, old, new)
        for kind, _, subject, _, _, _, old, new in _changes(old, new)
    ] == [
        ("avp-removed", "Token (9001:1)", ("Private-Alpha", "1", None), None),
        ("avp-added", "Filler2 (9001:5)", None, ("Private-Alpha", "1", None)),
        ("avp-added", "Token (9001:1)", None, ("Private-Beta", "1", None)),
    ]


def test_a_member_naming_another_reading_is_reported():
    """Finding 3: TS 29.997's request names Mode at TS 29.999 V18.0.0, whose
    ON is 1, and then at V18.1.0, whose ON is 2; both readings stay."""

    def ts999(version, on):
        return _ts(
            "999",
            version,
            _enumerated("Mode", 2, 10415, "OFF = 0", f"ON = {on}")
            + _avp_table("Mode 2 Enumerated M,V - - -"),
        )

    texts = [
        ts999("18.0.0", 1),
        ts999("18.1.0", 2),
        _ts(
            "998",
            "18.0.0",
            _request("ACME-Probe-Request", "APR", 9999, 4242, "[ Mode ]"),
            bases="RFC6733, TS29.999",
        ),
        _ts(
            "997",
            "18.0.0",
            _request("ACME-Other-Request", "AOR", 9998, 4243, "[ Mode ]"),
            bases="RFC6733, TS29.999",
        ),
    ]
    pins = {
        ("TS29.998", "18.0.0", "TS29.999"): "18.0.0",
        ("TS29.997", "18.0.0", "TS29.999"): "18.0.0",
    }
    documents = ["TS29.998", "TS29.997", "TS29.999"]
    old = _dictionary(texts, documents, Rules(releases=(18,), cited_versions=pins))
    pins["TS29.997", "18.0.0", "TS29.999"] = "18.1.0"
    new = _dictionary(texts, documents, Rules(releases=(18,), cited_versions=pins))

    member = "TS29.997 4243/AOR > Mode"
    assert [c[:6] for c in _changes(old, new)] == [
        ("member-added", "breaking", member, "reading", None, "optional 0..1 10415:2"),
        (
            "member-removed",
            "breaking",
            member,
            "reading",
            "optional 0..1 10415:2@TS29.999 V18.0.0",
            None,
        ),
    ]


# TS 29.999 at three releases' copies and RFC 9999 naming ACME-Mode, its
# citation of TS 29.999 pinned to one copy.
def _ts999_at(version, blocks="", token=None):
    rows = ["ACME-Mode 2 Enumerated M,V - - -", *([token] if token else [])]
    return _ts(
        "999",
        version,
        _enumerated("ACME-Mode", 2, 10415, "FAST = 0", "SLOW = 1")
        + _avp_table(*rows)
        + blocks,
    )


def _stable(section, version):
    return (
        "; Type: Interpreted Constraints\n; AVP: ACME-Mode\n"
        f"; Section: {section}\n; Versions: {version}\n> Stable.\n    exclude 1\n\n\n"
    )


def _rfc9999(*members):
    return _rfc(
        9999,
        _request("ACME-Probe-Request", "APR", 9999, 4242, *members),
        bases="TS29.999",
    )


def _pinned_to(version):
    return Rules(
        releases=(18, 19), cited_versions={("RFC9999", "", "TS29.999"): version}
    )


def test_a_rule_the_active_copy_drops_is_removed_beside_an_older_copys():
    """Finding 4: Release 18 reads TS 29.999 V18.0.0 and, through RFC 9999's
    citation, V17.0.0, each stating one rule in another clause; Release 19
    reads V19.0.0, which states none, and V17.0.0."""
    texts = [
        _ts999_at("17.0.0", _stable("3.9", "17.0.0")),
        _ts999_at("18.0.0", _stable("3.1", "18.0.0")),
        _ts999_at("19.0.0"),
        _rfc9999("[ ACME-Mode ]"),
    ]
    documents = ["TS29.999", "RFC9999"]
    old, new = (
        _dictionary(texts, documents, _pinned_to("17.0.0"), release)
        for release in (18, 19)
    )
    where = ("TS29.999", "18.0.0", "3.1")
    assert [c[:4] + c[6:] for c in _changes(old, new)] == [
        ("constraint-removed", "compatible", "ACME-Mode", None, where, None),
        ("constraint-removed", "editorial", "ACME-Mode", "quotes", where, None),
    ]


def test_a_copy_the_other_side_reads_again_is_compared_with_itself():
    """Finding 4's second case: both releases read V18.0.0 with its two
    blocks; Release 19's active V19.0.0 states the rule once. V18.0.0 is
    unchanged, and the active copy states the rule once where twice."""
    v18 = _ts999_at("18.0.0", _stable("3.9", "18.0.0") + _stable("3.1", "18.0.0"))
    documents = ["TS29.999", "RFC9999"]
    rfc = _rfc9999("[ ACME-Mode ]")
    old = _dictionary(
        [v18, _ts999_at("19.0.0"), rfc], documents, _pinned_to("18.0.0"), 18
    )
    new = _dictionary(
        [v18, _ts999_at("19.0.0", _stable("3.2", "19.0.0")), rfc],
        documents,
        _pinned_to("18.0.0"),
        19,
    )
    assert [c[:4] for c in _changes(old, new)] == [
        ("constraint-removed", "compatible", "ACME-Mode", None),
        ("constraint-removed", "editorial", "ACME-Mode", "quotes"),
    ]


def test_a_hole_the_active_copy_closes_is_closed_beside_an_older_copys():
    """Finding 5: V17.0.0 and V18.0.0 leave ACME-Token a hole and V19.0.0
    gives its code; Release 19 still reads V17.0.0's hole through RFC 9999."""
    hole = "ACME-Token - OctetString M,V - - -"
    texts = [
        _ts999_at("17.0.0", token=hole),
        _ts999_at("18.0.0", token=hole),
        _ts999_at("19.0.0", token="ACME-Token 1 OctetString M,V - - -"),
        _rfc9999("[ ACME-Mode ]", "[ ACME-Token ]"),
    ]
    documents = ["TS29.999", "RFC9999"]
    old, new = (
        _dictionary(texts, documents, _pinned_to("17.0.0"), release)
        for release in (18, 19)
    )
    assert sorted(hole.id for hole in old.holes) == [
        "TS29.999 V17.0.0/ACME-Token",
        "TS29.999/ACME-Token",
    ]
    assert [hole.id for hole in new.holes] == ["TS29.999 V17.0.0/ACME-Token"]
    assert _changes(old, new) == [
        (
            "avp-added",
            "compatible",
            "ACME-Token (10415:1)",
            None,
            None,
            None,
            None,
            ("TS29.999", "19.0.0", None),
        ),
        (
            "hole-removed",
            "compatible",
            "ACME-Token in TS29.999",
            "missing",
            "code",
            None,
            ("TS29.999", "18.0.0", None),
            None,
        ),
    ]


def test_another_documents_hole_of_the_name_hides_no_avp_removed():
    """Finding 5: Private Acme-A's Token is removed while Private Acme-B
    leaves its own Token a hole, unchanged."""
    b = _private("Acme-B", 9002, "Token - OctetString M,V - - -")
    old = _dictionary(
        [_private("Acme-A", 9001, "Token 1 OctetString M,V - - -"), b], []
    )
    new = _dictionary(
        [_private("Acme-A", 9001, "Other 2 OctetString M,V - - -"), b], []
    )
    assert [c[:3] for c in _changes(old, new)] == [
        ("avp-removed", "breaking", "Token (9001:1)"),
        ("avp-added", "compatible", "Other (9001:2)"),
    ]


_ERROR = """

; Type: Answer Message
; Section: 1.2
<answer-message> ::= < Diameter Header: code, ERR [, PXY] >
        [ ACME-Mode ]
        * [ AVP ]
"""


def test_an_error_answers_body_and_rules_are_compared(tmp_path):
    """Finding 6: a rule of every answer the ordinary answer's own block
    masks holds in the `<answer-message>` alone, and the answer-message's
    body changes."""
    base = (
        _OLD
        + _ERROR
        + _block("3.2", "exclude 0", scope=("; Command: ACME-Probe-Answer",))
    )
    answers = ("; Messages: answers",)
    blocks = base[len(_OLD) :]
    ruled = _diff_blocks(
        tmp_path / "r",
        [blocks, _block("3.1", "exclude 1", scope=answers)],
        [blocks, _block("3.1", "exclude 2", scope=answers)],
    )
    answer = "<answer-message> Private-ACME-HSS/Private-ACME-HSS:1.2"
    (rule,) = ruled.changes
    assert (rule.kind, rule.subject, rule.field, rule.impact, _section(rule)) == (
        "constraint-changed",
        f"ACME-Mode in every answer ({answer})",
        "rule",
        "breaking",
        "3.1",
    )
    assert rule.before is not None and rule.after is not None
    assert [json.loads(each)["values"] for each in (rule.before, rule.after)] == [
        [1],
        [2],
    ]
    bodied = _diff_blocks(
        tmp_path / "b",
        [blocks],
        [
            blocks.replace(
                "        [ ACME-Mode ]\n        * [ AVP ]\n",
                "        { ACME-Mode }\n        * [ AVP ]\n",
            )
        ],
    )
    assert _found(bodied, "member-presence") == [
        (f"{answer} > ACME-Mode", "presence", "optional", "required", "breaking")
    ]


def test_a_hole_changing_in_place_says_what_it_misses():
    """Finding 7: ACME-Token's row loses its type and gains its code."""
    old = _dictionary(
        [
            _OLD.replace(
                "ACME-Token        1      OctetString",
                "ACME-Token        -      OctetString",
            )
        ],
        ["Private-ACME-HSS"],
    )
    new = _dictionary(
        [
            _OLD.replace(
                "ACME-Token        1      OctetString",
                "ACME-Token        1      -          ",
            )
        ],
        ["Private-ACME-HSS"],
    )
    assert [c[:6] for c in _changes(old, new)] == [
        (
            "hole-added",
            "breaking",
            "ACME-Token in Private-ACME-HSS",
            "requirement",
            None,
            "data_type",
        ),
        (
            "hole-removed",
            "compatible",
            "ACME-Token in Private-ACME-HSS",
            "requirement",
            "code",
            None,
        ),
    ]


def test_a_command_renamed_or_renumbered_keeps_its_rules(tmp_path):
    """Finding 8: APR's rule is unchanged; its command is renamed, or its
    print renumbered, which its block names."""
    block = _block("3.1", "exclude 1", scope=_COMMAND)
    base = Corpus.installed()
    old = _write(tmp_path, _OLD + block, "old/acme.dad")
    new = _write(
        tmp_path,
        (_OLD + block).replace("ACME-Probe-Request", "ACME-Query-Request"),
        "new/acme.dad",
    )
    found = diff.diff(
        _built(base, old), _built(base, new), documents=["Private-ACME-HSS"]
    )
    assert [c.kind for c in found.changes] == ["command-renamed"]
    sectioned = _block("3.1", "exclude 1", scope=(*_COMMAND, "; Command-Section: 1"))
    renumbered = _OLD.replace(
        "; Name: ACME-Probe-Request, APR\n; Section: 1\n",
        "; Name: ACME-Probe-Request, APR\n; Section: 1.1\n",
    ) + sectioned.replace("; Command-Section: 1", "; Command-Section: 1.1")
    old = _write(tmp_path, _OLD + sectioned, "old2/acme.dad")
    new = _write(tmp_path, renumbered, "new2/acme.dad")
    found = diff.diff(
        _built(base, old), _built(base, new), documents=["Private-ACME-HSS"]
    )
    assert found.changes == ()


def _readings(*pairs):
    """A block's readings, each a quote and its rules."""
    return "".join(
        f"> {quote}\n" + "".join(f"    {rule}\n" for rule in rules)
        for quote, *rules in pairs
    )


def _blocks(section, body):
    return (
        f"\n\n; Type: Interpreted Constraints\n; AVP: ACME-Mode\n; Section: {section}\n"
        f"; Versions: 4.2\n{body}"
    )


def test_blocks_exchanging_clauses_with_their_readings_reversed_are_unchanged(
    tmp_path,
):
    """Finding 9: the readings' order within a block is not compared."""
    old = [
        _blocks("3.1", _readings(("A.", "exclude 1"), ("B.", "text-only"))),
        _blocks("3.2", _readings(("C.", "exclude 2"), ("D.", "text-only"))),
    ]
    new = [
        _blocks("3.2", _readings(("B.", "text-only"), ("A.", "exclude 1"))),
        _blocks("3.1", _readings(("D.", "text-only"), ("C.", "exclude 2"))),
    ]
    assert _diff_blocks(tmp_path, old, new).changes == ()


def test_renumbered_blocks_pair_so_that_they_share_the_most(tmp_path):
    """Finding 9: old 3.2 is new 4.1 with a reading added, and old 3.1 new
    4.2 with a quote reworded; 3.1 shares as much with 4.1 as 3.2 does, and
    taking it would pair 3.2 with 4.2."""
    old = [
        _blocks("3.1", _readings(("Shared.", "exclude 1"), ("A.", "text-only"))),
        _blocks("3.2", _readings(("Shared.", "exclude 1"), ("B.", "default 1"))),
    ]
    new = [
        _blocks(
            "4.1",
            _readings(
                ("Shared.", "exclude 1"), ("B.", "default 1"), ("A.", "text-only")
            ),
        ),
        _blocks("4.2", _readings(("Reworded.", "exclude 1"), ("A.", "text-only"))),
    ]
    assert _rule_kinds(_diff_blocks(tmp_path, old, new)) == [
        ("constraint-added", "ACME-Mode", None, None, "text-only", "editorial", "4.1"),
        ("constraint-added", "ACME-Mode", "quotes", None, "A.", "editorial", "4.1"),
        (
            "constraint-changed",
            "ACME-Mode",
            "quotes",
            "Shared.",
            "Reworded.",
            "editorial",
            "4.2",
        ),
    ]


def test_a_reading_added_carries_its_quotes_and_partial(tmp_path):
    """Finding 10: the second reading's quote and `partial` are changes of
    their own beside its rule, either way."""
    one = _blocks("3.1", _readings(("A.", "exclude 1")))
    two = _blocks(
        "3.1",
        _readings(("A.", "exclude 1"), ("Another quote.", "exclude 2", "partial")),
    )
    added = _rule_kinds(_diff_blocks(tmp_path / "a", [one], [two]))
    removed = _rule_kinds(_diff_blocks(tmp_path / "r", [two], [one]))
    assert added == [
        ("constraint-added", "ACME-Mode", None, None, "exclude", "compatible", "3.1"),
        ("constraint-added", "ACME-Mode", "partial", None, "true", "editorial", "3.1"),
        (
            "constraint-added",
            "ACME-Mode",
            "quotes",
            None,
            "Another quote.",
            "editorial",
            "3.1",
        ),
    ]
    assert removed == [
        (
            kind.replace("added", "removed"),
            subject,
            field,
            after,
            before,
            impact,
            section,
        )
        for kind, subject, field, before, after, impact, section in added
    ]


def test_a_rule_moved_between_readings_is_one_change(tmp_path):
    """Finding 10: `exclude 1` moves from reading A to reading B."""
    found = _diff_blocks(
        tmp_path,
        [
            _blocks(
                "3.1", _readings(("A.", "range 0..2", "exclude 1"), ("B.", "default 0"))
            )
        ],
        [
            _blocks(
                "3.1", _readings(("A.", "range 0..2"), ("B.", "default 0", "exclude 1"))
            )
        ],
    )
    (moved,) = found.changes
    assert (moved.kind, moved.field, moved.impact) == (
        "constraint-changed",
        "reading",
        "editorial",
    )
    assert moved.before is not None and moved.after is not None
    before, after = json.loads(moved.before), json.loads(moved.after)
    assert (before["quotes"], after["quotes"]) == (["A."], ["B."])
    assert before["rule"] == after["rule"]
    assert (before["rule"]["kind"], before["rule"]["values"]) == ("exclude", [1])


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        # The tests an `and` joins, in either order, are one rule.
        (
            ["flag M clear if ACME-Mode = 0 and ACME-Token"],
            ["flag M clear if ACME-Token and ACME-Mode = 0"],
            [],
        ),
        # A text literal is no rule kind.
        (
            ['flag M clear if ACME-Token = text "first"'],
            ['flag M clear if ACME-Token = text "text-only"'],
            [("constraint-changed", "rule", "breaking")],
        ),
        # A rule added beside one replaced is read, not replaced.
        (
            ["exclude 1"],
            ["exclude 2", "default 0"],
            [
                ("constraint-changed", "rule", "breaking"),
                ("constraint-added", None, "compatible"),
            ],
        ),
    ],
)
def test_a_rules_impact_is_its_own(tmp_path, before, after, expected):
    """Finding 11, on APR's own block."""
    found = _diff_blocks(
        tmp_path,
        [_block("3.1", *before, scope=_COMMAND)],
        [_block("3.1", *after, scope=_COMMAND)],
    )
    assert [(c.kind, c.field, c.impact) for c in found.changes] == expected


def _text_diff(tmp_path, old, new):
    base = Corpus.installed()
    return diff.diff(
        _built(base, _write(tmp_path, old, "old/acme.dad")),
        _built(base, _write(tmp_path, new, "new/acme.dad")),
        documents=["Private-ACME-HSS"],
    )


def test_a_value_voided_is_one_change(tmp_path):
    """Finding 12: GONE = 2 becomes `; VOID = 2`, no range besides."""
    found = _text_diff(
        tmp_path, _OLD, _OLD.replace("        GONE = 2\n", "        ; VOID = 2\n")
    )
    assert [(c.kind, c.field, c.before) for c in found.changes] == [
        ("value-voided", "value 2", "GONE (2)")
    ]


def test_a_values_description_and_source_are_editorial_changes(tmp_path):
    """Finding 12: a value's description and where the values are defined."""
    described = _text_diff(
        tmp_path / "d",
        _OLD.replace("GONE = 2\n", "GONE = 2 ; old\n"),
        _OLD.replace("GONE = 2\n", "GONE = 2 ; new\n"),
    )
    sourced = _text_diff(
        tmp_path / "s",
        *(
            _OLD.replace(
                "; Section: 2.2\nACME-Mode ::=",
                f"; Section: 2.2\n; Values: ACME version {version}\nACME-Mode ::=",
            )
            for version in "AB"
        ),
    )
    assert _found(described, "value-renamed") == [
        ("ACME-Mode (99999:2)", "value 2 description", "old", "new", "editorial")
    ]
    assert _found(sourced, "value-renamed") == [
        (
            "ACME-Mode (99999:2)",
            "values source",
            "ACME version A",
            "ACME version B",
            "editorial",
        )
    ]


def test_value_tables_exchanging_clauses_keep_their_rows(tmp_path):
    """Finding 13."""

    def table(section, row):
        return (
            "\n\n; Type: Value Table\n; AVP: ACME-Mode\n; Kind: values\n"
            f"; Section: {section}\n{row}\n"
        )

    found = _text_diff(
        tmp_path,
        _OLD + table("3.1", "A = 12") + table("3.2", "B = 13"),
        _OLD + table("3.2", "A = 12") + table("3.1", "B = 13"),
    )
    assert found.changes == ()


def test_a_result_codes_number_changing_is_reported():
    """Finding 14: APA's table lists DIAMETER_EXAMPLE, which RFC 9998,
    outside the selection, numbers 2001 and then 2002."""
    codes = (
        "\n\n; Type: Command Result Codes\n; Command: ACME-Probe-Answer\n"
        "; Section: 1\nDIAMETER_EXAMPLE\n"
    )

    def rfc(number):
        return _rfc(
            9998,
            "; Type: Value Table\n; AVP: Result-Code\n; Kind: result-codes\n"
            f"; Section: 1\nDIAMETER_EXAMPLE = {number}\n",
        )

    old, new = (
        _dictionary([_OLD + codes, rfc(number)], ["Private-ACME-HSS"])
        for number in (2001, 2002)
    )
    subject = "Private-ACME-HSS 4242/APA result code DIAMETER_EXAMPLE"
    assert [c[:6] for c in _changes(old, new)] == [
        ("result-code-added", "breaking", subject, None, None, "2002"),
        ("result-code-removed", "breaking", subject, None, "2001", None),
    ]


def test_a_command_removed_or_added_reports_its_own_rules(tmp_path):
    """Finding 15: APR and its block go, and come back."""
    without = (
        _OLD.split("; Type: Message\n; Name: ACME-Probe-Request")[0]
        + "; Type: Message\n; Name: ACME-Probe-Answer"
        + _OLD.split("; Type: Message\n; Name: ACME-Probe-Answer")[1]
    )
    with_rule = _OLD + _block("3.1", "exclude 1", scope=_COMMAND)
    removed = _text_diff(tmp_path / "r", with_rule, without)
    added = _text_diff(tmp_path / "a", without, with_rule)
    apr = "Private-ACME-HSS 4242/APR"
    # APR is the document's only request: RFC 6733's rules holding in every
    # request (sections 6.8, 6.9 and 8.9), which the dictionary lists once
    # through the requests carrying them, go and come with it.
    every = {
        (kind, f"{name} in every request", field)
        for name in (
            "Acct-Application-Id",
            "Auth-Application-Id",
            "Authorization-Lifetime",
        )
        for field in (None, "partial", "quotes")
        for kind in ("constraint-removed", "constraint-added")
    }
    assert {
        (c.kind, c.subject, c.field)
        for c in (*removed.changes, *added.changes)
        if c.subject.endswith("in every request")
    } == every
    gone, came = (
        [c for c in found.changes if not c.subject.endswith("in every request")]
        for found in (removed, added)
    )
    assert [(c.kind, c.subject, c.field, c.paths) for c in gone] == [
        ("command-removed", apr, None, ()),
        ("constraint-removed", f"ACME-Mode in {apr}", None, (f"{apr} > ACME-Mode",)),
        (
            "constraint-removed",
            f"ACME-Mode in {apr}",
            "quotes",
            (f"{apr} > ACME-Mode",),
        ),
    ]
    assert [c.kind for c in came] == [
        "command-added",
        "constraint-added",
        "constraint-added",
    ]


def test_a_commands_rule_names_the_paths_it_holds_on(tmp_path):
    """SHOULD 4: APR's flag rule on ACME-Mode, its condition changed."""
    found = _diff_blocks(
        tmp_path,
        [_block("3.1", 'flag M clear if ACME-Token = text "first"', scope=_COMMAND)],
        [_block("3.1", 'flag M clear if ACME-Token = text "second"', scope=_COMMAND)],
    )
    (change,) = found.changes
    assert change.paths == ("Private-ACME-HSS 4242/APR > ACME-Mode",)


def test_a_flag_change_names_the_copies_of_each_release():
    """SHOULD 1: Release 19's V19.0.0 clears ACME-Mode's M bit; its location
    names V18.0.0 and V19.0.0, with RFC 9999's citation pinned to V17.0.0."""
    texts = [
        _ts999_at("17.0.0"),
        _ts999_at("18.0.0"),
        _ts999_at("19.0.0").replace(
            "ACME-Mode 2 Enumerated M,V", "ACME-Mode 2 Enumerated V  "
        ),
        _rfc9999("[ ACME-Mode ]"),
    ]
    old, new = (
        _dictionary(texts, ["TS29.999", "RFC9999"], _pinned_to("17.0.0"), release)
        for release in (18, 19)
    )
    assert _changes(old, new) == [
        (
            "avp-flags",
            "breaking",
            "ACME-Mode (10415:2)",
            "M bit",
            "must",
            "unstated",
            ("TS29.999", "18.0.0", "2.2"),
            ("TS29.999", "19.0.0", "2.2"),
        )
    ]
