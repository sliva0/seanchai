"""`seanchai diff` and `seanchai.diff`: what changed for a stack, over two
versions of a private document read in the installed corpus."""

import json

import pytest
from click.testing import CliRunner
from conftest import _CORPUS_DIR

from seanchai import diff
from seanchai.cli import main
from seanchai.corpus import Corpus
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
    and the UDA's User-Data rule of clause 6.1.1.1 is read anew."""
    books = Corpus.installed()
    older, newer = (
        Model.build(books, release=release, holes=HolePolicy.ANY)
        for release in (18, 19)
    )

    unchanged = diff.diff(older, newer, documents=["oneM2M-TS-0004"])
    gained = diff.diff(older, newer, documents=["TS29.329"])

    assert (unchanged.old.release, unchanged.new.release) == (18, 19)
    assert unchanged.changes == ()
    assert gained.counts == {"breaking": 3, "compatible": 1, "editorial": 4}
    assert [(c.kind, c.subject, c.field) for c in gained.changes][:4] == [
        ("constraint-changed", "Data-Reference in TS29.329 16777217/SNR", "rule"),
        ("constraint-changed", "Data-Reference in TS29.329 16777217/UDR", "rule"),
        ("constraint-changed", "User-Data in TS29.329 16777217/UDA", "rule"),
        ("value-added", "Data-Reference (10415:703)", "value 36"),
    ]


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
    return [
        (
            c.kind,
            c.subject,
            c.field,
            None if c.before is None else json.loads(c.before)["kind"],
            None if c.after is None else json.loads(c.after)["kind"],
            c.impact,
            _section(c),
        )
        for c in found.changes
    ]


_COMMAND = ("; Command: ACME-Probe-Request",)
_FORMAT = ("; Holds: format",)


def test_a_commands_block_removed_beside_one_of_another_clause_is_one_change(tmp_path):
    """RFC 4004's Home-Agent-MIP-Answer reads MIP-Home-Agent-Address in
    clauses 3.2 and 7.4: removing either block is that block's change, which
    neither the command's constraints nor the clause told apart."""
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
                None,
                rule,
                None,
                impact,
                section,
            )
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
        ("constraint-removed", "ACME-Mode", None, "text-only", None, "editorial", "2")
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
    that rule replacing it, one removed is its rule removed, and one requoted
    its quotes, each one change."""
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
        ("constraint-removed", "ACME-Mode", None, "text-only", None, "editorial", "2.2")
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


def test_the_rfc_4004_block_of_clause_3_2_removed_is_one_change(tmp_path):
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

    assert [(c.kind, c.subject, c.impact, _section(c)) for c in found.changes] == [
        (
            "constraint-removed",
            "MIP-Home-Agent-Address in Diameter Mobile IPv4/HAA",
            "editorial",
            "3.2",
        )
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
