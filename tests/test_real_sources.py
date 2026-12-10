"""Regression pin of the whole pipeline against the real source documents.

`seanchai corpus regenerate` is run over the downloaded corpus into a scratch
directory, and every committed pair must come out unchanged. This is the test
that catches an extractor or correction change which is fine on the synthetic
fixture and wrong on the real documents, and it uses the same code path a
maintainer runs, so the test and the tool cannot drift apart.

A missing manifest is a failure, not a skip: a suite that silently skipped its
strongest check would look green for the wrong reason. Run
`pytest -m "not sources"` to leave these out deliberately. For the same
reason a committed pair whose legacy `.doc` the manifest holds unconverted
(`seanchai corpus download --no-convert`) fails, rather than pass as skipped.
"""

import logging
import re
from pathlib import Path

import pypdf
import pytest
from conftest import _CORPUS_DIR, _corpus

from seanchai import _regenerate
from seanchai._correction_record import RECORD_NAME
from seanchai.dad import ast, parser
from seanchai.extractor import tgpp_docx

_ROOT = Path(__file__).parent.parent
_MANIFEST = _ROOT / "specifications" / "manifest.json"
# Each committed copy, by reference and corpus tree: TS 32.299 is two,
# `rel-19` and the pinned `rel-11`.
_COPIES = sorted(
    (
        ast.spec_ref(parser.parse(path.read_text(encoding="utf-8")).specification),
        path.parent.name,
    )
    for path in _corpus(raw=False)
)


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    assert _MANIFEST.is_file(), (
        f"{_MANIFEST} not present — run `seanchai corpus download`"
        ' or deselect with `pytest -m "not sources"`'
    )
    return _regenerate.regenerate(
        _MANIFEST,
        _CORPUS_DIR,
        tmp_path_factory.mktemp("dad"),
        sources_dir=_ROOT / "edits" / "sources",
        corrections_dir=_ROOT / "edits" / "corrections",
        interpretations_dir=_ROOT / "edits" / "interpretations",
        transcriptions_dir=_ROOT / "edits" / "transcriptions",
        unclaimed=_ROOT / "edits" / "unclaimed.json",
    )


@pytest.fixture(scope="module")
def regenerated(report):
    # A legacy `.doc` left unconverted writes nothing, so has no tree.
    return {
        (
            outcome.reference,
            outcome.written[0].parent.name if outcome.written else None,
        ): outcome
        for outcome in report.outcomes
    }


_RECONVERT = (
    "the manifest holds the legacy .doc unconverted: run `seanchai corpus download`"
    " with LibreOffice installed, without --no-convert"
)


@pytest.mark.sources
def test_every_committed_legacy_document_was_converted(regenerated):
    unconverted = sorted(
        reference
        for (reference, _), outcome in regenerated.items()
        if outcome.status == "not-converted"
    )
    assert not unconverted, f"{', '.join(unconverted)}: {_RECONVERT}"


@pytest.mark.sources
@pytest.mark.parametrize(("reference", "tree"), _COPIES)
def test_the_real_sources_still_produce_the_committed_output(
    regenerated, reference, tree
):
    outcome = regenerated.get((reference, tree)) or regenerated[reference, None]
    if outcome.status == "not-converted":
        pytest.fail(f"{reference}: {_RECONVERT}")
    assert outcome.error is None, outcome.error
    if outcome.status == "new":
        pytest.fail(
            f"the manifest holds {outcome.version}, the corpus"
            f" {outcome.replaced_version}: run `seanchai corpus regenerate` and commit"
        )
    if outcome.status == "changed" and not report_promoted(outcome):
        pytest.fail(
            "changed; another document failed, so the run wrote nothing to"
            " compare: run `seanchai corpus regenerate` and review the diff"
        )
    if outcome.status == "changed":
        diff = " and ".join(
            f"{path.name} differs from {committed}"
            for path in outcome.written
            for committed in _corpus(raw=path.name.endswith(".raw.dad"))
            if committed.name == path.name
            and committed.read_text(encoding="utf-8")
            != path.read_text(encoding="utf-8")
        )
        pytest.fail(f"{diff}: run `seanchai corpus regenerate` and review the diff")
    assert outcome.status == "unchanged"


def report_promoted(outcome) -> bool:
    return all(path.is_file() for path in outcome.written)


@pytest.mark.sources
def test_the_baseline_lists_no_table_the_documents_no_longer_print(report):
    assert not report.stale_unclaimed, (
        "run `seanchai corpus regenerate --acknowledge-unclaimed`"
    )


@pytest.mark.sources
def test_the_real_sources_still_produce_the_committed_record(report):
    assert report.record is not None
    assert report.record.read_bytes() == (_CORPUS_DIR / RECORD_NAME).read_bytes()


def _committed_3gpp_copies():
    """Each committed 3GPP copy the manifest holds a PDF of, with that PDF,
    one read through its legacy `.doc`'s conversion too (TS 29.154 V18.0.0,
    TS 29.215 V18.0.0, TS 32.299 V18.0.0)."""
    sources = _regenerate._sources(_MANIFEST)
    copies = []
    for _, source in sorted(sources.items()):
        committed = _CORPUS_DIR / source.tree / f"{source.document.stem}.dad"
        if (
            source.tree.startswith("3gpp/")
            and source.pdf is not None
            and committed.is_file()
        ):
            copies.append((committed, source.pdf))
    return copies


@pytest.mark.sources
def test_every_page_a_3gpp_copy_records_is_its_pdfs_for_the_clause():
    """Every block of a 3GPP copy has a page, the one its PDF's bookmark
    outline gives the clause, an inserted block's too, whose page a
    correction names by hand: one Insert over two copies names one page,
    which is the other copy's wrong one (TS 29.272's clause 7.2.2, page 73
    in V18.7.0 and 74 in V19.6.0). An annex's clause ("A.6.3.2", under
    "Annex A (normative): ..."), which the outline's reading once refused,
    and a clause the outline does not bookmark (TS 29.273's six-level
    clauses, TS 32.299's 7.2.135C), are on a page whose text opens a line
    with the clause's number and heading."""
    assert _MANIFEST.is_file(), f"{_MANIFEST} not present"
    copies = _committed_3gpp_copies()
    assert len(copies) > 57
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    wrong = []
    for committed, pdf in copies:
        outline = tgpp_docx.clause_pages(pdf)
        reader = pypdf.PdfReader(pdf)
        specification = parser.parse(committed.read_text(encoding="utf-8"))
        for section in specification.sections:
            source = section.source
            if source.page is None:
                wrong.append(f"{committed.name} {source.section}: no page")
                continue
            if source.section in outline and outline[source.section] != source.page:
                wrong.append(
                    f"{committed.name} {source.section}: page {source.page},"
                    f" the PDF's {outline[source.section]}"
                )
            elif source.section not in outline or source.section[0].isalpha():
                text = reader.pages[source.page - 1].extract_text() or ""
                if not _heading(source.section).search(text):
                    wrong.append(
                        f"{committed.name} {source.section}: page {source.page}"
                        " does not print its heading"
                    )
    assert not wrong, wrong


def _heading(section: str) -> re.Pattern[str]:
    # A clause's heading line, after a margin's line number where the PDF
    # prints one (3GPP2's): "31   5.6.2.1.1 3GPP2-BSID AVP".
    return re.compile(rf"(?:^|\n)\s*(?:\d+\s+)?{re.escape(section)}\s+\S")


_TRANSCRIPTIONS = _ROOT / "edits" / "transcriptions"
# A transcription's block's clause and page, before its source's patches.
_CITED_RE = re.compile(
    r"^; Section: (?P<section>\S+)\n(?:; .*\n)*?; Page: (?P<page>\d+)$", re.M
)


@pytest.mark.sources
@pytest.mark.parametrize(
    "path", sorted(_TRANSCRIPTIONS.glob("*.dad")), ids=lambda path: path.stem
)
def test_a_transcriptions_pages_are_its_pdfs_page_indexes(path):
    """A transcription's `; Page:` is the 1-based index of the PDF page its
    clause's heading is on, or of one up to two pages on, where its body or
    table runs over: not the number the page prints, which 3GPP2's run 6 to
    10 behind the index (X.S0013-013's clause 5.4.1 prints page 22, the
    PDF's 30th)."""
    sources = _regenerate._transcriptions(_TRANSCRIPTIONS, _MANIFEST.parent)
    (pdf,) = (source.pdf for (stem, _), source in sources.items() if stem == path.stem)
    assert pdf is not None and pdf.is_file(), (
        f"{pdf} not present: run `seanchai corpus download --only transcribed`"
    )
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    pages = [page.extract_text() or "" for page in pypdf.PdfReader(pdf).pages]
    cited = list(_CITED_RE.finditer(path.read_text(encoding="utf-8")))
    assert cited
    wrong = [
        f"{found['section']}: page {found['page']}"
        for found in cited
        if not any(
            0 < page <= len(pages)
            and _heading(found["section"]).search(pages[page - 1])
            for page in range(int(found["page"]) - 2, int(found["page"]) + 1)
        )
    ]
    assert not wrong, wrong


@pytest.mark.sources
def test_a_transcribed_copys_every_block_is_on_its_clauses_pdf_page():
    """Every block of a transcribed copy has a page: the transcription's
    own (`test_a_transcriptions_pages_are_its_pdfs_page_indexes`), or, for
    an interpretation on a clause it prints no block of (ETSI ES 283 034's
    6.3, OMA-DDS-Charging_Data's 6.2.77), the page its PDF prints the
    clause's heading on, which the interpretation states."""
    sources = _regenerate._transcriptions(_TRANSCRIPTIONS, _MANIFEST.parent)
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    wrong = []
    for (stem, _), source in sorted(sources.items()):
        assert source.pdf is not None and source.pdf.is_file(), (
            f"{source.pdf} not present: run `seanchai corpus download --only"
            " transcribed`"
        )
        printed = {
            found["section"]
            for found in _CITED_RE.finditer(source.document.read_text("utf-8"))
        }
        committed = _CORPUS_DIR / source.tree / f"{source.stem}.dad"
        pages = [
            page.extract_text() or "" for page in pypdf.PdfReader(source.pdf).pages
        ]
        for section in parser.parse(committed.read_text(encoding="utf-8")).sections:
            clause, page = section.source.section, section.source.page
            if page is None:
                wrong.append(f"{stem} {clause}: no page")
            elif clause not in printed and not _heading(clause).search(pages[page - 1]):
                assert isinstance(section, ast.InterpretedConstraints)
                wrong.append(f"{stem} {clause}: page {page} has no heading")
    assert not wrong, wrong
