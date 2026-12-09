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

import json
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
    """Each committed 3GPP copy the manifest holds a PDF of, with that PDF."""
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    copies = []
    for artifact in manifest["artifacts"]:
        files = [Path(name) for name in artifact.get("files") or ()]
        documents = [path for path in files if path.suffix == ".docx"]
        pdfs = [path for path in files if path.suffix == ".pdf"]
        if artifact.get("family") != "3GPP" or not documents or not pdfs:
            continue
        for committed in _CORPUS_DIR.glob(f"3gpp/*/{documents[0].stem}.dad"):
            copies.append((committed, _MANIFEST.parent / pdfs[0]))
    return copies


@pytest.mark.sources
def test_every_page_a_3gpp_copy_records_is_its_pdfs_for_the_clause():
    """The page of every block of a 3GPP copy is the one its PDF's bookmark
    outline gives the clause, an inserted block's too, whose page a
    correction names by hand: one Insert over two copies names one page,
    which is the other copy's wrong one (TS 29.272's clause 7.2.2, page 73
    in V18.7.0 and 74 in V19.6.0)."""
    assert _MANIFEST.is_file(), f"{_MANIFEST} not present"
    copies = _committed_3gpp_copies()
    assert copies
    wrong = []
    for committed, pdf in copies:
        outline = tgpp_docx.clause_pages(pdf)
        specification = parser.parse(committed.read_text(encoding="utf-8"))
        for section in specification.sections:
            source = section.source
            if source is None or source.page is None:
                continue
            if outline.get(source.section) != source.page:
                wrong.append(
                    f"{committed.name} {source.section}: page {source.page},"
                    f" the PDF's {outline.get(source.section)}"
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
