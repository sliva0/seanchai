import ctypes
import gc
import os
import re
import shutil
import sys
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import docx
import pypdf
import pytest
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from seanchai import corpus


def _set_cells(row, values):
    for cell, value in zip(row.cells, values, strict=True):
        cell.text = value


@pytest.fixture
def synthetic_spec_docx(tmp_path):
    path = tmp_path / "spec.docx"
    document = docx.Document()

    cover = document.add_table(rows=1, cols=1)
    cover.cell(0, 0).text = "3GPP TS 29.999 V1.2.3"

    heading = document.add_paragraph(style="Heading 1")
    heading.add_run("6.1\tExample-Request (EXR) Command")
    document.add_paragraph(
        "< Example-Request > ::= < Diameter Header: 321, REQ, PXY, 42 >"
    )
    document.add_paragraph("< Session-Id >")
    bold_rule = document.add_paragraph()
    run = bold_rule.add_run("* [ Local-AVP ]")
    run.bold = True

    heading = document.add_paragraph(style="Heading 1")
    heading.add_run("6.3\tAVP Definitions")
    document.add_paragraph("Table 6.3.1: AVP definitions")
    avp_table = document.add_table(rows=2, cols=9)
    avp_table.cell(0, 0).merge(avp_table.cell(0, 3)).text = "AVP"
    avp_table.cell(0, 4).merge(avp_table.cell(0, 7)).text = "AVP Flag rules"
    avp_table.cell(0, 8).merge(avp_table.cell(1, 8)).text = "May Encrypt"
    _set_cells(
        avp_table.rows[1],
        [
            # The labels a real 3GPP AVP table prints: the extractor reads the
            # columns off this row, so abbreviating them here would test a
            # header shape no specification uses.
            "Attribute Name",
            "AVP Code",
            "Clause defined",
            "Value Type",
            "Must",
            "May",
            "Should not",
            "Must not",
            "May Encrypt",
        ],
    )
    _set_cells(
        avp_table.add_row(),
        [
            "Example-Group",
            "10",
            "6.3.1",
            "Grouped",
            "M, V",
            "",
            "",
            "",
            "No",
        ],
    )
    _set_cells(
        avp_table.add_row(),
        [
            "Example-Mode",
            "11",
            "6.3.2",
            "Enumerated",
            "V",
            "",
            "",
            "M",
            "Yes",
        ],
    )

    document.add_paragraph("Table 6.3.2: Re-used AVPs")
    reused_table = document.add_table(rows=1, cols=3)
    _set_cells(
        reused_table.rows[0],
        ["Attribute Name", "Reference", "M-bit"],
    )
    _set_cells(
        reused_table.add_row(),
        ["Other-AVP", "IETF RFC 6733", "Must not set"],
    )

    heading = document.add_paragraph(style="Heading 2")
    heading.add_run("6.3.1\tExample-Group AVP")
    document.add_paragraph("Example-Group ::= < AVP Header: 10 10415 >")
    document.add_paragraph("{ Example-Mode }")

    heading = document.add_paragraph(style="Heading 2")
    heading.add_run("6.3.2\tExample-Mode AVP")
    document.add_paragraph("The Example-Mode AVP is of type Enumerated.")
    document.add_paragraph("Disabled (0)")

    # TS 29.229 clause 6.2: experimental codes under subclause headings.
    heading = document.add_paragraph(style="Heading 1")
    heading.add_run("6.4\tResult-Code AVP values")
    document.add_paragraph(
        "When one of the result codes defined here is included in a response, it"
        " shall be inside an Experimental-Result AVP and the Result-Code AVP shall"
        " be absent."
    )
    heading = document.add_paragraph(style="Heading 2")
    heading.add_run("6.4.1\tPermanent Failures")
    heading = document.add_paragraph(style="Heading 3")
    heading.add_run("6.4.1.1\tDIAMETER_ERROR_EXAMPLE_UNKNOWN (5999)")
    document.add_paragraph("A message was received for an unknown example.")

    # TS 29.272 clause 5.2.1.1.1's shape: the sentence mapping the procedure
    # to its command pair, and a table per half, a full-width NOTE row in one.
    heading = document.add_paragraph(style="Heading 1")
    heading.add_run("7.1\tGeneral")
    document.add_paragraph(
        "This procedure is mapped to the commands Example-Request/Answer"
        " (EXR/EXA) in the Diameter application specified in clause 6."
    )
    for label, rows in (
        (
            "Table 7.1/1: Example Request",
            [
                ["Local Element (See 6.3.1)", "Local-AVP", "M", "prose"],
                ["Routing", "Destination-Host, Destination-Realm", "C", "prose"],
                ["Payload", "Example payload", "O", "prose"],
                ["NOTE 1: a note."] * 4,
            ],
        ),
        (
            "Table 7.1/2: Example Answer",
            [["Result (See 7.4)", "Result-Code / Experimental-Result", "M", "-"]],
        ),
    ):
        document.add_paragraph(label)
        table = document.add_table(rows=1, cols=4)
        _set_cells(
            table.rows[0],
            [
                "Information element name",
                "Mapping to Diameter AVP",
                "Cat.",
                "Description",
            ],
        )
        for cells in rows:
            _set_cells(table.add_row(), cells)
    document.save(path)
    return path


def _write_cover(writer, text):
    """Put one line of extractable text on page 1, the way an ETSI rendering
    prints its cover title. `add_blank_page` gives a page with no content
    stream at all, so both the stream and a font resource are added here.

    `_add_object` is private, but the PDF spec requires stream objects to be
    indirect and pypdf exposes no public equivalent. Assigning the stream
    directly does work — pypdf reads it back — but it produces a file only
    pypdf would accept, and this fixture stands in for a real ETSI rendering.
    If a pypdf upgrade breaks this, the symptom will be a fixture whose cover
    text has vanished.
    """
    write_page(writer, 0, text)


def write_page(writer, index, *lines):
    """Put `lines`, one under another, on page `index` (`_write_cover`)."""
    page = writer.pages[index]
    stream = DecodedStreamObject()
    shown = " T* ".join(f"({line}) Tj" for line in lines)
    stream.set_data(f"BT /F1 12 Tf 14 TL 72 720 Td {shown} ET".encode())
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    page[NameObject("/Contents")] = writer._add_object(stream)
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})}
    )


def _outlined_pdf(path, cover):
    writer = pypdf.PdfWriter()
    for _ in range(7):
        writer.add_blank_page(width=612, height=792)
    _write_cover(writer, cover)
    writer.add_outline_item(title="6.1 Messages", page_number=1)
    parent = writer.add_outline_item(title="6.3 AVP definitions", page_number=2)
    writer.add_outline_item(title="6.3.1 Example-Group", page_number=3, parent=parent)
    writer.add_outline_item(title="6.3.2 Example-Mode", page_number=4, parent=parent)
    writer.add_outline_item(title="6.4 Result-Code AVP values", page_number=5)
    writer.add_outline_item(title="7.1 General", page_number=6)
    with path.open("wb") as stream:
        writer.write(stream)
    return path


@pytest.fixture
def outlined_pdf(tmp_path):
    """Matches `synthetic_spec_docx`: same specification, same version."""
    return _outlined_pdf(
        tmp_path / "rendering.pdf", "3GPP TS 29.999 version 1.2.3 Release 18"
    )


@pytest.fixture
def make_outlined_pdf(tmp_path):
    """Same outline under a caller-chosen cover, for mismatch tests."""

    def make(name, specification="TS 29.999", version="1.2.3"):
        return _outlined_pdf(
            tmp_path / name, f"3GPP {specification} version {version} Release 18"
        )

    return make


@pytest.fixture
def make_bare_pdf(tmp_path):
    """One page, no outline, with or without the cover title."""

    def make(name, cover=None):
        path = tmp_path / name
        writer = pypdf.PdfWriter()
        writer.add_blank_page(width=612, height=792)
        if cover is not None:
            _write_cover(writer, cover)
        with path.open("wb") as stream:
            writer.write(stream)
        return path

    return make


@pytest.fixture
def local_http_server():
    routes = {}
    requests = []
    counts = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, self.headers))
            responses = routes.get(self.path, [(404, b"not found")])
            index = counts.get(self.path, 0)
            counts[self.path] = index + 1
            status, body = responses[min(index, len(responses) - 1)]
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    # `shutdown` waits out one poll interval, half a second by default.
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()

    class LocalServer:
        def __init__(self):
            self.base_url = f"http://127.0.0.1:{server.server_port}"
            self.requests = requests
            self.counts = counts

        def route(self, path, *responses):
            routes[path] = [
                response if isinstance(response, tuple) else (200, response)
                for response in responses
            ]
            return f"{self.base_url}{path}"

    try:
        yield LocalServer()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


_ROOT = Path(__file__).parent.parent
# The workspace copy. The tests pin this one, whatever else is installed.
_CORPUS_DIR = _ROOT / "packages" / "seanchai-corpus" / "src" / "seanchai_corpus" / "dad"
# The committed corpus's rules, for a fixture corpus to resolve by as the
# committed one does.
_RULES = corpus.Rules.load(_CORPUS_DIR / corpus.CORPUS_FILE)


def _corpus(*, raw: bool):
    """Committed files of one kind. `rglob("*.dad")` matches `.raw.dad` too,
    so the two are told apart by suffix rather than by glob."""
    paths = [
        path
        for path in sorted(_CORPUS_DIR.rglob("*.dad"))
        if path.name.endswith(".raw.dad") == raw
    ]
    assert paths, "no committed .dad files found — these tests would pass vacuously"
    return paths


def _declare(tmp_path, toml: str, reference="RFC9999"):
    """A sources directory declaring `toml` for the synthetic document."""
    sources = tmp_path / "sources"
    sources.mkdir(exist_ok=True)
    (sources / f"{reference}.toml").write_text(toml, encoding="utf-8")
    return sources


def pytest_addoption(parser):
    parser.addoption(
        "--update-export-pin",
        action="store_true",
        help="Rewrite tests/export.sha256 from the export before comparing.",
    )
    parser.addoption(
        "--shard",
        metavar="K/N",
        help="Run the K-th of N shares of the tests (`_shares`), as CI's jobs do.",
    )


def pytest_configure(config):
    """With `SEANCHAI_REQUIRE_LUA` naming Lua interpreters, as a release's
    checks set it ("lua5.1 lua5.5"), each must be on PATH: the suites
    holding the plugin's core (the conformance cases, the properties, the
    vectors) skip without a Lua, and a release does not pass on a skip
    (docs/development.md#releases)."""
    missing = [
        name
        for name in os.environ.get("SEANCHAI_REQUIRE_LUA", "").split()
        if shutil.which(name) is None
    ]
    if missing:
        raise pytest.UsageError(
            "SEANCHAI_REQUIRE_LUA names " + ", ".join(missing) + ", not on PATH"
        )


def _trimmer() -> Callable[[int], int] | None:
    """glibc's `malloc_trim`, which gives the heap's free pages back to the
    system, or None where the C library has none."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        return ctypes.CDLL(None).malloc_trim
    except (OSError, AttributeError):
        return None


_TRIM = _trimmer()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item, nextitem):
    """Once a module's tests and fixtures are done, hand what they freed back
    to the system. Each heavy module builds its own model, dictionaries and
    vectors; what they free stays the process's otherwise, so that a whole
    run climbed past 3 GB, though less than 100 MB of objects outlive a
    module (docs/development.md)."""
    result = yield
    if nextitem is None or getattr(nextitem, "module", None) is not getattr(
        item, "module", None
    ):
        gc.collect()
        if _TRIM is not None:
            _TRIM(0)
    return result


# The tests sharing a module fixture that takes a minute or more to build,
# each set kept on one pytest-xdist worker under `--dist loadgroup`, by the
# start of their node ids: the worker builds the fixture once rather than
# each worker reaching one of the tests, and the tests comparing what each
# Lua reported of it (`_OUTPUTS` of the vectors, P4 of the properties) see
# every Lua's. A fixture built in parts (test_vectors.py's `checked`, its
# ids `part0` on) makes a group of each part's tests. The groups are read
# from the node ids alone, not from pytest-xdist's `xdist_group` marks, so
# that `--shard` deals them by the same names and a part needs no mark.
_ONE_WORKER = {
    "tests/test_metamorphic.py::": "metamorphic",
    "tests/test_export.py::": "export",
    **{
        f"tests/test_vectors.py::{name}": "vectors-checked"
        for name in (
            "test_a_valid_vectors_text_values_are_of_their_clauses_forms",
            "test_the_plugin_reports_exactly_what_each_vector_expects",
            "test_an_obsoleted_documents_vectors_are_left_out_of_the_check",
        )
    },
}


def _group(nodeid: str) -> str | None:
    """The `_ONE_WORKER` group of the test `nodeid`, if any, and the part of
    its fixture it reads."""
    group = next(
        (group for start, group in _ONE_WORKER.items() if nodeid.startswith(start)),
        None,
    )
    part = re.search(r"[\[-](part[0-9]+)[\]-]", nodeid)
    if group is not None and part is not None:
        return f"{group}-{part[1]}"
    return group


def _shares(items: list[pytest.Item], count: int) -> list[int]:
    """Each test's share of `count`, from 0: a `_ONE_WORKER` group's tests
    all in one share, the groups dealt one to a share, and every other test
    dealt in collection order, so that each share holds about as much of
    every module. Every share is collected alike, so the jobs agree."""
    groups = sorted({group for item in items if (group := _group(item.nodeid))})
    shares = []
    dealt = 0
    for item in items:
        group = _group(item.nodeid)
        if group is not None:
            shares.append(groups.index(group) % count)
        else:
            shares.append(dealt % count)
            dealt += 1
    return shares


def pytest_collection_modifyitems(config, items):
    """With `--shard K/N`, deselect all but the K-th of N shares
    (`_shares`)."""
    shard = config.getoption("shard")
    if not shard:
        return
    number, _, count = shard.partition("/")
    if not (number.isdigit() and count.isdigit() and 0 < int(number) <= int(count)):
        raise pytest.UsageError(f"--shard takes K/N with 0 < K <= N, not {shard!r}")
    kept, dropped = [], []
    for item, share in zip(items, _shares(items, int(count)), strict=True):
        (kept if share == int(number) - 1 else dropped).append(item)
    config.hook.pytest_deselected(items=dropped)
    items[:] = kept


@pytest.hookimpl(tryfirst=True)
def pytest_xdist_make_scheduler(config, log):
    """Under `--dist loadgroup`, each test its own unit of work but those of
    `_ONE_WORKER`, one unit per group, which the scheduler sends first, the
    units of more tests before those of fewer."""
    if config.getvalue("dist") != "loadgroup":
        return None
    from xdist.scheduler import LoadScopeScheduling

    class Grouped(LoadScopeScheduling):
        def _split_scope(self, nodeid: str) -> str:
            return _group(nodeid) or nodeid

    return Grouped(config, log)
