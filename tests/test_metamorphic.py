"""Properties of the Wireshark plugin's core, held over the vectors of a
seeded sample of applications and messages made from them: what it says of
a message it sees less of, of one carrying a neutral extension, of an answer
without its request, with the whole build or its application's, and under
every Lua. None of these is a verdict on a message; each says how two of
the core's own judgements must relate (docs/development.md).

- P1: a capture holding a message in part, or a grouped AVP that cannot
  frame, adds no finding but of framing: every other finding has a witness
  in the whole message's judgement, the same rule at the same place (its
  path without instance numbers, which a cut renumbers).
- P2: an AVP of an identity no document defines, M and P clear, after the
  last one of a message whose command admits any number of others, adds
  nothing but the note of an unknown AVP.
- P2': an AVP the corpus defines and nothing adopts there adds nothing: an
  OctetString of an identity whose name the print's document's file holds
  nowhere and which no interpreted constraint, value or element table and no
  entry of the flag registry (`sources.toml`) names, M and P clear, placed
  as P2's, in a print of a document the registry names nothing of. It is
  chosen from the corpus files alone, not from the rule set it tests.
- P3: the build of the message's application says of it what the whole
  build does, word for word.
- P4: an answer judged without its request has no finding without a
  witness in its judgement with the request.
- P5: every Lua says the same of everything.

The sample: S6a, Ro, Rf, Gx and Sh, and three applications more drawn by
`SEED` (`SEANCHAI_SEED` to draw others); each mutation's place is drawn from
the seed, the vector and the property, each property from its own stream.
A grouped AVP is overrun only where every top-level AVP frames as the
vector's tree says, and a neutral extension is added to the vectors that
break no rule, whose framing it cannot repair or break further.
"""

import dataclasses
import os
import random
import re
import struct
from collections.abc import Sequence
from pathlib import Path

import conformance_cases as conformance
import pytest

from seanchai import dictionary, ruleset, vectors
from seanchai.corpus import Corpus
from seanchai.dad import ast
from seanchai.model import Model
from seanchai.wireshark import _engine

SEED = os.environ.get("SEANCHAI_SEED", "20261203")
FIXED = (16777251, 4, 3, 16777238, 16777217)
DRAWN = 3
# What a capture holding a message in part, or an AVP that cannot frame,
# says of itself: these may appear where the whole message had none.
FRAMING = {
    "header-length",
    "header-truncated",
    "avp-length",
    "avp-truncated",
    "avp-padding",
}
# A vendor no document's AVPs are of.
NEUTRAL_VENDOR = 4294967294

pytestmark = pytest.mark.skipif(
    not conformance.LUAS, reason="no Lua interpreter on PATH"
)


@dataclasses.dataclass(frozen=True)
class Probe:
    """One message the core judges: a vector as built (`kind` "original"),
    or one made from it."""

    kind: str
    vector: str
    # The vector's kind: `minimal`, `maximal` or `negative`.
    built: str
    application: int
    pin: str
    octets: bytes
    request: bytes | None
    # The probe it is compared with, by index.
    original: int | None = None


def _top(octets: bytes) -> list[tuple[int, int, int]]:
    """The top-level AVPs of a whole message: (offset, header size, padded
    length) each."""
    found, offset = [], 20
    while offset + 8 <= len(octets):
        flags = octets[offset + 4]
        length = int.from_bytes(octets[offset + 5 : offset + 8], "big")
        header = 12 if flags & 0x80 else 8
        if length < header:
            break
        found.append((offset, header, length + (-length % 4)))
        offset += length + (-length % 4)
    return found


def _relength(octets: bytes) -> bytes:
    return octets[:1] + len(octets).to_bytes(3, "big") + octets[4:]


def _neutral(rng: random.Random) -> bytes:
    code = rng.randrange(1, 2**24)
    return struct.pack(
        "!IBBHII", code, 0x80, 0, 16, NEUTRAL_VENDOR, rng.getrandbits(32)
    )


class _Unadopted:
    """The identities P2' may add, read from the corpus files: each typed
    OctetString wherever a table prints it, under one name no table prints
    for another identity, which no interpreted constraint, value table,
    element table or registry entry names; and of a document, those its file
    never names."""

    def __init__(self, books: Corpus) -> None:
        registry = (Path(ruleset.__file__).parent / "sources.toml").read_text()
        types: dict[tuple[int, int], set[object]] = {}
        names: dict[tuple[int, int], set[str]] = {}
        # A table printing another document's AVP may print it under its
        # own vendor (TS 32.299's Acct-Session-Id, RFC 6733's): a name two
        # identities bear is none's to add.
        identities: dict[str, set[tuple[int, int]]] = {}
        named = []
        self._texts: dict[str, str] = {}
        for entry in books:
            text = entry.path.read_text("utf-8")
            self._texts[entry.reference] = self._texts.get(entry.reference, "") + text
            for section in entry.spec.sections:
                if isinstance(section, ast.AvpTable):
                    for row in section.rows:
                        if row.code is None:
                            continue
                        vendor = (
                            entry.spec.vendor_id
                            if row.vendor_id is None
                            else row.vendor_id
                        )
                        types.setdefault((vendor, row.code), set()).add(row.data_type)
                        names.setdefault((vendor, row.code), set()).add(row.name)
                        identities.setdefault(row.name, set()).add((vendor, row.code))
                elif isinstance(
                    section,
                    ast.InterpretedConstraints
                    | ast.ValueTable
                    | ast.InformationElements,
                ):
                    named.append(section.model_dump_json())
        held = "".join(named)
        self.registry = registry
        self.known = sorted(
            (vendor, code, name)
            for (vendor, code), found in types.items()
            if found == {ast.DataType.OCTET_STRING} and len(names[vendor, code]) == 1
            for name in names[vendor, code]
            if len(identities[name]) == 1 and name not in held and name not in registry
        )
        self._unnamed: dict[str, list[tuple[int, int, str]]] = {}

    def of(self, document: str) -> list[tuple[int, int, str]]:
        """Those `document`'s file names nowhere, none where the registry
        names the document."""
        if f'"{document}"' in self.registry:
            return []
        if document not in self._unnamed:
            text = self._texts.get(document, "")
            self._unnamed[document] = [
                each for each in self.known if each[2] not in text
            ]
        return self._unnamed[document]


def _known(rng: random.Random, vendor: int, code: int) -> bytes:
    """An OctetString AVP of the identity, V as its vendor says, M and P
    clear, four octets of data."""
    data = rng.getrandbits(32).to_bytes(4, "big")
    if vendor:
        return struct.pack("!IBBHI", code, 0x80, 0, 16, vendor) + data
    return struct.pack("!IBBH", code, 0, 0, 12) + data


def _open_wildcard(model: Model, vector: vectors.Vector) -> bool:
    """Whether the print `vector` is held to admits any number of AVPs no
    slot lists at its top level, read from its body alone."""
    for message in model.messages(vector.document):
        if (
            message.section == vector.section
            and message.command_code == vector.command_code
        ):
            return any(
                member.rule.name == "AVP" and member.rule.max_occurs is None
                for member in message.avps
            )
    return False


def _rng(vector: vectors.Vector, prop: str) -> random.Random:
    """A draw of its own per vector and property: one property's draws do
    not move another's."""
    return random.Random(f"{SEED}:{vector.id}:{prop}")


def _probes(
    model: Model,
    application: int,
    built: Sequence[vectors.Vector],
    unadopted: _Unadopted,
):
    for vector in built:
        octets = bytes.fromhex(vector.octets)
        request = bytes.fromhex(vector.request.octets) if vector.request else None

        original = Probe(
            "original",
            vector.id,
            vector.kind,
            application,
            vector.document,
            octets,
            request,
        )
        yield original, None
        top = _top(octets)
        if len(top) > 1:
            offset = _rng(vector, "cut-boundary").choice(top[1:])[0]
            yield (
                dataclasses.replace(
                    original, kind="cut-boundary", octets=octets[:offset]
                ),
                0,
            )
        if len(octets) > 21:
            cut = _rng(vector, "cut-octet").randrange(21, len(octets))
            yield (
                dataclasses.replace(original, kind="cut-octet", octets=octets[:cut]),
                0,
            )
        grouped = (
            [
                (avp, node)
                for avp, node in zip(top, vector.tree, strict=True)
                if node.children and avp[0] + avp[1] + 8 <= len(octets)
            ]
            if len(top) == len(vector.tree)
            else []
        )
        if grouped:
            (offset, header, _), _ = _rng(vector, "overrun").choice(grouped)
            inner = offset + header
            length = int.from_bytes(octets[offset + 5 : offset + 8], "big")
            # Past the group's own end: no reading frames the group.
            overrun = (length - header + 8).to_bytes(3, "big")
            mutated = octets[: inner + 5] + overrun + octets[inner + 8 :]
            yield dataclasses.replace(original, kind="overrun", octets=mutated), 0
        if vector.kind != "negative" and _open_wildcard(model, vector):
            extended = _relength(octets + _neutral(_rng(vector, "extension")))
            yield dataclasses.replace(original, kind="extension", octets=extended), 0
            if unadopted.of(vector.document):
                rng = _rng(vector, "known-extension")
                vendor, code, _ = rng.choice(unadopted.of(vector.document))
                extended = _relength(octets + _known(rng, vendor, code))
                yield (
                    dataclasses.replace(
                        original, kind="known-extension", octets=extended
                    ),
                    0,
                )
        if request is not None:
            yield dataclasses.replace(original, kind="unpaired", request=None), 0


@dataclasses.dataclass
class _Sampled:
    probes: list[Probe]
    # The rules, the whole build's and each application's.
    whole: Path
    own: dict[int, Path]
    work: Path
    # What each Lua wrote of the probes, by Lua and build ("whole" or an
    # application id).
    out: dict[tuple[str, str | int], list[str]] = dataclasses.field(
        default_factory=dict
    )


@pytest.fixture(scope="module")
def sampled(tmp_path_factory) -> _Sampled:
    books = Corpus.installed()
    engine = _engine.Engine(books)
    model, whole = engine.resolved, engine.built
    ids = sorted(
        {
            each.application_id
            for each in whole.applications
            if each.application_id is not None
        }
        - set(FIXED)
    )
    chosen = FIXED + tuple(
        sorted(random.Random(f"{SEED}:applications").sample(ids, DRAWN))
    )
    work = tmp_path_factory.mktemp("metamorphic")
    rules = work / "rules-whole.lua"
    rules.write_text(engine.text(), "utf-8")
    pages = vectors.pages_of(books)
    unadopted = _Unadopted(books)
    probes: list[Probe] = []
    own: dict[int, Path] = {}
    for application in chosen:
        part = dictionary.build(
            model, application_ids=(application,), corpus_version=books.version
        )
        built = vectors.build(part, pages, engine.ruleset).vectors
        start = len(probes)
        for probe, original in _probes(model, application, built, unadopted):
            if original is None:
                start = len(probes)
                probes.append(probe)
            else:
                probes.append(dataclasses.replace(probe, original=start))
        own[application] = work / f"rules-{application}.lua"
        own[application].write_text(engine.text((application,)), "utf-8")
    return _Sampled(probes, rules, own, work)


def _judged(sampled: _Sampled, lua: str, build: str | int = "whole") -> list[str]:
    if (lua, build) not in sampled.out:
        probes = (
            sampled.probes
            if build == "whole"
            else [p for p in sampled.probes if p.application == build]
        )
        rules = sampled.whole if build == "whole" else sampled.own[int(build)]
        sampled.out[lua, build] = conformance.judge_lines(
            lua,
            rules,
            sampled.work,
            [(p.pin, p.octets, p.request) for p in probes],
        )
    return sampled.out[lua, build]


def _pairs(sampled: _Sampled, lua: str, kinds: set[str]):
    """Each probe of `kinds` judged beside its original, where both are held
    to the same print and form."""
    lines = _judged(sampled, lua)
    for probe, line in zip(sampled.probes, lines, strict=True):
        if probe.kind not in kinds or probe.original is None:
            continue
        mutant = conformance.Judged.parse(line)
        whole = conformance.Judged.parse(lines[probe.original])
        if (mutant.document, mutant.section, mutant.form) != (
            whole.document,
            whole.section,
            whole.form,
        ):
            continue
        yield probe, whole, mutant


def _place(path: str) -> str:
    """A finding's path without instance numbers: `Active-APN[1]` is
    `Active-APN` once a cut leaves one Active-APN."""
    return re.sub(r"\[\d+\]", "", path)


def _keys(judged: conformance.Judged) -> set[tuple[str, str]]:
    return {(each.rule, _place(each.path)) for each in judged.findings}


@pytest.mark.parametrize("lua", conformance.LUAS)
def test_p1_less_of_a_message_adds_no_finding_but_of_framing(sampled, lua):
    wrong, compared = [], 0
    for probe, whole, mutant in _pairs(
        sampled, lua, {"cut-boundary", "cut-octet", "overrun"}
    ):
        compared += 1
        added = {
            (each.rule, _place(each.path))
            for each in mutant.findings
            if each.rule not in FRAMING
        } - _keys(whole)
        if added:
            wrong.append((probe.vector, probe.kind, sorted(added)))
    assert compared > 1000
    assert wrong == []


@pytest.mark.parametrize("lua", conformance.LUAS)
def test_p2_a_neutral_extension_adds_nothing_but_its_note(sampled, lua):
    wrong, compared = [], 0
    for probe, whole, mutant in _pairs(sampled, lua, {"extension"}):
        compared += 1
        added = _keys(mutant) - _keys(whole)
        lost = _keys(whole) - _keys(mutant)
        notes = {key for key in added if key[0] == "unknown-avp"}
        if added - notes or lost or len(notes) != 1:
            wrong.append((probe.vector, sorted(added), sorted(lost)))
    assert compared > 100
    assert wrong == []


@pytest.mark.parametrize("lua", conformance.LUAS)
def test_p2_prime_a_known_avp_nothing_adopts_adds_nothing(sampled, lua):
    wrong, compared = [], 0
    for probe, whole, mutant in _pairs(sampled, lua, {"known-extension"}):
        compared += 1
        added = _keys(mutant) - _keys(whole)
        lost = _keys(whole) - _keys(mutant)
        if added or lost:
            wrong.append((probe.vector, sorted(added), sorted(lost)))
    assert compared > 50
    assert not wrong, wrong


@pytest.mark.parametrize("lua", conformance.LUAS)
def test_p3_an_applications_build_says_what_the_whole_does(sampled, lua):
    whole = _judged(sampled, lua)
    for application in sampled.own:
        mine = [
            line
            for probe, line in zip(sampled.probes, whole, strict=True)
            if probe.application == application
        ]
        assert _judged(sampled, lua, application) == mine, application


@pytest.mark.parametrize("lua", conformance.LUAS)
def test_p4_an_answer_without_its_request_adds_no_finding(sampled, lua):
    wrong, compared = [], 0
    for probe, paired, alone in _pairs(sampled, lua, {"unpaired"}):
        compared += 1
        if added := _keys(alone) - _keys(paired):
            wrong.append((probe.vector, sorted(added)))
    assert compared > 50
    assert wrong == []


@pytest.mark.skipif(len(conformance.LUAS) < 2, reason="one Lua on PATH")
def test_p5_every_lua_says_the_same(sampled):
    for build in ["whole", *sampled.own]:
        outputs = [_judged(sampled, lua, build) for lua in conformance.LUAS]
        assert all(each == outputs[0] for each in outputs), build
