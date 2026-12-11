"""The conformance cases of tests/conformance/, each held under every Lua on
PATH to the Wireshark plugin's core. What it reports of a message must be
what the case's author read in the specifications; every case must pass."""

import dataclasses
from pathlib import Path

import conformance_cases as conformance
import pytest

ALL = conformance.cases()

pytestmark = pytest.mark.skipif(
    not conformance.LUAS, reason="no Lua interpreter on PATH"
)


def _rules(work: Path, case: conformance.Case) -> Path:
    if case.installed:
        return conformance.installed_rules(work)
    return conformance.documents_rules(work, case)


@pytest.fixture(scope="module")
def judged(tmp_path_factory):
    """What each Lua reported of every case, by (case, Lua), and the names
    the builds give the identities the cases name."""
    work = tmp_path_factory.mktemp("conformance")
    groups: dict[Path, list[conformance.Case]] = {}
    for case in ALL:
        groups.setdefault(_rules(work, case), []).append(case)
    found: dict[tuple[str, str], conformance.Judged] = {}
    names: dict[str, dict[str, str]] = {}
    for rules, cases in groups.items():
        for lua in conformance.LUAS:
            each, named = conformance.run(lua, rules, work, cases)
            for case, judgement in zip(cases, each, strict=True):
                found[case.id, lua] = judgement
                names[case.id] = named
    return found, names


@pytest.mark.parametrize(
    ("case", "lua"),
    [
        pytest.param(case, lua, id=f"{case.id}-{lua}")
        for case in ALL
        for lua in conformance.LUAS
    ],
)
def test_the_core_reports_what_the_specification_says(judged, case, lua):
    found, _ = judged
    judgement = found[case.id, lua]
    assert conformance.mismatches(case, judgement) == [], judgement


def test_every_lua_reports_a_case_alike(judged):
    found, _ = judged
    for case in ALL:
        reported = {found[case.id, lua] for lua in conformance.LUAS}
        assert len(reported) == 1, (case.id, reported)


def test_each_name_a_case_gives_is_its_identitys(judged):
    """A case's names are for its reader; the codes are what is sent. Each
    name is the one the case's corpus gives that vendor and code."""
    _, names = judged
    wrong = [
        (case.id, identity, name, names[case.id].get(identity))
        for case in ALL
        for identity, name in case.names
        if names[case.id].get(identity) != name
    ]
    assert wrong == []


def test_the_cases_cover_the_named_findings():
    """The review findings this suite was started from each have a case."""
    ids = {case.id for case in ALL}
    families = {case.family for case in ALL}
    assert {
        "flags",
        "applicability",
        "unknown",
        "request",
        "format",
        "forms",
    } <= families
    assert len(ids) == len(ALL) >= 20
    assert {
        "b1-filter-id-wildcard-in-ro-ccr-m-clear",
        "b2-flows-wildcard-in-ro-ccr-p-set",
        "b3-foreign-procedure-on-wildcard-child",
        "b3-own-procedure-in-own-request",
        "c-contested-holder-read-as-scalar",
        "s1-subscription-id-extension-two-identifiers",
        "s2-guarded-flag-finding-names-its-request",
        "charging-id-listed-in-ro-ccr-m-set",
        "review-a-b1-sgsn-mcc-mnc-listed-in-gx-ccr-m-set",
        "review-a-b1-sgsn-mcc-mnc-listed-in-gx-ccr-m-clear",
        "review-a-b1-sgsn-mcc-mnc-listed-in-rx-aaa-m-set",
        "review-a-b2-framed-ipv6-prefix-in-etsi-udr-m-clear",
        "review-a-b2-af-application-identifier-in-etsi-udr-m-clear",
        "review-a-b3-cc-time-wildcard-in-rfc8506-ccr-m-clear",
        "review-a-b3-cc-time-listed-in-rfc8506-ccr-m-clear",
    } <= ids


# --- REVIEW-B B4: the harness hides nothing


def _case_file(tmp_path, text):
    path = tmp_path / "flags" / "x.toml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, "utf-8")
    return path


_MINIMAL = """\
[case]
id = "x"
quote = ["RFC6733 4.1 quoted"]

[message]
header = { code = 257, application = 0, flags = "R" }
avps = [{ name = "Origin-Host", code = 264, utf8 = "a" }]

[expect]
print = { document = "RFC6733" }
findings = []
"""


def test_a_case_file_key_the_harness_does_not_read_is_refused(tmp_path):
    conformance.load(_case_file(tmp_path, _MINIMAL))
    for text in (
        _MINIMAL.replace("[expect]\n", "[expect]\nrequest_link = true\n"),
        _MINIMAL.replace('id = "x"\n', 'id = "x"\nxfial = "typo"\n'),
        _MINIMAL.replace('utf8 = "a" }', 'utf8 = "a", vendr = 10415 }'),
    ):
        with pytest.raises(conformance.CaseError):
            conformance.load(_case_file(tmp_path, text))


def test_a_vendor_avp_with_no_v_flag_is_refused():
    """With no V the Vendor-ID is not written: the AVP sent would be vendor
    0's under another's name."""
    assert conformance.encode_avp({"code": 1, "vendor": 10415, "u32": 1})
    with pytest.raises(conformance.CaseError):
        conformance.encode_avp({"code": 1, "vendor": 10415, "flags": "M", "u32": 1})


def test_an_unpinned_case_passes_no_pin(tmp_path):
    case = conformance.load(_case_file(tmp_path, _MINIMAL))
    assert case.pin is None
    assert 'pin ~= "-" and pin or nil' in conformance._RUNNER


_CLEAN = conformance.Judged("RFC6733", "-", "command", False, 0, 0, (), ())


def _judged(**changed):
    return dataclasses.replace(_CLEAN, **changed)


def test_rules_left_unchecked_fail_a_case_that_does_not_say_so(tmp_path):
    case = conformance.load(_case_file(tmp_path, _MINIMAL))
    assert conformance.mismatches(case, _judged()) == []
    assert conformance.mismatches(case, _judged(request_unchecked=1))
    assert conformance.mismatches(case, _judged(untyped_unchecked=2))
    assert conformance.mismatches(case, _judged(unchecked=(("untyped", 1),)))
    assert conformance.mismatches(case, _judged(unchecked=(("truncated", 2),)))
    assert conformance.mismatches(case, _judged(unchecked=(("flag-scope", 1),)))


def test_a_note_listed_twice_must_be_reported_twice(tmp_path):
    text = _MINIMAL + (
        'notes = [{ severity = "note", rule = "unknown-avp", path = "X" },'
        ' { severity = "note", rule = "unknown-avp", path = "X" }]\n'
    )
    case = conformance.load(_case_file(tmp_path, text))
    once = conformance.Found("note", "unknown-avp", "X", False, "")
    assert conformance.mismatches(case, _judged(findings=(once,)))
    assert conformance.mismatches(case, _judged(findings=(once, once))) == []


def _avps_named(avps, name):
    for each in avps:
        if each.get("name", "").replace("\n", "") == name:
            yield each
        yield from _avps_named(each.get("avps", ()), name)


def _sent(path: Path, name: str) -> list[bytes]:
    import tomllib

    data = tomllib.loads(path.read_text("utf-8"))
    found = []
    for part in ("message", "request"):
        for each in _avps_named(data.get(part, {}).get("avps", ()), name):
            if "hex" in each:
                found.append(bytes.fromhex(each["hex"]))
    return found


def _repository_updates(path: Path) -> list[bytes]:
    """The User-Data of each PUR (Profile-Update-Request, command 307 with
    the R bit) the case sends naming RepositoryData (Data-Reference 0)."""
    import tomllib

    data = tomllib.loads(path.read_text("utf-8"))
    found = []
    for part in ("message", "request"):
        sent = data.get(part, {})
        header = sent.get("header", {})
        if header.get("code") != 307 or "R" not in header.get("flags", ""):
            continue
        avps = sent.get("avps", ())
        if any(each.get("u32") == 0 for each in _avps_named(avps, "Data-Reference")):
            found.extend(
                each["utf8"].encode()
                for each in _avps_named(avps, "User-Data")
                if "utf8" in each
            )
    return found


@pytest.mark.parametrize("case", ALL, ids=[case.id for case in ALL])
def test_a_pur_updating_repository_data_sends_it(case):
    """REVIEW-K S2: a PUR naming RepositoryData sends the repository data
    it updates, the step 6 of TS 29.328 6.1.2.1 a case's PUA answers reads:
    "When data in the repository is updated ... Service-Indication and
    Sequence-Number are also sent as part of the information element
    Data", the User-Data's Sh-Data holding a RepositoryData with a
    ServiceIndication and a SequenceNumber (clause 7.6, annex D)."""
    import xml.etree.ElementTree as ElementTree

    for text in _repository_updates(case.path):
        root = ElementTree.fromstring(text)
        assert root.tag == "Sh-Data", case.id
        found = root.findall("RepositoryData")
        assert found, case.id
        for each in found:
            assert each.findtext("ServiceIndication"), case.id
            assert (each.findtext("SequenceNumber") or "").isdigit(), case.id


# TS 29.061 16.4.7.2: a P-GW's Geographic Location Types; 3-127 and 140-255
# are spare.
_LOCATION_TYPES = {0, 1, 2, *range(128, 140)}


# The cases about an EAP-Payload that is no EAP packet (REVIEW-L B1,
# REVIEW-M B2) or one padded past its Length (REVIEW-M B2's control).
_NO_EAP_PACKET = {
    "review-l-b1-dea-after-a-der-payload-of-a-code-alone",
    "review-l-b1-dea-multi-round-beside-a-code-alone",
    "review-l-b1-der-payload-of-a-code-alone",
    "review-m-b2-dea-multi-round-beside-a-padded-success",
    "review-m-b2-dea-multi-round-beside-a-success-of-five",
    "review-m-b2-der-request-of-no-type",
}


@pytest.mark.parametrize("case", ALL, ids=[case.id for case in ALL])
def test_a_case_sends_well_formed_eap_packets_and_location_types(case):
    """REVIEW-J: a case's message is valid but for what it is about. Its
    EAP-Payload is an EAP packet (RFC 3748 4.1, 4.2): its Length is its
    size, a Request or Response holds a Type, a Success or Failure nothing
    more, but in the cases about one that is not (`_NO_EAP_PACKET`), or
    empty, RFC 4072 section 3.1's EAP-Start; its
    3GPP-User-Location-Info starts with a Geographic Location Type TS
    29.061 16.4.7.2 defines for a P-GW."""
    for packet in _sent(case.path, "EAP-Payload"):
        if case.id in _NO_EAP_PACKET:
            break
        if not packet:
            continue
        assert len(packet) >= 4, case.id
        code, length = packet[0], int.from_bytes(packet[2:4], "big")
        assert code in (1, 2, 3, 4), case.id
        assert length == len(packet), case.id
        assert length >= 5 if code in (1, 2) else length == 4, case.id
    for value in _sent(case.path, "3GPP-User-Location-Info"):
        assert value and value[0] in _LOCATION_TYPES, (case.id, value.hex())
