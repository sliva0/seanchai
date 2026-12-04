"""The conformance cases of tests/conformance/, each held under every Lua on
PATH, with the whole build and with the build of the case's application, to
both engines: the Wireshark plugin's core, and the rule set's engine on its
private path (`seanchai.wireshark._engine`, APPLICABILITY-2 step 4). What
each reports of a message must be what the case's author read in the
specifications. Cases the core gets wrong today are strict expected failures
under the core alone, each saying why; the engine must get every one
right."""

import dataclasses
from pathlib import Path

import conformance_cases as conformance
import pytest

ALL = conformance.cases()
BUILDS = ("whole", "application")
ENGINES = conformance.ENGINES

pytestmark = pytest.mark.skipif(
    not conformance.LUAS, reason="no Lua interpreter on PATH"
)


def _rules(work: Path, case: conformance.Case, build: str, engine: str) -> Path:
    application = case.application if build == "application" else None
    if case.installed:
        return conformance.installed_rules(work, application, engine)
    return conformance.documents_rules(work, case, application, engine)


@pytest.fixture(scope="module")
def judged(tmp_path_factory):
    """What each Lua reported of every case, by (case, Lua, build, engine),
    and the names the whole builds give the identities the cases name."""
    work = tmp_path_factory.mktemp("conformance")
    groups: dict[tuple[Path, str, str], list[conformance.Case]] = {}
    for engine in ENGINES:
        for build in BUILDS:
            for case in ALL:
                rules = _rules(work, case, build, engine)
                groups.setdefault((rules, build, engine), []).append(case)
    found: dict[tuple[str, str, str, str], conformance.Judged] = {}
    names: dict[str, dict[str, str]] = {}
    for (rules, build, engine), cases in groups.items():
        for lua in conformance.LUAS:
            each, named = conformance.run(lua, rules, work, cases, engine)
            for case, judgement in zip(cases, each, strict=True):
                found[case.id, lua, build, engine] = judgement
            if build == "whole" and engine == conformance.CORE_ENGINE:
                for case in cases:
                    names[case.id] = named
    return found, names


def _params():
    for case in ALL:
        for engine in ENGINES:
            for lua in conformance.LUAS:
                for build in BUILDS:
                    marks = (
                        [pytest.mark.xfail(strict=True, reason=case.xfail)]
                        if case.xfail and engine == conformance.CORE_ENGINE
                        else []
                    )
                    yield pytest.param(
                        case,
                        lua,
                        build,
                        engine,
                        id=f"{case.id}-{engine}-{lua}-{build}",
                        marks=marks,
                    )


@pytest.mark.parametrize(("case", "lua", "build", "engine"), list(_params()))
def test_the_core_reports_what_the_specification_says(judged, case, lua, build, engine):
    found, _ = judged
    judgement = found[case.id, lua, build, engine]
    assert conformance.mismatches(case, judgement, engine) == [], judgement


@pytest.mark.parametrize("engine", ENGINES)
def test_every_lua_and_build_reports_a_case_alike(judged, engine):
    found, _ = judged
    for case in ALL:
        reported = {
            found[case.id, lua, build, engine]
            for lua in conformance.LUAS
            for build in BUILDS
        }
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
    # The engine's other reasons hold the engine alone, the core counting none.
    truncated = _judged(unchecked=(("truncated", 2),))
    assert conformance.mismatches(case, truncated, conformance.RULESET_ENGINE)
    assert conformance.mismatches(case, truncated) == []


def test_a_note_listed_twice_must_be_reported_twice(tmp_path):
    text = _MINIMAL + (
        'notes = [{ severity = "note", rule = "unknown-avp", path = "X" },'
        ' { severity = "note", rule = "unknown-avp", path = "X" }]\n'
    )
    case = conformance.load(_case_file(tmp_path, text))
    once = conformance.Found("note", "unknown-avp", "X", False, "")
    assert conformance.mismatches(case, _judged(findings=(once,)))
    assert conformance.mismatches(case, _judged(findings=(once, once))) == []
