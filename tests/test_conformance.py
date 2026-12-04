"""The conformance cases of tests/conformance/, each held to the Wireshark
plugin's core under every Lua on PATH, with the whole build and with the
build of the case's application: what the core reports of each message must
be what the case's author read in the specifications. Cases the core gets
wrong today are strict expected failures, each saying why."""

from pathlib import Path

import conformance_cases as conformance
import pytest

ALL = conformance.cases()
BUILDS = ("whole", "application")

pytestmark = pytest.mark.skipif(
    not conformance.LUAS, reason="no Lua interpreter on PATH"
)


def _rules(work: Path, case: conformance.Case, build: str) -> Path:
    application = case.application if build == "application" else None
    if case.installed:
        return conformance.installed_rules(work, application)
    return conformance.documents_rules(work, case, application)


@pytest.fixture(scope="module")
def judged(tmp_path_factory):
    """What each Lua reported of every case, by (case, Lua, build), and the
    names the whole builds give the identities the cases name."""
    work = tmp_path_factory.mktemp("conformance")
    groups: dict[Path, list[conformance.Case]] = {}
    for build in BUILDS:
        for case in ALL:
            groups.setdefault(_rules(work, case, build), []).append(case)
    found: dict[tuple[str, str, str], conformance.Judged] = {}
    names: dict[str, dict[str, str]] = {}
    for rules, cases in groups.items():
        build = "whole" if rules.stem.endswith("whole") else "application"
        for lua in conformance.LUAS:
            each, named = conformance.run(lua, rules, work, cases)
            for case, judgement in zip(cases, each, strict=True):
                found[case.id, lua, build] = judgement
            if build == "whole":
                for case in cases:
                    names[case.id] = named
    return found, names


def _params():
    for case in ALL:
        for lua in conformance.LUAS:
            for build in BUILDS:
                marks = (
                    [pytest.mark.xfail(strict=True, reason=case.xfail)]
                    if case.xfail
                    else []
                )
                yield pytest.param(
                    case, lua, build, id=f"{case.id}-{lua}-{build}", marks=marks
                )


@pytest.mark.parametrize(("case", "lua", "build"), list(_params()))
def test_the_core_reports_what_the_specification_says(judged, case, lua, build):
    found, _ = judged
    judgement = found[case.id, lua, build]
    assert conformance.mismatches(case, judgement) == [], judgement


def test_every_lua_and_build_reports_a_case_alike(judged):
    found, _ = judged
    for case in ALL:
        reported = {
            found[case.id, lua, build] for lua in conformance.LUAS for build in BUILDS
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
