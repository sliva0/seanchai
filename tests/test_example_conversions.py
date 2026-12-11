"""Example conversions of corpus readings to the interpreted-constraint
language's later forms (`@header/` and `@message/`, literals, `; Command:`
with `; Within:`, `flag M`, `members total`, `if` on value rules, relations
and `count(…)`, selectors), linted against the whole corpus: each written
into the block of the interpretations file it converts, in memory, as the
conversion reads, the files then linting with no finding the unconverted
files do not give. The conversions are test fixtures, not
corpus readings: no file of `edits/interpretations/` changes."""

import dataclasses
import re
from pathlib import Path

import pytest

from seanchai.corpus import Corpus
from seanchai.dad import interpretations
from seanchai.linter import lint_interpretations

INTERPRETATIONS = Path(__file__).parent.parent / "edits" / "interpretations"

# RFC 6733's Application-ID rule, a header carrying the relay application id
# exempt.
_APPLICATION_ID = (
    "equals @header/Application-ID if not @header/Command-Code in 257, 258, 274,"
    " 275 and not @header/Application-ID = 4294967295 or @header/Command-Code in"
    " 258, 274, 275 and not @header/Application-ID in 0, 4294967295"
)
_FEATURE = "Supported-Features[Vendor-Id = 10415 and Feature-List-ID = 1]/Feature-List"


@dataclasses.dataclass(frozen=True)
class _Fixture:
    """A conversion of block `id` of `document`'s file: its `reading`'s rules
    replaced (`replace`) or added to (`add`), or a block `new` beside it,
    quoting that reading, on `avp` where given. `scope` sets directives
    (`; Command: X`), `drop` removes those named (`; Command:`)."""

    document: str
    id: str
    rules: tuple[str, ...]
    mode: str = "replace"
    reading: int = 1
    scope: tuple[str, ...] = ()
    drop: tuple[str, ...] = ()
    avp: str | None = None


_MAA = "; Command: Multimedia-Auth-Answer"
_FIXTURES = [
    # 13.1, `@header/`.
    _Fixture(
        "RFC6733",
        "redirect-host-redirect-indication",
        ("present-if @header/E and Result-Code = DIAMETER_REDIRECT_INDICATION",),
    ),
    _Fixture(
        "RFC6733",
        "redirect-max-cache-time-redirect-indication",
        (
            "present-if @header/E and Result-Code = DIAMETER_REDIRECT_INDICATION and"
            " Redirect-Host-Usage and not Redirect-Host-Usage = DONT_CACHE",
        ),
    ),
    *(
        _Fixture(
            document,
            "acr-accounting-input-octets-interim-or-stop",
            rules,
            mode="new",
            scope=(f"; Messages: {messages}",),
            drop=("; Command:",),
        )
        for document in ("RFC4005", "RFC7155")
        for messages, rules in (
            ("requests", ("absent-if not @header/Command-Code = 271",)),
            ("answers", ("absent",)),
        )
    ),
    _Fixture(
        "RFC8581",
        "oc-supported-features-source-id-request",
        ("present-if OC-Feature-Vector bit OC_PEER_REPORT and @header/R",),
    ),
    # 13.2, literals.
    _Fixture(
        "RFC4005",
        "aaa-framed-ip-netmask-after-all-ones",
        ('present-if request/Framed-IP-Netmask = hex "ffffffff"',),
    ),
    _Fixture("TS29.214", "flus-identifier-prefix", ('values starts text "flus"',)),
    _Fixture(
        "TS29.272",
        "apn-configuration-specific-apn-info",
        ('requires Service-Selection = text "*"',),
    ),
    _Fixture(
        "TS29.273",
        "swx-sip-auth-data-item-sip-authentication-scheme",
        ('values text "EAP-AKA", text "EAP-AKA\'"',),
    ),
    _Fixture("TS29.214", "service-urn-prefix", ('exclude starts text "urn:service:"',)),
    _Fixture(
        "TS29.273",
        "swx-mar-anid",
        ('present-if SIP-Auth-Data-Item/SIP-Authentication-Scheme = text "EAP-AKA\'"',),
    ),
    # 13.3, a command's path.
    _Fixture(
        "TS29.228",
        "mar-sip-authentication-context",
        ('absent-if SIP-Authentication-Scheme = text "Digest-AKAv1-MD5"',),
        scope=("; Command: Multimedia-Auth-Request", "; Within: SIP-Auth-Data-Item"),
    ),
    _Fixture(
        "TS29.228",
        "maa-sip-digest-authenticate",
        ('requires SIP-Authentication-Scheme = text "SIP Digest"',),
        scope=(_MAA, "; Within: SIP-Auth-Data-Item"),
    ),
    _Fixture(
        "TS29.228",
        "maa-line-identifier",
        ('requires SIP-Authentication-Scheme = text "NASS-Bundled"',),
        scope=(_MAA, "; Within: SIP-Auth-Data-Item"),
    ),
    _Fixture(
        "TS29.228",
        "maa-digest-qop",
        ('values text "auth"',),
        scope=(_MAA, "; Within: SIP-Auth-Data-Item/SIP-Digest-Authenticate"),
    ),
    _Fixture(
        "TS29.273",
        "s6b-dea-qos-resources",
        ("range 0",),
        mode="new",
        reading=2,
        avp="QoS-Profile-Id",
        scope=("; Within: QoS-Resources/Filter-Rule/QoS-Profile-Template",),
    ),
    # 13.4, `flag M`.
    _Fixture("TS29.229", "uaa-supported-features", ("flag M clear",), "add", 2),
    _Fixture("TS29.229", "maa-supported-features", ("flag M clear",), "add", 2),
    _Fixture(
        "TS29.212",
        "cca-initial-supported-features",
        (
            "flag M clear if CC-Request-Type = INITIAL_REQUEST and"
            " request/Supported-Features and Result-Code = DIAMETER_SUCCESS",
        ),
        "add",
    ),
    _Fixture(
        "TS29.214",
        "aaa-initial-supported-features",
        (
            "flag M clear if request/Rx-Request-Type = INITIAL_REQUEST and"
            " request/Supported-Features and Result-Code = DIAMETER_SUCCESS or"
            " request/Rx-Request-Type = PCSCF_RESTORATION and"
            " request/Supported-Features and Result-Code = DIAMETER_SUCCESS",
        ),
        "add",
        2,
    ),
    _Fixture("TS29.154", "bta-load-m-bit", ("flag M clear deep",)),
    # 13.5, `members total`.
    _Fixture(
        "RFC8506",
        "user-equipment-info-extension-imeisv-alone",
        ("members total 1",),
        mode="new",
        avp="User-Equipment-Info-Extension",
        drop=("; Within:",),
    ),
    _Fixture(
        "RFC8506",
        "subscription-id-extension-one-identifier",
        ("members total 1",),
        "add",
        3,
    ),
    _Fixture(
        "RFC8506", "subscription-id-extension-one-identifier", ("members total 1..*",)
    ),
    _Fixture(
        "RFC8506", "redirect-server-extension-exactly-one", ("members total 1",), "add"
    ),
    _Fixture(
        "RFC5777",
        "filter-rule-shape-and-mark-qos-parameters",
        ("members total 1..* if Treatment-Action = 1",),
        "add",
    ),
    _Fixture(
        "RFC5777",
        "filter-rule-shape-and-mark-qos-parameters",
        ("members total 1..* if Treatment-Action = 2",),
        "add",
        2,
    ),
    _Fixture(
        "TS29.273",
        "swx-ppr-non-3gpp-user-data",
        ('members total 0 if PPR-Flags bit "P-CSCF Restoration Request"',),
        "add",
    ),
    # 13.6, `if` on value rules.
    _Fixture(
        "RFC5777",
        "ip-address-mask-width",
        ('range 0..32 if IP-Address in starts hex "0001"',),
        "add",
    ),
    _Fixture(
        "RFC7683", "oc-feature-vector-reacting-node", ("bits set 0 if @header/R",)
    ),
    _Fixture("RFC6733", "auth-application-id-the-headers", (_APPLICATION_ID,)),
    _Fixture("RFC6733", "acct-application-id-the-headers", (_APPLICATION_ID,)),
    *(
        _Fixture(
            "RFC6733",
            "vendor-specific-application-id-one-application",
            (_APPLICATION_ID,),
            mode="new",
            reading=2,
            avp=avp,
            scope=("; Within: Vendor-Specific-Application-Id",),
            # The header's application is no format fact of the AVP: the
            # quoted block's `; Holds: format` is not the new block's.
            drop=("; Holds:",),
        )
        for avp in ("Auth-Application-Id", "Acct-Application-Id")
    ),
    # 13.7, relations and counts.
    _Fixture(
        "TS29.229", "maa-sip-number-auth-items", ("equals count(SIP-Auth-Data-Item)",)
    ),
    _Fixture(
        "TS29.128",
        "tda-requested-retransmission-time",
        ("at-most request/Maximum-Retransmission-Time",),
    ),
    _Fixture(
        "TS29.154", "bta-pcrf-address", ("present-if count(Transfer-Policy) in 2..*",)
    ),
    _Fixture(
        "RFC6733",
        "request-authorization-lifetime-not-above-the-timeout",
        (
            "at-most Session-Timeout if not Authorization-Lifetime in 0,"
            " 4294967295 and not Session-Timeout in 0, 4294967295",
        ),
    ),
    _Fixture(
        "RFC4004",
        "mip-msa-lifetime-authorization-lifetime",
        (
            "at-least @message/Authorization-Lifetime if not MIP-MSA-Lifetime = 0"
            " and not @message/Authorization-Lifetime = 4294967295",
        ),
    ),
    _Fixture(
        "RFC8583",
        "load-endpoint-members",
        ("equals @message/Origin-Host if Load-Type = HOST",),
        mode="new",
        reading=2,
        avp="SourceID",
        scope=("; Within: Load",),
        # The new block reads the message's Origin-Host, no format fact of
        # the AVP: the quoted block's `; Holds: format` is not its own.
        drop=("; Holds:",),
    ),
    # 13.8, selectors.
    _Fixture(
        "TS29.229",
        "sar-restoration-info-feature",
        (f"requires {_FEATURE} bit IMSRestorationInd",),
    ),
    _Fixture(
        "TS29.229",
        "sar-p-cscf-restoration-feature",
        (
            'excludes SAR-Flags bit "P-CSCF Restoration Indication" and not'
            f" {_FEATURE} bit P-CSCF-Restoration-mechanism",
        ),
    ),
    *(
        _Fixture(
            document,
            "flow-grouping-empty-alone",
            ("occurs 0..1 if Flow-Grouping[not Flows]",),
            mode="new",
            scope=(f"; Command: {command}",),
        )
        for document in ("ETSI-TS183.017", "TS29.209")
        for command in ("AA-Request", "RA-Answer")
    ),
    _Fixture(
        "TS29.336",
        "nidd-authorization-update-all-apns",
        ("occurs 1 if APN-Validity-Time[not Service-Selection]",),
    ),
]

# The directives of a block in the order they are written.
_ORDER = (
    "; Id:",
    "; AVP:",
    "; Command:",
    "; Application-ID:",
    "; Command-Section:",
    "; Request-Section:",
    "; Within:",
    "; Messages:",
    "; Holds:",
    "; Section:",
    "; Table:",
    "; Page:",
    "; Versions:",
)


def _readings(body: list[str]) -> list[tuple[list[str], list[str]]]:
    """A block's readings after its directives: each its quote lines and
    its rule lines."""
    found: list[tuple[list[str], list[str]]] = []
    for line in body:
        if line.startswith(">"):
            if not found or found[-1][1]:
                found.append(([], []))
            found[-1][0].append(line)
        elif line.strip():
            found[-1][1].append(line)
    return found


def _directive(line: str) -> str:
    return line.split(":", 1)[0] + ":"


def _converted(fixture: _Fixture, block: list[str], count: int) -> list[str]:
    """The block's lines once the fixture converts it: the block itself, or
    with `new` a block beside it."""
    # Its directives, and its quotes and rules; `;;` notes left out.
    head = [line for line in block if line.startswith("; ")]
    body = [line for line in block if not line.startswith(";")]
    readings = _readings(body)
    directives = {_directive(line): line for line in head[1:]}
    for name in fixture.drop:
        directives.pop(name, None)
    for line in fixture.scope:
        directives[_directive(line)] = line
    if fixture.avp is not None:
        directives["; AVP:"] = f"; AVP: {fixture.avp}"
    rules = [f"    {rule}" for rule in fixture.rules]
    if fixture.mode == "new":
        directives["; Id:"] = f"; Id: {fixture.id}-fixture-{count}"
        quotes, _ = readings[fixture.reading - 1]
        readings = [(quotes, rules)]
    else:
        quotes, held = readings[fixture.reading - 1]
        kept = [] if fixture.mode == "replace" else held
        kept = [line for line in kept if line.strip() not in ("text-only", "partial")]
        readings[fixture.reading - 1] = (quotes, [*kept, *rules])
    ordered = sorted(
        directives.values(), key=lambda line: _ORDER.index(_directive(line))
    )
    return [
        head[0],
        *ordered,
        *(line for quotes, held in readings for line in (*quotes, *held)),
    ]


def _converted_file(path: Path, fixtures: list[_Fixture]) -> str:
    """`path`'s text with `fixtures` converting its blocks, a new block
    following the one it quotes."""
    lines = path.read_text("utf-8").split("\n")
    for count, fixture in enumerate(fixtures):
        start = lines.index(f"; Id: {fixture.id}") - 1
        end = lines.index("", start)
        block = lines[start:end]
        converted = _converted(fixture, block, count)
        if fixture.mode == "new":
            lines[end:end] = ["", "", *converted]
        else:
            lines[start:end] = converted
    return "\n".join(lines)


def _findings(path: Path, text: str, books: Corpus) -> set[tuple[str, str, str]]:
    """The findings linting an interpretations file's text gives, each its
    copy, rule and message, the line the message opens with left out."""
    tree, declared = interpretations.parse(text, path)
    return {
        (entry.path.name, finding.rule, re.sub(r"^line \d+: ", "", finding.message))
        for entry, findings in lint_interpretations(tree.interprets, declared, books)
        for finding in findings
    }


@pytest.mark.sources
@pytest.mark.parametrize(
    "document", sorted({fixture.document for fixture in _FIXTURES})
)
def test_the_example_conversions_lint_clean_against_the_corpus(document):
    books = Corpus.installed()
    path = INTERPRETATIONS / f"{document}.dadx"
    fixtures = [fixture for fixture in _FIXTURES if fixture.document == document]
    before = _findings(path, path.read_text("utf-8"), books)
    after = _findings(path, _converted_file(path, fixtures), books)
    assert sorted(after - before) == []
