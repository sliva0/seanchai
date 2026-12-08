# The engine switch: the plugin's output before and after

The plugin's core now judges a message by the compiled rule set
(`seanchai.ruleset`, written into the plugin by `seanchai.wireshark._engine`):
which rules hold in which print, the M and P bits each print asks at each
position, and, for every rule it does not check, why. Before, it judged by
the old dictionary's applicability (`dictionary.rule_applications`) and the
rules `_rules.py` wrote from it. This page compares the default plugin's
output at 3635690, the last revision with the old applicability, with this
revision's (the switch, a88d171, with RFC 4005's Framed-IPX-Network type
corrected after it, and REVIEW-E's fixes), over the corpus's vectors, and
classes every difference by which side the specification's text bears out.

## Method

- **Sides.** Old: 3635690's `core.lua` with its whole build's rules chunk.
  New: this revision's `core.lua` with `Engine(books).text()`.
- **Vectors.** Two sets, each built one application at a time as
  `tests/test_vectors.py` builds them, each vector a line of pin (the
  document), octets and request:
  - *HEAD*: 3635690's 11,980 vectors (728 maximal, 499 minimal, 10,753
    negative), built from the old dictionary's flags and applicability;
  - *regenerated*: this revision's 12,245 vectors (730 maximal, 499
    minimal, 11,016 negative), built on the rule set.
- **Runs.** Each side judges each vector under Lua 5.4 and Lua 5.1; the two
  Luas' outputs are byte for byte the same on every set and side. A line is
  the print, the form, the unchecked counts, then every finding as severity,
  rule, path, message and citation.
- **Classes.** Per vector, the findings one side reports and the other does
  not, as (severity, rule, path, message), grouped by side, severity, rule
  and the vector's kind (valid; negative, the finding its expected rule;
  negative, another rule), each split by citation.
- **The pin.** The old core pins a print by document alone, so both sides
  are run so. A regenerated negative built for one of two prints of one
  document, application id and command code (TS 29.273's STa and SWa) may
  then be read as the other; `tests/test_vectors.py` pins the clause too and
  reads every regenerated vector as built.

## Totals

| | HEAD vectors | regenerated vectors |
| --- | --- | --- |
| vectors | 11,980 | 12,245 |
| differ in print or findings | 2,697 (2,594 negative, 102 maximal, 1 minimal) | 2,104 (2,025 negative, 78 maximal, 1 minimal) |
| differ only in the new unchecked counts | 588 | 1,213 |
| identical | 8,695 | 8,928 |

Neither side crashes on any vector. The new side's own run over the
regenerated vectors, each pinned to its clause, makes of every vector it reads
as built what the vector expects. 412 it reads as another document's print:
those of RFC 4005, RFC 4006 and the other documents a newer one obsoletes,
which the whole corpus's plugin holds to their successor's rules;
`tests/test_vectors.py` judges these by their own document's plugin
(`--document`), which reads each as built.

The new side's unchecked counts, which the old core has no field for beyond
`request_unchecked`:

| reason | rules (HEAD) | rules (regenerated) | what |
| --- | --- | --- | --- |
| `flag-scope` | 10,057 | 12,738 | a flag cell the documents leave undecided (two documents' rows differ at one position), not checked |
| `request-unavailable` | 494 | 530 | a rule reading the request of an answer judged without it; the old core counted these in `request_unchecked` |
| `unreadable` | 255 | 271 | a rule reading a value the negative breaks |

## Classes

"Right" means what the quoted or cited text says. A count is findings,
then vectors.

### 1. The carrying document's own flag statements (new right)

| side, finding, vector kind | HEAD |
| --- | --- |
| new only, `flag-must-not`, negative (another rule) | 15,376 / 1,338 |
| new only, `flag-must-not`, valid | 382 / 40 |
| new only, `flag-must-not`, negative (its rule) | 263 / 29 |
| new only, `flag-must`, negative (another rule) | 10,899 / 1,601 |
| new only, `flag-must`, valid | 250 / 60 |
| new only, `flag-must`, negative (its rule) | 177 / 32 |

A print's M and P bits are those its own document and the documents it
defers to state for the AVP at that position, before the AVP's defining
row: TS 32.299 clause 7.2.0's M on the RADIUS VSAs it re-uses (3GPP-Charging-Id
in an Rf ACR), the "shall have the 'M' bit cleared" of TS 29.212 clauses
5.4.0, 5a.4.0 and 5b.4.0 and TS 29.214 clause 5.4.0 on the AVPs they re-use,
TS 29.273's interface tables (9.2.3.6.1, 8.2.3.0), TS 29.272 clause 7.3.1's
tables, TS 29.336 clause 6.4.1, TS 29.061 clauses 17.7a and 20.5, ETSI TS 183
017 clause 7.3 and ES 283 026 clause 6.4.3, and RFC 4006 section 8 reached
through TS 29.273's delegation. The old dictionary held the defining
document's row there. The HEAD vectors set the bits the old dictionary
asked, so the new side flags them, valid vectors included; the regenerated
vectors set the bits the rule set asks, so there the same disagreement
shows the other way:

| side, finding, vector kind | regenerated |
| --- | --- |
| old only, `flag-must`, negative (another rule) | 15,411 / 1,343 |
| old only, `flag-must`, valid | 382 / 40 |
| old only, `flag-must`, negative (its rule) | 263 / 29 |
| old only, `flag-must-not`, negative (another rule) | 9,591 / 1,323 |
| old only, `flag-must-not`, valid | 206 / 48 |
| old only, `flag-must-not`, negative (its rule) | 155 / 28 |

Each (print, AVP, bit) of these old-only findings is one of the HEAD set's
new-only findings above, but for class 2's one.

### 2. A defining row at a position `* [ AVP ]` alone admits (new right)

HEAD and regenerated: old only, `flag-must`, 1 / 1 each (in the regenerated
set, one of class 1's first row): Originating-Line-Info's M in an RFC 7155
AA-Answer, whose body lists it nowhere (RFC 7155 section 3.2) and admits it
through `* [ AVP ]`. A print's flag rows reach the AVPs it lists; the
defining document's row is the last tier for a listed AVP and never holds at
a position a wildcard alone admits. The AVP is still not to be sent there:
RFC 7155 section 5 defines 0 as "MUST NOT be present" and section 5.1's table
prints 0 in its AA-Answer column, the rule set's `absent` on it, which both
sides report; only the M bit's finding is gone.

### 3. Termination-Cause values in NASREQ (new right)

| side, finding, vector kind | HEAD | regenerated |
| --- | --- | --- |
| old only, `enum-value`, negative (another rule) | 31 / 31 | 36 / 36 |
| old only, `enum-value`, valid | 8 / 8 | 8 / 8 |

A NASREQ STR's Termination-Cause 11. RFC 4005 section 9.3.5 extends RFC
6733 section 8.15's values, and RFC 6733 section 11.3.4 leaves them to IANA,
so the enumeration is open: a value outside the lists is no finding.

### 4. NASREQ read as RFC 7155's (neither side wrong)

The print choice among TS 29.061 and RFC 7155's NASREQ commands, which share
application id and command code, follows the findings each reading makes;
with class 3's warning gone, NASREQ ACRs and ACAs pinned to no clause are
read as RFC 7155's (sections 3.9 and 3.10) where they were TS 29.061's
(16a.4.3 and 16a.4.4): 24 HEAD vectors (22 ACRs, 2 ACAs), 28 regenerated
(24, 4). The findings each side then makes
are those of its print:

| side, finding, vector kind | HEAD | regenerated |
| --- | --- | --- |
| new only, `constraint-absent` (RFC 7155 5.2.1, Error-Message), negative (its rule) | 6 / 5 | 6 / 5 |
| new only, `constraint-requires` (RFC 7155 4.6.1 to 4.6.5), negative (its rule) | 5 / 5 | 5 / 5 |
| new only, `constraint-absent` (RFC 7155 5.2.1, Route-Record), maximal | 1 / 1 | 3 / 2 |
| new only, `avp-missing` (RFC 7155 3.10, Acct-Application-Id), maximal | 1 / 1 | 3 / 2 |
| old only, `avp-occurrences` (TS 29.061 16a.4.4, Failed-AVP), maximal and negative | 2 / 2 | 4 / 3 |

Each finding is right under the print that side chose.

### 5. TS 29.273's SWa, STa and SWd prints (neither side wrong)

SWa (clause 4), STa (clause 5) and SWd (clause 6) share TS 29.273,
application id 16777250 and the DER and DEA command codes; which one a
vector pinned to the document alone is read as follows the findings each
reading makes, and class 1 moves them. Of the HEAD vectors, 138 DEAs (137
STa's, 1 SWd's) and 6 DERs (3 STa's, 3 SWd's) are now read as SWa's; of the
regenerated, 8 DERs (4 STa's, 4 SWd's) are now read as SWa's and 1 SWa's as
STa's. A rule only one of the prints holds then shows on one side:

| side, finding | HEAD | regenerated |
| --- | --- | --- |
| new only, `constraint-requires` (TS 29.273 4.1.2.1.1, Mobile-Node-Identifier) | 138 / 74 | 0 |
| new only, `constraint-range` (TS 29.273 4.1.2.1.1, AN-Trusted) | 71 / 71 | 0 |
| new only, `constraint-present-if` (TS 29.273 4.1.2.4.1, EAP-Master-Session-Key) | 2 / 1 | 0 |
| old only, rules within APN-Configuration (TS 29.272 7.3.35, 7.3.36, 7.3.41, 7.3.43, 7.3.105; RFC 5447 4.2.2; TS 29.273 5.2.3.5) | 26 / 13 | 0 |
| old only, TS 29.273 5.1.2.1.1's tables (PDN-Type, EAP-Master-Session-Key) | 11 / 6 | 6 / 3 |
| old only, TS 29.273 5.2.3.5 (Service-Selection) and 5.2.3.24 (Access-Network-Info's SSID) in a DER | 0 | 3 / 2 |

Each finding is right under the print that side chose. Pinned to its clause
(`tests/test_vectors.py`), each regenerated vector is read as built and
makes its expected finding.

### 6. The error form's rule on Gmb's STA (new right)

HEAD: new only, `constraint-present-if`, 4 / 4: a Gmb STA with neither
Result-Code nor Experimental-Result. RFC 6733 section 7.6 asks a
Result-Code where no Experimental-Result is; the old core did not hold the
error form's rules on Gmb's answers.

### 7. Framed-IPX-Network's type (new right)

| side, finding, vector kind | HEAD | regenerated |
| --- | --- | --- |
| new only, `data-length`, negative (another rule) | 109 / 100 | 0 |
| new only, `data-length`, valid | 7 / 6 | 0 |
| new only, `data-length`, negative (its rule) | 4 / 3 | 0 |

RFC 4005 clause 6.12.1 says the Framed-IPX-Network AVP "is of type
Unsigned32", as RFC 7155 does; RFC 4005's AVP table types it UTF8String,
which `edits/corrections/RFC4005.py` corrects
(`framed-ipx-network-table-type`). The HEAD vectors were built to the
table's type, and 121 hold an eight-octet Framed-IPX-Network. The old core
read it as Unsigned32 in one, a NASREQ AAR, and as RFC 4005's UTF8String in
the other 120, RFC 4072's DER and DEA and TS 29.234's AAA and DEA; the new
side reads it as Unsigned32 in all 121. The regenerated vectors hold it as
four octets, and neither side reports it. At the switch, before the
correction, the new side read the table's UTF8String in all 121, so that the
AAR's finding was the old side's alone, and right.

### 8. A carried rule inside an AVP `* [ AVP ]` alone admits (new right)

Regenerated only: old only, `constraint-length` notes, 7 / 7 (RFC 4004
section 8.2's MIP-Session-Key of at least 16 octets inside MIP-FA-to-HA-MSA
and MIP-HA-to-FA-MSA in RFC 4004's AMR, AMA, HAR and HAA, 6; RFC 4005 section
4.8's two-octet Originating-Line-Info in RFC 4072's DEA, 1), and
`constraint-present-if` notes, 2 / 2 (RFC 7155 section 4.3.5's CHAP-Response
beside CHAP-Algorithm in a NASREQ AAA). Each is a negative built to break the
`absent` rule on an AVP its print admits through `* [ AVP ]` alone, and the
rule the old core reports is carried: it holds only where every step down to
its AVP is listed (APPLICABILITY-2 2.2), which neither these AVPs nor their
members are. The vectors built before REVIEW-E's B3 held such AVPs to those
rules all the same, so neither side said anything of them; built now as the
rule set holds them, they hold what the carried rules no longer ask there.
Both sides report the `absent` finding each vector expects.

## Unchecked only

HEAD: 588 vectors, regenerated: 1,213, differ in the new side's unchecked
counts alone (the reasons above): the old core has no such field, and each
rule counted is one the new side does not check and so neither reports nor
can wrongly report.
