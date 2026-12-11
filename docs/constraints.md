# Interpreted constraints

A `.dad` file says what a document prints as structure: an AVP is an
`OctetString`, an `Unsigned32`. The clause defining the AVP says more, in
prose: "encoded as a TBCD-string", "in the range of 0 to 255", "shall only be
present when Non-IP-PDN-Type-Indicator is set to TRUE (1)". No extractor reads
that reliably, so a person reads the clause and writes down what it says,
pinned to the sentences read. The corpus calls the result interpreted
constraints.

## What "interpreted" means

Everything else in the corpus is what a document prints, or a correction of
it with its reason. An interpreted constraint is a reading of prose: someone
decided that "It should consist of 14 digits ... It may also include a 15th
digit" means `length 14..15 digits` of `digits`. The corpus keeps that apart
from the printed facts, so a consumer can weigh it:

- The blocks are written by hand, one file per document, in the document's
  interpretations file, `edits/interpretations/TS29.272.dadx`, in the block
  syntax itself ([below](#the-interpretations-file)). Only a corrected file
  holds them, `; Type: Interpreted Constraints`; the raw file is what the
  extractor read. A note on each block's `; Type:` line cites the block it
  was merged from (`;; interpreted: (TS29.272.dadx#imei-digits)`).
- Each rule stands after the sentences it was read from, verbatim. Rebuilding
  the corpus from the documents checks every sentence against its clause, and
  fails when the document no longer prints it, as a correction does when the
  document is fixed. The block's page is the clause's in that copy's PDF.
- `; Versions:` is the range of the document's versions the reading was
  checked against. An RFC has one edition and no version, and its blocks
  name none. A reading is carried to another release's copy only once
  its sentences are found there, and is otherwise left out of that copy: of
  TS 29.272's 350, Release 19's copy holds 345 and Release 18's 339
  ([below](#the-interpretations-file)).
- The model's `Constraint`, the dictionary's and the export's say
  `interpreted`; the Wireshark plugin reports a breach as a note, whatever
  the quote's wording, its line ending in `interpreted`
  ([wireshark-plugin.md](wireshark-plugin.md#findings)).
- What no kind below expresses is recorded as `text-only`: the quote, and no
  rule a checker could run. A checker reports it unknown, never a guess.
- A reading whose quote states more than its rules check ends in `partial`,
  after those rules: the rest of the quote is the reader's, as a `text-only`
  quote is. It checks nothing; the dictionary's and the export's readings
  carry it as `partial`, and the plugin and the vectors ignore it. A
  reading is marked where its quote asks what no reading anywhere checks
  and the command's or grouped AVP's body does not enforce: a value or
  presence turning on the node, an earlier message, a feature or the
  subscriber; a rule held under narrower or wider conditions than the
  quote's, a success's answer alone among them, even where a note says
  why; a sentence on several commands or AVPs that some of them hold with
  no block; an `encoding element` whose entry checks less of the layout
  the quote points to ([Elements](#elements)). Not where a `text-only`
  reading records the rest, nor for what no message could be seen to
  break, nor for a quote saying what an AVP carries or means.

Trust a rule as far as you trust its quote. Where the quote says "should", or
is a NOTE, the rule is the reader's; read the quote before rejecting traffic
on it.

## The block

[grammar.md](grammar.md#interpreted-constraints) defines it. Each kind, as
TS 29.272's file prints it:

```dad
; Type: Interpreted Constraints ;; interpreted: (TS29.272.dadx#imei-digits)
; AVP: IMEI
; Section: 7.3.4
; Page: 100
; Versions: 19.6.0
> It should consist of 14 digits, including the 8-digit Type Allocation Code
> (TAC) and the 6-digit Serial Number (SNR). It may also include a 15th digit.
    encoding digits
    length 14..15 digits


; Type: Interpreted Constraints ;; interpreted: (TS29.272.dadx#ue-usage-type-range)
; AVP: UE-Usage-Type
; Section: 7.3.202
; Page: 166
; Versions: 19.6.0
> The allowed values of UE-Usage-Type shall be in the range of 0 to 255.
    range 0..255


; Type: Interpreted Constraints ;; interpreted: (TS29.272.dadx#apn-configuration-non-ip-delivery)
; AVP: Non-IP-Data-Delivery-Mechanism
; Within: APN-Configuration
; Section: 7.3.35
; Page: 128
; Versions: 19.6.0
> The Non-IP-Data-Delivery-Mechanism shall only be present when
> Non-IP-PDN-Type-Indicator is set to TRUE (1).
    requires Non-IP-PDN-Type-Indicator = TRUE
```

| Kind | Example | Holds when |
|---|---|---|
| `length` | `length 3 octets`, `length 14..15 digits`, `length 1..* characters` | the payload's octets, the digits its encoding carries, or its UTF-8 characters are within the bounds, octets no UTF-8 text holds breaking a character length |
| `range` | `range 0..255`, `range -1..*` | the integer value is within the bounds |
| `exclude` | `exclude 0`, `exclude 5000..*`, `exclude starts text "urn:service:"` | the value meets none of these items |
| `encoding` | `encoding plmn-id`, `encoding element TS29.002 17.7.8 "E-UTRAN-CGI"` | the payload is laid out as the codec, or the element registry's entry, says |
| `present-if` | `present-if Result-Code = DIAMETER_SUCCESS` | the AVP is present when a condition holds |
| `absent-if` | `absent-if Emergency-Services bit Emergency-Indication` | the AVP is absent when a condition holds |
| `requires` | `requires DSR-Flags bit "Trace Data Withdrawal"` | a condition holds when the AVP is present |
| `excludes` | `excludes Other-AVP` | no condition holds when the AVP is present |
| `default` | `default FALSE`, `default 0` | (what an absent AVP is read as) |
| `bits` | `bits at-most-one 3 6`, `bits at-least-one 0 1`, `bits set 1`, `bits clear 4 5 6 7`, `bits only 9` | of these bits of the AVP's own value, at most one is set, at least one, each is set, each is clear, or none but these is set |
| `members` | `members at-least-one SCEF-Reference-ID SCEF-Reference-ID-Ext`, `members only IMEI Software-Version`, `members at-most-one Redirect-Address-IPAddress Redirect-Address-URL`, `members exactly-one Auth-Application-Id Acct-Application-Id`, `members only Final-Unit-Action if QoS-Final-Unit-Indication/Final-Unit-Action = TERMINATE` | of the grouped AVP's members, at least one of these is present (one name: it is), none but these, one instance of these at most, or exactly one, every instance counted; after `if`, where one of the conditions holds |
| `members total` | `members total 1`, `members total 1..*`, `members total 0 if PPR-Flags bit "P-CSCF Restoration Request"` | each instance of the grouped AVP holds so many member AVPs, every occurrence of every name counted, where one of its conditions holds or with none always; not checked where its payload does not frame as AVPs |
| `occurs` | `occurs 0..2`, `occurs 1 if Content-Version` | the block's scope, which it needs, holds the AVP so many times, where one of its conditions holds or with none always |
| `unique` | `unique` | no two of the `; Within:` grouped AVPs beside each other hold the AVP with the same value |
| `values` | `values 1 if Monitoring-Type = 1`, `values text "EAP-AKA", text "EAP-AKA'"` | the value meets one of these items, always, or after `if` where a condition holds |
| `equals` | `equals request/User-Name`, `equals count(SIP-Auth-Data-Item)`, `equals @header/Application-ID` | the AVP holds, octet for octet, the value of each AVP named, as an integer a header number or a count, where both are present |
| `differs`, `at-most`, `at-least`, `below` | `differs Called-Party-Address`, `at-most request/Maximum-Retransmission-Time`, `below IP-Address-End` | the AVP's value is equal to none, not above, not below, or below each value named, compared as their types allow ([Relations](#relations)) |
| `flag` | `flag M clear`, `flag M clear deep`, `flag M set if Result-Code = DIAMETER_SUCCESS` | each instance's M flag is set or clear, with `deep` each AVP framed inside it too, where a condition holds or with none always |
| `absent` | `absent` | the AVP is not present in the block's scope |
| `present` | `present` | the AVP is present in the block's scope, which it needs, though the body prints it optional |
| `text-only` | `text-only` | (a reader decides) |

A predicate's conditions, and a `values` rule's, are alternatives (`or`), each
one or more conditions that must all hold (`and`, which binds tighter; there are
no parentheses), each on a sibling in the block's `; Command:` or `; Within:`
grouped AVP: present, holding a value (a number, or a name its values or result
codes give it), holding one of several
(`Result-Code in DIAMETER_SUCCESS, DIAMETER_MULTI_ROUND_AUTH`, names, numbers
and ranges such as `5000..5999`, which holds as the `or` of each value's `=`
would), or with a bit set (a number, or its bit table's name: a
Feature-List's, a feature's name in its features table, of the feature lists
of the block's application and of the Feature-List-ID the same `and` holds
beside it, a name standing for two bits there refused), or with `not`
none of these
(`present-if MIP6-Agent-Info and not MIP6-Agent-Info/MIP-Home-Agent-Host`,
`absent-if not Result-Code in DIAMETER_SUCCESS, DIAMETER_LIMITED_SUCCESS`). A
condition resting on a value that cannot be read is unknown, and so is what it
decides: `not` of an unknown is unknown, an `and` of a false one is false.
Several predicates in one block must all hold. `absent-if` and `excludes` say
the same of a presence condition, read from the other side; the kinds follow the
clause's wording. `; Application-ID:` after `; Within:` holds them only where a
message of that application, by its header's id, carries the grouped AVP, and
with no scope only where one carries the AVP.
`; Messages: answers` (or `requests`), with no other scope, holds them in every
answer (or request) of any application whose document is built on the reading
one (`; Bases:`), an answer with the E bit set, which takes the
`<answer-message>`, among them, a condition on a member of the message and, in
an answer, `request/` on the request it answers: RFC 6733's "MUST NOT be present
in answer messages" (section 6.5). Without a scope the rules hold wherever the
document reads the AVP, those but the defining document's on the AVP's own
value (a presence rule among the others) only by a listed path (below), and a
predicate there has no siblings to test, only the
AVP's own members through a path. A scope's AVP is a member its body prints or
one its `* [ AVP ]` admits, so a block may hold a command to a sentence about an
AVP its ABNF leaves to the wildcard; `absent` says such an AVP is never sent
there. A member of a grouped AVP the command holds is the grouped AVP's scope,
not the command's. Where a body admits an AVP only through its `* [ AVP ]`,
the rules holding on it are those on what the AVP is wherever it goes: a
block marked `; Holds: format`, and a block of the AVP's defining document
with no scope on the AVP's own value; a block naming its command or messages
holds on those, and any other block where every step down to its AVP is
listed, whatever document it is of (RFC 6733's and those of a document that
prints no command alike). A `; Within:` block naming no command is so held on
the grouped AVP's members only where the grouped AVP is listed too, and
`seanchai vectors` breaks it only there. So a block with no scope says what a
value is wherever the AVP goes, and one an interface states is given its
`; Application-ID:`. The flag rows held at such a place are the carrying
document's own, never the defining document's
([wireshark-plugin.md](wireshark-plugin.md#optional-avps)). A name in a block is
an AVP, by code and vendor, and not another AVP another document gives the
name ([wireshark-plugin.md](wireshark-plugin.md#which-avp-a-rule-is-on)).

A name may be a path through grouped AVPs, `/` between the names, relative
to the block's scope: `MIP6-Agent-Info/MIP-Home-Agent-Host` tests the
MIP-Home-Agent-Host member of the command's MIP6-Agent-Info, which a sibling
condition cannot, and reaches a member of a grouped AVP the document re-uses
from another, as the defining document prints its body. With no scope a
path starts at the block's AVP itself, present wherever the rule is checked,
so the predicate is a grouped AVP's on its own members. Of the AVPs a path
names, any one meeting the condition does, but where the path starts at the
block's own AVP: a rule is checked on each instance of its AVP, and such a
path reads that instance alone. So `absent-if CC-Request-Type =
INITIAL_REQUEST and not Multiple-Services-Credit-Control/Requested-Service-Unit`
on Multiple-Services-Credit-Control holds every one of an initial request to
carry a Requested-Service-Unit (RFC 4006 section 5.2), where a path from the
command through another AVP of the name, or from a sibling, reads any one:
a rule on each instance of a repeated grouped AVP is written on that AVP,
or as a block within it. An `equals` rule holds its AVP to every AVP its
path names: each Monitoring-Event-Configuration's SCEF-ID is the CIR's
Origin-Host (TS 29.336 clause 8.4.5). A `members` rule may name a
member of a grouped
AVP another document defines (IMEI in TS 29.272's Terminal-Information, as
TS 29.273 re-uses it).

In a block scoped to an answer, a name after `request/` is a member of the
request the answer answers: the same command code with the R bit under the
same application, printed at the block's `; Request-Section:` where the
document prints that request more than once there, as TS 29.273 prints
Diameter-EAP-Request for STa and SWd under one application; a `; Messages:
answers` block, which names none, reads the one print of the answer's
interface clause there, STa's DEA its clause 5's DER. A condition may
test it as it tests a sibling (`absent-if request/Emergency-Services bit
Emergency-Indication`), or compare a sibling's value with it
(`Result-Code = request/Result-Code`), the two read as `equals` reads
them: of one type octet for octet, each readable as that type, of two
integer types as integers, and not known where a value cannot be read or
the types compare nothing; and `equals` holds the AVP to it. Of the
request's members of a name, any one meeting the condition does. A rule
reading the request is checked only where the request is at hand: what
reads the answer alone reports it unchecked, never broken. A rule across
more than one exchange (an earlier answer, a session's state) has no form:
it is `text-only`.

A value rule (`length`, `range`, `exclude`, `encoding`, `bits`,
`equals`) may hold under conditions after `if`, read as a predicate's in the
same block: an instance's siblings in a scope, a path from the AVP itself
with none, `request/` in an answer's block, `@header/` and `@message/`. It
applies to an instance where they hold, holds where they do not, and is not
checked where they cannot be read. A `digits` length counts with the one
digit-carrying codec (`e164-tbcd`, `digits`) among the encodings that apply
to the instance, those with no `if` and those whose conditions hold; with
none, two different ones, or one whose conditions cannot be read, it is not
checked. The linter refuses two encodings of different codecs at one place
unless each is under a single test, not negated, of the same sibling the
body holds at most once, against values no one value meets both of:
`encoding e164-tbcd if Subscription-Id-Type = END_USER_E164` beside
`encoding digits if Subscription-Id-Type = END_USER_IMSI`.

A `flag` rule reads the M flag in each AVP's header beside what its AVP
table says, which the plugin checks on its own: TS 29.229's Supported-Features
"shall never have the 'M' bit set" in an answer, where the table leaves M to
the sender. With `deep`, it reads the M flag of every AVP framed inside the
AVP, its direct members by their headers whatever their types, and on into
each member the corpus types Grouped with a body, as the plugin validates
it; a member typed otherwise is not read into, nor Failed-AVP, nor a
grouped AVP whose payload does not frame as AVPs, nor one 32 grouped AVPs hold
(`MAX_DEPTH`). So `deep` checks the
headers it can see, and a reading using it keeps `partial` unless its quote
names only direct members. Each AVP breaking it is a note of its own. The
linter refuses a `flag` rule the AVP table contradicts (M `must` against
`clear`, `must not` against `set`) and notes one restating it, so the
table's check and the rule never report the same bit.

A condition may read the message holding the AVP checked, whatever the
block's scope: `@header/R`, `@header/P`, `@header/E` and `@header/T` hold where
its header's flag is set (RFC 6733 section 3), so an answer's E bit or a
request's R bit tells one reading from another, and `@header/Application-ID`
and `@header/Command-Code` are the numbers the header carries on the wire,
compared exactly: a relayed message's application id is 0xffffffff, though
the plugin chooses its print by the application its AVPs name. `@message/`
starts a path at the message's top level, from a block within a grouped AVP
or with no scope (RFC 8583's SourceID, an endpoint's own DiameterIdentity,
`= @message/Origin-Host`); a block on a command reads its top level by the
bare path. In an answer with the E bit set, a `; Messages: answers` block
reading no request reads that answer's header and AVPs. A grouped AVP a
path passes through whose payload does not frame as AVPs may hold the AVP
named: none of its members is read, not even those before the octets that
do not frame, so the condition is unknown there unless an AVP reached
another way meets it, and Failed-AVP is never read into. The same holds of
a message's top level, the message checked as the request an answer's rule
reads: where it does not frame, or the capture holds less of the message than
its header's length says, what is not found in it is not known to be absent,
and no count over it is known. A `present`, `present-if`, `requires` or `not`
resting on that is not checked, nor an `occurs` with too few; what is read
there, a value, a member not allowed or instances past an `occurs` bound,
still breaks a rule. So the plugin reads the ABNF of such a message: no AVP is
said to be missing or to occur too few times there, nor to stand too near the
end of what was read. Of a grouped AVP whose payload does not frame, nothing it
holds is read at all, by any rule or check. The findings on the framing and the
length are reported as ever.

A `bits` rule numbers bits as the AVP's bit table does, bit 0 the least
significant; an OctetString's bits are those of its octets read as one
big-endian number, so `bits clear 4 5 6 7` is a one-octet AVP's four most
significant bits. `members` says of a grouped AVP what `bits` says of a flags
AVP, by member name; `at-most-one` and `exactly-one` count instances, two of
one name being two. It is not checked where the grouped AVP's payload does
not frame as AVPs, which may hold a member beyond what was read. `occurs`
counts the AVP's instances in each instance of its
scope, beyond what the body's occurrences say: ETSI TS 183 017's
Media-Component-Description holds two Codec-Data AVPs at most (clause 7.3.26),
and TS 29.212's Charging-Rule-Report beside a Content-Version one
Charging-Rule-Name (clause 5.3.18); its conditions, a predicate's on the scope's
members, read no request, and where they name the AVP counted, they read
every instance of it, where a predicate's on the AVP read the one it is
checked on: TS 29.209's RAR holds one Specific-Action at most where two of
the values clause 6.3.3 keeps apart stand, which two make, so never.
`unique` holds across the grouped AVPs one body holds, and needs
`; Within:`: TS 29.272's Service-Selection within APN-Configuration
differs from one APN-Configuration of an APN-Configuration-Profile to the next.
Every instance of the AVP in one grouped AVP is held against every one in
the others, never against those beside it, each value read as its type,
octet for octet: one not readable as its type is not read. One scope's
`unique` on one AVP is one rule: a block says it once, and the linter refuses a
second block saying it there (`constraint-unique-twice`).
There is no kind for "should": a rule read from "should" is a rule like any
other, its quote saying how far to trust it.

An item of `exclude`, `values` or an `in` list is an integer, a name its
values give, a range, `5000..*` open above, or an octet literal, a list
holding numbers and names or literals, not both. A literal is compared with
the payload octet for octet: `text "EAP-AKA'"` stands for the UTF-8 octets of
its characters as written, unnormalized and with no case folding, so a
payload that is not UTF-8 simply meets no text literal, and `hex "ffffffff"`
for its octets (RFC 4005's Framed-IP-Netmask of all ones, `= hex "ffffffff"`).
`starts` before a literal in a list is met by a payload beginning with its
octets, the whole of them included: TS 29.214's FLUS-Identifier, `values
starts text "flus"`. Literals are held to an OctetString or a type derived
from it (UTF8String, DiameterIdentity, DiameterURI, IPFilterRule,
QoSFilterRule, Address), numbers, names and ranges to an integer type; any
other pairing the linter refuses and the plugin does not check.

Numbers are compared exactly, in Python and in the plugin under every Lua: a
`range` bound, an `exclude` or `values` number, a condition's number or range
is held to the payload's integer as its type reads it, Integer32 and
Enumerated signed in 4 octets, Unsigned32 in 4, Integer64 signed and Unsigned64
in 8, so 2^53 + 1 is told from 2^53 and 2^64 - 1 is itself. An integer payload
of another length is not read, and a rule on its value is not checked there.
A `bits` rule and a `bit` test read the payload's octets as one unsigned
number, whatever the type, its width 8 bits an octet: an Integer32 of -1 has
bits 0 to 31 set, and a bit beyond the payload's octets is clear. A Time is
the seconds since 1900 its 4 octets count (RFC 6733 clause 4.3.1), read with
RFC 4330 clause 3's era rule, which that clause makes mandatory: a value with
its top bit set falls in 1968-01-20 03:14:08 to 2036-02-07 06:28:15, one with
it clear 2^32 seconds later, from 2036-02-07 06:28:16 to 2104-02-26 09:42:23.
A Time takes no integer bound, list or test, and a Float is compared by
nothing: the linter refuses such rules.

### Relations

`equals` and the other relations compare the AVP's value with each value
their target names: every instance a path names, a header number as the
wire carries it, or a count, `count(PATH)`, how many AVPs a path names
(unknown where it passes through a grouped AVP that does not frame). A
relation is not checked in a message the capture holds in part, nor
through a path not read whole (a request held in part, a grouped AVP not
framing, a selector not settled), whatever the octets read hold: a header
number and a count alike (`truncated`, `request-incomplete`). Where the
AVP or the target is absent, the rule holds; a target value proven to
break it is a note, whatever value else cannot be read; a value that cannot be
read (an integer, Float or Time of another length than its type's, an
Address shorter than its family, a value breaking an `encoding` rule
holding on it, a Grouped AVP whose payload, or that of a
Grouped AVP at any depth in it, does not frame as AVPs, or holds an AVP of
unknown type, which may be one, but what a Failed-AVP holds) otherwise leaves
it unchecked, octets compared or not. A condition
`X = Y` and `unique` read the values they compare alike. How two values
compare follows their types:

| the AVP | the target | `equals`, `differs` | `at-most`, `at-least`, `below` |
|---|---|---|---|
| any | an AVP of the same type | octets | as below |
| Integer32, Integer64, Unsigned32, Unsigned64 | an AVP of another of these, a header number, a count | exact integers | exact integers |
| Enumerated | a header number, a count | exact integers | refused |
| Time | Time | octets | by era (RFC 4330's rule) |
| Address | Address | octets | the address octets, where both are of one family and length; otherwise unchecked |
| OctetString and its derived types | the same type | octets | refused |
| Float32, Float64, Grouped | the same type | `equals` only, octets | refused |

The linter refuses every other pair, and an `equals` of two AVPs of two
types but two integer types, as before, and the plugin checks none
(nor a pair whose types it does not know); `equals X` beside `differs X`, and
`below X` beside `at-least X`, on one AVP in one place, cannot both hold.
RFC 6733's "the value of the Auth-Application-Id AVP MUST match the
Application Id present in the Diameter message header" reads, with the
exemptions its own text, RFC 6737's (its CUR and CUA, 328, listing
applications as CER and CEA do) and RFC 4004's, RFC 5866's and RFC 4072's
make (header 0 on their base session commands), and that of the relay
application id:

    equals @header/Application-ID if not @header/Command-Code in 257, 258, 274, 275, 328 and not @header/Application-ID = 4294967295 or @header/Command-Code in 258, 274, 275 and not @header/Application-ID in 0, 4294967295

### Instance selectors

A selector keeps, of the instances a step names, those whose members meet
each of its tests, each read as a condition on that instance: kept where
every test holds, left out where one fails, and uncertain where none fails
and one cannot be read, or its payload does not frame as AVPs. A condition
through a selector holds where a kept instance leads to what it tests, fails
where every instance is left out or leads to nothing meeting it with none
uncertain, and is unknown otherwise; `not` applies to that whole result, not
to each instance. A count through a selector counts the kept instances, and
is unknown where one is uncertain. So `requires
Supported-Features[Vendor-Id = 10415 and Feature-List-ID = 1]/Feature-List
bit IMSRestorationInd` reads the bit in 3GPP's list 1 alone, where the bare
path's condition holds of any Supported-Features naming the bit. A path on
the request takes selectors as any other.

## Codecs

The set is closed, and holds the layouts the interpreted documents' clauses
name. A layout no clause states is not here.

| Codec | Layout | Defined in |
|---|---|---|
| `e164-tbcd` | an international number, ITU-T E.164 (1 to 15 decimal digits), as a TBCD-string: two digits an octet, the first in bits 1-4, "1111" filling bits 5-8 of the last octet after an odd count; no octet for the nature of address and numbering plan | TS 29.002 clause 17.7.8, as TS 29.272 clauses 7.3.39, 7.3.85, 7.3.91, 7.3.102, 7.3.157 and 7.3.159 and TS 29.329 clause 6.3.2 say |
| `plmn-id` | MCC and MNC in 3 octets: MCC digits 2 and 1, then MNC digit 3 (or "1111" for a 2-digit MNC) and MCC digit 3, then MNC digits 2 and 1 | TS 29.272 table 7.3.9/1, after TS 24.008 clause 10.5.1.13 |
| `plmn-id-prefix` | a `plmn-id` in the first 3 octets, more octets after it | TS 29.272 table 7.3.64/1 (Trace-Reference) |
| `digits` | decimal digits as text, a character each | TS 29.272 clauses 7.3.4, 7.3.5, 7.3.50 |
| `labels` | one or more non-empty labels separated by dots | TS 29.272 clause 7.3.32 |
| `apn` | `labels`, or the wild card `*` | TS 29.272 clause 7.3.36 |
| `apn-ni` | an APN Network Identifier: labels of letters, digits and hyphens, each beginning and ending with a letter or digit, separated by dots, 63 octets at most encoded (62 characters), not beginning with `rac`, `lac`, `sgsn` or `rnc` nor ending in `.gprs`, in any case, and never `*` | TS 23.003 clauses 9.1 and 9.1.1, as TS 29.336 clause 8.4.49 and TS 29.273 table 8.1.2.2.2.1/1 name it |
| `plmn-domain` | `mnc<MNC>.mcc<MCC>.3gppnetwork.org`, MNC 2 or 3 digits, MCC 3, in any case | TS 29.272 clause 7.3.105 |
| `epc-plmn-domain` | `epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` | TS 29.272 clause 7.3.43 |
| `ip-address` | an Address of family 1 (IPv4, 4 octets) or 2 (IPv6, 16); one of no 2-octet family, or of family 1 or 2 not of that size, is no address to read, which the type's finding reports, and is not checked (`unreadable`), here and in the two codecs after | RFC 6733 clause 4.3.1, as TS 29.272 clauses 7.3.98 and 7.3.109 restrict it |
| `ip-address-ipv6-prefix` | an `ip-address` whose IPv6 address is a prefix, its lower 64 bits zero (octets 11 to 18 of the Address); an IPv4 address any | TS 29.272 clause 7.3.35, "For the IPv6 prefix, the lower 64 bits of the address shall be set to zero" |
| `ip-address-ipv6-interface-id` | an `ip-address` whose IPv6 address is an interface identifier, its higher 64 bits zero (octets 3 to 10 of the Address); an IPv4 address any | TS 29.273 clause 5.2.3.26, "For the IPv6 interface identifier, the higher 64 bits of the address shall be set to zero" |
| `imsi-root-nai` | where the text is an IMSI's root NAI, a user part of decimal digits at `nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` (MNC and MCC 3 digits), its letters ASCII's in any case, the leading digit an EAP method prepends in front of the IMSI (`0` or `6`): a user part whose digits after its first begin with the realm's MCC and MNC, where its own do not, the MNC's three digits or, where the first is the `0` a two-digit MNC is padded with, its last two. Any other text is not read, a user part disagreeing with its realm otherwise among them; text not UTF-8 is not checked (`unreadable`) | TS 29.273 clauses 4.1.2.1.1, 5.1.2.1.1, 7.1.2.1.1 and 9.1.2.1.1, "shall not include the leading digit prepended in front of the IMSI", after TS 23.003 clauses 19.2 and 19.3.2 |
| `time-zone` | a sign and decimal digits, the offset from UTC in 15 minutes: `+8`, a zero offset `+0`, never `-0` | TS 29.272 clause 7.3.163 |
| `mac-address` | a 6-octet MAC address as text, each octet two upper-case hexadecimal digits, joined by dashes: `00-10-A4-23-19-C0` | TS 29.273 clauses 5.2.3.23 and 5.2.3.30 |
| `mac-address-any-case` | a `mac-address` whose hexadecimal digits are of either case: `00-10-a4-23-19-c0` | IEEE Std 802's canonical format, which RFC 3580 section 3.21 names as its verified erratum 1503 corrects it, as RFC 4006 and RFC 8506 section 8.50 name it |
| `ip-filter` | an IPFilterRule as TS 29.212 restricts it: `permit`, `in` or `out`, a protocol number or `ip`, `from` a source and `to` a destination, each `any`, `assigned` or an IPv4 or IPv6 number with an optional mask width, then optional ports, a list of ports and port ranges; no options, no `!`. A clause restricting it further says so after the codec: the direction (`out`), and for the source (`from`) and the destination (`to`) the keywords the address may be, `any`, `assigned`, both or neither, and the ports `port` (one) or `port-or-range` (one port or one range), so that `encoding ip-filter out from any to assigned` admits `permit out 17 from 192.0.2.10/32 5060 to assigned` and refuses `permit out ip from any to any` | RFC 6733 clause 4.3.1, as TS 29.212 clause 5.3.34 restricts it; further, TS 29.212 clauses 5.3.13, 5.3.54 and 5.4.2, TS 29.214 clause 5.3.8, ETSI TS 183 017 clause 7.3.17 |
| `session-id` | a Session-Id's text: the sender's DiameterIdentity (a host name in ASCII, its labels of letters, digits and inner hyphens, at most 63 octets each and 255 in all), then a `;` and the remainder, any text but none: `aaa.example.com;1876543210;523` | RFC 6733 clauses 8.8 and 9.8.5 |
| `base64` | text in base64: characters of its alphabet, four to a group, the last group padded with `=`: `c2VhbmNoYWk=` | RFC 4648 clause 4, as TS 29.214 clause 5.3.77 names it |
| `element` | another document's information element, carried whole: its document, and the clause and name of the element | the cited document, as the element registry reads it ([below](#elements)) |

A clause pointing at another document without stating a layout ("Octets are
coded according to TS 29.002 [24]") is an `element` of that document, named
as specifically as the clause allows: the MAP type an AVP's name and clause
mean (`TS29.002 17.7.5 "SS-Code"`), the parameter of TS 32.422 it takes its
values from (`TS32.422 5.10.19 "Positioning Method"`).

`seanchai.constraints` reads payloads in Python and checks no rule on a
message: the Wireshark plugin's core is the one checker
([wireshark-plugin.md](wireshark-plugin.md)), held to the conformance cases
of `tests/conformance/` and to the vectors. Its value helpers are what the
linter, the rule set and the vectors read: `codec_problem(codec, payload)`
says why a payload is no such layout, `digit_count` counts its digits,
`element_problem(rule, payload, data_type)` why it is not the element an
`encoding element` rule names (None where the registry does not have it or
checks nothing of it), `integer_value`, `time_value` and `bits_value` read a
payload as its type, `bits_problem` why a `bits` rule does not hold of the
bits read, `items_hold` whether a payload meets a list's items, and
`relation_type`, `compared` and `same_value` how two values compare, an
`Avp` of type Grouped compared by its `payload` where it frames to full
depth, `MAX_DEPTH` (32) grouped AVPs at most holding what is read, as in the
plugin. The Python rule checker, `check`, `holds` and `unique` with `Check`,
`Message`, `Request` and `Run`, is gone: it checked what the plugin checks a
second time, and the plugin is the checker a capture meets.

## Elements

What an element looks like is not written in the `.dadx` file, which only
names it, but in the library's element registry, `seanchai.elements`: one
`Element` per document, clause and name, read from the defining document and
built from a closed set of declarative shapes, so that no file carries code:

| Shape | Holds when |
|---|---|
| `Octets` | the payload has so many octets, or a range of them; where the element says so, none, read no further (RFC 4072's empty EAP-Payload, an EAP-Start) |
| `Plmn` | three octets from a given one are a PLMN identity, as `plmn-id` |
| `Field` | bits of an octet, or running across octets, numbered 8 to 1 as the documents number them, take one of a set or range of values; a spare field takes the value it is coded with |
| `OneBit` | at most one bit of an octet is set |
| `Integer` | an integer-typed payload's value is within bounds |
| `Length` | octets giving the element's own length count at least so many octets and no more than the payload holds, any beyond it padding; where the element says so, within bounds a key octet's value gives (an EAP Request's or Response's at least 5, counting its Type, a Success's or Failure's 4) |
| `Items` | the octets from a given one to the end are a list of items of one size: as many as a count field gives (its value plus a bias, 1 where 0 counts one), or a whole number of them where none counts; where the element says so, each holds a PLMN identity at a given octet, and no two are alike |
| `Tbcd` | the octets from a given one are TBCD digits, "1111" filling only the last octet's bits 8-5 |
| `Fqdn` | the text is one of a few templates of literal text and fields of hexadecimal or decimal digits, in any case: a domain name, `mmec<MMEC:hex:2>.mmegi<MMEGI:hex:4>.mme.epc...`, or TS 29.061's hexadecimal text, `<MCC:digit:3><MNC:digit:2><LAC:hex:4><RAC:hex:2>` |

Each entry cites every clause its layout was read from, with the edition read
(`Source`: TS 29.002 V19.1.0 clause 17.7.8, `E-UTRAN-CGI ::= OCTET STRING
(SIZE (7))`), following the references as far as they are concrete: MAP's
E-UTRAN-CGI to TS 29.118 clause 9.4.3a and on to TS 29.274's ECGI field. The
editions are Release 19's latest of each document the interpreted documents
cite non-specifically, as their references clauses mean; 3GPP2 publishes
A.S0022-0 v2.0 as its newest. Release 18's copies are held to the same
entries, though their references mean Release 18's editions, which were
mostly not read: where an element differs between the releases, a Release
18 sender would draw a note it does not deserve. TS 32.422's last Release
18 edition, V18.7.0, was read against V19.7.0 for the trace entries: its
Triggering Events, List of NE Types and List of Interfaces print the same
octets and bits, and of clause 5.10's elements only List of Measurements
differs, V19.7.0 numbering M10 in a bit V18.7.0 leaves spare, which the
entry does not check. Each says how deep its check goes, its `depth`:

- `full`: everything the document lets a sender get wrong is checked; an
  entry whose every value is defined checks nothing and says so (TS 24.008's
  4-bit eDRX fields);
- `partial`: some of it, the entry saying what is not and why;
- `length`: the octet count alone;
- `none`: nothing, the entry saying why.

A spare bit is checked to be what the document codes it as, unless the
document tells the receiver to ignore it, as TS 24.008 clause 10.5 and TS
29.274 clause 8.1 do: such a bit is no error of the message. A reserved
code point is checked only where the document says it is not sent; one a
receiver reads as another (TS 24.008's "All other values shall be
interpreted as 0000") is not. Where the AVP alone does not say which
variant applies, a RAT's table of bits or a measurement quantity's range,
only what every variant shares is checked.

A finding is a note like any other interpreted rule's, `constraint-element`,
its line citing TS 29.272's clause and, beneath it, the element and the
documents read ([wireshark-plugin.md](wireshark-plugin.md#findings)).
`elements.problem(entry, payload, data_type)` checks a payload against an
entry, `elements.lookup(document, clause, name)` finds one, `sample` and
`breaking` give the payloads `seanchai vectors` sends, and the dictionary's
and the export's rules carry the entry as `element_entry`
([consumers.md](consumers.md#the-dictionary), [website.md](website.md#blocks)).
The linter notes an element the registry has no entry for as
`constraint-element-unknown`: another document's interpretations may name
one before the registry learns it, and nothing checks it meanwhile.

TS 29.272's 45 `encoding element` rules name 42 entries, of which 36 check
something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| 3GPP2-MEID | 3GPP2 A.S0022 A Mobile Identity (MEID) | 3GPP2 A.S0022-0 v2.0 Annex A | 8 octets; octet 1 bits 4-1 (odd/even indicator 0, type of identity 001) 0001; octet 8 bits 8-5 (fill) 1111 | full | the 14 MEID hex digits take any value 0H to FH. 3gpp2.org publishes A.S0022-0 v2.0 (April 2010) as the newest revision; later revisions TIA republishes were not read |
| Destination-Host | TS 29.303 4.3.2 | TS 29.303 V19.1.0 4.3.2 | nothing | none | the clause binds the operator provisioning host names to the form, and tells implementations to treat a host name not of the form as valid, so a breach is no error of the message; the host name itself is checked as a DiameterIdentity |
| Regional-Subscription-Zone-Code | TS 23.003 4.4 Zone Code | TS 23.003 V19.8.0 4.4 | 2 octets | full | the code is in full hexadecimal representation: any value |
| RAND | TS 33.401 RAND | TS 33.401 V19.2.0 6.1.2; TS 33.102 V19.1.0 6.3.7 | 16 octets | full | a random number: any value |
| XRES | TS 33.401 XRES | TS 33.401 V19.2.0 6.1.2; TS 33.102 V19.1.0 6.3.7 | 4 to 16 octets | full | a function's output: any value |
| AUTN | TS 33.401 AUTN | TS 33.401 V19.2.0 6.1.2; TS 33.102 V19.1.0 6.3.2; TS 33.102 V19.1.0 6.3.7 | 16 octets | full | its fields take any value: the AMF's bits are the operator's |
| KASME | TS 33.401 K_ASME | TS 33.401 V19.2.0 6.2 | 32 octets | full | a key: any value |
| SRES | TS 33.102 SRES | TS 33.102 V19.1.0 6.8.1.2 | 4 octets | full | a function's output: any value |
| Trace-NE-Type-List | TS 32.422 5.4 List of NE Types | TS 32.422 V19.7.0 5.4 | 3 octets; octet 3 bits 8-7 (spare) 00 | full | every other bit is an NE type, set or not |
| Trace-Interface-List | TS 32.422 5.5 List of Interfaces | TS 32.422 V19.7.0 5.5 | 23 octets | length | the spare bits in each network element's bitmap are not checked: several of the bitmaps print fewer cells than bits, so which bits a spare cell spans is not certain, and NOTE 5 says the bitmaps may number bits otherwise than the signalling specifications do |
| Trace-Event-List | TS 32.422 5.1 Triggering Events | TS 32.422 V19.7.0 5.1 | 17 octets | length | the spare bits in each network element's bitmap are not checked: several of the bitmaps print fewer cells than bits, so which bits a spare cell spans is not certain |
| OMC-Id | TS 29.002 17.7.8 AddressString | TS 29.002 V19.1.0 17.7.2; TS 29.002 V19.1.0 17.7.8 | 1 to 20 octets; octet 1 bit 8 (extension, 1 for no extension) 1; octets 2 on TBCD digits (0-9, *, #, a, b, c), '1111' filling only the last octet's bits 8-5 | full | the nature of address and numbering plan values the type marks reserved are not refused, since it does not say they are not sent |
| PDP-Type | TS 29.002 17.7.1 PDP-Type | TS 29.002 V19.1.0 17.7.1; TS 29.060 V19.0.0 7.7.27 | 2 octets; octet 1 bits 8-5 (spare) 1111; octet 1 bit 4 to octet 2 bit 1 (PDP type organisation and number) PPP (0x001), Non-IP (0x002), IPv4 (0x121) or IPv6 (0x157) | full |  |
| Ext-PDP-Type | TS 29.002 17.7.1 Ext-PDP-Type | TS 29.002 V19.1.0 17.7.1; TS 29.060 V19.0.0 7.7.27 | 2 octets; octet 1 bits 8-5 (spare) 1111; octet 1 bit 4 to octet 2 bit 1 (PDP type organisation and number) IPv4v6 (0x18D) | full |  |
| QoS-Subscribed | TS 29.002 17.7.1 QoS-Subscribed | TS 29.002 V19.1.0 17.7.1; TS 24.008 V19.5.0 10.5.6.5 | 3 to 18 octets | length | the octets' fields are not checked: TS 24.008 has the receiver map a reserved value to another rather than refuse it, and its spare bits are ignored by the receiving side (clause 10.5) |
| CSG-Id | TS 23.003 4.7 CSG-ID | TS 23.003 V19.8.0 4.7 | nothing | none | the document fixes only the identity's 27 bits; where they sit in the Unsigned32 AVP is TS 29.272's own sentence, read as a bits rule beside it |
| SS-Code | TS 29.002 17.7.5 SS-Code | TS 29.002 V19.1.0 17.7.5 | 1 octet; octet 1 (SS-Code) a code clause 17.7.5 defines | full |  |
| SS-Status | TS 29.002 17.7.4 SS-Status | TS 29.002 V19.1.0 17.7.4 | 1 octet; octet 1 bits 8-5 (unused) 0000 | full |  |
| ServiceTypeIdentity | TS 29.002 17.7.8 LCSServiceTypeID | TS 29.002 V19.1.0 17.7.8 | an integer 0 to 127 | full | a standard type the clause has not yet named is reserved for one, not refused |
| TS-Code | TS 29.002 17.7.9 TeleserviceCode | TS 29.002 V19.1.0 17.7.9 | 1 octet; octet 1 (TeleserviceCode) a code clause 17.7.9 defines | full | Ext-TeleserviceCode's octets 2 to 5, reserved for future use, are not the type named |
| E-UTRAN-Cell-Global-Identity | TS 29.002 17.7.8 E-UTRAN-CGI | TS 29.002 V19.1.0 17.7.8; TS 29.118 V19.1.0 9.4.3a; TS 29.274 V19.6.0 8.21.5 | 7 octets; a PLMN identity in octets 1 to 3 | full | octet 4's bits 8-5 are the spare bits TS 29.274 clause 8.1 says are sent as 0 and not evaluated by the receiver; the ECI takes any value |
| Tracking-Area-Identity | TS 29.002 17.7.8 TA-Id | TS 29.002 V19.1.0 17.7.8; TS 29.118 V19.1.0 9.4.21a; TS 29.274 V19.6.0 8.21.4 | 5 octets; a PLMN identity in octets 1 to 3 | full | the tracking area code takes any value, its coding being each administration's |
| Cell-Global-Identity | TS 29.002 17.7.8 CellGlobalIdOrServiceAreaIdFixedLength | TS 29.002 V19.1.0 17.7.8 | 7 octets; a PLMN identity in octets 1 to 3 | full | the location area code and the cell identity or service area code take any value |
| Routing-Area-Identity | TS 29.002 17.7.8 RAIdentity | TS 29.002 V19.1.0 17.7.8; TS 29.060 V19.0.0 7.7.3 | 6 octets; a PLMN identity in octets 1 to 3 | full | the location and routing area codes take any value |
| Location-Area-Identity | TS 29.002 17.7.8 LAIFixedLength | TS 29.002 V19.1.0 17.7.8 | 5 octets; a PLMN identity in octets 1 to 3 | full | the location area code takes any value |
| Service-Area-Identity | TS 29.002 17.7.8 CellGlobalIdOrServiceAreaIdFixedLength | TS 29.002 V19.1.0 17.7.8 | 7 octets; a PLMN identity in octets 1 to 3 | full | the location area code and the cell identity or service area code take any value |
| Geographical-Information | TS 29.002 17.7.1 GeographicalInformation | TS 29.002 V19.1.0 17.7.1; TS 23.032 V19.0.0 7.3.2; TS 23.032 V19.0.0 7.2 | 8 octets; octet 1 bits 8-5 (type of shape) 0001; octet 1 bits 4-1 (spare) 0000; octet 8 bit 8 (spare) 0 | full | the latitude, longitude and uncertainty code take any value |
| Geodetic-Information | TS 29.002 17.7.1 GeodeticInformation | TS 29.002 V19.1.0 17.7.1; ITU-T Q.763 (12/1999) 3.88 | 10 octets; octet 1 bits 8-5 (spare) 0000; octet 2 bits 7-1 (type of shape) 0000001; octet 9 bit 8 (spare) 0; octet 10 bit 8 (spare) 0; octet 10 bits 7-1 (confidence) 0 to 100 | full | the extension bit's value for a parameter of one octet of shape is not stated; the LPRI's spare code 11 is one for future use, not refused |
| Age-Of-Location-Information | TS 29.002 17.7.8 AgeOfLocationInformation | TS 29.002 V19.1.0 17.7.8 | an integer 0 to 32767 | full |  |
| List-Of-Measurements | TS 32.422 5.10.3 List of Measurements | TS 32.422 V19.7.0 5.10.3 | octet 2 bit 8 (spare) 0; octets 3 to 4 (spare) all 0 | partial | only the bits spare in every RAT's table are checked: the AVP does not say which RAT its bits are read for, and octet 2's other spare bits are measurements in another RAT |
| Reporting-Trigger | TS 32.422 5.10.4 Reporting Trigger | TS 32.422 V19.7.0 5.10.4 | nothing | none | the document defines one octet, TS 29.272 an Unsigned32 whose most significant bit is bit 8 of its first octet, so which of the four octets holds the bitmap is said by neither |
| Event-Threshold-RSRP | TS 32.422 5.10.7 Event Threshold for Event A2 | TS 32.422 V19.7.0 5.10.7 | an integer 0 to 127 | partial | an LTE threshold's narrower range (RSRP 0-97, RSRQ 0-34) is not checked: the AVP does not say which RAT it is for |
| Event-Threshold-RSRQ | TS 32.422 5.10.7 Event Threshold for Event A2 | TS 32.422 V19.7.0 5.10.7 | an integer 0 to 127 | partial | an LTE threshold's narrower range (RSRP 0-97, RSRQ 0-34) is not checked: the AVP does not say which RAT it is for |
| Positioning-Method | TS 32.422 5.10.19 Positioning Method | TS 32.422 V19.7.0 5.10.19 | octet 1 bits 8-3 (spare) 000000 | partial | bit 2, spare in NR, is E-Cell ID in LTE, and the AVP does not say which RAT it is for |
| Measurement-Quantity | TS 32.422 5.10.15 Measurement Quantity | TS 32.422 V19.7.0 5.10.15 | at most one bit of octet 1 set | full | bits 8-4 are reserved, not refused, since the clause does not say they are not sent |
| Event-Threshold-Event-1F | TS 32.422 5.10.13 Event Threshold for Event 1f | TS 32.422 V19.7.0 5.10.13 | an integer -120 to 165 | partial | the narrower range of the measurement quantity (CPICH RSCP -120..-25, Ec/No -24..0, pathloss 30..165) is not checked: it is another AVP's |
| Event-Threshold-Event-1I | TS 32.422 5.10.14 Event Threshold for Event 1i | TS 32.422 V19.7.0 5.10.14 | an integer -120 to -25 | full |  |
| SGs-MME-Identity | TS 23.003 19.4.2.4 MME node FQDN | TS 23.003 V19.8.0 19.4.2.4; TS 23.003 V19.8.0 19.2 | mmec<MMEC>.mmegi<MMEGI>.mme.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org (MMEC 2 hexadecimal digits, MMEGI 4 hexadecimal digits, MNC 3 digits, MCC 3 digits), in any case | full |  |
| Coupled-Node-Diameter-ID | TS 23.003 19.4.2 MME or SGSN node FQDN | TS 23.003 V19.8.0 19.4.2.4; TS 23.003 V19.8.0 19.4.2.6; TS 23.003 V19.8.0 19.2 | mmec<MMEC>.mmegi<MMEGI>.mme.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org or nri-sgsn<NRI>.rac<RAC>.lac<LAC>.rac.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org (MMEC 2 hexadecimal digits, MMEGI 4 hexadecimal digits, MNC 3 digits, MCC 3 digits, NRI 4 hexadecimal digits, RAC 4 hexadecimal digits, LAC 4 hexadecimal digits), in any case | full |  |
| eDRX-Cycle-Length-Value | TS 24.008 10.5.5.32 eDRX value | TS 24.008 V19.5.0 10.5.5.32 | every 4-bit value is valid, an undefined one read as 0000; nothing to refuse | full | the octet carrying the field is held to TS 29.272's own length and bits rules instead |
| Paging-Time-Window-Length | TS 24.008 10.5.5.32 Paging Time Window | TS 24.008 V19.5.0 10.5.5.32 | every 4-bit value is defined; nothing to refuse | full | the octet carrying the field is held to TS 29.272's own length and bits rules instead |
| 5QI | TS 23.501 5QI | TS 23.501 V19.9.0 5.7.2.1 | nothing | none | the document gives no range: beside the standardized values a 5QI may be a pre-configured or dynamically assigned one |
| Event-Threshold-SINR | TS 32.422 5.10.7 Event Threshold for Event A2 | TS 32.422 V19.7.0 5.10.7 | an integer 0 to 127 | partial | an LTE threshold's narrower range (RSRP 0-97, RSRQ 0-34) is not checked: the AVP does not say which RAT it is for |
| Collection-Period-M7-NR | TS 32.422 5.10.35 Collection Period M7 in NR | TS 32.422 V19.7.0 5.10.35 | an integer 1 to 60 | full |  |
| NR-Cell-Global-Identity | TS 29.002 17.7.8 NR-CGI | TS 29.002 V19.1.0 17.7.8; TS 38.413 V19.4.0 9.3.1.7 | 8 octets; a PLMN identity in octets 1 to 3 | partial | where the 36 bits of the NR cell identity sit in the last five octets, and what the other four are, neither document says |

TS 29.229's 4 name 4 entries, of which 1 checks something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| User-Data | TS 29.228 E IMSSubscription | TS 29.228 V19.2.0 7.7; TS 29.228 V19.2.0 Annex E | nothing | none | an XML document the schema of Annex E defines: no shape of the registry reads XML |
| Wildcarded-Public-Identity | TS 23.003 13.5 Wildcarded PSI | TS 23.003 V19.8.0 13.5 | nothing | none | no shape of the registry reads a URI, nor a regular expression |
| Wildcarded-IMPU | TS 23.003 13.4A Wildcarded Public User Identity | TS 23.003 V19.8.0 13.4A; TS 23.003 V19.8.0 13.5 | nothing | none | as Wildcarded-Public-Identity's |
| Framed-IPv6-Prefix | RFC 3162 2.3 Framed-IPv6-Prefix | RFC 3162 (August 2001) 2.3 | as TS 29.212's | partial | as TS 29.212's |

TS 29.329's 3 name 3 entries, of which 2 check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| User-Data | TS 29.328 C Sh-Data | TS 29.328 V19.2.0 Annex C; TS 29.328 V19.2.0 Annex D | nothing | none | an XML document the schema of Annex D defines: no shape of the registry reads XML |
| Call-Reference-Number | TS 29.002 17.7.3 CallReferenceNumber | TS 29.002 V19.1.0 17.7.3 | 1 to 8 octets | full | the octets take any value: the type says nothing more of them |
| AS-Number | TS 29.002 17.7.8 ISDN-AddressString | TS 29.002 V19.1.0 17.7.3; TS 29.002 V19.1.0 17.7.8 | 1 to 9 octets; octet 1 bit 8 (extension, 1 for no extension) 1; octets 2 on TBCD digits (0-9, *, #, a, b, c), '1111' filling only the last octet's bits 8-5 | full | the nature of address and numbering plan values the type marks reserved are not refused, since it does not say they are not sent |

TS 29.273's 11 name 11 entries, of which 9 check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| ANID | TS 24.302 8.1.1 Access Network Identity | TS 24.302 V19.0.0 8.1.1.1; TS 24.302 V19.0.0 8.1.1.2 | nothing | none | no shape of the registry bounds a text's octets, and a prefix the tables do not name is 'Not defined', not refused: NOTE 6 leaves further prefixes to be defined |
| Full-Network-Name | TS 24.302 8.2.5.1 Full name value | TS 24.302 V19.0.0 8.2.5.1; TS 24.008 V19.5.0 10.5.3.5a | at least 1 octet; octet 1 bit 8 (ext) 1 | partial | the coding scheme's reserved values 010 to 111 are not refused, since the clause does not say they are not sent, and the text string, with the spare bits its last octet holds, is not decoded |
| Short-Network-Name | TS 24.302 8.2.5.2 Short name value | TS 24.302 V19.0.0 8.2.5.2; TS 24.008 V19.5.0 10.5.3.5a | at least 1 octet; octet 1 bit 8 (ext) 1 | partial | as Full-Network-Name's |
| MIP-FA-RK | TS 33.402 9.2.1.2.2 FA-RK | TS 33.402 V19.0.0 9.2.1.2.2 | 20 octets | full | a key: any value |
| MIP-FA-RK-SPI | TS 33.402 9.2.1.2.2 FA-RK-SPI | TS 33.402 V19.0.0 9.2.1.2.2 | nothing | none | a derived index: the clause steps it clear of the other active SPIs and of the top of the range, which a single message cannot show |
| WLCP-Key | TS 33.402 A.3 WLCP key | TS 33.402 V19.0.0 A.3; TS 33.402 V19.0.0 A.1; TS 33.220 V19.1.0 B.2.0 | 32 octets | full | a key: any value |
| Location-Information | RFC 5580 4.2 Location-Information | RFC 5580 (August 2009) 4.2 | 21 to 251 octets | partial | the Code and Entity are not refused, each a registry's (sections 8.2 and 8.4), nor the Method, an IANA-registered token, checked; the times take any value |
| Location-Data | RFC 5580 4.3 Location-Data | RFC 5580 (August 2009) 4.3 | at least 3 octets | partial | the location is not checked: its profile is the Code of another AVP, Location-Information, and its layouts are RFC 4776's and RFC 3825's |
| Operator-Name | RFC 5580 4.1 Operator-Name | RFC 5580 (August 2009) 4.1 | 2 to 253 octets | partial | the Namespace ID is not refused, further identifiers being registered with IANA beside the section's four, '0' to '3' (section 8.1); the name's form in each namespace is not checked: no shape reads a text's form by a field's value |
| Location-Information (an Access-Network-Info's) | TS 29.273 5.2.3.24 Location-Information | TS 29.273 V19.2.0 5.2.3.24; RFC 5580 (August 2009) 4.2 | 21 to 251 octets; octet 3 (Code) 00000000 | partial | as RFC 5580's: the Entity, a registry's, is not refused, nor the Method checked |
| Operator-Name (an Access-Network-Info's) | TS 29.273 5.2.3.24 Operator-Name | TS 29.273 V19.2.0 5.2.3.24; RFC 5580 (August 2009) 4.1 | 2 to 253 octets; octet 1 (Namespace ID) '1' or '2' | partial | the realm's or MCC and MNC's form is not checked: no shape reads a text's form by a field's value |

TS 29.212's 5 name 5 entries, all of which check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| RAN-NAS-Release-Cause | TS 29.274 8.103 RAN/NAS Cause | TS 29.274 V19.6.0 8.103 | at least 2 octets | partial | that a Diameter or IKEv2 cause takes two octets is not checked: no shape ties a length to a field's value; the protocol types 6 to 15 are spare, not refused, since the clause does not say they are not sent, and the cause type and value take any value |
| Presence-Reporting-Area-Elements-List | TS 29.274 8.108 Presence Reporting Area Action | TS 29.274 V19.6.0 8.108 | at least 6 octets | partial | that the elements' octets add up to the counts is not checked: no shape sums them; the spare bits of octets 10 to 14 are the ones TS 29.274 clause 8.1 says are sent as 0 and not evaluated by the receiver, and each count's own bits bound it at 15 or 63 |
| Presence-Reporting-Area-Identifier | TS 29.274 8.109 PRA Identifier | TS 29.274 V19.6.0 8.109; TS 23.003 V19.8.0 19.10 | 3 octets | full | the identifier takes any value, its most significant bit telling a UE-dedicated area from a core network predefined one |
| Framed-IPv6-Prefix | RFC 3162 2.3 Framed-IPv6-Prefix | RFC 3162 (August 2001) 2.3 | 2 to 18 octets; octet 1 (Reserved) 00000000; octet 2 (Prefix-Length) 00000000 to 10000000 | partial | that the bits beyond the prefix length are zero is not checked: no shape reads a length from a field |
| Framed-IPv6-Prefix (an Sd CCR's) | TS 29.212 5b.4.0 Framed-IPv6-Prefix | TS 29.212 V19.1.0 5b.4.0; RFC 3162 (August 2001) 2.3 | 18 octets; octet 1 (Reserved) 00000000; octet 2 (Prefix-Length) 10000000 | full | the address takes any value |


TS 29.214's 6 name 6 entries, of which 5 check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| NID | TS 23.003 12.7.1 NID | TS 23.003 V19.8.0 12.7.1 | nothing | none | the clause gives the NID as 11 hexadecimal digits, and neither it nor TS 29.214 clause 5.3.68 says how an OctetString carries them, as 11 characters or packed in 44 bits |
| 5GMM-Cause | TS 24.501 9.11.3.2 5GMM cause | TS 24.501 V19.8.0 9.11.3.2 | an integer 0 to 65535 | partial | whether the Unsigned32 carries the cause value alone or the element's two octets with its IEI the clauses do not say, so only that it fits in two octets is checked; a value table 9.11.3.2.1 does not name is read as 'protocol error, unspecified', not refused |
| 5GSM-Cause | TS 24.501 9.11.4.2 5GSM cause | TS 24.501 V19.8.0 9.11.4.2 | an integer 0 to 65535 | partial | as 5GMM-Cause's; a value table 9.11.4.2.1 does not name is read as 'Request rejected, unspecified' |
| NGAP-Group | TS 38.413 9.4.5 Cause | TS 38.413 V19.4.0 9.4.5 | an integer 0 to 4 | full | the CHOICE's choice-Extensions holds no IE in this edition, so the five groups 0 to 4 are all |
| Framed-IPv6-Prefix | RFC 3162 2.3 Framed-IPv6-Prefix | RFC 3162 (August 2001) 2.3 | as TS 29.212's | partial | as TS 29.212's |
| Framed-IPv6-Prefix (the AF's) | TS 29.214 5.4.0 Framed-IPv6-Prefix | TS 29.214 V19.3.0 5.4.0; RFC 3162 (August 2001) 2.3 | 18 octets; octet 1 (Reserved) 00000000; octet 2 (Prefix-Length) 10000000 | full | the address takes any value |

TS 32.299's 8 name 8 entries, of which 3 check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| Bearer-Capability | TS 29.078 5.1 BearerCapability | TS 29.078 V19.0.0 5.1; TS 29.078 V19.0.0 5.5 | 2 to 11 octets | length | the User Service Information's fields are ETSI EN 300 356-1's, a document the corpus does not hold, and are not read |
| Location-Estimate | TS 23.032 7 Geographical area description | TS 23.032 V19.0.0 7.2; TS 23.032 V19.0.0 7.3.1 | at least 7 octets | partial | the shape's own layout and length are not checked: the AVP may carry any of them; the type codes table 2a reserves are not refused, since the clause does not say they are not sent |
| PDN-Connection-Charging-ID | TS 29.061 16.4.7.2 3GPP-Charging-Id | TS 29.061 V19.1.0 16.4.7.2 | a 32-bit charging identifier: every value of the Unsigned32 | full |  |
| Radio-Frequency | TS 36.331 6.3.4 ARFCN-ValueEUTRA-r9 | TS 36.331 V19.4.0 6.3.4; TS 36.331 V19.4.0 8.1 | nothing | none | the clause gives an ASN.1 type, and clause 8.1's unaligned PER is the transfer syntax of RRC PDUs: neither it nor TS 32.299 clause 7.2.160A says by which rules the OctetString encodes the value |
| Radio-Parameter-Set-Values | TS 36.331 9.3.2 SL-Preconfiguration-r12 | TS 36.331 V19.4.0 9.3.2; TS 36.331 V19.4.0 8.1 | nothing | none | the clause gives an ASN.1 type, which no shape of the registry decodes, and neither it nor TS 32.299 clause 7.2.160C says by which encoding rules the OctetString carries it |
| SM-User-Data-Header | TS 23.040 9.2.3.24 User-Data-Header | TS 23.040 V19.0.0 9.2.3.24 | at least 1 octet | length | whether the AVP carries the Length of User Data Header octet before the information elements neither document says, so the lengths the header's fields give are not checked; an identifier the clause reserves is skipped by the receiver, not refused |
| WLAN-Operator-Name | TS 23.003 19.8 TWAN Operator Name | TS 23.003 V19.8.0 19.8 | nothing | none | no shape of the registry reads a domain name's labels, their characters and how each begins and ends |
| Nr-Cgi | TS 23.003 19.6A NCGI | TS 23.003 V19.8.0 19.6A | nothing | none | the clause gives the NCGI as a PLMN identity and 36 bits, and neither it nor TS 32.299 clause 7.2.254 says how a UTF8String spells them |

TS 29.338's 9 name 4 entries, of which 3 check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| SM-RP-SMEA | TS 23.040 9.1.2.5 Address fields | TS 23.040 V19.0.0 9.1.2.5 | 2 to 12 octets | length | the Type-of-Address is not checked: a receiver reads its reserved values as Unknown, and the octets the clause draws are a figure; that the Address-Length counts the Address-Value's semi-octets is not checked: no shape ties a length to a field |
| MME-Absent-User-Diagnostic-SM, MSC-, SGSN-, SMSF-3GPP-, SMSF-Non-3GPP- and Absent-User-Diagnostic-SM | TS 23.040 3.3.2 Reason for absence | TS 23.040 V19.0.0 3.3.2 | an integer 0 to 255 | full | the values 14 to 255 the table reserves are not refused, since it does not say they are not sent |
| SM-RP-UI | TS 23.040 9.2.2 TPDU | TS 23.040 V19.0.0 9.2.2; TS 23.040 V19.0.0 9.2.3.1 | at least 1 octet | length | the PDU's type and fields are not checked: what a TP-MTI value means turns on the direction, which the AVP does not carry, and a receiver reads the reserved one as an SMS-DELIVER |
| HSS-ID | TS 23.003 5.3 HSS-ID | TS 23.003 V19.8.0 5.3 | nothing | none | no shape of the registry bounds a text's digits |

TS 29.128's 10 name 10 entries, of which 5 check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| S1AP-Cause | TS 36.413 9.2.1.3 Cause | TS 36.413 V19.2.0 9.3.4 | nothing | none | how many values a cause has turns on its group, which another AVP (Cause-Type) carries, and every group's ENUMERATED is extensible, so no bound holds of each |
| RANAP-Cause | TS 25.413 9.2.1.4 Cause | TS 25.413 V19.0.0 9.3.4 | an integer 1 to 512 | partial | value 256, which the module's comment says 'shall not be used', is not refused: no shape leaves out one value of a range; a value its group's INTEGER names no cause for is not refused either, since the groups leave room for causes to come |
| BSSGP-Cause | TS 48.018 11.3.8 Cause | TS 48.018 V19.0.0 11.3.8 | an integer 0 to 255 | full | a value the table does not list is treated as 'protocol error - unspecified', not refused |
| GMM-Cause | TS 24.008 10.5.5.14 GMM cause | TS 24.008 V19.5.0 10.5.5.14 | an integer 0 to 255 | full | a value table 10.5.147 does not name is read as 'Protocol error, unspecified', not refused |
| SM-Cause | TS 24.008 10.5.6.6 SM cause | TS 24.008 V19.5.0 10.5.6.6; TS 24.008 V19.5.0 10.5.6.6A | an integer 0 to 255 | full | a value table 10.5.157 does not name is read as another, not refused |
| Extended-PCO | TS 24.301 9.9.4.26 Extended protocol configuration options | TS 24.301 V19.8.0 9.9.4.26; TS 24.008 V19.5.0 10.5.6.3A; TS 24.008 V19.5.0 10.5.6.3 | 1 to 65535 octets; octet 1 bit 8 (ext) 1 | partial | the spare bits, which the receiver ignores (TS 24.008 clause 10.5), the configuration protocol and the protocol and container entries are not checked: no shape walks a list of entries |
| Uplink-Number-Of-Packets-Allowed, Number-Of-Additional-Exception-Reports, Downlink-Number-Of-Packets-Allowed | TS 29.274 8.38 (the field of that name) | TS 29.274 V19.6.0 8.38 | 4 octets the Unsigned32 carries whole: every value | full |  |
| APN-Rate-Control-Status-Validity-Time | TS 29.274 8.38 APN Rate Control Status validity Time | TS 29.274 V19.6.0 8.38 | 8 octets the Unsigned64 carries whole: every value | full |  |

RFC 8506's 4 name 4 entries, of which 2 check something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| User-Equipment-Info-IMEISV | TS 23.003 6.2.2 IMEISV | TS 23.003 V19.8.0 6.2.2 | nothing | none | the clause gives the IMEISV as 16 decimal digits, and neither it nor RFC 8506 clause 8.53 says how an OctetString carries them, as 16 characters or packed two to an octet |
| User-Equipment-Info-MAC | RFC 5777 4.1.7.8 MAC-Address | RFC 5777 (February 2010) 4.1.7.8 | 6 octets | full | the address takes any value |
| User-Equipment-Info-ModifiedEUI64 | RFC 4291 2.5.1 Modified EUI-64 | RFC 4291 (February 2006) 2.5.1 | 8 octets | full | the identifier takes any value, its 'u' bit set or not |
| User-Equipment-Info-IMEI | TS 23.003 6.2.1 IMEI | TS 23.003 V19.8.0 6.2.1 | nothing | none | the clause gives the IMEI as 15 decimal digits, and neither it nor RFC 8506 clause 8.57 says how an OctetString carries them, as 15 characters or packed two to an octet |

TS 29.061's 21 name 19 entries, of which 16 check something; 13 are the
document's own layouts, clause 16.4.7.2's sub-attributes' value fields and
Gmb's and SGmb's AVPs, three of them (3GPP-RAT-Type, 3GPP-User-Location-Info
and 3GPP-Secondary-RAT-Usage) named only in the document's own NASREQ
AA-Request and Accounting-Request, which carry the values the clause says do
not apply for the present specification:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| 3GPP-NSAPI | TS 29.061 16.4.7.2 3GPP-NSAPI | TS 29.061 V19.1.0 16.4.7.2 | one hexadecimal digit, in any case | full | the GGSN's range 05 to 0F is a 'should', not checked |
| 3GPP-Charging-Characteristics | TS 29.061 16.4.7.2 3GPP-Charging-Characteristics | TS 29.061 V19.1.0 16.4.7.2 | four hexadecimal digits, in any case | full | the characteristics take any value: they are TS 29.060's and TS 29.274's IE's |
| 3GPP-RAT-Type (the document's own AA-Request and Accounting-Request) | TS 29.061 16.4.7.2 3GPP-RAT-Type | TS 29.061 V19.1.0 16.4.7.2 | 1 octet; octet 1 (RAT) 0 to 50 or 59 to 255 | full | the values the clause marks spare are not refused, since it does not say they are not sent |
| 3GPP-User-Location-Info (the document's own AA-Request and Accounting-Request) | TS 29.061 16.4.7.2 3GPP-User-Location-Info | TS 29.061 V19.1.0 16.4.7.2 | at least 1 octet; octet 1 (Geographic Location Type) 0 to 134 or 140 to 255 | partial | the location is not checked: its coding turns on the node and on the type, which no shape reads; the spare types are not refused, since the clause does not say they are not sent |
| 3GPP-Packet-Filter | TS 29.061 16.4.7.2 3GPP-Packet-Filter | TS 29.061 V19.1.0 16.4.7.2 | at least 4 octets; octet 4 (Direction) 0 to 2 | partial | the contents are not checked: no shape walks a list of typed components, nor ties octet 3's length to the octets after it |
| 3GPP-Secondary-RAT-Usage (the document's own Accounting-Request) | TS 29.061 16.4.7.2 3GPP-Secondary-RAT-Usage | TS 29.061 V19.1.0 16.4.7.2 | at least 1 octet; octet 1 bits 4-1 (RAT) 0000 or 0100 to 1111; octet 1 bit 5 (SESS) 0 | partial | the usage data report after octet 1 is not checked: the clause's 'Length=28' and TS 29.274 clause 8.132's report disagree by an octet; the RAT values 5 to 15 and bits 6 to 8, spare and reserved, are not refused, since the clause does not say they are not sent |
| 3GPP-UE-Local-IP-Address | TS 29.061 16.4.7.2 3GPP-UE-Local-IP-Address | TS 29.061 V19.1.0 16.4.7.2 | 5 to 17 octets; octet 1 (IP Type) 1 or 2 | partial | that the address takes 4 octets with IP Type 1 and 16 with IP Type 2, and no length between, is not checked: no shape ties a length to a field's value |
| 3GPP-IPv6-DNS-Servers | TS 29.061 16.4.7.2 3GPP-IPv6-DNS-Servers | TS 29.061 V19.1.0 16.4.7.2 | 16 to 240 octets; octets 1 on IPv6 addresses of 16 octets each | full | the addresses take any value |
| 3GPP-UE-Source-Port | TS 29.061 16.4.7.2 3GPP-UE-Source-Port | TS 29.061 V19.1.0 16.4.7.2 | 3 octets; octet 1 (Source Port Type) 1 or 2 | full | the port number takes any value |
| MBMS-Service-Area | TS 29.061 17.7.6 MBMS-Service-Area | TS 29.061 V19.1.0 17.7.6; TS 23.003 V19.8.0 15.3 | octets 2 on MBMS service area codes of 2 octets each, as many as the number in octet 1 plus 1, no two alike | full | the codes take any value, 0 the whole PLMN |
| MBMS-Session-Duration | TS 29.061 17.7.7 MBMS-Session-Duration | TS 29.061 V19.1.0 17.7.7 | 3 octets; octet 1 bit 8 to octet 3 bit 8 (seconds) 0 to 86400; octet 3 bits 7-1 (days) 0 to 18 | full | all zeros, an indefinite duration, is among the values |
| RAI | TS 29.061 17.7.12 RAI | TS 29.061 V19.1.0 17.7.12 | `<MCC><MNC><LAC><RAC>` (MCC 3 digits, MNC 2 or 3 digits, LAC 4 hexadecimal digits, RAC 2 hexadecimal digits), in any case | full | the codes take any value |
| MBMS-Cell-List | TS 29.061 20.5a.12 MBMS-Cell-List | TS 29.061 V19.1.0 20.5a.12; TS 29.274 V19.6.0 8.21.5 | 9 to 28674 octets; octet 1 bits 8-5 (Number of ECGI codes) 0000; octets 3 on ECGIs of 7 octets each, as many as the number in octets 1 to 2 plus 1, each a PLMN identity in its octets 1 to 3 | full | each ECGI's spare bits are the ones TS 29.274 clause 8.1 says are sent as 0 and not evaluated by the receiver; the E-UTRAN cell identities take any value |
| 3GPP-CAMEL-Charging-Info | TS 29.060 7.7.54 CAMEL Charging Information Container | TS 29.060 V19.0.0 7.7.54 | nothing | none | the container holds TS 32.298's CAMELInformationPDP in its ASN.1 encoding, tag and length included, which no shape of the registry decodes |
| TWAN-Identifier | TS 29.274 8.100 TWAN Identifier | TS 29.274 V19.6.0 8.100 | at least 2 octets; octet 2 (SSID Length) 00000000 to 00100000 | partial | the fields the flags make present, and that the lengths add up to the payload's, are not checked: no shape reads a length or a flag from a field; the spare bits of octet 5, the payload's first, are the ones TS 29.274 clause 8.1 says are sent as 0 and not evaluated by the receiver |
| TMGI | TS 24.008 10.5.6.13 Temporary Mobile Group Identity | TS 24.008 V19.5.0 10.5.6.13 | nothing | none | the element is a type 4 information element of 5 to 8 octets, and neither it nor TS 29.061 clause 17.7.2 says whether the AVP carries its IEI and length octets or its contents alone |
| Required-MBMS-Bearer-Capabilities | TS 24.008 10.5.6.14 MBMS bearer capabilities | TS 24.008 V19.5.0 10.5.6.14 | nothing | none | the element's octets are binary, and neither it nor TS 29.061 clause 17.7.3, which types the AVP UTF8String and calls its content UTF-8 encoded, says how a UTF8String spells them |
| Additional-MBMS-Trace-Info | TS 29.060 7.7.68 Additional MBMS Trace Info | TS 29.060 V19.0.0 7.7.68 | 8 octets | length | the fields are not placed: figure 7.7.68.1 numbers Trace Reference2 octets 4 to 6 and the Trace Recording Session Reference no octets of its own, so where each field sits is not certain; the Trace Activity Control's reserved values would not be refused, since the figure does not say they are not sent |
| MBMS-Time-To-Data-Transfer | TS 48.018 11.3.92 Time to MBMS Data Transfer | TS 48.018 V19.0.0 11.3.92 | 1 octet | full | every value of the octet is a time, 1 to 256 seconds |

TS 29.173's 1 names 1 entry, which checks something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| LMSI | TS 23.003 2.5 LMSI | TS 23.003 V19.8.0 2.5 | 4 octets; octets 1 to 4 (LMSI) 0x00000001 to 0xffffffff | full | any value but zero, which the clause reserves for an LMSI the VLR is not to interpret |

RFC 5447's 1 names 1 entry, its own section's layout, which checks
something:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| MIP6-Home-Link-Prefix | RFC 5447 4.2.4 MIP6-Home-Link-Prefix | RFC 5447 (February 2009) 4.2.4 | 17 octets; octet 1 (Prefix length) 00000000 to 10000000 | partial | that the bits beyond the prefix length are zero is not checked: no shape reads a length from a field |

RFC 5580's 7 name 7 entries, all of which check something, the RADIUS
attribute's value field each AVP carries, its Type and Length octets left
out (TS 29.273's own, narrower, readings of three of them are in its table
above):

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| Operator-Name | RFC 5580 4.1 Operator-Name | RFC 5580 (August 2009) 4.1 | 2 to 253 octets | partial | as TS 29.273's table gives it |
| Location-Information | RFC 5580 4.2 Location-Information | RFC 5580 (August 2009) 4.2 | 21 to 251 octets | partial | as TS 29.273's table gives it |
| Location-Data | RFC 5580 4.3 Location-Data | RFC 5580 (August 2009) 4.3 | at least 3 octets | partial | as TS 29.273's table gives it |
| Basic-Location-Policy-Rules | RFC 5580 4.4 Basic-Location-Policy-Rules | RFC 5580 (August 2009) 4.4 | at least 10 octets; octet 1 bit 7 to octet 2 bit 1 (reserved) 0 | partial | the Retention Expires, an NTP timestamp, takes any value, and the Note Well's URI is not checked: no shape reads a URI |
| Extended-Location-Policy-Rules | RFC 5580 4.5 Extended-Location-Policy-Rules | RFC 5580 (August 2009) 4.5 | at least 2 octets | length | the URI is not checked: no shape reads a URI |
| Location-Capable | RFC 5580 4.6 Location-Capable | RFC 5580 (August 2009) 4.6 | 4 octets | full | a bit the section does not name is a capability the IANA registry (section 8.3) may add, not refused |
| Requested-Location-Info | RFC 5580 4.7 Requested-Location-Info | RFC 5580 (August 2009) 4.7 | 4 octets | full | a bit the section does not name is one the IANA registry (section 8.6) may add, not refused |

RFC 4004's 2 name 2 entries, both of which check something, RFC 3344's
Mobile IPv4 messages, the document's [MOBILEIP], which MIP-Reg-Request and
MIP-Reg-Reply carry:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| MIP-Reg-Request | RFC 3344 3.3 Registration Request | RFC 3344 (August 2002) 3.3 | at least 24 octets; octet 1 (Type) 1 | partial | the extensions are not walked: no shape reads a list of typed extensions; the r and x bits are "Sent as zero; ignored on reception", not refused; the other fields take any value |
| MIP-Reg-Reply | RFC 3344 3.4 Registration Reply | RFC 3344 (August 2002) 3.4 | at least 20 octets; octet 1 (Type) 3 | partial | the extensions are not walked: no shape reads a list of typed extensions; the Code is not refused, a value the section's lists do not name being one to come; the other fields take any value |

RFC 4072's 2 name 1 entry, which checks something, RFC 3748's EAP packet,
which EAP-Payload and EAP-Reissued-Payload carry:

| AVP | Element | Read | Checked | Depth | Not checked |
|---|---|---|---|---|---|
| EAP-Payload, EAP-Reissued-Payload | RFC 3748 4 EAP packet | RFC 3748 (June 2004) 4, 4.1, 4.2; RFC 4072 (August 2005) 3.1 | at least 4 octets, or none; octets 3 to 4 (Length) at least 4 and at most the octets held; at least 5 where octet 1 (Code) is 1 or 2, 4 where it is 3 or 4 | partial | a payload of no octets is RFC 4072's EAP-Start and is not read; the Code is not refused, RFC 5296 having added Codes 5 and 6 to RFC 3748's 1 to 4, whose Length is not bounded further, nor is the Type a Request or Response begins its Data with read, the Data's layout being the Code's and the Type's |

## Reading them

- The model: `Avp.constraints` holds what the reading document read of the
  AVP wherever it appears, or else its origin's, as value tables are; a
  document's rules on an AVP it re-uses make its reading one of its own,
  read through it, so they hold where that document reads the AVP;
  `Grouped.member_constraints` what it read of the grouped AVP's members,
  and the origin's of the members it does not read, the origin's own print
  holding its kin's blocks within the AVP ([Precedence](#precedence));
  `Message.constraints` what it read of the command's members.
  ([Precedence](#precedence) says which document's rules hold where.)
  `Model.constraints(reference)` lists a document's. Each is a
  `model.Constraint` with its `readings` (`ast.Reading`: quotes and rules),
  clause, page, table and `versions`
  ([consumers.md](consumers.md#interpreted-constraints)).
- The dictionary: `constraints[]` holds those on the AVPs the selection
  reaches, each naming the readings carrying it in `avp_ids`; a command's own
  `constraints` its members'
  ([consumers.md](consumers.md#the-dictionary)).
- The export: an Interpreted Constraints block has `interpreted`, the
  `avp_target` its `; AVP:` line links to, and `readings`, each quote and
  rule at its line, and one on another document's command its
  `command_target`, which that command's Message block lists in
  `constrained_by` ([website.md](website.md#blocks)).
- The linter's `constraint-*` rules report a block naming what the file does
  not hold, a rule the AVP's type cannot meet, a value or bit no table names,
  and rules that cannot all hold
  ([linter.md](linter.md#interpreted-constraints)).
- The Wireshark plugin checks lengths, ranges, exclusions, the codecs, an
  `element` as far as its registry entry does, `bits`, `members` and `unique`
  rules, and the predicates, `values` and `equals` rules whose names
  resolve, those reading the request against the request the capture holds;
  a `default` breaks nothing on the wire
  ([wireshark-plugin.md](wireshark-plugin.md#what-it-checks)).

## Precedence

A rule belongs to the document whose clause it reads, and holds where that
document's reading reaches: a block on a command, the command's print; a block
within a grouped AVP, that AVP wherever the document reads it; a block with no
scope, the AVP wherever the document reads it. A document reading an AVP or
grouped AVP another defines reads the origin's rules with it, unless it reads
that AVP itself, in the same scope: its blocks on the AVP with no scope set
aside the origin's with no scope, and its blocks on a member within the grouped
AVP the origin's on that member. So RFC 6733's reading of
Vendor-Specific-Application-Id's Auth-Application-Id holds in TS 32.299, which
reads only its Vendor-Id there, and a document that says otherwise of an AVP
than its origin does writes its own reading of it, which is the one checked
where it reads the AVP. A block within a grouped AVP reaches the AVP of its code
and vendor as another document prints it again: as each document its own is
built on (`; Bases:`) or names the origin of the AVP prints it, RFC 4006's
Tariff-Change-Usage within Multiple-Services-Credit-Control holding in TS
32.299's print, and as the document built on its own prints it where its own
defines no command, an extension of another's AVPs, which every command
carrying the AVP carries its members to: RFC 8581's SourceID within OC-OLR
holds in RFC 7683's OC-OLR, the one the applications re-use. Of the blocks on
a member, the print's own document's hold, then its bases' in order, then its
extensions', each setting the next aside; an extension of an extension is not
reached. A block within a grouped AVP for one application
(`; Application-ID:`) holds in that application's messages alone, and sets the
origin's rules on the member aside as one for every application does. A block
holding in every answer or request (`; Messages:`) holds in each command of a
document built on its own, relays', proxies' and redirect agents' answers among
them, unless the command's document reads the AVP in a block of its own on the
command, which sets it aside there: RFC 6733's Session-Id echo of section 6.2
holds in S6a's ULA, and its ACA reads Session-Id in clause 9.7.2 instead. An
answer with the E bit set holds the rules that read no request, since its
`<answer-message>` answers any. A block on a command never reaches another
document's print of it: RFC 6733's rules on its STR bind no application's own
Session-Termination-Request.

A document printing no command of a name, whose information-element tables
describe another document's (TS 29.228's procedures, whose tables map TS
29.229's Cx commands, `; From: TS29.229`), is its companion: a block of its
own naming the command (`; Command:`) holds on the print the model finds for
its tables, the release's copy the corpus pairs it with as it resolves the
table's citation (TS 29.228 V18.0.0's on TS 29.229 V18.1.0's), as if the
protocol document had written it, and cites the companion's clause, table,
page and quotes. The two documents are one specification in two parts: their
blocks on an AVP in the command both hold, the companion's beside the protocol
document's whatever their clauses, and the companion's counts as the protocol
document's own against a base's `; Messages:` rule, setting it aside on that
AVP in that command as an own block does. A companion's block saying exactly
what a protocol document's block on the AVP in the command says is reported
by the linter (`constraint-duplicate`), and rules of the two that cannot all
hold, beside the protocol document's on the AVP wherever read, are a
contradiction. Another document printing the command (3GPP2 X.S0013-006's Cx)
takes none of them: its tables describe its own. A companion's block with no
scope reaches no message, the companion reading its AVPs in none of its own.

A block on a path within a command (`; Command:` with `; Within: G1/…/Gn`)
adds to every rule holding at its place and sets none aside: the grouped
AVP's own blocks on the member, an origin's, base's, extension's or
companion's, a block with no scope, a `; Messages:` rule. It holds on the
member of Gn where Gn sits under G(n-1), …, G1 in the command's top level,
each matched by identity as the plugin validates it there, in the command's
own print (never its `<answer-message>`), every one of them framing as
AVPs; not on Gn reached otherwise, nor in another print of Gn. In every
scope, a step, the AVP, or a sibling, top-level or request AVP the rules
read, at any step of their paths and in their selectors' tests, that a body
admits only through its `* [ AVP ]` is read as one the body lists: in a
command's block, or a `; Messages:` one, as the AVP the block's document means
by the name, else the command's, in the reading the command's document gives
that AVP, within a grouped AVP as the one the block's own document gives it, as
the dictionary holds it (`avp_ids`, and the readings held) and the plugin and
the vectors read it. So RFC 6733 section 7.6's
`present-if not Experimental-Result` on Result-Code holds in every answer
whose body lists either or admits it so. Where a command's body has no
`* [ AVP ]` and does not list an AVP a `; Messages:` rule reads, no message
of it holds one, and the plugin leaves the rule out there (TS 29.061's STA
and ASA, clauses 17.6 and 20.4, for that rule). A step typed other than
Grouped is no grouped AVP: the merge and the linter refuse a path through it.
`unique` on a path holds among the Gn beside each other in one G(n-1) (the top
level for n = 1), there alone, also on an AVP Gn admits only through its
`* [ AVP ]`. A companion's (TS 29.228's on TS 29.229's Cx commands) holds on
the print its tables pair with the companion's release. Rules restating one
already holding there are `constraint-duplicate`, rules that cannot all hold
there `constraint-contradiction`.

Where a grouped AVP's payload does not frame as AVPs, no interpreted rule is
checked of anything it holds in that instance, at any depth: not a block on a
path, the grouped AVP's own `; Within:` blocks, `unique`, nor the members' own
blocks with no scope. A member absent from a run that does not frame is not
known to be absent.

## The interpretations file

A document's interpretations are written in `edits/interpretations/`, one
file per document named by its reference with the suffix `.dadx`:
`TS29.272.dadx`. The syntax is the `.dad` syntax
([grammar.md](grammar.md#interpretations-files)); the suffix keeps the corpus
loaders and `--with`, which read `*.dad`, from taking the file for a
document. It holds a `; Interprets:` header naming the document as its
`; Specification:` does (`3GPP TS 29.272`, `RFC 6733`), then the blocks,
in the document's clause order, so a reviewer reads it beside the
specification:

```dad
; Interprets: 3GPP TS 29.272


; Type: Interpreted Constraints
; Id: apn-configuration-non-ip-delivery
; AVP: Non-IP-Data-Delivery-Mechanism
; Within: APN-Configuration
; Section: 7.3.35
; Versions: 18.7.0..19.6.0
> The Non-IP-Data-Delivery-Mechanism shall only be present when
> Non-IP-PDN-Type-Indicator is set to TRUE (1).
    requires Non-IP-PDN-Type-Indicator = TRUE
```

- A person writes the scope (`; AVP:`, `; Within:` with `; Application-ID:`,
  `; Messages:`, or `; Command:` with `; Application-ID:`, `; Command-Section:`
  and `; Request-Section:`, `; Section:`, `; Table:`), the quotes and the rules,
  and `; Versions:`, the range the quotes were checked against, which an RFC's
  file, with no version to name, leaves out (a block naming one, or a 3GPP block
  naming none, is refused). `; Application-ID:` names the application of the
  command's print: its header's id, or where the header names none, the one the
  application scope covering its clause gives it, as TS 29.212's Gx and Gxx
  prints of CC-Request take theirs. After `; Within:` it names the application
  whose messages, by their header's id, carry the grouped AVP the rules hold in:
  where a document sets a member's value "for the SWm application" in a clause
  of each application, as TS 29.273 sets Feature-List-ID. With no scope it
  names the application whose messages carry the AVP: a sentence an interface
  states. `; Holds: format` marks a block whose quote states, in the AVP's
  definition clause, what it is wherever it goes
  ([grammar.md](grammar.md#interpreted-constraints)): RFC 8506 sections 8.52,
  8.58 and 8.64's "Exactly one AVP MUST be included", TS 29.336 section 6.4.2's
  User-Identifier "shall not be empty", and TS 29.272 section 7.3.37's QCI
  values within EPS-Subscribed-QoS-Profile, which "cannot be sent over
  S6a/S6d", with `; Application-ID: 16777251`. `; Command-Section:`
  names the clause of the command's block where the document prints the command
  more than once for one application: TS 29.273 prints Diameter-EAP-Answer for
  STa and SWd under STa's application.
- `; Id:` names the block: a kebab-case name, unique in the file, naming what
  is read (`imei-digits`), not where. The corrected file's note and the
  corrections record cite it as `TS29.272.dadx#imei-digits`, so it stays put
  when the clause is renumbered or the block moves.
- `; Page:` is not written: it is the clause's page in each copy, read from
  that copy's source as the block is merged, so one block serves the copies
  of several releases. A transcription's block on a clause the
  transcription prints no block of is the exception: it states the page,
  which nothing else gives without the PDF (below).
- `;;` comments are the author's notes; they stay in the file and do not
  reach the corrected one.

`seanchai corpus regenerate` merges the file into each corrected copy after
the document's corrections:

- Each block whose range spans the copy's release is placed after the last
  block whose clause sorts at or before its own, in the order written: a
  block reading clause 7.3.9 follows clause 7.3.8's, and one reading an
  information element's description follows its table.
- Every quote must be within one paragraph or table cell of its clause, or
  of a clause containing it (RFC 6733 clause 10 prints the symbols of clause
  10.1's table), once whitespace is collapsed, as the extractor reads it;
  an RFC's quote within one paragraph, its lines joined, a word its hyphen
  breaks across a line
  ("out-of-" over "order") joined whole, and a paragraph running on across
  a page break, its running footer and header dropped, where its last line
  before the break was filled to 72 columns and the next line keeps its
  indent. A miss fails the document, naming the
  file and line of the quote:
  `edits/interpretations/TS29.272.dadx:435: imei-digits: clause 7.3.4 does
  not print 'It should consist of 16 digits, ...'`.
- A transcription (`edits/transcriptions/`) has no extracted source, so its
  quotes are held to the text of the PDF it was copied from, which
  `seanchai corpus download --only transcribed` fetches: a clause runs from
  its outline heading's line to the next heading's, the running header
  ("ETSI TS 183 017 V3.2.1 (2010-02)") dropped and a word its hyphen breaks
  across a line joined whole, and a quote must be within the clause's text
  (`transcription.pdf_clause_texts`). Where the PDF is not downloaded the
  blocks are merged unchecked, under a warning naming the PDF. Either way
  each block's note in the corrected file ends `, quoted from the PDF`
  (`;; interpreted: (ETSI-TS183.017.dadx#flow-usage-default), quoted from
  the PDF`), and the model's, the dictionary's and the export's constraint
  say `quoted_from_pdf`, so that a consumer can tell a reading held to a
  hand transcription's PDF from one held to an extracted source. A block's
  page is the one the transcription prints for its clause. Where it prints
  no block of the clause (ETSI ES 283 034's 6.3, OMA-DDS-Charging_Data's
  6.2.77), the block states `; Page:` itself, the page the PDF prints the
  clause's heading on, as the transcription states its own; with the PDF
  downloaded another page, or none, fails the document. So the corrected
  file does not turn on whether the PDF is at hand. The transcription
  states its version, so each block names `; Versions:`.
- Merging expects the corrected file to hold every AVP a block names, one
  command of its scope's name, application and clause, the AVP in the
  command's or the grouped AVP's printed body, and no other block for the
  same AVP, scope and clause. A command the file does not print may be one
  its information-element tables name, another document's
  ([Precedence](#precedence)): there the file holds the AVP, and the
  linter, which reads that document with the corpus, holds the rest to its
  print.
- A block applies only to copies of the releases its range spans, since
  whether a clause prints a sentence is a fact of each copy. Every block
  whose range does not span a copy's release is offered to it, whatever the
  other blocks' ranges, unless a copy of the document in another release
  the corpus holds lies between the two, which the widened range would
  claim without the block being held to it. `regenerate` counts those
  whose quotes the copy prints in a warning, and with `--expand-ranges`
  merges each and widens its `; Versions:` line to the copy in the file;
  each whose quotes it does not print is reported as `not carried:` with
  the sentence the clause lacks, and stays out. Such a run reads a
  document's copies newest first, so that going back widens a block one
  release at a time. A copy of a release the corpus holds only for
  citations (TS 29.212's Release 11) is offered nothing unless the run is
  given `--offer-cited`. Release 18's copy holds 339 of TS 29.272's 350:
  six it does not read sentences Release 19 added, and five read a bit
  table Release 19 extends, a block for each release's table (`bits only`
  of ULR-Flags, MPS-Priority, Subscription-Data-Flags,
  Supported-Monitoring-Events and AIR-Flags), which merging keeps apart,
  as no clause takes two blocks on one AVP and scope.
- `corrections.json` records each block by its citation, kind `interpret`,
  with its clause and quotes
  ([corrections.md](corrections.md#the-corrections-record)).

`seanchai format` keeps the file in canonical form, comments included, and
`seanchai lint FILE.dadx` checks it: its syntax, rules, ids and clause order
as it is read, and with a corpus the `constraint-*` rules in each copy of the
document a block's range spans, as the copy would read the block merged in
place of its own ([linter.md](linter.md#interpreted-constraints)).
`seanchai corpus correct` and `corpus extract` take `--interpretations DIR`
to merge a file without its source: no quote is checked and no block is
paged.

A file of your own beside a private `--with` document is not read: write
that document's Interpreted Constraints blocks in its `.dad` itself, as any
file may hold them, with no source to hold their quotes to.

## Adding them for another document

1. Read every AVP clause of the document, and the descriptions of its
   information-element tables' C rows. Keep the source text at hand:
   `seanchai.extractor.tgpp_docx.clause_texts(docx, Path("edits/sources"))`
   gives each clause's paragraphs and cells as the quote check reads them.
2. Create `edits/interpretations/<SpecRef>.dadx` with its `; Interprets:`
   line, and for each rule a clause states write a block, in clause order:
   an `; Id:`, the AVP, its scope where the clause speaks of the AVP in a
   command or grouped AVP, the clause and table, the version read as
   `; Versions:`, and readings of the shortest quotes that state the rule.
3. Prefer `text-only` to a rule the quote does not settle. A rule depending
   on an earlier message, a feature, the node, the interface or the
   subscriber is `text-only`; so is a NOTE outside a table, which states no
   requirement. A clause pointing at another document for a layout is an
   `element`, named by its clause and name in that document. A reading
   whose quote states more than its rules check ends in `partial`.
4. Run `uv run seanchai format edits/interpretations/<SpecRef>.dadx` and
   `uv run seanchai lint edits/interpretations/<SpecRef>.dadx`, then
   `uv run seanchai corpus regenerate --spec <SpecRef>`. A quote the clause
   does not print fails the document at the quote's line.
5. A layout no codec describes needs a codec, defined with its clause in
   `ast.Codec`, `seanchai.constraints`, the plugin's `core.lua` and this
   page, with byte vectors in `tests/test_constraints.py`.
6. An element the registry lacks (`constraint-element-unknown`) needs an
   entry in `seanchai.elements`, read from the defining document, a copy
   fetched for the purpose: its sources with the edition read, its checks in
   the shapes above, its depth and what it leaves unchecked, and an example
   payload. `tests/test_elements.py` holds every entry to its example, to the
   payloads breaking it and to `core.lua`, which reads the shapes the plugin
   is generated with.

## TS 29.272

TS 29.272 V19.6.0 is read completely: every AVP clause of clause 7.3, every
row of its information-element tables stating a condition, C, O or M, the
procedure clauses for what they state of one message, clause 7.1.4's
sessions, clause 7.2.2's Vendor-Specific-Application-Id and clause 7.4's
result codes.

| | |
|---|---|
| AVP clauses (clause 7.3, not its General and Void clauses) | 247 |
| with something to declare | 124, in 151 blocks |
| with nothing to declare | 123 |
| information-element rows | 73 blocks: the 45 C rows, of which 35 state a condition, and the M and O rows stating one: the IMSI's format in 12 requests, the 3GPP Vendor-Id of 12 answers' Experimental-Result, Terminal-Information's members in ULR and ECR, the Active-APN's of an explicit APN, ULR's SF-Provisional-Indication, ULA's and AIA's Error-Diagnostic, DSR's External-Identifier, RSR's Subscription-Data and Subscription-Data-Deletion, NOR's Context-Identifier |
| procedure clauses (5.2.1.1.3, 5.2.2.1.2, 5.2.2.1.3, 5.2.3.1.2, 5.2.3.1.3, 5A.2.2.1.2, 6.2.1.2) | 17 blocks |
| session handling (7.1.4) | 54 blocks: Auth-Session-State NO_STATE_MAINTAINED, no Authorization-Lifetime or Session-Timeout, in each of S6a's 16 and S13's 2 commands |
| Vendor-Specific-Application-Id (7.2.2) | 28 blocks, `text-only`, one per command |
| result codes (7.4.3, 7.4.4) | 28 blocks, a permanent and a transient one per answer |
| blocks | 356, Release 19's copy holding 351: 109 on an AVP wherever read, 43 within a grouped AVP, 199 within a command |
| readings | 385 |

| Rules | |
|---|---|
| `encoding`, a codec | 33: `digits` 15 (12 of them the IMSI), `e164-tbcd` 6, `plmn-id` 3, `ip-address` 2, `ip-address-ipv6-prefix` (APN-Configuration's Served-Party-IP-Address), `plmn-id-prefix`, `labels`, `apn`, `plmn-domain`, `epc-plmn-domain`, `time-zone` |
| `encoding element` | 45, naming 42 entries of the registry; 39 rules checked, 6 not ([above](#elements)) |
| `length` | 24: 10 in octets, 14 in digits |
| `range` | 27: Auth-Session-State in 18 commands, Extended-Max-Requested-BW-UL and -DL, and 7 of the AVP clauses |
| `exclude` | 36: Result-Code in each of 14 answers twice, none of clause 7.4's codes no IETF document the corpus holds numbers, 6 of the AVP clauses and rows, and the Wildcard APN in a ULA's and an IDR's default APN configuration (clauses 5.2.1.1.3, 5.2.2.1.3) |
| `requires`, `present-if`, `absent-if`, `excludes` | 43, 17, 32, 14 |
| `differs` | 3: Additional-Context-Identifier and Third-Context-Identifier from Context-Identifier and from each other (clause 7.3.34) |
| `default` | 10 |
| `bits` | 31: `only` 20 (19 flags tables' "Bits not defined in this table shall be cleared", five of them a block per release, and DSR-Flags on S7a), `clear` 5 (Supported-Monitoring-Events' S6t-only bits over S6a among them), `at-most-one` 3 (DSR-Flags), `at-least-one` 2 (Preferred-Data-Mode, and PDP-Type, whose bit 1 or 8 leaves out the element's PPP), `set` (Reachability-Type) |
| `members` | 8: `at-least-one` 5 (AESE-Communication-Pattern, Monitoring-Event-Configuration, EPS-Subscribed-QoS-Profile and AMBR in an APN-Configuration of a profile, IMEI in ECR's Terminal-Information), `only` 3 (Terminal-Information in ULR, NOR and ECR) |
| `unique` | 2: Context-Identifier and Service-Selection in APN-Configuration |
| `values` | 5: Reachability-Information in Monitoring-Event-Report, Maximum-Number-of-Reports for a last known location, Error-Diagnostic's values by the experimental code in ULA and AIA |
| `absent` | 37: Authorization-Lifetime and Session-Timeout in 18 commands, MIP6-Home-Link-Prefix in S6a's MIP6-Agent-Info |
| reading the request | 9: the IDA's EPS-User-State, EPS-Location-Information and Local-Time-Zone where the IDR's IDR-Flags asks for them, its Monitoring-Event-Config-Status beside the IDR's Monitoring-Event-Configuration, no success for an IDR asking the current location alone, the ULA's and UVA's subscription data unless the request skips it, an AIA's no vectors and no success where both of the AIR's requested-info AVPs hold Re-Synchronization-Info |
| `text-only` | 75 |
| `partial` | 40 |

The text-only rules are mostly conditions on the node, the interface, an
earlier message or a feature (an information element's "shall be present if
the MME supports SMS in MME"), what an absent AVP means where that is no
value or differs between commands (MDT-User-Consent's in ULA and IDR), and
clause 7.2.2's
Vendor-Specific-Application-Id, which the sentence forbids the sending node
and the NOTE has every command format print for intermediate agents not
complying with RFC 6733, so a message captured past such an agent may hold
it rightly. A row read as an answer's rule on its request is held to a
success's answer, `Result-Code = DIAMETER_SUCCESS`, where the row says
nothing of an error's: an IDA reporting one carries no EPS-User-State
though the IDR asked for it. Where a procedure answers with a result code
an earlier error may pre-empt (DIAMETER_UNABLE_TO_COMPLY for an IDR asking
the current location alone, clause 5.2.2.1.2), the rule says no success,
not which code. The IDA's Local-Time-Zone, which clause 5.2.2.1.2 has the
MME or SGSN provide "if supported", is read where the IDR asks for it and
the answer's feature list 1 sets Local Time Zone Retrieval, bit 30.
Specific-APN-Info is read only beside the wild card APN `*`, the default
APN configuration, the one whose Context-Identifier is the profile's,
never holding it; an Item-Number in each vector where Authentication-Info
holds two of one kind, `partial`, one vector of each kind left; and
PDP-Type's Non-IP, HEX 02 beside ETSI's organisation 0 and the spare bits
1111 the element rule holds, as the two octets `f002`. Four stay
`text-only` that a single message could show, three for the vector
builder: the profile's Context-Identifier naming its default
APN-Configuration, a reference between two members, which it cannot
build and without which it builds no ULA holding a profile; a ULA's
adjacent PLMNs other than its ULR's, the builder giving both the one
PLMN; and the Ext-PDP-Address of another address family than
PDP-Address's, which as `exclude` after `if` it applies unconditionally,
building no PDP-Context with one, and as `excludes` it builds of the
family's two octets alone, no Address. The fourth is
PLMN-RAT-Usage-Control's bits against Access-Restriction-Data's, a
NOTE's, informative, whose Editor's note leaves an equivalent PLMN's RAT
restriction for further study.
Access-Restriction-Data's "Bits 11 and 12 are only used when
bit 4 is not set" says what they mean, not that they are clear. An IPv6
Served-Party-IP-Address in an APN-Configuration is the UE's prefix, its
lower 64 bits zero (`ip-address-ipv6-prefix`): the list's "IPv6
address/prefix" is what TS 24.301 clause 6.2.1 allocates, "an IPv4 address
or an IPv6 prefix or both", the static address the HSS holds a prefix
(TS 23.008 clause 2.13.39, TS 23.401 clause 5.3.1.1, TS 23.402 clause
4.7), and the next sentence calls it the prefix; that two of them are one
IPv4 and one IPv6 is not read, `partial`.

A ULR's own flags say its sender: S6a/S6d-Indicator set is an MME's, clear
an SGSN's on S6d, and Node-Type-Indicator clear a single node, so clause
7.3.7's "An SGSN shall not set this bit" and "A standalone MME shall not
set this bit" are read on ULR-Flags itself. An Active-APN without
Specific-APN-Info is an explicitly subscribed APN's, which table
5.2.1.1.1/1 has carry Service-Selection, MIP6-Agent-Info and
Visited-Network-Identifier. MIP6-Home-Link-Prefix "not used in S6a/S6d" is
read within MIP6-Agent-Info for S6a's application alone (`; Application-ID:
16777251`), so SWx's MIP6-Agent-Info, which TS 29.273 reads as TS 29.272
does, keeps its prefix; User-State's RESERVED (5), "should not be used by
MME or SGSN over S6a/S6d", likewise within MME-User-State and
SGSN-User-State.

Three sentences disagree with the document. UVA-Flags' table copies
UVR-Flags' note, "cleared by the sending MME or SGSN and discarded by the
receiving CSS", though the CSS sends the UVA: the sentence binds no sender
of the AVP and is text-only. Clause 5A.2.2.1.2 answers an S7a/S7d IDR
holding no CSG-Subscription-Data with DIAMETER_ERROR_SUBS_DATA_ABSENT,
where that IDR carries VPLMN-CSG-Subscription-Data, at least one, and the
document defines no such code: text-only. Clause 7.3.41's NOTE gives
Max-Requested-Bandwidth-UL and -DL a range from 1, where clause 7.3.2 lets
one of the UE-AMBR's two be 0: the NOTE's range is read of the extended
bandwidths alone.

## TS 29.329

TS 29.329 V19.1.0 is read completely: every AVP clause of clause 6.3, the
notes under the commands of clause 6.1, clause 6.2's sentence on its
result codes and clause 7.1's features. Its commands' information-element
tables and its procedures are TS 29.328's, read in its own file
([below](#ts-29328)), whose blocks on the commands hold on this document's
prints beside its own ([Precedence](#precedence)); none says exactly what
one of these says.
Clause 8, the Sh-ee application Release 19 adds, is left out of the
extraction as unfinished (`edits/sources/TS29.329.toml`: its application id
"xx1" under an Editor's Note, command codes TS 29.230 table 5.1/1 gives
other commands, 5004 listed as its own experimental code), so neither its
commands nor its AVPs are in the corpus, and no reading of its clauses
(Report-Period "shall be present if reportMode is \"PERIODIC\"", clause
8.3.9) can be held to a message. Release 18's copy, V18.0.0, prints every
sentence read and holds all 18 blocks.

| | |
|---|---|
| AVP clauses (clause 6.3, not its overview) | 36 |
| with something to declare | 9, in 11 blocks |
| with nothing to declare | 27 |
| notes under the commands | 2, both on a feature |
| the result codes' clause, 6.2 | 1 sentence, a block per answer |
| the features' clause, 7.1 | 1 sentence, Update-Eff-Enhance's |
| blocks | 19: 9 on an AVP wherever read, 3 within a grouped AVP, 7 within a command |
| readings | 19 |

| Rules | |
|---|---|
| `encoding`, a codec | 1: `e164-tbcd` (MSISDN) |
| `encoding element` | 3, naming 3 entries of the registry; 2 rules checked, 1 not ([above](#elements)) |
| `requires` | 1: One-Time-Notification in SNR, on Data-Reference |
| `excludes` | 7: User-Identity's Public-Identity and MSISDN beside another identity, Feature-List's Update-Eff-Enhance without Update-Eff in Sh's feature list 1, Experimental-Result in UDA, PUA, SNA and PNA holding one of clause 6.2's codes under the 3GPP Vendor-Id beside no Result-Code |
| `exclude` | 1: Result-Code wherever the document reads it, none of clause 6.2's codes RFC 6733 and the other IETF documents the corpus holds do not number too (4100, 4101, 5100 to 5108) |
| `default` | 1: Pre-paging-Supported |
| `bits` | 1: `only` (UDR-Flags) |
| `members` | 1: `at-least-one` (User-Identity) |
| `text-only` | 3 |
| `partial` | 1 |

The text-only rules are the two notes making a second Data-Reference in PUR,
and any in PUA, depend on both nodes supporting Update-Eff-Enhance, and
Wildcarded-Public-Identity's "only contains a Wildcarded PSI", which a
Wildcarded IMPU's text does not differ from. User-Identity's "either ... or"
is read as one of its three members: at least one, and no Public-Identity or
MSISDN beside another. Update-Eff-Enhance "requires Update-Eff is
supported" is read within Supported-Features in Sh's messages (`;
Application-ID: 16777217`), its Vendor-Id 10415 and Feature-List-ID 1, each
feature by its name in table 7.1.1: a list naming Update-Eff-Enhance names
Update-Eff. Clause 6.2's "Result-Code AVP
shall be absent" is read on each answer's Experimental-Result, holding,
under the 3GPP Vendor-Id, one of the codes the clause lists, those it takes
from TS 29.229 among them, as TS 29.229's file reads Cx's
([below](#ts-29229)): a block on the answer's Result-Code would set aside
RFC 6733's reading of it in every answer, present where no
Experimental-Result is (section 7.6). It is read too as no Result-Code,
wherever the document reads one, holding one of them, but 5002, 5008 and
5011, numbers RFC 6733 gives codes of its own
(DIAMETER_UNKNOWN_SESSION_ID, DIAMETER_AVP_NOT_ALLOWED,
DIAMETER_UNSUPPORTED_VERSION), a block with no scope, which sets nothing
of RFC 6733's aside. Left unread:
Data-Reference's value 20, which the clause marks reserved without saying it
is not sent; Server-Name's "SIP-URL", for which no codec exists; User-Data's
Sh-Data XML, which the element registry names and checks nothing of, no
shape reading an XML schema; and table 6.3/2's note on a receiver not
understanding an AVP with the M bit, which is the base protocol's.

## TS 29.328

TS 29.328 V19.2.0 is read for Sh: the information-element tables of clause
6.1's procedures (tables 6.1.1.1 to 6.1.4.2), every row stating a condition
or a value, C, O or M, with clause 6's sentence on C rows, the procedure
clauses (6.1.1.1, 6.1.2.1, 6.1.3.1, 6.1.4.1) for what they state of one
message, clause 6.2's AS permissions, and clause 7's descriptions of the
elements, table 7.1.1's User Identity content and table 7.6.1's data
references, access keys and operations among them. Release 18's copy,
V18.2.0, prints every sentence read but three Release 19 adds: table
7.6.1's ASRegistrationInfo (36), Note 2 of clause 6.1.1.1's step 2 and
clause 7.6.27's AS instance identifier. Of the 75 blocks Release 19's copy
holds 72 and Release 18's 71: a UDR's and an SNR's operations, and the
UDA's User-Data, read in a block per release. Clause 6.6, Sh-ee, is left
out of the extraction (`edits/sources/TS29.328.toml`), its tables
describing TS 29.329's clause 8 commands, which the corpus does not hold,
and the elements of clauses 7.24 to 7.39 Sh-ee alone uses are read with
it, not at all.

The document prints no command: its tables describe TS 29.329's, as each
procedure's "mapped to the commands ... in the Diameter application
specified in 3GPP TS 29.329" says (`; From: TS29.329`). It is TS 29.329's
companion ([Precedence](#precedence)), as TS 29.228 is TS 29.229's: a
block's `; Command:` names TS 29.329's command and holds on its print, and
a block with no scope reaches no message, so what one message cannot show
is `text-only` there, on the AVP at its table's clause.

| | |
|---|---|
| information-element rows | 60 in 8 tables (6.1.1.1 to 6.1.4.2), and table 7.1.1's 3 |
| clause 6 | a C row's element absent where its conditions are not fulfilled |
| procedure clauses (6.1.1.1, 6.1.2.1, 6.1.3.1, 6.1.4.1) | the keys a request carries for what it asks, and what an answer holds beside its result |
| clause 7's elements (7.1, 7.1.1, 7.2B, 7.6, 7.6.2, 7.6.9, 7.6.27, 7.10, 7.19, 7.20) | table 7.1.1's identities, table 7.6.1's operations, access keys and notes, Identity-Set's absence, the location-only elements, UDR-Flags' bits, and the URIs and XML no rule reads |
| blocks | 75: 53 on a TS 29.329 command, 22 with no scope |
| readings | 93: 62 rules, 31 `text-only` (7 of them in a command's block) |

| Rules | |
|---|---|
| `exclude` | 5: the Data-References table 7.6.1 lets no Sh-Pull (UDR), Sh-Update (PUR) or Sh-Subs-Notif (SNR) use, Reserved (20) among them, a UDR's and an SNR's block per release |
| `values` | 10: the UDR's, PUR's and SNR's Data-Reference one table 7.6.1's access key admits beside an MSISDN, beside an External Identifier, and beside a Wildcarded PSI, a Public Service Identity's; the UDR's Local-Time-Zone-Indication LOCAL_TIME_ZONE_WITH_LOCATION_INFO_REQUESTED with an active location retrieval (Note 10) |
| `present-if` | 13: the PUA's Data-Reference where a PUR of several fails in step 6 between peers naming Update-Eff-Enhance; by the request's Data-Reference, the UDR's Current-Location and Requested-Domain for location and user state, the UDR's and SNR's Service-Indication for repository data, Server-Name for initial filter criteria and DSAI, DSAI-Tag for DSAI, the SNR's Identity-Set for IMS public identities and One-Time-Notification for UE reachability for IP |
| `absent-if` | 14: clause 6's absence by the request's Data-References, the UDR's Current-Location, Requested-Domain, Service-Indication, Server-Name, DSAI-Tag and User-Name, the PUR's User-Name, the SNR's Service-Indication, Server-Name, DSAI-Tag and Identity-Set, each where no Data-Reference's access key names it; the UDA's User-Data a success's alone, Release 19's but beside an Experimental-Result, and the SNA's |
| `requires` | 9: each answer's Experimental-Result the 3GPP Vendor-Id, the UDR's Serving-Node-Indication and Local-Time-Zone-Indication beside LocationInformation, Serving-Node-Indication beside no active location retrieval (Note 6), Requested-Nodes beside the PS domain (Note 7), the PUA's Data-Reference one of the PUR's |
| `excludes` | 9: Wildcarded-Public-Identity and Wildcarded-IMPU not together in each request, UDR-Flags' two bits only where CS or PS location information is asked, a Wildcarded-IMPU beside no PSIActivation in the UDR, PUR and SNR |
| `default` | 2: Identity-Set ALL_IDENTITIES in the UDR and SNR |
| `text-only` | 31 |
| `partial` | 13 |

On TS 29.329's commands:

| Command | AVP | Clause | Rules |
|---|---|---|---|
| UDR, PUR, SNR, PNR | Wildcarded-Public-Identity | 6.1.x (tables) | `excludes Wildcarded-IMPU`; the PNR's Wildcarded PSI `text-only` |
| UDA, PUA, SNA, PNA | Experimental-Result | 6.1.x (Result rows) | `requires Experimental-Result/Vendor-Id = 10415` |
| UDR | Current-Location | 6.1.1 | present with LocationInformation and absent without it (clause 6) |
| UDR | Requested-Domain, Service-Indication, Server-Name, DSAI-Tag, User-Name | 6.1.1 (table 6.1.1.1) | absent where no Data-Reference's access key names it (clause 6) |
| PUR | User-Name | 6.1.2 (table 6.1.2.1) | absent but beside SMSRegistrationInfo or STN-SR (clause 6) |
| SNR | Service-Indication, Server-Name, DSAI-Tag | 6.1.3 (table 6.1.3.1) | absent where no Data-Reference's access key names it (clause 6) |
| UDR, SNR | Service-Indication, Server-Name, DSAI-Tag | 6.1.1.1, 6.1.3.1 | present with RepositoryData, InitialFilterCriteria, DSAI |
| UDA | User-Data | 6.1.1.1 | Release 18 `absent-if not Result-Code = DIAMETER_SUCCESS`, Release 19 `absent-if Result-Code and not Result-Code = DIAMETER_SUCCESS` (Note 2); the data's availability `text-only` |
| PUA | Data-Reference | 6.1.2.1 | `requires Data-Reference = request/Data-Reference` |
| PUA | Data-Reference | 6.1.2 (table 6.1.2.2) | present where the PUR holds several, both name Update-Eff-Enhance (TS 29.329's bit 2 of list 1) and the 3GPP Experimental-Result-Code is 5008 or 5105, step 6's; `partial` |
| SNA | User-Data | 6.1.3.1 | `absent-if not Result-Code = DIAMETER_SUCCESS` |
| SNR | Identity-Set | 6.1.3 | present with IMSPublicIdentity and absent without it (clause 6) |
| SNR | One-Time-Notification | 6.1.3 | present with UEReachabilityForIP |
| UDR, PUR, SNR | Data-Reference | 7.1, 7.6 | by the identity's access key, and the operation's |
| UDR, PUR, SNR | Wildcarded-IMPU | 7.1 | `excludes Data-Reference = PSIActivation` |
| UDR, SNR | Server-Name | 7.6 | present with DSAI, its access key |
| UDR | Requested-Domain | 7.6 | present with LocationInformation or UserState |
| UDR | Serving-Node-Indication, Requested-Nodes, Local-Time-Zone-Indication | 7.2B, 7.6, 7.19 | beside LocationInformation, no active retrieval, the PS domain |
| UDR, SNR | Identity-Set | 7.6.2 | `default ALL_IDENTITIES` |
| UDR | UDR-Flags | 7.20 | each bit beside the location information it is for |

Table 7.6.1's Operations are "the only ones allowed to be used with this
Data Ref value", so a UDR asks for none of UEReachabilityForIP (25) and
Release 19's ASRegistrationInfo (36), a PUR updates only RepositoryData,
PSIActivation, DSAI, SMSRegistrationInfo, STN-SR and ASRegistrationInfo, and
an SNR subscribes to none of location and user state, MSISDN, SMS
registration, T-ADS, STN-SR, CSRN, reference location, IMSI and Release
19's ASRegistrationInfo; Reserved
(20) lists none, and is refused in each. Its access keys are read where
table 7.1.1 and the procedures point at them: "the MSISDN AVP shall be
included ... only for allowed Data References as described in Table
7.6.1", a `values` rule on Data-Reference beside an MSISDN or an External
Identifier, and the Public-Identity's sentence beside a Wildcarded PSI,
which makes the Public Identity a Public Service Identity (clause 7.1A), so
that the Data-Reference is one whose key names a Public Service Identity,
table 7.6.1's Note 2 having its identities stand for the wildcarded ones;
beside a Wildcarded Public User Identity, an IMS Public User Identity, it
is any but PSIActivation (18), whose key is "IMS Public Service Identity"
alone. A Public Identity with no wildcarded identity beside it may be
either, which its text does not tell apart, and every key but Reserved's
names one or the other. Requested Domain, unbracketed in
LocationInformation's and UserState's keys, and Application Server Name in
DSAI's, are read as `present-if`. Clause 6's "If those conditions are not
fulfilled, the Information Element shall be absent" is read as TS 29.228's
file reads its own clause 6 ([above](#ts-29228)): where a C row's
conditions, or the part of them a message shows, are all the procedure
sends the element under. The C rows that "Check table 7.6.1" are an
element of the request's access key, which the key of some Data-Reference
the request holds names, and is otherwise absent: Requested-Domain beside
LocationInformation or UserState, Service-Indication beside RepositoryData,
Server-Name beside InitialFilterCriteria or DSAI, DSAI-Tag beside DSAI, the
UDR's and PUR's User-Name, the Private Identity, beside one of the 13
Data-References whose key holds a bracketed Private Identity, and the
SNR's Identity-Set beside IMSPublicIdentity, a Data-Reference of each kind
being enough where the request holds several. That the clause goes on to
have a receiver ignore such an element, "it shall not cause an application
error", says what the receiver does, and leaves the sender's "shall be
absent" a rule on the message. It is not read into a row whose conditions
the message does not show: the UDA's User-Data, present where the data
exists and the AS may read it, the PNR's User-Name, which an earlier SNR
decides, and the C rows that say only when the element must stand. The
SNR's One-Time-Notification stands beside UEReachabilityForIP alone in TS
29.329's file (clause 6.3.22), which reads it so. The Result rows are read
as TS 29.228's: Result-Code with no scope, Experimental-Result in the
answer, so that no block here reads Result-Code, Failed-AVP or Session-Id
in an answer, which would set aside RFC 6733's readings of them in every
answer; clause 6's Failed-AVP holding a missing element is RFC 6733's
section 7.1.5 reading. An answer's User-Data is a success's: each procedure
stops at an error before the step including the data, and
DIAMETER_UNABLE_TO_COMPLY stops it too; Release 19's Note 2 has an
Experimental-Result of one domain, 5G User State's, stand beside another
domain's data, so that its block refuses User-Data beside a Result-Code
other than DIAMETER_SUCCESS alone. The PUA's Data-Reference, "the first
data instance for which an error occurred", is one of the PUR's. "Only
applicable", TS 29.329's reading of One-Time-Notification, is read so here
(clauses 7.2B and 7.19, table 7.6.1's Note 7); "not applicable", with no
"only", is not (Send-Data-Indication's one-time subscriptions,
Identity-Set's values, Note 9).

Left `text-only`, as one message cannot show them: what the HSS holds and
the AS may read (the UDA's User-Data where the data exists, the Notif-Eff
feature's absent data, the domain an Experimental-Result of Note 2 is for),
what both nodes support (the PUA's Repository-Data-ID and Data-Reference
of a failed update), an earlier exchange (the PNR's User-Name only where
the subscription's request held the Private Identity, Note 5's Private
Identity of a procedure, a Sequence Number's step from the stored one, a
one-time subscription's end), whether the identity a PNR is for is a
wildcarded one, the "should" rows and sentences (the UDR's Identity-Set,
the SNA's User-Data and Expiry-Time), the User-Data's XML (Sequence
Numbers, Service Indications in an Sh-Update and an Sh-Notif, the MSISDNs
of clause 7.6.9, the AS instance identifier's UUID of clause 7.6.27), the
Public-Identity's and Server-Name's SIP or tel URI and the Server-Name the
requesting AS's own SIP URL, and the PNA's result codes table 6.1.4.1.1
lists, which are not all a PNA may carry: clause 6 has a receiver answer
DIAMETER_MISSING_AVP and DIAMETER_AVP_NOT_ALLOWED, and an agent answers
with the base protocol's errors.

Needs a language change: a codec reading a SIP or tel URI (clauses 7.1.1
and 7.10), and paths into the User-Data's XML, which would read clause
6.1.2.1's Service-Indication and Sequence-Number of each repository data
item, clause 7.6.9's MSISDN count, clause 7.6.27's UUID and Annex D's
table notes (at least one of the two primary charging function names, an
IMEI's 14 or IMEISV's 16 digits, one ReferenceLocationInformation at most),
which the extraction reads into the preceding clause and no block cites.

The document disagrees with itself in a few places. Table 6.1.3.1 prints
the SNR's One-Time-Notification "One-Time- Notification", which
`edits/corrections/TS29.328.py` corrects to the AVP's name. Table 7.6.1's
Note 9 has the Private Identity "not applicable as additional access key"
beside an External Identifier, where step 2a of clauses 6.1.1.1, 6.1.2.1
and 6.1.3.1 checks one received with an External Identifier, so it is
`text-only`, and the Private Identity's clause 6 absence is read by the
Data-Reference alone. Clause 6.1.4.1 calls its result codes "Table
6.1.4.1", the Sh-Notif's elements, for table 6.1.4.1.1; table 6.1.1.2 maps
the UDA's Result to "Experimental_Result"; table 6.1.1.1's UDR Flags row
points at "7.x"; table 7.1.1's Public-Identity row reads "If the MSISDNand
External Identifier are is not included", quoted as printed; and Annex D
names its schema file ShDataType_Rel15.xsd, where Release 19 attaches
ShDataType_Rel19.xsd, whose ASRegistrationInfo types its elements
tASInstanceIdentifier and tASType where it declares ASInstanceIdentifier
and ASType, and its Sh IMS data extension ShIMSDataExtension8 where it
declares tShIMSDataExtension8, and holds an ASType clause 7.6.27 says an
identifier "may contain". Left unread: clause 6's categories, its
derivation of a Public Identity's canonical form and its handling of
unknown result codes, a receiver's; the procedures' result codes, what the
HSS answers after its checks of the permissions list, the user, the
identities and the data; the "may" rows and sentences (an answer's
Wildcarded PSI and Wildcarded IMPU, the UDR's Call-Reference-Info for
CSRN); clause 6.2's permissions beyond table 7.6.1, the operator's to
restrict; clause 6.5's SLF and proxy routing; clause 7.6's XML elements and
clause 7.14's DSAI; and Annexes A to J, the mapping tables, the message
flows, the UML model and schema of the data, T-ADS, overload, data
sharing, DRMP (Annex I's DRMP in an answer whose priority the node chose
otherwise) and load control, which describe the data or what a node does.

## TS 29.273

TS 29.273 V19.2.0 is read completely: every AVP clause of clauses 5.2.3,
7.2.3, 8.2.3 and 9.2.3, every row of the information-element tables of
clauses 4.1.2, 5.1.2, 6.1.2, 7.1.2, 8.1.2, 9.1.2 and 11.1.2 stating a
condition or a value, C, O or M, the procedure clauses for what they state
of one message, the session-handling clauses, clause 10's result codes,
the features tables and Annex D.2's DRMP. Release 18's copy, V18.6.0,
prints every sentence read and holds all 368 blocks: it prints a reference
to another 3GPP document as "3GPP TS" where Release 19 prints "TS", so a
quote ends before such a reference. Its `; Bases:` name RFC 5778 beside RFC
6733, a correction (`TS29.273.py#bases-s6b-mip6`): S6b's DER and DEA "are
re-used from the IETF RFC 5778" (clauses 9.2.2.1.1, 9.2.2.1.2), so that
its answers name RFC 5778's DIAMETER_SUCCESS_RELOCATE_HA, which clause
9.1.2.1.3's rule on MIP6-Agent-Info reads; the document's other
applications name RFC 5778's two codes with it, the bases being the
document's, not an application's.

The document prints Diameter-EAP-Request and -Answer for SWa with no
application and for STa and SWd under 16777250, the Re-Auth-Request and
-Answer of SWa and STa under 16777250, and S6b's AA-Request and -Answer
twice under 16777272, each print with a body of its own; a block names the
print its table describes with `; Command-Section:`, as the corrections
attaching the tables do. The plugin holds a message to the print it breaks
least
([wireshark-plugin.md](wireshark-plugin.md#which-definition-a-message-is-held-to)),
so a rule of one print where another print of the procedure reads none
breaks nothing, the plugin showing it apart, uncounted, as another reading
([wireshark-plugin.md](wireshark-plugin.md#other-readings)): SWd, which
carries STa's first exchange through the 3GPP AAA Proxy (clause
6.1.2.1.1), takes table 5.1.2.1/2's and 5.1.2.1/1's rules on its own
prints, and its session handling STa's. SWa's prints name
no application, so traffic under 16777250 is held to STa's and SWd's: a
rule on them holds of the print as read.

Where procedures share a print and a row holds of one, the message tells
them apart where it can. An ERP re-authentication's request sets DER-Flags'
ERP-Re-Authentication (clause 5.2.3.20) and its success carries the rMSK in
Key, with no EAP-Master-Session-Key or ERP-Realm (table 5.1.2.5.1/2): the
first exchange's EAP-Master-Session-Key is read where the request sets no
such bit, its ERP-Realm beside a Key with an EAP-Master-Session-Key. A
first exchange's DIAMETER_MULTI_ROUND_AUTH authorizing the SCM sets
DEA-Flags' TWAN-S2a-Connectivity-Indicator, an EAP round's none, so a row
allowed with "DIAMETER_SUCCESS or DIAMETER_MULTI_ROUND_AUTH, and
TWAN-S2a-Connectivity-Indicator is set" reads both. S6b's PMIPv6 and GTPv2
request carries MIP6-Feature-Vector (table 9.1.2.2.1/1), DSMIPv6's,
sharing the print, none (table 9.1.2.5.1/3): QoS-Resources after a
QoS-Capability, and MIP6-Feature-Vector after a success, are read where
the request holds one, and the answer's PMIP6_SUPPORTED or
GTPv2_SUPPORTED where the request's sets that flag and not the other; the
request's sets one of the two, S6b's MIPv4 AA-Request, its own print,
setting MIP4_SUPPORTED. The reset PPR sets PPR-Flags' Reset-Indication
(clause 8.1.2.4.1.1), no other PPR does: the IMSI's digits are read in a
PPR without it, the reset's IMSI series, where it is not "*", in one with
it. A re-authentication's answer is the first
exchange's print: a row there allowing DIAMETER_SUCCESS alone, where the
first exchange's allows the SCM's DIAMETER_MULTI_ROUND_AUTH too, is
text-only, since reading it would refuse the first exchange's answer. The
first exchange is SWa's and STa's (clause 4.2.1) and carries the AAA
server's trust decision under 16777250: AN-Trusted's "For the STa case,
the value TRUSTED" is text-only, no message showing the STa case apart
from the value.

| | |
|---|---|
| AVP clauses (clauses 5.2.3, 7.2.3, 8.2.3 and 9.2.3, not their General, Void and grouping clauses) | 81 |
| with something to declare | 37, in 60 blocks (8.2.3.16's features table among them, the SAA's DCN-related data) |
| with nothing to declare | 44 |
| information-element rows | 209 blocks: the C rows, of which 147 state a condition, and the M and O rows stating one: Auth-Request-Type's and Re-Auth-Request-Type's value in 21 commands, the IMSI's digits in 6 and the reset PPR's IMSI series, SWa's AN-Trusted, Server-Assignment-Type's values, the SCM's requested and granted connectivity parameters, SWm's Terminal-Information, SIP-Authenticate's length, S6b's AA-Request's mobility features; SWd's copies of STa's rows among them |
| procedure clauses | 9.1.2.1.3's relocated PDN GW, 9.1.2.5.1's P-CSCF restoration RAR, 9.1.2.5.2's RAA, 8.1.2.3.2's P-CSCF restoration PPR, in 4 blocks |
| session-handling clauses | 4.2.4's, 5.2.4's, 7.2.4's and 9.2.4's Auth-Session-State, never sent (41 blocks, SWa's 4 and SWd's 2 among them), and 8.2.4's Auth-Session-State NO_STATE_MAINTAINED and Authorization-Lifetime and Session-Timeout never sent (24) |
| result codes (10.3.1) | 26 blocks, one per answer |
| Annex D.2 | 1 block, DRMP |
| blocks | 368: 39 on an AVP wherever read, 35 within a grouped AVP, 294 within a command |
| readings | 404 |

| Rules | |
|---|---|
| `encoding`, a codec | 21: `digits` 7 (the IMSI in MAR, MAA, SAR, SAA, RTR and PPR, the reset PPR's IMSI series), `imsi-root-nai` 5 (Mobile-Node-Identifier in the SWa, STa, SWd, SWm and S6b DEA), `plmn-domain` 3 (S6b's requests), `mac-address` 2 (HESSID, TWAG-UP-Address), `ip-address` (TWAG-CP-Address), `ip-address-ipv6-interface-id` (TWAN-Connectivity-Parameters' Served-Party-IP-Address), `labels` (Service-Selection), `apn-ni` (the SWx SAR's Service-Selection, "the Network Identifier part of the APN") |
| `encoding element` | 11, naming 11 entries of the registry; 9 rules checked, 2 not ([above](#elements)) |
| `length` | 13: 7 in octets (SSID, HESSID, TWAG-UP-Address, SIP-Authenticate, S6b's Visited-Network-Identifier thrice), 6 in digits |
| `range` | 32: Auth-Request-Type in 18 commands, Re-Auth-Request-Type in 3 RARs, Auth-Session-State NO_STATE_MAINTAINED in SWx's 8, SWa's AN-Trusted UNTRUSTED, PDN-Type in TWAN-Connectivity-Parameters, Server-Assignment-Type |
| `exclude` | 28: Result-Code in each of 26 answers, none of clause 10.3's codes IETF RFC 6733 does not number too, Subscription-Id-Type, Server-Assignment-Type's codes no row names |
| `requires`, `present-if`, `absent-if`, `excludes` | 46, 51, 20, 8: the SWx MAR's ANID where its SIP-Authentication-Scheme is EAP-AKA' among them, STa's and SWd's requested connectivity parameters in a DIAMETER_MULTI_ROUND_AUTH setting TWAN-S2a-Connectivity-Indicator, at most one TWAN-Access-Info without a WLAN-Identifier, no QoS-Profile-Id but 0 in S6b's three answers' QoS-Resources |
| `values` | 5: Feature-List-ID 1 within a 3GPP Supported-Features, in each of the 4 applications' messages, SWx's SIP-Authentication-Scheme `text "EAP-AKA"` or `text "EAP-AKA'"` |
| `equals` | 1: the SWx MAA's SIP-Number-Auth-Items, `count(SIP-Auth-Data-Item)` |
| `absent` | 58: Auth-Session-State in every SWa, STa, SWd, SWm and S6b command but the ASR, whose Auth-Session-State a 3GPP AAA Proxy may set (clauses 5.1.2.2.3, 7.1.2.4.3, 9.1.2.4.4), Authorization-Lifetime and Session-Timeout in SWx's 8 commands, MIP6-Home-Link-Prefix in S6b's MIP6-Agent-Info |
| reading the request | 19: SAA's Non-3GPP-User-Data as the SAR's Server-Assignment-Type asks, and its UE-Usage-Type as its Supported-Features do, S6b answers' QoS-Resources only after a QoS-Capability, MIP-Session-Key after an MIP-MN-HA-SPI, MIP6-Feature-Vector after a PMIPv6 or GTPv2 request's, and its PMIP6_SUPPORTED or GTPv2_SUPPORTED as the request's, no APN-Configuration for an emergency, no success for an RAR asking AUTHORIZE_AUTHENTICATE, STa's AA-Answer's MIP6-Feature-Vector only after the request's, the ERP answer's Key and the first exchange's EAP-Master-Session-Key by the request's DER-Flags (in STa's and SWd's prints), SWa's Mobile-Node-Identifier after a BBF Transport-Access-Type, SWm's subscription data not after an emergency request |
| `default` | 1: Access-Authorization-Flags in TWAN-Access-Info |
| `bits` | 27: `only` 14 (a flags AVP's NOTE that undefined bits are cleared, and the selected TWAN-Connection-Mode SCM or MCM in STa's and SWd's answer), `at-most-one` 3 and `at-least-one` 3 (the selected mode one of the two, RAR-Flags' P-CSCF restoration alone, S6b's AA-Request's PMIP6_SUPPORTED or GTPv2_SUPPORTED), `set` 6 (SWx SAR's Emergency-Indication, STa's AA-Request's and AA-Answer's MIP6-Feature-Vector PMIP6_SUPPORTED and OPTIMIZED_IDLE_MODE_MOBILITY, S6b's MIPv4 AA-Answer's MIP4_SUPPORTED, S6b's AA-Answer's PMIP6_SUPPORTED or GTPv2_SUPPORTED as the request's) and `clear` 1 (S6b's DEA's PMIP6_SUPPORTED and MIP4_SUPPORTED) |
| `members` | 18: `only` 7 (Trace-Info in an answer), `at-least-one` 11 (Trace-Info, Access-Network-Info's SSID, IMEI in STa's and SWd's Terminal-Information, the requested connectivity's Connectivity-Flags and PDN-Type, a PGW identity's address or host name) |
| `unique` | 1: WLAN-Identifier in TWAN-Access-Info, octet for octet |
| `text-only` | 102 |
| `partial` | 97 |

Clause 5.2.3.24's Location-Information, Location-Data and Operator-Name
are RFC 5580's, its entries of the element registry wherever the document
reads them, and within an Access-Network-Info a civic location's Code 0 and
a Namespace ID of "1" (Realm) or "2" (E212), the document's own entries
narrowing RFC 5580's ([above](#elements)).

Most text-only rules are conditions on the node, the subscription, the
operator's policy, the procedure or an earlier message ("shall be sent to
the 3GPP AAA Server if the UE has access priority", "if this information is
available in the user subscription", "was not set in the initial
Authentication and Authorization Answer"). A row whose condition is partly
the node's keeps the part a message shows where that part alone holds of
every message the row allows: "shall contain the MSISDN of the UE and shall
be sent if it is available" is read as the Subscription-Id's type, and
"shall be included only if the QoS-Capability AVP was received in the
authorization request and the authorization succeeded" as the request's
QoS-Capability. A "should" a clause qualifies with "if available"
(User-Location-Info-Time beside the WLAN Location Information, clauses
7.1.2.1.2 and 7.1.2.2.2) is text-only. Non-3GPP-User-Data "not empty" is
read as a member the body prints present, neither Trace-Info nor
Emergency-Info beside it, which may be what it downloads; that the P-CSCF
restoration's PPR holds an empty one no kind says. SWd's Full- and
Short-Network-Name "shall be set" beside a Visited-Network-Identifier
are text-only, the 3GPP AAA Proxy inserting the identifier into every
request it forwards (clause 6.1.2.1.1); STa's are read. The rest a single
message could show but the format cannot say: a text value (ANID's
"HRPD" beside STa's AMBR), a length a scope cannot tell apart
(SIP-Authorization's XRES in the answer and RAND and AUTS in the
synchronization failure's request). An IPv6 Served-Party-IP-Address in
TWAN-Connectivity-Parameters, an interface identifier, has its higher 64
bits zero, `ip-address-ipv6-interface-id`. A DEA's Mobile-Node-Identifier
"shall not include the leading digit prepended in front of the IMSI"
(tables 4.1.2.1/2, 5.1.2.1/2, which SWd's DEA takes too, 7.1.2.1.1/2 and
9.1.2.1/2), `imsi-root-nai`, `partial`: an IMSI's root NAI of the EPC realm
(TS 23.003 clause 19.3.2) whose user part is the IMSI the realm's MCC and
MNC begin with one digit before it shows a prepended `0` or `6`; a
two-digit MNC is padded with a `0` in the realm (clause 19.2), and a
realm's MNC beginning with `0` is read either way. A user part disagreeing
with its realm otherwise is not what the sentence bans and is not read,
nor a NAI of another realm (an Emergency NAI's `sos.` among them), a
decorated NAI or a user part not all digits: the reading checks the root
NAI alone, which the tables say the identity is.
MIP6-Feature-Vector's flags
clause 5.2.3.3 lists each with its mask (MIP6_INTEGRATED bit 0,
PMIP6_SUPPORTED 40, ASSIGN_LOCAL_IP 43, MIP4_SUPPORTED 44,
OPTIMIZED_IDLE_MODE_MOBILITY 45, GTPv2_SUPPORTED 46), and
clause 8.2.3.28 four of them for SWx, are the document's bit tables
([extractor.md](extractor.md#docx-enumerated-values)), which in its reading of
the AVP set aside RFC 5447's and RFC 5779's: STa's AA-Request and AA-Answer
set bits 40 and 45, "the PMIP_SUPPORTED and the OPTIMIZED_IDLE_MODE_MOBILITY
flags", the clause's PMIP6_SUPPORTED, S6b's DEA clears 40 and 44 and its MIPv4
AA-Answer sets 44. SWx's authentication scheme is a text: table 8.1.2.1.1/2's
"EAP-AKA or EAP-AKA'", the MAR's ANID present beside the latter, and the MAA's
SIP-Number-Auth-Items the number of its SIP-Auth-Data-Items. Five rows' AVP
the command's ABNF leaves to its `* [ AVP ]` and whose condition is the node's
(Transport-Access-Type in STa's and SWd's request, IMEI-Check-In-VPLMN-Result,
AMBR in STa's AA-Answer, AN-Trusted in S6b's Diameter-EAP-Answer) are read
where the document reads the AVP. ME-Identity-Check-Request's and -Answer's
rows (clause 11) are TS 29.272's commands, which this file does not print, and
TS 29.272's file reads them.

Clause 10.3.1's "the Result-Code AVP shall be absent" beside one of its
codes in Experimental-Result is read in SWx's four answers, whose bodies
leave Result-Code optional; the other answers print `{ Result-Code }`,
which the sentence contradicts, and read only the exclusion of clause
10.3's codes RFC 6733 does not number too (5450 to 5456, 5554). Two other
sentences disagree with what the corpus prints: STa's trace rows list
"Trace-Depth-List", and leave Trace-NE-Type-List out where TS 29.272's
Trace-Data, which they re-use, requires it, so no reading of Trace-Data's
members is added to TS 29.272's; and SWm's table 7.2.3.1/1 types
Mobile-Node-Identifier OctetString against clause 5.2.3.2's UTF8String, a
pinned `table-row-mismatch`. TS 29.272's readings within Active-APN hold
where this document re-uses it ([Precedence](#precedence)), so the HSS
restoration request's Active-APN rows are read there.

The session-handling clauses' "shall not include the Auth-Session-State
AVP" (clauses 5.2.4, 7.2.4, 9.2.4, and 4.2.4's SWa, the same as STa's) and
"Neither the Authorization-Lifetime AVP nor the Session-Timeout AVP shall
be present" (clause 8.2.4) are read as `absent` in each command of the
interface, a body admitting the AVP through its `* [ AVP ]`;
Non-3GPP-User-Data's Session-Timeout is that grouped AVP's member, not the
command's. Left unread: DER-Flags' and DEA-Flags' "This bit is only
applicable to the TWAN authentication and authorization procedure", which
says what a bit means, not when it is set; the detailed-behaviour clauses'
result codes, which are what a node answers with, not a condition on an
AVP; the C rows saying only what an AVP holds when present ("If present,
this IE shall contain the untrusted non-3GPP access network technology
type"); and SWx's NOTE on Vendor-Specific-Application-Id, which says why
the commands print it and forbids nothing.

## TS 29.212

TS 29.212 V19.1.0 is read for each of its applications, Gx, Gxx, Sd, St and
S15: every AVP clause of clauses 5.3, 5a.3, 5b.3, 5c.3 and E.6.3, the
re-used AVPs' descriptions of tables 5.4.0.1, 5a.4.0.1, 5b.4.0.1, 5c.4.1.1
and E.6.4.1.1, the supported-features and result-code clauses, 5.4.2's
Flow-Description, the messages' clauses' application ids (5.6.1, 5a.6.1,
5b.6.1, 5c.6.1, E.6.6.1), and the procedure clauses of clauses 4.5, 4a.5,
4b.5, 4b.5a, 4c.4 and E.5 for what they state of one message. Release 18's
copy, V18.2.0, prints every sentence read and holds all 214 blocks; the
Release 11 copy, held for citations, is offered none. The re-used AVPs'
tables of Gxx, Sd, St and S15 mostly repeat Gx's descriptions, which a
block on the AVP wherever read, or within the document's own grouped AVP,
already reads.

The document has no information-element tables, and prints CC-Request,
CC-Answer, RA-Request and RA-Answer for Gx, Gxx, Sd and S15 with no
application id in their headers, and TS-Request and TS-Answer for Sd and
St: a block names the print's application with `; Application-ID:`, which
the application scope covering its clause gives it, Gx's in clause 5.6,
Gxx's in 5a.6, Sd's in 5b.6, St's in 5c.6, S15's in E.6. A PCC rule's
Charging-Rule-Definition modifies the one installed before it, keeping what
it omits (clause 5.3.4), and an ADC rule's ADC-Rule-Definition likewise
(clause 5b.3.3), so a condition on their members is `text-only`; what they
may never hold is read (a PCC rule's QoS-Information names no bearer,
clause 4.5.5.0).

| | |
|---|---|
| AVP clauses (clause 5.3, not its General and Void clauses) | 130 |
| with something to declare | 63, in 112 blocks |
| with nothing to declare | 67 |
| Gxx's, Sd's, St's and S15's AVP clauses (5a.3, 5b.3, 5c.3, E.6.3) | 19, 5 with something to declare, in 11 blocks |
| re-used AVPs' descriptions (tables 5.4.0.1, 5b.4.0.1) | 12 blocks |
| supported features, Flow-Description, result codes, application ids (5.4.1, 5.4.2, 5.5.1, 5a.4.1, 5b.4.1, 5b.5.1, 5c.4.2, E.6.4.2, 5.6.1 to E.6.6.1) | 29 blocks |
| procedure clauses (4.5.1 to 4.5.30, 4a.5.1 to 4a.5.10.4, 4b.5.1.1 to 4b.5a.2, 4c.4.1 to 4c.4.4, E.5.3.1 to E.5.3.2.2) | 50 blocks |
| blocks | 214: 64 on an AVP wherever read, 47 within a grouped AVP, 103 within a command |
| readings | 249 |

| Rules | |
|---|---|
| `encoding`, a codec | 12: `ip-address` 6 (AN-GW-Address, CoA-IP-Address, Routing-IP-Address, TDF-IP-Address, HeNB-Local-IP-Address, UE-Local-IP-Address), `ip-filter` 6 (`out` Flow-Description wherever read and in Routing-Filter, `out from any to assigned` TFT-Filter and Packet-Filter-Content, `out from any port-or-range to assigned port-or-range` Flow-Description in Flow-Information, `from any assigned port to any assigned port` Tunnel-Header-Filter) |
| `encoding element` | 5, naming 5 entries of the registry, all checked ([above](#elements)) |
| `length` | 1: ToS-Traffic-Class, 2 octets |
| `range` | 19: Auth-Application-Id in the 13 commands printing it, Extended-APN-AMBR-DL and -UL at least 4294968, UDP-Source-Port and TCP-Source-Port 0 to 65535, Priority-Level 1 to 15, Routing-Filter's Flow-Direction BIDIRECTIONAL |
| `exclude` | 2: Event-Trigger's obsolete values 8, 9, 10, 38 and 41, Sd's Usage-Monitoring-Level PCC_RULE_LEVEL |
| `requires`, `present-if`, `absent-if`, `excludes` | 16, 57, 28, 3 |
| `occurs` | 8: the one Charging-Rule-Name or QoS-Rule-Name of a Charging-Rule-Report or QoS-Rule-Report beside a Content-Version (clauses 5.3.18, 5a.3.5), and NO_EVENT_TRIGGERS the one Event-Trigger in Gx's, Gxx's and Sd's CCA and RAR (4.5.3, 4a.5.8, 4b.5.3) |
| `values` | 9: NO_EVENT_TRIGGERS in Gx's, Gxx's and Sd's CCA and RAR, St's address notification's Request-Type 1, an NBIFOM Routing-Rule-Identifier's start "PCEF" or "PCRF" within Flow-Information and Routing-Rule-Report (5.3.71) |
| `flag` | 1: `M clear`, the initial CCA's Supported-Features answering a CCR holding one (5.4.1) |
| reading the request | 4: the initial CCA's Supported-Features beside the CCR's and its M bit, Sd's and St's TSA's none without the TSR's |
| `default` | 4: QoS-Negotiation, Pre-emption-Capability, Pre-emption-Vulnerability, Usage-Monitoring-Level in Gx's messages |
| `bits` | 2: `set` and `clear`, an ADC rule's ToS-Traffic-Class mask 11111100 |
| `members` | 16: `at-least-one` 10 (TDF-Information's realm and host or address, Conditional-APN-Aggregate-Max-Bitrate's bandwidths and conditions, the Flow-Description and Flow-Direction of Application-Detection-Information's Flow-Information, Tunnel-Information's length or filter, CS-Service-Resource-Report's operation, identifier and cause), `only` 6 (an ADC rule's QoS-Information, its maximum bandwidths, Sd's Application-Detection-Information's Flow-Information, a Flow-Information or Packet-Filter-Information with no Flow-Direction, its Packet-Filter-Identifier, 5.3.53, 5.3.56, a Gx deletion's Packet-Filter-Information, its Packet-Filter-Identifier, 5.3.56, and a Usage-Monitoring-Information disabling usage monitoring, its key and Usage-Monitoring-Support, 4.5.17.3) |
| `text-only` | 92 |
| `partial` | 52 |

Most checked rules are clause 5.3.7's: an event trigger a CCR reports, of
any of its Event-Trigger AVPs, with the AVP the value's description says it
is sent with (SGSN_CHANGE's 3GPP-SGSN-Address or 3GPP-SGSN-IPv6-Address,
TAI_CHANGE's 3GPP-User-Location-Info, USAGE_REPORT's
Usage-Monitoring-Information), 29 conditions, and the procedures'. Gx's
initial CCR carries a Subscription-Id but for xDSL or an emergency
session's IMEI(SV) (clauses 4.5.1, 4.5.15.2.1), Gxx's the AN-GW-Address and
a Subscription-Id likewise, one of its Subscription-Ids the IMSI, an
instance selector read on AN-GW-Address, since a rule on Subscription-Id
reads each instance alone (4a.5.1, 4a.5.12.1.1), Sd's TS-Request the UE's
IPv4 address or IPv6 prefix (4b.5.1.1), as Sd's initial CCR, the
unsolicited TDF session's, does (4b.5a.2), St's initial TS-Request, its
Request-Type 0, the address and its ADC rules (4c.4.1), and S15's initial
CCR the HeNB-Local-IP-Address (E.5.3.1). An addition's CCR carries
QoS-Information (4.5.1, 4a.5.1), a Gxx addition's or deletion's
Packet-Filter-Information, and a Gxx deletion's every
Packet-Filter-Information its identifier; a CCA rejecting with one of
clause 4.5.1's three codes provisions no PCC rule; an Event-Trigger
NO_EVENT_TRIGGERS stands alone, the one Event-Trigger (4.5.3, 4a.5.8,
4b.5.3); a CCR's LOSS_OF_BEARER reports a TEMPORARILY INACTIVE rule and its
RECOVERY_OF_BEARER an ACTIVE one, among its Charging-Rule-Reports, an
instance selector (5.3.7); the initial CCA's Supported-Features answering
a CCR holding one has its M bit clear (5.4.1); a removed access's
CCA or RAR names its IP-CAN-Type (4.5.25.2.3), an unavailable or available
again access's CCR its IP-CAN-Type and reason (4.5.25.2.7). A CCR's every
Usage-Monitoring-Information, a report, holds its key and usage (4.5.17.0,
4b.5.7.1), a threshold its key (4.5.16), and a disabling one its key and
nothing else (4.5.17.3), a `members only` under its own
Usage-Monitoring-Support, what its `* [ AVP ]` admits counted. A failure's
rule report in a Gx RAA names its rules and code, its status not held, a
UE's rejected NBIFOM routing rule reported with none (4.5.12, 4.5.25.2.4,
5.3.18); an Sd TSA's or RAA's and an St TSA's its rules, code and status
(4b.5.5, 4c.4.3), an St TNR's its code and INACTIVE; an address event's
Event-Report-Indication in Sd's RAR and St's TSR carries the address
(4b.5.8, 4c.4.4). Each
application's Auth-Application-Id is its own in each command printing it,
and Sd's and St's TS-Request and TS-Answer hold it in their
Vendor-Specific-Application-Id (5b.6.1, 5c.6.1). Each Gx and Sd answer's
Experimental-Result has the 3GPP vendor (5.5.1, 5b.5.1). A Gx deletion's
Packet-Filter-Information "only the Packet-Filter-Identifier" is read on the
CCR, since its own scope does not see the command's Packet-Filter-Operation:
a `members only` under the CCR's DELETION, what its `* [ AVP ]` admits
counted, and the AVP absent where none holds the identifier, which clause
4.5.1 asks of each (5.3.56). A
Flow-Information or Packet-Filter-Information with no Flow-Direction holds
its Packet-Filter-Identifier alone (5.3.53, 5.3.56), what its `* [ AVP ]`
admits counted, and a Charging-Rule-Definition's AF-Charging-Identifier
stands beside no Reporting-Level but SERVICE_IDENTIFIER_LEVEL (table
5.4.0.1).

Flow-Description is clause 5.4.2's `ip-filter` within Flow-Information:
`out`, the source an address or `any`, the destination an address or
`assigned`, each port one port or one range. Wherever else the document
reads it, in Routing-Filter among them, whose clause 5.3.72 lets it read
"permit out ip from any to any", it is held to the clause's other
restrictions, `out` with no options and no `!`; that unscoped block also
sets aside TS 29.214's reading, which refuses `assigned`. TFT-Filter and
Packet-Filter-Content take `any` and `assigned` as clauses 5.3.13 and
5.3.54 set them, the source's and the destination's, and
Tunnel-Header-Filter one port at each end (5.3.34). An Sd CCR's
Framed-IPv6-Prefix is the TDF's full address, prefix length 128 (table
5b.4.0.1), the registry's TS 29.212 entry; Sd's Usage-Monitoring-Level is
SESSION_LEVEL or ADC_RULE_LEVEL, and Application-Detection-Information's
Flow-Information holds its Flow-Description and Flow-Direction alone, read
in Sd's messages (`; Application-ID: 16777303`), while clause 5.3.61's
default PCC_RULE_LEVEL is read in Gx's alone; an ADC rule's QoS-Information
holds the maximum bandwidths, the extended ones among them, as clause
4b.5.1.3 says, where table 5b.4.0.1 names only the basic two.

The text-only rules are mostly conditions on the node, the bearer binding,
the subscription or an earlier message ("For GPRS scenarios where the
bearer binding is performed by the PCRF", "If ... not been previously
provided, its absence shall indicate", "the PCRF supports Rel-8 Gxx
functionality"), the members of a Charging-Rule-Definition or an
ADC-Rule-Definition (Flows "if and only if AF-Charging-Identifier AVP is
also present", which a modification keeping the identifier provided before
may break), a Gx initial CCR's address, which an IPv4 address allocated
later or a Non-IP PDN connection leaves out, a modification's
QoS-Information, which the UE's request decides, an S15 allocation's CCR,
no AVP telling it apart, and defaults resting on what was supplied before.
St's TSA is held to its request's Request-Type 0, "0 (initial request)"
(clause 5c.2). The rest a single message could show but the format cannot
say: which of a CCR's Charging-Rule-Reports carry the release causes, a
text's start where no scope tells an NBIFOM Routing-Rule-Identifier from
the PCEF's own IP flow mobility rule's (5.3.71), digits as
text where a sibling's type says IMEISV, User-Equipment-Info-Extension's
members, which RFC 8506 defines and this document does not print,
Granted-Service-Unit's and Used-Service-Unit's re-used members, which a
`members` rule cannot name beside the Monitoring-Time their `* [ AVP ]`
admits, and whose "one of the CC-Input-Octets and CC-Output-Octets" clause
4.5.16's "the uplink and downlink volume" threshold contradicts, the rule
reports' "Multiple instances ... shall be used" where codes differ,
non-GBR QCIs, which are TS 23.203's, and
Max-PLR-DL's and Max-PLR-UL's range 0 to 1000, which the clauses read of an
Unsigned32 and table 5.3.0.1, as the corpus prints it, types Float32: the
document disagrees with itself in V18.2.0, V19.1.0 and Release 20's V20.0.0
alike, and implementations split (Wireshark's dictionary types the AVPs
Float32, freeDiameter's Unsigned32, changing the table's type), so the
corpus keeps the table's type and the range is read of neither. No linter
rule reads the type a plain AVP's clause states, so the disagreement is
recorded here and in the blocks, not as a finding. Clause 5.3.27's "The
Event-Trigger AVP with value IP-CAN-CHANGE shall be provided together with
the IP-CAN-Type AVP" is read as clause 5.3.7's IP-CAN_CHANGE is, the
event's IP-CAN-Type, not as no IP-CAN-Type without the event, clause
5.3.7's NBIFOM event triggers carrying one too; clause 5.3.53's
unconditional "shall include the Flow-Direction AVP" is text-only, beside
its sentence excusing a Flow-Information holding only a
Packet-Filter-Identifier, read; clause 5.3.40 names Extended-APN-AMBR-DL for the
uplink, citing 5.3.135's Extended-APN-AMBR-UL; and clauses 5.3.105 and
5.3.128 give the basic bandwidths "lower or equal to 2^32-1 bps" and the
extended ones "higher than 2^32 bps", leaving 2^32 itself to neither, where
clause 4.5.30 says "higher than 2^32-1 bps": the extended AVPs' range is
4.5.30's. Left unread: the sentences saying a value or an AVP is
"applicable" or "not applicable" to an interface or a release, with no
"shall" (Session-Release-Cause's values "to be used by Sd only",
Charging-Rule-Install's IP-CAN-Type "Only the 3GPP-EPS and Non-3GPP-EPS
IP-CAN type values are applicable in this release", Max-PLR's "only
applicable for PCC rule with QCI=1"), but table 5b.4.0.1's restrictions of
Gx's grouped AVPs in Sd's messages; "is provided" and "may ... when"
sentences (the NBIFOM event triggers' IP-CAN type, Quota-Consumption-Time
beside a CC-Time, Annex B's modification of a TFT adding filters without
an identifier, which keeps a Gx or Gxx modification's
Packet-Filter-Information from being held to one); and the M-bit and vendor
settings of table 5.4.0.1, which the AVP table's flags already state.

## TS 29.214

TS 29.214 V19.3.0 is read for Rx: every AVP clause of clause 5.3, the
re-used AVPs' descriptions of table 5.4.0.1, clause 5.1's application id,
5.4.1's supported features and 5.5.1's result codes, and the procedure
clauses of clause 4.4 for what they state of one message. Release 18's
copy, V18.4.0, holds 92 of the 93 blocks: it prints no clause 4.4.6.10,
whose PC-Session-Recovery-Status Release 19 added. Release 19 prints that
clause's heading as a paragraph of clause 4.4.6.9, whose text it is read
as.
The document has no information-element tables, and prints each command once
under 16777236. Service information modifies what was provisioned before it
(clauses 5.3.16 and 5.3.18), and an AA-Request is the session's first only
where its optional Rx-Request-Type says INITIAL_REQUEST, so what an initial
or a modifying request must carry is `text-only`.

| | |
|---|---|
| AVP clauses (clause 5.3, not its General clause) | 82 |
| with something to declare | 31, in 45 blocks |
| with nothing to declare | 51 |
| re-used AVPs' descriptions (table 5.4.0.1) | 7 blocks |
| protocol, supported features, result codes (5.1, 5.4.1, 5.5.1) | 5 blocks |
| procedure clauses (4.4.1, 4.4.2, 4.4.4, 4.4.6.6, 4.4.6.7, 4.4.6.9, 4.4.7, 4.4.9, 4.4.10, 4.4.12) | 35 blocks |
| Annex B.1.1's media component numbers | 1 block |
| blocks | 93: 42 on an AVP wherever read, 12 within a grouped AVP, 39 within a command |
| readings | 109 |

| Rules | |
|---|---|
| `encoding`, a codec | 2: `ip-filter from any port to any` (Flow-Description), `base64` (GLI-Identifier) |
| `encoding element` | 6, naming 6 entries of the registry, 5 checked ([above](#elements)) |
| `length` | 2, in octets: ToS-Traffic-Class 2, GLI-Identifier at most 200 |
| `range` | 9: Auth-Application-Id 16777236, the 8 extended bandwidth AVPs at least 4294968 |
| `exclude` | 1: Service-URN's start "urn:service:" (5.3.23) |
| `requires`, `present-if`, `absent-if`, `excludes` | 7, 22, 3, 1 |
| `occurs` | 1: a Media-Component-Description's one Codec-Data whose second line is "description" (5.3.16) |
| `flag` | 1: `M clear`, the initial or restoration AAA's Supported-Features answering an AAR holding one (5.4.1) |
| reading the request | 4: the restoration AAA's Auth-Session-State (2), the initial AAA's Supported-Features beside the AAR's and its M bit |
| `default` | 9 |
| `values` | 6: Auth-Session-State NO_STATE_MAINTAINED in the restoration AAR and AAA, Media-Component-Number 0 for AF signalling, an update AAR's Specific-Action one-time, Codec-Data's first line "uplink" or "downlink" (5.3.7), FLUS-Identifier's start "flus" (5.3.63) |
| `bits` | 3: `at-most-one` (Pre-emption-Control-Info), `set` and `clear`, ToS-Traffic-Class's mask 11111100 |
| `members` | 5: `only` 3 (Acceptable-Service-Info's Media-Component-Description, Sponsored-Connectivity-Data's Granted- and Used-Service-Unit), `at-least-one` 2 (Wireline-User-Location-Info, and Acceptable-Service-Info's Media-Component-Description, a bandwidth) |
| `text-only` | 41, 2 of them the Supported-Features Vendor-Id |
| `partial` | 30 |

Most checked rules are clause 5.3.13's: a value a RAR reports, of any of its
Specific-Action AVPs, with the AVP its description says it carries (the Flows
of seven bearer and credit events, IP-CAN_CHANGE's IP-CAN-Type, PLMN_CHANGE's
3GPP-SGSN-MCC-MNC, CHARGING_CORRELATION_EXCHANGE's
Access-Network-Charging-Identifier, which no other value carries), with clause
4.4.6.6's usage report in the Sponsored-Connectivity-Data's Used-Service-Unit
and 4.4.6.10's PC-Session-Recovery-Status. Clause 4.4.7's P-CSCF restoration
AAR, which its Rx-Request-Type PCSCF_RESTORATION tells apart, carries
Auth-Session-State NO_STATE_MAINTAINED, and the IMSI and APN where it holds no
address, and its AAA the same Auth-Session-State; clause 4.4.12's AAR, which
its MPS-Action AUTHORIZE_AND_ENABLE_MPS_FOR_AF_SIGNALLING tells apart, an
MPS-Identifier, a Media-Component-Description and the UE's address, and among
its Media-Component-Descriptions the one numbered 0 holding a
Flow-Description, an instance selector read on MPS-Action; a restoration AAR
holding no IMSI holds an address, read on Framed-IP-Address, since a rule on
Subscription-Id reads each instance, an MSISDN's too. An AAR subscribing to
ACCESS_NETWORK_INFO_REPORT carries Required-Access-Info (4.4.6.7), an AAR's
Reservation-Priority is DEFAULT where absent (4.4.1), an update's
Specific-Action only a one-time value, ACCESS_NETWORK_INFO_REPORT (12) or
Release 19's CN_HEALTH_MONITOR (21) (5.3.13), and a RAR's IP-CAN_CHANGE its
IP-CAN-Type, or an MA PDU session's in MA-Information, which a later ATSSS
report carries alone (Annex E.4). Clause 4.4.10 holds every extended bandwidth
AVP to more than 2^32-1 bit/s, at least 4294968 kbit/s.
Wireline-User-Location-Info holds the Cable or the BBF location, an
HFC-Node-Identifier never beside a GLI-Identifier and a Line-Type only beside
one (5.3.75); GLI-Identifier is `base64`; the AF's Framed-IPv6-Prefix is the
registry's TS 29.214 entry, the UE's full address with a prefix length of 128
(table 5.4.0.1). Codec-Data's first line is "uplink" or "downlink" and a
new-line, LF or CR LF (5.3.7), and a Media-Component-Description holds one
Codec-Data at most whose second line is "description" and its new-line
(5.3.16);
FLUS-Identifier starts "flus" (5.3.63), and Service-URN, the text after
"urn:service:", does not start with it (5.3.23). The initial or restoration
AAA's Supported-Features answering an AAR holding one has its M bit clear
(5.4.1). Flow-Description is clause 5.3.8's `ip-filter from any port to any`,
the restrictions of TS 29.212's `ip-filter` with no `assigned` and the source
port one port: "Lists or ranges shall not be used" stands in the source port's
item, and "a single IP flow" is no count of the destination's ports, ETSI TS
183 017 clause 7.3.17 printing it beside "Source and destination port (list or
ranges)" as this clause's address masks and omitted ports stand beside it.

The text-only rules are mostly conditions on an earlier message, the
session or a feature ("if the PCRF has previously requested to be updated
with this information", "When the Extended-Max-Requested-BW-NR feature is
supported", "Non-one-time-specific-action value(s) may only be provided in
the initial AA-Request"), what the PCRF has available, and texts no kind
reads: Codec-Data's other lines,
3GPP-User-Location-Info's layout chosen by its type, User-Equipment-Info's
digits, and HFC-Node-Identifier's CableLabs layout, which no reference of
the corpus names, a later AAR, the time it waits and its service
information (Retry-Interval, 4.4.1; an AAR only after the previous one's
answer, 4.4.2), what the PCRF received over Gx (4.4.9's several
Content-Versions), a component's number kept across two SDP offers (Annex
B.1.1), the server's FILTER_RESTRICTIONS for a filter no condition tests,
and the AAA's common features (5.4.1). A
Sponsored-Connectivity-Data's Granted-Service-Unit and Used-Service-Unit are
not held to one of CC-Input-Octets and CC-Output-Octets: the units are TS
29.212's usage monitoring's, whose clause 4.5.16 sets "the uplink and
downlink volume" as a threshold. A RAR's location report carries
ACCESS_NETWORK_INFO_REPORT (clause 4.4.6.7), but a RAR reporting a bearer's
release carries the location too, under its own Specific-Action, so that is
`text-only`.

The document names its extended bandwidth AVPs otherwise than it defines
them: clauses 5.3.14, 5.3.15, 5.3.32, 5.3.33 and 5.3.41 to 5.3.44 print
Extended-Max-Requested-Bandwidth-DL and the like for clauses 5.3.52 to
5.3.59's Extended-Max-Requested-BW-DL, clause 5.3.44 opens "The
Min-Desired-Bandwidth-DL AVP (AVP code 546)" for the UL AVP, and clause
5.3.24 names Extended-Max-Requested-BW-DL twice where the second is the UL.
Left unread: the M-bit and vendor settings of table 5.4.0.1; the sentences
saying a value or an AVP is "applicable" or "not applicable", with no
"shall" (Framed-IP-Address's values 0xFFFFFFFF and 0xFFFFFFFE, NID's "only
applicable in 5GS"); "will" and "may" sentences (Acceptable-Service-Info's
"only the Media-Component-Description AVP will be provided"); the procedure
clauses repeating clause 5.3.13's value descriptions (4.4.6.3, 4.4.6.4,
4.4.6.5, 4.4.6.9); and Annex A's P-CSCF procedures and Annex E's
interworking with 5GS, which state what an IMS node or a PCF does, not
what an Rx message carries.

## TS 32.299

TS 32.299 V19.0.0 is read completely for Rf and Ro: clause 6's procedure
clauses for what they state of one message, clause 7.1's Diameter AVPs and
every AVP clause of clause 7.2's 3GPP specific AVPs, 7.2.0A to 7.2.255,
and Annex B's overload control AVPs. Clauses 7.3 to 7.5 only list other
documents' AVPs. Release 18's copy, V18.0.0, prints every sentence read and
holds all 103 blocks. The commands' information-element tables of clauses
6.2 and 6.4 give each member's category, OM, OC, M, O or `-` for an AVP
3GPP does not use, which the corpus already reads
([grammar.md](grammar.md#information-elements)), so no block restates
them; two descriptions state more, read at their tables: the CCA's
G-S-U-Pool-Reference "Only used in ECUR and SCUR", and the CCR's
Announcement-Information "Not used in CCR", which its category OC
contradicts. Rf's commands print once under 3 and Ro's once under 4.

| | |
|---|---|
| clause 6's procedure clauses and tables (6.1.1, 6.1.2, 6.3.3 to 6.3.5, 6.4.2, 6.4.3, 6.5.1.1, 6.5.3, 6.5.4, 6.5.10.3) | 18 blocks |
| clause 7.1's AVP clauses (not its General and Void clauses) | 17 |
| with something to declare | 9, in 15 blocks |
| clause 7.2's AVP clauses, 7.2.0A to 7.2.255 (not Void) | 417 |
| with something to declare | 57, in 69 blocks |
| Annex B's overload control AVPs (B.2.1 to B.2.3) | 1 block |
| blocks | 103: 49 on an AVP wherever read, 19 within a grouped AVP, 35 within a command |
| readings | 126 |

| Rules | |
|---|---|
| `encoding`, a codec | 5: `e164-tbcd` 3 (ISUP-Location-Number, MSC-Address, VLR-Number), `labels` (Called-Station-Id), `digits` (Variable-Part-Value) |
| `encoding element` | 8, naming 8 entries of the registry, 3 checked ([above](#elements)) |
| `length` | 5: SM-Status, 1 octet, and Variable-Part-Value's digits by its Variable-Part-Type (4) |
| `range` | 7: Acct-Application-Id 3 in ACR and ACA, Auth-Application-Id 4 in CCR, CCA and RAR, Vendor-Specific-Application-Id's Vendor-Id 10415, PDP-Address-Prefix-Length 0 to 128 |
| `exclude` | 2: a Multiple-Services-Credit-Control's Reporting-Reason, none of the values one quota type's Used-Service-Unit carries, and a Message-Body's Content-Type no SDP |
| `requires`, `present-if`, `absent-if`, `excludes` | 7, 7, 1, 10 |
| `absent` | 7: Reporting-Reason at the level of each command, and Quota-Holding-Time within the CCR's Multiple-Services-Credit-Control |
| `differs` | 1: Requested-Party-Address within IMS-Information, but in VCS charging |
| `values` | 11: an ACA's Accounting-Record-Type and a CCA's CC-Request-Type the request's, in clauses 6.1.1, 6.1.2 and 6.3.3 to 6.3.5's flows |
| reading the request | 13: the 11 `values` rules, and the initial ACA's and CCA's Supported-Features with DIAMETER_ERROR_FEATURE_UNSUPPORTED |
| `default` | 15 |
| `members` | 5: `at-least-one` 4, Address-Domain, Basic-Service-Code, Offline-Charging's Multiple-Services-Credit-Control's Rating-Group, 3GPP-OC-Specific-Reduction's rating group or request type, and `only` under a condition, RFC 4006's Final-Unit-Indication's Final-Unit-Action with TERMINATE (clause 6.5.3) |
| `text-only` | 41, one of them the Supported-Features Vendor-Id |
| `partial` | 28 |

Most checked rules are defaults ("If this AVP is not present, this means
...") and clause 7.2.175's Reporting-Reason: never at command level, sent
only beside a usage report, a Used-Service-Unit always with its reason,
RATING_CONDITION_CHANGE with a Trigger. PDP-Context-Type is absent from
the CCA (clause 7.2.138), the command and its R bit read from the header:
the clause has it "only" in the initial CCR, but TS 32.251, which profiles
PS charging, lists it for the P-GW in the initial, update and termination
requests alike (table 6.3.3.1), so another CCR's is not refused;
Quota-Holding-Time, which "may only occur in a CCA command"
(clause 7.2.160), is absent from the CCR's Multiple-Services-Credit-Control;
a CCR reporting CHANGE_OF_UE_PRESENCE_IN_PRESENCE_REPORTING_AREA carries the
area's identifier and status in one Presence-Reporting-Area-Information of
its PS-Information (clause 7.2.236), read on the CCR through a path with an
instance selector; and RFC 4006's Final-Unit-Indication with TERMINATE
holding nothing else (clause 6.5.3) as a `members only` under a condition
on a path from the AVP itself. The
flows of clauses 6.1.1, 6.1.2 and 6.3.3 to 6.3.5 give an answer the record
or request type of its request, held to a success's answer where the step
says nothing of an error's; the refund's answer carries "the related result
code", whatever it is. Clause 6.5.10.3 reads an "initial" request as an
ACR[Start] or a CCR[Initial], whether an event's is one it does not say;
the request's Supported-Features, which the ACR's and CCR's ABNF leave to
their `* [ AVP ]`, no rule reads, and an answer with
DIAMETER_ERROR_FEATURE_UNSUPPORTED answers a request holding one.

The rest are read where the document prints the AVPs they bind. Each
Multiple-Services-Credit-Control of an Offline-Charging holds its
Rating-Group and not both Quota-Consumption-Time and Time-Quota-Mechanism
(clause 7.2.121), each instance read through paths from it; the clause lists
what the AVP carries for offline control, not that its `* [ AVP ]` admits
nothing else. A threshold is sent beside a Granted-Service-Unit of its unit
(clauses 7.2.229, 7.2.240, 7.2.243), within Multiple-Services-Credit-Control,
and a Quota-Consumption-Time or Time-Quota-Mechanism beside a time quota
(7.2.159, 7.2.228) in a CCA's own Multiple-Services-Credit-Control, since
Offline-Charging's sets the mechanism with no quota granted. A CCA answering
an EVENT_REQUEST, IEC's, holds no G-S-U-Pool-Reference, ECUR's and SCUR's
alone (table 6.4.3.1); a Trigger beside RATING_CONDITION_CHANGE names a
Trigger-Type, an empty one resetting the triggers instead (6.5.1.2); a
Basic-Service-Code holds one of Bearer-Service and Teleservice; the
Service-Information of Ro's CCR and CCA holds no Subscription-Id, "only
used on the Rf interface"; and Acct-Application-Id is 3 in the ACR and ACA,
Auth-Application-Id 4 in the CCR, CCA and RAR. Clause 7.1.11 has the
Result-Code operate as RFC 6733 and RFC 4006 describe it: the document's
own blocks on the ACA's and CCA's Failed-AVP set aside RFC 6733's reading of
every answer ([Precedence](#precedence)), so the ACA and the CCA read its
seven codes again beside DIAMETER_RATING_FAILED, where RFC 4006 and RFC
8506 read DIAMETER_RATING_FAILED's in every answer, which leaves RFC 6733's
reading standing in their own CCA. A Requested-Party-Address within
IMS-Information differs from the Called-Party-Address (clause 7.2.176) but
in a message holding a VCS-Information, whose paragraph does not repeat the
sentence; a Variable-Part-Value is digits, as many as its Variable-Part-Type's
row of table 7.2.242aD.1 says; a Message-Body's Content-Type is no SDP
(clause 7.2.103); and a CCA's Multiple-Services-Credit-Control with no
Quota-Consumption-Time consumes its quota from the point it is granted, as
with 0 (clause 6.5.4), which within Offline-Charging's is the Offline-Charging
AVP's own. That every area a CCR reports holds both the identifier and the
status is not read.

The text-only rules are conditions on the SIP signalling, the charging
domain, the node's configuration or an earlier message (Called-Asserted-
Identity "when the P-Asserted-Identity SIP header field is available",
User-Equipment-Info's digits for PS or IMS charging, Refund-Information "if
previously received in CCA for IEC", the client's default
Quota-Holding-Time, the server's support of Supported-Features, the
features a request is constructed with, the Envelope's reports an earlier
Envelope-Reporting asked for, POOL_EXHAUSTED in the
Multiple-Services-Credit-Control "if all quota types use the same pool"),
texts, orders and comparisons no kind reads (User-Name's NAI,
Time-Indicator below the granted quota, Service-Context-Id's form, the
Envelopes' and
Transit-IOI-List's chronological order, the hours, minutes and dates a
Variable-Part-Value's digits write), what an absent AVP
means where that is no value or no `default` holds alone
(PDP-Address-Prefix-Length's 64, an IPv6 PDP-Address's alone;
Time-Indicator's), and NOTEs, which state no requirement (SDP-Media-
Component's charging identifiers, Trigger-Type's values not used together).
Authorised-QoS's and Subscriber-Role's "This AVP is not used" and
SM-Discharge-Time "only used in scenarios in which the delivery of the
Delivery-Report ... is being charged" are text-only. The values for all
quota types of clause 7.2.175 "are used directly" in the
Multiple-Services-Credit-Control, which says what they mean, not that a
Used-Service-Unit never carries one; UNI-PDU-CP-Only-Flag's default is the
value 0 an absent AVP means, the clause's "when Control Plane CIoT EPS
Optimization is enabled" qualifying both.

The document is wrong in places the corpus reads around: clause 7.2.171Ab
holds Related-Trigger to a Trigger-Type "indirect change condition" clause
7.2.236 does not define (it is Change-Condition's 34, clause 7.2.37), read
`text-only`; clause 7.2.236 prints "74 CHANGE_IN_SERVING_PLMN_RATE_CONTROL"
at the end of value 73's description paragraph, which a correction inserts as
Trigger-Type's value 74, and clause 7.2.207 prints SM-Message-Type's value 2
"2. SM Service Request", which an input patch reads as the others are read;
clause 7.2.46B's heading and text name CSG-Membership-Indication
CSG--Indication; clause 7.2.138's PDP-Context-Type "shall only be present
in the CCR[Initial]", which the block reads in the CCA alone, where table
7.2.0.1 marks it for the ACR too, so no ACR's is read absent; table 6.4.2.1
puts
Announcement-Information OC in the CCR beside "Not used in CCR.", which
table 7.2.0.1, marking it for the CCA alone, agrees with, read `text-only`;
clause 7.2.103's "application-sdp" is no media type, read as RFC 3261's
"application/sdp", both spellings and the type with a parameter excluded;
clause 7.2.35B types Civic-Address-Information OctetString where table
7.2.0.1 types it UTF8String; clause 6.5.1.3 names
RATING_CONDITION_CHANGE RATING_CONDITION_ANGE, beside the sentences clause
7.2.175 states and the file reads there; and clause 6.5.5 names
DIAMETER_AUTHORIZATION_REJECTED DIAMETER-AUTHORIZATION-REJECTED. Left
unread: "is" sentences (Traffic-Data-Volumes' 3GPP-Charging-Id "is
included when charging per IP-CAN session is active", Served-Party-IP-
Address "only provided by the P-CSCF"); the sentences saying a value is
"only applicable" (Trigger-Type's 24 and 62, the CCR table's 3GPP-RAT-Type);
the Rating-Group's "unique Rating Group value" of each quota, which RFC 4006
states; the result codes' descriptions of clause 7.1.11 but
DIAMETER_RATING_FAILED's Failed-AVP and the Result-Code's operating as RFC
6733 and RFC 4006 describe it, and the result codes clause 6's
procedures answer with, which are what a node answers, not a condition on
an AVP; and clause 6.3.7.1's Tariff-Change-Usage "not used directly within
the Multiple-Services-Credit-Control AVP", which the command's struck member
already says.

## TS 29.338

TS 29.338 V19.3.0 is read completely for S6c and SGd/Gdd: clause 4's common
aspects, every AVP clause of clauses 5.3.3 and 6.3.3, every C row of the
information-element tables of clauses 5.2.1.1, 5.2.2.1, 5.2.3.1, 6.2.1.1,
6.2.2.1 and 6.2.3.1 and the M and O rows stating a condition, the commands'
clauses 5.3.2.2 and 6.3.2.2, the routing clause 5.3.1.1.2, clause 7's
result codes, and the procedure clauses for what they state of one
message. Release 18's copy, V18.2.0, holds 145 of the 157 blocks V19.3.0
holds and one of its own: it prints no MPS-Priority sentences in clauses
5.2.1.3, 6.2.1.2 and 6.2.2.3, no Serving-Node Alert rows or their NOTE in
table 5.2.3.1-2 and no failed-delivery rows in table 5.2.3.1-1, and its
MWD-Status table ends at bit 4, read in a block whose quote only it
prints. S6c's commands print once under
16777312 and SGd's under 16777313; ALR and ALA serve SGd and Gdd too under
S6c's application (clause 6.3.2.2), so the tables of clauses 5.2.2.1 and
6.2.3.1 both describe the one print.

| | |
|---|---|
| AVP clauses (clauses 5.3.3 and 6.3.3, not their General clauses) | 57 |
| with something to declare | 22, in 39 blocks |
| with nothing to declare | 35 |
| information-element C rows | 40, of which 35 state a condition |
| the tables' blocks (clauses 5.2.1.1 to 6.2.3.1), M and O rows and each answer's Result among them | 57 |
| clause 4's common aspects (4.5, 4.9), 5.2.1.3's HSS, 5.3.1.1.2's routing, 5.3.2.2's and 6.3.2.2's commands, 6.2.1.2's and 6.2.2.3's MPS, 7.3.1's result codes | 30, 10, 3, 2, 10, 2, 5 blocks |
| blocks | 158 in the file, V19.3.0 holding 157 and V18.2.0 146: 118 within a command, 19 within a grouped AVP, 21 on an AVP wherever read |
| readings | 169 |

| Rules | |
|---|---|
| `encoding`, a codec | 7: `e164-tbcd` 4 (SC-Address, SMS-GMSC-Address, SMSF-3GPP-Number, SMSF-Non-3GPP-Number), `digits` 3 (HSS-ID, the SRR's and TFR's User-Name) |
| `encoding element` | 9, naming 4 entries of the registry; 8 rules checked, 1 not ([above](#elements)) |
| `length` | 4: SM-RP-UI, at most 200 octets, and HSS-ID and the SRR's and TFR's User-Name, 6 to 15 digits |
| `range` | 10: Auth-Session-State NO_STATE_MAINTAINED in each of the 10 commands |
| `exclude` | 5: Result-Code in each answer, none of 5550 to 5558 |
| `requires`, `present-if`, `absent-if`, `excludes` | 26, 12, 9, 9 |
| `values` | 2: Feature-List-ID 1 within a 3GPP Supported-Features, in S6c's messages and in SGd's |
| `absent` | 20: Authorization-Lifetime and Session-Timeout in each of the 10 commands |
| reading the request | 3: the SRA's Serving-Node in a success's answer to a request without SM-Delivery-Not-Intended, the TFA's Requested-Retransmission-Time only after a Maximum-Retransmission-Time and no later than it |
| `at-most` | 1: the TFA's Requested-Retransmission-Time, the TFR's Maximum-Retransmission-Time at most (table 6.2.2.1/2) |
| `differs` | 4: Additional-Serving-Node's SGSN-Number and MSC-Number, the Serving-Node's not repeated, in the SRA and the RDA |
| `bits` | 7: `only` 6 (a flags AVP's NOTE that undefined bits are cleared, MWD-Status's once per release), `at-least-one` (the SGd ALR's SMS-GMSC-Alert-Event) |
| `members` | 2: `at-least-one`, Serving-Node's and Additional-Serving-Node's numbers |
| `present` | 2: the TFR's SM-Delivery-Timer and SM-Delivery-Start-Time, which "should be included" |
| `text-only` | 58, 10 of them Vendor-Specific-Application-Id's in each command and 10 the Supported-Features Vendor-Id |
| `partial` | 18 |

Clause 4.5's "shall include ... the Auth-Session-State AVP set to the value
NO_STATE_MAINTAINED (1)" and "Neither the Authorization-Lifetime AVP nor the
Session-Timeout AVP shall be present" are read in each of the ten commands, the
two AVPs RFC 6733 defines admitted through each body's `* [ AVP ]`. Clauses
5.3.2.2's and 6.3.2.2's "The Vendor-Specific-Application-Id AVP shall not be
included in any command sent by Diameter nodes supporting applications defined
in this specification" is `text-only` in each: it binds the sending node, the
next sentence has the receiver ignore the AVP, and the NOTE has every command
format print it for intermediate agents not complying with RFC 6733, so a
message captured past such an agent may hold it rightly. Clause 4.9's "for
features defined in this document, the Vendor-Id AVP shall contain the vendor ID
of 3GPP (10415)" is `text-only` in each command carrying Supported-Features: TS
29.229 clause 6.3.29 has a vendor's own features carry its own Vendor-Id, and
only the Vendor-Id and Feature-List-ID tell which list an AVP carries, so
whether it is the document's the message does not say. Clauses 5.3.3.12's and
6.3.3.8's Feature-List-ID 1 is the 3GPP list's, the one whose Vendor-Id is
10415, read within Supported-Features in S6c's messages and in SGd's
(`; Application-ID:`), as TS 29.273's four applications' are. Serving-Node's and
Additional-Serving-Node's "The following combinations are allowed" (clauses
5.3.3.6 and 5.3.3.7) are read member by member: one of the numbers present, and
each member only beside the others of its combination; combination b's condition
is the HSS's, so its members are allowed whatever it. Each answer's Result row
holds the Experimental-Result to the 3GPP vendor, and clause 7.3.1's "the
Result-Code AVP shall be absent" beside one of its ten codes is read in each
answer as TS 29.329's clause 6.2 is: an Experimental-Result under the 3GPP
Vendor-Id, and no Result-Code holding one of the codes, 5550 to 5558, but
DIAMETER_ERROR_USER_UNKNOWN, whose 5001 is RFC 6733's DIAMETER_AVP_UNSUPPORTED
too; the row's mandatory result is a Result-Code where the answer holds no
Experimental-Result, the body printing both optional. An SRR's or ALR's or
RDR's SMSMI-Correlation-ID holds the destination's
SIP-URI and neither the originating one nor the HSS-ID, an OFR's all three and a
TFR's the two SIP-URIs, read through paths from the command, whose
SMSMI-Correlation-ID other commands fill otherwise; a TFA's
Requested-Retransmission-Time "may only be present if" the answer reports
DIAMETER_ERROR_ABSENT_USER and the request held a Maximum-Retransmission-Time.
The SM-Delivery-Failure-Cause an OFA or TFA carries with
DIAMETER_ERROR_SM_DELIVERY_FAILURE holds one of the causes its table names,
clause 6.3.3.6's values, read under that code alone, which the row's list
is conditioned on; the TFA's "UE error" is EQUIPMENT_PROTOCOL_ERROR, MAP's
equipmentProtocolError, which clause 6.3.3.6's NOTE says the values follow.
An RDR holds at least one node's SM-Delivery-Outcome with its
SM-Delivery-Cause, not a diagnostic alone, a path three AVPs deep from the
command, and no MSC's cause beside an MME's, read on the causes within
SM-Delivery-Outcome. An OFR's outcome is the IP-SM-GW's with its cause.
HSS-ID and the SRR's and TFR's User-Name, an IMSI or an HSS-ID, are digits,
6 to 15 (TS 23.003 clauses 2.2 and 5.3). An SGd ALR, which its
SMS-GMSC-Alert-Event tells from S6c's, names one of the two events, and its
new serving node holds the MME's number for MT SMS or the SGSN's number
(table 6.2.3.1-1).

The text-only rules are mostly conditions on the node, a feature, the
subscription, what the HSS stores or an earlier message ("shall be present
when the MSISDN exists", "if the SMS-GMSC supports receiving of the two
numbers from the HSS", "when given by the MME and stored in the HSS", "if
the feature \"SMSF-Support\" is not supported", "shall be present when the
request is sent to a MME", "If allowed by local policy"). A row whose
condition is partly the node's keeps the part a message shows where that
part alone holds of every message the row allows: an SRR without an MSISDN
carries a User-Name, and an SRA's Serving-Node is held to a success's answer
to a request without SM-Delivery-Not-Intended, whose answer "may" lack it.
Clause 5.2.1.3's IP-SM-GW number for an SMSMI-Correlation-ID is text-only:
it binds an HSS answering a request it does not forward, and the HSS
forwards requests to an SMS Router as a proxy (clause 5.3.1.1.2), which
answer the SRA does not tell apart. The routing clause's Destination-Host
"if the SMS-GMSC or the SMS router has stored or can obtain the
address/name" of the HSS, the MPS-Priority of an OFR or TFR after an earlier
IDR, ULA or SRA, and the RDR's failed nodes "as previously provided" in an
earlier SRA are text-only.
An Additional-Serving-Node not repeating the Serving-Node (tables
5.2.1.1-2 and 5.2.3.1-2) is read a member at a time, its SGSN-Number and
its MSC-Number differing from the Serving-Node's, an SGSN or an MSC
serving once; `partial`, since the MME's fields may carry an SMSF
registered for either access (clause 5.3.3.7, c), one SMSF for both, and
the names and realms are not read. The RDA's Alert MSISDN, the one the HSS
stores, is the HSS's. The Requested-Retransmission-Time is
within the request's Maximum-Retransmission-Time, `at-most`, two Times
compared by era.
SM-Delivery-Timer's and SM-Delivery-Start-Time's "should be included" in
the TFR, a presence with no condition of an AVP the ABNF prints optional,
are read as `present`. The SRA's
"only one serving node address" without the GPRS indicator is text-only,
since an HSS answering an SMS-GMSC without SMSF-Support may carry an SMSF's
address in Additional-Serving-Node (clause 5.3.3.13).

The document is wrong in places the corpus reads around: clause 5.2.1.3
names DIAMETER_SUCCESS DIAMETER_SUCCESSFUL and DIAMETER_ERROR_SERVICE_BARRED
DIAMETER_ SERVICE _ERROR_BARRED, in sentences no block reads; clause
6.3.3.10 types SM-Delivery-Timer Integer where table 6.3.3.1/1 types it
Unsigned32, which the corpus keeps, no rule reading its value; clause
5.3.3.6's body prints an IP-SM-GW-Realm no allowed combination names,
read `text-only`; clause 6.2.2.2 answers a facility not supported with
DIAMETER_ERROR_FACILITY_NOT_SUPPORTED, and clause 7.3.10 allows the MME
DIAMETER_ERROR_SERVICE_BARRED, where the TFA's Result row lists neither,
so no rule holds the TFA to the row's list; clause 6.3.3.12's OFR-Flags
bit names UTRAN under both the set bit's Gdd and the cleared bit's SGd, and
no rule reads the bit; and clause 5.3.3.11's heading names
SGSN-Absent-User-Diagnostic-SM SGSN-Absent-Subscriber-Diagnostic-SM. Left
unread: the C rows saying only what an AVP holds when present ("This
information element shall contain the RP-Message Type Indicator") and the
"may" rows (Absent-User-Diagnostic-SM "may be present when
Experimental-Result-Code is set to DIAMETER_ERROR_ABSENT_USER"); clause
4.7's Capabilities-Exchange AVPs, which are RFC 6733's commands' and this
file does not print; the routing clause 6.3.1, which says what a node that
can obtain an address puts in Destination-Host; the SM-RP-SMEA's
Type-of-Address bits, which TS 23.040 clause 9.1.2.5 draws in a figure the
element's entry does not read; the procedures' result codes, which are
what a node answers with; the sentences repeating
a table row (clause 6.2.2.3's SMS-GMSC address beside a
Maximum-Retransmission-Time), read at the row; Feature-List's SMSF-Support
description, which the SRA's NOTE rows read; and Annex A's DRMP, an
operator's priority.

## TS 29.128

TS 29.128 V19.2.0 is read completely for T6a/T6b, T6ai/T6bi and T7: the
information-element tables of clause 5's procedures (5.2.1 to 5.8.1), with
the procedure clauses for what they state of one message, clause 6.1's
common aspects, clause 6.2.2's commands, clause 6.3's result codes and
every AVP clause of clause 6.4. Of the 123 blocks, V19.2.0 holds 122 and
Release 18's copy, V18.0.0, 121: Release 18 prints no clause 5.2.2.8, whose
store and forward satellite event Release 19 added, and its clause 6.4.3
names no use of the Extended Reference IDs feature by the MME, read in a
block of its own. Each command prints once under
16777346, for every interface, so a table describing one direction of a
command (the MME's or SGSN's Connection-Management-Request of clause 5.7.1,
the SCEF's of 5.8.1) describes the one print: a rule is read only where it
holds of both, as an establishment's AVPs, which the SCEF never requests.

| | |
|---|---|
| AVP clauses (clause 6.4, not its General clause) | 45 |
| with something to declare | 16, in 19 blocks |
| with nothing to declare | 29 |
| information-element C rows | 18, of which 15 state a condition |
| the tables' blocks (clauses 5.2.1 to 5.8.1), M rows and each answer's Result among them | 33 |
| procedure clauses (5.2.2.0 to 5.2.2.8, 5.2.3, 5.6.3, 5.7.2) | 11 blocks |
| clause 6.1.4's sessions, 6.1.6's routing, 6.1.9's Supported-Features, 6.2.2's commands, 6.3.3's result codes | 30, 5, 10, 10, 5 blocks |
| blocks | 123 in the file, V19.2.0 holding 122 and V18.0.0 121: 100 within a command, 10 within a grouped AVP, 13 on an AVP wherever read |
| readings | 124 |

| Rules | |
|---|---|
| `encoding`, a codec | 2: `apn-ni` and `labels` (Service-Selection, "the APN Network Identifier as specified in TS 23.003 [24] clause 9.1", as TS 29.336's identical sentence is read) |
| `encoding element` | 10, naming 10 entries of the registry; 5 rules checked, 5 not ([above](#elements)) |
| `range` | 10: Auth-Session-State NO_STATE_MAINTAINED in each of the 10 commands |
| `exclude` | 7: Uplink-Rate-Limit and Downlink-Rate-Limit 1 to 9, each answer's Result-Code none of the codes clause 6.3.3 lists but 5001 |
| `requires`, `present-if`, `absent-if`, `excludes` | 16, 14, 5, 2 |
| `absent` | 20: Authorization-Lifetime and Session-Timeout in each of the 10 commands |
| reading the request | 2: the CMA's PDN-Connection-Charging-ID answering an establishment with DIAMETER_SUCCESS, the TDA's Requested-Retransmission-Time |
| `at-most` | 1: the TDA's Requested-Retransmission-Time, the TDR's Maximum-Retransmission-Time at most (clause 5.6.3) |
| `values` | 2: a reachability report's Reachability-Information REACHABLE_FOR_DATA, the TDA's Result-Code DIAMETER_SUCCESS beside the Acknowledged Delivery bit |
| `bits` | 2, each `only`: CMR-Flags, TDA-Flags |
| `text-only` | 40, 10 of them Vendor-Specific-Application-Id's in each command and 10 the Supported-Features Vendor-Id |
| `partial` | 11 |

Clause 6.1.4's session handling and clause 6.2.2's Vendor-Specific-
Application-Id are read in each of the ten commands as TS 29.338's clauses
4.5 and 5.3.2.2 are, and clause 6.3.3's "the Result-Code AVP shall be
absent" beside one of its twelve codes in each answer, TS 29.172's
DIAMETER_ERROR_UNREACHABLE_USER (4221) among them. Clause 5.2.2's report
contents are read within Monitoring-Event-Report, as the document prints
its body: the event a report carries is its Monitoring-Type, TS 29.336's
Unsigned32, whose values clause 8.4.7 names, so a location report
(LOCATION_REPORTING) carries its EPS-Location-Information, a communication
failure's (COMMUNICATION_FAILURE) its Communication-Failure-Information, and
a reachability report (UE_REACHABILITY, or UE_REACHABILITY_AND_IDLE_STATUS_
INDICATION without an Idle-Status-Indication, its NOTE says)
Reachability-Information REACHABLE_FOR_DATA, written 1 in a `values` rule,
and an Idle-Status-Indication is one of the two idle status events'. An
RIR's report of PDN_CONNECTIVITY_STATUS holds its
PDN-Connectivity-Status-Report and one of SAT_SF_OPERATION_INFO its
SAT-SF-Operation-Info, read on each Monitoring-Event-Report of the RIR, its
paths reading that report, as TS 29.336 reads S6t's: the configuration
answer's immediate report of a UE with no PDN connection carries none (TS
29.336 clause 8.4.77). Connection-Action is an Unsigned32 too, clause 6.4.18
naming CONNECTION_ESTABLISHMENT. Each answer's Result row is a Result-Code
where the answer holds no Experimental-Result, the body printing both
optional, as TS 29.338's are; a TDA with TDA-Flags' Acknowledged Delivery
bit (bit 0) answers a successful delivery, DIAMETER_SUCCESS (clause 5.6.3).
The RIR's User-Identifier holds the MSISDN or the External-Identifier, and
so does the MME's CIR's (table 5.4.1-1), the SCEF's naming none; an
S1AP-Cause has its category, one of clause 6.4.5's five, in a Cause-Type
beside it (clause 6.4.6). The IMSI an ODR's, TDR's and CMR's
User-Identifier holds is digits as TS 29.336 clause 6.4.2 reads its
User-Name, the User-Identifier this document re-uses.

The text-only rules are mostly conditions on the node, a feature, the
subscription or what a node needs to send ("if present in the subscription
data received from the HSS", "if the MME or SGSN receives Extended PCO
information from the UE", "If an immediate report is available", "When the
\"Extended Reference IDs\" feature is supported", "if Serving PLMN Rate
Control is configured"), a request's purpose its own AVP's presence already
tells (Non-IP-Data "shall be present when the request conveys Non-IP
data"). The TDA's Requested-Retransmission-Time is within the request's
Maximum-Retransmission-Time, `at-most`, the two Times compared by era.
Clause 6.1.6's
Destination-Host, the SCEF-ID an earlier S6a/b exchange or the subscribed
APN gave, a host the SCEF knows or one an earlier request's Origin-Host
named, and kept by the IWK-SCEF as a proxy, is text-only in the RIR, CIR,
ODR, TDR and CMR; so is clause 5.2.3's list of statuses an RIA holds for an
RIR of several reports, as many as the request's no more, the SCEF
leaving out the successful ones. The CMR's RAT-Type and
Visited-PLMN-Id "shall be present if the request is for a T6a/b connection
establishment or for a T6a/b connection update" are read of an
establishment alone: an update is the SCEF's request too (clause 5.8.1),
whose table names neither.

The document is wrong in places the corpus reads around: clauses 5.2.2.7
and 5.2.2.8 number PDN_CONNECTIVITY_STATUS 8 and SAT_SF_OPERATION_INFO 9,
the values clause 5.2.2.2 and 5.2.2.6 give UE_REACHABILITY_AND_IDLE_STATUS_
INDICATION and AVAILABILITY_AFTER_DDN_FAILURE_AND_IDLE_STATUS_INDICATION,
where TS 29.336 clause 8.4.7, which defines Monitoring-Type, numbers them
10 and 11, so the two events' rules read the names; table 5.8.1-1 has the
SCEF's
Connection-Action indicate "a T6a/b connection update" where clauses 5.8.1
and 5.8.3 have it request a release too; and clause 6.4.35's text runs
into Annex A's heading, "Annex A (normative): Diameter overload control
mechanism". Left unread: the C and O rows saying only what an AVP holds when
present and the "may" rows (the TDA's Requested-Retransmission-Time "may be
present if" the answer reports DIAMETER_ERROR_USER_TEMPORARILY_UNREACHABLE);
clause 6.1.7's Capabilities-Exchange AVPs, RFC 6733's commands'; clauses
6.1.3's accounting and 6.1.4's re-authorization and session termination
requests, commands this application does not print, which the Wireshark
plugin notes as unknown under its id; the procedures' result codes, which
are what a node answers with; the other Unsigned32 AVPs' value lists, which
the clauses do not say are all a sender may send; and Annex A's overload
control and Annex B's DRMP.

## TS 29.336

TS 29.336 V19.1.0 is read completely for S6m/S6n and S6t: the
information-element tables of clauses 5.2.1.1, 7.2.1.1, 7.2.2.1 and 7.2.3.1,
with the procedure clauses for what they state of one message, clauses 6.1
and 8.1's common aspects, 6.2.2's and 8.2.2's commands, 6.3.3's and 8.3.3's
result codes and every AVP clause of clauses 6.4 and 8.4. Release 18's copy,
V18.2.0, holds 170 of the 171 blocks: its Supported-Monitoring-Events table
ends at bit 8, and it prints no sentence of its own a bits rule could be
pinned to. SIR and SIA print once under 16777310 for S6m and S6n alike, the
S6m/S6n Indicator of SIR-Flags telling the MTC-IWF's request from the
MTC-AAA's (table 6.4.10/1); S6t's commands print once under 16777345, NIR
and NIA serving both directions, the SCEF's request told apart by its
NIDD-Authorization-Request and the HSS's by its NIDD-Authorization-Update
(table 7.2.3.1-1). Whether an S6t External-Identifier names a group the
User-Identifier's Type-Of-External-Identifier says, which its `* [ AVP ]`
admits as clause 8.4.36's S6t format prints it, its absence an individual
UE's identity, read in S6t's messages alone (`; Application-ID: 16777345`):
TS 29.283's User-Identifier holds an MC service user's identity.

| | |
|---|---|
| AVP clauses (clauses 6.4 and 8.4, not their General clauses) | 103 |
| with something to declare | 42, in 74 blocks |
| with nothing to declare | 61 |
| information-element C rows | 16, each stating a condition |
| the tables' blocks (clauses 5.2.1.1 to 7.2.3.1), M and O rows and each answer's Result among them | 34 |
| procedure clauses (5.2.1.2 to 5.2.1.4, 7.2.1.2, 7.2.2.2, 7.2.2.3, 7.2.3.2) | 18 blocks |
| clauses 6.1.4's and 8.1.4's sessions, 8.1.6's routing, 6.1.9's and 8.1.9's Supported-Features, 6.2.2's and 8.2.2's commands, 6.3.3's and 8.3.3's result codes | 24, 1, 8, 8, 4 blocks |
| blocks | 171: 99 within a command, 42 within a grouped AVP, 30 on an AVP wherever read |
| readings | 186 |

| Rules | |
|---|---|
| `encoding`, a codec | 5: `e164-tbcd` 2 (the SIR's SCS-Identity, IP-SM-GW-Number), `apn-ni` (Service-Selection, "the APN Network Identifier ... per 3GPP TS 23.003"), `ip-address` (PDN-Connectivity-Status-Report's Served-Party-IP-Address), `digits` (User-Identifier's User-Name) |
| `length` | 1: User-Identifier's User-Name, the IMSI, 6 to 15 digits |
| `range` | 7: Auth-Session-State NO_STATE_MAINTAINED in each of the 6 S6t commands, PDN-Connectivity-Status-Report's Non-IP-PDN-Type-Indicator TRUE |
| `exclude` | 5: PDN-Connectivity-Status-Report's PDN-Type IPv4_OR_IPv6, each answer's Result-Code none of the codes clauses 6.3.3 and 8.3.3 list but 5001 |
| `requires`, `present-if`, `absent-if`, `excludes` | 36, 20, 17, 15 |
| `differs` | 1: a Suggested-Network-Configuration's SCEF-Reference-ID-for-Deletion, not its SCEF-Reference-ID where it holds a network parameter (clause 8.4.66) |
| `absent` | 12: Authorization-Lifetime and Session-Timeout in each of the 6 S6t commands |
| `equals` | 1: the CIR's Origin-Host, the SCEF-ID of its Monitoring-Event-Configuration |
| reading the request | 19: the SIA's Service-Data after the SIR's Service-ID, its User-Identifier answering S6n, each holding no two identities, and its Auth-Session-State, Authorization-Lifetime and Session-Timeout answering the MTC-IWF, the CIA's User-Identifier, Number-Of-UEs and IMSI-Group-Id as the CIR's group or flags ask, its Monitoring-Event-Config-Status after a Monitoring-Event-Configuration but for an IMSI Group Id retrieval and its Enhanced-Coverage-Restriction-Data after the query, the NIA's NIDD-Authorization-Response answering the HSS's update, present and holding the IMSI after a success for an MSISDN or an individual UE's External Identifier, its Group-User-Identifier for a group, its Granted-Validity-Time, the CIA's Supported-Services where the CIR's and its own feature lists show MONTE |
| `at-most` | 1: the NIA's Granted-Validity-Time, the NIR's Requested-Validity-Time at most (clause 7.2.3.2) |
| `occurs` | 1: NIDD-Authorization-Update's APN-Validity-Time, one alone where one holds no Service-Selection (clause 8.4.65) |
| `default` | 7: Reachability-Type, MONTE-Location-Type, Scheduled-Communication-Time's Day-Of-Week-Mask, every day, 127 as RFC 5777 reads it, and Time-Of-Day-Start, Type-Of-External-Identifier, Supported-Monitoring-Events, PLMN-ID-Requested |
| `values` | 4: Maximum-Number-of-Reports at most one for an SMS reachability or a last known location (clause 8.4.8), Auth-Session-State NO_STATE_MAINTAINED in the SIR and SIA where the S6m/S6n Indicator is set, Service-Result's Vendor-Id 0 or 10415 |
| `bits` | 16: `only` 12, a flags AVP's NOTE that undefined bits are cleared, Supported-Monitoring-Events' in Release 19 alone; `at-most-one` 4 (Reachability-Type, IMEI-Change, Battery-Indicator's bit 0 against bits 1 and 2) |
| `members` | 13, each `at-least-one`: User-Identifier not empty, Serving-Node's and Additional-Serving-Node's numbers, the reference IDs of Monitoring-Event-Configuration, AESE-Communication-Pattern and Updated-Network-Configuration, the SCEF's NIDD-Authorization-Request's APN, each Group-User-Identifier's IMSI and MSISDN or External-Identifier, AdditionalIdentifiers, Exclude-Identifiers, Include-Identifiers, Enhanced-Coverage-Restriction's lists |
| `text-only` | 47, 8 of them Vendor-Specific-Application-Id's in each command and 8 the Supported-Features Vendor-Id |
| `partial` | 33 |

Clauses 6.1.4 and 8.1.4's session handling and clauses 6.2.2 and 8.2.2's
Vendor-Specific-Application-Id are read in each of the eight commands as TS
29.338's clauses 4.5 and 5.3.2.2 are, clause 6.1.4's where the S6m/S6n
Indicator is set, the SIA's where its request's is: the clause has sessions
between the MTC-IWF and the HSS implicitly terminated, and no clause says so
of the MTC-AAA's, one print with the MTC-IWF's. Clauses 6.3.3's and 8.3.3's
"the Result-Code AVP shall be absent" beside one of their three and eight
codes is read in each answer, and each answer's Result row is a Result-Code
where the answer holds no Experimental-Result, the body printing both
optional, as TS 29.338's are; clause 7.2.2.3's RIA with Experimental-Result
DIAMETER_SUCCESS holds it too. The tables' "exactly one" identifier
of a request's User-Identifier (the SIR's, the CIR's) is read through paths
from the command as at least one of those the row names and no two, the
MTC-AAA's request holding only the IMSI (clause 5.2.1.4); Serving-Node's and
Additional-Serving-Node's "The following combinations are allowed" (clauses
6.4.12 and 6.4.13) member by member as TS 29.338 reads its own, combination g
naming the IP-SM-GW-Realm TS 29.338's leaves out. A CIR deleting all
monitoring events carries no new one, a Monitoring-Event-Configuration with
a reference ID (clause 7.2.1.2); an RIR's report of PDN_CONNECTIVITY_STATUS
its PDN-Connectivity-Status-Report (clause 8.4.77), read on each
Monitoring-Event-Report, its paths reading that report; and the HSS's NIR
its Destination-Host (clause 8.1.6). The S6n SIA's User-Identifiers each
hold no two of the user's identities, read on each instance (clause 5.2.1.2),
the CIA's an External Identifier or an MSISDN; the CIA's
Monitoring-Event-Config-Status is held to a success but for an IMSI Group
Id retrieval, which clause 7.2.1.2's step 3a answers before any
configuration is handled. The NIA answering a success for an MSISDN, or for
an External Identifier its Type-Of-External-Identifier does not name a
group's, holds the NIDD-Authorization-Response with the IMSI (clause
7.2.3.2's steps 4 and 5), and one with NIA-Flags' Incomplete
Group-User-Identifier-List bit its first segment (step 6a). A
User-Identifier's User-Name, the IMSI, is digits, 6 to 15 (TS 23.003 clause
2.2), a Type-Of-External-Identifier stands beside an External-Identifier,
an Enhanced-Coverage-Restriction holds one of its two lists and not both,
and a Service-Result's Vendor-Id is 0 or 10415. Maximum-Number-of-Reports'
conditions hold where the Monitoring-Event-Configuration has a reference ID,
the Monitoring-Type of a deletion alone being ignored (clause 8.4.2), and
of an absent Reachability-Type or MONTE-Location-Type too, whose
defaults are the values the clause names (clauses 8.4.12, 8.4.16). The
NIA's granted validity time is no later than the NIR's requested one, two
Times compared by era (clause 7.2.3.2), and an APN-Validity-Time without a
Service-Selection, for all granted authorizations, is the
NIDD-Authorization-Update's only one. A Suggested-Network-Configuration
holding a Subscribed-Periodic-RAU-TAU-Timer, Active-Time or
DL-Buffering-Suggested-Packet-Count deletes no configuration of its own
reference ID, the deletion taking precedence (clause 8.4.66), read on each
SCEF-Reference-ID-for-Deletion but beside an SCEF-Reference-ID-Ext, whose
group's required SCEF-Reference-ID is a placeholder. A successful CIA to a
CIR holding a Monitoring-Event-Configuration, and asking no IMSI Group Id
retrieval, holds Supported-Services where the CIR's feature list 1 of the
3GPP vendor and the CIA's both set MONTE, bit 0 (clause 7.2.1.2), the
Supported-Monitoring-Events within it not read; the list is read as 1 by
assumption, clause 8.4.23.1 and table 8.4.23-1 giving S6t's one list no
number, so that a pair numbering it otherwise leaves the rule unchecked.
The
blocks with no scope, or within a grouped AVP, hold where TS 29.128 and TS
29.272 read the AVPs, which they re-use from this document
([Precedence](#precedence)): Monitoring-Event-Configuration's reference IDs
and Maximum-Number-of-Reports in T6a's, which TS 29.272's own blocks on the
AVP set aside in S6a's, Battery-Indicator's bits in S6a's
Communication-Pattern-Set.

The text-only rules are mostly conditions on the node, a feature, the
subscription, what the HSS stores or decides, or an earlier message ("if
available, the MSISDN of the user shall also be returned", "It shall be
present if the user is not registered in any serving node", "When the
\"Extended Reference IDs\" feature is supported", "following a previous NIA
with an incomplete Group User Identifier List"), which node sends a SIR,
which only the bit itself shows (clauses 5.2.1.3, 5.2.1.4), a request's
purpose its own AVP's presence tells (AdditionalIdentifiers), and what an
absent AVP means where that is no value of its own (Reference-ID-Validity-
Time, the PLMN lists' Visited-PLMN-Id, an APN-less
APN-Validity-Time or PDN-Connectivity-Status-Configuration). The rest a
single message could show but no kind says: External-Identifier's
identifier, a UE's or a group's of TS 23.003 clauses 19.7.2 and 19.7.3 by
the interface and Type-Of-External-Identifier, a username@realm text no
codec reads; which of Service-Result's two Vendor-Ids goes with its code,
which turns on which document defines a code the base protocol's and 3GPP's
share numbers of (5001); and
two Served-Party-IP-Addresses of one family or beside a PDN-Type not IPv4v6,
no kind counting a family's addresses; an IPv6 one's lower 64 bits zero
"for the IPv6 prefix", which the AVP does not tell from the full address
the MME reports where it has it (TS 23.682 clause 5.6.3.9); the
configuration statuses a CIA holds against the configurations its CIR held and
the statuses an RIA holds for an RIR of several reports (clause 7.2.2.3), no
rule pairing two lists' entries, and the SCEF leaving out the successful ones; a
configuration with neither Maximum-Number-of-Reports nor Monitoring-Duration a
one-time request (clause 8.4.2), a default `default` cannot condition; and
Time-Of-Day-End's "end of the day", RFC 5777's 86400 or one second before it.

The document disagrees with itself where the corpus reads around it: table
7.2.3.1-1 has the SCEF's NIR hold "either an External Identifier or an
MSISDN (exactly one, and only one ...)", where clause 7.2.3.2's step 6 and
NOTE 2 have its User-Identifier contain an IMSI, so only "not both" is read;
clause 8.4.70 has NIR-Flags' Incomplete Group-User-Identifier-List bit set
"when the SCEF indicates" that more segments will follow in NIR commands,
which clause 7.2.3.2's step 6a has the HSS send; clause 7.2.2.3 has the SCEF
"set Experimental-Result to DIAMETER_SUCCESS", a Result-Code value; clauses
8.4.84 and 8.4.85 have Exclude-Identifiers and Include-Identifiers "contain
External Group Identifiers or MSISDNs", where clause 7.2.1.2's step 5 lists
in them the UEs of a group, read only as at least one of the two AVPs;
clause 5.2.1.4 has the MTC-AAA "only include the User Identifier IE", beside
the SIR-Flags its ABNF requires; and Release 18's clause 8.2.6 sends the RIA
"from the HSS to the SCEF". Left unread: the C and O rows saying only what an
AVP holds when present and the "may" and "should" sentences (T4-Data's
"should not be present" for Teleservice Not Provisioned or Call Barred,
Exclude-Identifiers' "may be included"); clauses 6.1.7 and 8.1.7's
Capabilities-Exchange AVPs, RFC 6733's commands'; the routing clauses 6.1.6
and 8.1.6 but the HSS's requests; the procedures' result codes, which are
what a node answers with; the sentences repeating the ABNF (a grouped AVP's
required SCEF-Reference-ID "included ... by the sender") or a table row
(clause 5.2.1.2's Serving-Node left out for an absent user, read at clause
6.4.8, step 6a's Group-User-Identifier, read in its no-scope block);
Monitoring-Type's and the other Unsigned32 AVPs' value lists, which the
clauses do not say are all a sender may send; what a bit or value means
("This bit shall be set if the SCEF wants to"); clause 5.2.1.2's step 6,
DIAMETER_ERROR_MISSING_APPLICATION_DATA, TS 29.343's code, a result the
HSS answers with after its earlier steps; and Annex A's overload control
and Annex B's message priorities.

## TS 29.061

TS 29.061 V19.1.0 is read for Gi and SGi, Gmb and SGmb: clause 16.4.7.2's
3GPP vendor-specific sub-attributes, which table 9a lists as Gi's and SGi's
Diameter AVPs, clause 16a's procedures, commands and result codes, clause
17's procedures, commands, every AVP clause of 17.7 and its result codes,
clause 19.3's Mz messages, and clause 20's procedures, commands, every AVP
clause of 20.5a, its result codes and 20.7's supported features. Release
18's copy, V18.1.0, prints every sentence read and holds all 99 blocks.
Clauses 17.7a and 20.5 have re-used RADIUS attributes "translated to
Diameter AVPs as described in IETF RFC 7155", as table 9a's note does: the
AVP carries the sub-attribute's value, whose "Length" counts its 3GPP Type
and Length octets too, so clause 16.4.7.2's "Length: 6" is an AVP of 4
octets. RFC 7155 keeps the attributes' formats but no longer prints the
translation, which RFC 4005 section 9.6.2 did ("Diameter Data = RADIUS VSA
vendor data"), read as corroborating the length, not for the AVP flags,
which the clauses set themselves. The document prints AA-Request and
AA-Answer under NASREQ (1) and Gmb (16777223), and Re-Auth-Request,
ST-Request and Abort-Session-Request under Gmb and SGmb (16777292): a block
names its print's application, which the headers, printing none, leave to
the application scope of the command's clause, as TS 29.212's Gx and Gxx
prints do.

| | |
|---|---|
| clause 16.4.7.2's sub-attributes, table 9a's AVPs | 31 |
| with something to declare | 30, in 35 blocks, 7 of them in the document's own AA-Request and Accounting-Request |
| with nothing to declare | 1, 3GPP-Session-Stop-Indicator |
| Gmb's AVP clauses (17.7.2 to 17.7.25, not Void) | 23 |
| with something to declare | 16, in 16 blocks |
| SGmb's AVP clauses (20.5a.1 to 20.5a.12) | 12 |
| with something to declare | 6, in 6 blocks |
| procedure, command and result code clauses (16a.2, 16a.3.1, 16a.6, 17, 17.6.1 to 17.6.5, 17.7.15, 17.8.2, 19.3, 20.1, 20.3.4, 20.4.1, 20.4.2, 20.6, 20.7) | 42 blocks |
| blocks | 99: 51 within a command, 48 on an AVP wherever read |
| readings | 115 |

| Rules | |
|---|---|
| `encoding`, a codec | 6: `digits` (3GPP-IMSI, 3GPP-IMSI-MCC-MNC, 3GPP-GGSN-MCC-MNC, 3GPP-SGSN-MCC-MNC, 3GPP-Selection-Mode, 3GPP-IMEISV) |
| `encoding element` | 21, naming 19 entries of the registry; 18 rules checked, 3 not ([above](#elements)) |
| `length` | 37: 6 in digits, the six codecs' (IMSI at most 15, MCC and MNC 5 or 6, IMEI(SV) 14 to 16), 31 in octets, 17 of the sub-attributes' values (an address 4 or 16, 3GPP-Charging-Id 4, 3GPP-MS-TimeZone 2, 3GPP-IPv6-DNS-Servers at least 16) and 14 of Gmb's and SGmb's AVPs (MBMS-Session-Duration 3, RAI 11 or 12, MBMS-Service-Area 3 to 513, MBMS-Cell-List 9 to 28674, TMGI 6 to 8) |
| `range` | 8: Auth-Application-Id 16777223 in Gmb's 5 commands printing it and 16777292 in SGmb's 3 (clauses 17, 20.1) |
| `exclude` | 2: 3GPP-PDP-Type's Unstructured and Ethernet in the document's own AA-Request and Accounting-Request |
| `requires`, `present-if`, `absent-if`, `excludes` | 1, 13, 3, 6 |
| reading the request | 6: the AAA's Gmb specific AVPs after the AAR's Additional-MBMS-Trace-Info, but its 3GPP-IMSI, SGmb's heartbeat RAA's MBMS-StartStop-Indication and Restart-Counter |
| `default` | 1: MBMS-User-Data-Mode-Indication Unicast |
| `values` | 3: the heartbeat RAA's MBMS-StartStop-Indication HEARTBEAT, a session update's MBMS-Time-To-Data-Transfer 0 in Gmb's and SGmb's RAR |
| `bits` | 2, each `only`: MBMS-Flags, Diagnostic-Info |
| `members` | 1: `only` under a condition, a session start's QoS-Information, its four members applicable to the MBMS bearer service, in SGmb's RAR with MBMS-StartStop-Indication START (clause 20.4.1) |
| `text-only` | 25, 2 of them SGmb's Supported-Features Vendor-Id |
| `partial` | 23, TMGI's length of 6 to 8 octets among them, room for an MCC and MNC rather than proof of them |

The sub-attributes' blocks with no scope hold wherever a document reads
the AVP, TS 29.212's, 29.214's and 32.299's among them, but where a
document reads the AVP itself (TS 29.214's 3GPP-User-Location-Info). A
digit or text value is a UTF-8 string of characters: the MCC-MNC AVPs "3
digits" and "2 or 3 digits" with "no padding characters", 3GPP-Selection-
Mode "a character that represents a single digit", 3GPP-IMEISV's n of 14, 15
or 16. 3GPP-NSAPI's one hexadecimal character, 3GPP-Charging-Characteristics'
four, and RAI's MCC and MNC digits and hexadecimal LAC and RAC are entries
of the registry, text templates as a node FQDN's are. The values the clause
says do not apply for the present specification, which a referencing
specification may endorse, are read in the document's own AA-Request and
Accounting-Request, the NASREQ commands printing the AVPs, and reach no
other document's print: 3GPP-PDP-Type's 5 and 6, 3GPP-RAT-Type's 51 to 58,
3GPP-User-Location-Info's 5GS types (which "shall not apply for the present
specification"), and 3GPP-Secondary-RAT-Usage's RAT values 1 to 3 and SESS
bit; a NASREQ message holding one is held to RFC 7155's print too, which
breaks none of them. 3GPP-UE-Local-IP-Address's IP Type and 5 or 17 octets
are read as the type's two values and the bounds, no shape tying the two
lengths to the type. 3GPP-IPv6-DNS-Servers' one to fifteen addresses,
MBMS-Service-Area's count and codes, each present once, and
MBMS-Cell-List's count and cells are the registry's entries, `Items` lists
whose count, where one is given, is the number plus 1 the clauses code (0
for one); the DNS list's bound of 15, on a line whose symbols the
extraction drops, is the entry's alone. Gmb's AAR
carrying Additional-MBMS-Trace-Info activates a trace session, since an
AAR for any other purpose carries none (clause 17.6.1): it holds none of
the AVPs the clause forbids then, and its AAA none of the Gmb specific AVPs
but 3GPP-IMSI (17.6.2), the answer's 3GPP-IMSI held to a success's. A RAR's
MBMS-StartStop-Indication tells a session start, update or heartbeat
(17.6.5, 20.4.1): Gmb's and SGmb's update carries its MBMS-Session-Duration
and MBMS-Time-To-Data-Transfer, the latter "with the value set to 0", the
octet 00, a time of 0 having no coding (TS 48.018 clause 11.3.92, where 0
is 1 second), and Gmb's its MBMS-Service-Area, SGmb's
start its MBMS-Time-To-Data-Transfer and MBMS-Service-Area, Gmb's start its
MBMS-Session-Identity and MBMS-Session-Repetition-Number together
(17.7.15), and SGmb's heartbeat its Restart-Counter, the heartbeat's RAA
the MBMS-StartStop-Indication HEARTBEAT and its Restart-Counter where it
answers with DIAMETER_SUCCESS. SGmb's RAR holds no MBMS-Data-Transfer-Start
or -Stop beside an MBMS-Access-Indicator of UTRAN alone, each "only valid
for E-UTRAN access type" (20.5a.7, 20.5a.8). Gmb's and SGmb's RAA, the
session start's answer, holds a Failed-AVP with DIAMETER_ERROR_START_INDICATION
(17.8.2), whose "must contain the missing AVP" is read as a requirement, as
3GPP documents' lower case is, read on the Experimental-Result so that RFC
6733's every-answer Failed-AVP still holds there, and clause 20.6's SGmb RAA no
DIAMETER_ERROR_UNKNOWN_MBMS_BEARER_SERVICE (5122), each code held to the
3GPP Vendor-Id beside it. Clause 16a.6's Experimental-Result "containing
the Vendor-Id AVP set to the value of 3GPP's vendor identifier (10415)" is
read in the ASA, Gi's one answer printing it, which RFC 7155's ASA does not
print, so a NASREQ ASA of another vendor's Experimental-Result is held to
that print; clause 20.7's Supported-Features Vendor-Id in SGmb's RAR and
RAA, as TS 29.336's are. Clause 20.3.4's heading Release 19 and 18 print as
a paragraph of clause 20.3.3, whose text it is read as.

The text-only rules are mostly conditions on the node, the procedure or an
earlier message (a re-authorization's AUTHORIZE_ONLY with the initial
request's Session-Id, an interim record for a deferred IPv4 address's
allocation or release, a Gmb AAR's new Session-Id but where it modifies an
MBMS UE context, the home PLMN's realm Mz's AAR and STR carry from the
visited one, a trace session's deactivation, a changed list of downstream
nodes, service area or cell list, the BM-SC's use of local MBMS
information, a detected path failure, the initial RAR and RAA, which a
session start's or heartbeat's RAR need not be, since a broadcast service's
later sessions keep the first one's Session-Id, an MBMS GW's Rel-11
support, the features negotiated for the session), and layouts no kind
reads: 3GPP-GPRS-Negotiated-QoS-Profile's release indicator and
hexadecimal octets, its GBR and non-GBR layouts and its Release 15 format,
3GPP-User-Location-Info's location, coded by the node and the type in its
first octet, MBMS-Required-QoS's octets in a UTF8String, where TMGI's MCC
and MNC sit in an element whose header octets the AVP may or may not carry,
their presence read as the 6 to 8 octets they make it (6 bare, 7 with the
length octet, 8 with the IEI too, at most 5 without them). An update's RAR
holding an MBMS-Cell-List is not held to its MBMS-Service-Area: the clause
has "the other bold marked AVPs", the cell list among them, included as the
session start gave them, so an update may repeat an unchanged list.

The document is wrong in places the corpus reads around: clause 16.4.7.2
prints 3GPP-Secondary-RAT-Usage with "Length=28" and its Usage Data UL in
octets 20 to 28, nine octets where TS 29.274 clause 8.132's is eight, so no
length is read; it prints the bounds of 3GPP-IMSI, 3GPP-IPv6-DNS-Servers and
External-Identifier with "<=" and ">=" in a symbol font the extraction drops
("Length: m 17"), so no bound is quoted from such a line; clause 17.7.16
types MBMS-Required-QoS UTF8String and fills it with a binary priority
octet and TS 24.008's QoS octets, with no UTF-8 spelling of them, which
some values cannot be, as clause 17.7.3 does Required-MBMS-Bearer-
Capabilities; and clause 17.6.3 names Additional-MBMS-Trace-Info
Additonal-MBMS-Trace-Info. Left unread: table 7's presence column
(3GPP-PDP-Type "mandatory if attribute 7 is present"), which names RADIUS
messages and no Diameter command; a P-GW's 3GPP-PDP-Type "0", "2", "3" and
"4", the node's; 3GPP-Allocate-IP-Type's values 4 to 255, "Reserved for
future use", which the clause does not say are not sent; 3GPP-Session-Stop-
Indicator, which table 9a does not list as a Diameter AVP, and
3GPP-Teardown-Indicator, which it has no AVP for; clause 16a.5's P-GW not
sending an AVP whose information is not up to date, a node's, which names
no AVP; the "should" and "may" sentences (the GGSN's NSAPI values 05 to
0F, Alternative-APN "only includes it if"); MBMS-GW-SSM-IPv6-Address's
"IPv6 prefix" and the UDP ports, which the clauses give no length; the
sentences saying what a value or AVP means (MBMS-Counting-Information's
"only valid for UTRAN access type", which no command printing it carries an
access indicator beside); clauses 17.8.0's and 19.5's note of RFC 6733's
one Result-Code or one Experimental-Result, which RFC 6733's own reading
holds (Result-Code where there is no Experimental-Result) and does not read
as excluding both; clause 17.6.5's "other bold marked AVPs ... as given by
the previous, corresponding MBMS Session Start procedure", which names no
AVP; the routing, session and capabilities-exchange sentences; and the
procedures' other result codes, which are what a node answers with.

## TS 29.154

TS 29.154 V19.0.0 is read completely for Nt and Nta: the procedures of
clauses 4.4 and A.4 for what they state of one message, clauses 5 and A.6's
protocol, every AVP clause of 5.3 and A.6.3, the re-used AVPs of 5.4.1 and
A.6.4.1, the supported features of 5.4.2 and A.6.4.2 and the commands'
clauses 5.6.1 and A.6.6.1. Release 18's copy, V18.0.0, prints every
sentence read and holds all 46 blocks. Nt's BTR and BTA print once under
16777348 and Nta's ECR, ECA, ERR and ERA under 16777358. The document has
no information-element tables; Nt's BTR is a transfer policy request or
notification as its Transfer-Request-Type, an Unsigned32 clause 5.3.4 names
the values of, says, 0 or 1.

| | |
|---|---|
| AVP clauses (clauses 5.3 and A.6.3, not their General clauses) | 16 |
| with something to declare | 5, in 7 blocks |
| with nothing to declare | 11 |
| procedure clauses (4.4.1, A.4.1, A.4.2) | 19 blocks |
| clauses 5.2's and A.6.2's sessions, 5.4.1's and A.6.4.1's re-used AVPs, 5.4.2's and A.6.4.2's supported features, 5.6.1's and A.6.6.1's commands | 6, 4, 4, 6 blocks |
| blocks | 46: 37 within a command, 6 within a grouped AVP, 3 on an AVP wherever read |
| readings | 55 |

| Rules | |
|---|---|
| `encoding element` | 1: Network-Area-Info-List, TS 29.274's Presence Reporting Area Action from octet 9, as TS 29.212's Presence-Reporting-Area-Elements-List ([above](#elements)) |
| `range` | 8: Auth-Session-State NO_STATE_MAINTAINED in each of the 6 commands, Event-Configuration's Monitoring-Type LOCATION_REPORTING, Transfer-Request-Type 0 or 1 |
| `requires`, `present-if` | 4, 11: the BTA's PCRF-Address beside more than one Transfer-Policy among them |
| `flag` | 3: `M clear deep`, Load in the BTA, ECA and ERA (5.4.1, A.6.4.1) |
| reading the request | 4: the BTA's Transfer-Policy and Reference-Id answering a transfer policy request, the ECA's Event-Configuration-Status and Event-Reports holding the ECR's Extended-SCEF-Reference-ID |
| `members` | 5: 4 `at-least-one`, a Transfer-Policy's Time-Window and Rating-Group, Event-Configuration's Location-Information-Configuration and its MONTE-Location-Type, and 1 `only`, that Location-Information-Configuration's MONTE-Location-Type |
| `unique` | 1: Transfer-Policy-Id within Transfer-Policy |
| `present` | 2: the ECR's Event-Configuration and the ERR's Event-Reports, which their bodies print optional |
| `text-only` | 21, 4 of them Vendor-Specific-Application-Id's in each of Nta's commands and 4 the Supported-Features Vendor-Id |
| `partial` | 11 |

A transfer policy request's BTR carries the ASP's identity, a volume, the
number of UEs and the time window, the volume the downlink's, the uplink's
or both, or the total's, read as at least one of the three on CC-Total-
Octets, not as exclusive alternatives, which the clause does not say they
are; a notification's its Reference-Id, Transfer-Policy-Id and
Destination-Host; and the BTA answering a request with DIAMETER_SUCCESS its
Transfer-Policy and Reference-Id (clause 4.4.1). Transfer-Request-Type is 0
or 1, the two values clause 5.3.4 defines, as a value table's would be
held, the corpus holding none for the Unsigned32. The transfer policies of
one BTA share its Reference-Id, so their Transfer-Policy-Ids differ (clause
5.3.9). Clause 5.6.1's application identifier "in the Auth-Application-Id AVP
within the Vendor-Specific-Application-Id grouped AVP" is read on the BTR and
BTA through a path into it, RFC 6733's AVP, and clauses 5.4.2's and
A.6.4.2's Supported-Features Vendor-Id in each command printing it, as TS
29.336's are. Clause A.6.6.1's Vendor-Specific-Application-Id is
`text-only` in Nta's commands, as TS 29.338's clause 5.3.2.2 is, and the
successful ECA its Event-Configuration-Status (A.4.1). The ECA's
Event-Configuration-Status and Event-Reports hold "the identifier provided
by the SCEF" (A.6.3.8), the ECR's, read through the request, which no
test message breaks, the ECR requiring an External-Group-Identifier the
corpus cannot complete; the ERR's is an earlier ECR's. Table A.6.4.1-1's
"Only MONTE-Location-Type AVP is applicable for the Nta application" is read
within Event-Configuration, the document's own grouped AVP, so that TS
29.336's Location-Information-Configuration keeps its members wherever
another document carries it.
Network-Area-Info-List, as TS 29.212's Presence-Reporting-Area-Elements-List,
holds the Presence Reporting Area Action from its octet 9: the entry those
read.

The text-only rules are mostly conditions on the node, a feature, what the PCRF
or SCEF holds or an earlier message ("if supported by the SCEF and PCRF
respectively", "If the PCRF has at least one active IP-CAN session ... the
PCEF/BBERF supports the NetLoc feature", "if available and local policy allows
it", "If the PCRF receives NetLoc-Access-Support", an Extended-SCEF-Reference-ID
"not known by the SCEF"), a Reference-Id unique per PLMN and a session of one
exchange, which no message shows. The BTA's PCRF-Address beside more than one
Transfer-Policy is `present-if count(Transfer-Policy) in 2..*`, and Load's M
bit, "and all AVPs within this grouped AVP", which RFC 8583 leaves free,
`flag M clear deep` in each answer printing Load. The ECR's
Event-Configuration and the ERR's Event-Reports, which clauses A.4.1 and A.4.2
have the SCEF and the PCRF include and the ABNF prints optional, are
`present`. The document names in clause A.4.2
DIAMETER_ERROR_SCEF_REFERENCE_ID_UNKNOWN (5515), TS 29.336's code, which
clause 5.5, the one clause A.6.5 makes Nta's, does not list, and names the Nt
application in clause A.6.4.2's heading and first paragraph, in Nta's annex,
whose table is Nta's. Left unread: the tables' "Only LOCATION_REPORTING (2) is
applicable", read from clause A.4.1's shall instead; the sentences repeating
the ABNF (the Time-Window's start and end times, the Event-Reports' final
report); the header's Application-ID of clauses 5.1 and A.6.1, which no rule
reads; the capabilities exchange of clauses 5.2 and A.6.2, RFC 6733's
commands'; and the procedures' result codes, which are what a node answers
with.

## TS 29.173

TS 29.173 V19.0.0 is read completely for SLh: the information-element
tables of clause 5.2.1.1, with the procedure clause 5.2.1.2 for what it
states of one message, clause 6.1's common aspects, 6.2.2's commands, 6.3's
result codes and every AVP clause of 6.4. Release 18's copy, V18.0.0,
prints every sentence read and holds all 36 blocks. RIR and RIA print once
under 16777291. The document defines Serving-Node and
Additional-Serving-Node, which TS 29.336 and TS 29.338 re-use with bodies of
their own: a block within them reaches those prints too
([Precedence](#precedence)), but for a member a document reads itself or
one naming SLh's application, and no print but this one's holds an
LCS-Capabilities-Sets.

| | |
|---|---|
| AVP clauses (clause 6.4, not its General clause) | 14 |
| with something to declare | 6, in 6 blocks |
| with nothing to declare | 8 |
| information-element C rows | 9, of which 8 state a condition with shall, the LMSI's with should |
| the tables' blocks (clause 5.2.1.1), the answer's Result among them | 10 |
| procedure clause 5.2.1.2 | 10 blocks |
| clause 6.1.4's sessions, 6.1.6's routing, 6.2.2's commands, 6.3.3's result codes | 6, 1, 2, 1 blocks |
| blocks | 36: 23 within a command, 8 within a grouped AVP, 5 on an AVP wherever read |
| readings | 45 |

| Rules | |
|---|---|
| `encoding`, a codec | 5: `e164-tbcd` (MSC-Number), `ip-address` 2 (GMLC-Address, PPR-Address), `digits` 2 (the RIR's and RIA's User-Name, the IMSI) |
| `encoding element` | 1: LMSI, TS 23.003's ([above](#elements)) |
| `length` | 2: the RIR's and RIA's User-Name, 6 to 15 digits |
| `range` | 2: Auth-Session-State NO_STATE_MAINTAINED in both commands |
| `exclude` | 1: the RIA's Result-Code, not 5490 |
| `values` | 1: Feature-List-ID 1 within a 3GPP Supported-Features of SLh's messages |
| `requires`, `present-if`, `absent-if` | 5, 8, 8 |
| reading the request | 2: the successful RIA's User-Name and MSISDN where the RIR held none |
| `absent` | 4: Authorization-Lifetime and Session-Timeout in both commands |
| `bits` | 1, `only`: RIA-Flags |
| `members` | 2, each `at-least-one`: the RIA's Serving-Node's and Additional-Serving-Node's node name or number |
| `text-only` | 9, 2 of them Vendor-Specific-Application-Id's in both commands |
| `partial` | 8 |

Clause 6.1.4's session handling and clause 6.2.2's Vendor-Specific-
Application-Id are read in both commands as TS 29.338's clauses 4.5 and
5.3.2.2 are, and clause 6.3.3's "the Result-Code AVP shall be absent" beside
one of its two codes in the answer, TS 29.229's DIAMETER_ERROR_USER_UNKNOWN
(5001) among them; the RIA's Result row holds the Experimental-Result to the
3GPP vendor, a Result-Code where there is no Experimental-Result, the
document's own blocks on the RIA's Result-Code setting RFC 6733's
every-answer reading aside there, and none beside clause 6.3.4's
DIAMETER_ERROR_ABSENT_USER, an SLh error, which "shall be used" in
Experimental-Result; both are not refused, as RFC 6733's reading does not
refuse them. An RIR without an MSISDN carries the IMSI, its User-Name, and
one without an IMSI its MSISDN, and a successful RIA likewise; the User-Name
is the IMSI's digits, 6 to 15 (TS 23.003 clause 2.2), as TS 29.273's and TS
29.336's are. A successful RIA returns "whichever of the IMSI and MSISDN
that was not provided" (5.2.1.2), the MSISDN a dummy one where the
subscription has none, read through the request, either or both where the
RIR held both. The RIA's Serving-Node is present on success and absent
otherwise, and its Additional-Serving-Node, GMLC-Address and PPR-Address
absent but on success; each serving node holds its node's name or number,
an MME's, an SGSN's, a 3GPP AAA server's or an MSC's, read in the RIA, where
TS 29.336's and TS 29.338's bodies of the AVPs hold other nodes'. A serving
node is an MME, whose LCS-Capabilities-Sets clause 5.2.1.2 keeps off SLh,
where it holds an MME-Name and no other node's identity (SGSN-Number,
SGSN-Name, MSC-Number, 3GPP-AAA-Server-Name), read within Serving-Node and
Additional-Serving-Node: a node holding more might be a combined MME/SGSN.
An SGSN's Diameter Identity is its SGSN-Name and SGSN-Realm together. Both
are read in SLh's messages alone (`; Application-ID: 16777291`), as is
clause 6.4.10's Feature-List-ID 1. The LMSI is TS 23.003's four octets,
which the VLR "shall not allocate the value zero".

The text-only rules are conditions on the subscription, on what the HSS
has received or registered and on what the GMLC knows ("the subscription is
MSISDN-less", "if and only if the HSS has received an indication that the
Lgd interface is supported", "except if the HSS has received an indication
that the Lg interface is not supported", the combined MME/SGSN's optimized
LCS procedure, an S4-SGSN's Capability Set 5, "If GMLC knows the
address/name of the HSS"), and clause 6.1.4's re-authorization and
termination requests the client does not send, RFC 6733's commands, which
no block of the document binds for SLh alone. Left unread: the "should"
and "may" rows (the RIA's LMSI, GMLC-Address and PPR-Address "should be
present if"); the rows saying only what an AVP holds when present (the GMLC
Number's E.164 number, TS 29.272's AVP); LCS-Capabilities-Sets' bits, whose
meaning clause 6.4.6 gives TS 29.002; Feature-List's null value, "no
feature used by the application", and its NOTE; clause 6.1.3's accounting
and 6.1.5's SCTP; clause 6.1.7's Capabilities-Exchange AVPs, RFC 6733's
commands'; the header's Application-ID of clause 6.2.2, which no rule
reads; clause 5.2.1.3's receiver preferring the serving node; and the
procedure's result codes, which are what the HSS answers with, step 2a's
DIAMETER_CONTRADICTING_AVPS among them, an RFC 6733 code a contradiction of
other AVPs may raise too.

## TS 29.229

TS 29.229 V19.1.0 is read completely for Cx and Dx: clause 5's use of the
base protocol (5.3's sessions, 5.5's routing, 5.6's capabilities exchange),
clause 6's commands, clause 6.2's result codes, every AVP clause of clause
6.3, and clause 7's features and their discovery. The commands'
information-element tables and the procedures are TS 29.228's, read in its
own file ([below](#ts-29228)), whose blocks on the commands hold on this
document's prints beside its own ([Precedence](#precedence)); none says
exactly what one of these says. Release 18's copy, V18.1.0, prints every
sentence read and holds all 91 blocks; it lacks only Release 19's
OC-Reg-Timer-Ext (clause 6.3.77, whose heading V19.1.0 prints as a
paragraph of clause 6.3.76) and its member of OC-OLR, no block reading
either. Each command prints once under 16777216, Cx's and Dx's alike.

Several of the document's AVPs are re-used across the corpus
(Supported-Features, Feature-List-ID and Feature-List by some thirty
documents, Public-Identity, Server-Name, SIP-Auth-Data-Item and its
members, Confidentiality-Key, Integrity-Key, Visited-Network-Identifier),
and TS 29.109 and ETSI TS 183 033 are built on it (`; Bases:`). A block
with no scope holds wherever a document reads the AVP
([Precedence](#precedence)), so only what the clause says of the AVP itself
is read so: Integrity-Key's 16 octets, which hold in TS 29.272's
UTRAN-Vector, TS 29.273's SWx and TS 29.109's Zh too; a sentence about Cx's
messages is read on Cx's commands. SIP-Authenticate's 32 octets and
Confidentiality-Key's 16 are read within Cx's SIP-Auth-Data-Item
(`; Application-ID: 16777216`): TS 29.109's Zh, built on this document,
carries RAND alone in SIP-Authenticate and Kc in Confidentiality-Key for 2G
GBA (clause 4.2), and TS 29.273 reads SWx's SIP-Authenticate itself, so
SWx's Confidentiality-Key, TS 29.234's Wx and Zh keep no length.

| | |
|---|---|
| AVP clauses (clause 6.3, not its table and Void clauses; Release 19's 6.3.77 among them) | 79 |
| with something to declare | 24, in 26 blocks |
| with nothing to declare | 55 |
| table 6.3.0.1's NOTE 7 | 1 block: Alternate-Digest-HA1 within SIP-Digest-Authenticate |
| sessions (5.3) | 36 blocks: Auth-Session-State NO_STATE_MAINTAINED, no Authorization-Lifetime or Session-Timeout, in each of the 12 commands |
| routing (5.5) | 5 blocks: the four I-CSCF and S-CSCF requests' Destination-Host, the RTR's |
| the SAA's User-Data (6.1.4) | 1 block |
| result codes (6.2) | 6 blocks, one per answer |
| features (7.2, 7.2.1) | 16 blocks: an AVP a feature adds in SAR and SAA, each answer's Supported-Features and Experimental-Result, the discovery of features |
| blocks | 91: 19 on an AVP wherever read, 4 within a grouped AVP, 68 within a command |
| readings | 119 |

| Rules | |
|---|---|
| `encoding`, a codec | 1: `ip-address` (PCSCF-IP-Address) |
| `encoding element` | 4, naming 4 entries of the registry; 1 rule checked, 3 not ([above](#elements)) |
| `length` | 4, in octets: SIP-Authenticate 32, Confidentiality-Key and Integrity-Key 16, the MAR's SIP-Authorization 30 |
| `range` | 12: Auth-Session-State NO_STATE_MAINTAINED in each of the 12 commands |
| `exclude` | 1: the SAR's Server-Assignment-Type, none of SWx's values 12 to 14 |
| `values` | 1: Cx's SIP-Authentication-Scheme, one of clause 6.3.9's five schemes, the GPRS-IMS-Bundled one in either of its spellings |
| `equals` | 1: the MAA's SIP-Number-Auth-Items, the count of its SIP-Auth-Data-Items (6.3.8) |
| `requires`, `present-if`, `absent-if`, `excludes` | 4, 6, 6, 7 |
| `flag` | 6: `M clear`, the Supported-Features of each answer (7.2.1) |
| `absent` | 24: Authorization-Lifetime and Session-Timeout in each of the 12 commands |
| `present` | 1: the RTR's Destination-Host |
| reading the request | 6: each answer's DIAMETER_ERROR_FEATURE_UNSUPPORTED only after a request holding Supported-Features |
| `default` | 1: User-Authorization-Type REGISTRATION |
| `bits` | 4, each `only`: UAR-Flags, LIA-Flags, SAR-Flags, RTR-Flags |
| `members` | 1: `at-least-one`, Failed-PCSCF's FQDN or address |
| `text-only` | 35 |
| `partial` | 24 |

Clause 5.3's session handling is read in each of the twelve commands as TS
29.338's clause 4.5 is, the two AVPs RFC 6733 defines admitted through each
body's `* [ AVP ]`. Clause 5.5 has the HSS's requests carry both
Destination-Host and Destination-Realm and the ABNF "declared as mandatory
... for all requests initiated by the HSS": the PPR prints
`{ Destination-Host }`, and the RTR, whose clause 6.1.9 prints none, docx
and PDF alike, holds it as `present`, its `* [ AVP ]` admitting it. Clause
6.2's "it shall be inside an Experimental-Result AVP and Result-Code AVP
shall be absent" is read in each answer on Experimental-Result, holding one
of the clause's fifteen codes under the 3GPP Vendor-Id with no Result-Code,
so that RFC 6733's reading of Result-Code in every answer (section 7.6)
still holds in Cx's; each code's number is one RFC 6733 or RFC 4740 gives a
Result-Code of its own too, 2001 to 2004 and 5001 to 5012, so no Result-Code
value is excluded, as TS 29.329's clause 6.2 excludes its own. The SAR's
Server-Assignment-Type is none of 12 to 14, "used in the SWx protocol ...
not used in the Cx protocol", held to Cx's print, which TS 29.273's SWx does
not share; SAR-Flags stands only beside the two Server-Assignment-Types its
bit's row names (clause 6.3.63); the four flags AVPs' undefined bits are
clear.

Clause 7.2's "Features that are not indicated in the Supported-Features AVPs
within a given application message shall not be used to construct that message"
is read where a feature shows in an AVP of its own, by table 7.1.1's
description: a SAR setting SAR-Flags' P-CSCF Restoration Indication indicates
P-CSCF-Restoration-mechanism, and one carrying SCSCF-Restoration-Info
IMSRestorationInd; an SAA carrying SCSCF-Restoration-Info indicates
IMSRestorationInd itself. The bit is read in the Supported-Features holding the
3GPP Vendor-Id and Feature-List-ID 1, Cx's feature list 1, an instance selector
(`Supported-Features[Vendor-Id = 10415 and Feature-List-ID = 1]/Feature-List bit
...`). That the SAA answers a request indicating it, "the features commonly
supported by the sender of the request and answer", is `text-only`: a host may
use features another command pair discovered (clause 7.2), and a request to a
host whose features its sender knows need not hold Supported-Features (7.2.1).
SiFC and AliasInd shape the user profile's XML, which no rule reads. Clause
7.2.1 is read in each answer: one with DIAMETER_ERROR_FEATURE_UNSUPPORTED
carries Supported-Features, "lists of all features that it supports", and
answers a request holding Supported-Features, the clause forbidding the code
where the request holds none, and an answer's Supported-Features "shall never
have the 'M' bit set", `flag M clear` in each answer. Cx's
SIP-Authentication-Scheme is one of the five schemes clause 6.3.9 defines, read
within Cx's SIP-Auth-Data-Item (`; Application-ID: 16777216`), TS 29.273's SWx
carrying "EAP-AKA" in it; the GPRS-IMS-Bundled scheme is "Early-IMS-Security" as
the clause prints it or "EarlyIMSSecurity" as TR 33.978 clause 6.2.5.3 has the
MAR and MAA carry it. The MAR's SIP-Authorization, the RAND and AUTS, is 30
octets (6.3.11). Table 6.3.0.1's NOTE 7 has an Alternate-Digest-HA1's algorithm
"determined by the Alternate-Digest-Algorithm AVP", read within
SIP-Digest-Authenticate as `requires Alternate-Digest-Algorithm`, which the ABNF
leaves optional; its Digest-HA1 the ABNF requires already.
User-Authorization-Type's default REGISTRATION is read in the UAR, the "User
Authorization operation, i.e. UAR command" clause 6.3.24 opens with: the LIR
carries the AVP too, as TS 29.228 clause 6.1.4's query.

The text-only rules are mostly conditions on the node or an earlier message
(whether an I-CSCF or S-CSCF knows the HSS, or an SLF redirected it, clause
5.5; the I-CSCF's REGISTRATION_AND_CAPABILITIES when the S-CSCF cannot be
contacted; whether a proxy agent set the request's Destination-Host, or the
client sent it, where clause 5.5 has a client not knowing the HSS send
only the Destination-Realm; what a sender knows of its peer's features, or
supports, and whether it is prepared to accept an answer using features,
which decides clause 7.2.1's exceptions to a request's Supported-Features
and its M bit; whether the Initial-CSeq-Sequence-Number is the initial
successful REGISTER's, RFC 3261 bounding the CSeq of a dialog's first
request below 2^31 and letting later ones count on), the answer of a node
not supporting Supported-Features, which "will" return
DIAMETER_AVP_UNSUPPORTED with a Failed-AVP holding one, a base error whose
cause the answer does not say, and a block on whose Result-Code or
Failed-AVP would set aside RFC 6733's readings of them in every answer, and
what no kind reads: a SIP or Tel URI's form and its canonical
form (Public-Identity, Server-Name), a text value (Digest-Algorithm's and
Alternate-Digest-Algorithm's RFC 7616 tokens, the NOTE sending MD5 only in
Digest-Algorithm, which TS 29.228's file reads in the MAA), a length no
sentence states (SIP-Authorization's XRES in the answer, TS 33.102's), and
which list a Supported-Features carries (clause 6.3.29's 3GPP or vendor
Vendor-Id, read text-only as the other documents read theirs). The MAA's
SIP-Number-Auth-Items is "the actual number of SIP-Auth-Data-Item AVPs"
(clause 6.3.8), `equals count(SIP-Auth-Data-Item)`. The SAA's User-Data
"shall contain the information that the S-CSCF needs" where the result
informs of no error, which binds the profile's content, TS 29.228 table
6.1.2.2 saying which Server-Assignment-Types download one. User-Data
is TS 29.228's IMSSubscription, Annex E's XML (clause 7.7), and
Wildcarded-Public-Identity and Wildcarded-IMPU TS 23.003's wildcarded PSI
and Wildcarded Public User Identity (clauses 13.5 and 13.4A), each an entry
of the registry checking nothing, no shape reading XML, a URI or a regular
expression; Framed-IPv6-Prefix is RFC 3162's layout, the registry's entry
as TS 29.212 and TS 29.214 read it.

Two sentences disagree with the document: clause 5.5's ABNF "declared as
mandatory ... for all requests initiated by the HSS", where the RTR's
prints no Destination-Host, read above; and clause 6.3.69's NOTE, which has
RTR-Flags' undefined bits "discarded by the receiving I-CSCF", where the RTR
goes to the S-CSCF (clause 6.1.9), the bits being the sender's to clear
whichever node receives them. Clause 6.3.9 names SIP-Authentication-Scheme
"The Authentication-Scheme AVP". Clause 6.4.2's "assigned
Experimental-Result-Code AVP values 2001-2005 and 5001-5011" disagrees with
clause 6.2, which defines neither 2005 nor 5010 and adds 5012
(DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED): the clause 6.2 blocks
read clause 6.2's fifteen codes. Clause 7.3.1 names
DIAMETER_APPLICATION_UNSUPPORTED an Experimental-Result-Code, where its own
paragraph before and RFC 6733 make it a Result-Code; the retry it describes
is the receiver's "may", read by no rule. TS 29.228 clause 6.1.2 has the
HSS set "the Result-Code" to DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED,
where clause 6.2 puts the document's codes in Experimental-Result with no
Result-Code: a Result-Code of 5012 is RFC 6733's DIAMETER_UNABLE_TO_COMPLY,
so no rule refuses it, and the clause 6.2 blocks read the code in
Experimental-Result. Left unread: clause 6.1's NOTE on
Vendor-Specific-Application-Id, which says why
the commands print it and forbids nothing; clause 5.5's Origin-Host and
Origin-Realm "of the HSS", which RFC 6733 makes the sender's identity; the
answers' "The Experimental-Result AVP may contain one of the values defined
in clause 6.2"; Feature-List-ID, which no sentence holds to 1 for Cx, table
7.1.1's caption naming the list it tabulates; the value lists of
OC-Reg-Timer-Ext, an Unsigned32, which the clause does not say are all a
sender may send; what the receiver does with a charging function's address
(clause 6.3.20), the overload control algorithms a node supports (6.3.60)
and Session-Priority's "may be placed as close to the Diameter header as
possible"; table 7.1.1's M/O column, an implementation's, and clause 7.1's
rules for future versions of the document; and clause 7.3's versions of
the interface and its `<answer-message>`'s Supported-Applications, which
an agent "may" return.
Clause 5.6's advertising of the application, the 3GPP and ETSI Vendor-Ids in
a CER's and CEA's Vendor-Specific-Application-Id and Supported-Vendor-Id,
needs a block on RFC 6733's commands for a node of Cx alone, which no scope
gives a document printing none of them; a Diameter Proxy Agent's
Route-Record (clause 5.5) is RFC 6733's relaying.

## TS 29.228

TS 29.228 V19.2.0 is read for Cx and Dx: the information-element tables of
clause 6's procedures (6.1.1, 6.1.2, 6.1.3, 6.1.4, 6.2.2, 6.3), every row
stating a condition or a value, C, O or M, with the procedure clauses
(6.1.1.1, 6.1.2.1, 6.1.3.1, 6.1.4.1, 6.2.2.1, 6.3.1) for what they state of
one message, clause 6.6's download and clause 7's descriptions of the
elements. Release 18's copy, V18.0.0, prints every sentence read but the
MPS for Messaging sentence Release 19 adds to clauses 6.1.2.1 and 6.2.2.1:
of the 79 blocks it holds 77.

The document prints no command: its tables describe TS 29.229's, as each
procedure's "mapped to the commands ... in the Diameter application specified
in TS 29.229" says (`; From: TS29.229`), and the model attaches them to TS
29.229's prints. It is TS 29.229's companion ([Precedence](#precedence)): a
block's `; Command:` names TS 29.229's command, and holds on its print as if
TS 29.229 had written it, its siblings and `request/` TS 29.229's, citing TS
29.228's clause. A block with no scope reaches no message, the document
reading its AVPs in none of its own, so what one message cannot show is
`text-only` there, on the AVP at its table's clause, the rows of one AVP in
one clause in one block (an SAA's User-Name apart from the SAR's).

| | |
|---|---|
| information-element rows | 90 in 15 tables (6.1.1.1 to 6.3.7; 6.3.3, 6.3.6, 6.3.8 and 6.3.9 Void) |
| rows read | the C rows stating a condition, the M and O rows stating one (each answer's Result, the RTR's Destination-Host, which TS 29.229 clause 6.1.9's ABNF does not print, the SAR's Failed-PCSCF, the SAA's Associated-Identities and Priviledged-Sender-Indication, the Authentication Scheme of the MAR's and MAA's SIP-Auth-Data-Item, table 6.3.7's Digest-Algorithm, Digest-QoP and notes) |
| procedure clauses (6.1.1.1, 6.1.2.1, 6.1.3.1, 6.1.4.1, 6.2.2.1, 6.3.1), clause 6.6, clause 7.7 | what an answer holds beside its result, the identities a SAR and SAA hold, the profile's download and schema |
| blocks | 79: 50 on a TS 29.229 command, 29 with no scope |
| readings | 114: 70 rules, 37 of them `partial`, 44 `text-only` (11 of them in a command's block) |

On TS 29.229's commands:

| Command | AVP | Clause | Rules |
|---|---|---|---|
| UAA, SAA, LIA, RTA, PPA, MAA | Experimental-Result | 6.1.1, 6.1.2, 6.1.4, 6.1.3, 6.2.2, 6.3 (Result rows) | `requires Experimental-Result/Vendor-Id = 10415` |
| UAA | Server-Name | 6.1.1.1 | absent with DIAMETER_FIRST_REGISTRATION, DIAMETER_ERROR_IDENTITY_NOT_REGISTERED, DIAMETER_UNABLE_TO_COMPLY, and DIAMETER_SUCCESS answering REGISTRATION_AND_CAPABILITIES (`request/`); present with DIAMETER_SUBSEQUENT_REGISTRATION and with DIAMETER_SUCCESS answering DE_REGISTRATION |
| UAA | Server-Capabilities | 6.1.1.1 | absent with DIAMETER_SUBSEQUENT_REGISTRATION, DIAMETER_ERROR_IDENTITY_NOT_REGISTERED, DIAMETER_UNABLE_TO_COMPLY, and DIAMETER_SUCCESS answering DE_REGISTRATION |
| SAR | Public-Identity | 6.1.2 | `occurs 1` with a Server-Assignment-Type other than the six deregistrations; present with one of them and no User-Name |
| SAR | User-Name | 6.1.2 | present with TIMEOUT_DEREGISTRATION, ADMINISTRATIVE_DEREGISTRATION, DEREGISTRATION_TOO_MUCH_DATA or TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME and no Public-Identity; the "may be absent" sentence `text-only` |
| SAR | SCSCF-Restoration-Info, Multiple-Registration-Indication | 6.1.2 | with REGISTRATION or RE_REGISTRATION, and REGISTRATION, alone (clause 6); when the S-CSCF sends them `text-only` |
| SAR | Failed-PCSCF | 6.1.2 | `requires SAR-Flags bit "P-CSCF Restoration Indication"` |
| SAA | Charging-Information | 6.1.2 | present with User-Data and not without it (clause 6); `members at-least-one` of the two primary names |
| SAA | SCSCF-Restoration-Info | 6.1.2 | absent unless the request's Server-Assignment-Type is UNREGISTERED_USER, NO_ASSIGNMENT, REGISTRATION or RE_REGISTRATION (clause 6); what the S-CSCF stored `text-only` |
| SAA | Associated-Registered-Identities | 6.1.2 | absent unless the request's Server-Assignment-Type is REGISTRATION or RE_REGISTRATION |
| SAA | Wildcarded-Public-Identity | 6.1.2 | only answering an UNREGISTERED_USER or NO_ASSIGNMENT holding none (clause 6); the wildcarded range the HSS holds `text-only` |
| SAA | Priviledged-Sender-Indication | 6.1.2 | `default NOT_PRIVILEDGED_SENDER` |
| SAA | Allowed-WAF-WWSF-Identities | 6.1.2 | `requires User-Data` (clause 6); its presence where it applies `text-only` |
| SAA | User-Data | 6.1.2.1 | present with DIAMETER_SUCCESS answering NO_ASSIGNMENT, REGISTRATION, RE_REGISTRATION or UNREGISTERED_USER with User-Data-Already-Available USER_DATA_NOT_AVAILABLE and no P-CSCF Restoration Indication; absent answering any other Server-Assignment-Type (clause 6), and with DIAMETER_UNABLE_TO_COMPLY |
| SAA | Server-Name | 6.1.2.1 | present with DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED answering REGISTRATION, RE_REGISTRATION, or UNREGISTERED_USER with no P-CSCF Restoration Indication |
| RTR | Public-Identity | 6.1.3 | present with Deregistration-Reason's Reason-Code NEW_SERVER_ASSIGNED |
| RTA | Identity-with-Emergency-Registration | 6.1.3.1 | present with DIAMETER_LIMITED_SUCCESS answering PERMANENT_TERMINATION or REMOVE_S-CSCF; the all-emergency DIAMETER_UNABLE_TO_COMPLY `text-only` |
| LIR | User-Authorization-Type | 6.1.4 | `range 2`, REGISTRATION_AND_CAPABILITIES, the only value it is sent with (clause 6) |
| LIA | Server-Name | 6.1.4.1 | absent with DIAMETER_UNREGISTERED_SERVICE or DIAMETER_UNABLE_TO_COMPLY; present with LIA-Flags' PSI Direct Routing Indication |
| LIA | Server-Capabilities | 6.1.4.1 | absent beside a Server-Name answering an Originating-Request, an S-CSCF's; absent with DIAMETER_UNABLE_TO_COMPLY |
| LIA | LIA-Flags | 6.1.4.1 | PSI Direct Routing Indication only in a success answering no Originating-Request |
| PPR | User-Data | 6.2.2 | present with none of SIP-Auth-Data-Item, Charging-Information, Allowed-WAF-WWSF-Identities |
| PPR | Charging-Information | 6.2.2 | `members at-least-one` of the two primary names; its presence `text-only` |
| MAR | SIP-Auth-Data-Item | 6.3 | `members at-least-one SIP-Authentication-Scheme`, table 6.3.2's M row |
| MAR | SIP-Authentication-Context, SIP-Authorization | 6.3 (table 6.3.2) | within SIP-Auth-Data-Item, the first absent for IMS-AKA's "Digest-AKAv1-MD5", the second `requires` it |
| MAA | Public-Identity, User-Name, SIP-Number-Auth-Items | 6.3, 6.3.1 | present with DIAMETER_SUCCESS, as TS 29.273 reads SWx's MAA; SIP-Number-Auth-Items 1 where an item names SIP Digest's, NASS Bundled's or GIBA's scheme, and at most the MAR's (`request/`) |
| MAA | SIP-Auth-Data-Item | 6.3, 6.3.1 | present with a SIP-Number-Auth-Items other than 0, once with 1, absent with none or 0, and with DIAMETER_UNABLE_TO_COMPLY; `members at-least-one SIP-Authentication-Scheme` (table 6.3.5's M row); a Framed-Interface-Id only beside a Framed-IPv6-Prefix |
| MAA | SIP-Item-Number, SIP-Authenticate, SIP-Authorization, Integrity-Key, Confidentiality-Key | 6.3 (table 6.3.5) | within SIP-Auth-Data-Item, `requires` IMS-AKA's "Digest-AKAv1-MD5", the last present with it |
| MAA | SIP-Digest-Authenticate, Line-Identifier, Framed-IP-Address, Framed-IPv6-Prefix, Framed-Interface-Id | 6.3 (table 6.3.5) | within SIP-Auth-Data-Item, `requires` its scheme: SIP Digest's "SIP Digest", NASS Bundled's "NASS-Bundled", GIBA's "Early-IMS-Security" or "EarlyIMSSecurity" (the Framed AVPs' `partial`: their inclusion by the user's address kind, which the answer shows only by them, is not read) |
| MAA | Digest-Algorithm, Alternate-Digest-Algorithm | 6.3 (table 6.3.7) | within SIP-Digest-Authenticate, the first "MD5", the second not (NOTE 1) |

A Result row's Result-Code is read with no scope: which codes are the base
protocol's no rule tells, and a block on Result-Code in the answer would set
aside RFC 6733's reading of it in every answer (present-if not
Experimental-Result), which TS 29.229's clause 6.2 blocks keep by reading
Experimental-Result instead; so the row's Experimental-Result is read in the
answer, beside TS 29.229's, and no block here reads an AVP a base's
`; Messages:` rule reads: clause 6's Failed-AVP holding the missing element
of a DIAMETER_MISSING_AVP answer is RFC 6733's section 7.1.5 reading, which
a block here on the answer would set aside. Each answer's Result row names
the 3GPP Vendor-Id, the MAA's in "This information element is mapped to a
grouped AVP which contains the 3GPP Vendor ID". Clause 6.6, which the SAA's
User-Data and Charging-Information rows defer to, downloads the profile with
USER_DATA_NOT_AVAILABLE and "should not" with USER_DATA_ALREADY_AVAILABLE; a
REGISTRATION answered DIAMETER_ERROR_IN_ASSIGNMENT_TYPE may carry the profile
(clause 6.1.2.1), which no rule forbids.

Clause 6's "If those conditions are not fulfilled, the Information Element
shall be absent" is read where a C row's conditions, or the part of them a
message shows, are all the procedure clause sends the element under: the
SAR's SCSCF-Restoration-Info and Multiple-Registration-Indication by its
Server-Assignment-Type, the SAA's User-Data, SCSCF-Restoration-Info and
Wildcarded-Public-Identity by the request's, its Charging-Information and
Allowed-WAF-WWSF-Identities by the User-Data, and the LIR's
User-Authorization-Type, one value. TS 29.328's file reads its own clause
6 so ([above](#ts-29328)), the clause's receiver ignoring such an element
leaving the sender's "shall be absent" a rule on the message. It is not
read into every C row: the SAR's Public-Identity row says when one, or at
least one, is present and not when it may be, the procedure holding a
deregistration's Private and Public Identities together, and the MAA's
"present when the result is DIAMETER_SUCCESS" rows say nothing of an error's
answer, which no procedure step describes. The M rows are read where TS
29.229's body prints the AVP optional: the Authentication Scheme of the
MAR's and MAA's SIP-Auth-Data-Item, which clause 6's "A mandatory
Information Element shall always be present" holds there; the RTR's
Destination-Host TS 29.229's file reads. The LIA's Server-Name is an
S-CSCF's or, at step 2 of clause 6.1.4.1, an AS's, which the answer does not
tell apart but by LIA-Flags' PSI Direct Routing Indication, set in the AS's
branch alone, and by the request's Originating-Request, which leaves that
branch out: so Server-Capabilities, absent beside every S-CSCF name, is read
absent beside a name answering an Originating-Request, the AS's branch
saying nothing of it. The RTA's emergency list is read where clause
6.1.3.1's DIAMETER_LIMITED_SUCCESS answers PERMANENT_TERMINATION or
REMOVE_S-CSCF, the codes its paragraph names; that the list comes with no
other reason code is not, what an S-CSCF keeps for the others being TS
24.229's.

Left `text-only`, as one message cannot show them: conditions on the node
(whether it knows the HSS, an S-CSCF it cannot contact, the Expires of the
REGISTER it received, its RLOS configuration, whether the IMS subscription
holds more than one Private Identity, what the HSS stores or has changed, a
Private Identity's being available, the UE's MPS subscription, both nodes'
support of SiFC), sentences saying when a node sends an AVP beside the absence
clause 6 reads (the SAR's restoration information, the SAA's), the RTR's
Destination-Host, whose description says what it holds and whose M TS 29.229's
file already reads as `present`, the "may" rows and sentences (the SAR's
Wildcarded-Public-Identity), an identity's kind, a Public User or Public
Service Identity, in the SAR's Public-Identity and the SAA's User-Data,
and texts no kind reads (Digest-QoP's "auth", an AVP TS 29.229's corpus names
Digest-Qop, its correction of the case, so that a block of this document,
which names it as its own file does, reaches no message, the MD5 hash
Digest-HA1 holds beside an Alternate-Digest-HA1, whose algorithm TS 29.229's
file reads beside it, the User-Data's XML, which TS 29.229's file names as
Annex E's IMSSubscription).

The document disagrees with itself where the corpus reads around it: table
6.1.3.1 makes the RTR's Destination-Host mandatory, as TS 29.229 clause 5.5
does, where TS 29.229 clause 6.1.9's ABNF prints none, which TS 29.229's
file reads as `present`; table 6.2.2.1's SIP-Auth-Data-Item points at "Table
6.3.6 for the contents of this information element", which is Void, table
6.3.7 holding the digest's contents, and maps Alternate Digest HA1 to
"Digest-HA1" in its note where its row and TS 29.229 give
Alternate-Digest-HA1; table 6.1.2.1 spells Server-Assignment-Type
"Server-Asignment-Type", table 6.1.2.2 RE_REGISTRATION "RE-REGISTRATION";
table 6.1.1.1 names User-Authorization-Type's DE_REGISTRATION
"DE-REGISTRATION"; clause 6.2.2.1 has the PPR hold "The SIP-Auth-Data-Item
AVP and/or Charging-Information AVP and/or the User-Data AVP", where table
6.2.2.1 lets Allowed-WAF-WWSF-Identities stand alone too, which the PPR's
rule follows; clause 6.1.1.1 has a DE_REGISTRATION of a pending
authentication answer "Experimental-Result-Code set to DIAMETER_SUCCESS",
which under the 3GPP Vendor-Id is DIAMETER_FIRST_REGISTRATION's 2001, read
as the Result-Code the clause's other DE_REGISTRATION answers set, so that
such an answer's name draws the FIRST_REGISTRATION rule where a sender
follows the letter; clauses 6.1.2.1 and 6.2.2.1 set
DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED and
DIAMETER_ERROR_IN_ASSIGNMENT_TYPE in "the Result-Code", which TS 29.229
clause 6.2 and the Result rows carry in Experimental-Result, and table
6.2.2.1.1 heads the PPA's experimental codes "Result-Code AVP value", so no
Result-Code rule follows; clause 6.1.2.1 says "the User profile included in
the request" of the SAA's MPS for Messaging, which Release 19's schema
nests in an MPSforMessagingIndication; Annex E names its schema
CxDataType_Rel11.xsd, where Release 18 attaches CxData_Type_Rel18.xsd and
Release 19 CxData_Type_Rel19.xsd, the root IMSSubscription in each; and
Annex H.4 advertises its Registration Timer Extension as
"OLR_REG_TIMER_EXT (0x000000000000XXXX)", a bit not yet given, and names the
OC-OLR member OC-Ext-Reg-Timer, set to "TRUE" or "FALSE", which TS 29.229
prints OC-Reg-Timer-Ext, an Unsigned32 with no values, so no block reads it.
Left unread: clause 6's rules for the receiver of a message breaking a
category, which are the base protocol's errors; the procedures' result
codes, what the HSS or S-CSCF answers with after its earlier steps, but
where a clause has an answer of a result carry or leave out an AVP; the
"may" rows and sentences (the SAR's Wildcarded-Public-Identity, which a
"may" row allows with six Server-Assignment-Types and forbids with none, the
RTR's Public-Identity with the other reason codes); clauses 6.4 to 6.7's
user profile and the S-CSCF's capabilities, which shape the User-Data's XML
and Server-Capabilities' numbers; clause 8's error handling; the MPS for
Messaging DRMP of clauses 6.1.2.1 and 6.2.2.1, an AVP no table names, set by
a subscription and the operator's policy; and Annexes G to K's emergency
registrations, overload and load control and DRMP, which state what a node
does.

## RFC 6733

RFC 6733 is read for what it says of the base protocol's AVPs and its own
commands: sections 2.4 to 9, and section 10.1's occurrence table. The base
protocol's AVPs are read by every application, so a block with no scope says
only what the RFC says of the AVP wherever it is sent; what it says of
answer messages in general is read in every answer of any application
(`; Messages: answers`), what it says of the application ids at every
request's or answer's top level there (`; Messages: requests`, `; Messages:
answers`), and what it says of one of its commands on its own prints of
CER/CEA, DWR/DWA, DPR/DPA, RAR/RAA, STR/STA, ASR/ASA and ACR/ACA, which no
application's own print of a command shares ([Precedence](#precedence)). An
RFC has one edition, so no block names `; Versions:`.

| | |
|---|---|
| sections 2.4 to 9.8 (applications, capabilities, routing, errors, sessions, accounting) | 52 blocks |
| section 10.1's table, each "0" cell, and the RAR's two "0-1" cells, of an AVP the command's body admits only through `* [ AVP ]` | 333 blocks, 2 of them text-only |
| blocks | 385: 348 within a command, 3 in every request, 12 in every answer, 1 within a grouped AVP, 21 on an AVP wherever read |
| readings | 390 |

| Rules | |
|---|---|
| `encoding`, a codec | 2: `session-id` (Session-Id, Acct-Multi-Session-Id) |
| `exclude` | 1: Supported-Vendor-Id 0 |
| `default` | 4: Inband-Security-Id NO_INBAND_SECURITY in CER and CEA (section 6.10), Redirect-Host-Usage DONT_CACHE (6.13), Auth-Session-State STATE_MAINTAINED (8.11) |
| `members` | 1: `at-least-one`, Vendor-Specific-Application-Id's Auth- and Acct-Application-Id |
| `excludes` | 1: the two within Vendor-Specific-Application-Id, exactly one of them |
| `present-if` | 7, in every answer: Session-Id and Proxy-Info after the request's (section 6.2), Failed-AVP with the seven permanent failures whose clause requires one (7.1.5), Redirect-Host with the E bit and DIAMETER_REDIRECT_INDICATION (6.12), Redirect-Max-Cache-Time beside a Redirect-Host-Usage other than DONT_CACHE (6.14), Result-Code where there is no Experimental-Result (7.6) and Re-Auth-Request-Type beside an Authorization-Lifetime of 1 to 4294967294 (8.12) |
| `equals` | 6: Session-Id in every answer (section 6.2) and in ACA (9.7.2), the request's, and Auth-Application-Id and Acct-Application-Id in every request and answer, the header's Application-ID (6.8, 6.9) |
| `at-most`, `at-least` | 1, 1: Authorization-Lifetime at most Session-Timeout in every request (section 8.9), Session-Timeout at least Authorization-Lifetime in every answer (8.13), but where Session-Timeout is 0, no limit, or Authorization-Lifetime all ones, no re-authorization |
| `absent` | 337: Destination-Host and Destination-Realm in every answer (sections 6.5, 6.6) and in CER, DPR and DWR, which cannot be proxied (6.1), and table 10.1's other "0" cells, Inband-Security-Id's among them in the ten commands after CER and CEA |
| `occurs` | 2: the RAR's Acct-Interim-Interval and Accounting-Realtime-Required at most once, table 10.1's "0-1" |
| reading the request | 4: the answers' Session-Id and Proxy-Info, ACA's Session-Id |
| `text-only` | 28 |
| `partial` | 29 |

The header's fields and flags (sections 3 and 7.2: the version, the R, P, E
and T bits, a protocol error's E bit, the P bit an answer shares with its
request) are what the Wireshark plugin checks of the header
([wireshark-plugin.md](wireshark-plugin.md#what-it-checks)); a block reads
the Application-ID where a clause holds an AVP to it, and the E bit where
a clause names it. Section 2.5's Application Id 0 in CER/CEA, DWR/DWA and
DPR/DPA no block reads: the plugin finds a command's print by its code and
application, so a CER under another application finds none and is
reported an unknown command
([wireshark-plugin.md](wireshark-plugin.md#what-it-checks)). No block reads
sections 4.2 and 4.3.1's data formats, which the plugin
checks by type. A Session-Id begins with its sender's DiameterIdentity,
the `session-id` codec, then a `;` and the remainder, which "MAY be any
sequence that the client can guarantee to be eternally unique" and so is
not empty, whatever it holds. An answer with the E
bit set conforms to section 7.2's `<answer-message>`, not to its command's
CCF, and holds the rules in every answer that read no request: Redirect-Host
and Redirect-Max-Cache-Time with DIAMETER_REDIRECT_INDICATION (sections
6.12, 6.14, each with the E bit it names), whose answer is a protocol
error's and so sets the E bit
(7.1.3), Destination-Host and Destination-Realm absent, Failed-AVP with
the permanent failures, which section 7.1.5 lets such an answer carry, a
Result-Code or an Experimental-Result (7.6) and Re-Auth-Request-Type
beside a positive Authorization-Lifetime (8.12). The Session-Id and
Proxy-Info echo holds of each command's answer, against its own request;
an `<answer-message>` answers any, and is not held to one. The echo is of
Proxy-Info's presence: its order and each one's contents no rule compares,
an `equals` holding each of the answer's to every one of the request's.
Section 7.6's "either one Result-Code AVP or one Experimental-Result AVP"
is read as a Result-Code where there is no Experimental-Result, in every
answer, an IETF application's printing `{ Result-Code }` already; not as
excluding both, which section 7.2's `<answer-message>` prints, `{
Result-Code }` beside `[ Experimental-Result ]`. A Re-Auth-Request-Type
follows an Authorization-Lifetime of 1 to 4294967294: all ones means, as
the AVP's absence does, that no re-auth is expected (section 8.9), and
AUTHORIZE_ONLY's "default value if the AVP is not present in answer
messages that include the Authorization-Lifetime" is for a lifetime of
zero or all ones, which require none. Sections 6.8's and 6.9's
Auth-Application-Id and Acct-Application-Id matching "the Application Id
present in the Diameter message header", but in CER and CEA, are read at
the top level of every request and answer, `partial`: not where the header
holds the relay's 4294967295 (section 2.4), nor where a STR, ASR or RAR or
their answers hold 0, the base protocol's, which RFC 4004's section 4 has
STR/STA and ASR/ASA use beside an Auth-Application-Id of 2, nor in RFC
6737's CUR and CUA, the CUR listing the sender's applications as a CER
does (its section 4: "all of the Application-Id AVPs ... present in the
CUR"), the only other command of the corpus listing application ids.
The blocks with no scope stay `text-only`: they would reach the AVP inside
a grouped AVP too, TS 29.229's Supported-Applications listing other
applications', and `; Messages:` takes no `; Within:`. So does
Vendor-Specific-Application-Id's member (6.11): a block within the grouped
AVP holds in every print reading it, those printing no application id too
(TS 29.234's accounting commands), which sections 6.8's and 6.9's blocks do
not reach. Section 8.9's two lifetimes are compared where both are times,
in a request (8.9) and in an answer (8.13): Session-Timeout's 0 is no
limit and Authorization-Lifetime's all ones no re-authorization, and
neither is compared. The server's answer to the client's hint stays
`text-only`: a block in every answer names no command, and reading the
request there would leave the rule unchecked in every answer captured
without its request, where four commands' answers answer a client's hint
(AA-Mobile-Node, AA, Diameter-EAP and MIP6) and RFC 5866's
Re-Auth-Request and the answers RFC 4005, RFC 7155 and RFC 4740 print to
a server's request carry the AVP the other way.

The text-only rules are conditions on the transport (Host-IP-Address per
address over SCTP), the node (a relay or redirect agent's Relay Application
ID in CER and CEA, section 2.4, an agent's Route-Record on a request it
forwards, 6.1.9, an unsolicited agent-initiated request's Destination-Host,
which host set a Result-Code for Error-Reporting-Host, a server's intent to
extend an authorization), the session or an earlier message (Route-Record
against the peer's CER, Auth-Session-State in a re-authorization,
Origin-State-Id rising, Session-Binding's bits, set or cleared, on later
messages, Class carried on, Acct-Multi-Session-Id in the later accounting
messages and unchanged, a sub-session's identifier rising, the service an
ACR accounts and its records' START, INTERIM and STOP sequence), an
answer's Authorization-Lifetime against its request's (section 8.9), the
request against its command's definition (DIAMETER_MISSING_AVP's Failed-AVP
holding "an example of the missing AVP"), and the header's Application-ID
wherever the AVP is read, inside a grouped AVP too (sections 6.8, 6.9,
6.11), read at the top level above.

The document disagrees with itself where the corpus reads around it: table
10.1 gives Inband-Security-Id "0" in CER and CEA, whose bodies print
`* [ Inband-Security-Id ]` (sections 5.3.1, 5.3.2) and whose clause 6.10
calls its use there "NOT RECOMMENDED", so no block reads the two cells,
where its other ten are read; the table gives Origin-State-Id "0" in DPR and
DPA, where section 8.16 says it "MAY be included in any Diameter message,
including CER", so the two cells are text-only, neither read over the
other; and the table gives the RAR Acct-Interim-Interval and
Accounting-Realtime-Required "0-1", which its body admits only through
`* [ AVP ]`, read as `occurs 0..1`. Left unread: section
10.2's accounting table, whose requirements it calls "guidelines, which may
be expanded, and/or overridden by application-specific requirements";
DIAMETER_MISSING_AVP's Failed-AVP, which "SHOULD be included"; section 6.1's
request that cannot be proxied, read on RFC 6733's CER, DPR and DWR, where
another document's (RFC 6737's Capabilities-Update-Request) would be its own
reading; section 13.3's security-sensitive AVPs, sent "protected via
mutually authenticated TLS or IPsec" and not "via intermediate nodes unless
there is end-to-end security", the transport's and the route's; clause 7.1.3's
"these errors MUST only be used in answer messages whose 'E' bit is set",
which the plugin checks as the E bit's; the "MUST" sentences of what a node
does on receipt (routing, loop detection, failover, the state machines of
sections 5.6, 8.1 and 8.2); and the IANA section's assignments.

## RFC 4006

RFC 4006 is read for what it says of the credit-control AVPs and its own
CCR and CCA: sections 3 to 9, and section 10.1's occurrence table. RFC 8506
obsoletes it, so the Wireshark plugin holds a message to RFC 8506's print of
the commands, not RFC 4006's
([wireshark-plugin.md](wireshark-plugin.md#which-definition-a-message-is-held-to)),
but TS 32.299 reads the credit-control AVPs from RFC 4006: a block with no
scope, or within a grouped AVP, holds in Ro's commands, a block on the
CCR or CCA binds RFC 4006's print alone, and one in every answer
(`; Messages: answers`) every answer of a document built on RFC 4006, TS
32.299's and OMA's, but where the command's document reads the AVP itself
([Precedence](#precedence)). An RFC has one edition, so no block names
`; Versions:`.

| | |
|---|---|
| sections 3 to 9.2 (the commands, the procedures, the AVPs, the result codes) | 50 blocks |
| section 10.1's table, each "0" cell of an AVP the command's body admits only through `* [ AVP ]` | 26 blocks |
| blocks | 76: 52 within a command, 3 in every answer, 10 within a grouped AVP, 11 on an AVP wherever read |
| readings | 85 |

| Rules | |
|---|---|
| `encoding`, a codec | 2: `digits` (an IMSI's Subscription-Id-Data), `mac-address-any-case` (a MAC's User-Equipment-Info-Value) |
| `length` | 1: an IMSI's Subscription-Id-Data, 15 digits at most |
| `range` | 1: the CCR's Auth-Application-Id 4 |
| `exclude` | 3: Tariff-Change-Usage within Multiple-Services-Credit-Control and at the CCR's and the CCA's top level no UNIT_INDETERMINATE, a value "to be used only in the Used-Service-Unit AVP" (section 8.27) |
| `present-if` | 10: Failed-AVP with DIAMETER_RATING_FAILED in every answer (sections 4.1.3, 8.43, 9.2), the CCR's Service-Identifier for a PRICE_ENQUIRY, its Subscription-Id for a CHECK_BALANCE and its Requested-Action for an EVENT_REQUEST, the CCA's Cost-Information and Check-Balance-Result in a successful answer to a PRICE_ENQUIRY and a CHECK_BALANCE (6.1, 6.2), Final-Unit-Indication's Redirect-Server for REDIRECT (8.34, 8.37) |
| `requires` | 1: the CCA's Check-Balance-Result answering a CHECK_BALANCE, "applicable only" there (8.6) |
| `absent-if` | 3: the CCR's Multiple-Services-Credit-Control without a Requested-Service-Unit in an INITIAL_REQUEST (5.2, 8.16), or holding a Tariff-Change-Usage |
| `excludes` | 1: a G-S-U-Pool-Reference's unit type absent from its Granted-Service-Unit |
| `members` | 1: `only` under a condition, Final-Unit-Indication's Final-Unit-Action with TERMINATE (8.34) |
| `values` | 4: the CCR's CC-Request-Type EVENT_REQUEST for a PRICE_ENQUIRY, a CHECK_BALANCE, a DIRECT_DEBITING and a REFUND_ACCOUNT |
| `default` | 4: CC-Session-Failover, Credit-Control-Failure-Handling, Direct-Debiting-Failure-Handling, Exponent within Unit-Value |
| `absent` | 26: table 10.1's "0" cells |
| reading the request | 3 rules, in the CCA |
| `text-only` | 29 |
| `partial` | 11 |

Section 6's one-time events are told apart by their Requested-Action: a
PRICE_ENQUIRY, CHECK_BALANCE, DIRECT_DEBITING or REFUND_ACCOUNT CCR is an
EVENT_REQUEST, a price enquiry carries its Service-Identifier, a balance
check its Subscription-Id, and the successful answer to a price enquiry
its Cost-Information, to a balance check its Check-Balance-Result, which
no answer to another request holds; an error answer need carry neither.
The initial interrogation's Multiple-Services-Credit-
Control carries a Requested-Service-Unit (sections 5.2, 8.16) and a CCR's
holds no Tariff-Change-Usage of its own, the Used-Service-Unit's member
reporting the tariff change (8.16): both are read on the CCR through a
path into the AVP, whose own scope does not see the CC-Request-Type. One
the CCR's or the CCA's `* [ AVP ]` admits at its top level is no
UNIT_INDETERMINATE (8.27); section 8.16's "MUST NOT be included in request
commands to report used units" names a purpose the message does not show,
so a top-level one in a request is not refused on its strength. An IMSI's
Subscription-Id-Data is at most 15 decimal digits and a MAC's
User-Equipment-Info-Value RFC 3580's text, octets joined by dashes in IEEE
Std 802's canonical format, of either letter case: verified erratum 1503
replaced section 3.21's upper-case wording with it (8.47, 8.50). A
G-S-U-Pool-Reference names the unit type of a pool, and the
Multiple-Services-Credit-Control's Granted-Service-Unit holds that type's
units (8.16): TIME its CC-Time, MONEY its CC-Money, each octet type its
count and SERVICE-SPECIFIC-UNITS its CC-Service-Specific-Units (8.32).
DIAMETER_RATING_FAILED's Failed-AVP (sections 4.1.3, 8.43, 9.2) is read in
every answer, as section 9.2 says it of the code wherever it is sent: a
block of the document's own on the CCA's Failed-AVP would set aside RFC
6733's reading of every answer there ([Precedence](#precedence)), which so
holds in RFC 4006's CCA beside it, its seven permanent failures with a
Failed-AVP. What the Failed-AVP holds, a copy of the request's AVP the
server could not rate or an example of one missing, is the server's
rating, which no rule compares.

The text-only rules are conditions on the session or an earlier message
(the session's one Session-Id, the first UPDATE_REQUEST's CC-Request-Number
1, the Multiple-Services-Indicator in the first interrogation, and its
absence meaning no support, which holds of the first interrogation and not
of a later request, section 5.1.2, so that no `default` reads it, the used
units of each type the previous answer granted, a tariff change an earlier
CCA announced and the units straddling it, the Validity-Time answering a
request after the final units and the rating AVPs that request leaves out,
section 5.6.2), the node or the server (the Credit-Control AVP of an AA
request from a node with credit-control capabilities, the granted units a
server returns within Multiple-Services-Credit-Control, a Service-Context-Id
identifying one document, the RESTRICT_ACCESS filters another entity may
provision instead, section 5.6.3, the missing AVP's zeroed value), two AVPs
compared (the G-S-U-Pool-References of one pool, the two quotas of a tariff
change, the new quota an answer's Multiple-Services-Credit-Control does
not grant where the request's of its service or rating group held no
Requested-Service-Unit, section 8.16, no rule pairing an instance of the
answer with one of the request), what an absent AVP means where that is no
value (CC-Sub-Session-Id, Tariff-Time-Change, Tariff-Change-Usage), and
texts no kind reads: Currency-Code's ISO 4217
codes, Service-Context-Id's `"service-context" "@" "domain"`, the
address Redirect-Server-Address carries by its Redirect-Address-Type, and
Subscription-Id-Data's and User-Equipment-Info-Value's forms but an IMSI's
and a MAC's (an E.164 number's leading "+", a SIP URI, an NAI, an IMEISV,
an EUI-64).

Left unread: section 8.2's CC-Request-Number 0 for an INITIAL_REQUEST or
EVENT_REQUEST, "an easy way to produce unique numbers", no requirement;
section 1.3's advertised Auth-Application-Id 4 and section 5.5's RAR, its
Auth-Application-Id 4 and Re-Auth-Request-Type AUTHORIZE_ONLY, RFC 6733's
CER, CEA and RAR, which this file does not print and a block on which
would be RFC 6733's reading, holding in every application; sections 6.3's
and 6.4's Service-Identifier that "always indicates the service
concerned", with no MUST, where section 8.41 has the account debited or
refunded by "the Requested-Service-Unit AVP and/or Service-Identifier
AVP"; the sentences repeating the commands'
ABNF (the Service-Context-Id "at the command level", CC-Request-Type in
every CCR, the Final-Unit-Action in every Final-Unit-Indication, "a maximum
of one instance of the same unit type"); the
"MUST" sentences of what a node does on receipt (failover, the T flag on a
retransmission, terminating a session on DIAMETER_BAD_ANSWER, the state
machines of section 7); the result codes a server answers with; and
section 10.2's RAR and RAA table, which allows its AVPs and forbids none.

## RFC 8506

RFC 8506 is read as RFC 4006 is, sections 3 to 9 and section 10.1's
occurrence table, for what it says of the credit-control AVPs and its own
CCR and CCA; where it repeats RFC 4006, its file quotes its own text. It
obsoletes RFC 4006, so its print of the commands is the one the Wireshark
plugin holds an application 4 message to beside TS 32.299's and OMA's,
and TS 29.212 reads the credit-control AVPs from it: a block with no scope,
or within a grouped AVP, holds in Gx's commands, a block on the CCR or
CCA binds RFC 8506's print alone, and one in every answer RFC 8506's own
answers ([Precedence](#precedence)). An RFC has one edition, so no block
names `; Versions:`.

| | |
|---|---|
| sections 3 to 9.2 (the commands, the procedures, the AVPs, the result codes) | 78 blocks |
| section 10.1's table, each "0" cell of an AVP the command's body admits only through `* [ AVP ]` | 29 blocks |
| blocks | 102: 55 within a command, 3 in every answer, 17 within a grouped AVP, 27 on an AVP wherever read |
| readings | 113 |

| Rules | |
|---|---|
| `encoding`, a codec | 4: `ip-address` (Redirect-Address-IPAddress), `digits` (an IMSI's Subscription-Id-Data, Subscription-Id-IMSI), `mac-address-any-case` (a MAC's User-Equipment-Info-Value) |
| `encoding element` | 4, naming 4 entries of the registry; 2 rules checked, 2 not ([above](#elements)) |
| `length` | 3: User-Equipment-Info-EUI64, 8 octets; an IMSI's Subscription-Id-Data and Subscription-Id-IMSI, 15 digits at most |
| `range` | 1: the CCR's Auth-Application-Id 4 |
| `exclude` | 3: Tariff-Change-Usage's UNIT_INDETERMINATE (section 8.27) within Multiple-Services-Credit-Control, as RFC 4006's, and at the CCR's and the CCA's top level |
| `present-if` | 12: RFC 4006's ten, the CCR's Subscription-Id for a CHECK_BALANCE only where it holds no Subscription-Id-Extension, and QoS-Final-Unit-Indication's Redirect-Server-Extension for REDIRECT (8.64, 8.68) |
| `requires` | 1: as RFC 4006's, the CCA's Check-Balance-Result (8.6) |
| `absent-if` | 2: the CCR's Multiple-Services-Credit-Control without a Requested-Service-Unit in an INITIAL_REQUEST (5.2, 8.16) |
| `excludes` | 5: a G-S-U-Pool-Reference's unit type absent from its Granted-Service-Unit, and the members of User-Equipment-Info-Extension two at a time (4) |
| `members` | 2: `only` under a condition, Final-Unit-Indication's and QoS-Final-Unit-Indication's Final-Unit-Action with TERMINATE (8.34, 8.68), the latter's `* [ AVP ]` members too |
| `members total` | 4: `1`, User-Equipment-Info-Extension's, Subscription-Id-Extension's and Redirect-Server-Extension's "exactly one" (8.52, 8.58, 8.64), and `1..*`, Subscription-Id-Extension's identifier (8.58) |
| `values` | 4: as RFC 4006's |
| `default` | 4: as RFC 4006's |
| `absent` | 29: table 10.1's "0" cells |
| reading the request | 3 rules, in the CCA |
| `text-only` | 37 |
| `partial` | 17 |

The rules RFC 4006 states the document states again, but for the CCR's
Tariff-Change-Usage: where RFC 4006 keeps it out of a request's
Multiple-Services-Credit-Control, section 8.16 has a client reporting units
either side of a tariff change use the Used-Service-Unit's, which turns on
an earlier answer, and is `text-only`; one at the CCR's or the CCA's top
level, which their `* [ AVP ]` admits, is not UNIT_INDETERMINATE (8.27).
Its extension AVPs hold "exactly one" member (sections 8.52, 8.58, 8.64):
`members total 1`, every member counted, one the body's `[ AVP ]` admits,
of an identifier type defined later, among them, and Subscription-Id-Extension's
`members total 1..*` again, its one subscription identifier.
User-Equipment-Info-Extension's is read member by member against those
after it too, `excludes` within it: TS 29.212 and TS 29.214 read the
grouped AVP in blocks of their own, which set aside a rule of this
document's on it, and keep its members'. An IMSI's Subscription-Id-Data
and a Subscription-Id-IMSI are at most 15 decimal digits, and a MAC's
User-Equipment-Info-Value RFC 3580's text, octets joined by dashes of
either letter case, as RFC 4006's (8.47, 8.50, 8.60). A Final-Unit-Indication or
QoS-Final-Unit-Indication with TERMINATE holds its Final-Unit-Action alone
(sections 8.34, 8.68), a `members only` under a condition on a path from
the AVP itself, which keeps out what the latter's `* [ AVP ]` admits too.
The MAC and the modified EUI-64 of
User-Equipment-Info-Extension are RFC 5777's and RFC 4291's elements, its
EUI-64 the clause's own 64 bits, and its IMEI and IMEISV TS 23.003's,
whose digits neither document says how an OctetString carries.

The text-only rules are RFC 4006's, QoS-Final-Unit-Indication's
RESTRICT_ACCESS filters as Final-Unit-Indication's (sections 5.6.3, 8.68),
and the extensions' identifiers and
addresses as texts other documents define (E.164, its leading "+" E.123's,
which the text neither allows nor refuses, SIP URI, NAI, URL), which no
codec or element reads, and Subscription-Id-Extension's use beside
Subscription-Id where "full backward compatibility with [RFC4006] is
required", the node's.

The document disagrees with itself where the corpus reads around it:
section 8.34 has a Final-Unit-Indication with REDIRECT carry "the
Redirect-Server AVP or the Redirect-Server-Extension AVP (at least one)",
where its body holds no Redirect-Server-Extension and no `* [ AVP ]`, so
the block reads the Redirect-Server, as section 8.37 does: a
Final-Unit-Indication holding the extension alone breaks the body before
any rule, and the extension's place is the QoS-Final-Unit-Indication the
section says to use for a server of no Redirect-Address-Type. Left unread:
as RFC 4006's, section 8.2's CC-Request-Number, which "should be set to 0"
for an INITIAL_REQUEST or EVENT_REQUEST and so states no requirement,
section 1.3's CER and CEA and section 5.5's RAR; section
8.38's receiver "MAY be liberal" in the IPv6 text it accepts; the
SHOULDs keeping RFC 4006's AVPs beside their extensions for older peers;
and section 15.1's privacy-sensitive AVPs, not sent "across non-trusted
networks or Diameter agents without end-to-end authentication and
confidentiality protection", the route's and the transport's, as RFC
6733's section 13.3.

## RFC 7683, RFC 8581, RFC 8583 and RFC 7944

The overload control documents define AVPs and no command: RFC 7683's
OC-Supported-Features and OC-OLR, RFC 8581's peer reports, RFC 8583's Load
and RFC 7944's DRMP ride every application's requests and answers through
their `* [ AVP ]`. A block here has no scope or is within one of the
documents' own grouped AVPs, and holds wherever a document reading the AVP
reads it. RFC 8581 reprints RFC 7683's OC-Supported-Features and OC-OLR
with its own members, so most of its blocks are within them, and RFC
7683's with no scope, on the members both prints hold, hold in its reading
too ([Precedence](#precedence)). A block within one document's print reaches
the other's, RFC 8581 being built on RFC 7683 and defining no command: RFC
8581's peer report SourceID, read within its OC-OLR, where OC-Report-Type
tells a peer report, and its OC-Peer-Algo within its OC-Supported-Features
hold in RFC 7683's prints, the ones the applications re-use, and RFC 7683's
OC-Validity-Duration and OC-Reduction-Percentage within OC-OLR in RFC
8581's. RFC 7683's OC-Feature-Vector rules have no scope, the AVP a member
of OC-Supported-Features alone: within RFC 7683's print they would be set
aside in RFC 8581's, which reads the member itself. A
`; Messages:` block holds only in the documents built on the reading one,
and the applications carrying these AVPs are built on RFC 6733 alone
(`; Bases:`), so no block of these files reaches their commands. An RFC
has one edition, so no block names `; Versions:`.

| | RFC 7683 | RFC 8581 | RFC 8583 | RFC 7944 |
|---|---|---|---|---|
| sections read | 5 to 8 | 2, 6 and 7 | 6 and 7 | 8 and 9 |
| blocks | 15: 12 on an AVP wherever read, 3 within a grouped AVP | 11: 9 within a grouped AVP, 2 on an AVP wherever read | 4: 3 on an AVP wherever read, 1 within a grouped AVP | 1, on an AVP wherever read |
| readings | 28 | 14 | 11 | 5 |

| Rules | |
|---|---|
| `range` | 3: OC-Validity-Duration at most 86,400 seconds, OC-Reduction-Percentage at most 100 (RFC 7683 sections 7.5, 7.7), Load-Value at most 65535 (RFC 8583 section 7.3) |
| `exclude` | 3: OC-Feature-Vector's reserved 0 (RFC 7683 section 7.2), OC-Peer-Algo's (RFC 8581 section 7.1.2), a Load's Load-Type PEER in an answer holding two PEER Loads (RFC 8583 section 6.2) |
| `default` | 2: OC-Validity-Duration 30 (RFC 7683 section 7.5), OC-Feature-Vector 1, the loss algorithm alone (section 7.2) |
| `bits` | 1: `set`, a request's OC-Feature-Vector indicating the loss algorithm, its bit 0 (RFC 7683 section 5.1.1) |
| `present-if` | 2: a peer report's SourceID, within an OC-OLR whose OC-Report-Type is PEER_REPORT (RFC 8581 sections 6.2.4, 7.2) |
| `members` | 3: a Load's SourceID, Load-Type and Load-Value, which an endpoint's report and an agent's carry alike (RFC 8583 section 6.1.1, section 6.1.2's same sentences of an agent's recorded `text-only` beside them) |
| `text-only` | 44: RFC 7683's 22, RFC 8581's 11, RFC 8583's 6, RFC 7944's 5 |
| `partial` | 4: RFC 8581's 2, RFC 8583's 2 |

A receiver reads an OC-Validity-Duration above the maximum as the default
and ignores an OC-Reduction-Percentage above 100 (RFC 7683 sections 7.5,
7.7), which says how it recovers from such a value, not that one is sent:
the ranges are the values the clauses define, and the receiver's sentences
are `text-only` beside them. OC-Feature-Vector's 0, which section 7.2
reserves, is read as not sent: a vector a request holds indicates the loss
algorithm (section 5.1.1) and one an answer holds the algorithm selected
(section 5.1.2), so zero, indicating neither, is sent in neither; which
other bits are set is the node's, an extension's algorithms and features
being bits RFC 7683 does not name. An absent vector is the loss algorithm
alone in a request and in an answer, OLR_DEFAULT_ALGO's 1. RFC 8581's
OC-Peer-Algo, whose 0 section 7.1.2 reserves, indicates the algorithm the
reporting node wants for its peer reports (section 6.1.2), so its zero,
indicating none, is read as not sent either. A request's vector sets bit
0, the loss algorithm every DOIC node supports (RFC 8582 section 4), the
header's R bit telling a request from an answer.

The text-only rules are the node's support of the DOIC solution or of the
OC_PEER_REPORT feature, which decides an OC-Supported-Features in each
request, its OC-Feature-Vector's other bits and an RFC 8581 node's SourceID and
OC-Peer-Algo, and the peer report the reporting node includes in every
answer to a supporting peer while its peer-report OCS entry stands (RFC
8581 section 6.2.4); RFC 8581 section 7.1's "A supporting node must also
include the SourceID AVP", no requirement in its lower case (section 2),
which sections 6.1.1 and 6.1.2 state in upper case for each node, and which
an agent's relayed answer, its SourceID stripped and the OC_PEER_REPORT bit
it relays standing, does not follow, so the bit does not tell a SourceID is
there; an agent's strip of the peer reports it receives (section 6.2.5); an
agent's acting as the reacting node for an endpoint not supporting DOIC,
and the OC-Supported-Features it then adds to the request it relays (RFC
7683 section 5.1.3); an answer read against its request (the answer's
OC-Supported-Features and OC-OLR only after the request's, its one selected
algorithm among the request's), which no block of these files reaches, and
which on the hop from such an agent follows a request without one; the OCS
entries (an OC-OLR in the answers to requests matching an active one, a new
entry's sequence number 0, the OC-Validity-Duration 0 ending an overload
occurrence, all SHOULDs) and the reports' sequence numbers against earlier
reports; a report type the reacting node advertised; the
OC-Reduction-Percentage of the loss algorithm, which the answer's
OC-Supported-Features selects outside the OC-OLR, a rule the vector builder,
keeping an answer's vector at the loss algorithm's, would leave RFC 8582's
OC-OLR with two OC-Maximum-Rate and no OC-Reduction-Percentage breaking too,
so that its `occurs 0..1` kept no negative; and RFC 7944's DRMP in a
request where routing priority information is available, the priority
applied to an answer, its own DRMP's or else its request's, and the default
priority of a message with no DRMP, PRIORITY_10 recommended, which a node's
configuration sets (section 8), the AVP's scope telling no request from an
answer and an absent DRMP no value `default` could name. Whose
DiameterIdentity a SourceID holds, and a Load's Load-Type, HOST for an
endpoint and PEER for an agent (RFC 8583 sections 6.1.1, 6.1.2), are the
sender's role, which the message does not show, and which answers carry a
report, "sufficient answer messages" for timely updates, is the node's; an
agent's strip of the PEER reports it receives (section 6.2) is the agent's
role and the answer it received. RFC 8581 section 7.1 cites RFC 7683 for
the Capabilities Exchange, RFC 6733's (section 5.3), whose Diameter
identity the SourceID "should" be. Left unread: RFC 7683 section 8's
DIAMETER_TOO_BUSY and DIAMETER_UNABLE_TO_COMPLY for a request rejected for
overload, SHOULDs on RFC 6733's Result-Code, which the file does not print,
and the reason for a rejection, which the answer does not show; and what a
node does on receipt (the OCS entries, abatement, stripping reports from
untrusted peers, RFC 7944's priority handling).

RFC 8583 disagrees with itself: section 6.2's note has the strip leave
"precisely one" PEER load report in any answer an agent sends,
where section 6.1.2 has the agent report only in "sufficient answer
messages" and lets it leave the report out while its Load value holds, so
an answer may carry none; the note is read as at most one, an endpoint
reporting HOST and an agent stripping every PEER report before adding its
own: `exclude PEER if not @header/R and count(@message/Load[Load-Type =
PEER]) in 2..*` on Load-Type within Load. Its `@message/` path holds RFC
8583's reading of Load only in a dictionary whose commands reaching the
block admit Load through their `* [ AVP ]` alone, an application naming
Load keeping its own reading, whose flags may differ (TS 29.272's)
([consumers.md](consumers.md#the-dictionary)).

## RFC 8582

RFC 8582 adds the rate abatement algorithm to RFC 7683's overload control:
the OLR_RATE_ALGORITHM bit of OC-Feature-Vector (section 7.1.1, a bit the
extractor reads as RFC 8582's bits table) and OC-Maximum-Rate within OC-OLR
(section 7.2). It defines no command and is built on RFC 7683 and RFC 8581
(`; Bases:`), so its blocks within OC-OLR hold in RFC 7683's print, the one
the applications re-use, as RFC 8581's do
([above](#rfc-7683-rfc-8581-rfc-8583-and-rfc-7944)), and the dictionary of
an application holds OC-Maximum-Rate, which only that print's `* [ AVP ]`
admits, so that the plugin tells it by its code
([consumers.md](consumers.md#the-dictionary)). Sections 4 to 8 are read. An
RFC has one edition, so no block names `; Versions:`.

| | |
|---|---|
| sections read | 4 to 8 |
| blocks | 4: 3 within OC-OLR, 1 on an AVP wherever read |
| readings | 4: 2 rules, 1 of them `partial`, 2 `text-only` |

An OC-OLR holding an OC-Maximum-Rate is a rate report, the AVP the rate
algorithm's alone (section 7.2.1), so that section 6.5's "the
OC-Reduction-Percentage AVP MUST NOT be included" is read as `excludes
OC-Reduction-Percentage` on it; that a rate report includes one is not, no
member of the OC-OLR telling a rate report without it. Section 7.2's
OC-OLR prints `[ OC-Maximum-Rate ]`, which RFC 7683's print admits only
through its `* [ AVP ]`, so that the AVP's one instance at most is read as
`occurs 0..1` within OC-OLR, carried to that print as the `excludes` is. A
zero OC-Maximum-Rate, "no traffic is to be sent" (section 7.2.1), is a
value's meaning, which no rule reads. The algorithm a
reporting node selected is its answer's OC-Supported-Features' or, for a
peer report, OC-Peer-Algo's, beside the OC-OLR, which a block within it
does not see: its OC-Maximum-Rate (section 6.1) is `text-only`, and so is
the OC-OLR a reporting node in overload "SHOULD" include (section 6.5), its
OCS's. Section 5's reacting node indicating both the loss and the rate
algorithm in OC-Feature-Vector, and a reporting node selecting one, read no
block: the file holds neither OC-Supported-Features nor OC-Feature-Vector,
only the bit, and RFC 7683's, which holds the AVP, names no bit 2, though
the header's R bit tells a request's vector from an answer's, an answer's
rate bit alone being its selection (RFC 7683 section 5.1.2); a single
algorithm in a reporting node's OC-Peer-Algo would be read within
OC-Supported-Features, which the file does not hold either, and RFC
8581's OC-Peer-Algo, which the document's sentence names, is RFC 8581's
reading. Section 6.3 names OC-Supported-Features "OC-Supporting-Features".
Left unread: the OCS entries and their maintenance (sections 6.1 to 6.4),
the reacting node's throttling (section 6.6) and section 8's algorithm, what
a node does; section 4's report types, RFC 7683's and RFC 8581's; and
section 9's IANA assignment.

## RFC 5447, RFC 5777, RFC 5778 and RFC 5779

RFC 5447's MIP6-Agent-Info, MIP6-Home-Link-Prefix and MIP6-Feature-Vector,
RFC 5777's QoS-Resources and QoS-Capability with their members, and RFC
5779's PMIPv6 AVPs serve any application whose command admits them, so
their blocks have no scope or are within the documents' own grouped AVPs,
and hold wherever a document reading the AVP reads it: RFC 5447's in TS
29.272's MIP6-Agent-Info too ([Precedence](#precedence)).
RFC 5778 prints its own DER and DEA under MIP6I (7) and MIR and MIA under
MIP6A (8), which no other document's print shares. An RFC has one edition,
so no block names `; Versions:`.

| | RFC 5447 | RFC 5777 | RFC 5778 | RFC 5779 |
|---|---|---|---|---|
| sections read | 4 and 6 | 3 to 6 | 3 to 8 | 4 to 7 |
| blocks | 5: 4 on an AVP wherever read, 1 within a grouped AVP | 47: 24 on an AVP wherever read, 23 within a grouped AVP | 58: 53 within a command, 28 of them table 8.1's "0" cells, 1 within a grouped AVP, 4 on an AVP wherever read | 7: 5 on an AVP wherever read, 2 within a grouped AVP |
| readings | 6 | 52 | 58 | 11 |

| Rules | |
|---|---|
| `encoding`, a codec | 8: `ip-address` (RFC 5447's MIP-Home-Agent-Address within MIP6-Agent-Info, RFC 5777's IP-Address, IP-Address-Start and IP-Address-End, RFC 5778's MIP-Mobile-Node-Address and MIP-Careof-Address, RFC 5779's PMIP6-IPv4-Home-Address and PMIP6-DHCP-Server-Address) |
| `encoding element` | 1: MIP6-Home-Link-Prefix, 17 octets and a prefix length of at most 128 (RFC 5447 section 4.2.4, [above](#elements)) |
| `length` | 8: RFC 5777's MAC-Address and MAC-Address-Mask-Pattern 6, EUI64-Address and EUI64-Address-Mask-Pattern 8, ETH-Ether-Type and ETH-SAP 2, MIP-Timestamp 8, PMIP6-IPv4-Home-Address 6, an IPv4 Address |
| `range` | 16: RFC 5777's IP-Mask-Bit-Mask-Width 0 to 128, and 0 to 32 beside an IPv4 IP-Address, Port, Port-Start and Port-End 0 to 65535, the four VLAN-IDs 0 to 4095, the two user priorities 0 to 7, Time-Of-Day-Start and -End, Day-Of-Month-Mask 0 to 2147483647 and Timezone-Offset; the DER's Auth-Request-Type AUTHORIZE_AUTHENTICATE (RFC 5778 section 5.1.1) |
| `default` | 13: RFC 5777's Direction BOTH, Negated False, Port-Start 0, Port-End 65535, Time-Of-Day-Start 0, Time-Of-Day-End 86399, Day-Of-Week-Mask 127, Day-Of-Month-Mask 2147483647 and Month-Of-Year-Mask 4095, every day or month, the two fractional seconds 0 and Timezone-Flag UTC; RFC 5778's MIP-Replay-Mode None within MIP-MN-HA-MSA |
| `members` | 1: MIP6-Agent-Info's MIP-Home-Agent-Address or MIP-Home-Agent-Host (RFC 5447 section 4.2.1) |
| `members total` | 2: a Filter-Rule's QoS-Parameters holding an AVP for a shape or a mark action (RFC 5777 section 5.1) |
| `below` | 1: IP-Address-Start below IP-Address-End within IP-Address-Range (RFC 5777 section 4.1.7.3) |
| `bits` | 3: Day-Of-Week-Mask's and Month-Of-Year-Mask's undefined bits clear (RFC 5777 sections 4.2.4, 4.2.6), MIP6-Home-Link-Prefix's low 64 bits clear within RFC 5779's MIP6-Agent-Info (section 5.3) |
| `requires`, `present-if`, `absent-if`, `excludes` | 4, 7, 8, 1: a Classifier's TCP-Option and TCP-Flags with no Protocol or TCP, its ICMP-Type with none or ICMP or IPv6-ICMP, Timezone-Offset with OFFSET, a Filter-Rule's QoS-Parameters for a shape or mark action, ETH-Ether-Type without ETH-SAP (RFC 5777); the MIR's MIP-MN-AAA-SPI, MIP-Authenticator and MIP-MAC-Mobility-Data for MIP6_AUTH_MN_AAA, the successful MIA's MIP-Mobile-Node-Address, the MIA's MIP-MN-HA-MSA holding a MIP-MN-HA-SPI and a MIP-Algorithm-Type where the MIR's mode is MIP6_AUTH_MN_AAA, its User-Name only after the MIR's, and no bootstrapping AVP in a DEA with DIAMETER_MULTI_ROUND_AUTH (RFC 5778) |
| `values` | 1: the MIR's Auth-Request-Type AUTHORIZE_AUTHENTICATE for MIP6_AUTH_MN_AAA (RFC 5778 section 6.20) |
| `absent` | 28: RFC 5778 table 8.1's "0" cells |
| reading the request | 3: the MIA's MIP-MN-HA-MSA members after the MIR's MIP6_AUTH_MN_AAA, and its User-Name after the MIR's |
| `text-only` | 29: RFC 5447's 3, RFC 5777's 7, RFC 5778's 11, RFC 5779's 8 |
| `partial` | 16: RFC 5777's 2, RFC 5778's 13, RFC 5779's 1 |

RFC 5777's Treatment-Action values, listed in clause 5.1's prose and read
by no value table, are written as numbers, 1 shape and 2 mark. An absent
Time-Of-Day-End ends the window "one second before midnight", the
inclusive offset 86399. The MIA's MIP-MN-HA-SPI and MIP-Algorithm-Type
(RFC 5778 sections 6.4, 6.13) are read on the MIA through paths into its
MIP-MN-HA-MSA, whose own scope does not see the MIR's MIP6-Auth-Mode; the
MIP-MN-HA-MSA a server returns is taken for the "valid" one. An Address of
6 octets is an IPv4 one, so RFC 5779's PMIP6-IPv4-Home-Address is
`ip-address` and 6 octets. MIP6-Home-Link-Prefix's "low 64 bits of the
prefix" (RFC 5779 section 5.3) are the last 8 of RFC 5447's 17 octets,
bits 0 to 63; RFC 5779 prints its own MIP6-Agent-Info, which no other
document re-uses, so the rule holds there alone. RFC 5777's masks match
every day or month where they are absent, as the mask with each day's or
month's bit set does, so Day-Of-Week-Mask, Day-Of-Month-Mask and
Month-Of-Year-Mask default to 127, 2147483647 and 4095 within
Time-Of-Day-Condition. A Classifier's attributes "consistent with the
value of the Protocol AVP" (section 4.1.3) are read of the options one
protocol's header carries, TCP-Option and TCP-Flags TCP's (6), ICMP-Type
ICMP's (1) or ICMPv6's (58), whose types section 4.1.8.12's registry does
not hold but a classifier may name; a Classifier with no Protocol compares
none and may hold any. Port-Start and Port-End are port numbers, 0 to
65535 as Port is, though their sections give their Integer32 no range.
The general reading stays text-only. IP-Mask-Bit-Mask-Width's bound is
128, and 32 beside an IPv4 IP-Address, an Address beginning with its
two-octet family, 1 for IPv4 (RFC 6733 section 4.3.1). IP-Address-Start
is below IP-Address-End where both are of one family and length, two
Addresses of different families comparing nothing
([Relations](#relations)), and a range with one of them absent is open at
that end. A Filter-Rule's QoS-Parameters for a shape or a mark action
holds an AVP at all; which QoS information AVPs it holds is the
profile's.

RFC 5778's Mobile IPv6 bootstrapping AVPs are those section 5.1 adds to
RFC 4072's DER and DEA bodies "to support Mobile IPv6 split scenario
bootstrapping": the DER's MIP6-Feature-Vector, MIP6-Agent-Info,
MIP-Mobile-Node-Address, Chargeable-User-Identity, Service-Selection,
QoS-Capability and QoS-Resources, and the DEA's the same but
QoS-Capability. "The other DEA messages required by the used EAP-method
do not include any" (section 5.1.2), with no MUST, says where they are
sent, as the NASREQ documents' "is only present when" does, and is read
of a DEA with DIAMETER_MULTI_ROUND_AUTH, which is no last DEA; a failure's
DEA, its EAP-Payload an EAP Failure, is neither the last DEA of a success
nor another round's, and the sentence says nothing of it, so it is not
read. Their place in the first DER alone
(section 5.1.1) is text-only, which DER is the first no message showing.
The MIA's User-Name "if it is present in the MIR" (section 5.2.2) is read
on the request, which prints `{ User-Name }`: no vector breaks it, as no
well-formed MIR lacks one. The six DEA rules share their condition, so that
a vector breaking one leaves the other five AVPs out.

The text-only rules are what the node decides, supports or learnt outside
the message (RFC 5447's MIP6-Feature-Vector "with value 0 MUST be
supported", RFC 5778's User-Name copied from the Binding Update's MN-NAI
option, the Chargeable-User-Identity an accounting request carries "if it
is available in the home agent", RFC 5779's all-zero address where the LMA
delegates the assignment, the HAAA's answer to the LMA, which no message
tells from one to the MAG, holding no MIP-Home-Agent-Host (section 4.2.2),
whether a PMIP6-DHCP-Server-Address names a DHCPv4 or a DHCPv6 server,
whose family it is held to, a Service-Selection the MAG received from the
MN, whether a VLAN-ID-Range means a single VLAN-ID), what the server
assigned (RFC 5778's home address of a prefix-only assignment), a Classifier's
attributes against its Protocol, but for one protocol's header options,
what an absent AVP means where that is no value of the AVP's own (an
address range's open end, an open-ended window, a Time's or a grouped AVP's
default, QoS-Profile-Template's), the trailing prefix bits after the prefix
length, which no kind reads from a field, a count (RFC 5447 figure 5's one
MIP6-Feature-Vector at most in a request or answer of whichever
application's command admits it, which no scope names either), and texts no
codec reads: RFC 5779's Mobile-Node-Identifier NAI, Calling-Station-Id's
link-layer identifier, which RFC 5213 lets be of another length than the
`mac-address` codec's six octets, and a Service-Selection unique in the
PMIPv6 domain.

The documents disagree with themselves where the corpus reads around them:
RFC 5777 clause 4.1.7.7's heading names IP-Mask-Bit-Mask-Width, its text
and clause 4.1.7.6's body IP-Bit-Mask-Width, as a correction reads; clause
4.2.5 names Day-Of-Month-Mask Day-Of-Month, and clause 4.2.9 names
Absolute-End-Time Time-Of-Day-End; RFC 5778 section 6.20 names
DIAMETER_ERROR_MIP6_AUTH_MODE DIAMETER_ERROR_AUTH_MODE, in a sentence on
the server's answer read as text-only, the modes the server supports being
its own, and section 8.1's table gives the DER MIP6-Agent-Info "1" and
MIP-Mobile-Node-Address "1-2", where section 5.1.1's body prints them
optional and has only the first DER carry them, and the MIA
MIP-MSA-Lifetime "1", an AVP its body holds only within MIP-MN-HA-MSA, so
no block reads those cells. RFC 5779 section 5.8 has the HAAA return the
default service's Service-Selection in its answer to the MAG, where figure
2 gives the answer "0", which no block reads either. Left unread: the
header's Application-ID, which RFC 5778 sections 5.1.1 and 5.1.2 set to 7
and no rule reads; the sentences repeating the ABNF (RFC 5777's "Exactly
one Classifier-ID AVP", "Exactly zero or one Protocol AVP"); what a
classifier or time window matches, and an AVP's absence making a comparison
"irrelevant"; that a shape's or mark's QoS-Parameters holds a QoS
information AVP at all, not only that it is present, its body naming no
member a `members` rule could; TCP-Flag-Type's "unused" bits and RFC 5778
section 6.14's replay modes "supported by this specification", with no
MUST; RFC 5778 section 8.2's accounting table, on RFC 6733's ACR and ACA,
which the document does not print; RFC 5779's User-Name in NAI form and the
LMA's Auth-Request-Type AUTHORIZE_ONLY (sections 4.1, 4.2.1), RFC 6733's
AVPs the file does not print and a request's interface the message does not
show; the LMA address information of its requests, RFC 5447's rule again
(section 4.2.2), the DIAMETER_AUTHORIZATION_REJECTED of an LMA's refused
authorization (section 4.2.1), the HAAA's, on RFC 6733's Result-Code, which
the file does not print, and the session mapping of section 6; and RFC 5447
section 6's other row, MIP6-Agent-Info's "0+", and RFC 5779 section 7's
occurrence tables, generic requests and answers of whichever application
carries the AVPs, which no scope names, RFC 5779's symbols undefined in the
document.

## RFC 5580

RFC 5580's location attributes are RADIUS's, carried in Diameter as AVPs of
the RADIUS code space (section 6), which RFC 4005's AA-Request and
AA-Answer, RFC 4072's Diameter-EAP-Request and -Answer, RFC 4005's
Re-Auth-Request and RFC 6733's Accounting-Request admit, and any other
application's command that admits them: the document prints no command, so
its blocks have no scope and hold wherever a document reading the AVP reads
it, ETSI TS 183 059-1's e4 Location-Data among them; TS 29.273 reads
Location-Information, Location-Data and Operator-Name in blocks of its own,
which set these aside in its commands ([Precedence](#precedence)). Sections
3 to 7 are read. An RFC has one edition, so no block names `; Versions:`.

| | |
|---|---|
| sections read | 3.3, 3.4, 4.1 to 4.7, 5, 7.2.1, 7.2.2 |
| blocks | 21, on an AVP wherever read |
| readings | 44: 8 rules, 36 `text-only` |

| Rules | |
|---|---|
| `encoding element` | 7: each attribute's layout, RFC 5580 4.1 to 4.7 ([above](#elements)), the AVP carrying the attribute's value field, so that a Length of n is n - 2 octets: Operator-Name's at most 253 bytes, Location-Information's attribute at most 253 octets, Basic-Location-Policy-Rules' reserved flag bits zero, Extended-Location-Policy-Rules' two octets at least, Location-Capable's and Requested-Location-Info's four octets |
| `length` | 1: Operator-Name, RADIUS Text, UTF-8 of two characters at least, the Namespace ID's and a name's (section 4.1) |
| `text-only` | 36 |
| `partial` | 2 |

Each attribute's value is laid out as the section draws it, an entry of the
element registry: a Namespace ID and a name, an index with its profile
code, entity, times and method, an index and a location, flags with a
retention time and a note-well URI, a ruleset URI, and two 32-bit integers
of capability bits, the bits the sections name and the IANA registries
(sections 8.3, 8.6) may add to. Operator-Name's text is RADIUS's Text,
UTF-8 (RFC 2865 section 5), so that octets no UTF-8 text holds break its
`length 2..* characters`, as they would any character length. Which
messages carry an attribute is a RADIUS message's, which section 6 maps to
other documents' commands (an Access-Request to an AA-Request or
Diameter-EAP-Request, an Access-Challenge to their answer with
DIAMETER_MULTI_ROUND_AUTH, a CoA-Request to a Re-Auth-Request), so Figure
7's table, "The attributes defined in this document are not used in any
messages other than the ones listed in Figure 7", its "0" cells and its
"0-1" cells, one instance at most, the Operator-Name an Access-Request and
Accounting-Request "SHOULD" carry, the Location-Capable an access server
sends with an Access-Request, and the Requested-Location-Info,
Basic-Location-Policy-Rules and Extended-Location-Policy-Rules an
Access-Accept carries, are `text-only`: a scope naming another document's
command would need a language change. The rest of the text-only rules are
what a client or server does with an earlier message's attributes (the
policy rules echoed in a later Access-Request, in the one a CoA-Request
with "Authorize Only" or an Access-Accept's FUTURE_REQUESTS calls for, and
in an Accounting-Request where the Access-Accept indicated it, sections
3.3, 3.4 and 7.2.1; the rules a server has available and attaches when the
client is to provide location, section 7.2.2; the location sent only after
a Requested-Location-Info, but under an out-of-band agreement no message
shows, sections 3.1 and 7.2.1; the entity a USERS_LOCATION or NAS_LOCATION
asks for, and the separate attributes both bits of a pair ask for, which
one message's bits allow, so that no `bits` rule reads it;
FUTURE_REQUESTS' later Access-Requests; the Note Well expanded once the
object leaves RADIUS), the defaults a client applies to
Basic-Location-Policy-Rules, a whole value and no AVP's absence, a
Location-Information's Index naming the Location-Data it describes,
another AVP, and texts no codec reads: the Method's IANA token, the E212
namespace's digits, the Ruleset Reference's HTTPS URI, a NUL ending the
Operator-Name, which is UTF-8 too, and the civic and geospatial profiles'
layouts, RFC 4776's and RFC 3825's, which a Location-Data holds by the Code
of the Location-Information of the same Index, another AVP. The E212
digits, the Method token and the URI would each need a shape of the
registry reading a text's form, by a field's value for the namespace.

The document disagrees with itself: section 4.5 has the
Extended-Location-Policy-Rules String "at least two octets in length" where
its Length, ">= 3", leaves it one, and the element reads the String's two,
a URI's scheme and colon being two characters at least; and section 4.7 has
an Access-Accept "include a Required-Info Attribute", which no section
defines, for the Requested-Location-Info section 3.4 has it carry in the
same case. Left unread: section 4's opaque handling by a RADIUS server;
section 7's security and privacy guidelines, a node's (the policy rules a
client passes on with location, what a proxy follows), but for section
7.2.1's echo of the policy rules and section 7.2.2's rules attached, read
`text-only`; and section 8's registries, which section 4's entries name and
do not close.

## RFC 4004

RFC 4004 is read for what it says of the Mobile IPv4 AVPs and its own
commands: sections 3 to 9 and section 11's occurrence tables. It prints
AA-Mobile-Node-Request and -Answer (AMR, AMA) and Home-Agent-MIP-Request and
-Answer (HAR, HAA) under Diameter Mobile IPv4 (2), which no other document's
print shares, so a block on a command binds that print; a block with no
scope, or within one of its grouped AVPs, holds wherever a document reading
the AVP reads it, and so says only what holds there too: RFC 5447's
MIP6-Agent-Info, which TS 29.272, TS 29.273 and RFC 5779 re-use, holds
MIP-Home-Agent-Address, and RFC 5778's bootstrapping MIP-Mobile-Node-Address,
each read by those documents as either address family, as here. An RFC has
one edition, so no block names `; Versions:`.

| | |
|---|---|
| sections read | 3 to 9, 11.1, 11.2 |
| table 11.1's "0" cells, each an AVP the command's body admits only through `* [ AVP ]` | 67: 17 in the AMR, 13 in the AMA, 16 in the HAR, 21 in the HAA |
| blocks | 122: 106 within a command, 2 within a grouped AVP, 14 on an AVP wherever read |
| readings | 131: 103 rules, 28 `text-only` |

| Rules | |
|---|---|
| `encoding`, a codec | 5: `ip-address`, MIP-Mobile-Node-Address wherever read and MIP-Home-Agent-Address in the four commands |
| `encoding element` | 2: MIP-Reg-Request and MIP-Reg-Reply, RFC 3344's Registration Request and Reply ([above](#elements)) |
| `length` | 3: the FA-HA session key's 128 bits, MIP-Session-Key within MIP-FA-to-HA-MSA and MIP-HA-to-FA-MSA, and MIP-Nonce's (section 8.2) |
| `range` | 7: Auth-Application-Id 2 in the AMR, AMA, HAR and HAA (section 4); MIP-FA-to-MN-SPI, MIP-FA-to-HA-SPI and MIP-HA-to-FA-SPI from 256, 0 to 255 the reserved namespace (sections 9.10, 9.11, 9.14) |
| `present-if`, `absent-if`, `requires` | 11, 2, 2: a successful HAA's MIP-Reg-Reply (section 3.1); the AMR's MIP-Candidate-Home-Agent-Host and MIP-Originating-Foreign-AAA beside Foreign-Home-Agent-Available (section 3.2) and its Acct-Multi-Session-Id beside Co-Located-Mobile-Node (section 3.3); a successful AMA's MIP-Home-Agent-Address and MIP-Mobile-Node-Address, its MIP-Reg-Reply if and only if the AMR's Co-Located-Mobile-Node bit is clear, and its MIP-MN-to-HA-MSA and MIP-HA-to-MN-MSA after the AMR's MN-HA-Key-Request beside that bit (section 5.2); the AMR's MIP-Feature-Vector holding MN-HA-Key-Request beside Mobile-Node-Home-Address-Requested or Home-Agent-Requested, but a co-located node's (section 7.5); the AMR's MIP-HA-to-FA-SPI with its FA-HA-Key-Request, and a successful HAA's MIP-FA-to-HA-SPI after an HAR's MIP-HA-to-FA-MSA (section 8.5); the AMA's and HAA's User-Name after the request's (sections 5.2, 5.4) |
| `occurs` | 3: table 11.1's "0-1" cells of an AVP the body admits only through `* [ AVP ]`, the HAR's MIP-Candidate-Home-Agent-Host and MIP-Home-Agent-Host and the HAA's MIP-HA-to-FA-SPI |
| `absent` | 67: table 11.1's "0" cells |
| `at-least` | 2: MIP-MSA-Lifetime in the AMA and HAR, the command's Authorization-Lifetime at least, where neither is 0 nor the lifetime 4294967295 (section 8.1) |
| reading the request | 6 readings, in the AMA and HAA |
| `text-only` | 28 |
| `partial` | 19 |

MIP-Feature-Vector's flags, which section 7.5 lists by value, "1
Mobile-Node-Home-Address-Requested" to "256 Co-Located-Mobile-Node", are
its bits table, read under the extractor's `mask-first-flag-values` quirk
([extractor.md](extractor.md)), the value 1 bit 0 to 256 bit 8, and the
rules name them. The Co-Located-Mobile-Node bit an AMA's MIP-Reg-Reply
turns on "was not set in the MIP-Feature-Vector AVP", the AMR's, which the
home agent sets for a co-located node, and the home agent's AMR for one
carries the Acct-Multi-Session-Id (section 3.3). Only the AAAF sets
Foreign-Home-Agent-Available (section 7.5), so an AMR with the flag is one
it offers a home agent in, whose MIP-Candidate-Home-Agent-Host and
MIP-Originating-Foreign-AAA it includes (section 3.2). The keys and SPIs an
answer carries follow a success (section 8), so an error's answer is not
held to them: the HA conveys the FA's SPI in the HAA (section 8.5) after an
HAR distributing the FA-HA key to it in MIP-HA-to-FA-MSA. The FA's
"SHOULD include MIP-Feature-Vector" in the AMR (section 7.5) is
`text-only`, an AMR without one being legitimate. Section 4's
"Application-Id" is read as the Auth-Application-Id each body requires, as
RFC 4005's section 1.3 is. The addresses are read as either family: that
Mobile IPv4's are IPv4 is RFC 3344's, which the AVPs' clauses do not say.
The FA-HA key's 128 bits and the nonces' are read, the nonces' a
lower-case "must" of [MIPKEYS] in section 8.2 that section 13 calls
"strongly recommended"; no vector breaks MIP-Nonce's, the two MSAs holding
it requiring MIP-MN-to-FA-SPI and MIP-MN-to-HA-SPI, which no clause gives a
code. The AMA's and HAA's Redirect-Host-Usage and Redirect-Max-Cache-Time
"0-1" are a redirect's, an answer with the E bit set, which takes RFC
6733's `<answer-message>` and no block on the command, so no block reads
them.

The text-only rules are what the Registration Request inside MIP-Reg-Request
holds (a home address or home agent field zero or all ones, which keeps the
AMR's MIP-Mobile-Node-Address or MIP-Home-Agent-Address out or sets it to
all ones, or sets Home-Agent-Requested and
Home-Address-Allocatable-Only-in-Home-Realm, the mobile node's NAIs, its
RADIUS-style MN-AAA computation and MIP-FA-Challenge, the flags the FA sets
by them, the Authorization-Lifetime its Lifetime field gives), which node
set a flag, the FA or the AAAF forwarding its AMR (the
Foreign-Home-Agent-Available and Home-Agent-In-Foreign-Network flags, which
only the AAAF may set and the FA not both), an earlier exchange (the HAR's
Session-Id unlike the AMR's, the same Acct-Multi-Session-Id in every HAA of
a session and the first when the HA is allocated, the AMR's
MIP-Originating-Foreign-AAA and MIP-Home-Agent-Host copied into the HAR,
the AMA's FA MSAs where the HAR held them, the keys the HAR carries after
the AMR asked for them), the HA's allocation of a home address and where
it stands, an HAA of an HA in the visited realm holding both addresses
(section 3.2), which no HAA tells from a home realm HA's, MIP-MSA-Lifetime
at least the Authorization-Lifetime wherever read, RFC 5778's Mobile IPv6
MIP-MN-HA-MSA among them, which section 8.1 does not bind, and so read on
the AMA and HAR, the commands printing it, a key's
lifetime, an AMR's MIP-Feature-Vector the FA "SHOULD" include, a Mobile
IPv4 session's RAR, which one message does not tell from another
session's, and the base protocol's commands: section 4's Application-Id 2
in RFC 6733's ACR and ACA and 0 in its STR, STA, ASR and ASA, section
4.1.2's Acct-Multi-Session-Id in the accounting messages and section
11.2's table, its three rows of the document's AVPs, which read RFC 6733's
Accounting-Request, which the document does not print. Section 10's
accounting AVPs, which the document's tables do not hold, no block reads.
The MIP-MN-AAA-Auth members' lengths and offset into MIP-Reg-Request
(sections 7.6.2 to 7.6.4) would need a rule reading arithmetic against
another AVP's payload, and the authorization-enabling extension the
Registration Request and the home agent's Reply carry (RFC 3344 sections
3.3, 3.4) a shape of the element registry walking a list of typed
extensions.

The document disagrees with itself where the corpus reads around it: table
11.1 gives the AMR's MIP-HA-to-FA-SPI and the AMA's MIP-MN-to-FA-MSA "0",
where their bodies print them and section 8.5 has the FA include the SPI in
the AMR, and the AMR's MIP-MN-to-HA-MSA "0", which section 9.6 has conveyed
"in an AMR for collocated Mobile IPv4", where section 5.2 and the AMA's body
carry it in the AMA, so no block reads the three cells; the table lists
MIP-MN-to-FA-SPI, MIP-HA-to-MN-SPI and MIP-MN-to-HA-SPI, the MSAs' members
no clause defines, which no block reads either, an AVP with no code being
none a message can hold; section 5.2 has the AMA hold MIP-FA-to-HA-MSA and
MIP-FA-to-MN-MSA "if they ... were present in the HAR", which its body and
table give neither, the HA's MIP-HA-to-FA-MSA and the MN's
MIP-MN-to-FA-MSA standing there instead; section 7.6 calls MIP-MN-AAA-Auth
"MN-AAA-Auth", section 9.6 has the mobile node create "the MN-FA
authentication extension" with the MN-HA key, section 10.3 calls
Acct-Session-Time "Acct-Time", and section 10.6 counts Event-Timestamp's
seconds "since January 1, 1970", where a Diameter Time counts them from
1900. Left unread: RAR and RAA, which "MUST NOT be sent for Diameter Mobile
IPv4 sessions" (section 4), read `text-only`; sections 4.1 and 4.1.3's
session state and termination, section 3.2's and 8.3's
DIAMETER_ERROR_END_TO_END_MIP_KEY_ENCRYPTION and section 6's result codes,
what a node answers, which a block on the AMA's Result-Code would read in
place of RFC 6733's rules on every answer; section 8's key derivation and
section 8.5's choice of security association; and sections 12 and 13, the
IANA assignments and security considerations.

## RFC 4005, RFC 7155 and RFC 4072

RFC 4005 and RFC 7155, which obsoletes it, are read alike for what they
say of the NASREQ AVPs and their own commands: RFC 4005's sections 1 to 9
and section 10's occurrence tables, RFC 7155's sections 1 to 4 and
section 5's; where RFC 7155 repeats RFC 4005, its file quotes its own
text. RFC 4072 is read for its DER and DEA, sections 2 to 4 and section
5.1's table. A block with no scope, or within a grouped AVP, holds
wherever a document reading the AVP reads it, and a block on a command
binds the document's own print of it ([Precedence](#precedence)): RFC
4005's and RFC 7155's AA-Request, AA-Answer, Accounting-Request and
Accounting-Answer under NASREQ (1), which TS 29.061's prints of them do not
share, RFC 4072's DER and DEA under Diameter EAP (5), which neither RFC
5778's prints under MIP6I nor TS 29.273's share. An RFC has one edition,
so no block names `; Versions:`.

| | RFC 4005 | RFC 7155 | RFC 4072 |
|---|---|---|---|
| sections read | 1 to 9, 10.1, 10.2 | 1 to 4, 5.1, 5.2 | 2 to 4, 5.1 |
| table 10.1's or 5.1's "0" cells, each an AVP the command's body admits only through `* [ AVP ]` | 50: 34 in AA-Request, 16 in AA-Answer | 51: 34 and 17, the AA-Answer's Route-Record among them | 43: 31 in Diameter-EAP-Request, 12 in Diameter-EAP-Answer |
| section 10.2's or 5.2's "0" cells both accounting tables give, each an AVP the command's body admits only through `* [ AVP ]` | 21: 4 in Accounting-Request, 17 in Accounting-Answer | 22: 4 and 18, the Accounting-Answer's Route-Record among them | |
| blocks | 112: 93 within a command, 3 within a grouped AVP, 16 on an AVP wherever read | 114: 94 within a command, 3 within a grouped AVP, 17 on an AVP wherever read | 55: 53 within a command, 2 on an AVP wherever read |
| readings | 113 | 115 | 55 |

| Rules | |
|---|---|
| `length` | 15: Originating-Line-Info 2 octets, User-Password at most 128, CHAP-Ident 1, CHAP-Response 16, ARAP-Challenge-Response 8, Framed-IP-Address and Framed-IP-Netmask 4, in each NASREQ document; the DER's EAP-Key-Name empty (RFC 4072 section 4.1.4) |
| `range` | 14: Auth-Application-Id 1 in RFC 4005's AA-Request and AA-Answer (section 1.3) and in RFC 7155's AA-Request, Re-Auth-Request, Session-Termination-Request and Abort-Session-Request (section 1.5); Framed-MTU 64 to 65535, Framed-AppleTalk-Link and -Network and Login-TCP-Port at most 65535, in each |
| `requires`, `present-if`, `absent-if`, `excludes` | 25, 9, 2, 3: the AA-Request's CHAP-Auth with a CHAP-Challenge and its ARAP-Password without a User-Password or CHAP-Auth, the AA-Answer's Login-LAT-Service, -Node, -Group and -Port with Login-Service LAT, CHAP-Auth's CHAP-Response for CHAP with MD5, ARAP-Password and the AA-Answer's ARAP-Challenge-Response with an ARAP Framed-Protocol (RFC 4005 sections 5.9, 5.10, RFC 7155 4.3.9, 4.3.10), the Accounting-Request's octet and packet counters and Acct-Session-Time in an INTERIM_RECORD or STOP_RECORD (RFC 4005 8.1 to 8.5, RFC 7155 4.6.1 to 4.6.5), the AA-Answer's Framed-IP-Netmask, in a success, after the request's 0xFFFFFFFF (RFC 4005 6.11.2, RFC 7155 4.4.10.5.2), in each NASREQ document; RFC 4005's Accounting-Request and -Answer holding an Acct-Application-Id or a Vendor-Specific-Application-Id (sections 3.9, 3.10), the answer's each where the request held it and not otherwise; the DEA's EAP-Reissued-Payload with DIAMETER_MULTI_ROUND_AUTH and no EAP-Payload, its Reply-Message never beside an EAP-Payload, and its EAP-Key-Name only where the DER held its empty one (RFC 4072 sections 2.4, 2.8.3, 4.1.4) |
| `exclude`, `values` | 3, 1: the DER's EAP-Payload no EAP Request, Code 1 its first octet, the DEA's Result-Code not DIAMETER_MULTI_ROUND_AUTH beside an EAP Success or Failure, Code 3 or 4, nor of the 1xxx or 2xxx classes after the DER's EAP Request, which the server answers with a failure, and its EAP-Reissued-Payload an EAP Request (RFC 4072 sections 2.8.4, 2.8.2, 2.4), each read of a payload that is an EAP packet alone, one that is not breaking its encoding and leaving them unchecked |
| `members`, `equals` | 1, 3: RFC 4005's Accounting-Request's Vendor-Specific-Application-Id holding an Acct-Application-Id (section 3.9), its Accounting-Answer's Session-Id and Acct-Application-Id the request's (3.10), and RFC 7155's Accounting-Answer's Session-Id (3.10) |
| `absent` | 187: the tables' "0" cells |
| reading the request | 11 rules, in the NASREQ documents' AA-Answer and Accounting-Answer, RFC 4005's 7, and RFC 4072's DEA, 2 |
| `text-only` | 23: RFC 4005's 9, RFC 7155's 11, RFC 4072's 3 |
| `encoding element` | 2: RFC 4072's EAP-Payload and EAP-Reissued-Payload, RFC 3748's EAP packet ([above](#elements)) |
| `partial` | 38: RFC 4005's 19, RFC 7155's 15, RFC 4072's 4 |

The text-only rules are an earlier message (the State an AA-Request or DER
returns from the answer before, RFC 4005 section 9.3.4's State returned
unmodified, the previous EAP Request a DEA's EAP-Reissued-Payload holds,
and an EAP-Payload no longer than the Framed-MTU an earlier DER of the EAP
conversation gave, less the link's overhead by its NAS-Port-Type, RFC
4072 section 2.6), the server's choice (a Tunneling's Tunnel-Client-Auth-Id and
Tunnel-Server-Auth-Id "if an authentication name other than the default
is desired", a fatal error's EAP Failure), the AA-Answer's Framed-IP-Netmask
after the request's 0xFFFFFFFF where the answer is no success, which
configures no netmask (read as `present-if request/Framed-IP-Netmask = hex
"ffffffff" and Result-Code = DIAMETER_SUCCESS`, `partial`), and texts
no codec reads: the QoSFilterRule, Framed-Route's and Framed-IPv6-Route's
prefixes, RFC 7155's QoSFilterRule options a tag or meter action takes
(section 4.4.9), and the Tunnel-Client-Endpoint and Tunnel-Server-Endpoint,
an FQDN or an address's text of the family the Tunneling's
Tunnel-Medium-Type names, or a local tag, a codec following the sibling's
value but none reading an FQDN or an address's text (RFC 4005 sections
7.4, 7.5, RFC 7155 4.5.4, 4.5.5);
and RFC 7155's Acct-Application-Id one (1) in the Accounting-Request and
-Answer, which section 1.6 has follow the coupled accounting model it
recommends, the split model taking the base accounting application's
(RFC 6733 section 9.3). Both documents' accounting tables are
read where both give an AVP "0" in a command, whatever access the
Service-Type specifies, and not where they differ; and the
Vendor-Specific-Application-Id an Accounting-Answer holds "as it was in the
request" is held to the request's presence, its members not compared: its
Acct-Application-Id is the header's in both (RFC 6733 section 3), and that
its Vendor-Id repeats the request's the sentence, saying which of the two
AVPs is present, does not plainly say. RFC 4005's lower-case
"must" of an Accounting-Request's Vendor-Specific-Application-Id (section
3.9), and both documents' "is only present when" (RFC 4005 5.9, 5.10, RFC
7155 4.3.9, 4.3.10) and "can only be present in" (RFC 4005 8.1 to 8.5,
RFC 7155 4.6.1 to 4.6.5), with no MUST, say when the AVP is sent at all
and are read.
RFC 4072's non-fatal error answer is the DEA with
DIAMETER_MULTI_ROUND_AUTH and no EAP-Payload, as the section's next
paragraph reads it, every other round's answer carrying its EAP Request.

The documents disagree with themselves where the corpus reads around
them: RFC 4005 sections 6.17.2 to 6.17.4 and RFC 7155 sections 4.4.11.5.2
to 4.4.11.5.4 name Login-Service Login-Service-Type, read as Login-Service;
the tables of RFC 4005 and RFC 4072 spell Framed-AppleTalk-Link, -Network
and -Zone Framed-Appletalk-, as RFC 7155 spells them throughout; RFC 4072
section 4.1.4 names the DEA Diameter-EAP-Response, read as
Diameter-EAP-Answer, its "SHOULD include this AVP ... only if" read as a
rule; the
NASREQ documents' accounting tables spell Connect-Info Connection-Info, as
their Accounting-Request bodies do; the AppleTalk AVPs "MUST only be
present in an authorization response" (RFC 4005 sections 6.13.1 to 6.13.3,
RFC 7155 4.4.10.7.1 to 4.4.10.7.3), which the AA-Request's "0" cells read,
where both documents' Accounting-Request bodies print them; and the
accounting tables give Accounting-Input-Octets and the other counters "1"
in every ACR, where RFC 4005 sections 8.1 to 8.5 and RFC 7155 4.6.1 to
4.6.5 have them only in an interim or stop record, which is read, and no
block reads the tables' "1" cells. Left unread: the accounting tables of
RFC 4072 section 5.2, whose cells turn on the Service-Type's access and
which read RFC 6733's ACR and ACA, which it does not print; the sentences
repeating the
ABNF (the answers' Result-Code, RFC 7155's Acct-Application-Id, the DER's
one EAP-Payload); the CER and CEA the documents
advertise in, RFC 6733's; the session's rules (one Session-Id, a STOP
record, a re-authorization) and what a node does on receipt (a
translation agent's RADIUS side, RFC 4005 section 9, its prohibited RADIUS
attributes, which have no AVP of their name); and the authorization AVPs
a successful answer carries "relevant to the service", the server's.

## TS 29.209

TS 29.209 V6.8.0, Release 6's Gq and the document's last version, the one
copy the corpus holds, is read completely: clause 5's procedures of the PDF
and the AF for what they state of one message, clause 6.1's use of the base
protocol, clause 6.3's commands and 6.4's result codes, every AVP clause of
clause 6.5, and Annex A's SIP forking. Each command prints once under Gq's
16777222, which `Model.precedence` puts first of the three documents
printing Gq's commands, before ETSI TS 183 017 and ES 283 026, so a Gq
message, and a Gq' message fitting this document's print alike, is held to
this document's print on a tie. Its AVPs are re-used by TS 29.210's Gx and
TS 29.211's Rx, both Release 6's, and by ETSI TS 183 017, ES 283 026, ES
283 034 and ES 283 035, which name it their origin: a block with no scope
holds wherever one of them reads the AVP, but where it reads the AVP
itself (ETSI TS 183 017's Flow-Description, Flow-Usage and
SIP-Forking-Indication), and a block within one of its grouped AVPs would
reach their prints of it ([Precedence](#precedence)), so a sentence about
Gq's messages alone is read on Gq's commands, or left `text-only` where no
command holds the AVP.

| | |
|---|---|
| AVP clauses (clause 6.5, not its table and Void clause 6.5.15) | 23 |
| with something to declare | 8, in 12 blocks |
| with nothing to declare | 15 |
| procedure clauses (5.1.1, 5.1.3, 5.1.4, 5.1.5, 5.1.7, 5.2.1, 5.2.2, 5.3.1) | 9 blocks |
| clause 6.1's application, 6.3.3's RAR | 5, 1 blocks |
| Annex A.1.1's and A.1.2's forking | 2 blocks |
| blocks | 29: 14 within a command, 15 on an AVP wherever read |
| readings | 35 |

| Rules | |
|---|---|
| `encoding`, a codec | 2: `ip-filter from any to any` (Flow-Description), `ip-address` (Access-Network-Charging-Address) |
| `range` | 5: Auth-Application-Id 16777222 in the AAR, AAA, RAR, STR and ASR, the commands printing it |
| `exclude` | 2: Specific-Action's INDICATION_OF_ESTABLISHMENT_OF_BEARER, "not used by the Gq Protocol", in the AAR and RAR |
| `present-if` | 2: the RAR's Access-Network-Charging-Identifier with CHARGING_CORRELATION_EXCHANGE, and a success's RAA's Media-Component-Description answering SERVICE_INFORMATION_REQUEST |
| `requires` | 1: the RAR's Access-Network-Charging-Identifier beside CHARGING_CORRELATION_EXCHANGE |
| `occurs` | 3: one Specific-Action at most in a RAR holding two of its loss, recovery and release of a bearer, which two make, so never; one Flow-Grouping at most in the AAR and RAA where one holds no Flows |
| `default` | 2: Flow-Usage NO_INFORMATION, SIP-Forking-Indication SINGLE_DIALOGUE |
| reading the request | 1: the RAA's Media-Component-Description |
| `text-only` | 19 |
| `partial` | 1 |

Clause 6.1's "the Gq application identifier shall be included in the
Auth-Application-Id AVP" is read in each command printing it, the AAA among
them, as ETSI TS 183 017 clause 7 reads it in its five, its AAA's
`{ Auth-Application-Id }` among them ([below](#etsi-ts-183-017)). Clause
5.1.7 sends a RAR for a bearer's release only where not all IP flows of
the AF session are affected, an ASR where all are, so a Gq RAR's
INDICATION_OF_RELEASE_OF_BEARER carries the affected Flows and the
Abort-Cause; it is `text-only` all the same, Gq's application id being
the Gq' interface's too, whose RAR, held to this document's print where it
fits it,
reports with the same value a transport layer error, its Abort-Cause
optional and no Flows (ETSI TS 183 017 clauses 5.2.4 and 7.3.23, ES 283
026 clause 6.4.13), and no rule's reach being this document's messages
alone. Clause 5.1.5's loss and recovery carry them only "if not all IP
flows within an AF session are affected", which the RAR does not show, so
they are `text-only`, where TS 29.214's Rx has the flows present with each
(clause 5.3.13). Clause 6.5.14's CHARGING_CORRELATION_EXCHANGE carries
Access-Network-Charging-Identifier, as TS 29.214 reads it, and a RAR
reporting the identifier carries the value, values Gq' does not use; and
INDICATION_OF_ESTABLISHMENT_OF_BEARER is "not used by the Gq Protocol",
read as TS 29.229's "not used in the Cx protocol" is, an `exclude` in the
two Gq commands carrying the AVP, so that TS 29.211's Rx, which re-uses
it, keeps it. Clause 5.2.2 has the AF answer a RAR requesting the service
information with Media-Component-Description, read of a success's RAA,
RFC 3588's DIAMETER_SUCCESS or DIAMETER_LIMITED_SUCCESS. Clause 6.3.3's
three values are not combined, as ETSI TS 183 017 clause 7.1.3 has five,
a condition for each pair, read as one Specific-Action at most where a
pair stands, which two instances make, so never: an `occurs` reads every
instance of its scope, where a predicate on the AVP is checked on each
instance alone, its conditions on the AVP's own name reading that one, so
that an `excludes` or `absent-if` naming two of its values holds them to
one instance and is never broken, and `occurs 0` is an `absent-if`.
Clause 6.5.9's Flow-Grouping without Flows beside another is read where
one holds no Flows, `occurs 0..1 if Flow-Grouping[not Flows]`, in the AAR
and RAA, the other empty or holding Flows alike.
Access-Network-Charging-Address is an IP address. Flow-Description is
`ip-filter from any to any`, the
restrictions of the IPFilterRule type the clause sets for Rx and Gq alike,
as ETSI TS 183 017 clause 7.3.17 reads them, and so holds in TS 29.211's
Rx and TS 29.210's Gx, which re-use the AVP; Gq's own "lists or ranges
shall not be used for source and destination ports", where ETSI TS 183 017
allows them and TS 29.214 refuses a source port's, and its "destination
port(s) shall be supplied", stand in Media-Sub-Component, which ETSI TS
183 017 and ES 283 026 print again naming this document the origin, so a
block within it for Gq's application would hold in their Gq' messages too:
they are `text-only`, and an end whose port must be there is no form the
codec has.

The text-only rules are conditions on the node, the session or an earlier
message (an initial AA-Request's Authorization-Token, the identifiers
available and not yet supplied, the SDI's being available at the AF, a
loss's or recovery's flows), the interface, which Gq's application id
shared with Gq' does not tell (a release's Flows and Abort-Cause), the
P-CSCF's SDP and SIP (an uplink filter's source port wildcarded, the
SEVERAL_DIALOGUES of a provisional response and of an early dialogue's
later offer-answer exchange, the AA-Request of the first final one without
SIP-Forking-Indication and with the full service information), the
server's answer to a request breaking a filter restriction, an answer
against its request no rule on Flow-Description reads, and what no kind
says: a later Flow-Grouping restricting no earlier flow, one IP flow in one
Media-Component-Description, a filter describing a single IP flow, which
the filters tell and the Flow-Number, a component's own, does not, and the
Authorization Token RFC 3520 does not name, its AUTH_SESSION policy
element (section 3.2) carrying the session's identifiers, which of whose
octets the AVP carries neither document says.

The document names its AVPs otherwise than its tables do: clause 6.5.1
opens "The Session-Abort-Cause AVP (AVP code 500)" for Abort-Cause, 6.5.17
"The Max -Bandwidth-UL AVP" for Max-Requested-Bandwidth-UL, 6.5.24 "The
SIP_Forking AVP" for SIP-Forking-Indication, 6.5.12 "Flow_Usage" and 6.4
"Flow_Description"; table 6.5.1 and clause 6.5.20 print "Media-Sub-Component
AVP" and clause 6.5.11's format an AVP code `x`, which
`edits/sources/TS29.209.toml` patches; clause 6.1.1 cites RFC 3588 as [4],
TS 29.207, where clause 6.1 and the references give [6]. Clause 6.3.6's STA
prints `[ AVP ]` where every other command prints `*[ AVP ]`. Left unread:
clause 6.1.1's Capabilities-Exchange advertising, RFC 3588's commands',
which this file does not print; the "may" and "should" sentences (the
PDF's Access-Network-Charging-Address, the charging identifiers "should not
be sent over an inter-operator interface", clause 5.3.2's early media);
clause 6.4's result codes, which the PDF answers with, and their vendor,
which the clause does not state; clause 6.5's descriptions of what an AVP
means or what the PDF does with it (Flow-Status' values, an absent
Media-Component-Description's or Media-Sub-Component's previous
information remaining valid, REMOVED); Media-Sub-Component's `0*2[
Flow-Description ] ; UL and/or DL`, a comment of the ABNF; and Annex
A.1.1's PDF, which authorizes the highest QoS any forked response asks.

## ETSI TS 183 017

ETSI TS 183 017 V3.2.1 is read for Gq': the procedures of clause 5 for what
they state of one message, clause 6's use of the base protocol and clause
7's commands, result codes and every AVP clause of 7.3, and Annex A's SIP
forking and Annex B's SDP mapping for what they say of a message. The
document is a hand transcription, so its quotes are held to the text of the
PDF it was copied from ([above](#the-interpretations-file)), and every block
is `quoted_from_pdf`. Each command prints once, under Gq's 16777222. Most of
its AVPs are TS 29.209's, which clause 7.3 prints again with bodies and
values of its own ([above](#ts-29209)), and Codec-Data TS 29.214's. TS
29.214 and ES 283 026 re-use its Reservation-Priority, whose blocks here are
the AAR's and the Media-Component-Description's this document prints, which
neither shares;
the blocks with no scope hold where a document reading the AVP from this
one reads it, TS 183 020, built on it, among them.

| | |
|---|---|
| AVP clauses (clause 7.3, not its General clause) | 39 |
| with something to declare | 8, in 11 blocks |
| with nothing to declare | 31 |
| procedure clauses (5.1.1, 5.1.2, 5.2.1) | 8 blocks |
| clause 6.3's sessions, 6.5's routing, 7's application, 7.1.3's RAR | 1, 2, 5, 1 blocks |
| Annex A.1.2's forking, Annex B.1's SDP mapping | 1, 2 blocks |
| blocks | 31: 18 within a command, 5 within a grouped AVP, 8 on an AVP wherever read |
| readings | 33 |

| Rules | |
|---|---|
| `encoding`, a codec | 1: `ip-filter from any to any` (Flow-Description) |
| `range` | 5: Auth-Application-Id 16777222 in the AAR, AAA, RAR, STR and ASR, the commands printing it |
| `present` | 2: the AF's AAR and STR's Destination-Host, which their bodies print optional |
| `occurs` | 4: one Specific-Action at most in a RAR holding two of its five values, which two make, so never; a Media-Component-Description's Codec-Data, two at most (clause 7.3.26); one Flow-Grouping at most in the AAR and RAA where one holds no Flows (7.3.18) |
| `default` | 4: Reservation-Priority DEFAULT in the AAR and in a Media-Component-Description, Flow-Usage NO_INFORMATION, SIP-Forking-Indication SINGLE_DIALOGUE |
| `text-only` | 17 |
| `partial` | none |

Clause 6.5's "Both the Destination-Realm and Destination-Host AVPs shall be
present in the request" is read on the AF's requests, the AAR and STR, as the
Destination-Host present, which their bodies print optional beside the
Destination-Realm they require; the SPDF's RAR and ASR require both already.
Clause 7's "the Gq application identifier shall be included in the
Auth-Application-Id AVP", 16777222, is read in each command printing
Auth-Application-Id, the answers but the AAA leaving it out. A RAR holds no two
of clause 7.1.3's values, a condition for each pair, which any two of its
Specific-Action AVPs meet, read as one Specific-Action at most where a pair
stands, as TS 29.209's file reads its clause 6.3.3 ([above](#ts-29209)):
an `excludes` on the AVP, which this file held, binds both of a pair's
conditions to the one instance it is checked on, and was never broken; the
clause prints INDICATION_OF_RELEASE_OF_BEARER twice, and the five it names
are every value the AVP has. Flow-Description is
`ip-filter from any to any`: "permit", no options, no "!" and no "assigned" at
either end, the ports any list or range, as clause 7.3.17's "Source and
destination port (list or ranges)" allows. A RAR's RAA holds the RAR's
Session-Id, as RFC 6733 section 6.2 holds in every answer. Clause 7.3.18's
Flow-Grouping without Flows "not supplied together with other Flow-Grouping
AVP(s)" is read on the AAR and RAA, the commands printing it, as TS
29.209's clause 6.5.9 is: `occurs 0..1 if Flow-Grouping[not Flows]`.

The text-only rules are conditions on the procedure or an earlier message
(a hard-state reservation's Authorization-Lifetime, the initial AAR's
correlation identifier, the two-phase method's initial and first modifying
AAR's Flow-Status DISABLED, a Reservation-Priority not modified, an RAA
that modifies nothing, though its format prints Media-Component-
Description, a Binding-Output-List from the Ia interface, a RAR's
Session-Id new to every established session, an SDP offer's answer in a
later message), the P-CSCF's SIP and SDP (the first final response's AAR
without SIP-Forking-Indication, an SDP flow's source ports not supplied and
its Flow-Usage RTCP), and what no rule reads: the Binding-Input-List's and
Binding-Output-List's pairs for each Media-Component-Description and their
order, `count` counting AVPs and not pairs by their component, two
Codec-Data AVPs an offer and an answer, two instances' contents paired,
and one IP flow in one Media-Component-Description,
which the flows' filters tell and the Flow-Number, a component's own, does
not. The PDF prints words split by a space ("va lues",
"AF-Charging-Id entifier"), as a quote must print them, and none is quoted
here. Left unread: the "may" and "is used" sentences (the Gq
Auth-Application-Id "is used together with the command code", Specific-
Action's other values "not relevant ... and are not used"); clause 5.1.2's
AVPs that "shall have the same value" as the initial AAR's, six AVPs of an
earlier message; the
SPDF's result codes (clauses 5.2.1, 7.2), which are what a node answers
with, and the vendor of each code, which clause 7.2 states and an
Experimental-Result-Code's number alone does not tell, another vendor's
code of the number being no breach; Codec-Data's coding, TS 29.214's AVP,
as that document reads it; and the capabilities exchange and transport of
clauses 6.4 and 6.6, RFC 3588's commands.

## ETSI ES 283 034

ETSI ES 283 034 V2.2.0 is read for e4, between the CLF and the A-RACF:
clause 5's information-element tables (tables 1 to 8) and procedures for
what they state of one message, clause 6's use of the base protocol, and
clause 7's commands, result codes and every AVP clause of 7.3. The document
is a hand transcription, so its quotes are held to the text of the PDF it
was copied from ([above](#the-interpretations-file)), and every block is
`quoted_from_pdf`. It prints TS 29.329's UDR, UDA, PNR and PNA again under
e4's 16777231, with AVPs of its own, which ES 283 035 and TS 183 059-1 print
too, `Model.precedence` putting this document first. Its AVPs are re-used by
TS 29.212, TS 29.219, TS 29.273 and TS 32.299 (Logical-Access-ID,
Physical-Access-ID), by RFC 6736's NAT control, by ES 283 035's e2 and TS
183 059-1's a2, which print their commands under 16777231 too, by TS 183
066's a4, and by ETSI TS 183 017 and ES 283 026, which print the
Globally-Unique-Address again naming this document its origin: a block with
no scope holds wherever one of them reads the AVP from this one, as
Address-Realm's FQDN does where each defines the AVP by pointing here, and a
block within the Globally-Unique-Address reaches their prints of it, so the
members clauses 5.2.1.2 and 5.2.2.2 give it are read within it for
16777231's messages alone (`; Application-ID: 16777231`), e2's and a2's
among them, whose clauses say the same of it (ES 283 035 and TS 183
059-1 clause 5.2.1.2). A message is held to the print it fits best, and
of prints fitting alike to this document's, first in `Model.precedence`
([wireshark-plugin.md](wireshark-plugin.md#which-definition-a-message-is-held-to)):
an a2 UDR holding no AF-Application-Identifier, or an e2 UDA no
Logical-Access-ID, and no AVP of its own print's this one leaves to
`* [ AVP ]` is noted under this document's rule, its own print shown as
another definition. The message does not tell the interfaces apart; the
peers it is sent between do.

The PNR carries two procedures, clause 5.2.1's access profile push and
clause 5.2.3's IP connectivity release indication, the latter "with the
IP-Connectivity-Status AVP set to the value IP-CONNECTIVITY-LOST" (clause
5.2.3.2): a PNR holding that value is a release indication, one holding
none a push, which table 3 does not list the status in, so the push's
Logical-Access-ID and the Globally-Unique-Address each table makes
mandatory are read by it.

| | |
|---|---|
| information-element tables (5.1.2's 1 and 2, 5.2.1.1's 3 and 4, 5.2.2.1's 5 and 6, 5.2.3.1's 7 and 8) | the M rows the bodies print optional, the Result rows, table 3's note |
| clause 5.1.1's categories | 1 block, in every answer |
| procedure clauses (5.2.1.2, 5.2.2.2, 5.2.3.2) | what the CLF and A-RACF populate a request with |
| procedure clauses (5.2.1.3, 5.2.2.3) | 2 blocks, the answer to a request lacking what they name |
| clause 6.3's sessions, 6.5's routing | 12, 1 blocks |
| clauses 7.2 and 7.2.3's result codes | 2 blocks |
| AVP clauses (7.3.1 to 7.3.23) | 23: with something to declare 3 (7.3.2, 7.3.16, 7.3.22), in 4 blocks |
| blocks | 35: 26 within a command, 2 within a grouped AVP, 6 on an AVP wherever read, 1 in every answer |
| readings | 37 |

| Rules | |
|---|---|
| `encoding`, a codec | 1: `labels` (Address-Realm, an FQDN) |
| `range` | 4: Auth-Session-State NO_STATE_MAINTAINED (1) in the UDR, UDA, PNR and PNA |
| `absent` | 8: Authorization-Lifetime and Session-Timeout in the four commands |
| `present` | 3: the UDR's AF-Application-Identifier and Destination-Host, which its body prints optional; Address-Realm within a Globally-Unique-Address of e4 |
| `present-if` | 7: the push PNR's Globally-Unique-Address and Logical-Access-ID, the release PNR's Globally-Unique-Address, the UDR's Globally-Unique-Address without a User-Name, a success's UDA's Logical-Access-ID, within an e4 Globally-Unique-Address a Framed-IP-Address without a Framed-IPv6-Prefix, and a Failed-AVP in every e4 answer holding DIAMETER_MISSING_AVP (clause 5.1.1) |
| `absent-if` | 2: Experimental-Result in the UDA answering a UDR holding neither User-Name nor Globally-Unique-Address (clause 5.2.2.3), and in the PNA answering a push holding no Logical-Access-ID (clause 5.2.1.3) |
| `excludes` | 4: Experimental-Result in the UDA and PNA holding DIAMETER_SYSTEM_UNAVAILABLE (4001) under the ETSI Vendor-Id beside no Result-Code; Initial-Gate-Setting-ID beside no Initial-Gate-Setting-Description in the UDA and PNR |
| reading the request | 2 rules, in the UDA and PNA |
| `text-only` | 8 |
| `partial` | 6 |

Clause 5.1.1's categories are TS 29.328's: an M row is read where the body
prints the AVP optional, the push's Globally-Unique-Address and
Logical-Access-ID (table 3, clause 5.2.1.2), the release indication's
Globally-Unique-Address (table 7), the UDA's Logical-Access-ID, a success's,
clause 5.2.2.3 returning the session data with DIAMETER_SUCCESS alone (table
6), and the UDR's AF-Application-Identifier (table 5, clause 5.2.2.2); the C
rows state conditions the message does not show (the NASS User ID "if
available in the CLF", the Globally-Unique-Address "in configurations where
more than one IP address may be assigned per NASS User ID"), and the one it
shows, a UDR carrying the User-Name or the Globally-Unique-Address, is read
as the address present without the name, so that clause 5.1.1's "If those
conditions are not fulfilled, the information element shall be absent" is
read into none. Each table describing a Globally-Unique-Address has it
contain the NASS User's IP address and its addressing domain, and clauses
5.2.1.2 and 5.2.2.2 its members, "a Frame-IP-Address or Frame-IPv6-Prefix
AVP value, and an Address-Realm AVP": read within it in e4's messages, one
of the two at least, RFC 4005's Framed-IP-Address and Framed-IPv6-Prefix,
which the corrected body prints for the clauses' "Frame-", and the realm.
The Result rows are read as TS 29.228's ([above](#ts-29228)), Result-Code
with no scope, and clause 7.2's code on Experimental-Result in each answer,
as TS 29.229's file reads Cx's, ETSI's 4001 of clause 7.2.3: a block on an
answer's Result-Code would set aside RFC 6733's reading of it in every
answer, and 4001 is RFC 6733's DIAMETER_AUTHENTICATION_REJECTED, so no
Result-Code value is excluded. So too the Result-Code clause 5.2.2.3's
third step, of steps taken "in the following order", gives a UDR holding
neither key, DIAMETER_MISSING_AVP, and clause 5.2.1.3 a push holding no
Logical-Access-ID, DIAMETER_INVALID_AVP_VALUE: read as the answer holding
no Experimental-Result, the value not read. Clause 5.1.1's answer reporting
a missing element carries it in a Failed-AVP, "shall", where RFC 6733 says
"SHOULD" of DIAMETER_MISSING_AVP's and reads none: read in every answer of
e4 (`; Messages: answers`), beside RFC 6733's rule there, which a block on a
command's Failed-AVP would set aside.
Clause 6.3's NO_STATE_MAINTAINED and the absent Authorization-Lifetime and
Session-Timeout are read in each command; clause 6.5's A-RACF request, the
UDR, holds the Destination-Host its ABNF prints optional.

The text-only rules are conditions on the node, its configuration or an
earlier message (the NASS User ID the CLF has, a configuration of more
than one address per NASS User ID, the Address-Realm's source, the
A-RACF Identity an AF-Application-Identifier holds, which PNR an external
event makes a release), the Result rows' base protocol errors, and what no
kind says: the Failed-AVP holding every missing element's code (clause
5.1.1), which compares the request with the tables; a NAS-Filter-Rule for
multicast traffic, "permit" or "deny", "out" and "ip", its source the
multicast source or 0.0.0.0/0 when source-specific multicast is not in use
and its destination the group, which turns on the destination being a
multicast group, no codec reading an address's kind, and which a codec
restriction under that condition would need (a language change).
Address-Realm's `labels` reads the FQDN's dots and labels, not their
characters or lengths, which a codec of an FQDN would (a language change).

The document disagrees with itself where the corpus reads around it:
clause 6.5 has the A-RACF's requests' Destination-Host "declared as
mandatory in the ABNF", where clause 7.1.1's UDR prints
`[ Destination-Host ]`, read as `present`; clauses 5.2.1.2, 5.2.2.2 and
7.3.1 name Frame-IP-Address and Frame-IPv6-Prefix for RFC 4005's
Framed-IP-Address and Framed-IPv6-Prefix, which
`edits/corrections/ETSI-ES283.034.py` corrects in the body, and clause
7.3.18 heads Framed-IPv6-Prefix "Framed-IP-Prefix"; tables 3 and 6 spell
Logical-Access-Id and Physical-Access-Id where clause 7.3 spells -ID, and
name "Initial-Gate-Setting", "QoS-Profile" and "Initial-QoS-Profile-ID" for
Initial-Gate-Setting-Description, QoS-Profile-Description and QoS-Profile-ID;
table 13 types Reservation-Priority, ETSI TS 183 017's, Unsigned32, where
clause 7.3.11 and ETSI TS 183 017 type it Enumerated, clause 7.3.11 with
eight values, PRIORITY 0 to 7, ETSI TS 183 017 with others; clause 5.2.2.3 calls
its answer "Access Pull Profile response"; clause 5.1.1 has an M element
missing answered with DIAMETER_MISSING_AVP, where clause 5.2.1.3 has a push
holding no Logical-Access-ID answered with DIAMETER_INVALID_AVP_VALUE, both
a Result-Code, which is all the rule reads. Left unread: clause 5.1.2's QoS
profile and initial gate setting "may" be sent as an identifier or a
description, a "may" no rule reads but clause 7.3.22's for the gate
setting; clause 6.6's advertising, 16777231 with the ETSI Vendor-Id and 3GPP's
10415 among the Supported-Vendor-Id, and clause 6.4's transport, RFC 3588's
commands and SCTP; clause 6.2's accounting "not used", no requirement;
clause 7's application id, which no clause has a command's
Vendor-Specific-Application-Id carry; clause 7.1's commands and AVPs of TS
29.329 "ignored" by a receiver; tables 11, 12 and 13's AVPs of TS 29.209,
RFC 4005 and ETSI TS 183 017 they do not list, which "should not be sent",
a rule on every AVP the three documents define but these; the vendors
clause 7.2 gives each code, which an Experimental-Result-Code's number
alone does not tell, as ETSI TS 183 017's section reads its own; clauses
7.3.4 and 7.3.5's absent AVPs meaning no limitation, any requestor, any
media type, any priority or no transport class, no value a `default`
gives; and the CLF's and A-RACF's result codes (clauses 5.2.1.3, 5.2.2.3,
5.2.3.3), what a node answers with, but for the two above, among them
DIAMETER_UNABLE_TO_COMPLY or 3GPP's DIAMETER_USER_DATA_NOT_AVAILABLE for a
failure of the CLF's own.

## OMA-DDS-Charging_Data

OMA-DDS-Charging_Data Version 1.0, OMA's Charging Data, is read completely:
clause 6's charging data elements, the tables of clause 6.1's offline and
online requests and responses and the descriptions of clause 6.2, and
clause 8's binding to Diameter, its ACR and ACA (clause 8.1), CCR and CCA
(clause 8.2), table 10's mapping, table 11's summary and clause 8.5's AVP
usage. The document is a hand transcription, so its quotes are held to the
text of the PDF it was copied from ([above](#the-interpretations-file)),
and every block is `quoted_from_pdf`. It prints the ACR and ACA for
application 3 and the CCR and CCA for application 4, which
`Model.precedence` puts after RFC 6733's and RFC 8506's, and after TS
32.299's, so that a message fitting their prints alike is held to theirs; a
block on one of its commands holds on its own print alone. Its AVPs but
the few its tables print are RFC 6733's, RFC 4005's, RFC 4006's, TS
32.299's, TS 29.140's and TS 29.214's: a block with no scope holds where
this document reads the AVP, its four commands, and a block within a
grouped AVP another document defines would reach that document's print of
it ([Precedence](#precedence)), which its own messages of the same
applications 3 and 4 carry, so a sentence about a member is read on a
command through a path, or `text-only`; and no block reads Session-Id,
Result-Code or Failed-AVP on a command, which would set aside RFC 6733's
readings of them in every answer.

| | |
|---|---|
| clause 6.1's tables (1 to 4) | their Mandatory and Optional, the sub-elements' among them, and the descriptions stating a condition |
| clause 6.2's descriptions (6.2.1 to 6.2.81) | 81: with something to declare 5 (6.2.10, 6.2.29, 6.2.46, 6.2.48, 6.2.77), in 9 blocks |
| clause 8's commands, tables 10 and 11, clause 8.5's usage (8.5.1 to 8.5.11) | the answers' request types, the application ids, the Requested-Action, the Service-Context-Id |
| blocks | 21: 14 within a command, 7 on an AVP wherever read |
| readings | 24 |

| Rules | |
|---|---|
| `range` | 4: Acct-Application-Id 3 in the ACR and ACA, Auth-Application-Id 4 in the CCR and CCA (clauses 8.5.1, 8.5.3) |
| `equals` | 2: the ACA's Accounting-Record-Type and the CCA's CC-Request-Type the request's (clauses 8.1.2, 8.2.2) |
| `requires` | 1: the CCA's Check-Balance-Result answering a CHECK_BALANCE (clause 6.2.10) |
| `absent` | 3: AoC-Cost-Information in the ACR, ACA and CCR themselves, which their `* [ AVP ]` admit (clause 6.2.77) |
| reading the request | 3 rules, in the ACA and CCA |
| `text-only` | 14 |
| `partial` | none |

Clause 6.2.10's Check-Balance-Result is "applicable only" to the answer to
a balance check, as RFC 4006 section 8.6 reads it, the element's
BALANCE_CHECK being RFC 4006's CHECK_BALANCE (clause 8.5.8). The answers'
Accounting-Record-Type and CC-Request-Type "will be the same one contained
in the same AVP of the corresponding request", read as `equals`, of every
answer, where TS 32.299's file reads its own
clauses' successful answers' values. The application ids are read on the
command-level AVP, as RFC 4006 and TS 32.299 read theirs. Clause 6.2.77's
AoC-Cost-Information, "used only in the Credit Control Answer", is read
in the ACR, ACA and CCR themselves as `absent`: a message holding it there
and fitting RFC 6733's or RFC 8506's print alike, which precede this one's,
is held to theirs, so the rule is checked where this document's print is
the one chosen.

The text-only rules are clause 6.2.77's AoC-Cost-Information, "used only
in the Credit Control Answer", which a path from the requests'
Service-Information through TS 32.299's AoC-Information would read, but the
corpus reads this document's Service-Information from table 11's row, its
own with no body, which clause 8.5.11 leaves to TS 32.299, so that no path
from it resolves and a rule through one would be checked by no reader (a
corpus question, the reused row and the table's row both standing); what
the document says twice, table 1's offline
request with a Service Context Id "Mandatory" where clause 8.1.1's ACR
prints `[ Service-Context-Id ]` and table 11 marks it O; a "should",
Money's Currency Code; sub-elements of another document's grouped AVP, the
Inter-Operator Id's Originating and Terminating IOI "Mandatory" in the
offline and the online requests (tables 1 and 3) where TS 32.299 prints
both optional, which a path through the requests' Service-Information
would read, as clause 6.2.77's, and which, the IMS-Information holding
Inter-Operator-Identifier more than once, a path from the command would
read of any one, where each must hold both, and the AoC Currency Code
"Ommited if the amount is in non-monetary units", whose units no AVP of
the AoC-Cost-Information says; clause 6.2.48's service specific units
referring "always" to the Service Identifier's service, which may stand in
another Multiple-Services-Credit-Control or an earlier request; clause
8.5.8's Requested-Action "being sent by
Credit-Control-Request command where the CC-Request-Type is set to
EVENT_REQUEST", RFC 4006 section 8.41's words, which say where it is sent
and not that it is sent nowhere else, and which RFC 4006's and RFC 8506's
files leave unread, as clause 6.2.40's "when Request Type is set to
EVENT_REQUEST" of the data element; and texts no kind reads, the
Service-Context-Id's
`"extensions"."Release"."service-context" "@" "domain"`, its extensions
and Release optional, with the `openmobilealliance.org` domain, OMA's and
not another body's or operator's, and the values of clause 6.2.45's table
8, and the Service Identifier values each service context gives (clause
6.2.46, table 9's BCAST 100 to 104 and SIMPLE_IM 200 to 203), which would
need a condition on a text's value (a language change).

The document disagrees with itself where the corpus reads around it:
clause 6.2.10 names the request's Requested Action BALANCE_CHECK and
clause 6.2.40 DIRECT_DEBTING for RFC 4006's CHECK_BALANCE and
DIRECT_DEBITING, which clause 8.5.8 prints; clause 8.2.1's CCR prints `[
AoC-Request-Type ]` twice; table 11 cites clause 8.5.11 for
Accounting-Record-Type, Acct-Application-Id and Auth-Application-Id, whose
clauses are 8.5.2, 8.5.1 and 8.5.3; its "Used in" columns mark
Currency-Code and Unit-Value M within the Multiple-Services-Credit-Control,
where table 3's Money has its Currency Code optional and RFC 4006's
CC-Money prints `[ Currency-Code ]`; clause 8.5.10 heads its ABNF
"Services-Generic-Information"; table 10 maps Role of User to
PoC-User-Role, which table 11 and TS 32.299 type Grouped, where clause
6.2.44's table 7 gives it values, NORMAL_PARTICIPANT 4 and SESSION_OWNER
3. Left unread: clause 6.2.50's Session Id,
"All messages pertaining to a specific session must use the same value",
the session's, and a block on Session-Id would set aside RFC 6733's
readings of it, one with no scope its `session-id` codec, one on a
command its every-answer echo;
the values tables 5 and 6 give Application-Service-Type and
PoC-Server-Role for SIMPLE_IM, the context's, which a condition on a
text's value would read; clause 8.5.4's CC-Request-Type "MUST be present in all
Credit-Control-Request messages", which the CCR's ABNF prints required;
clause 6's "can be used" descriptions and the tables' Optional; table 11's
"Used in" columns' cells, whose M of a command's own members repeats the
ABNF and whose "–", not used, is no "MUST NOT"; clause 8.5.11's
Service-Information, whose fields the enablers' documents specify; and
clauses 4, 5 and 7, which describe the document.
