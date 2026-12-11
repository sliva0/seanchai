# Wireshark plugin

A Wireshark plugin that checks every Diameter message in a capture against the
documents in the corpus. It reports each breach in a subtree under the PDU, as
expert info, and as fields to filter on. It runs in Wireshark 4.2 and later,
and in tshark, under the Lua each embeds: 5.2 in 4.2, 5.4 in 4.4 and 4.6,
and 5.5 in 5.0's official builds (a distribution's package may link another).

## Generating and running

```sh
seanchai wireshark-plugin -o ~/.local/lib/wireshark/plugins/seanchai_diameter.lua
```

With nothing installed, uv fetches the library and the corpus for the one run:

```sh
uvx --from 'seanchai[corpus]' seanchai wireshark-plugin -o ~/.local/lib/wireshark/plugins/seanchai_diameter.lua
```

`seanchai wireshark-plugin` writes one Lua file: the rules, compiled from the
corpus into the resolved rule set (`seanchai.ruleset`: which interpreted
rules and which flag cells hold in which command and where in it) beside what
each AVP is as `seanchai dictionary` reads it, together with `core.lua` (the
checks) and `plugin.lua` (the Wireshark side), which come with the library in
`seanchai.wireshark`. Its `generate` does the same from Python.

| Option | Effect |
|---|---|
| `-o FILE` | the file to write |
| `--corpus DIR` | read another corpus than the installed one; repeatable |
| `--explorer URL` | the default of the `seanchai.explorer_url` preference, `https://sliva0.github.io/seanchai-explorer/` by default; `''` for none |
| `--rules-only` | write the rules alone, as a Lua chunk returning them, for running `core.lua` outside Wireshark |

There is one plugin: the whole corpus, every application's commands, each
document at its newest version. Regenerate after upgrading the corpus. The
plugin's `seanchai.corpus` field says which corpus it holds.

To check a capture without installing the plugin:

```sh
tshark -r capture.pcap -X lua_script:seanchai_diameter.lua -Y "seanchai.errors > 0"
tshark -r capture.pcap -X lua_script:seanchai_diameter.lua -q -z expert,note
```

## What it checks

The plugin reads each reassembled `diameter` PDU's octets itself, so
Wireshark's own dictionary and decoding play no part. Section numbers are RFC
6733's.

- Header: version 1; a length that matches the message and is a multiple of
  4; reserved flags clear; the E bit only on answers and the T bit only on
  requests (section 3); the P bit as the command's header prints PXY.
- AVP framing: lengths that cover the header and stay inside the container;
  padding to 4 octets, all zero; reserved flags clear (section 4.1).
- The command's ABNF: required AVPs present, none more often than allowed,
  fixed AVPs in place, and no unlisted AVP unless the rule ends in
  `* [ AVP ]`. An AVP a rule lists on two lines (TS 29.234's RAR, `{
  Destination-Host }` and `[ Destination-Host ]`) may occur as often as the
  lines together allow. An answer with the E bit set is held to its document's
  `<answer-message>` instead: TS 29.229's for Cx, RFC 6733 section 7.2's for
  most. Of a message the capture holds in part (fewer octets than its header's
  length), or whose top level does not frame as AVPs, nothing is said of what
  is lacking: no AVP missing, too few of one, or too near the end of what was
  read to be the body's last. An AVP too many, or out of place by what was
  read, is still an error, and so is the framing itself. A relayed message
  whose application is not known for certain is held to no command
  ([Which definition](#which-definition-a-message-is-held-to)).
- Grouped AVPs: the same, against the members of the reading the command's
  document means, at any depth. `Failed-AVP` is checked only for its
  `1* { AVP }`, since section 7.5 lets it hold the failed AVP as received.
  Nothing below a grouped AVP whose payload does not frame is read, not even
  the AVPs before the octets that do not ([What is not
  read](#what-is-not-read)).
  An AVP only `* [ AVP ]` admits is held to the reading the command's document
  means by it: one it defines, tabulates or re-uses, or one its commands list
  as it resolves them, else the defining document's ([Optional
  AVPs](#optional-avps)).
  One a table types Grouped and no document prints a rule for (TS 29.128's
  `APN-Rate-Control-Status`) is checked for its framing only.
- Flags, per the rows of the command's own document at the AVP's place in the
  message ([Optional AVPs](#optional-avps)): a bit clear under Must or set
  under Must not is an error, and a bit set under Should not is a warning. A
  bit no row puts under a rule there is not checked, and one the rows leave
  undecided is counted unchecked (`flag-scope`). A cell no text decides but
  held to the document defining the interface over the one the AVP or its
  grouped AVP is taken from ("preferred") is a note when broken,
  `flag-must-preferred`, `flag-must-not-preferred` or
  `flag-should-not-preferred`, naming the other document's row and, where that
  row takes the AVP from another document, the one stating the bit there; one
  requiring nothing checks nothing. A P bit set where no row requires or
  permits it is a warning (RFC 6733 section 4.1); where whether a row permits
  it is undecided, a P bit set is unchecked (`flag-scope`), as where TS 29.061
  clause 16a's reference points of several leave it. The V bit is the AVP's
  definition's.
- Data formats: octet counts of the integer, float and Time types; an
  Address's family and length for IPv4 and IPv6; UTF8String as valid UTF-8;
  DiameterIdentity as an ASCII host name; DiameterURI and IPFilterRule by
  section 4.3.1's syntax. A DiameterIdentity, or a DiameterURI's host, whose
  only fault is a character no host name holds (`cx_emulator`) is a warning,
  not an error: the section says "FQDN" and never spells out its characters,
  DNS takes any octet in a label (RFC 2181 section 11), and test tools name
  peers so. Empty, over 255 octets, an empty label, a label over 63 octets or
  starting or ending in a hyphen stays an error, and is said first.
- Values: an Enumerated value the reading defines or leaves to vendors, and not
  one it reserves or voids, where the corpus holds its values (RFC 5777's
  `Treatment-Action` is typed Enumerated by a table, its values unread); a
  Result-Code some document defines; bits some document names; an Unsigned32
  value some document's `values` table names, a note, since no clause says its
  table holds every value (TS 29.272 leaves Group-Service-Id above 1000 to the
  home operator); the E bit, by the Result-Code of the message's top level, set
  on a protocol error (3xxx), clear on a transient
  failure (4xxx), success or informational code, and either way on a permanent
  failure (5xxx), which section 7.1.5 lets an `<answer-message>` with the E bit
  carry. A code missing from a command's table of result codes (TS 29.228's,
  29.273's, 29.328's) is not checked: no table says it lists every code, and
  none lists the protocol errors an agent returns.
- Unknown AVPs: an AVP no document defines is a warning with the M bit set,
  since a receiver would answer `DIAMETER_AVP_UNSUPPORTED`, and a note without.
- Interpreted constraints ([constraints.md](constraints.md)), what a person read
  in the clauses' prose, each a note whose line ends in `interpreted`, since the
  reading is ours however firmly the quote words it: a length in octets, digits
  or characters, octets no UTF-8 text holds breaking a length in characters, a
  range, an excluded value, an encoding, another document's element as far as
  the element registry reads it
  ([constraints.md](constraints.md#elements)), a rule on the AVP's own bits, the
  members a grouped AVP holds, counted where the rule counts and where its
  condition holds (`constraint-length`, `-range`, `-exclude`,
  `-encoding`, `-element`, `-bits`, `-members`), for the AVP wherever its
  reading's document reads it and as a member of the command or grouped AVP
  holding it, an AVP's or a grouped AVP's rules read for one application
  (`; Application-ID:`) only in a message whose header, or a relayed message's
  application-id AVPs, name that application; the predicates tying a member's
  presence to its siblings, on each instance of it, a path from it reading that
  one, or with no scope an AVP's to its own members (`constraint-present-if`,
  `-absent-if`, `-requires`, `-excludes`), a value a sibling's condition
  restricts (`constraint-values`), an answer's AVP echoing the request's
  (`constraint-equals`), or differing from it, not above, not below or
  below another value, a header number or a count (`constraint-differs`,
  `constraint-at-most`, `constraint-at-least`, `constraint-below`), an AVP
  never sent in its scope (`constraint-absent`)
  or always sent there (`constraint-present`), how many times a scope holds
  an AVP, where its condition holds (`constraint-occurs`), how many members
  a grouped AVP holds in all (`constraint-members-total`), an AVP's M
  flag beside its table's, with `deep` the flags of the AVPs framed inside
  it, each breach a note on its own AVP (`constraint-flag`),
  RFC 6733's rules on every answer in each answer of any application, an
  `<answer-message>` with the E bit set holding those that read no request, and
  a member two grouped AVPs beside each other hold with one value
  (`constraint-unique`). An element the registry has no entry for or checks
  nothing of is not checked, `text-only` not at all, and a rule naming a value
  or bit no table numbers is left out, as is one of every answer's or
  request's reading an AVP a command's body neither lists nor admits through
  `* [ AVP ]`. A name is an Enumerated reading's
  value, a result code, a bit of a bits table or a value an integer AVP's
  `values` table names (TS 29.336's Monitoring-Type, an Unsigned32 whose
  PDN_CONNECTIVITY_STATUS is 10). Every value is read exactly under every
  Lua, an Unsigned64 or Integer64 included, from the octets alone
  ([consumers.md](consumers.md#integer-keys)): a range, excluded value or
  listed value of 64 bits is told apart from its neighbours, a bits rule
  reads the octets unsigned, and a finding prints the value in full. A
  condition may read the message's header, its R, P, E and T flags and its
  command code and application id as the wire carries them, a relayed
  message's 0xffffffff, and its top-level AVPs from a rule within a grouped
  AVP (`@header/`, `@message/`); a path through a grouped AVP that does not
  frame as AVPs reads as unknown, and the rule is not checked there.
- An answer's rules on the request it answers
  ([constraints.md](constraints.md#the-block)), against that request where
  the capture holds it ([Requests](#requests)).
- A command's rules include its companion document's, one whose
  information-element tables describe it and which writes blocks on it
  ([constraints.md](constraints.md#precedence)): TS 29.228's on TS 29.229's
  Cx commands, each finding citing TS 29.228's clause, as
  `[TS 29.228 6.1.1.1, interpreted]`, though the message is held to TS
  29.229's print.

### Optional AVPs

An implementation may add any AVP a command's `* [ AVP ]` admits, its M bit
clear (RFC 6733 sections 1.3 and 2.3), and the M bit is set by the rules of
"the application specification that introduces or reuses this AVP" (section
4.1). Where a rule holds is read from where its text puts it, never from what
it reads (docs/development.md, the rule set):

- An AVP only `* [ AVP ]` admits is held to the reading the command's document
  means by it: its type, its Enumerated values, its Grouped AVP rule and its V
  bit hold always. Of an identity two documents type differently, one a body
  does not list is not read ([What is not read](#what-is-not-read)).
- A rule a block attaches to commands (`; Command:`, `; Messages:`, the
  `<answer-message>` with `; Within:` a path in them) holds in those commands'
  prints, and on an answer with the E bit set in its document's
  `<answer-message>` instead, wherever its AVP sits, listed or admitted.
  RFC 6733's rules on every answer (`; Messages: answers`) hold in every
  answer whose body reaches what they read: a Gmb STA without Result-Code
  breaks section 7.6 as it breaks its `{ Result-Code }`.
- A format rule holds wherever an AVP is held to the reading carrying it,
  admitted by `* [ AVP ]` too: a value rule with no condition on the AVP's own
  value in its defining document's block with no scope (TS 29.272's Kc is 8
  octets in an S6c message too), or a block marked `; Holds: format`, whose
  quote states what the AVP holds wherever it goes and which reads nothing
  outside it (RFC 7683's and RFC 8581's OC-OLR, RFC 6733's
  Vendor-Specific-Application-Id).
- Every other rule a reading carries, a block with no scope or one `; Within:`
  a grouped AVP, holds only where every step from the message's top level
  down to its AVP is a member a body lists: not on an AVP `* [ AVP ]` admits,
  nor on anything inside one. An MME's LCS-Capabilities-Sets in a T4 request
  may be there, though TS 29.173 keeps it out over SLh; TS 29.272 clause
  7.3.37's QCI "cannot be sent over S6a/S6d" holds in S6a's messages alone
  (`; Application-ID: 16777251`).
- `; Application-ID:` holds any of these in that application's messages
  alone, a relayed message's by its application-id AVPs.
- An M or P cell is asked of an AVP by a row of the command's own document, or
  of one it defers to, that applies to that command and that place: its AVP
  table, a re-used row (whose empty cell reaches the row it re-uses), or a
  registry entry citing its prose (`src/seanchai/ruleset/sources.toml`: TS
  32.299 clause 7.2.0's M on re-used RADIUS attributes, TS 29.061 clause
  17.7a's base AVPs for Gmb); where these say nothing of a bit and a body
  lists the AVP, by the row of the document defining it. A re-using document's
  own wording counts as its row: TS 29.215 5.4.0's and A.7.4.1's and TS 29.217
  5.4.1's M set and P may on the RADIUS VSAs their commands name, each bit
  unless a table of the wording's own clause, or TS 29.212's Gx and Gxx
  tables, which S9 and S9a re-use, state it otherwise; a bit only another
  interface's table states is undecided (TS 29.212's Gx table's M clear of
  3GPP-GGSN-Address, for Gxx). A.7.4.1's reaches only the members of
  Event-Report-Indication and QoS-Rule-Install its table A.7.4.1.1 names
  applicable at S9a: S9a re-uses no other member, and such a member's cell
  that would rest on TS 29.212's own default, which speaks of Gx, or on its
  definition alone, is undecided. The place is the AVP listed in the command,
  listed below a given grouped AVP, inside a grouped AVP another document
  defines, or admitted by `* [ AVP ]`, where the command's document's rows
  alone hold and never the defining document's table. Inside a grouped AVP
  another document defines both documents' rows are read, the group's
  document's with the prose default of the clause defining the group (TS
  29.212 5.4.0's M set in Gx's Event-Report-Indication); where they differ,
  the command's document's row decides if its document says its re-used rows'
  cells override the specifications they reference (TS 29.272 and TS 29.338's
  NOTE 1 on their re-used tables, TS 29.212 5.4.0's "Unless otherwise stated")
  and the other document states what that specification does; otherwise no
  text says which governs, and the command's document, the one defining the
  interface, is preferred: its cell is checked, a breach a note naming the
  other document (`seanchai.flag_preferred`). One cause is left undecided
  instead, preferring having drawn a note on every valid vector of its prints:
  TS 29.273's Visited-Network-Identifier, M set, inside TS 29.272's
  APN-Configuration and Specific-APN-Info, where TS 29.272 re-uses TS
  29.229's, M clear. A row a table prints for some commands, a column of one
  interface or a reference point holds there alone; an interface table holds
  in its own interface's commands, and in another's only where a clause gives
  it them (TS 29.273 clause 4.2.3: SWa's information elements are STa's); one
  whose scope the registry cannot settle, or a document deferred to whose
  interfaces' tables differ (TS 29.061's Gi/SGi and Gmb tables, for an AVP TS
  29.215 re-uses), leaves the bit undecided. A P bit set where no row requires
  it is RFC 6733 section 4.1's warning, unless a row of the command's document
  permits it for the command. An answer with the E bit set is placed by the
  `<answer-message>` it takes: an AVP its body lists is a listed one (RFC 6733
  section 7.2's Origin-Host and Failed-AVP, M by section 4.5's table), read by
  the command's document's rows, or by the form's own document's where no
  print of the command is known.

### What is not read

Every check of a rule or a flag cell holds, breaks with a finding, or is not
checked, for one reason: a rule resting on what was not read says nothing,
and is counted under `seanchai.unchecked`, with one
`seanchai.unchecked.reason` per reason, the first of this order where
several say:

| Reason | The check reads |
|---|---|
| `truncated` | what lies beyond the octets the capture holds of the message |
| `unframed` | what is below a grouped AVP whose payload does not frame as AVPs, at any depth: nothing there is held to a body, a type, a flag or a rule, nor read as a step, a selector's test, a member counted or a value compared |
| `deep` | what lies beyond a nesting of 32 grouped AVPs (`constraints.MAX_DEPTH`, which the rules carry as `depth`); the message's own AVPs are held by none |
| `failed` | what is inside a Failed-AVP, which holds the AVP as received (RFC 6733 section 7.5) |
| `untyped` | the value of an AVP whose type is not known for certain: an identity two documents type differently (`contested`) that the message's body does not list, or the request's; and the members a rule counts or names in such an AVP with no octets, as like an empty string as an empty group |
| `unreadable` | a value whose octets are not its type's (an Unsigned32 of three octets, an IPv6 Address of eight, a UTF8String not UTF-8), which a format finding reports, an `encoding` rule's codec reading it no further; a value breaking an `encoding` rule holding on it (a TBCD number of no digits, an Address of no address, an EAP-Payload of no EAP packet, an EAP Request whose Length ends before its Type), which that rule's finding reports, compared, tested, held to a list, range or bits or counted in digits by no other rule, here or in the request, an encoding's own condition reading any other AVP as every condition does; where the value is read before the walk reaches its AVP, or in the request, an `encoding` rule a block of the application holds on its identity in any scope breaking it is enough; or a value read as what its type is not, with no format finding: the members a rule counts or names in a scalar AVP, empty or holding well-formed text alike |
| `codec` | a `digits` length where no one digit-carrying codec applies to the value (none, or two different ones); one whose guard cannot be read leaves it for the guard's reason |
| `request-unavailable` | the request an answer answers, not in the capture or not kept ([Requests](#requests)) |
| `request-incomplete` | what the request held beyond what was read of it, and any condition reading a request held in part, whatever the octets read hold, true or false (a count already past its bounds among them) |
| `flag-scope` | an M or P cell the command's document's rows leave undecided at that place ([Optional AVPs](#optional-avps)) |

`seanchai.request_missing` counts the `request-unavailable` rules and
`seanchai.untyped` the `untyped` ones, as before. Whether an AVP is there
(`absent`, `present`, `occurs`) is asked whatever its type, and a rule whose
guard is not known makes no finding, whatever its consequence.

### Which AVP a rule is on

A rule is on an AVP's code and vendor, and reads AVPs by theirs: two documents
may give one name to two AVPs (TS 29.229's SIP-Auth-Data-Item and RFC 4740's),
and a name is only what a finding calls it. What a block's name means is the
member the command, or the grouped AVP its document reads, lists by it, else
what the block's own document means, else the command's; a name none of them
reads is left out, and none is guessed from the corpus. A block holding
in every message, or within a grouped AVP another document prints too, is not
carried to a body listing another AVP by a name it uses. A result code's name
in a rule is the number its own document gives it: DIAMETER_ERROR_ABSENT_USER
is 5550 in TS 29.338, 4201 in TS 29.173.

It cannot check what the documents say only in prose and no one has read as
a constraint, what depends on negotiated features, or anything across more
than a request and its answer.

## Requests

A rule of an answer may read the request it answers (`request/` in
[grammar.md](grammar.md#interpreted-constraints)). The plugin keeps, of
each request it meets, the octets of the top-level AVPs some loaded rule's
path on that command's requests starts at, and nothing of a request no rule
reads; the generated rules list their identities per application and
command code (`requests` in the rules). A path on the request is read in
those octets as a path in the answer is: through grouped AVPs that frame,
never into Failed-AVP, each step's instances those its selector keeps. Where
the request's top level does not frame as AVPs, or the capture holds less
of the request than its header's length says (cut short anywhere, at the end
of an AVP too), an AVP a rule looks for and does not find may be one beyond
what was read, and a count over it is not known: such a rule is not checked
there unless what was read settles it, and a relation (`equals`, `differs`,
`at-most`, `at-least`, `below`) not at all
([constraints.md](constraints.md#relations)). The message checked is read
so too ([constraints.md](constraints.md#the-block)).

- An answer is read against the request Wireshark's own Diameter dissector
  pairs it with (`diameter.answer_to`, at the answer's own octets), and of
  that frame's PDUs the one request with the answer's command code,
  application, Hop-by-Hop and End-to-End identifiers. Where Wireshark pairs
  it with no frame or several, the frame holds no such request or two, or
  that request is not kept, it is read with none: no other request stands in
  for it, of the same endpoints and identifiers or not.
- Requests are kept from the first pass, so a frame dissected again in any
  order, or an answer the second pass of `tshark -2` sees before its
  request, finds its request. A request retransmitted with the T bit, or
  seen twice on two links, is kept once per frame; Wireshark's pairing picks
  one.
- Before Wireshark 5.0.0, `tshark -2` with no read or display filter builds
  no tree on its first pass, so the plugin sees no Diameter PDU there, keeps
  no request and pairs no answer: each answer's rules on its request go
  unchecked (`seanchai.request_missing`). Give it a filter, `-R diameter` or
  any `-Y`, or read in one pass. Wireshark 5.0.0 builds the fields a Lua
  post-dissector reads on the first pass too (upstream commit e57e6128).
- At most 100,000 requests are kept, and at most 64 MiB: each costs the
  octets kept of it and 1 KiB for the records indexing it, an estimate
  erring high (Lua 5.1 takes about 0.6 KiB, 5.4 and 5.5 less). The oldest
  are dropped first; a request costing more than 64 MiB alone is not kept.
  The store is cleared with each capture.
- An answer Wireshark pairs with no request, as one whose request the capture
  does not hold, or whose request was dropped or not kept, or was kept for
  another application's answers (two relayed messages), leaves its rules on
  the request unchecked: no finding, and `seanchai.request_missing` on the
  message's subtree counts them, once per answer, for a display filter. An
  answer the rules were held to the request of has `seanchai.request_frame` on
  its subtree and under each finding of a rule on the request, linking that
  frame.

## Findings

Each finding is one line in the `seanchai` subtree, on the octets it is
about, so selecting it marks the AVP in the bytes. The line names the AVP,
since it sits apart from the AVP's own item:

```text
Seanchaí Diameter validation: ULR, 0 errors, 0 warnings, 1 note
    Note: … > MIP-Home-Agent-Host > Destination-Realm: not epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org [TS 29.272 7.3.43, interpreted]
        [Path: Subscription-Data > APN-Configuration-Profile > APN-Configuration > MIP6-Agent-Info > MIP-Home-Agent-Host > Destination-Realm]
```

Its expert info sits on the AVP's own item where the Wireshark can walk the
tree ([Expert info on the AVP](#expert-info-on-the-avp)), and on the line
where it cannot. A line is `Severity: place: problem [source]`:

- The place is the AVP, after its parent and `…` where it sits deeper; an AVP
  of the message itself is named alone. A finding about what a body lacks
  (a required AVP, a predicate's member, unlisted AVPs `* [ AVP ]` needs)
  names the body: the grouped AVP, or the command's abbreviation, or
  `answer-message`. A finding of the message header names `Header`.
  `seanchai.path`, beneath, is the whole path.
- A name in the path is numbered, from 1, where what holds it, a grouped AVP
  or the message, holds more than one AVP of its kind, so that of eleven
  APN-Configurations the line says which:
  `APN-Configuration-Profile > APN-Configuration[3] > Context-Identifier`, and
  of three Supported-Features at the top `Supported-Features[3]`. The only one
  is named alone. A rule broken by every instance alike, an AVP never sent in
  its scope or a predicate whose condition reads no member of the AVP it is
  on, is reported once, on the first, named without a number, being of them
  all.
- The problem says what is wrong once, as `missing Session-Id`, `M bit clear,
  must be set`, `occurs 2 times, at most 1`, `16 digits, not 14 to 15`.
- The source is the document and clause, `[TS 29.272 7.3.43]`, a flag rule's
  table, `[TS 29.061 table 9a]`, and `interpreted` for an interpreted
  constraint. An unknown command or AVP has none. The reference beneath has
  the table and page, and the links.

A members rule naming more than three members lists two and how many more on
the line, and all of them in the expert info. An element's finding cites TS
29.272's clause, which names the element, and says beneath it, as
`seanchai.element`, the element, the documents its layout was read from and
what is checked:

```text
Note: … > Trace-Data > Trace-NE-Type-List: 4 octets, not 3 [TS 29.272 7.3.68, interpreted]
    [Path: Subscription-Data > Trace-Data > Trace-NE-Type-List]
    [Element: TS 32.422 5.4 List of NE Types (TS 32.422 V19.7.0): 3 octets; octet 3 bits 8-7 (spare) 00]
```

The octets a finding is on, which every field beneath it shares, and its
expert info but where that sits on the message's own item
([Expert info on the AVP](#expert-info-on-the-avp)):

| Finding about | Octets |
|---|---|
| an AVP: its flags, framing, data format, value or an interpreted rule on it | the AVP's, header to padding, as Wireshark's own Diameter tree spans it, its padding cut where what holds it ends |
| an AVP too many, out of place or not allowed | that instance's |
| what a grouped AVP lacks, or a predicate's member absent from it | the grouped AVP's |
| what the message lacks | the message's |
| the header | the header's field: the version, length, flags or command code |
| octets too few for an AVP | those octets |

| Severity | Expert info, to filter on | Group | For |
|---|---|---|---|
| Error | `seanchai.violation` | Malformed | a rule a document states (the ABNF, a Must or Must not flag rule, a data format, framing, a reserved or void value) broken |
| Warning | `seanchai.warning` | Protocol | a bit set under Should not, reserved flags or nonzero padding, a value or Result-Code no document defines, an unknown AVP with the M bit, the E bit against the Result-Code, a DiameterIdentity's or DiameterURI host's character no host name holds |
| Note | `seanchai.note` | Protocol | an unknown command or AVP without the M bit, a bit, an Unsigned32 value of a `values` table or an Experimental-Result-Code no document names, a member the corpus cannot complete, an AVP only `* [ AVP ]` admits |
| Note | `seanchai.interpreted` | Protocol | an interpreted constraint broken |
| Note | `seanchai.flag_preferred` | Protocol | a flag cell no text decides, held to the document defining the interface over the one the AVP is taken from, broken ([Optional AVPs](#optional-avps)) |
| Chat | `seanchai.other_interpreted` | Protocol | an interpreted constraint of another reading broken ([Other readings](#other-readings)), not counted |

Each message's counts are `seanchai.errors`, `seanchai.warnings` and
`seanchai.notes`, the notes counting interpreted and preferred ones:
`seanchai.errors > 0`, `seanchai.warnings > 0`, `seanchai.notes > 0` filter
for messages, `seanchai.interpreted` for those breaking an interpreted rule
and `seanchai.flag_preferred` for those breaking a preferred flag cell.

### Expert info on the AVP

Since Wireshark 4.7.0 (5.0.0 the first stable release), a Lua
post-dissector can walk the packet's tree and add to the items another
dissector drew. Where it can, which the plugin finds out by the methods
themselves rather than the version, each finding's expert info goes on the
item Wireshark's own Diameter dissector drew for what the finding is about,
in place of the finding's line:

| Finding | Its expert info on |
|---|---|
| about an AVP, or about what a grouped AVP lacks | the `diameter.avp` item spanning exactly the finding's octets in the same data source, found beneath the message's own item; none or two spanning them, it stays on the line; an item of another data source, a copy of the frame's bytes among them, is none |
| about what the message lacks, or within its 20-octet header | the message's `diameter` item, the one item anywhere in the tree of the message's data source, offset and length; a message drawn twice (at the top and inside a tunnel's item) has none, and its experts stay on the lines |

Expert Information then leads to the AVP in Wireshark's tree, and the
packet details show the problem under it. The subtree is as it was: every
finding's line, its fields, the counts and what went unchecked; each
expert info is told once, so Expert Information counts each finding once,
and its filters (`seanchai.violation`, `seanchai.interpreted`, …) match as
before. An AVP Wireshark's dictionary does not read as grouped has no item
for its members, and a message cut short none for the AVP cut, nor its
`diameter` item where Wireshark holds the message back for the rest of
its octets: their findings keep the expert info on the line. The AVP items
are walked once per message, and only for a message with findings; the
plugin asks for `diameter.avp` (`Field.new`), so that tshark's field modes
draw them, only where the tree can be walked. The preference
`seanchai.avp_experts`, on by default, turns it off. Before 4.7 nothing of
this happens.

## Which definition a message is held to

A message is looked up by application id, command code and R bit. If no
document defines the command under that id, definitions that print no id
answer for it, such as RFC 6733's STR, ASR and RAR. A relayed message
(0xffffffff) is looked up under the application its `Auth-Application-Id`,
`Acct-Application-Id` and `Vendor-Specific-Application-Id` AVPs name, where they
name one and all that could name another was read. Where they name several, or
a `Vendor-Specific-Application-Id` does not frame, an id is not 4 octets, or the
capture holds the message in part, it is held to no command, its header and
framing alone are checked, and a request so is not kept for its answer.

Where several documents define one command under one id (TS 32.299, RFC 8506
and OMA's charging document all print CCR in application 4), or one document
prints it for several procedures (TS 29.273's S6b AA-Request, for PMIPv6,
GTPv2 and DSMIPv6 and for MIPv4 FACoA), each is a candidate. The message is
reported against the one it breaks least. Among one document's prints:

1. fewest errors;
2. fewest warnings;
3. fewest breaches of interpreted constraints, which tell its procedures
   apart;
4. most of its AVPs listed by the rule rather than left to `* [ AVP ]`;
5. the first in the document.

Each document's best print is then ranked against the others' by the same
but for the third: whether a document's prose has been read for interpreted
rules says nothing of which document a message follows, and counting them
would hold every message breaking one of TS 29.229's to 3GPP2 X.S0013-006's
print of the Cx command, which is TS 29.229's word for word and reads none.
On a tie the document first in the order the corpus gives the application id
(`Model.precedence`, a dictionary application's `precedence`):

1. the document TS 29.230's registry allocates the id to: TS 29.229 before
   3GPP2 X.S0013-006 for Cx, TS 29.214 before 3GPP2 X.S0013-013 for Rx,
   TS 29.209 before ETSI TS 183 017 and ES 283 026 for Gq;
2. a document before those building on it, counted through one another: one
   building on another names it in its `; Bases:`, is obsoleted by it, or
   re-uses more of its rows than it re-uses of the first's. RFC 7155 precedes
   TS 29.061 and TS 29.561 (NASREQ), RFC 4072 TS 29.561 (EAP), RFC 8506 TS
   32.299 and OMA's (CCR), RFC 6733 TS 32.299, OMA's and oneM2M's (ACR),
   TS 32.299 OMA's, which re-uses 52 of its rows, ETSI ES 283 034 ES 283 035
   and TS 183 059-1 (e4's id, whose rows those re-use), and RFC 6733 TS
   29.234 (the STR, ASR and RAR printing no id);
3. reference order.

The other candidates follow with their counts. A document another candidate's
header obsoletes is none (`; Obsoletes:`): RFC 4005 and RFC 4006, which RFC
7155 and RFC 8506 obsolete.

### Other readings

The plugin cannot tell which procedure a message belongs to, nor which
document it follows, so a breach of one print's interpreted rules would
vanish whenever another print, which holds no such rule, reads the message
cleanly. A candidate with as many errors and warnings as the chosen one,
which lost on interpreted rules, tied with it, or is another document's,
whose interpreted rules the ranking does not count, is another reading of
the message, and its interpreted findings follow the chosen print's, in an
item of their own:

```text
Seanchaí Diameter validation: AAR, 0 errors, 0 warnings, 1 note
    Command: AA-Request (AAR) in TS29.273 section 9.2.2.5.1
    …
    Note: AAR: missing Visited-Network-Identifier, required with MIP6-Agent-Info and not MIP6-Agent-Info/MIP-Home-Agent-Host [TS 29.273 9.1.2.6.1, interpreted]
    …
    Also read as AA-Request (AAR) in TS29.273 section 9.2.2.2.1: 1 note
        [Reference: TS 29.273 clause 9.2.2.2.1, page 183]
        …
        Note: MIP6-Agent-Info: none of MIP-Home-Agent-Address, MIP-Home-Agent-Host, one must be held [TS 29.273 9.1.2.2.1, interpreted]
            Rule of another reading: constraint-members
            [Path in another reading: MIP6-Agent-Info]
            [Reference: TS 29.273 clause 9.1.2.2.1, table 9.1.2.2.1/1, page 163]
            …
    Other definition: AA-Request (AAR) in TS29.273 section 9.2.2.2.1: 0 errors, 0 warnings, 3 notes
```

- Each finding is as the chosen print's are ([Findings](#findings)): on the
  AVP's octets, its path numbered, with its reference and links.
- A finding saying of an AVP instance or body what one of the chosen print's
  says of it, by whatever rule, is left out: the problem is the message up to
  its first comma, so a predicate's `missing Result-Code, required with not
  Experimental-Result` says what an `avp-missing` `missing Result-Code` does.
  Above, the PMIPv6 print's own two rules wanting Visited-Network-Identifier
  are left out. A candidate left with none is no other reading.
- They are told, not counted: `seanchai.errors`, `warnings` and `notes`, the
  `seanchai.finding`, `rule` and `path` fields and the Info column are the
  chosen print's alone. Each finding has expert info of its own,
  `seanchai.other_interpreted`, at Chat, so that Expert Information lists it
  apart from the notes, and `-z expert,note` leaves it out.
- At most three readings are shown, the closest by the ranking first;
  `seanchai.other_more` says how many more there are.

`seanchai.other_reading` filters for messages with one, and
`!seanchai.other_reading` for the rest.

Four preferences, under Protocols, Seanchaí in Wireshark, or with `-o` in
tshark (`-o seanchai.pin:TS32.299`):

| Preference | Effect |
|---|---|
| Pinned documents (`seanchai.pin`) | comma-separated references; where one defines the command, only it is a candidate |
| Note AVPs only `* [ AVP ]` admits (`seanchai.wildcard_notes`) | a note for each AVP the rule does not list; off by default |
| Explorer address (`seanchai.explorer_url`) | the explorer site the references link to (see [References](#references)); empty for no such links |
| Expert info on Wireshark's own AVP items (`seanchai.avp_experts`) | each finding's expert info on the AVP's own item ([Expert info on the AVP](#expert-info-on-the-avp)); on by default; no effect before Wireshark 4.7 |

## References

Each finding's line ends in where the rule it reports is written, in short
([Findings](#findings)), and says it in full beneath: the
document, clause, table and page, as `TS 29.061 clause 16a.5, table 9a, page
129`, with a link to the publisher's copy there and one to the explorer site
at that clause. The command line has the same for the command's definition.
The explorer link starts at the `seanchai.explorer_url` preference, read as
each packet is dissected, so a mirror of the site needs no new plugin; the
publisher's link does not depend on it.

| Finding | Cites |
|---|---|
| a flag rule (`flag-must`, `flag-must-not`, `flag-should-not`, and each with `-preferred`) | for M and P, the row the cell asked at that place rests on ([Optional AVPs](#optional-avps)): the command's document's AVP table or re-used row, the clause a registry entry cites, the document deferred to, or the defining one; for V, a row whose cell states that rule for that bit, from the reading's document (its AVP table, then its re-used table's M-bit column), the document completing the flags, or the defining one: its table's clause, or the cited clause; the line ends in the document and table. RFC 6733 section 4.1.1 for V under Must not on an IETF AVP no row places, and the reading's clause for any other rule no row states; with none, the line ends in the reading's document |
| an AVP missing, too often, out of place or not allowed; a note on `* [ AVP ]` or a name the corpus cannot complete | the command's ABNF, or the answer-message's; inside a Grouped AVP, its rule |
| an Enumerated value undefined, reserved or void | the Enumerated AVP's clause |
| a Result-Code or Experimental-Result-Code no document defines | that AVP's clause, RFC 6733 section 7.1 or 7.7 |
| bits no document names | the AVP's first bit table |
| the header's P bit | the command's ABNF, whose header prints PXY or not |
| the header, the AVP framing, the P bit of an AVP, an unknown AVP with the M bit | RFC 6733 section 3, or 4.1 |
| data formats | RFC 6733 section 4.2 (the integer and float types) or 4.3.1 |
| the E bit | RFC 6733 section 7.1.3 for a protocol error without it, 7.1.4 for a transient failure with it, 7.2 for a success or informational answer with it |
| an interpreted constraint | the clause its quotes were read from, and the table where they are an information element's description |

An unknown command or AVP cites nothing: no document defines it.

The publisher's link opens a PDF at the page (`#page=N`) and an RFC at its
section in rfc-editor.org's HTML rendering (`#section-7.2`), a 3GPP2
transcription's PDF too, whose pages are the PDF's page indexes; oneM2M's
document is a member download, linked as it is. The explorer link is
`#<file>/<clause>?name=<name>`, the `.dad` file's stem as the explorer names
it.

Every reference has an explorer link while the preference is set. Where the
cited clause is a section of RFC 6733 the corpus places nothing in, the link
goes where the explorer has something to show, and the Reference and
Specification lines still cite the rule's section:

| Finding | Explorer link |
|---|---|
| a data format, the AVP's framing or P bit | the AVP's defining clause, with its name, where its type is stated |
| the header, the E bit | the command's definition, as the command line's |
| anything else, or a case above with nowhere to go | the cited document (`#<file>`) |

The tree then says where the link goes, the field's value staying the URL:

```text
[Reference: RFC 6733 section 4.3.1, page 44]
[Explorer: Destination-Host, RFC 6733 section 6.5: https://sliva0.github.io/seanchai-explorer/#rfc6733/6.5?name=Destination-Host]
```

An unknown AVP with the M bit, which no document defines, links to
RFC 6733 itself; an unknown command or AVP has no reference and no link.

Wireshark's Lua API cannot mark a field as a URL, as a C dissector's
`proto_item_set_url` does (up to 4.7 at least), so the links are plain string
fields: copy one with Copy, Value.

## The marked lines

Two lines near the top of the plugin are a stable contract, for a tool that
reads or edits the file as text without parsing Lua, such as a page offering
it for download:

```lua
-- seanchai:versions seanchai 0.2.0, corpus 2026.11.11
local EXPLORER = "https://sliva0.github.io/seanchai-explorer/" -- seanchai:explorer
```

The file is UTF-8 with LF line endings on every platform, Windows included:
no line ends in a CR. It holds exactly one line matching
`^local EXPLORER = "[^"\\]*" -- seanchai:explorer$`, and the plugin takes the
`seanchai.explorer_url` preference's default from it. A tool may rewrite this
one line, keeping its form, to set another default address or `""` for none;
the address may not hold a double quote, a backslash or a line break, which
`--explorer` refuses. Everything else in the file is generated: do not edit
it.

The versions line names the library and corpus versions the rules came from,
as the `seanchai.corpus` field does; a corpus read with `--corpus` is
`unversioned`. `seanchai.wireshark.EXPLORER_LINE` and `VERSIONS_LINE` match
the two lines.

## Fields

| Field                | Holds                                                 |
|----------------------|-------------------------------------------------------|
| `seanchai.command`   | the definition the message was held to                |
| `seanchai.document`  | its document, as `TS29.272`                           |
| `seanchai.section`   | its clause                                            |
| `seanchai.form`      | the command's body, or the answer-message it took     |
| `seanchai.errors`    | how many findings are errors; `warnings`, `notes`     |
| `seanchai.finding`   | one finding's line, on the octets it is about         |
| `seanchai.rule`      | the finding's kind, as `avp-missing` or `flag-must`   |
| `seanchai.path`      | the AVP or body it is about, from the message's top   |
| `seanchai.element`   | an element's finding: the element, where it was read  |
| `seanchai.candidate` | another definition, with its counts                   |
| `seanchai.other_reading` | another definition the message is read as besides ([Other readings](#other-readings)) |
| `seanchai.other_finding` | a finding of that reading; `other_rule`, `other_path` as `rule` and `path` |
| `seanchai.other_more` | how many more other readings there are than are shown |
| `seanchai.corpus`    | the seanchai and corpus versions the rules came from  |
| `seanchai.reference` | where a finding's rule, or the command, is written    |
| `seanchai.cited`     | that document, as `TS29.061`                          |
| `seanchai.url`       | the publisher's copy at that place                    |
| `seanchai.explorer`  | the explorer site at that clause                      |
| `seanchai.request_frame` | the request an answer was read against            |
| `seanchai.request_missing` | how many rules on the request went unchecked, the request not in the capture, or another application's |
| `seanchai.untyped`   | how many rules went unchecked, the type of a value they read not known ([What is not read](#what-is-not-read)) |
| `seanchai.unchecked` | how many rules and flag cells were not checked ([What is not read](#what-is-not-read)) |
| `seanchai.unchecked.reason` | one reason and its count, as `untyped: 2`: `truncated`, `unframed`, `deep`, `failed`, `untyped`, `unreadable`, `codec`, `request-unavailable`, `request-incomplete`, `flag-scope` |

The findings are expert info too ([Findings](#findings)), on the AVP's own
item from Wireshark 4.7 on ([Expert info on the AVP](#expert-info-on-the-avp)).

## Testing

`tests/test_wireshark_validator.py` runs `core.lua` under each of `lua5.1`,
`lua5.2`, `lua5.3` and `lua5.5` found on PATH, over messages it encodes, and
the generated plugin under `tshark` over a capture of them, with the
preference set and the marked line rewritten, holding each finding's
numbered path to its instance and its octets, and its expert info's, to the
AVP Wireshark's own Diameter tree draws. Under a
tshark that can walk the tree (4.7 and later) it holds each expert info to the
item it belongs on, five grouped AVPs deep, on the second of two instances,
for a member's absence on its grouped AVP, for the message's and its header's
on the `diameter` item and for a message cut short, and, with the preference
off or under an earlier tshark, to the finding's line. CI installs no tshark,
so these run where one is installed ([development](development.md#tests)).
`tests/test_vectors.py` runs it over the [test
messages](consumers.md#test-messages) of every application, each built as
`seanchai vectors --application` builds it and read against its own print (its
document and clause pinned): every valid one draws no error, warning or note of
an interpreted rule and every negative one exactly the finding it expects under
each Lua, an interpreted rule's as `seanchai.interpreted` under tshark, and a
synthetic document's request and answer pairs, each answer read against its
request in the core and paired by the plugin in a capture, and left unchecked
without it. The validator's tests hold an S6b AA-Request's other reading, its
findings, their octets and fields, and its Chat expert info, under each Lua and
tshark, the message held to TS 29.273's print before another document's printing
the command alike with no interpreted rules and to that one after it, and a Cx
UAR breaking TS 29.229's clause 5.3 held to TS 29.229 under tshark. The vectors
of an obsoleted document, 242 of RFC 4005 and 79 of RFC 4006, are left out of
the check: the plugin holds their commands to the newer document's prints, RFC
7155's and RFC 8506's, the obsoleted prints no candidates.
`tests/test_application_rules.py` holds what is said of an AVP a `* [ AVP ]`
admits, by its code and vendor, kind of rule by kind, and `tests/test_unread.py`
what is not read. `tests/test_conformance.py` holds the core to cases whose
verdicts a person wrote from the specifications' text
(`tests/conformance/README.md`), and `tests/test_metamorphic.py` to properties
relating its own judgements ([development](development.md)). All skip what is
not installed, but CI requires `lua5.1`, and a release `lua5.1` and `lua5.5`
([development](development.md#releases)).
