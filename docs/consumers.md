# Consumers: the model and the integrations

`seanchai` needs Python 3.12 or newer. With the corpus installed, every
snippet here runs as it stands:

```sh
pip install "seanchai[corpus]"
```

## Recipes

### Generate a dictionary

`Model.reached` gives one entry per `(vendor-id, code)` that applications,
commands or error answers reach, at any depth, whichever document defines
it. Cx's commands reach RFC 6733's `Destination-Host`, which no table of TS
29.229 lists. An entry holds the defining document's reading, every distinct
reading met with the member paths it is met at, the value tables met with it,
the result codes of the documents the walked document's `; Bases:` name, but
not of theirs in turn (TS 29.273's S6b answers carry RFC 5778's
DIAMETER_SUCCESS_RELOCATE_HA, and TS 29.215's S9 answers TS 29.212's codes),
the defining reading's result codes, which a reading listing codes of its own
sets aside (TS 29.212's Result-Code carries its clause 5.5 in place of RFC
6733's 7.1, which Gx's answers carry too), and `conflicts`, the fields in
which those readings disagree. `Member.avp` stays the reading at each member.

```python
import seanchai
from seanchai.corpus import Corpus
from seanchai.model import AvpFlag, Enumerated, Grouped, Model

corpus = Corpus.installed()
model = Model.build(corpus)
(cx,) = model.applications("TS 29.229", application_id=16777216)
# What Cx's answers hold in place of their bodies when the E bit is set.
error_answer = model.answer_message("TS 29.229")

# Record both versions: the generated output depends on both.
print(f"# seanchai {seanchai.__version__}, corpus {corpus.version}")

for command in cx.commands:  # request and answer, paired by code
    for message in (*command.requests, *command.answers):
        # `< >` is a fixed position, `{ }` required and `[ ]` optional.
        print(message.abbreviation, message.command_code, message.is_request)
        for member in message.avps:
            print(" ", member.name, member.rule.presence, member.max_occurs)

for member in (*cx.walk(), *error_answer.walk()):
    if member.hole is not None:
        # A name the corpus cannot complete; the hole says what it lacks.
        print(f"# skipped: {member.hole}")
    # Neither avp nor hole: the `* [ AVP ]` wildcard, grammar and not an AVP.

for entry in model.reached(cx, error_answer):
    avp = entry.readings[0].avp
    if entry.conflicts:
        # The readings met disagree, as where a citing table sets other
        # flags: a backend keeping one per AVP chooses here.
        for met in entry.readings:
            print("#", avp.name, met.avp.read_through, met.paths[0])
    rules = avp.flag_rules
    # M is in Must, May or Must not; or RFC 6733 leaves it to the application.
    open_m = AvpFlag.MANDATORY in rules.application_defined
    mandatory = "app" if open_m else AvpFlag.MANDATORY in rules.must
    print(avp.vendor_id, avp.code, avp.name, avp.basic_type, mandatory)
    if isinstance(avp, Grouped):
        print("  holds", [member.name for member in avp.members])
    elif isinstance(avp, Enumerated):
        print("  values", len(avp.values))
    for table in entry.value_tables:  # result codes, bits, this Cx's features
        print(" ", table.kind, table.reference, len(table.rows))
```

Under `UndefinedPolicy.SUPPLY` a supplied definition is a reading like any
other, its `supplied` naming the source ([undefined names](#undefined-names)).
`seanchai dictionary` writes the same as JSON
([the dictionary](#the-dictionary)).

### Look up one AVP

`definition` returns the defining document's reading of a name or a
`(vendor-id, code)`. `readings` returns every reading, because a citing
document's table can change the flags, and its interpretations add rules of
its own. `Avp.read_through` names the document whose table or reading did.

```python
from seanchai.model import Model

model = Model.installed()

avp = model.definition("Session-Id")
print(avp.identity, avp.data_type, avp.defined_in, avp.flag_rules.to_dict())

for reading in model.readings("Session-Id"):
    print(reading.read_through, reading.flag_rules.to_dict())

# As one document means it, which is the reading its commands hold:
print(model.resolve("TS29.229", "Session-Id"))

# A name two AVPs claim raises `ModelError`; ask by identity instead.
print(model.definition((45687, 1008)))
print(len(model.readings((0, 110))))  # RFC 4590's Digest-Qop, read two ways
```

### List an application's commands

```python
from seanchai.model import Model

model = Model.installed()

for application in model.applications("TS 29.212"):
    print(application.name, application.application_id, application.clause)
    for message in application.messages:
        kind = "request" if message.is_request else "answer"
        print(" ", message.abbreviation, message.command_code, kind)
```

## Without Python

An installed `seanchai[corpus]` answers from the command line, with no
checkout and no downloads:

```sh
seanchai show Session-Id          # the defining document's reading, and others
seanchai show 10415:601 --json    # by VENDOR:CODE
seanchai show Session-Id --document TS29.229   # as one document reads it
seanchai commands TS29.229        # code, request or answer, id, document, section
seanchai commands --application 16777216 --json
seanchai dictionary -o cx.json --application 16777216
```

`show --document REF --version V` reads an older copy of that document the
corpus holds. With `--json`, `show` and `commands` print the shapes
`dictionary` writes. All three are pydantic models in `seanchai.dictionary`,
under one `format_version`; `dictionary.json_schema()`, which
`seanchai dictionary --schema FILE` writes, describes them.

All three read the installed corpus, or with `--corpus PATH` (repeatable)
another. `--with PATH` (repeatable) reads your own `.dad` files beside it:
proprietary AVPs and commands. Such a file names a private document, its
`; Vendor-ID:` your vendor's and `; Bases: RFC6733` giving the base
protocol's AVPs:

```dad
; Specification: Private ACME-HSS
; Version: 4.2
; Vendor-ID: 99999
; Bases: RFC6733


; Type: Message
; Name: ACME-Probe-Request, APR
; Section: 1
<ACME-Probe-Request> ::= < Diameter Header: 9999, REQ, 4242 >
        < Session-Id >
        { ACME-Token }
        [ ULR-Flags ]


; Type: AVP Table
; Section: 2
; Columns: Name   Code   Type          Must   May   S.not   M.not
ACME-Token        1      OctetString   M,V    -     -       -


; Type: Reused AVPs
; Section: 2
; Columns: Name   From
ULR-Flags         TS29.272
```

Another of your files cites it as `Private-ACME-HSS`. A private document
follows no release, so `TS29.272` means the copy of the release read, the
newest by default.
`seanchai dictionary --with acme.dad --application 4242` then holds
ACME-Probe-Request, `ACME-Token` as `99999:1` and TS 29.272's `ULR-Flags`.
Over another corpus, or with `--with`, holes the corpus's record does not
list are allowed and listed in the output.

### The dictionary

`seanchai dictionary -o FILE` writes one compact JSON file with sorted keys.
The same corpus and options give the same bytes.

| Option | Keeps |
|---|---|
| `--document REF` | that document's applications; alone, also every AVP its tables list |
| `--version V` | with one `--document`, that held version of it |
| `--application ID` | that application's commands and the AVPs they use |
| `--strict` | nothing, and exits 1, if the selection reaches a hole |
| `--policy` | what becomes of [undefined names](#undefined-names): `hole` (default), `drop`, `placeholder` or `supply` |
| `--supply SIDECAR.dad` | the sidecar `--policy supply` reads |
| `--alias NAME REF TARGET` | for `--policy supply`, reads the undefined `NAME` as `REF`'s `TARGET` (`model.Alias`) |
| `--wireshark DIR` | each AVP's `wireshark_name` from Wireshark's dictionary |

`--document`, `--application`, `--supply` and `--alias` repeat. Every field
is always written, null or empty where it says nothing.

```text
format_version     2, changes when a reader would have to
seanchai_version, corpus_version, undefined_policy, strict
documents, version, application_ids   what was selected; no ids is every application
resolved[]         reference, version: every copy the output was read from
vendors[]          vendor_id, name, source, for each vendor id used
applications[]     id, reference, version, application_id, clause, name,
                   stated_in, precedence, commands[], pairs[], marks[]
  commands[]       name, abbreviation, command_code, is_request, flags,
                   application_id (on the wire), header_application_id,
                   defined_in, section, members[], dropped[], walk[],
                   answer_message
    elements[]     name, category, avps, either, printed, within, parents,
                   reference, version, section, table, page: its information
                   elements
    constraints[]  as constraints[] below: what its document read of its
                   members
    result_codes[] name, value, vendor_id, defined_in, reference, version,
                   section, table, page: the codes a table of its result
                   codes lists
  pairs[]          command_code, requests[], answers[]: indexes into commands
  marks[]          name, avp, table, section, marks: what the application's
                   tables mark about the names it reaches
answer_messages[]  id, defined_in, defined_version, section, read_through,
                   version, members[], dropped[], walk[], constraints[]
avps[]             id, defining, kind (plain, grouped, enumerated), name,
                   vendor_id, code, data_type, basic_type, flag_rules,
                   may_encrypt, defined_in, version, section, read_through,
                   completed_by, across_releases, supplied, wireshark_name,
                   members[], dropped[], values[], values_source
holes[]            id, name, reference, version, missing, what it does state,
                   recorded (the reason)
value_tables[]     kind (result-codes, bits, features, values), avp, avp_ids,
                   applications, reference, version, vendor_id, section, page,
                   table, application, feature_list_id, rows[]
constraints[]      interpreted, avp, avp_ids, command, application_id,
                   command_section, request_section, within, reference,
                   version, section, table, page, versions,
                   quoted_from_pdf, messages, within_path,
                   readings[]: quotes, rules[], partial
conflicts[]        vendor_id, code, defining, fields, obsolete,
                   readings[]: avp, obsoleted_by, paths[]
```

- A member has `name`, `presence` (`fixed`, `required`, `optional`),
  `min_occurs`, `max_occurs` (null is unbounded) and `kind`. Kind `avp` names
  an `avps[].id` in `avp`; `hole` names a `holes[].id` in `hole`;
  `placeholder` holds its block; `wildcard` is the `* [ AVP ]` line. `alias`
  is set for a `model.Alias`. A command's own member has `elements`, indexes
  into the command's `elements[]` mapping it; a grouped AVP's member has
  none.
- `walk` lists every AVP `id` the command reaches, at any depth.
- `precedence` is where the application's document stands among the
  corpus's documents printing commands under its `application_id`, 0 first
  (`Model.precedence`): a checker holds a message that two documents' prints
  of its command read alike to the first's, as the Wireshark plugin does
  ([wireshark-plugin.md](wireshark-plugin.md#which-definition-a-message-is-held-to)).
- An AVP `id` depends on the reading and the corpus, never on the selection
  (`dictionary.avp_id`). The defining document's reading, `defining`, is
  `vendor:code`. Another adds `@` and the document it is read through, then
  ` in DOCUMENT` where it is defined elsewhere and ` via DOCUMENT` where a
  citation outside the citing document's release reached it:
  `0:110@TS29.229 in RFC4590`, `10415:600@TS29.229 via TS29.234`. An older
  copy is spelled with its version, `TS32.299 V11.20.0`.
- `basic_type` is the RFC 6733 section 4.2 format `data_type` is carried in,
  `OctetString` for a `DiameterIdentity`. `may_encrypt` is the Encrypt cell
  of the table giving the flag rules, null where it prints none.
- `values[]` entries have `kind` (`value`, `reserved`, `void`,
  `vendor-specific`), `name`, `value`, `first`, `last` and `description`. No
  dictionary may assign a `reserved` or `void` value.
- `dropped` lists what `--policy drop` removed, each naming its hole.
- `answer_message` names the `answer_messages[]` entry an answer takes with
  the E bit set ([error answers](#error-answers)); it is null for a request.
  That entry's `id` is `read_through/defined_in:section`, as
  `TS29.272/RFC6733:7.2`, an older copy spelled with its version;
  `defined_version` is the version of the copy of `defined_in` a base
  resolved to where that is an older one, and `version` `read_through`'s.
- An application's `id` is `reference/clause/application_id`, `-` for no id.
- `value_tables[]` holds the tables of every reading the selection reaches and
  those the application's document prints for the names it reaches, as
  `Model.reached` gives them: S6a holds RFC 6733's result codes and TS 29.273's
  `Emergency-Services` bits, Gx RFC 6733's codes beside TS 29.212's own, and an
  application those of the documents its document's `; Bases:` name, S6b RFC
  5778's. A features table is kept only for the applications whose feature list
  it numbers, since `Feature-List` means other features on each interface;
  `applications` names them, and `avp_ids` the readings carrying the table.
  Without `--application`, the documents' own tables are all kept. A row has
  `name`, `value`, a result code's own `section`, and a feature's `mark` (the
  M/O column).
- `conflicts[]` lists each identity the output reads two ways that disagree
  in a field a codec stores (`fields`: `flag_rules`, `may_encrypt`,
  `data_type`, `members`, `values`, `name`), each reading with the paths it
  is met at: `application` (null in an error answer), `command`, `section`
  and the member `names` down to it. A backend storing one flag rule per AVP
  chooses there. A reading's `obsoleted_by` names the documents of the corpus
  whose headers obsolete the one it is defined in or read through
  (`; Obsoletes:`); a conflict is `obsolete` when the other readings agree,
  so that only an obsoleted document dissents, as RFC 4005's `NAS-Port`
  against RFC 7155's. Such conflicts stay listed, since an application whose
  document cites the obsoleted RFC (TS 29.061 builds on RFC 4005) means that
  reading; a backend following the current documents skips them.
- `constraints[]` holds the interpreted constraints on the AVPs the output
  reaches, wherever the reading document reads them (`within` null) or as
  members of a grouped AVP (`within` its name), `application_id` the
  application whose messages it holds in, where it holds in one only, which
  a dictionary of other applications leaves out, each naming the readings
  carrying it in `avp_ids`: the AVP's own, or the grouped AVP's. A command's
  `constraints` are its members', `avp_ids` the members of that name. A
  member a block within a grouped AVP the output reaches names, and no body
  it reaches prints, is among `avps`, its document's reading: RFC 8582's
  OC-Maximum-Rate within RFC 7683's OC-OLR, which every application's
  OC-OLR admits through its `* [ AVP ]`. So is an AVP a rule is on or reads
  that a body admits only so, an `<answer-message>`'s among them, a command's
  document's reading or a grouped AVP's block's own (RFC 6733's
  Redirect-Host-Usage, which its rules on every answer read), those a
  `@message/` path names too, where a command reaching the block admits
  them so, its own reading kept where it names them, and the rules on each
  such AVP and its members. A dictionary of some applications holds what
  their commands reach alone: the Wireshark plugin of an application is
  written from the whole corpus's.
  A command's constraint with both `command` and `within` holds on a path
  within it: `within_path` names the grouped AVPs from the command's top
  level down to `within`, the last, and `avp_ids` the AVP's readings as a
  member of it, by name or, where the body admits it only through its
  `* [ AVP ]`, the reading the command's document gives the name;
  `within_path` is empty on every other constraint.
  `interpreted` is always true: a person read them in the clause's prose
  ([below](#interpreted-constraints)); `quoted_from_pdf` is true for a hand
  transcription's, its quotes held to the text of the PDF the document was
  copied from, there being no extracted source. A reading's `partial` is
  true where its quotes state more than its rules check, a reader's note
  that checks nothing. A rule has `kind` and the
  fields its kind uses, the others null or empty: a length's `unit`, `low`
  and `high`,
  a range's `low` and `high`, exclude's `values`, its items, an encoding's
  `codec` and
  an `element`'s `document`, `clause` and `element`, with `element_entry`,
  the element registry's entry for it or null where it has none (`title`,
  `check` in words, `depth`, `unchecked`, what it leaves and why, and
  `sources`, each `document`, `edition`, `clause` and `where`;
  [constraints.md](constraints.md#elements)), an `ip-filter`'s `filter`,
  its further restrictions or null where it has none (`direction`, `in`,
  `out` or null for either, and `source` and `destination`, each the
  `keywords` its address may be, of `any` and `assigned`, and the form of
  its `ports`, `ports`, `port-or-range` or `port`;
  [constraints.md](constraints.md#codecs)), a predicate's
  `conditions`, alternatives each a list of conditions that must all hold,
  a default's `value`, a bits rule's `relation` and `bits`, a members rule's
  `relation` (`at-least-one`, `only`, `at-most-one`, `exactly-one`), `members`
  and `conditions`, empty where it always holds, a values rule's `values`, its
  items, and `conditions`, empty where it always holds, an occurs rule's
  `low`, `high` (null for no bound) and
  `conditions`, empty where it always holds, a members total rule's `low`,
  `high` (null for no bound) and `conditions`, as an occurs rule's, a flag
  rule's `avp_flag` (`M`),
  `relation` (`set`, `clear`), `deep` and `conditions`, and an equals rule's
  `reference`; a length, range, exclude, encoding, bits or equals rule has
  `conditions` too, those after its `if`, empty where it always holds, and
  a differs, at-most, at-least or below rule its `reference` and
  `conditions`, as an equals rule; a reference and a condition carry
  `count`, true for `count(PATH)`, how many AVPs the path names, false
  otherwise, and `where`, its instance selectors, each `{"step", "tests"}`,
  the index of the step and conditions on that step's members, `[]` where
  it has none, written on every one;
  `unique`, `absent` and `present` have none. A condition names its AVP by
  `root` and `path`: `path` the names from the constraint's scope down to it,
  through the grouped AVPs it names, `root` null for a sibling or `request` for
  a member of the request the answer answers, printed at the constraint's
  `request_section`; it has `value` (a number, a name, an octet literal,
  or a reference, `root` and `path`, to the AVP whose value it tests
  against), `values` (an `in` list, one of whose items it holds, empty for
  any other test) or `bit`, or none of them for presence, and `negated`,
  true where it must not hold. An item is a number, a name, a range
  `{"low": 5000, "high": 5999}` of the numbers from `low` to `high`, `high`
  null for no bound, or an octet literal `{"text": "EAP-AKA", "hex": null,
  "starts": false}`, `text` the UTF-8 octets of its characters or `hex` its
  octets in lower-case hexadecimal, the other null, `starts` true where a
  payload beginning with those octets meets it. A reference is the same `root`
  and `path`. `root` `@message` starts the path at the top level of the
  message holding the AVP, whatever the scope, and `@header` names one
  field of that message's header in `path`: `R`, `P`, `E` or `T`, a flag,
  whose condition has no `value`, `values` or `bit` and holds where it is
  set, or `Application-ID` or `Command-Code`, the numbers the wire carries,
  whose condition has `value` or `values`, integers and ranges. Every
  number is a JSON integer written exactly, and one may reach 2^64 - 1
  (an Unsigned64's bound) or -2^63: a JavaScript reader must not read an
  integer above 2^53 as a `Number`, which rounds it, and the explorer
  shows a rule from its line's text.
- `resolved` lists each document copy an AVP, hole, table, application or
  error answer of the output comes from, cited copies included: the copy of
  the document printing an error answer that its base resolved to.

### One AVP

`seanchai show NAME --json` prints a `dictionary.Lookup`, indented:

```text
format_version, seanchai_version, corpus_version, undefined_policy
avp                the id of the reading asked for
avps[]             that reading first; then the identity's other readings, by
                   id; then every AVP their bodies name, at any depth
holes[]            what their bodies name and the corpus cannot complete
value_tables[]     those of the identity's readings, each with its avp_ids
constraints[]      those of the identity's readings, each with its avp_ids
```

Entries have the dictionary's shapes and ids, and every id a member names is
in the output.

```json
{
  "format_version": 2,
  "corpus_version": "2026.11.12",
  "undefined_policy": "hole",
  "avp": "0:110@TS29.229 in RFC4590",
  "avps": [
    {"id": "0:110@TS29.229 in RFC4590", "defining": false,
     "name": "Digest-Qop", "read_through": "TS29.229", "...": "..."},
    {"id": "0:110", "defining": true, "name": "Digest-Qop",
     "read_through": "RFC4590", "...": "..."}
  ],
  "holes": [],
  "value_tables": [],
  "...": "..."
}
```

### What changed

`seanchai diff OLD NEW` compares two versions of a document as a stack sees
them: two `.dad` files, each read in the installed corpus (or `--corpus`) in
place of its copy, or two corpus directories. Extract an older version into
a scratch directory first
([development.md](development.md#version-upgrades)):

```sh
seanchai corpus download --spec TS29.272 --version 18.6.0
seanchai corpus regenerate --spec TS29.272 -o old \
    --manifest specifications/versions/TS29.272/18.6.0/manifest.json
seanchai diff old/3gpp/rel-18/29272-i60.dad NEW.dad
```

```text
TS29.272 18.6.0 -> TS29.272 18.7.0: 0 breaking, 0 compatible, 16 editorial

editorial
  element-renamed    TS29.272 16777251/ULR element Supported-Features:
    Supported Features (See 3GPP TS 29.229 [9]) -> Supported Features (See
    TS 29.229 [9])  [document, TS29.272 5.2.1.1.1]
```

Commands match by application id, command code and direction, AVPs by
`(vendor-id, code)` and their reading: the dictionary's `id` with the
document defining it, and also any reading of the other side read through
the same copies, as Release 18 spells `TS29.061 V19.1.0` the copy Release
19 spells `TS29.061`. A reading on one side alone is removed or added, one
whose defining document changed too. Members match by the AVP they name; one
naming another reading of it, not one copy spelled two ways, is a
`member-removed` and a `member-added` with the `reading` field, each naming
its reading's `id`. Values and table rows match by number, information
elements by the AVPs they map to. A changed name is a rename.

A statement of a document, an interpreted constraint or a hole, matches
first by the copy stating it: a copy both sides read is compared with
itself, each side's newest copy with the other's where the document moved
version, and any other copy, as one a pinned citation stops reading, with
nothing. Within that an interpreted constraint matches by its AVP and scope,
then by its clause and readings, the readings in any order, then so that
the blocks paired share the most quotes and rules, so that two blocks on
one AVP from two clauses are two constraints. A command's own blocks are
compared with its body, whatever its name or clause, and an
`<answer-message>`'s body and the rules of every answer it alone carries
with its own. A command or application removed or added reports its own
rules too. Each rule, a reading's quotes and its `partial` is a change of
its own: a rule turned into another within its reading is
`constraint-changed` with the `rule` field, a rule moved to another reading
of its block one `constraint-changed` with the `reading` field, `before` and
`after` each `{"quotes": [...], "rule": {...}}`, and a reading added or
removed its rules, its quotes and its `partial`. A hole matches by document,
name and copy; one changing in place is a change per field it no longer or
newly misses (`hole-removed` or `hole-added` with the `requirement` field)
and per type or flag rule it states (`avp-type`, `avp-flags`), one naming
another code or vendor removed and added. Each change has an impact:

| Impact | Changes |
|---|---|
| `breaking` | a command, required member, AVP, value or row removed; a required member added; a member naming another reading; presence, occurrence or the order of fixed members changed; the M or V bit's rule, the basic type, the command flags changed; a value voided; a result code's number or vendor changed; an information element's category to or from M; an interpreted rule turned into another; a hole reached, or a field a hole newly misses |
| `compatible` | a command, optional member, AVP, value or row added; a derived type over the same basic type; another flag's rule; a category changed between any two but M; an interpreted rule read or dropped, or turned into a `text-only` one; a hole closed, or a field a hole no longer misses |
| `editorial` | a rename; a value's description, the reference its values are defined by; the Encrypt cell; an element added or removed beside the ABNF; a result code a table lists added or removed; a `text-only` rule, a quote or a reading's `partial`; a rule moved from one reading of a block to another |

Every change names the command paths it affects, down from the command
(`S6a/ULR > Subscription-Data > AMBR`), through an answer's
`<answer-message>` after them (`S6a/ULA error answer > Failed-AVP`), a
command's rule those of its command, and where each side states it: the
document, the copy's version and the clause. Where
both files have their raw mirror beside them, a `raw/` tree as
`corpus regenerate -o` writes, or both corpora theirs, each change says
where it comes from: `document` where the raw files differ the same way and
the version moved, `extraction` where they differ and it did not,
`corrections` where they agree. A hole closed and the reading closing it
are reported each.

An AVP change's `subject` is the AVP's name and its reading's dictionary
`id`, and its `old` and `new` locate the document defining that reading at
its copy; a field another document states, as the flags and Encrypt cell
of a row a citing table completes (`Avp.completed_by`), is located in that
document, its clause null. `format_version` stays 1 across this: the fields
and their types are unchanged, but a subject that named the identity alone
(`Experimental-Result (0:297)`) for a reading another document defines now
names the reading, and its location, which named the document reading it,
names the one stating the field. 3GPP2 X.S0013-013's reading of RFC 6733's
Experimental-Result, its Encrypt cell changed:

```json
{
 "kind": "avp-encrypt",
 "subject": "Experimental-Result (0:297@RFC6733 in 3GPP2-X.S0013-013)",
 "old": {"reference": "RFC6733", "section": null, "version": null},
 "paths": ["Rx/AAA > Experimental-Result", "..."],
 "...": "..."
}
```

#### What the diff does not see

- An interpreted rule's impact follows its form, not its meaning: a rule
  read is compatible though it tightens the check, and one turned into
  another breaking though it relaxes it (`exclude 1, 2` to `exclude 1`).
- A range of values changing is compatible whichever way it moves, a
  vendor-specific range narrowed included.
- Two spellings of one condition compare as two rules, but for the
  alternatives testing one AVP for a value and the order of the tests
  `and` joins.
- An AVP, command or value table whose code, application or AVP changes is
  removed and added, not renamed, and so is a reading whose defining
  document changes.
- An unchanged block whose clause is renumbered shows no change, and one
  whose clause and readings both change is paired with the block it shares
  most with, which may not be the one its author moved.
- A member naming another reading is breaking without the two readings
  being compared; their own changes are the AVPs'.
- A hole's recorded reason, its clause and its origin are not compared.

`--json` prints a `diff.Diff`, keys sorted, and `--schema FILE` writes its
JSON Schema. From Python, `seanchai.diff.diff(old_model, new_model,
documents=..., raw=(old_raw_corpus, new_raw_corpus))` returns it,
`diff.compare` compares two dictionaries, and `diff.overlay(corpus, files)`
reads a file in place of a corpus's copy.

### Test messages

`seanchai vectors -o FILE.json` writes test messages for a stack's own test
suite, per command of the selection (`--application`, `--document`):

- `minimal`: the fixed and required members only, a grouped AVP filled the
  same way at any depth;
- `maximal`: every optional member too, a repeatable one twice;
- `negative`: one per rule broken, each from the minimal or maximal message
  with one thing changed: a required AVP missing, an AVP once too often, a
  fixed AVP out of place, the M bit clear where its print must set it, the V bit
  set on an IETF AVP, a reserved or void Enumerated value, a bit or an
  Unsigned32 value of a `values` table no document names, UTF-8 that is not,
  an integer of three octets, an AVP the rule does not admit where it has
  no `* [ AVP ]`, an answer with the E bit and a Result-Code that is no
  protocol error, and each interpreted constraint the
  plugin checks: a length, a range, an excluded value, a codec's layout,
  another document's element as the element registry checks it, a rule on
  bits, a predicate on a command's own member or a grouped AVP's, a
  members, unique or values rule, an AVP an `absent` rule keeps out or a
  `present` rule wants, a count an `occurs` rule forbids, and an answer's
  rule on its request.

Each vector names its print, `document` and `section`, and a negative
breaks a rule of that print: a checker reads it against that print (the
Wireshark plugin's tests pin both), though another print of the command,
of its document or another's, may hold no such rule (TS 29.273's two S6b
AA-Answers, STa's and SWd's Diameter-EAP-Answer). Every AVP's M and P bits
are those the resolved rule set (`seanchai.ruleset`) holds the AVP to at its
place in that print: set where a row of the print's document requires it,
clear where one forbids it or advises against it, else as the AVP's
definition sets M ([wireshark-plugin.md](wireshark-plugin.md#optional-avps)).
A rule holding in every answer or request is held where the rule set
attaches it to the print. Vectors are a coverage and regression net, not an
oracle: what a negative expects is what the vectors' builder broke, the
conformance cases saying what the texts ask. One whose
breaking value breaks a predicate on a path to it too is listed in `skipped`.
A value rule
of a member is broken at that member's own place, another AVP of its
reading and value elsewhere left as it is (TS 29.273's PDN-Type in
TWAN-Connectivity-Parameters beside APN-Configuration's). A sibling's
condition restricting the values of an AVP the message holds more than once
is broken on one instance, the others left out where its body lets them
be, so that a checker reports one (TS 29.214's AAR, its Specific-Actions
beside an UPDATE_REQUEST, clause 5.3.13).
A condition naming a value of an integer AVP's `values` table holds as that
table numbers it, as the plugin reads it (TS 29.128's CMR, its
Connection-Action CONNECTION_ESTABLISHMENT, an Unsigned32's 0).
A `values` rule on a Result-Code is broken by another code a document
numbers, so that its negative draws no warning of an unnamed code beside it
(TS 29.128's TDA, its Result-Code DIAMETER_SUCCESS beside TDA-Flags'
Acknowledged Delivery bit).
A rule on each instance of a repeated grouped AVP is broken beside a valid
copy of the instance, unless the copy would hold a member a `unique` rule
keeps apart from it (TS 29.272's Context-Identifier in each APN-Configuration).
A grouped AVP's `members` rule is broken only where emptying
it keeps its command's predicates on paths into it, which TS 29.336's SIR,
CIR, CIA, RIR and NIR do not. A `members only` its conditions break
already, beside a member a sibling's predicate wants something with, is
broken by the members it names and one other alone: TS 29.212's
Flow-Information with no Flow-Direction, holding a Packet-Filter-Usage
where a Flow-Description would want the direction (clause 5.3.53). A
`members total` emptied breaks it alone where it can, else beside the
AVP's other `members total` rules, a note of each expected: RFC 8506's
Subscription-Id-Extension, one member at least and exactly one (section
8.58). A value rule of a member is broken with the member's optional
siblings whose `requires`, `excludes` or `absent-if` the value breaks left
out: Cx's SIP-Authentication-Scheme in the MAR's SIP-Auth-Data-Item,
without the SIP-Authorization only IMS-AKA's scheme carries. An AVP the
full message leaves out, one the command's `* [ AVP ]` alone admits at its
top level or a member a `members` rule kept out, is placed in one instance
to break its value rules, the scope's other optional members left out one
at a time where its rules ask (RFC 8506's Subscription-Id-IMSI in the
Subscription-Id-Extension holding exactly one member, section 8.60), and an
`absent` rule within a grouped AVP is broken there (TS 32.299's
Quota-Holding-Time in a CCR's Multiple-Services-Credit-Control, clause
7.2.160). A grouped AVP whose optional members a member's value keeps out,
each `requires` another value of it, is built again holding that value,
those members placed and those the value refuses left out, the AVP alone of
its name where it repeats, and the negatives the maximal message cannot
build are built from it: TS 29.228's MAA, its one SIP-Auth-Data-Item
holding SIP Digest's or GIBA's members, where the maximal's two hold
IMS-AKA's (table 6.3.5). A member made to meet a condition drops the
optional siblings its new value refuses (an item made NASS-Bundled's
without IMS-AKA's members). A number held to a count and to the request's
number raises the request's to it (the MAA's SIP-Number-Auth-Items, its
items' count and at most the MAR's, clause 6.3.1), and a maximal grouped
AVP leaves out a member whose one value would make a `members only` hold
(TS 29.212's Usage-Monitoring-Information without its
Usage-Monitoring-Support, clause 4.5.17.3). A `members` rule whose
conditions read the grouped AVP's siblings is held of its run once built,
where they hold there: a maximal message's sibling is given another value
its rules keep, so that they fail and the AVP keeps every member, and a
negative whose conditions make them hold has the run's other instances
held to it, so that a checker reports one (TS 29.212's Gx CCR, its
Packet-Filter-Information held to its identifier where the
Packet-Filter-Operation is DELETION, clause 5.3.56; TS 29.061's SGmb RAR,
whose maximal QoS-Information keeps every member beside an
MBMS-StartStop-Indication other than START, clause 20.4.1). A condition
made to hold through a grouped AVP keeps that AVP's other rules: an
`excludes` or `absent-if` of its members it breaks is made to fail by
another of its conditions, and a `requires` on the AVP a rule places is
held to the request's value it names (TS 29.328's PUA, its Data-Reference
one of the PUR's, beside feature lists naming Update-Eff-Enhance and so
Update-Eff, table 6.1.2.2 and TS 29.329 clause 7.1). A second
rule of a kind on one AVP in one clause has vectors of its own, numbered
`/2`, `/3` after the clause in the order met
(`negative/constraint-length/Variable-Part-Value/7.2.242aD/3`), where it
shared the first's. Nothing inside a `Failed-AVP` is broken, since
RFC 6733 section 7.5 lets it hold the failed AVP as received and a checker
holds it to its `1* { AVP }` alone. Any other interpreted rule no negative
breaks alone is listed in `skipped` with why: no value of the AVP breaks it
and keeps its other rules, breaking it breaks another predicate too, its
conditions cannot be made to hold (a guard testing a number its AVP's type
cannot hold among them), the value breaking it fails its conditions (`range
2 if X = 2` on X), and the like. A negative is kept only where the rule it
breaks still applies once broken: a `members total` rule after `if` is
broken by emptying its grouped AVP only where its conditions still hold of
it emptied, else by adding members. An answer's `flag` rule on the request
gets its pair, the answer's AVP holding the M bit the rule wants and the
negative the other: TS 29.212's initial CCA and TS 29.214's AAA, their
Supported-Features with M clear after a request holding Supported-Features
(clause 5.4.1). A block with no scope's `flag` rule
after `if` is held in every vector where its conditions hold, reading the
vector's own header and top level; an answer's request is built as the
request's own message, under its header and its rules. An `equals` of two
integer types sets the AVP to the target's number in its own width.
A `present-if` is broken by its AVP's absence where the body leaves the AVP
to its `* [ AVP ]` too (RFC 6733 section 7.1.5's Failed-AVP). A rule is held
in a vector, and broken, only where the rule set holds it, each rule by its
own class and not its block's or its clause's (`RuleSet.classes`): one a
block attaches to commands, or a format rule, wherever its AVP is; a carried
one only where every step down to its AVP is listed, so that a block with no
scope holding a format `range` and a carried `members` rule keeps the
`range` alone on an AVP `* [ AVP ]` admits.

A rule holding in every answer or request (`; Messages:`, RFC 6733's, RFC
4006's), in every print the rule set attaches it to, is broken in each of its
document's
commands and, of each application id carrying it, in the first command whose
message can break it, so that the negatives grow by the applications, not by
their commands: section 7.6's Result-Code where an answer holds no
Experimental-Result in Gx's CCA, which no command of RFC 6733's own can
break, its Re-Auth-Request-Type beside a positive Authorization-Lifetime
(8.12) in NASREQ's AA-Answer. Every command's valid messages keep it. One no
command of an application breaks is listed in `skipped` once, at the first
command tried, with why: Redirect-Host's DIAMETER_REDIRECT_INDICATION is a
protocol error, sent with the E bit (sections 6.12, 7.1.3), and a
`< Session-Id >` is never absent. One reading a request is read against the
request's print under the answer's application, and where the document
prints it more than once there, the one of the answer's interface clause, as
`Model.applications` pairs them: TS 29.273's Diameter-EAP-Answer of SWa, STa
and SWd under 16777250, clauses 4, 5 and 6, each its own clause's
Diameter-EAP-Request. One whose request no print, or more than one, of the
answer's clause gives is not broken there, a checker having no request to
read it against.

An answer whose rules read the request it answers is sent with that request,
`request` in the vector, the pair sharing Hop-by-Hop and End-to-End
identifiers no other vector has; a checker reads the request first. Each
such rule gets a valid pair, `maximal/request/<kind>/<AVP>/<clause>`, its
conditions met and the rule kept, and a negative one breaking it: an answer
holding the request's value where a condition compares the two (TS 29.154's
ECA, its Event-Reports holding the ECR's Extended-SCEF-Reference-ID) and
another in the negative, an answer's `values` rule on the request (TS
32.299's ACA, its Accounting-Record-Type the ACR's) its value and another.
Where none can be built `skipped` says why: the request it reads cannot be
built (that ECA's ECR), its conditions cannot be made to fail (RFC 5778's
MIA, whose User-Name needs the MIR's, which the MIR requires), the AVP is
required, so never absent. A rule wanting absent from the request an AVP
the request's own rules ask for is sent with a request breaking them, which
is the request's to report, not the answer's: ES 283 034's UDA answering a
UDR holding neither User-Name nor Globally-Unique-Address (clause 5.2.2.3),
and its PNA a push holding no Logical-Access-ID (clause 5.2.1.3).
Rules sharing their condition are broken one at a time, the other AVPs they
keep out left out (RFC 5778's Diameter-EAP-Answer, six AVPs kept out of a
DIAMETER_MULTI_ROUND_AUTH answer); an AVP of no length is built empty (RFC
4072's Diameter-EAP-Request, its EAP-Key-Name). A character length is
broken by octets no UTF-8 text holds where too few characters would break
the AVP's octet bounds as well: TS 29.234's ACR, its Operator-Name (RFC
5580 section 4.1). Two blocks' rules word for
word on one AVP, which no message breaks apart, are broken together, the
negative expecting a finding of each: RFC 8581's SourceID within OC-OLR,
present-if a PEER_REPORT in sections 6.2.4 and 7.2, and TS 32.299's CCA, its
CC-Request-Type the request's in clauses 6.3.4 and 6.3.5 alike; a value rule
likewise, TS 29.229's Integrity-Key, 16 octets wherever read, and TS
29.272's within UTRAN-Vector, in S6a's AIA. Two rules of one block on one
AVP, which placing the AVP to keep or break one would break both, are built
with the other's conditions made to hold: TS 29.229's SAA, its
SCSCF-Restoration-Info requiring IMSRestorationInd in its own
Supported-Features and in the SAR's (clause 7.2). A negative leaves out
the optional AVPs an `absent-if` or `excludes` keeps out once it is broken,
a `present-if`'s, a `requires`' or a value rule's too: TS 29.328's UDA, its
User-Data a success's alone, beside a Result-Code TS 29.329 refuses or no
Failed-AVP. A condition made to fail takes, of the values it may, the first
breaking no other rule, or else the one breaking fewest, and a `values`
rule mended gives the first of its values the AVP's own value rules keep:
TS 29.328's UDR, its Data-Reference no LocationInformation but one an
External Identifier's key admits, and its PUR's one Sh-Update may update
too; its SNR, an Identity-Set beside Charging information. Of an AVP the
message holds more than once, any instance meeting a condition meets it,
so one made to fail keeps one instance, where the body lets it hold one,
and an AVP the condition names that is absent, which a `present-if` asks
for, is placed with another value: TS 29.328's UDR, its Current-Location
InitiateActiveLocationRetrieval beside a Serving-Node-Indication (table
7.6.1, Note 6). A `values` rule is broken by the first value it forbids
that keeps the message's other rules, each optional AVP an `absent-if`,
`excludes` or `requires` then refuses left out: TS 29.328's SNR, its
Data-Reference beside an MSISDN IMSUserState, its Identity-Set left out,
where RepositoryData would ask for a Service-Indication. A broken `values`
rule beside a negative's own has one of its conditions made to fail, as a
predicate's has. An `occurs` rule whose conditions name values of the AVP
it counts has each such condition met by an instance of its own: TS
29.209's RAR, a Specific-Action INDICATION_OF_LOSS_OF_BEARER beside one
INDICATION_OF_RECOVERY_OF_BEARER (clause 6.3.3), and one counting an AVP
leaves out the optional AVPs that AVP's `excludes` names: RFC 8582's
OC-OLR, two OC-Maximum-Rate and no OC-Reduction-Percentage (sections 6.5,
7.2). A body printing a member
twice admits the two prints' occurrences together, so that a message
holding the member twice keeps it: OMA-DDS-Charging_Data's CCR, its two
`[ AoC-Request-Type ]` (clause 8.2.1), and TS 29.234's DEA and AAA, their
User-Name and Framed-IP-Address. A bit no
document names is set where a `bits only` rule leaves it out, as the table
does, only where no other flags AVP of the command takes it, the negative
expecting that rule's note too: the UAR-Flags of Cx's UAR, the one flags AVP
it holds, and likewise its SAR's, LIA's and RTR's. An answer's
`values` rule on the request whose answer breaks another of the AVP's beside
it has that rule's own condition made to fail, and a sibling's rule the value
breaks mended: TS 32.299's refund CCA, its EVENT_REQUEST not a success's
too, and its direct debiting CCA holding no Multiple-Services-Credit-Control
with a G-S-U-Pool-Reference. A pair reading the request, once its
conditions hold and its AVP is placed or left out, drops from the answer,
and from its negative, each optional AVP an `absent-if`, `excludes` or
`requires` then refuses and places each a `present-if` asks for, and drops
an optional AVP an `excludes` on an AVP the conditions name refuses beside
it: TS 29.228's UAA answering DE_REGISTRATION with DIAMETER_SUCCESS, its
Server-Name placed and its Server-Capabilities left out (clause 6.1.1.1),
and its SAA answering a deregistration, no User-Data and so no
Charging-Information. An `absent-if` whose conditions set the AVP's own
bit is broken by the instance they set: TS 29.228's LIA, its LIA-Flags'
PSI Direct Routing bit after an Originating-Request. A negative breaking
another rule beside its own, whose conditions it does not share, has that
rule kept: the AVP it refuses or asks for dropped or placed, or one of its
conditions made to fail where the negative's own rule stays broken and
nothing new breaks, but never by giving a result code another number than
one named: TS 29.228's LIA, its PSI Direct Routing bit without a
Server-Name a success's, and each Cx answer's Supported-Features beside
DIAMETER_ERROR_FEATURE_UNSUPPORTED (TS 29.229 clause 7.2.1). No negative is
built whose conditions give the Result-Code a number the application's
tables, its documents' and their bases', do not name, which the plugin of
that application alone would warn of and the corpus's not; none of the
corpus's does since S6b names RFC 5778's codes, its DEA's MIP6-Agent-Info
with DIAMETER_SUCCESS_RELOCATE_HA, 2009, broken (TS 29.273 clause
9.1.2.1.3).

A value a condition asks is, of a list or a range, its first item or
number the AVP's own rules keep where it is, those whose conditions fail
there set aside, and else the next: an item refused does not end the
search. Where a reading stating more than it checks (`partial`) reads an
AVP by value rules after `if`, the conditions of one are made to hold by
its siblings' values where none does, so that the value is of a form the
reader read: RFC 4006's and RFC 8506's User-Equipment-Info holds a MAC
address and its type MAC (section 8.50), not an IMEISV's type, whose
writing the reading leaves to the text. Its guard-off control,
`maximal/conditional/<kind>/<AVP>`, the conditions made to fail and the
value kept, is built only beside a value the reading reads too, or one
whose definition names no form (a Subscription-Id's
END_USER_PRIVATE, section 8.47), and else left out. A text value whose
clause gives a whole form the rules read only part of holds a whole one:
TS 29.214's Codec-Data `uplink`, `offer` and an `m=` line (clause 5.3.7),
TS 29.212's Routing-Rule-Identifier `PCEF;1` (5.3.71), RFC 8506's
Subscription-Id-E164 digits and Subscription-Id-SIP-URI a SIP URI.

Values are valid for their type and for every constraint read of the AVP: a
codec's layout (a PLMN identity is MCC 123, MNC 45), an element's, a length, a
range, bits, a predicate's siblings, the members a grouped AVP must or may not
hold, a grouped AVP's own members a predicate of its command names through a
path of any depth, each grouped AVP on the way built, present, holding the
number or name it asks or another than it forbids (TS 29.338's RDR, a cause
within one node's outcome within its SM-Delivery-Outcome, TS 29.336's CIR,
its User-Identifier holding an External-Identifier or an MSISDN and not
both, TS 29.154's BTR, its Vendor-Specific-Application-Id
holding Nt's Auth-Application-Id and so no Acct-Application-Id, TS 29.272's
ULA, its Subscription-Data's Subscriber-Status OPERATOR_DETERMINED_BARRING
beside its Operator-Determined-Barring and its AMBR's two bandwidths not
both 0), of two optional AVPs a predicate keeps apart the one fewer other
AVPs' rules read left out (a maximal ULA keeps its Result-Code, which the
subscription data's rules read, and leaves out the Experimental-Result whose
code would set it aside, TS 29.272 clause 7.4.3), a distinct value of a
`unique` member in each repeated grouped AVP, every instance of it a value
of its own. An Auth-Application-Id or
Acct-Application-Id, at the top or within Vendor-Specific-Application-Id,
holds the message's own application's id where its rules allow it, as ETSI
TS 183 017 clause 7 holds Gq's commands to 16777222, so that no other print
of the command reads it as broken. An AVP a predicate wants
present, or keeps out beside another, that only `* [ AVP ]` admits is built
as the predicate's reading reads it, which the plugin holds it to (RFC
8582's OC-Maximum-Rate within RFC 7683's OC-OLR, excluding an
OC-Reduction-Percentage, section 6.5) (TS 32.299's CCA, its
Supported-Features after an initial request it answers with
DIAMETER_ERROR_FEATURE_UNSUPPORTED); where the body admits no such AVP the
command is listed in `skipped`. What a rule's path or condition reads that a
body admits only so is built alike, within the `* [ AVP ]`'s occurrences: a
step of a command's block on a path within it and the AVP there, twice where
`unique` holds it apart, a relation's target, a selector's discriminator (TS
29.336's Type-Of-External-Identifier in a User-Identifier printing none). A
path no message holds is listed in `skipped`, "the path cannot be built". A
command a required member of which the corpus cannot complete is listed in
`skipped` (TS 29.154's ECR under `--policy hole`); an optional one is left
out. A command printing no application id is sent in application 0.

```text
format_version     1, changes when a reader would have to
seanchai_version, corpus_version, application_ids
vectors[]          id (application/abbreviation/kind[/what]), kind, application_id,
                   command, abbreviation, command_code, is_request, error_bit,
                   document, section, octets (hex), tree[], request,
                   breaks, expected[]
  tree[]           name, code, vendor_id (null without V), flags, data (hex),
                   children[]
  request          null, or the request an answer answers: octets, tree[]
  breaks           rule, reference, version, section, page, table
  expected[]       rule and severity (error, warn, note): the finding the
                   Wireshark plugin reports, a note for a constraint- rule
skipped[]          command, what, reason
```

`--pcap FILE` also writes the messages as a capture, each over TCP to port
3868, an answer's request just before it, which Wireshark opens with the
plugin. `--schema FILE` writes the JSON
Schema. From Python, `seanchai.vectors.build(dictionary)` returns the same.

The vectors are the plugin's end-to-end test (`tests/test_vectors.py`): of
every application the corpus holds, each built as `--application` builds it,
each valid one draws no error, warning or note of an interpreted rule, none
of them holds a text value of another form than its clause gives where its
rules read part of it (the forms above, a Subscription-Id's data by its
type, a User-Equipment-Info's value of a type whose writing the RFCs leave
open), each negative one exactly the finding it expects, from the plugin
under every Lua, and S6a's under tshark; but an obsoleted document's (RFC
4005's and RFC 4006's), which the plugin holds to the newer document.
Read through python-diameter's codec, which checks types and no rule, the
library refuses exactly the vectors breaking a data format.

### Commands

`seanchai commands --json` prints a `dictionary.Listing`: `format_version`,
`seanchai_version`, `corpus_version` and `applications[]` as the dictionary
writes them, without `marks` and `precedence`, each command without
`members`, `dropped`, `walk`, `answer_message`, `elements` and
`constraints`.

## Installing the corpus

The library and the corpus are separate packages, released separately, so pin
each on its own:

```sh
pip install seanchai seanchai-corpus   # or "seanchai[corpus]"
```

- `corpus.Corpus.installed()` loads the installed corpus with its record of
  known holes; `installed(raw=True)` loads its raw mirror, and
  `installed(extra=paths)` your own `.dad` files beside it. Without the
  package it raises `corpus.CorpusNotInstalledError`.
- `corpus.Corpus.load(path)` loads another directory, file, or list of them.
  A file named twice counts once. Two files of the same document, version and
  3GPP2 revision raise `corpus.CorpusError`.
- `seanchai_corpus.CORPUS_DIR` is the data directory.
- `Corpus.version` is the corpus package's version, the date it was
  regenerated, when `installed()` loaded it, and None otherwise.
  `seanchai.__version__` is the library's.

The corpus states its format as `format` in its `corpus.toml`, and
`corpus.FORMATS` lists the formats the library reads. `installed()`, and
`load` of a directory holding `corpus.toml`, raise `corpus.CorpusFormatError`
for any other. The error names the package to upgrade: `seanchai` for a newer
corpus, `seanchai-corpus` for an older one. `corpus.toml` also holds the
[resolution rules](#resolution-across-releases). A directory without it, a
subdirectory or a list of files loads with no format check and no rules.

### Releases

The corpus holds Release 18 and Release 19 whole: every catalogued 3GPP
document each release has, at its last version, beside the RFCs and the
other publishers' documents, which have no releases and take part in both.
`Corpus.releases` lists them, `(18, 19)`. A corpus is read at one, its
newest by default:

```python
from seanchai.corpus import Corpus
from seanchai.model import Model

model = Model.build(Corpus.installed(), release=18)  # or Model.installed(release=18)
model.release  # 18
model.version("TS29.272")  # "18.7.0"
```

```sh
seanchai dictionary --application 16777251 --release 18 -o s6a-18.json
seanchai diff --release 18 --release 19 --application 16777251
```

`--release N` takes the same meaning in `show`, `commands`, `dictionary`
and `vectors`, and `seanchai diff --release 18 --release 19` compares the two
readings of the corpus; its summary line names the two releases and counts
the documents read at another version, which `--json` lists. The Wireshark
plugin is the newest's alone. The dictionary, `show --json`,
`commands --json` and each side of a diff name the release read as
`release`. `Corpus.at(18)` is the corpus viewed at Release 18, sharing its
copies; asking for a release the corpus holds only in part (Release 6, 7 or
11, whose trees hold the copies older documents cite) raises
`corpus.CorpusError`. The export holds every copy and reads each in its own
release ([website.md](website.md)).

Read at Release 18, each document's Release 18 copy answers every
reference-level query, a document that ended before it answers with its
final copy, and one begun after it is not held. A citation resolves by its
citing copy as ever ([below](#resolution-across-releases)), so a Release 18
document's references mean Release 18 copies; where a citation reaches a
copy outside the release read, as TS 32.299 V11.20.0's reach Release 19
copies through `release_stand_in`, that copy is named with its version.

`Corpus.interfaces`, read from the directory's `interfaces.toml`, names the
Diameter interfaces or reference points each document specifies, or an RFC's
application: `books.interfaces.of(entry)` gives `("Gx", "Gxx", "Sd", "St",
"S15")` for TS 29.212, `()` for one with none, and None for a document the
record does not list or a corpus without one.

Every error the library raises derives from `seanchai.SeanchaiError`.

## What the version covers

`seanchai` follows semantic versioning over:

- the names in the `__all__` of `seanchai`, `seanchai.model`,
  `seanchai.corpus`, `seanchai.dictionary`, `seanchai.constraints`,
  `seanchai.diff`, `seanchai.vectors` and `seanchai.errors`;
- the dictionary's JSON, versioned by its `format_version`, and `diff`'s and
  `vectors`', by their own;
- the `.dad` grammar and the corpus format it reads, `corpus.FORMATS`;
- the consumer commands' options, output and exit statuses: `show`,
  `commands`, `dictionary`, `diff`, `vectors`, `export`, `wireshark-plugin`,
  `lint` and `format`.

The rest may change in any minor release: the Python of `seanchai.dad` (the
AST, parser, formatter and corrections), `seanchai.linter`'s internals and
rule set, `seanchai.extractor`, `seanchai.downloader`, `seanchai.oracle`,
`seanchai.export`, `seanchai.export_schema`, `seanchai.wireshark`, the
`corpus` maintainer commands, `seanchai.cli`, and every module whose name
starts with an underscore. The export's JSON keeps its own `schema_version`
([website.md](website.md#data-boundary)). The model's types still hold AST
nodes where the corpus's text is the fact (`Member.rule`, `Enumerated.values`,
`ValueTable.rows`, `Allocation.entry`), and those fields are covered.
`seanchai-corpus` is versioned by the date it was regenerated.

## The model

`model.Model` resolves a corpus. A `Message`'s members point at `Avp` objects,
a `Grouped` lists its members, an `Enumerated` its values, and every AVP has
its `(vendor-id, code)`, type, flag rules and defining document. Unlike the
AST, the model never contradicts itself.

```python
from seanchai.model import Model, RegistryKind, ValueKind

# wireshark="specifications/wireshark" adds Avp.wireshark_name.
# `Model.build(corpus)` is the same over any corpus.
model = Model.installed()
model.references()  # every document, a tuple as every query returns
model.canonical("ts 29.229")  # how it spells a reference: TS29.229
model.messages("TS29.229")  # bodies resolved; no reference: the whole corpus
model.applications("TS29.212")  # commands per application and interface
model.applications(application_id=16777216)  # one id, across documents
model.applications("TS29.229")[0].commands  # requests and answers, paired by code
model.reached(model.applications("TS29.272")[0])  # one entry per identity reached
model.answer_message("TS29.272")  # what its answers take with the E bit set
model.avps("TS29.229")  # what a document's tables list; no reference: all
model.resolve("TS29.229", "DRMP")  # one name in one document's reading
model.definition("Public-Identity")  # the defining document's reading
model.readings("Public-Identity")  # every reading under a name
model.readings((10415, 601))  # every reading claiming an identity
model.table_rows("TS29.061", "3GPP-IMSI")  # every table's row for a name
model.marks("TS29.212", "AN-GW-Address")  # what each table marks about it
model.holes("TS32.299")  # what the corpus cannot complete; no reference: all
model.undefined("TS29.345")  # the names its Undefined AVP blocks declare
model.across_releases()  # what citations resolved across releases
model.registry(RegistryKind.APPLICATION_IDS, 16777216)  # TS 29.230's say
model.value_tables("TS29.272", avp="ULR-Flags")  # the numbers a document names
model.element_tables("TS29.228")  # information-element tables, with their commands
model.constraints("TS29.272")  # what its clauses' prose says, as read
model.value_tables(kind=ValueKind.FEATURES)  # one kind, the whole corpus
model.feature_lists()["S6a/S6d", 1]  # a feature list, by application and list id
model.definition("ULR-Flags").value_table  # the bits, read through resolution
model.version("TS29.061")  # the copy queries read; version="6.15.0" an older one
model.obsoleted_by("RFC4005")  # ("RFC7155",): what the corpus holds replacing it
model.avps("TS29.061", version="6.15.0")  # every document query takes version=
```

- `Model.build` and `Model.installed` are the only constructors; `Model(...)`
  raises `TypeError`. Both check the build against the corpus's
  [record of holes](#known-holes).
- A reference may be spelled "TS 29.229", "ts29.229" or "3GPP TS 29.229". One
  the corpus lacks raises `ModelError`, suggesting close ones.
- `applications` groups a document's commands by application id and clause,
  because documents share one id between interfaces (TS 29.273's SWa, STa and
  SWd).
- `Message.application_id` is the id on the wire: the header's, or, where the
  header prints none, the one the `Application Scope` block covering the
  command's clause states. `header_application_id` is what the header prints.
  `is_request` reads the R bit. `Application.commands` pairs requests and
  answers by code as `model.Command`s; a half a document prints twice, as TS
  29.273's AAR, is two entries of `requests` or `answers`.
- `Avp.basic_type`, and `model.basic_type(data_type)`, give the RFC 6733
  section 4.2 format a type is carried in (section 4.3.1 derives the others).
  `model.VENDORS` names each vendor id the corpus uses, with the source
  stating it. `Avp.may_encrypt` is the Encrypt cell of the table that gave
  the flag rules, None where it prints none.
- `reached` walks as `walk` does, but gives one `model.Reached` per identity:
  `definition`, every distinct reading met as a `model.Met` with its
  `model.MemberPath`s, the value tables met with it, and `conflicts`.
- A `Member` carries the ABNF `rule` as spelled, and `min_occurs` and
  `max_occurs` as RFC 6733 section 3.2 reads them. A command's own member
  carries `elements`, the information-element rows mapping it
  ([below](#information-elements)).
- `Enumerated.values` also holds `ast.ReservedValues` and `ast.VoidValues`,
  which a validator must refuse: a void value was assigned and withdrawn, a
  reserved one never assigned. `vendor_specific` holds the ranges a validator
  must allow without names. Where the clause defines its values elsewhere,
  `values_source` holds the citation and `values` only what a correction
  supplied.
- Built with `wireshark=`, a Wireshark Diameter dictionary directory, the
  model fills `Avp.wireshark_name` and `Hole.wireshark_name`
  ([oracle.md](oracle.md#in-the-model)). `name` is always the document's
  spelling.
- Every model type has a one-line `repr` and a `to_dict()` for `json.dumps`.
  Two readings are equal when their `to_dict()`s are: provenance such as
  `read_through` and `completed_by` counts, and only `Avp.value_tables`, the
  tables of the document a reading was met in, is in neither.

The AST stays public underneath. `parser.parse(text)` reads one file and drops
`;;` comments; `parser.parse_with_comments(text)` returns them too, for
`formatter.format_spec(spec, comments)` to write back.
`parser.parse_with_layout(text)` returns a `parser.Layout` beside the tree:
each section's lines and directives, the tree path each line states and each
table row's cells, for a reader tying the tree to the file's lines.

### Holes

An `Avp` has every field set: code, type and flag rules are never `None`. A
name the corpus cannot complete is a `model.Hole` instead. Where one appears
in a body, `Member.avp` is `None` and `Member.hole` is the hole. The
`* [ AVP ]` wildcard, and a placeholder under the `PLACEHOLDER` policy, are
the only members with neither.

A `Hole` has:

- `reference`, the document that falls short;
- `missing`, the `model.Missing` fields it leaves unstated (`VENDOR_ID`,
  `CODE`, `DATA_TYPE`, `FLAG_RULES`), or `DEFINITION` when the name resolves
  nowhere, or `UNDEFINED` when an `Undefined AVP` block declares it so;
  serialized as `code`, `definition` and so on;
- `origin`, the re-used origin the corpus lacks, or `conflict`, the
  disagreeing reading, where either applies;
- the vendor, code, type and flag rules its document does state;
- `recorded`, the reason from the record of known holes.

A hole has no members or values. For those, read the AST through
`table_rows` or `corpus.Entry.spec`.

### Known holes

Fourteen names are holes, each a fact its source does not state. The
corpus's `holes.toml` records each by document, name, missing fields and a
reason citing the version, the clause and what was searched
([corrections.md](corrections.md#the-record-of-known-holes)).
`corpus.Corpus.load` reads it into `Corpus.record` for the directory holding
it directly; a file list, a subdirectory and a raw corpus have no record.

`Model.build(corpus, holes=model.HolePolicy.…)` sets which holes a build
allows:

| `holes` | A hole the record lists | A hole it does not | An entry naming no hole |
|---|---|---|---|
| `RECORDED` (default) | builds; `Hole.recorded` its reason | `IncompleteCorpusError` | `StaleHoleRecordError` |
| `NONE` | `IncompleteCorpusError` | `IncompleteCorpusError` | not read |
| `ANY` | builds; `Hole.recorded` its reason | builds | not read |

A recorded hole is still a hole: `holes()` lists it and `resolve` returns
None. Use `ANY` for a partial or foreign corpus. `unrecorded_holes()` and
`stale_record_entries()` return what the default would refuse.

The record speaks for every release the corpus holds whole: an entry holds
in each of them unless its `releases` names some, and a build at a release
reads only the entries holding there, so an entry naming no hole in one
release is stale there. `KnownHole.releases` and `HoleRecord.at(release)`
give them. `seanchai lint` checks the record at every release. Release 18
reads the same fourteen, and one more name for one of them: TS 29.061's
`3GPP-Session-Stop-Indicator` in V19.1.0 too, the copy TS 32.299 V11.20.0's
citation reaches, which a Release 18 reading names with its version.

The fourteen, by cause:

- A field no source states, under every policy:
  - TS 29.061's `3GPP-Session-Stop-Indicator` row states only a code.
  - TS 29.234's `Charging-Characteristics` is typed "Integer", which is no
    Diameter type.
  - TS 29.229's `Wildcarded-IMPU` states no code or flag rule. TS 29.329's
    reading is complete, and Sh's commands hold that one.
  - ETSI TS 183 020's `Privacy-Indicator` states no flag rule.
- The ten [undefined names](#undefined-names), holes under the default
  policy.

### Undefined names

Ten names the documents use as members are defined nowhere:

- RFC 4004's three SPIs;
- RFC 5866's `Authorization-Session-Volume`;
- TS 29.345's `ProSe-Query-Code` and `ProSe-Response-Code`;
- TS 29.154's `External-Group-Identifier`;
- TS 32.299's `Submission-Timestamp` and `Network-Element`;
- TS 29.234's `Error-Cause`.

Each has an `Undefined AVP` block in its document's file, added by a
correction. `undefined(reference)` returns them as `model.Undefined`: the
name, document, clause, what the document says of the name, and every clause
whose body names it.

`Model.build(corpus, undefined=model.UndefinedPolicy.…)` chooses what the
model makes of these names:

| Policy | `resolve` | `hole` | Body member | `holes()` | `HolePolicy.NONE` |
|---|---|---|---|---|---|
| `HOLE` (default) | None | missing `undefined` | `Member.hole` | lists it | refuses |
| `DROP` | None | None | removed; `Grouped.dropped`, `Message.dropped` keep it | no | builds |
| `PLACEHOLDER` | None | None | in place, `Member.placeholder` a `model.Placeholder` | no; `placeholders()` | builds |
| `SUPPLY`, supplied | the consumer's `Avp`, `supplied` its source | None | `Member.avp` | no | builds |
| `SUPPLY`, `Alias` | the named AVP, unchanged | None | `Member.avp`, `Member.alias` the `Alias` | no | builds |
| `SUPPLY`, neither | as `HOLE` | | | | |

The policy applies only to names a block declares. `undefined_policy`
reports it; record it in generated output. `DROP` also removes required
members, such as RFC 4004's SPIs; `dropped` keeps each member's `rule`. For
a required member, use `SUPPLY`.

`SUPPLY` takes `supply=`, a mapping from a name, or from a more specific
`(reference, name)`, to one of:

- `model.Supplied`: vendor, code, type, flag rules (a `model.FlagRules`),
  members for a Grouped AVP, values for an Enumerated one, `may_encrypt`, and
  a required `source`. Its `Avp` names the
  block's document in `defined_in`, carries `source` in `supplied`, and
  resolves its members in the block's document.
- `model.Alias`: reads the name as an AVP the corpus completes, with a
  `source`. TS 29.336's `External-Identifier` carries an external group
  identifier on S6t and is most likely what TS 29.154 means by
  `External-Group-Identifier`; the corpus does not assume it.

```python
from seanchai.model import (
    Alias,
    AvpFlag,
    DataType,
    FlagRules,
    Model,
    Supplied,
    UndefinedPolicy,
)

model = Model.installed(
    undefined=UndefinedPolicy.SUPPLY,
    supply={
        "External-Group-Identifier": Alias(
            "TS29.336", "External-Identifier", source="our reading of TS 29.154"
        ),
        ("TS29.345", "ProSe-Query-Code"): Supplied(
            vendor_id=10415,
            code=59999,
            data_type=DataType.OCTET_STRING,
            flag_rules=FlagRules(must=frozenset({AvpFlag.VENDOR})),
            source="ACME HSS 4.2 dictionary",
        ),
    },
)
print(model.resolve("TS29.154", "External-Group-Identifier"))
print(model.resolve("TS29.345", "ProSe-Query-Code").supplied)
```

`model.supplied_from(*paths)` reads `Supplied`s from hand-authored `.dad`
sidecars: each `Grouped AVP` or `Enumerated AVP` section with its table row,
and each AVP-table row alone. It refuses, listing every such fact, a name two
sidecars supply, a row contradicting its definition's code, type or vendor,
and a V flag contradicting the vendor.

The build raises `ModelError` for:

- `SUPPLY` without `supply=`, or `supply=` under another policy;
- a key naming no block (a typo, or upstream has since defined the name);
- an `Alias` to a name the corpus does not complete, or a cycle of aliases;
- a `Supplied` claiming the `(vendor-id, code)` of an AVP the corpus defines,
  or two names' `Supplied`s claiming one identity.

### How a name resolves

In one document, a name resolves to the first of:

1. the document's own definition;
2. the origin its re-used table cites, followed recursively to the real
   definition;
3. an AVP-table row;
4. a `; Bases:` document.

Where several of one file's AVP tables list a name, the first row in file
order wins; `table_rows` returns every row. The [linter](linter.md) reports
the conflicts this order hides. Which copy of an origin answers is in
[linter.md](linter.md#resolving-an-origin) and
[below](#resolution-across-releases).

Flag rules belong to the application that uses the AVP (RFC 6733 section
4.1). When a document re-uses an AVP, flags in its own AVP tables win, each
from the first row placing it. A re-used table's M-bit column comes next
(`MUST`, `MUST-NOT`, or `-` for nothing). The origin supplies everything
else. For example, TS 29.229 table 6.3.0.1 puts M in Must for four
`Digest-*` AVPs for which RFC 4590 states no rule, and `readings` returns
both readings.

`Avp.flag_rules` and `Hole.flag_rules` are a `model.FlagRules`, a frozen
dataclass: the table's four columns plus `application_defined`. An IETF reading
stating no flags has M there (application-defined) and V in Must not (RFC 6733
sections 4.1 and 4.1.1); a vendor reading stating none stays a hole. A table row
keeps the AST's rules; compare it through
`model.FlagRules.printed(row.flag_rules)`.

A grouped AVP defined elsewhere keeps the defining document's body, in that
document's sense: TS 32.299's own `Originator` is (10415, 864), but its
re-used `M2M-Information`, from oneM2M TS-0004, holds oneM2M's `Originator`,
(45687, 1008). A member the citing document also describes, with the same
`(vendor-id, code)`, is read through the citing document.

Two documents whose tables change a reading alike give two readings, each
naming its own `read_through`: OMA-DDS-Charging_Data's and oneM2M TS-0004's
`Session-Id`.

A field the first reading leaves unstated comes from the next reading in the
order, if the two agree on every field both state. If they disagree, the name
becomes a hole naming the disagreeing document. `Avp.completed_by` names the
document that filled each field: through TS 29.329, `Wildcarded-IMPU` is TS
29.229's, with code, vendor and flags from TS 29.329 table 6.3.1. A table
row's vendor is its Vendor-ID cell, or else its V flag
([linter.md](linter.md#vendor-spaces)).

### Resolution across releases

The corpus can hold several copies of a document, one per release tree.
`corpus.Corpus.resolution` picks the copy a citation means, following 3GPP TR
21.801 clauses 6.6.6.5.2–6.6.6.5.3 and ETSI SR 001 262 clause 12:

1. A specific reference, one whose entry in the citing document's references
   clause names a version or release, means that version (a release: its
   last version).
2. A non-specific reference means the newest copy in the citing document's
   major version. Outside 3GPP, it means the latest version held.
3. Failing that, a later release's copy can answer if `corpus.toml` has an
   entry with evidence that it defines the cited AVPs alike. A document that
   ended before the citing release resolves to its final version.

The `.dad` files name no versions, so the corpus's `corpus.toml` states
these facts. `Corpus.load` reads it into `Corpus.rules`, a `corpus.Rules`.
Its tables:

| Table | Says |
|---|---|
| `cited_as` | a document its citers number otherwise than its publisher ("ETSI TS 283 034" for ES 283 034) |
| `cited_version` | the version a specific reference names |
| `latest_edition` | a non-3GPP copy whose references mean the latest edition |
| `final_version` | a document that ended before the citing release |
| `cited_revision`, `stand_in` | a 3GPP2 revision a citation names, and the held revision answering for it |
| `release_stand_in` | a later release's copy answering for a release version the corpus lacks |
| `release_fill` | named fields of named AVPs that a later release states and the meant copy leaves unstated |

With more than one release held whole the tables keep their meaning, since
each is keyed by the citing copy's version, or names a version outright: a
`cited_version` or `cited_revision` read from Release 19's references clause
says nothing of Release 18's copy, which has an entry of its own where its
clause says the same (TS 29.212 V18.2.0's and V19.1.0's X.S0057-B). A
`final_version` is one version in every release; a `release_stand_in` or
`release_fill` names the later copy that answers, which stays the answer in
a reading of an earlier release. `releases` names the releases held whole,
and the record of holes scopes an entry to some of them with `releases`
([Known holes](#known-holes)).

Maintaining entries is covered in [development.md](development.md). `load`
raises `corpus.CorpusError` for a malformed entry or one naming a copy the
corpus does not hold. Without `corpus.toml`, only the drafting rules apply.
`corpus.Corpus(entries, rules=..., record=...)` takes parsed entries, rules
and record as given.

What you get back:

- An `Avp` or `Hole` that took a field from another release's copy carries
  `across_releases`, a `corpus.CrossRelease` naming the citing and cited
  documents, the version and the `corpus.CitationRule`.
  `across_releases()` lists them all; the linter's `cross-release-origin`
  note reports them per file.
- For a `release_fill`, `Avp.completed_by` names the copy per field
  (`TS29.061 V19.1.0`) and the rule is `CitationRule.LATER_RELEASE`.
- Reference-level queries (`avps`, `holes`, `references`) read each
  document's copy in the release read ([Releases](#releases)). Any other
  copy answers only through a citation.
- Corpus-wide lookups (`readings`, `definition`, `avps()`) also find an
  identity only an older copy holds, where a citation reaches it, such as TS
  32.299 V11.20.0's `WLAN-Information`.

### Error answers

With the E bit set, an answer takes RFC 6733 section 7.2's
`<answer-message>` in place of its command's body.
`answer_message(reference)` returns the one `reference`'s answers take, as a
`model.AnswerMessage`: the document's own, or else the first its `; Bases:`
documents print, depth first. TS 29.229 prints its own in clause 7.3.1; TS
29.272 prints none and takes RFC 6733's. The body is read through
`reference`, and `read_through` says so.

### Marks

`marks` returns, for each row of a table with mark columns, the table's label
and clause and the row's marks per column, keyed by the column's name as
`; Columns:` spells it. Each cell is a tuple of marks, `()` for a dash, or
None when blank. The set of columns is open
([grammar.md](grammar.md#avp-table)); the document's legend gives their
meaning. The corpus holds:

| Column | Documents | Means |
|---|---|---|
| `Acc-Type` | TS 29.212, 29.215 | the IP-CAN access types the AVP applies to, `All` or a list |
| `Applicability` | several | the supported features the AVP belongs to (blank: base functionality); in TS 29.212 and 29.215 also the function (`CC`, `PC`, `Both`, `ADC`, `ABC`) |
| `Reference-Points` | TS 29.061 table 9a | `Gi`, `Sgi` |
| `ACR`, `ACA`, `CCR`, `CCA` | TS 32.299 | whether the command uses the AVP; `()` is "not used" |

None of them names an interface. A row's interface is its table's clause.

### Value tables

`value_tables` returns the tables a document prints for a numeric AVP's
values, as `model.ValueTable`s: `kind` (`ValueKind.RESULT_CODES`, `BITS` or
`FEATURES`), `avp`, the document, clause, page, table label and `rows`. A row
is an `ast.ValueRow` with `name` and `value`, plus a result code's `section`
and `origin` where they apply and a feature's M/O `mark`. `vendor_id` is the
vendor space the numbers belong to: a plain `Result-Code` table's is 0 and an
`Experimental-Result-Code` table's the file's `; Vendor-ID:`, the space its
Experimental-Result names; a bits or features table's is the vendor of the
AVP as the document reads it, 0 for RFC 5447's `MIP6-Feature-Vector` whoever
numbers its bits.

`Avp.value_tables` holds the tables the reading document prints for the
name, or else its origin's; `Avp.value_table` is the first.
`resolve("TS29.229", "Experimental-Result-Code").value_tables` gives TS
29.229's codes, though the AVP is RFC 6733's. A value table is not part of
the AVP's identity and does not make a second reading: a reading from
`readings` or `avps()` carries the tables of its `read_through` document, as
`resolve` there gives them.

`feature_lists()` keys feature tables by `(application, feature_list_id)`,
spelled as the caption does. Where two documents print one list, the first
in reference order answers.

### Information elements

Twenty documents print, per command, a table of its information elements:
each element's name, the AVPs it maps to and its category, M, C or O, which
often says more than the ABNF's brackets do. TS 32.299 prints its charging
commands' AVPs so, naming no element, each grouped AVP's members set off
under it, and categories as TS 32.240 gives them: M, C, OM and OC (operator
provisionable, mandatory or conditional), or a dash, not used.
`Message.elements` holds every row describing the command, as
`model.Element`s, and each member the rows
mapping it:

```python
from seanchai.model import Category, Model

model = Model.installed()
(s6a,) = model.applications("TS29.272", application_id=16777251)
ulr = s6a.commands[0].request
for member in ulr.avps:
    for element in member.elements:  # TS 29.272 table 5.2.1.1.1/1
        print(member.name, element.category, element.name, element.section)
mandatory = [
    member.name
    for member in ulr.avps
    if any(element.category is Category.MANDATORY for element in member.elements)
]
```

An `Element` has the element's `name` as printed (None in TS 32.299's
tables), `category` (None for a blank cell, `Category.NOT_USED` for a
printed dash), the `avps` it maps to, `either` where it offers one of them
("Result-Code / Experimental-Result"), `printed` for a mapping cell naming
no AVP, `within`, the grouped AVP whose members its table tabulates (TS
29.228 table 6.3.2, SIP-Auth-Data-Item's), and `parents`, the grouped AVPs
its row is set off under, outermost first (TS 32.299 table 6.4.2.1's
CC-Time under Multiple-Services-Credit-Control and Requested-Service-Unit).
A member holds the rows of neither of the last two: those describe a
grouped AVP's members, which `Message.elements` keeps. `reference`,
`version`, `section`, `table` and `page` locate the row, whose description
the document holds: the corpus does not copy it.

A table describes a command of its own document, or of the document it says
specifies it (TS 29.228's describe TS 29.229's commands), or a base's
([grammar.md](grammar.md#information-elements)). `element_tables(reference)`
returns each table as a `model.ElementTable` with the `commands` it
describes, none where it names no command, one printed for several
applications it does not choose between, or one printed more than once under
its application at no clause it names; the linter reports those and where
a category and the ABNF disagree
([linter.md](linter.md#information-elements)).

### Result codes per command

TS 29.228, 29.273 and 29.328 print, in a procedure's detailed behaviour, a
table of the result codes its answer may carry, each under a condition.
`Message.result_codes` holds each code such a table lists for the command,
as a `model.ResultCode`: its `name` as printed, the `value` and `vendor_id`
(0 for a Result-Code value) the result-code tables give it and the document
`defined_in` giving them, found in the table's document, the command's,
their bases, or else in every document of the corpus naming the code, those
of the table's vendor space where spaces disagree (RFC 4740 numbers its
`DIAMETER_ERROR_USER_UNKNOWN` 5032, 3GPP's documents 5001); None where none
does. `reference`, `section`, `table` and `page` locate the row, whose
condition the document holds. `result_code_tables(reference)` returns each
table as a `model.ResultCodeTable` with the `commands` it describes. No
table says it lists every code an answer may carry, and none lists the
protocol errors an agent returns, so nothing holds a message to one.

### Interpreted constraints

What a clause states in prose of an AVP's value or presence, its layout, a
range, a condition on its siblings, is no structure a document prints. TS
29.272's is read by hand and written as interpreted constraints, each rule
pinned to the sentences it was read from; [constraints.md](constraints.md)
gives the kinds, the codecs, how far to trust them and how to add them.

```python
from seanchai.model import Codec, Grouped, Model

model = Model.installed()
plmn = model.resolve("TS29.272", "Visited-PLMN-Id")
for constraint in plmn.constraints:  # TS 29.272 clause 7.3.9
    print(constraint.section, constraint.readings[0].quotes)
    print([rule.codec for rule in constraint.rules if rule.kind == "encoding"])
apn = model.resolve("TS29.272", "APN-Configuration")
assert isinstance(apn, Grouped)
for constraint in apn.member_constraints:  # its members, clause 7.3.35
    print(constraint.avp, [rule.kind for rule in constraint.rules])
(s6a,) = model.applications("TS29.272", application_id=16777251)
for message in s6a.messages:
    for constraint in message.constraints:  # its members, from clause 5
        print(message.abbreviation, constraint.avp, constraint.table)
```

- `Avp.constraints` holds what the document reading the AVP read of it wherever
  it appears, or failing any, its origin's, as `value_tables` does; like
  `value_tables` it is not part of the reading's identity. A document reading an
  AVP it re-uses with constraints of its own, on the AVP or its members, reads
  it through itself (`read_through`), so they hold where it reads the AVP and
  not wherever the definition is read: TS 29.272 clause 7.3.43's rules on RFC
  4004's MIP-Home-Agent-Host bind S6a's commands, not RFC 4004's
  AA-Mobile-Node-Request. `Grouped.member_constraints` holds what it read of the
  grouped AVP's members, each member it reads as it says and the others as the
  origin does, the origin's own print holding the blocks within the AVP that
  the documents it is built on and its extensions write
  ([constraints.md](constraints.md#precedence)), `Message.constraints` of the
  command's, then its companion's, a document whose information-element
  tables describe the command and which writes blocks on it (TS 29.228's on
  TS 29.229's Cx commands, their `reference` TS29.228 and `request_section`
  TS 29.229's request), then those holding in every answer or request
  (`messages`, RFC 6733's) on an AVP both leave unread, each naming the
  command's request at `request_section`; `AnswerMessage.constraints` those
  of every answer that read no request. The dictionary's command carries
  them alike in its `constraints`.
- A `model.Constraint` has the `avp`, its scope (`command`, `application_id` and
  `command_section`, or `within` and the `application_id` whose messages it
  holds in, or `messages`, `answers` or `requests`, every one of any document
  built on its own), `request_section`, the clause of the request an answer's
  rules read, `reference`, `version`, `section`, `table` and `page`, `versions`,
  the range of versions the quotes were checked against (None for an RFC, which
  has one edition and no version), `quoted_from_pdf`, True for a hand
  transcription's, whose quotes are held to the PDF it was copied from, and
  `readings`, each an `ast.Reading` of `quotes`, `partial`, True where the
  quotes state more than the rules check, and `rules` (`ast.LengthRule`,
  `RangeRule`, `ExcludeRule`, `EncodingRule`, `PredicateRule`, `DefaultRule`,
  `BitsRule`, `MembersRule`, `UniqueRule`, `ValuesRule`, `EqualsRule`,
  `AbsentRule`, `TextOnly`). A condition is an `ast.Condition`, an
  `ast.Reference` (`root`, `path`) with a test. `interpreted` is always True.
  A condition's bit named as a feature (`Feature-List bit Update-Eff`) is the
  bit the reading document's features tables give it, of the feature lists
  of the constraint's application and of the Feature-List-ID its `and`
  holds beside it (`constraints.feature_list_id`):
  `constraints.feature_bits(name, lists, feature_list_id)` gives the bits a
  name stands for among lists, one where it is read, and
  `dictionary.feature_bit(dictionary, constraint, conjunction, condition)`
  the one bit a dictionary's condition stands for, None where it stands
  for none or several.
- `seanchai.constraints` reads payloads and checks no rule on a message:
  the Wireshark plugin's core is the one checker
  ([wireshark-plugin.md](wireshark-plugin.md)). `codec_problem` says
  why a payload is no such layout ([constraints.md](constraints.md#codecs)), an
  `ip-filter` as the rule's `filter` restricts it
  (`codec_problem(codec, payload, rule.filter)`), and
  `element_problem` why it is not the element an `encoding element` rule
  names, as `seanchai.elements` reads its document
  ([constraints.md](constraints.md#elements)); `integer_value`,
  `time_value`, `bits_value` and `bits_problem` read a payload as its type,
  `items_hold` whether it meets a list's items, and `relation_type`,
  `compared` and `same_value` how two values compare, of `constraints.Avp`s
  (a name, a type, a payload and a grouped AVP's `members`). The Python rule
  checker, `check`, `holds` and `unique` with `Check`, `Message`, `Request`
  and `Run`, is gone, its verdicts the plugin's.

### The registry

`registry(kind, code)` returns what the corpus's registries say of a code,
as `model.Allocation`s naming the registry document, table and clause. No
`Avp`, `Message` or `Application` takes anything from it. The linter's
`registry-*` rules report where documents and registry differ.

## The export

`seanchai export -o DIR` writes the resolved corpus as JSON for the static
site and other consumers without Python. It needs no checkout or downloads.
From Python, call `seanchai.export.export_corpus(corpus, output)`;
`seanchai.export_schema` holds the shape. The layout and fields are in
[website.md](website.md#data-boundary): a document's `bases`, for one, are
the ids of the documents its `; Bases:` line names, the ones the line links
to.

## The Wireshark plugin

`seanchai wireshark-plugin -o FILE.lua` writes a Wireshark plugin that checks
every Diameter message in a capture against the corpus and cites the clause
each finding's rule is written at. It needs no checkout or downloads. From
Python, `seanchai.wireshark.generate(corpus)` returns the same text. What it
checks, its fields and preferences, and the two lines of the file a tool may
read or rewrite are in [wireshark-plugin.md](wireshark-plugin.md).

### Integer keys

The rules hold every integer a rule compares with a payload's value as its
key, a Lua string of 9 octets: 0x80 and the integer's 8 octets big-endian for
one not negative, 0x7f and those of the integer plus 2^64 for a negative,
which are the big-endian octets of the integer plus 2^71, each written as a
three-digit decimal escape (`"\128\000\000\000\000\000\000\000\005"` is
5). A range rule's `lo` and `hi`, the items of a value rule, a test or a
header test (`v`, and the `lo` and `hi` of each of `rs`), and an element's
`integer` bounds are keys; a length's, a count's and a bits rule's numbers,
all below 2^31, are plain Lua numbers. The core reads a payload's integer as
its key and compares keys octet by octet (`ikey_less`), never by `<` on
strings, which reads the locale, nor as a float, which holds no integer above
2^53 exactly; it prints one in decimal by long division over its octets. So
every Lua from 5.1 reads an Unsigned64 or Integer64 exactly, as Python does.

The rules (`--rules-only`) are a Lua chunk returning a table: `rs`, the
resolved rule set as plain data, and beside it what each AVP is.

- `rs.prints[n]`: a command's print, its document, clause, code, R bit, body,
  the application its messages are of, its error form, the rules attached to
  it (on its top level and on paths within it), and per identity the flag
  entries of each place (`any`, `uses`, `below` a grouped AVP, `inside` one
  another document defines), each bit's cell, undecided, permitted or
  defaulted with the row it rests on. `rs.by_key["16777238:272:1"]` lists the
  candidates for a header (application id, command code, 1 for a request and
  0 for an answer), `"*:272:1"` those printing no id.
  `rs.forms[n]` is an `<answer-message>` an answer with the E bit is held
  to, `rs.base_form` RFC 6733's, and `rs.requests` the request AVPs an
  answer's rules read, which `request_values` keeps.
- `rs.readings[n]`: what a document means by an identity, its type and body;
  `rs.bodies[n]` a body's slots (identity, reading, presence, bounds) and its
  `* [ AVP ]`; `rs.defaults[identity]` the reading an identity no print admits
  otherwise is held to; `rs.contested[identity]` those typed differently by
  two documents; `rs.grouped[identity]` those some document types Grouped;
  `rs.values[identity]` an Enumerated AVP's values as the registry reads its
  texts, `open` where any value may be sent.
- `rs.rules[n]`: one interpreted rule, its locator (document, clause, block
  and index), the identity it is on, where it holds (`attached` to prints and
  error forms, `format`, or `carried` along listed members, with an
  application filter), and its check, one of the operator table's
  (`seanchai.ruleset._lower`: a value test, a count, an implication, a
  members or total rule, `unique`, a relation, a flag rule), its paths bound
  to identities and its literals typed, integers as keys.
- `avps[id]`: a reading's name, the document it is read through, its
  definition's flags (the V bit is read from them), values and citations;
  `result_codes`, `bits` and `values` the numbers documents name; `cites`,
  `docs` and `elements` what findings cite and encodings read.

A table that recurs among the rule set's values is written once, as
`S[n]`, and named where it recurs, so that several prints' flag entries, say,
are one table; the core never writes into one.

`validate(rules, pdu, prefs, request)` judges one PDU: `prefs.pin` keeps the
candidates of the documents it names, and `prefs.section` that clause's
print among them, every candidate where they keep none. `request` is what
`request_values(rules, pdu)` keeps of the request it answers (`{pdu, unframed,
application, run}`, `run` the request's AVPs as `{items, complete, why}`), or
`request_read(rules, pdu, unframed, application)` from a store keeping the
octets alone; the request's AVPs are read as the
request print each rule was bound in lists them. The result holds the print
chosen and its form, the findings, the other candidates and readings, and
what was not checked: `unchecked[reason]` counts per reason (`REASON_ORDER`:
`truncated`, `unframed`, `deep`, `failed`, `untyped`, `unreadable`, `codec`,
`request-unavailable`, `request-incomplete`, `flag-scope`),
`unchecked_total` their sum and `unchecked_rules` each rule's locator, reason
and offset; `request_unchecked` and `untyped_unchecked` are the
`request-unavailable` and `untyped` counts. A check whose guard is not known
makes no finding. `result.asked` is false where the request given was not
read, being kept for another application's answers. A run's findings come
out in one order in every Lua.

## The integrations

Each target has a directory under `integrations/`. Its scripts declare their
dependencies as PEP 723 inline metadata, so `uv run` works from any
directory:

```sh
uv run integrations/python_diameter/validate.py TS29.229
uv run integrations/python_diameter/generate.py TS29.229 -o out/
```

They read the committed corpus unless `--corpus` names another.
`validate.py` checks [python-diameter](https://github.com/mensonen/diameter)
against a document; `generate.py` writes modules for it. See its
[README](../integrations/python_diameter/README.md).
