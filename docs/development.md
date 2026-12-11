# Development

Setup, the checks to run before a push, the conventions and the repository
map are in [CONTRIBUTING.md](../CONTRIBUTING.md). This file holds the
procedures.

The repository is a uv workspace of the two packages published to PyPI:
`seanchai` at the root and `seanchai-corpus` at `packages/seanchai-corpus/`.
`uv sync` installs both from the working tree, so the installed corpus is the
committed one. The corpus package's module only says where its data is and
its version.

## Dependencies

- The library needs `pydantic` and `click`. `show`, `commands`, `dictionary`,
  `export`, `lint`, `format` and `corpus crosscheck` need nothing more.
- The `seanchai[extract]` extra adds `python-docx` (and `lxml`) and `pypdf`.
  The dev group installs it. Only `extractor/tgpp_docx/` and two validators
  in `downloader/core.py` import them. The catalog the export reads is its
  own module, `downloader/catalog.py`, so the export does not need the extra.
- Without the extra, `corpus extract`, `corpus regenerate` and a 3GPP,
  oneM2M or `transcribed` download stop with `MissingExtraError`.
  `corpus extract-rfc`, `corpus download --only rfc` and `--only wireshark`
  work without it.
- `seanchai corpus download` needs LibreOffice's `soffice` on PATH to convert
  legacy `.doc` files, unless run with `--no-convert`. The full `sources`
  tests fail on a `--no-convert` manifest, naming the unconverted documents.

The maintainers' commands are under `seanchai corpus`. Their defaults name
this repository's directories, so run them from its root.

## CI

`.github/workflows/ci.yml` runs on every push, in five jobs side by side:
`test`, the tests without sources on the oldest Python and Lua the project
supports, Python 3.12 in a throwaway environment and `lua5.1`, in four
shares (`--shard K/4`), and `lint-build`, the linters, the type checkers,
the build and the wheels' smoke tests. `SEANCHAI_REQUIRE_LUA` names
`lua5.1` alone ([Tests](#tests)): the tests holding every Lua to the same
findings have no second Lua to compare it with there and pass or skip,
which is no failure. The newest Python and `lua5.5` are the local checks'
([CONTRIBUTING.md](../CONTRIBUTING.md#before-every-push)) and the release's
([Releases](#releases)). Each share runs pytest over four pytest-xdist
workers at most (`-n auto --maxprocesses 4`)
with `--dist loadgroup`: each test is a unit of work but for the tests
sharing a module fixture that takes a minute or more to build
(`_ONE_WORKER` in `tests/conftest.py`: the vectors read against the plugin,
in three parts of the applications, each its own group, the properties, the
export), which go to one worker, first. The groups are named by node id
in `tests/conftest.py`'s own scheduler, not by pytest-xdist's
`xdist_group` marks, so that `--shard` deals them by the same names and a
part of the vectors needs no mark of its own. `--shard K/N` keeps the K-th
of N shares: each group whole in a share of its own, every other test dealt
in collection order, so that the shares hold every module alike and
together every test once.

Run serially in one job, the two test runs took 32 and 41 minutes and the
whole workflow 75. Over four workers in one job each, they took 22 and 27
minutes on GitHub, its runner about half as quick per worker as a 16-core
machine's, where they take 12 and 10. In three shares, each job on a
4-core runner, the shares took 5 to 8 minutes on 3.14 and 6 to 11 on 3.12,
the one holding the properties the longest on 3.12 and the one holding the
vectors read against the plugin on 3.14, and the whole run 11 (four to five
minutes a share on 3.14 on the 16-core machine). Four workers peak near
7 GB, a share's near 4 to 5. With `lua5.5` beside `lua5.1` and `lua5.4` in
all six shares the run took 13 minutes, the share holding the vectors read
against the plugin the last; with it in the 3.14 shares alone, 9 and a
half. On 3.12 and `lua5.1` alone, in three shares, the run took 11
minutes, the shares 6 to 10 and a half: the vectors read against the
plugin, built in 7 minutes and read in 2 on one worker, held one share
past 9, and the work of the others filled theirs. So they are built in
three parts, each part's on a worker of its own (on a 16-core machine 1
and a half minutes each, side by side), in four shares: the shares took 7
to 9 minutes, the one holding the export and a part of the vectors the
longest, and the whole run 9.

The same workflow
runs on GitHub and on Forgejo, which reads `.github/workflows/` while
`.forgejo/workflows/` does not exist. A Forgejo instance needs:

- A runner with the label `node22` on an image with node in it, such as
  `node22:docker://docker.io/library/node:22-bookworm`. `runs-on` picks that
  label when `github.server_url` is not GitHub's.
- `DEFAULT_ACTIONS_URL` under `[actions]` reaching every action the workflow
  names. The default, `https://data.forgejo.org`, mirrors them.
- Optionally `cache.enabled: true` in the runner's config, to keep the cache
  between runs. Without it each run starts cold.

## Tests

- Tests marked `sources` run `seanchai corpus regenerate` over the documents
  in `specifications/` into a scratch directory and require every committed
  pair to come out unchanged. They fail, not skip, when sources are missing
  or a `.doc` is unconverted, so a green `uv run pytest` means they ran.
- The other tests use committed files and small fixtures
  (`tests/conftest.py`). Every committed `.dad` file round-trips, every
  correction re-applies to the raw output, and the linter's findings over the
  corpus are pinned. `holes.toml` pins the known holes, `corpus.toml` may
  name only copies the corpus holds and versions the catalog pins, and
  `corrections.json` must match `edits/corrections/` and
  `edits/interpretations/`, whose files are canonical.
- Two offline pins check extractor output. RFC 5778, 6942 and 7944, copied
  into `tests/fixtures/rfc/`, must rebuild to their committed pair; the
  `sources` tests hold the copies to the downloads, so after a download
  changes one, copy it over. The synthetic document's whole raw output is
  `tests/fixtures/tgpp_docx/synthetic.raw.dad`: after a deliberate extractor
  change, replace it with the new output and review the diff.
- `tests/test_export.py` runs `seanchai export` over the corpus in
  subprocesses, outside the repository and under two hash seeds that must
  agree byte for byte. `tests/export.sha256` pins a digest per file and leaves
  out the two versions in `index.json`, so a release does not move it. A
  failure names the changed files.
- `tests/test_packaging.py` builds both packages, pins what each holds, and
  runs the wheels from scratch environments, with and without the `extract`
  extra. It needs `uv` and no network.
- `tests/test_python_diameter_generate.py` generates python-diameter modules
  from the corpus and round-trips a Cx UAR through the real library, which is
  why the dev group holds it. `tests/test_python_diameter_validate.py` runs
  the validator against a fake library tree.
- `tests/test_wireshark_validator.py` runs the Wireshark plugin's
  `core.lua` (`src/seanchai/wireshark/`) under each of `lua5.1`, `lua5.2`,
  `lua5.3` and `lua5.5` on PATH (`lua5.4` is not looked for: the local
  checks and the release hold the core to the oldest Lua and Wireshark
  5.0's) and the plugin `seanchai wireshark-plugin` writes under `tshark`.
  Interpreters not on PATH are skipped. The `tshark` on PATH is the one run,
  and CI installs none, so the tshark tests here and in
  `tests/test_vectors.py` skip there. Where the expert info goes depends on
  the Wireshark: onto Wireshark's own AVP items from 4.7 on (5.0 the first
  stable release), on the findings' lines before
  ([wireshark-plugin.md](wireshark-plugin.md#expert-info-on-the-avp)); a
  test of each skips under the other. After changing `plugin.lua`, run them
  under a tshark of each, another put first on PATH.
- `tests/test_conformance.py` holds the core to the cases of
  `tests/conformance/` ([its README](../tests/conformance/README.md)): one
  message each and the findings a person read from the quoted clauses, under
  every Lua. Every case must pass: a case is never weakened to fit the core.
- `tests/test_metamorphic.py` holds the core to properties
  over the vectors of a seeded sample of applications (`SEANCHAI_SEED` draws
  another): a cut
  or unframed message adds no finding but of framing, a neutral extension
  of a well-formed vector adds only its note, an AVP the corpus defines that
  nothing adopts in the message's print adds nothing (chosen from the corpus
  files, not the rule set), an answer without its request adds nothing, and
  every Lua says the same.
  None of these says whether a finding is right; the conformance cases do.
- These two and `tests/test_vectors.py`, which reads every vector of every
  application against its own print, but an obsoleted document's, which the
  plugin holds to the newer document, and holds each valid one's text values
  to the forms their clauses give where the rules read part of them, are the
  plugin's release gates
  ([Releases](#releases)). They need a Lua on PATH and skip without one;
  `SEANCHAI_REQUIRE_LUA`, naming the Luas that must be there
  (`lua5.1` in CI, `lua5.1 lua5.5` before a release and in the release
  workflow), makes a missing one a usage error instead. With `lua5.1` and
  `lua5.4`, run serially, the conformance cases took about twenty seconds,
  the properties a minute and a half and the vectors seven and a half
  minutes.
- `tests/test_ruleset.py` holds the resolved rule set
  (`src/seanchai/ruleset/`), which the plugin's rules and the vectors' flags
  are read from, and nothing else. It checks the registry of what tables do
  not state (`sources.toml`: mark columns, tables outside their commands'
  clause, tables a clause gives another interface's commands (TS 29.273 4.2.3
  gives SWa STa's), reference points, rows whose cells the corpus file keeps
  in prose, prose overriding, defaulting or adopting flag cells, a default
  yielding, bit by bit, to what its own clause's tables or the tables it names
  `otherwise` state (a bit another interface's table states left undecided),
  the members of a grouped AVP an interface names applicable (`members`, its
  other members' cells undecided where they would rest on another interface's
  default or on the definition alone), notes saying a document's re-used rows
  override the specifications they reference (`[[precedence]]`, each naming
  re-used tables stating its bits), each cited with the edition it was read
  in, which must be the corpus's newest, and the clause a finding resting on
  it cites; an Enumerated AVP's values where another document extends them or
  the text leaves them open), the flag evidence of the cases the reviews named
  (a listed AVP the carrying document states nothing of holding its
  definition's row, last; a position inside another document's grouped AVP
  read from both documents, the carrying document's row deciding where a
  `[[precedence]]` note says it overrides, preferred where no text says which
  governs (`Preferred`, which `explain` shows as "preferred" and the totals
  count apart), undecided where preferring drew notes on valid vectors
  (`_flags._UNPREFERRED`)), how each rule's names are bound (per path, each
  step in the body of the grouped AVP before it), each rule's class (a block
  marked `; Holds: format` among them), the error forms, whose rules hold on
  an E-bit answer apart from every print's, and `applies`, and pins the totals
  (each bit's undecided requirements and P's undecided permissions counted
  apart, a zero kept) in `tests/fixtures/applicability-totals.json`. After a
  change to the corpus, the model or the registry, rewrite them with
  `uv run python -m seanchai.ruleset totals` and review the diff;
  `uv run python -m seanchai.ruleset explain`, with `--document`,
  `--application` or `--identity V:C`, says why a print holds an
  identity's flags as it does and where each rule holds.
- `tests/test_rule_form.py` holds the rule set's compiled form: every
  interpreted rule lowered to one check of the operator table
  (`src/seanchai/ruleset/_lower.py`) or omitted with its reason, and the
  writer (`src/seanchai/wireshark/_lua.py`) that puts the form into Lua by
  type alone, which every Lua must read byte for byte (octets with the high
  bit, an escaped zero before a digit, integer keys up to 2^64 - 1, plain
  integers no wider than 2^53), refusing what a Lua would read otherwise.
- `tests/test_engine.py` holds the core reading the compiled rule set
  (`seanchai.wireshark._engine` writes it, `seanchai wireshark-plugin` with
  it), which judges a message and says, for each rule it does not check,
  why: the rules it reads of an answer's request, a message cut short, the
  plugin's `seanchai.unchecked` fields, and that every flag finding cites a
  clause. `docs/development/engine-switch.md` classes every line the switch
  to it changed in the plugin's output over the corpus's vectors.
- The modules of one rule-language feature each (`test_flags.py`,
  `test_selectors.py`, `test_literals.py`, `test_message_operands.py`,
  `test_members_total.py`, `test_command_paths.py`, `test_value_guards.py`,
  `test_relations.py`, `test_unread.py`) read, lint and format the feature,
  hold the core to messages of a synthetic document (`tests/plugin_rules.py`)
  and build its vectors. No second checker is compared with the core:
  `seanchai.constraints` keeps the value helpers the linter, the rule set and
  the vectors read, and `tests/test_constraints.py` holds the core's reading
  of codecs and values to them.

- `tests/test_syntax.py` holds the editors' highlighting to
  `tests/fixtures/syntax/sample.dad`, a file holding every shape of line the
  [grammar](grammar.md) has, and `sample.dadx`, an interpretations file's. It
  tokenizes the samples with the TextMate grammar and pins a scope for each
  shape, and, with `vim` on PATH, colours the samples, each distinct line of
  the corpus and the interpretations files with the Vim syntax and
  requires every character's group to be the one the grammar's scope pairs
  with (`_GROUPS`). GitHub's runner has `vim`; the Forgejo container does
  not, so there the Vim half is skipped: run it locally after changing
  either module, as below.

- A whole serial `uv run pytest` peaks near 2.7 GB, and one over four
  pytest-xdist workers near 7 GB, each worker building what its tests
  need. Each heavy module builds its
  own model, dictionaries and vectors, and less than 100 MB of objects
  outlive one, but what a module frees stays the process's: `conftest.py`
  hands it back to the system (`malloc_trim`) once a module is done, or a
  run climbs past 3 GB. Its temporary files, some 700 MB, count as memory
  where `/tmp` is a tmpfs; under a memory cap with no swap, put them on
  disk with `--basetemp DIR` or `TMPDIR`.

Support for a new source-document shape is covered by the `sources` tests.
Add a synthetic test only for a rejection path.

### Pins per release

The linter's pins in `tests/test_linter.py` (`_RAW_ERRORS`, `_NOTE_COUNTS`,
`_STANDING_CORPUS_NOTES`, `_ACCEPTED_CORPUS_NOTES`, `_ELEMENT_NOTES`) key a
copy of a release the corpus holds whole by its document, `TS29.272` or
`TS29.272.raw`, which stands for that document's copy in every such release.
A copy that reads otherwise gets an entry under its own file stem,
`29214-i40`, which wins, with a comment saying what its release prints
differently; a copy held only for citations is keyed by its stem. So a
release adds entries only where its copies differ: Release 18 added six.
`tests/test_corpus.py` holds `releases.toml` to the trees, and the oracle,
the export and the model's tests read the newest release unless they name
another.

### Editor syntax

A format change reaches four files: the TextMate grammar
(`src/seanchai/dad/syntax/dad.tmLanguage.json`), its copy under
`editors/vscode/syntaxes/`, the Vim syntax (`editors/vim/syntax/dad.vim`) and
the sample. Add the new shape to `sample.dad` (it must parse), or to
`sample.dadx` for an interpretations file's own lines, a scope for it to
`_SCOPED` or `_SCOPED_DADX`, the patterns to both modules, and copy the
grammar over. Then:

```sh
uv run pytest tests/test_syntax.py      # the Vim half needs vim on PATH
uv run pytest tests/test_export.py --update-export-pin
```

The export ships the grammar for the site, so a grammar change moves the
export pin, and the explorer's committed copy of the grammar must be
regenerated from the new export.

## Rebuilding the corpus

The corpus in `packages/seanchai-corpus/src/seanchai_corpus/dad/` is derived
from the downloaded sources and the edit layers.

1. `uv run seanchai corpus download` fetches the catalog into
   `specifications/`.
2. `uv run seanchai corpus regenerate` rebuilds every document, the raw
   mirror and `corrections.json`, merging each document's interpretations
   file after its corrections.
3. `git diff --stat packages/seanchai-corpus` shows what changed.
4. If the export changed, review it and run
   `uv run pytest tests/test_export.py --update-export-pin`.
5. Commit `corrections.json` with the edits it records. Changing a
   correction, even only its reason, without regenerating fails `uv run pytest`.

`regenerate` prints one line per document:

| Status | Meaning |
|---|---|
| `unchanged`, `changed` | rebuilt |
| `replaced` | the manifest holds a newer version; the old pair is removed |
| `new` | added with `--add` |
| `not-converted` | a legacy `.doc` downloaded with `--no-convert`; skipped |
| `not-in-manifest` | the manifest lacks the document; the run fails |
| `failed` | with the reason |

Under each document it prints the extractor's warnings and a warning for each
declaration whose version range does not cover the parsed version.
Transcriptions are rebuilt from `edits/transcriptions/`.

Under a `replaced` document it prints what the new copy changes for a stack,
as `diff:` counts by impact and a `breaking:` line per breaking change
([consumers.md](consumers.md#what-changed)). Under a document it also
prints, as `unclaimed:`, each table no reading
claims that resembles a definition and `edits/unclaimed.json` does not list,
and fails the document. Look each over: a new shape the extractor should
read, or prose in a grid. `--acknowledge-unclaimed` lists them, and drops
what the documents rebuilt no longer print; write each new entry's `reason`
in the file, which acknowledging again keeps
([extractor.md](extractor.md#unclaimed-tables)). A document with a copy
left unconverted keeps its entries, since not all its tables were read.

A run writes all or nothing. It builds every document, removes replaced
pairs, writes `corrections.json` and, with `--expand-ranges`, rewrites the
edit files in a scratch copy, and copies the changes over only when nothing
failed. A failed run says so and leaves the corpus and `edits/` as they were.

`regenerate` writes `.dad` files and `corrections.json` only. It does not set
the corpus's version ([Releases](#releases)) and does not touch `corpus.toml`,
`holes.toml` or `interfaces.toml`, which are edited by hand.

## Adding a document

`<SpecRef>` is the document's reference, such as `TS29.272` or `RFC6733`.

1. Add a `[[tgpp]]` or `[[rfc]]` entry to `src/seanchai/downloader/specs.toml`
   with its number, title and, unless the default covers it, a `reason`. Run
   `uv run seanchai corpus download`.
2. Run `uv run seanchai corpus regenerate --add <SpecRef>`. A shape the
   extractor rejects fails with the reason. An entry marked `out_of_scope` is
   refused ([extractor.md](extractor.md#out-of-scope)).
3. Run `uv run seanchai lint` on the new file under the corpus's `raw/`. Each
   error is a source typo (input patch), a reading the extractor should not
   make undeclared (quirk) or wrong data (correction); see
   [corrections.md](corrections.md).
4. Declare the fixes in `edits/` and run `uv run seanchai corpus regenerate`
   again. A hole the document brings fails `Model.build` and `seanchai lint`:
   fix it or record it in `holes.toml`
   ([corrections.md](corrections.md#the-record-of-known-holes)).
5. If the document cites others across releases, add the `corpus.toml` entry
   its references clause needs, with `citing_version` and evidence
   ([consumers.md](consumers.md#resolution-across-releases)).
6. Give the document its entry in `interfaces.toml`: the Diameter interfaces
   or reference points it specifies, or for an RFC its application, read from
   its scope clause and table of contents. See below.
7. Review the export diff and run
   `uv run pytest tests/test_export.py --update-export-pin`.
8. Run `uv run pytest`. Update the linter pins in `tests/test_linter.py` only
   after reading what each failure says.
9. Commit the raw and corrected files, the edit files, the catalog entry,
   `corrections.json`, any `corpus.toml` entry, the `interfaces.toml` entry
   and `tests/export.sha256`.

An `interfaces.toml` entry lists names as the specification spells them,
comma-separated in a TOML list: the Diameter ones, not every interface the
document mentions. Key it by reference under `[references]`, or by file stem
under `[documents]` where one edition's names differ from the others' (TS
29.212's St is not in its Release 11 edition, `29212-bj0`). A document with
none gets an empty list, so that it reads as decided; a document with no entry
fails `tests/test_corpus.py`. The export writes the names as each document's
`interfaces` in `index.json`.

## Version upgrades

`seanchai corpus download` fetches the versions `releases.toml` pins, so the
corpus rebuilds from what it was built from
([downloader.md](downloader.md#releases)). To move a release on,
`uv run seanchai corpus download --pin-release 19` re-reads the archive for
the release's newest versions with a published ETSI PDF and pins them, and a
new version appears as `replaced` on the next `regenerate`. Commit
`releases.toml` with the corpus it built.

1. Diff the old raw file against the new raw file. This shows the
   specification's changes with the corrections held still. `regenerate`'s
   `diff:` line, and `seanchai diff` over the old and new corrected files,
   say what of it a stack sees, and whether each change is the document's or
   ours ([consumers.md](consumers.md#what-changed)).
2. A correction whose `expect` no longer matches fails the rebuild. That
   usually means upstream fixed the error: delete the declaration.
3. Diff the corrected files.
4. Re-read the new copy's references clause for every `corpus.toml` entry
   keyed by the document (`cited_version`, `latest_edition`,
   `cited_revision`, `stand_in`, `release_stand_in`, `release_fill`). Move
   `citing_version` to the new version where the clause says the same;
   otherwise update the entry and its evidence, or remove it if it is no
   longer needed. An entry left at a version the corpus no longer holds fails
   every load of the corpus. A document held in two releases has an entry per
   copy.
5. Re-read each excluded clause; remove the `[[exclude]]` if the new version
   finishes it ([extractor.md](extractor.md#exclusions)).
6. Run `uv run seanchai corpus regenerate --expand-ranges` to widen the
   version ranges of every declaration that applied cleanly.
7. Look over each `unclaimed:` table the new version prints, then run with
   `--acknowledge-unclaimed` and write each new entry's `reason`.

If the extractor changed since the old raw file was committed, re-extract the
old version with the current code before diffing:

```sh
uv run seanchai corpus download --spec TS29.272 --version 19.5.0
uv run seanchai corpus regenerate --spec TS29.272 -o /tmp/old \
    --manifest specifications/versions/TS29.272/19.5.0/manifest.json
diff -u /tmp/old/raw/3gpp/rel-19/29272-j50.raw.dad \
    packages/seanchai-corpus/src/seanchai_corpus/dad/raw/3gpp/rel-19/29272-j60.raw.dad
```

`-o` keeps the old pair out of the corpus.

A corrected file prints each interpreted block's `; Versions:` line, so a
run with `--expand-ranges` builds a document whose ranges it widened again
from the widened files, every copy of it, and reports its copies together
after the last: one run leaves the corpus as a second, plain run would.

`--expand-ranges` rewrites `first_version`/`last_version` in
`edits/sources/<SpecRef>.toml`, the `versions=` string literal in
`edits/corrections/<SpecRef>.py` and a block's `; Versions:` line in
`edits/interpretations/<SpecRef>.dadx`, moving only the bound the version
passed and keeping layout and comments. It prints each change as `expanded:`.
An `Accept` is widened only while it still matches its finding, and is
otherwise printed as `not widened, stale:`. A literal it cannot rewrite
(outside the top-level `CORRECTIONS` statements, in a lambda, conditional or
filtered comprehension, split by comments, or computed) is printed as
`not widened, widen it by hand:`. Every block of an interpretations file is
widened where it applied, its range being a line of its own: to each copy of
a release the corpus holds whole whose clause prints its quotes, and with
`--offer-cited` to a copy held only for citations too
([constraints.md](constraints.md#the-interpretations-file)).

### A new release

A new 3GPP release upgrades every document at once. The newest release the
corpus holds whole moves on to it, or the new release is added beside it.

1. Run `uv run seanchai corpus download --pin-release 20`. To move on rather
   than add, delete the old release's table from `releases.toml` first.
2. Name the release under `releases` in `corpus.toml` (in place of the old
   one when moving on), and run `uv run seanchai corpus regenerate` with
   `--add` for each document. Moving on, each copy moves into the new tree
   as `replaced`; the old pairs and empty trees are removed. Each document is
   read with the declarations of the release below it
   ([extractor.md](extractor.md#releases)).
3. A `find` or `expect` that now fails is usually a fix upstream adopted:
   remove it. A new shape needs an extractor change or a new declaration.
4. Do steps 4 and 5 of the version upgrade for every document. Also redo each
   `release_stand_in` and `release_fill` comparison against the new copy and
   move its `version` to it. Where the citing and cited copies differ for what
   the citing copy uses, pin the older version it means. Commit the
   `corpus.toml` changes with the corpus, since `regenerate` cannot write
   `corrections.json` while an entry names a missing copy.
5. Re-read every `Supply`'s cited clause: a non-specific reference moves to
   the cited document's latest version (TS 29.272's TS 32.422 gained values
   in Release 19).
6. Run `uv run seanchai corpus regenerate --expand-ranges` once the corpus
   holds the new copies, since acceptances are checked against them.

Moving a document's version this way is a corpus release only; the library
does not change.

### An older release

Going back adds a release the corpus holds whole beside the others, as
Release 18 was added beside 19.

1. Run `uv run seanchai corpus download --pin-release 18`. A catalogued
   document with no version in the release is left out of it and named.
2. Run `uv run seanchai corpus regenerate --expand-ranges` with `--add` for
   each document the release holds. Each copy is read with its own release's
   declarations where some range spans it, else with those of the oldest
   release above, each checked as ever; interpretations are offered and
   carried only where their quotes are found
   ([extractor.md](extractor.md#releases),
   [constraints.md](constraints.md#the-interpretations-file)).
3. Read the source wherever a declaration fails: the defect may be absent
   in the older copy, or printed otherwise. Declare what the older copy
   needs ranged to its version alone, and keep a declaration out of a copy it
   does not hold on by giving the release a reviewed range (widening the
   others to it). Widen by hand the declarations added after the move to
   the newer release whose defect the older copy prints too: `seanchai lint`
   reports them as the older raw copy's errors left uncorrected.
4. Name the release under `releases` in `corpus.toml` once its tree is
   committed: `Rules.check` refuses a release with no copy. Add the
   `corpus.toml` entries its copies' references clauses need, keyed by their
   versions.
5. Build it: `Model.build(corpus, release=18)` must find every hole in the
   record. A hole only the older release reads gets an entry with
   `releases = [18]`; one in a copy a citation reaches outside the view is
   named with that copy's version (holes.toml's `TS29.061 V19.1.0`).
6. Update the pins the tests hold for the new copies where they differ from
   the newer release's ([Pins per release](#pins-per-release)), and the export
   pin.

## Releases

The two packages are released separately, each from its own tag:

| Package | Version | Tag |
|---|---|---|
| `seanchai` | semantic, `0.1.0` | `seanchai-v0.1.0` |
| `seanchai-corpus` | the date the corpus was regenerated, `2026.11.11`, or `2026.11.11.1` for a same-day fix | `corpus-2026.11.11` |

Each version is set once, in the package's `pyproject.toml`, by `uv version`,
which updates the lockfile too. `tests/test_packaging.py` requires the corpus
version to be a real date without leading zeros, since PEP 440 drops them.
PyPI accepts a version once, so a fix released the same day adds its number:
`2026.11.12.1`, then `.2`, which PEP 440 orders after the day's first.

The library's `corpus` extra names the oldest corpus it reads: the first
release of the oldest format in `corpus.FORMATS`. Raise it when the library
stops reading a format ([The corpus format](#the-corpus-format)).

To release the corpus from a commit holding the regenerated corpus:

```sh
version=$(date +%Y.%-m.%-d)
uv version --package seanchai-corpus "$version"
git commit -am "release corpus $version"
git tag "corpus-$version"
git push github main "corpus-$version"
gh workflow run release.yml --ref "corpus-$version" -f publish=seanchai-corpus
```

A library release is the same with `uv version --package seanchai 0.2.0`, the
tag `seanchai-v0.2.0` and `-f publish=seanchai`.

`.github/workflows/release.yml` runs only when started by hand; on Forgejo its
jobs are skipped. It installs `lua5.1`, builds `lua5.5` from lua.org's
source (5.5.1, the Lua Wireshark 5.0's official builds pin, its checksum
pinned in the workflow), and runs the tests without sources on Python 3.14
and on 3.12, with `SEANCHAI_REQUIRE_LUA="lua5.1 lua5.5"`, so that the
conformance cases, the properties and the vectors run rather than skip
under both Luas and are held to the same findings under each, builds both
packages,
checks that the tag names the built version, and smoke-tests the wheels. It
publishes only when run on a package's tag with `publish` naming that
package, through PyPI trusted publishing: each PyPI project trusts the
repository `sliva0/seanchai`, the workflow `release.yml` and a GitHub
environment, `pypi` for `seanchai` and `pypi-corpus` for `seanchai-corpus`.
Both environments must exist. They differ because PyPI accepts one pending
publisher per repository, workflow and environment.

To try a release without publishing, run it anywhere but a tag, or with the
default `publish=none`. The built distributions are kept as artifacts of the
run:

```sh
gh workflow run release.yml --ref main
```

The first release of each package needs a pending trusted publisher on PyPI,
added under "Publishing" in the account with the names above. Publish
`seanchai-corpus` first, since the library's `corpus` extra cannot install
until it exists.

## The corpus format

`corpus.toml` states the format, `format = 2`, and `corpus.FORMATS` lists the
formats the library reads, `(2,)`. Format 2 opened the mark columns, folded
`Reprinted AVP` into `Grouped AVP` as `; Reprints:`, and added
`; Obsoletes:`, private documents, the `Information Elements` block (with
its `AVP Cat` columns, nested rows and TS 32.299's categories), the
`Command Result Codes` block, the `values` kind of value table, and the
`Interpreted Constraints` block with the `interpret` kind of
`corrections.json`.
Format 1 is not read: nothing depends on a format 1 corpus, so a second
grammar would serve no one. The library's `corpus` extra names the first
format 2 corpus once it is released. Loading another
format raises `corpus.CorpusFormatError` before any `.dad` file is parsed,
naming both numbers and the package to upgrade. A directory without
`corpus.toml` has no format check and no resolution rules, and is loaded as
it parses; a `holes.toml` beside its files is still read
([consumers.md](consumers.md#known-holes)).

Bump the number when a library that reads the old format would misread or
refuse the corpus:

- a change to the `.dad` grammar the parser does not accept, such as a new
  block type;
- a change to the directory layout (the trees, the raw mirror, the records);
- a change to the schema of `corpus.toml`, `holes.toml` or
  `corrections.json`.

A new document, version, `corpus.toml`, `holes.toml` or `interfaces.toml`
entry, or correction is not a format change. Nor is a new file beside them,
which an older library does not read: `interfaces.toml` is a file of its own
because `Rules.load` refuses a table of `corpus.toml` it does not know, so a
table there would have needed a format bump.

To bump it:

1. Release the library with the new number in `FORMATS`, beside the old one
   if possible.
2. Release the corpus stating the new number.
3. Raise the `corpus` extra's lower bound only when the old number leaves
   `FORMATS`.

The extra has no upper bound. A date-versioned corpus cannot know which
release will change the format, and the format check already makes an older
library fail at load with a message to upgrade `seanchai`. Consumers who want
neither pin both packages
([consumers.md](consumers.md#installing-the-corpus)).
