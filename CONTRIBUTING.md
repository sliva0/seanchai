# Contributing

## Setup

Run `uv sync`; uv installs Python and the dev group. The library supports
Python 3.12 and newer, which ruff and both type checkers target; development
runs on 3.14 (`.python-version`).

## Before every push

CI (`.github/workflows/ci.yml`) runs the tests on Python 3.12 under
`lua5.1`, and the linters, type checkers and build. Locally, during work,
run the tests on one Python, the development one or 3.12, under `lua5.5` or
`lua5.1` as fits, and the rest:

```sh
uv sync --locked
uv run pytest -m "not sources" -n auto --maxprocesses 4 --dist loadgroup
uv run ruff check .
uv run ruff format --check .
uv run rumdl check .
uv run ty check
uv run basedpyright
uv build --all-packages --no-sources
```

Before a release, run the tests on both Pythons under both Luas, as the
release workflow does:

```sh
export SEANCHAI_REQUIRE_LUA="lua5.1 lua5.5"
uv run pytest -m "not sources" -n auto --maxprocesses 4 --dist loadgroup
uv run --locked --isolated --python 3.12 \
    pytest -m "not sources" -n auto --maxprocesses 4 --dist loadgroup
```

`-n auto --maxprocesses 4` runs four pytest-xdist workers at most, which
peak near 7 GB together; with less memory, give fewer (`-n 2`) or drop it.
`--dist loadgroup` keeps the tests sharing a fixture that takes minutes to
build on one worker (docs/development.md#ci).

`SEANCHAI_REQUIRE_LUA` makes the tests holding the Wireshark plugin's core
fail rather than skip without the Luas it names: CI sets it to `lua5.1`,
the release workflow to `lua5.1 lua5.5`. `lua5.4` is no longer looked for;
the tests run under each of `lua5.1`, `lua5.2`, `lua5.3` and `lua5.5` on
PATH.

Every command must pass. Fix a failure; do not suppress it, and do not push
while any of them is red. CI then smoke-tests the built wheels
(`tests/smoke_installed.py`, `tests/smoke_extract.py`).

After a Markdown or TOML change, `uv run rumdl check .` and
`uv run pytest tests/test_docs.py tests/test_toml_files.py` are the quick
checks, but the full list is the rule. `uv run pytest` without `-m` also runs
the `sources` tests, which need `uv run seanchai corpus download`.

## Pins a change moves

- `tests/export.sha256`: review the export diff, then run
  `uv run pytest tests/test_export.py --update-export-pin`.
- The corpus's `corrections.json`: `uv run seanchai corpus regenerate`
  rewrites it. Commit it with the edits it records.
- `edits/unclaimed.json`, the tables no reading claims:
  `uv run seanchai corpus regenerate --acknowledge-unclaimed` rewrites it
  once you have looked over what it lists.
- The linter's findings over the corpus: `_RAW_ERRORS`, the note counts,
  `_STANDING_CORPUS_NOTES` and `_ACCEPTED_CORPUS_NOTES` in
  `tests/test_linter.py`, keyed by document for the releases the corpus holds
  whole and by file stem where one release's copy differs
  ([development.md](docs/development.md#pins-per-release)). Edit them by hand
  after reading the failure.
- `src/seanchai/downloader/releases.toml`, the versions each release is
  fetched at: `uv run seanchai corpus download --pin-release N` rewrites it.
  Commit it with the corpus it built.

[docs/development.md](docs/development.md) has the procedures.

## Conventions

- Markdown prose and TOML keep to 80 columns, comments included. Tables,
  fenced code and a line that is one unbroken token or link may run long.
- A long TOML prose field (`reason`, `title`) is a multi-line basic string
  with no backslash continuations; readers collapse its whitespace. An exact
  field (`find`, `replace`, `url`) stays on one line.
- Comments explain why. Code that handles a document's quirk cites the
  specification and clause.
- Public functions have docstrings; a module docstring states its role. A
  public module lists its API in `__all__`; a CLI-only module is underscored.
- Docs describe what exists: no status tables, ticket ids or acceptance
  criteria.
- A suppression takes the narrowest form that works, with the reason beside
  it. Where the type checkers disagree, use `# pyright: ignore[...]`.

## Repository map

| Path | Holds |
|---|---|
| `src/seanchai/` | the library and the `seanchai` command (`cli/`: the consumer, file and `corpus` commands); `wireshark/` the Wireshark plugin's generator and Lua |
| `packages/seanchai-corpus/` | the corpus package; the `.dad` files are under `src/seanchai_corpus/dad/` |
| `edits/` | per-document `sources/` (input patches, quirks, exclusions), `corrections/`, `interpretations/` (`.dadx`, interpreted constraints) and `transcriptions/`; `unclaimed.json` |
| `tests/` | tests for both packages |
| `integrations/` | consumer scripts and staged Wireshark dictionary patches |
| `editors/` | `.dad` and `.dadx` syntax highlighting for VS Code, Vim and Neovim |
| `specifications/` | downloaded sources, git-ignored |

Everything else is in [docs/](docs/): [development](docs/development.md),
[format](docs/dad-format.md), [grammar](docs/grammar.md),
[corrections](docs/corrections.md), [extractor](docs/extractor.md),
[linter](docs/linter.md), [downloader](docs/downloader.md),
[oracle](docs/oracle.md), [consumers](docs/consumers.md),
[constraints](docs/constraints.md),
[website](docs/website.md), [Wireshark plugin](docs/wireshark-plugin.md).
