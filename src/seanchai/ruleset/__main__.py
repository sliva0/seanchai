"""`python -m seanchai.ruleset explain|totals`: the installed corpus's rule
set in words, or its totals as JSON. A developer's tool, no public
command."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from ..corpus import Corpus
from ..model import Model
from . import build, explain, totals
from ._explain import parse_identity


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m seanchai.ruleset")
    commands = parser.add_subparsers(dest="command", required=True)
    told = commands.add_parser("explain", help="the rule set in words")
    told.add_argument("--application", type=int)
    told.add_argument("--document")
    told.add_argument("--identity", type=parse_identity, metavar="V:C")
    commands.add_parser("totals", help="the counts the totals file pins, as JSON")
    arguments = parser.parse_args(argv)
    books = Corpus.installed()
    rules = build(books, Model.build(books))
    if arguments.command == "totals":
        json.dump(totals(rules), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    for line in explain(
        rules,
        application=arguments.application,
        document=arguments.document,
        identity=arguments.identity,
    ):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
