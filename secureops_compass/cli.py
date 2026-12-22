from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from secureops_compass.engine import assess, load_inventory
from secureops_compass.renderers import RENDERERS
from secureops_compass.rules import DOMAINS, RULES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secureops-compass",
        description="Score an organisation's security from the answers in a YAML file, and say what to fix.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("assess", help="read an inventory and write the report")
    run.add_argument("inventory", help="the YAML file with the answers")
    run.add_argument("--format", choices=sorted(RENDERERS), default="markdown", help="markdown unless you say otherwise")
    run.add_argument("--output", help="the file to write; without it the report goes to the screen")
    commands.add_parser("questions", help="list the questions and the names they have in the inventory")
    return parser


def print_questions() -> None:
    for domain, name in DOMAINS.items():
        print(name)
        for rule in (rule for rule in RULES if rule.domain == domain):
            print(f"  {rule.key}\n    {rule.question}")
        print()


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "questions":
        print_questions()
        return 0
    try:
        inventory = load_inventory(args.inventory)
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"secureops-compass: cannot read {args.inventory}: {error}", file=sys.stderr)
        return 2
    report = RENDERERS[args.format](assess(inventory))
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        print(report, end="" if report.endswith("\n") else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
