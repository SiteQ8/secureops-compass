from __future__ import annotations

import argparse
from pathlib import Path

from secureops_compass.engine import assess, load_inventory
from secureops_compass.renderers import render_json, render_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secureops-compass",
        description="Assess enterprise security posture and generate a report.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    assess_parser = subparsers.add_parser("assess", help="Run an assessment from a YAML inventory file.")
    assess_parser.add_argument("inventory", help="Path to the YAML inventory file.")
    assess_parser.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="markdown",
        help="Output format.",
    )
    assess_parser.add_argument(
        "--output",
        help="Optional output file path. Prints to stdout when omitted.",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command != "assess":
        parser.error("Unsupported command")

    inventory = load_inventory(args.inventory)
    result = assess(inventory)

    output_text = render_json(result) if args.format == "json" else render_markdown(result)

    if args.output:
        output_path = Path(args.output)
        output_path.write_text(output_text, encoding="utf-8")
    else:
        print(output_text)


if __name__ == "__main__":
    main()
