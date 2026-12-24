"""Command line interface: skill-safety-check <path> [options]"""
from __future__ import annotations

import argparse
import json
import sys

from .scanner import SEVERITY_ORDER, render_markdown, render_text, scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="skill-safety-check",
        description="Scan an agent skill folder for hidden commands, "
                    "referral links, and data-theft patterns before installing it. "
                    "Reads text only; never runs anything inside the skill.")
    p.add_argument("path", help="Skill folder (or single SKILL.md file) to scan")
    p.add_argument("--json", action="store_true", help="Output JSON instead of text")
    p.add_argument("--markdown", action="store_true",
                   help="Output a Markdown report (good for GitHub issues/PRs)")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"],
                   default="critical",
                   help="Exit with code 1 when a finding at or above this "
                        "severity exists (default: critical). Use in CI.")
    p.add_argument("--ignore-rule", action="append", default=[], metavar="RULE",
                   help="Skip a rule id (repeatable), e.g. --ignore-rule network-call")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = scan(args.path, ignore_rules=set(args.ignore_rule))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    elif args.markdown:
        print(render_markdown(report))
    else:
        print(render_text(report), end="")

    if args.fail_on != "never":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
