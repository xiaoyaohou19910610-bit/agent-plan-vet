from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agent_plan_vet import __version__
from agent_plan_vet.config import DEFAULT_EXTENSIONS, load_config
from agent_plan_vet.reporters import to_human, to_json, to_sarif
from agent_plan_vet.scanner import ScanOptions, scan


SEVERITY_RANK = {
    "info": 1,
    "warning": 2,
    "error": 3,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-plan-vet",
        description="Security linter for AI agent plans, skills, and automation packages.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a directory of plans, skills, or scripts.")
    scan_parser.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory).")
    scan_parser.add_argument("--config", type=Path, help="Path to an agent-plan-vet TOML config file.")
    scan_parser.add_argument(
        "--format",
        choices=("human", "json", "sarif"),
        default="human",
        help="Output format (default: human).",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("info", "warning", "error"),
        default="warning",
        help="Minimum severity that makes the command exit non-zero (default: warning).",
    )
    scan_parser.add_argument("--exclude", action="append", default=[], help="Add an exclusion pattern.")
    scan_parser.add_argument("--include-hidden", action="store_true", help="Scan hidden files and directories.")
    scan_parser.add_argument("--max-per-rule", type=int, default=20, help="Maximum findings per rule per file.")
    scan_parser.add_argument("--exit-zero", action="store_true", help="Always exit with status 0.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _run_scan(args, parser)
    parser.error(f"unknown command: {args.command}")
    return 2


def _run_scan(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    cwd = Path.cwd()
    root = Path(args.path).resolve()
    if not root.exists():
        parser.error(f"path does not exist: {root}")
    if not root.is_dir():
        parser.error(f"path is not a directory: {root}")

    config = load_config(args.config, cwd)
    scan_config = config.get("scan", {})
    extensions = set(scan_config.get("extensions", DEFAULT_EXTENSIONS))
    excludes = list(scan_config.get("exclude", []))
    excludes.extend(args.exclude)

    severity_overrides = {
        str(rule_id): str(severity)
        for rule_id, severity in config.get("severity", {}).items()
    }

    options = ScanOptions(
        path=root,
        extensions={str(item).lower() for item in extensions},
        excludes=excludes,
        include_hidden=args.include_hidden,
        max_per_rule_per_file=args.max_per_rule,
        severity_overrides=severity_overrides,
    )

    findings = scan(root, options)
    if args.format == "json":
        output = to_json(findings)
    elif args.format == "sarif":
        output = to_sarif(findings)
    else:
        output = to_human(findings)
    print(output)

    if args.exit_zero:
        return 0

    threshold = SEVERITY_RANK[args.fail_on]
    if any(SEVERITY_RANK[finding.severity] >= threshold for finding in findings):
        return 1
    return 0
