"""
SecureScan CLI — pre-commit / CI security auditor.

Usage:
    securescan scan [PATH ...] [--json out.json] [--html out.html]
                     [--online] [--fail-on HIGH|MEDIUM|LOW] [--skip secrets,deps,code]
"""

import argparse
import sys
from pathlib import Path

from securescan.scanners import secrets, dependencies, code_patterns
from securescan import report

SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securescan",
        description="Scan a repo for secrets, vulnerable dependencies, and risky code patterns.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("paths", nargs="*", default=["."], help="Paths to scan (default: current directory)")
    scan_parser.add_argument("--json", metavar="FILE", help="Write JSON report to FILE")
    scan_parser.add_argument("--html", metavar="FILE", help="Write HTML report to FILE")
    scan_parser.add_argument("--online", action="store_true", help="Query OSV.dev for live dependency advisories")
    scan_parser.add_argument(
        "--fail-on", choices=["HIGH", "MEDIUM", "LOW"], default="HIGH",
        help="Exit with non-zero status if a finding at or above this severity is found (default: HIGH)",
    )
    scan_parser.add_argument(
        "--skip", default="", help="Comma-separated scanners to skip: secrets,deps,code",
    )

    return parser


def run_scan(args: argparse.Namespace) -> int:
    paths = [Path(p).resolve() for p in args.paths]
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}

    secret_findings = [] if "secrets" in skip else secrets.scan_paths(paths)
    dependency_findings = [] if "deps" in skip else dependencies.scan_paths(paths, online=args.online)
    code_findings = [] if "code" in skip else code_patterns.scan_paths(paths)

    summary = report.build_summary(secret_findings, dependency_findings, code_findings)
    report.print_cli_report(summary)

    if args.json:
        report.write_json_report(summary, args.json)
        print(f"JSON report written to {args.json}")

    if args.html:
        report.write_html_report(summary, args.html)
        print(f"HTML report written to {args.html}")

    threshold = SEVERITY_RANK[args.fail_on]
    for item in summary["findings"]:
        if SEVERITY_RANK.get(item["severity"], 99) <= threshold:
            return 1
    return 0


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "scan":
        exit_code = run_scan(args)
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
