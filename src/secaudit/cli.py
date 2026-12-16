"""Command-line interface for SecAudit."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Sequence

from .password import analyze_password
from .secrets_scanner import Severity, scan_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secaudit",
        description="Audit password strength and scan files/directories for leaked secrets.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Password subcommand
    pw_parser = subparsers.add_parser(
        "password",
        help="Analyze password strength, entropy, and weak patterns.",
    )
    pw_parser.add_argument(
        "value",
        nargs="?",
        help="Password to audit (omit when using --prompt).",
    )
    pw_parser.add_argument(
        "--prompt",
        action="store_true",
        help="Prompt for the password securely without echoing input.",
    )
    pw_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output results as JSON.",
    )

    # Scan subcommand
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a file or directory for leaked secrets and credentials.",
    )
    scan_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="File or directory path to scan (default: current directory).",
    )
    scan_parser.add_argument(
        "--min-severity",
        choices=[s.name for s in Severity],
        default="LOW",
        help="Minimum finding severity to report (default: LOW).",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern to exclude (can be specified multiple times).",
    )
    scan_parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=3.5,
        help="Shannon entropy/char threshold for generic secret assignments (default: 3.5).",
    )
    scan_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output results as JSON.",
    )

    return parser


def _handle_password(args: argparse.Namespace) -> int:
    password = args.value
    if args.prompt:
        password = getpass.getpass("Enter password to audit: ")
    elif password is None:
        print("Error: provide a password argument or use --prompt.", file=sys.stderr)
        return 2

    result = analyze_password(password)
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0

    print(f"Strength:               {result.strength} ({result.score}/100)")
    print(f"Length:                 {result.length} chars (pool: {result.pool_size})")
    print(f"Effective Entropy:      {result.effective_entropy_bits} bits")
    print(f"Est. Offline Crack:     {result.estimated_crack_time_offline}")
    if result.warnings:
        print("\nWarnings:")
        for warning in result.warnings:
            print(f"  - {warning}")
    if result.recommendations:
        print("\nRecommendations:")
        for rec in result.recommendations:
            print(f"  - {rec}")
    return 0


def _handle_scan(args: argparse.Namespace) -> int:
    min_sev = Severity[args.min_severity]
    try:
        findings = scan_path(
            args.target,
            min_severity=min_sev,
            exclude_patterns=args.exclude,
            entropy_threshold=args.entropy_threshold,
        )
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        payload = {
            "target": args.target,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        if not findings:
            print(f"No secrets detected in '{args.target}'.")
        else:
            print(f"Found {len(findings)} potential secret(s) in '{args.target}':\n")
            for finding in findings:
                print(
                    f"[{finding.severity}] {finding.file_path}:{finding.line_number} "
                    f"({finding.rule_id}) - {finding.description} "
                    f"[match: {finding.redacted_match}]"
                )

    return 1 if findings else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the secaudit CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "password":
        return _handle_password(args)
    if args.command == "scan":
        return _handle_scan(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
