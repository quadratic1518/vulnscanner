"""
Command-line interface.

Examples:
    python -m vulnscanner.cli --target 192.168.1.10 --ports 1-1024
    python -m vulnscanner.cli --target 192.168.1.0/24 --no-cve
    python -m vulnscanner.cli --target scanme.nmap.org --report out.html --format html
    python -m vulnscanner.cli --target 192.168.1.10 --nvd-api-key YOUR_KEY
"""

from __future__ import annotations
import argparse
import sys

from .engine import run_full_scan
from .report import generate
from .risk import Severity, SEVERITY_COLORS
from .scanner import NmapNotFoundError

RESET = "\033[0m"
_ANSI = {
    Severity.CRITICAL: "\033[91m",
    Severity.HIGH: "\033[38;5;208m",
    Severity.MEDIUM: "\033[93m",
    Severity.LOW: "\033[92m",
    Severity.INFO: "\033[94m",
}


def _print_banner():
    print("\033[95m" + "=" * 60)
    print("  VULNERABILITY SCANNER")
    print("=" * 60 + RESET)


def _print_summary(result):
    s = result.summary
    print(f"\nTotal Vulnerabilities: {s.total}")
    print(f"  {_ANSI[Severity.CRITICAL]}Critical: {s.critical}{RESET}")
    print(f"  {_ANSI[Severity.HIGH]}High:     {s.high}{RESET}")
    print(f"  {_ANSI[Severity.MEDIUM]}Medium:   {s.medium}{RESET}")
    print(f"  {_ANSI[Severity.LOW]}Low:      {s.low}{RESET}")
    print(f"  {_ANSI[Severity.INFO]}Info:     {s.info}{RESET}")


def _print_findings_table(result):
    print(f"\n{'HOST':<16}{'PORT':<8}{'SERVICE':<10}{'SEVERITY':<10}{'CVE ID':<18}VULNERABILITY")
    print("-" * 100)
    for f in result.sorted_findings():
        color = _ANSI[f.severity]
        print(f"{f.host:<16}{str(f.port)+'/'+f.protocol:<8}{f.service:<10}"
              f"{color}{f.severity_label:<10}{RESET}{f.cve_id or '-':<18}{f.vulnerability[:60]}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnscanner",
        description="Scan a target for open ports, services, and known CVEs.",
    )
    parser.add_argument("--target", "-t", required=True,
                        help="Target IP, hostname, or CIDR range (e.g. 192.168.1.0/24)")
    parser.add_argument("--ports", "-p", default="1-1024",
                        help="Port range/list, Nmap syntax (default: 1-1024)")
    parser.add_argument("--nmap-args", default="-sV",
                        help="Raw Nmap arguments (default: -sV). Add -sS for SYN scan (needs root).")
    parser.add_argument("--no-cve", action="store_true",
                        help="Skip NVD CVE lookups (faster, offline port/service scan only)")
    parser.add_argument("--nvd-api-key", default=None,
                        help="NVD API key to raise rate limits (optional)")
    parser.add_argument("--report", "-o", default=None,
                        help="Path to write a report file")
    parser.add_argument("--format", "-f", choices=["csv", "html", "pdf"], default="html",
                        help="Report format when --report is given (default: html)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress progress messages")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    _print_banner()
    print(f"Target: {args.target}   Ports: {args.ports}   "
          f"CVE lookup: {'off' if args.no_cve else 'on'}\n")

    def progress(msg: str):
        if not args.quiet:
            print(f"  [*] {msg}")

    try:
        result = run_full_scan(
            target=args.target,
            ports=args.ports,
            nmap_arguments=args.nmap_args,
            nvd_api_key=args.nvd_api_key,
            lookup_cves=not args.no_cve,
            on_progress=progress,
        )
    except NmapNotFoundError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"\nERROR: Scan failed: {exc}", file=sys.stderr)
        return 1

    _print_summary(result)
    _print_findings_table(result)

    if args.report:
        try:
            out_path = generate(result, args.report, args.format)
            print(f"\nReport written to: {out_path}")
        except ImportError as exc:
            print(f"\nWARNING: Could not write report: {exc}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
