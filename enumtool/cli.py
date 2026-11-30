"""Command-line interface: parses options, validates scope, starts the scan."""
from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from enumtool.pipeline import ScanPipeline

from enumtool.config import (DEFAULT_AI_MODEL, DEFAULT_AI_TIMEOUT,
                             DEFAULT_OLLAMA_URL, VERSION, ScanConfig)
from enumtool.dns_safety import confirm_dns_servers
from enumtool.scope import ScopeError, ScopeResolver, ScopeResult

log = logging.getLogger("enumtool")

DESCRIPTION = """\
Network enumeration tool for authorized security testing.

Discovers hosts, detects operating systems, enumerates services (plus extra
SMB/NetBIOS/Active Directory checks on Windows hosts), asks a local Ollama
model for a penetration-tester style analysis, and writes everything to a
Markdown report in the current working directory.
"""

EPILOG = f"""\
target and exclusion formats (comma-separated lists may mix all three):
  IPv4 address      192.168.1.1
  DNS name          server.example.com
  CIDR subnet       192.168.1.0/24

examples:
  Scan one host:
    sudo python enum_tool.py 192.168.1.10

  Scan a subnet but skip the gateway and a server that is out of scope:
    sudo python enum_tool.py 192.168.1.0/24 -e 192.168.1.1,192.168.1.50

  Mix targets and exclude a whole range:
    sudo python enum_tool.py 10.0.0.5,web.lab.local,172.16.0.0/28 -e 172.16.0.0/30

  Choose the report location and skip the AI step:
    sudo python enum_tool.py 192.168.1.10 -o /tmp/scan.md --no-ai

  Use a smaller Ollama model:
    sudo python enum_tool.py 192.168.1.10 --ai-model gemma4:e2b

notes:
  * Run with sudo: nmap OS detection and SYN scans need root privileges.
    Inside a virtualenv use: sudo .venv/bin/python enum_tool.py ...
  * When DNS names are given, the tool prints the configured DNS server and asks
    for confirmation (y/N). Pressing Enter means No.
  * Default report name: host_enumeration_report_YYYYMMDD_HHMM_UTC.md
    (script start time in UTC), created in the directory you run the tool from.
  * AI analysis uses a local Ollama server only (default {DEFAULT_OLLAMA_URL}).
    If Ollama or the model is unavailable the scan still completes and the
    report explains why the AI section is empty.
  * Only scan systems you own or have explicit permission to test.
"""


class OutputPathError(ValueError):
    """Raised when the report cannot be written to the requested location."""


def build_parser() -> argparse.ArgumentParser:
    """Create the argparse parser with every option the assignment requires."""
    parser = argparse.ArgumentParser(
        prog="enum_tool.py",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets", nargs="+", metavar="TARGET",
        help="IPv4 addresses, DNS names, CIDR subnets, or a comma-separated "
             "list mixing them (required)")
    parser.add_argument(
        "-e", "--exclude", metavar="HOSTS", default="",
        help="hosts to EXCLUDE from the scan (same formats as TARGET). Use this "
             "to protect out-of-scope hosts inside a target range")
    parser.add_argument(
        "-o", "--output", metavar="PATH",
        help="report file path (default: host_enumeration_report_"
             "YYYYMMDD_HHMM_UTC.md in the current directory)")

    ai = parser.add_argument_group("AI analysis (local Ollama)")
    ai.add_argument(
        "--no-ai", action="store_true",
        help="skip the AI analysis phase; no Ollama communication happens")
    ai.add_argument(
        "--ai-model", metavar="MODEL", default=DEFAULT_AI_MODEL,
        help="Ollama model to use (default: %(default)s)")
    ai.add_argument(
        "--ollama-url", metavar="URL", default=DEFAULT_OLLAMA_URL,
        help="Ollama server URL (default: %(default)s)")
    ai.add_argument(
        "--ai-timeout", metavar="SECONDS", type=int, default=DEFAULT_AI_TIMEOUT,
        help="Ollama request timeout in seconds (default: %(default)s)")
        
    scan = parser.add_argument_group("scan behaviour")
    scan.add_argument(
        "--full-scan", action="store_true",
        help="also scan all 65535 TCP ports with default scripts (thorough but slow)")
    scan.add_argument(
        "--skip-discovery", action="store_true",
        help="treat every in-scope host as up instead of pinging first; use this "
             "when hosts block ping")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="validate input and show the resolved scope, but scan nothing")    

    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show debug logging on stderr")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def default_report_name(start: datetime) -> str:
    """host_enumeration_report_YYYYMMDD_HHMM_UTC.md from the start time (UTC)."""
    start = start.astimezone(timezone.utc)
    return f"host_enumeration_report_{start:%Y%m%d_%H%M}_UTC.md"


def resolve_output_path(requested: str | None, start: datetime) -> Path:
    """Work out the final report path and verify it is writable BEFORE scanning.

    Failing here saves the operator from losing a long scan to a bad path.
    """
    if requested is None:
        path = Path.cwd() / default_report_name(start)    # cwd, not script location
    else:
        path = Path(requested).expanduser()
        if path.is_dir():                                  # "-o ./reports/" style
            path = path / default_report_name(start)
        path = path.resolve()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise OutputPathError(f"Cannot create output directory '{path.parent}': {exc}") from exc
    if not os.access(path.parent, os.W_OK):
        raise OutputPathError(f"Output directory '{path.parent}' is not writable.")
    if path.exists() and not os.access(path, os.W_OK):
        raise OutputPathError(f"Output file '{path}' is not writable.")
    return path


def setup_logging(verbose: bool) -> None:
    """Send logs to stderr so stdout stays clean."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )


def print_plan(config: ScanConfig, scope: ScopeResult) -> int:
    """Placeholder: later steps replace this with discovery, enumeration, AI, report."""
    preview = scope.hosts[:20]
    print(f"\nScope resolved: {len(scope.hosts)} host(s) to scan, "
          f"{len(scope.excluded)} excluded.")
    for ip in preview:
        name = scope.hostnames.get(ip)
        print(f"  {ip}" + (f"  ({name})" if name else ""))
    if len(scope.hosts) > len(preview):
        print(f"  ... and {len(scope.hosts) - len(preview)} more")
    print(f"Report would be written to: {config.output_path}")
    print(f"AI analysis: {'disabled (--no-ai)' if config.no_ai else config.ai_model}")
    print("\n(Dry run: nothing was scanned.)")
    return 0

def run_pipeline(config: ScanConfig, scope: ScopeResult) -> int:
    """Run the real scan."""
    return ScanPipeline(config, scope).run()

def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns a process exit code (0 ok, 1 aborted, 2 bad input)."""
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)
    start = datetime.now(timezone.utc)          # script start time, used for naming

    if args.ai_timeout <= 0:
        print("error: --ai-timeout must be a positive number of seconds", file=sys.stderr)
        return 2

    try:
        output_path = resolve_output_path(args.output, start)
        resolver = ScopeResolver(",".join(args.targets), args.exclude)

        # Safety gate: confirm the DNS server BEFORE any name is resolved.
        if resolver.dns_names and not confirm_dns_servers(resolver.dns_names):
            print("Aborted: DNS server was not confirmed. Nothing was scanned.",
                  file=sys.stderr)
            return 1

        scope = resolver.resolve()
    except (ScopeError, OutputPathError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for warning in scope.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if not scope.hosts:
        print("error: nothing to scan.", file=sys.stderr)
        return 2

    config = ScanConfig(
        start_time_utc=start,
        output_path=output_path,
        no_ai=args.no_ai,
        ai_model=args.ai_model,
        ollama_url=args.ollama_url,
        ai_timeout=args.ai_timeout,
        skip_discovery=args.skip_discovery,
        full_scan=args.full_scan,
    )
    if args.dry_run:
        return print_plan(config, scope)
    try:
        return run_pipeline(config, scope)
    except KeyboardInterrupt:
        print("\nInterrupted by user.", file=sys.stderr)
        return 130
