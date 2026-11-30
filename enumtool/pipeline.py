"""The scan pipeline: discovery -> per-host enumeration -> AI analysis -> report.

Components written by the partner (Windows enumeration, OllamaAnalyzer,
ReportBuilder) are loaded defensively. If one is missing or crashes, the scan
still finishes and the report explains what was skipped.
"""
from __future__ import annotations

import importlib
import logging
import sys
from typing import Callable

from enumtool.command_runner import CommandRunner
from enumtool.config import ScanConfig
from enumtool.models import AIAnalysis, CommandRecord, HostResult, OSType
from enumtool.nmap_handler import NmapHandler
from enumtool.nmap_parser import NmapParser, ParsedHost, merge_parsed
from enumtool.os_detector import OSDetector
from enumtool.scope import ScopeResult

log = logging.getLogger(__name__)

WindowsHook = Callable[[HostResult, CommandRunner], None]


def _load_windows_hook() -> WindowsHook | None:
    """Find enumtool.windows.run_windows_enumeration, or None if not written yet."""
    try:
        return importlib.import_module("enumtool.windows").run_windows_enumeration
    except (ImportError, AttributeError):
        return None


class ScanPipeline:
    """Runs one complete scan and writes the report."""

    def __init__(self, config: ScanConfig, scope: ScopeResult, *,
                 runner: CommandRunner | None = None, nmap: NmapHandler | None = None,
                 detector: OSDetector | None = None,
                 windows_hook: WindowsHook | None = None):
        # Everything is injectable so the pipeline can be tested without nmap.
        self.config = config
        self.scope = scope
        self.runner = runner or CommandRunner()
        self.nmap = nmap or NmapHandler(self.runner)
        self.detector = detector or OSDetector()
        self.windows_hook = windows_hook or _load_windows_hook()
        self.hosts: list[HostResult] = []
        self.interrupted = False

    # ------------------------------------------------------------------ run
    def run(self) -> int:
        self.hosts = self._discover()
        try:
            for number, host in enumerate(self.hosts, start=1):
                print(f"[{number}/{len(self.hosts)}] Enumerating {host.ip}")
                try:
                    self._enumerate_host(host)
                except Exception as exc:    # one bad host must not stop the scan
                    log.exception("Enumeration of %s failed", host.ip)
                    host.add_note(f"Enumeration of this host failed: {exc}")
        except KeyboardInterrupt:
            self.interrupted = True
            print("\nInterrupted: writing a partial report.", file=sys.stderr)
        self._analyze()
        return self._write_report()

    # ------------------------------------------------------------ discovery
    def _new_host(self, ip: str, records: list[CommandRecord]) -> HostResult:
        host = HostResult(ip=ip, hostname=self.scope.hostnames.get(ip, ""))
        for record in records:
            host.add_command(record)
        return host

    def _discover(self) -> list[HostResult]:
        targets = self.scope.hosts
        if self.config.skip_discovery:
            print(f"Skipping discovery: treating all {len(targets)} host(s) as up.")
            return [self._new_host(ip, []) for ip in targets]

        print(f"Discovering live hosts among {len(targets)} address(es)...")
        seen: dict[str, list[CommandRecord]] = {}
        for record in self.nmap.ping_sweep(targets):
            for ip in NmapParser.parse_up_hosts(record.output):
                seen.setdefault(ip, []).append(record)
        hosts = [self._new_host(ip, seen[ip]) for ip in targets if ip in seen]
        print(f"{len(hosts)} host(s) up, {len(targets) - len(hosts)} did not respond.")
        if not hosts:
            print("Hint: hosts that block ping and probe traffic look 'down'. "
                  "Use --skip-discovery to scan them anyway.", file=sys.stderr)
        return hosts

    # ----------------------------------------------------------- one host
    def _enumerate_host(self, host: HostResult) -> None:
        steps = [("TCP quick scan", self.nmap.tcp_quick)]
        if self.config.full_scan:
            steps.append(("full TCP scan", self.nmap.tcp_full))
        steps += [("UDP scan", self.nmap.udp_top), ("traceroute", self.nmap.traceroute)]

        merged = ParsedHost(ip=host.ip, up=True)
        for label, scan in steps:
            print(f"    {label}...")
            record = scan(host.ip)
            host.add_command(record)
            parsed = NmapParser.parse_hosts(record.output).get(host.ip)
            if parsed:
                merge_parsed(merged, parsed)
            elif not record.output.startswith("[skipped]"):
                host.add_note(f"The {label} produced no parsable nmap results.")

        NmapParser.apply_to_host(merged, host)
        result = self.detector.detect_and_apply(merged, host)
        print(f"    OS: {host.os_type.value} (confidence: {result.confidence}), "
              f"{len(host.services)} open service(s)")

        # "probable" also triggers Windows checks: they are how we verify the guess.
        if result.probable is OSType.WINDOWS:
            self._windows_enumeration(host)

    def _windows_enumeration(self, host: HostResult) -> None:
        if self.windows_hook is None:
            host.add_note("Host looks like Windows, but the Windows enumeration "
                          "module is not available in this build.")
            return
        print("    Windows enumeration...")
        try:
            self.windows_hook(host, self.runner)
        except Exception as exc:
            log.exception("Windows enumeration of %s failed", host.ip)
            host.add_note(f"Windows enumeration failed: {exc}")

    # ------------------------------------------------------------------ AI
    def _skip_ai(self, reason: str, only_missing: bool = False) -> None:
        for host in self.hosts:
            if only_missing and (host.ai.text or host.ai.skipped_reason):
                continue
            host.ai = AIAnalysis(model=self.config.ai_model, skipped_reason=reason)

    def _analyze(self) -> None:
        if self.config.no_ai:                 # no Ollama communication at all
            self._skip_ai("AI analysis was skipped because --no-ai was specified.")
            return
        if self.interrupted:
            self._skip_ai("AI analysis was skipped because the scan was interrupted.")
            return
        try:
            analyzer_cls = importlib.import_module("enumtool.ollama_analyzer").OllamaAnalyzer
        except (ImportError, AttributeError):
            self._skip_ai("AI analysis was skipped: the Ollama analyzer module is "
                          "not available in this build.")
            return
        print("Running AI analysis...")
        try:
            analyzer_cls(self.config).analyze_all(self.hosts)
        except Exception as exc:              # AI problems are never fatal
            log.exception("AI analysis failed")
            print(f"warning: AI analysis failed: {exc}", file=sys.stderr)
            self._skip_ai(f"AI analysis failed unexpectedly: {exc}", only_missing=True)

    # -------------------------------------------------------------- report
    def _write_report(self) -> int:
        try:
            builder_cls = importlib.import_module("enumtool.report_builder").ReportBuilder
        except (ImportError, AttributeError):
            builder_cls = None
        try:
            if builder_cls:
                builder_cls(self.config, self.scope, self.hosts).write()
            else:
                self._write_basic_report()
        except OSError as exc:
            print(f"error: could not write the report: {exc}", file=sys.stderr)
            return 1
        print(f"\nReport written to {self.config.output_path}")
        return 0

    def _write_basic_report(self) -> None:
        """TEMPORARY stand-in until the partner's ReportBuilder exists. Delete later."""
        log.warning("ReportBuilder not available: writing a basic placeholder report")
        lines = ["# Host Enumeration Report (basic)", "",
                 f"Started: {self.config.start_time_utc:%Y-%m-%d %H:%M} UTC", ""]
        for host in self.hosts:
            lines += [f"## Host {host.ip}", "",
                      "### Verified Information", "", host.verified_markdown(),
                      "### Unverified Information", "", host.unverified_markdown(),
                      "### AI Analysis", "", host.ai.text or host.ai.skipped_reason, "",
                      "### Command Outputs", "", host.commands_markdown()]
        self.config.output_path.write_text("\n".join(lines), encoding="utf-8")
