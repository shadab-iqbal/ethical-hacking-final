"""Maps each nmap scan style to a Python method. Methods only RUN nmap; parsing
is done by nmap_parser.py."""
from __future__ import annotations

import logging
import os
import shlex

from enumtool.command_runner import CommandRunner
from enumtool.models import CommandRecord

log = logging.getLogger(__name__)

PING_CHUNK = 256     # addresses per discovery command (keeps commands short)


def running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


class NmapHandler:
    """Builds and runs nmap commands. Each method returns a CommandRecord
    whose .output is the raw nmap text."""

    def __init__(self, runner: CommandRunner, privileged: bool | None = None):
        self.runner = runner
        # SYN scans (-sS), OS detection (-O), UDP scans and traceroute need root.
        self.privileged = running_as_root() if privileged is None else privileged
        if not self.privileged:
            log.warning("Not running as root: using TCP connect scans; OS detection, "
                        "UDP scans and traceroute are unavailable. Use sudo for full results.")

    # -n everywhere: no reverse DNS, so scanning never queries a resolver behind
    # the operator's back (see the DNS safety feature).
    def _tcp_scan_flag(self) -> str:
        return "-sS" if self.privileged else "-sT"

    def ping_sweep(self, hosts: list[str]) -> list[CommandRecord]:
        """Host discovery. One command per chunk of PING_CHUNK addresses."""
        records = []
        for i in range(0, len(hosts), PING_CHUNK):
            chunk = hosts[i:i + PING_CHUNK]
            records.append(self.runner.run(
                ["nmap", "-n", "-sn", "-PE", "-PS22,80,443,445,3389", "-PA80,443",
                 "-T4", *chunk]))
        return records

    def tcp_quick(self, ip: str) -> CommandRecord:
        """Top 1000 ports + service versions (+ OS detection when root)."""
        args = ["nmap", "-n", "-Pn", self._tcp_scan_flag(), "-sV",
                "--top-ports", "1000", "-T4"]
        if self.privileged:
            args += ["-O", "--osscan-guess"]
        return self.runner.run(args + [ip])

    def tcp_full(self, ip: str) -> CommandRecord:
        """All 65535 ports with versions and default scripts (slow)."""
        return self.runner.run(["nmap", "-n", "-Pn", self._tcp_scan_flag(), "-sV", "-sC",
                                "-p-", "-T4", ip])

    def udp_top(self, ip: str, ports: int = 20) -> CommandRecord:
        """Most common UDP ports. Needs root, otherwise recorded as skipped."""
        args = ["nmap", "-n", "-Pn", "-sU", "--top-ports", str(ports), "-T4", ip]
        if not self.privileged:
            return CommandRecord(shlex.join(args),
                                 "[skipped] UDP scanning requires root privileges.", None)
        return self.runner.run(args)

    def traceroute(self, ip: str) -> CommandRecord:
        """Network path to the host (topology). Needs root."""
        args = ["nmap", "-n", "-Pn", "-p", "80,443", "--traceroute", ip]
        if not self.privileged:
            return CommandRecord(shlex.join(args),
                                 "[skipped] traceroute requires root privileges.", None)
        return self.runner.run(args)
