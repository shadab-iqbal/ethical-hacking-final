"""Turns raw nmap text output into structured data (regex based)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from enumtool.models import HostResult, Service

# "Nmap scan report for 192.168.1.5"  or  "Nmap scan report for name (192.168.1.5)"
_REPORT_RE = re.compile(
    r"^Nmap scan report for (?:(?P<name>\S+) \((?P<ip1>[\d.]+)\)|(?P<ip2>[\d.]+))\s*$",
    re.MULTILINE)
# "22/tcp   open  ssh   OpenSSH 8.9p1 ..."   (version column is optional)
_PORT_RE = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp)\s+(?P<state>\S+)\s+(?P<service>\S+)"
    r"(?:\s+(?P<version>.*\S))?\s*$")
# "Linux 5.0 - 5.14 (96%), Linux 4.15 - 5.8 (93%)"
_GUESS_RE = re.compile(r"\s*(.+?) \((\d+)%\)\s*(?:,|$)")
_MAC_RE = re.compile(r"^MAC Address: (?P<mac>[0-9A-Fa-f:]{17})(?: \((?P<vendor>.*)\))?")
_DISTANCE_RE = re.compile(r"^Network Distance: (\d+) hops?")
_HOP_RE = re.compile(r"^\s*(\d+)\s+[\d.<]+ ms\s+(.+?)\s*$")
_SERVICE_INFO_OS_RE = re.compile(r"\bOS: ([^;]+)")
_SERVICE_INFO_HOST_RE = re.compile(r"\bHost: ([^;]+)")


@dataclass
class ParsedHost:
    """Everything extracted from one host's block of nmap output."""
    ip: str
    up: bool = False
    hostname: str = ""
    services: list[Service] = field(default_factory=list)       # confirmed open ports
    uncertain: list[str] = field(default_factory=list)          # open|filtered etc.
    os_details: str = ""                                        # "OS details:" line
    os_guesses: list[tuple[str, int]] = field(default_factory=list)  # (name, accuracy %)
    running: str = ""                                           # "Running:" line
    os_cpe: str = ""
    service_info_os: str = ""                                   # "Service Info: OS: ..."
    service_info_host: str = ""
    mac: str = ""
    mac_vendor: str = ""
    distance: int | None = None
    hops: list[tuple[int, str]] = field(default_factory=list)   # traceroute
    script_lines: list[str] = field(default_factory=list)       # raw "|" NSE output


class NmapParser:
    """Stateless parsing helpers for nmap's normal (-oN style) output."""

    @staticmethod
    def _split_blocks(text: str) -> list[tuple[str, str, str]]:
        """Split output into (ip, hostname, block_text), one per host report."""
        matches = list(_REPORT_RE.finditer(text))
        blocks = []
        for i, m in enumerate(matches):
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            ip = m.group("ip1") or m.group("ip2")
            blocks.append((ip, m.group("name") or "", text[m.end():end]))
        return blocks

    @classmethod
    def parse_up_hosts(cls, text: str) -> list[str]:
        """Ping-sweep output -> IPs that answered ('Host is up')."""
        return [ip for ip, _name, block in cls._split_blocks(text) if "Host is up" in block]

    @classmethod
    def parse_hosts(cls, text: str) -> dict[str, ParsedHost]:
        """Scan output (one or many hosts) -> {ip: ParsedHost}."""
        return {ip: cls._parse_block(ip, name, block)
                for ip, name, block in cls._split_blocks(text)}

    @staticmethod
    def _parse_block(ip: str, hostname: str, block: str) -> ParsedHost:
        host = ParsedHost(ip=ip, hostname=hostname, up="Host is up" in block)
        in_trace = False
        for line in block.splitlines():
            if line.startswith("|"):                       # NSE script output
                host.script_lines.append(line)
                continue
            if line.startswith("TRACEROUTE"):
                in_trace = True
                continue
            if in_trace:
                if not line.strip():
                    in_trace = False
                elif (m := _HOP_RE.match(line)):
                    host.hops.append((int(m.group(1)), m.group(2)))
                continue

            if (m := _PORT_RE.match(line)):
                port, proto = int(m.group("port")), m.group("proto")
                name = m.group("service").rstrip("?") or "unknown"   # "?" = nmap guess
                version = (m.group("version") or "").strip()
                if m.group("state") == "open":
                    host.services.append(Service(port, proto, name, version))
                elif m.group("state").startswith("open|"):   # e.g. open|filtered (UDP)
                    host.uncertain.append(
                        f"{port}/{proto} ({name}) is {m.group('state')}: not confirmed open")
            elif line.startswith("OS details:"):
                host.os_details = line.split(":", 1)[1].strip()
            elif line.startswith("Aggressive OS guesses:"):
                guesses = line.split(":", 1)[1]
                host.os_guesses = [(g.group(1).strip(), int(g.group(2)))
                                   for g in _GUESS_RE.finditer(guesses)]
            elif line.startswith("Running:"):
                host.running = line.split(":", 1)[1].strip()
            elif line.startswith("OS CPE:"):
                host.os_cpe = line.split(":", 1)[1].strip()
            elif line.startswith("Service Info:"):
                if (m := _SERVICE_INFO_OS_RE.search(line)):
                    host.service_info_os = m.group(1).strip()
                if (m := _SERVICE_INFO_HOST_RE.search(line)):
                    host.service_info_host = m.group(1).strip()
            elif (m := _MAC_RE.match(line)):
                host.mac, host.mac_vendor = m.group("mac"), m.group("vendor") or ""
            elif (m := _DISTANCE_RE.match(line)):
                host.distance = int(m.group(1))
        return host

    @staticmethod
    def apply_to_host(parsed: ParsedHost, host: HostResult) -> None:
        """Copy parsed facts into the shared HostResult.

        Confirmed facts go to the verified fields; guesses go to unverified notes.
        The OS TYPE is decided later by os_detector.py, not here.
        """
        if parsed.hostname and not host.hostname:
            host.hostname = parsed.hostname
        for svc in parsed.services:
            host.add_service(svc)
            if svc.version:
                host.add_note(f"{svc.name} '{svc.version}' detected on {svc.port}/{svc.protocol}"
                              f"; version not verified, check it against known CVEs")
        for text in parsed.uncertain:
            host.add_note(text)
        if parsed.os_details:
            host.add_note(f"Nmap OS details: {parsed.os_details}")
        elif parsed.os_guesses:
            name, acc = parsed.os_guesses[0]
            host.add_note(f"Nmap OS guess: {name} ({acc}% confidence)")
        if parsed.mac:
            host.add_note(f"MAC address {parsed.mac}"
                          + (f" (vendor: {parsed.mac_vendor})" if parsed.mac_vendor else ""))
        if parsed.hops:
            path = " -> ".join(addr for _n, addr in parsed.hops)
            host.add_note(f"Network path: {path}")

def merge_parsed(base: ParsedHost, other: ParsedHost) -> None:
    """Fold the results of another scan of the same host into `base`."""
    base.up = base.up or other.up
    # Same port seen twice: keep whichever entry has the longer (better) version text.
    index = {(s.port, s.protocol): i for i, s in enumerate(base.services)}
    for svc in other.services:
        key = (svc.port, svc.protocol)
        if key not in index:
            base.services.append(svc)
            index[key] = len(base.services) - 1
        elif len(svc.version) > len(base.services[index[key]].version):
            base.services[index[key]] = svc
    for text in other.uncertain:
        if text not in base.uncertain:
            base.uncertain.append(text)
    # Single-value fields: first non-empty value wins.
    for attr in ("hostname", "os_details", "running", "os_cpe", "service_info_os",
                 "service_info_host", "mac", "mac_vendor"):
        if not getattr(base, attr) and getattr(other, attr):
            setattr(base, attr, getattr(other, attr))
    if not base.os_guesses:
        base.os_guesses = list(other.os_guesses)
    if base.distance is None:
        base.distance = other.distance
    if not base.hops:
        base.hops = list(other.hops)
    base.script_lines += [ln for ln in other.script_lines if ln not in base.script_lines]
