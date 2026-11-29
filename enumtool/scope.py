"""Target and exclusion parsing.

Turns strings like "192.168.1.0/24,server.example.com,10.0.0.5" into a final,
sorted list of IPv4 addresses with the excluded hosts removed.

Work happens in two phases so the DNS safety prompt can run in between:
  1. parse   - classify every token (no network traffic)
  2. resolve - look up DNS names, expand CIDRs, subtract exclusions
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Callable

# Refuse to expand anything larger than a /16 by accident (e.g. a typo of /8).
MAX_TARGETS = 65536

# RFC 1123 hostname: dot-separated labels of letters/digits/hyphens, max 63 chars each.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
# Anything made only of digits and dots was meant to be an IP, so a bad one is an error.
_LOOKS_LIKE_IP_RE = re.compile(r"^[\d.]+$")


class ScopeError(ValueError):
    """Raised for invalid target/exclusion input or an unsafe scope."""


@dataclass
class TargetSpec:
    """Classified tokens from one comma-separated string."""
    ips: list[ipaddress.IPv4Address] = field(default_factory=list)
    networks: list[ipaddress.IPv4Network] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)


@dataclass
class ScopeResult:
    """Final output handed to the rest of the tool."""
    hosts: list[str]                                          # sorted IPv4 strings to scan
    hostnames: dict[str, str] = field(default_factory=dict)   # ip -> name the user typed
    excluded: list[str] = field(default_factory=list)         # in-scope IPs we removed
    warnings: list[str] = field(default_factory=list)


def parse_spec(text: str, label: str = "target") -> TargetSpec:
    """Classify each comma-separated token as an IP, CIDR, or DNS name."""
    spec = TargetSpec()
    for raw in text.split(","):
        token = raw.strip()
        if not token:                       # tolerate "a,,b" and trailing commas
            continue
        if "/" in token:                    # CIDR notation
            try:
                # strict=False lets "192.168.1.5/24" mean 192.168.1.0/24
                spec.networks.append(ipaddress.IPv4Network(token, strict=False))
            except ValueError as exc:
                raise ScopeError(f"Invalid {label} subnet '{token}': {exc}") from exc
        elif _LOOKS_LIKE_IP_RE.match(token):  # IPv4 address
            try:
                spec.ips.append(ipaddress.IPv4Address(token))
            except ValueError as exc:
                raise ScopeError(f"Invalid {label} IP address '{token}': {exc}") from exc
        elif _HOSTNAME_RE.match(token):     # DNS name
            spec.hostnames.append(token.rstrip(".").lower())
        else:
            raise ScopeError(f"Invalid {label} entry '{token}' (not an IPv4, CIDR, or DNS name)")
    if not (spec.ips or spec.networks or spec.hostnames) and label == "target":
        raise ScopeError("No targets were specified.")
    return spec


def resolve_hostname(name: str) -> list[ipaddress.IPv4Address]:
    """Resolve a DNS name to its IPv4 addresses using the system resolver."""
    try:
        infos = socket.getaddrinfo(name, None, family=socket.AF_INET)
    except socket.gaierror as exc:
        raise ScopeError(f"Could not resolve '{name}': {exc}") from exc
    return sorted({ipaddress.IPv4Address(info[4][0]) for info in infos})


class ScopeResolver:
    """Combines targets and exclusions into the final host list."""

    def __init__(self, targets: str, exclusions: str = "",
                 resolver: Callable[[str], list[ipaddress.IPv4Address]] = resolve_hostname):
        # `resolver` is injectable so unit tests do not need real DNS.
        self._resolver = resolver
        self.targets = parse_spec(targets, "target")
        self.exclusions = parse_spec(exclusions, "exclusion")

    @property
    def dns_names(self) -> list[str]:
        """Every DNS name supplied, in targets or exclusions (for the safety prompt)."""
        return sorted(set(self.targets.hostnames) | set(self.exclusions.hostnames))

    def resolve(self) -> ScopeResult:
        result = ScopeResult(hosts=[])

        # ---- Build the exclusion rules ------------------------------------
        # Exclusions stay as rules (IP set + network list) and are *checked*, not
        # expanded, so excluding a huge subnet costs nothing.
        excluded_ips = set(self.exclusions.ips)
        excluded_nets = list(self.exclusions.networks)
        for name in self.exclusions.hostnames:
            # An exclusion we cannot resolve is dangerous: we could scan something
            # out of scope. Fail loudly (ScopeError propagates) instead of ignoring it.
            excluded_ips.update(self._resolver(name))

        def is_excluded(ip: ipaddress.IPv4Address) -> bool:
            return ip in excluded_ips or any(ip in net for net in excluded_nets)

        # ---- Collect candidate targets (ip -> hostname the user typed) -----
        candidates: dict[ipaddress.IPv4Address, str] = {}
        for ip in self.targets.ips:
            candidates.setdefault(ip, "")
        for net in self.targets.networks:
            if net.num_addresses > MAX_TARGETS:
                raise ScopeError(f"Subnet {net} has {net.num_addresses} addresses; "
                                 f"the limit is {MAX_TARGETS}. Use a smaller range.")
            # .hosts() skips network/broadcast addresses; /31 and /32 have none to skip.
            addrs = list(net) if net.prefixlen >= 31 else net.hosts()
            for ip in addrs:
                candidates.setdefault(ip, "")
        for name in self.targets.hostnames:
            try:
                for ip in self._resolver(name):
                    candidates[ip] = name        # remember the name for the report
            except ScopeError as exc:
                result.warnings.append(f"{exc} - skipping this target.")

        # ---- Subtract exclusions, then sort for deterministic output -------
        kept = []
        for ip in sorted(candidates):
            if is_excluded(ip):
                result.excluded.append(str(ip))
            else:
                kept.append(ip)
                if candidates[ip]:
                    result.hostnames[str(ip)] = candidates[ip]
        result.hosts = [str(ip) for ip in kept]

        if not result.hosts:
            result.warnings.append("No hosts remain in scope after applying exclusions.")
        return result
