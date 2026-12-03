"""Active Directory information gathering.

* LDAP rootDSE (nmap ldap-rootdse): AD domain, forest, DC hostname and
  functional level. The rootDSE can be read without credentials.
* RDP NTLM info (nmap rdp-ntlm-info): domain, FQDN and Windows build number.
* enum4linux-ng / enum4linux: domain users through a null session, if allowed.
"""
from __future__ import annotations

from enumtool.command_runner import CommandRunner, tool_available
from enumtool.models import HostResult, OSType, WindowsInfo
from enumtool.windows import windows_parser as wp

LDAP_PORTS = (389, 3268)


class ADEnumerator:
    """Collects Active Directory details for one host."""

    def __init__(self, runner: CommandRunner):
        self.runner = runner

    def enumerate(self, host: HostResult, info: WindowsInfo, open_tcp: set[int]) -> None:
        """Run whichever AD checks the open ports allow."""
        ldap_ports = [p for p in LDAP_PORTS if p in open_tcp]
        if ldap_ports:
            self._ldap(host, info, ldap_ports)
        if 3389 in open_tcp:
            self._rdp(host, info)
        self._enum4linux(host, info)
        if 88 in open_tcp and (389 in open_tcp or "AD Naming Context" in info.extra):
            info.extra.setdefault("Domain Controller", "Yes")

    # ------------------------------------------------------------------ LDAP
    def _ldap(self, host: HostResult, info: WindowsInfo, ports: list[int]) -> None:
        record = self.runner.run(
            ["nmap", "-n", "-Pn", "-p", ",".join(map(str, ports)),
             "--script", "ldap-rootdse", host.ip], timeout=120)
        host.add_command(record)
        facts = wp.parse_ldap_rootdse(record.output)
        if facts.naming_context:
            info.extra["AD Naming Context"] = facts.naming_context
            info.extra["Domain Controller"] = "Yes"
        if facts.domain:
            info.domain = facts.domain
            host.domain = facts.domain
        if facts.forest:
            info.extra.setdefault("AD Forest", facts.forest)
        if facts.dns_hostname:
            info.extra.setdefault("FQDN", facts.dns_hostname)
            host.hostname = host.hostname or facts.dns_hostname
        if facts.functional_level:
            host.add_note(f"AD domain functional level {facts.functional_level} "
                          f"(from the LDAP rootDSE)")

    # ------------------------------------------------------------------- RDP
    def _rdp(self, host: HostResult, info: WindowsInfo) -> None:
        record = self.runner.run(
            ["nmap", "-n", "-Pn", "-p", "3389", "--script", "rdp-ntlm-info", host.ip],
            timeout=120)
        host.add_command(record)
        facts = wp.parse_rdp_ntlm(record.output)
        info.netbios_name = info.netbios_name or facts.netbios_computer
        if facts.dns_domain:
            info.domain = info.domain or facts.dns_domain
            host.domain = host.domain or facts.dns_domain
        if facts.dns_computer:
            info.extra.setdefault("FQDN", facts.dns_computer)
            host.hostname = host.hostname or facts.dns_computer
        if facts.dns_tree:
            info.extra.setdefault("AD Forest", facts.dns_tree)
        if facts.product_version:
            info.extra["Windows Build"] = facts.product_version
            release = wp.build_to_release(facts.product_version)
            host.add_note(f"Windows build {facts.product_version}"
                          + (f" suggests {release}" if release else "")
                          + " (from RDP NTLM info, not verified)")
            if host.os_type is OSType.UNKNOWN:
                host.os_type = OSType.WINDOWS
                host.add_note("OS type set to Windows from the RDP NTLM self-report")

    # ------------------------------------------------------------ enum4linux
    def _enum4linux(self, host: HostResult, info: WindowsInfo) -> None:
        if tool_available("enum4linux-ng"):
            args = ["enum4linux-ng", "-A", host.ip]
        elif tool_available("enum4linux"):
            args = ["enum4linux", "-a", host.ip]
        else:
            host.add_note("enum4linux(-ng) is not installed: null-session user "
                          "enumeration was skipped")
            return
        record = self.runner.run(args, timeout=600)
        host.add_command(record)
        facts = wp.parse_enum4linux(record.output)
        if facts.users:
            info.users = sorted(set(info.users) | set(facts.users))
            host.add_note(f"{len(facts.users)} account name(s) were listed without "
                          f"credentials: null sessions may be allowed")
        if facts.domain and not info.domain:
            info.domain = facts.domain
