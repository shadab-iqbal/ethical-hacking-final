"""SMB enumeration: OS discovery, dialects, signing, shares and users.

Tools: nmap SMB NSE scripts (always) and `smbclient -L` (when installed).
nmap's share/user scripts mostly need SMBv1, so smbclient is used as well
because it can list shares anonymously over SMB2/3.
"""
from __future__ import annotations

from enumtool.command_runner import CommandRunner, tool_available
from enumtool.models import HostResult, OSType, WindowsInfo
from enumtool.windows import windows_parser as wp

SMB_PORTS = (139, 445)
SMB_SCRIPTS = (
    "smb-os-discovery", "smb-protocols", "smb-security-mode",
    "smb2-security-mode", "smb-enum-shares", "smb-enum-users",
)


class SMBEnumerator:
    """Runs and interprets SMB checks for one host."""

    def __init__(self, runner: CommandRunner):
        self.runner = runner

    def enumerate(self, host: HostResult, info: WindowsInfo, open_tcp: set[int]) -> None:
        """Fill `info` and `host` with SMB findings."""
        ports = [p for p in SMB_PORTS if p in open_tcp] or [445]
        record = self.runner.run(
            ["nmap", "-n", "-Pn", "-p", ",".join(map(str, ports)),
             "--script", ",".join(SMB_SCRIPTS), host.ip], timeout=300)
        host.add_command(record)
        facts = wp.parse_smb_scripts(record.output)
        self._apply(host, info, facts)
        self._smbclient(host, info)

    # ------------------------------------------------------------------
    @staticmethod
    def _apply(host: HostResult, info: WindowsInfo, facts: wp.SMBFacts) -> None:
        if facts.os:
            info.smb_os = facts.os
            # A Windows host describing itself over SMB is strong evidence.
            if "windows" in facts.os.lower() and host.os_type is OSType.UNKNOWN:
                host.os_type = OSType.WINDOWS
                host.add_note(f"OS type set to Windows from the SMB self-report "
                              f"({facts.os})")
        info.netbios_name = info.netbios_name or facts.netbios_name or facts.computer_name
        if facts.domain:
            info.domain = facts.domain
            host.domain = host.domain or facts.domain
        elif facts.workgroup and not info.domain:
            info.domain = facts.workgroup
        if facts.fqdn:
            info.extra["FQDN"] = facts.fqdn
            host.hostname = host.hostname or facts.fqdn
        if facts.forest:
            info.extra["AD Forest"] = facts.forest

        dialects = (["SMBv1"] if facts.smbv1 else []) + facts.dialects
        if dialects:
            info.extra["SMB Dialects"] = ", ".join(dialects)
        if facts.smbv1:
            host.add_note("SMBv1 is enabled: check for MS17-010 (EternalBlue) and other "
                          "SMBv1 vulnerabilities")
        floor = wp.smb_version_floor(facts.dialects)
        if floor:
            if host.os_type is OSType.WINDOWS or "windows" in facts.os.lower():
                host.add_note(f"OS version is at least {floor} "
                              f"(supports SMB {max(facts.dialects)})")
            else:
                host.add_note(f"SMB server supports dialects up to {max(facts.dialects)}; "
                              f"if this is Samba the Windows version floor does not apply")

        if facts.signing:
            info.smb_signing = facts.signing
            if facts.signing == "not required":
                host.add_note("SMB signing is not required: the host may be vulnerable "
                              "to NTLM relay attacks")
        info.shares = sorted(set(info.shares) | set(facts.shares))
        info.users = sorted(set(info.users) | set(facts.users))

    def _smbclient(self, host: HostResult, info: WindowsInfo) -> None:
        if not tool_available("smbclient"):
            host.add_note("smbclient is not installed: anonymous share listing over "
                          "SMB2/3 was skipped")
            return
        record = self.runner.run(["smbclient", "-L", f"//{host.ip}/", "-N"], timeout=60)
        host.add_command(record)
        shares = wp.parse_smbclient_shares(record.output)
        if shares:
            info.shares = sorted(set(info.shares) | set(shares))
            host.add_note("Anonymous (null session) share listing succeeded: "
                          + ", ".join(shares))
