"""Windows-specific enumeration (SMB, NetBIOS, Active Directory, services).

The pipeline calls :func:`run_windows_enumeration` for every host whose OS is
probably Windows. It fills ``host.windows`` with a :class:`WindowsInfo` and
adds every command it ran to ``host.commands``.
"""
from __future__ import annotations

import re

from enumtool.command_runner import CommandRunner
from enumtool.models import HostResult, WindowsInfo
from enumtool.nmap_handler import running_as_root
from enumtool.windows.ad_enum import ADEnumerator
from enumtool.windows.netbios_enum import NetBIOSEnumerator
from enumtool.windows.smb_enum import SMBEnumerator

# Ports that identify typical Windows services.
WINDOWS_SERVICE_PORTS = {
    53: "DNS", 88: "Kerberos", 135: "MS-RPC endpoint mapper",
    139: "NetBIOS session", 389: "LDAP", 445: "SMB", 464: "Kerberos password change",
    593: "RPC over HTTP", 636: "LDAPS", 1433: "MS-SQL", 3268: "Global Catalog",
    3269: "Global Catalog (SSL)", 3389: "RDP", 5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)", 47001: "WinRM listener",
}
_MS_PRODUCT_RE = re.compile(r"Microsoft (IIS|HTTPAPI|SQL Server|Terminal Services|"
                            r"Windows RPC)", re.IGNORECASE)
_RISKY = {
    3389: "RDP is exposed: check NLA, weak passwords and known RDP CVEs",
    5985: "WinRM is exposed: valid credentials give remote PowerShell",
    5986: "WinRM is exposed: valid credentials give remote PowerShell",
    1433: "MS-SQL is exposed: check for weak 'sa' credentials",
}


class WindowsEnumerator:
    """Runs all Windows checks for one host."""

    def __init__(self, runner: CommandRunner, privileged: bool | None = None):
        privileged = running_as_root() if privileged is None else privileged
        self.smb = SMBEnumerator(runner)
        self.netbios = NetBIOSEnumerator(runner, privileged)
        self.ad = ADEnumerator(runner)

    def enumerate(self, host: HostResult) -> WindowsInfo:
        info = host.windows or WindowsInfo()
        host.windows = info
        open_tcp = {s.port for s in host.services if s.protocol == "tcp"}

        # Each check is independent: one failing tool must not stop the others.
        for name, step in (
            ("SMB", lambda: self.smb.enumerate(host, info, open_tcp)),
            ("NetBIOS", lambda: self.netbios.enumerate(host, info)),
            ("Active Directory", lambda: self.ad.enumerate(host, info, open_tcp)),
        ):
            try:
                step()
            except Exception as exc:          # noqa: BLE001 - report and continue
                host.add_note(f"{name} enumeration failed: {exc}")

        self.check_services(host, info, open_tcp)
        return info

    @staticmethod
    def check_services(host: HostResult, info: WindowsInfo, open_tcp: set[int]) -> None:
        """Windows service checks based on the open ports and version banners."""
        found = [f"{WINDOWS_SERVICE_PORTS[p]} ({p})" for p in sorted(open_tcp)
                 if p in WINDOWS_SERVICE_PORTS]
        for svc in sorted(host.services, key=lambda s: s.sort_key()):
            if svc.port not in WINDOWS_SERVICE_PORTS and _MS_PRODUCT_RE.search(svc.version):
                found.append(f"{svc.version} ({svc.port})")
        if found:
            info.extra["Windows Services"] = ", ".join(found)
        for port, warning in _RISKY.items():
            if port in open_tcp:
                host.add_note(warning)


def run_windows_enumeration(host: HostResult, runner: CommandRunner) -> None:
    """Entry point used by the pipeline (see pipeline._load_windows_hook)."""
    WindowsEnumerator(runner).enumerate(host)
