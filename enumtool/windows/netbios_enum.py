"""NetBIOS enumeration: the host's NetBIOS name table.

Uses `nmblookup -A` (Samba client tools) when installed. Otherwise falls
back to nmap's nbstat script on UDP 137, which needs root.
"""
from __future__ import annotations

import shlex

from enumtool.command_runner import CommandRunner, tool_available
from enumtool.models import CommandRecord, HostResult, WindowsInfo
from enumtool.windows import windows_parser as wp


class NetBIOSEnumerator:
    """Reads the NetBIOS name table of one host."""

    def __init__(self, runner: CommandRunner, privileged: bool):
        self.runner = runner
        self.privileged = privileged

    def enumerate(self, host: HostResult, info: WindowsInfo) -> None:
        """Fill `info` with the NetBIOS name, workgroup and DC role."""
        if tool_available("nmblookup"):
            record = self.runner.run(["nmblookup", "-A", host.ip], timeout=60)
        else:
            args = ["nmap", "-n", "-Pn", "-sU", "-p", "137", "--script", "nbstat", host.ip]
            if not self.privileged:
                host.add_command(CommandRecord(
                    shlex.join(args),
                    "[skipped] nmblookup is not installed and the nbstat UDP scan "
                    "requires root privileges.", None))
                return
            record = self.runner.run(args, timeout=120)
        host.add_command(record)

        facts = wp.parse_netbios(record.output)
        info.netbios_name = info.netbios_name or facts.name
        if facts.workgroup and not info.domain:
            info.domain = facts.workgroup
        if facts.domain_controller_for:
            info.extra["Domain Controller"] = f"Yes ({facts.domain_controller_for})"
            host.add_note(f"Host registers the NetBIOS <1C> name for "
                          f"{facts.domain_controller_for}: it is probably a domain "
                          f"controller")
