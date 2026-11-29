"""Shared data models for the enumeration tool.

Every module (nmap parser, Windows enumeration, Ollama analyzer, report
builder) reads or writes these classes, so they act as the contract between
the two halves of the project.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class OSType(str, Enum):
    """Operating system families the assignment asks us to distinguish."""
    WINDOWS = "Windows"
    LINUX = "Linux"
    UNIX = "Unix"
    UNKNOWN = "Unknown"


def _cell(value: object) -> str:
    """Make a value safe for a Markdown table cell (no pipes or newlines)."""
    return str(value).replace("|", "\\|").replace("\n", " ").strip() or "N/A"


@dataclass(frozen=True)
class Service:
    """One open port. Frozen so it is hashable and cannot change after parsing."""
    port: int
    protocol: str            # "tcp" or "udp"
    name: str = "unknown"    # e.g. "http", "microsoft-ds"
    version: str = ""        # e.g. "Apache httpd 2.4.58"; empty if unknown

    def sort_key(self) -> tuple[str, int]:
        """Stable ordering so reports and AI prompts are always identical."""
        return (self.protocol, self.port)


@dataclass
class CommandRecord:
    """A command we ran plus its raw output (for the 'Command Outputs' section)."""
    command: str
    output: str
    return_code: int | None = None

    def to_markdown(self) -> str:
        """Single-line code block for the command, multi-line block for output."""
        # If the output itself contains ``` use a longer fence so we don't break the file.
        fence = "```"
        while fence in self.output:
            fence += "`"
        return (
            f"Command: `{self.command}`\n\n"
            f"{fence}\n{self.output.rstrip()}\n{fence}\n"
        )


@dataclass
class WindowsInfo:
    """Windows-only findings (owned by the Windows modules)."""
    netbios_name: str = ""
    domain: str = ""             # AD domain or workgroup, if found
    smb_os: str = ""             # OS string reported over SMB
    smb_signing: str = ""        # "required" / "not required" / ""
    shares: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    extra: dict[str, str] = field(default_factory=dict)  # anything else worth showing

    def rows(self) -> list[tuple[str, str]]:
        """Key/value rows for the report table; skips fields we did not find."""
        rows = [
            ("NetBIOS Name", self.netbios_name),
            ("Domain/Workgroup", self.domain),
            ("SMB OS", self.smb_os),
            ("SMB Signing", self.smb_signing),
            ("SMB Shares", ", ".join(self.shares)),
            ("Users", ", ".join(self.users)),
        ]
        rows += sorted(self.extra.items())
        return [(k, v) for k, v in rows if v]


@dataclass
class AIAnalysis:
    """Result of the Ollama step (owned by the Ollama module)."""
    model: str = ""
    analyzed_utc: str = ""       # e.g. "2026-11-28 03:42 UTC"
    text: str = ""
    skipped_reason: str = ""     # non-empty means analysis did not run


@dataclass
class HostResult:
    """Everything we know about one host. One instance per scanned IP."""
    ip: str
    hostname: str = ""
    domain: str = ""
    os_type: OSType = OSType.UNKNOWN
    is_up: bool = True
    services: list[Service] = field(default_factory=list)
    unverified_notes: list[str] = field(default_factory=list)  # probable, unconfirmed
    windows: WindowsInfo | None = None
    ai: AIAnalysis = field(default_factory=AIAnalysis)
    commands: list[CommandRecord] = field(default_factory=list)

    # ---- helpers used by the parsers/enumerators -------------------------
    def add_service(self, service: Service) -> None:
        if service not in self.services:
            self.services.append(service)

    def add_note(self, note: str) -> None:
        if note not in self.unverified_notes:
            self.unverified_notes.append(note)

    def add_command(self, record: CommandRecord) -> None:
        self.commands.append(record)

    # ---- Markdown helpers used by the report builder ----------------------
    def verified_markdown(self) -> str:
        """Verified info table + active services table."""
        rows = [
            ("IP Address", self.ip),
            ("Hostname", self.hostname),
            ("Domain", self.domain),
            ("Operating System", self.os_type.value),
        ]
        if self.windows:
            rows += self.windows.rows()
        lines = ["| Field | Value |", "|---|---|"]
        lines += [f"| {_cell(k)} | {_cell(v)} |" for k, v in rows]

        lines += ["", "**Active Services**", ""]
        if self.services:
            lines += ["| Service | Port | Protocol | Version |", "|---|---|---|---|"]
            for s in sorted(self.services, key=Service.sort_key):
                lines.append(
                    f"| {_cell(s.name)} | {s.port} | {s.protocol} | {_cell(s.version)} |"
                )
        else:
            lines.append("No open services were detected.")
        return "\n".join(lines) + "\n"

    def unverified_markdown(self) -> str:
        if not self.unverified_notes:
            return "No unverified information was identified.\n"
        return "\n".join(f"- {n}" for n in self.unverified_notes) + "\n"

    def commands_markdown(self) -> str:
        if not self.commands:
            return "No commands were executed for this host.\n"
        return "\n".join(c.to_markdown() for c in self.commands)
