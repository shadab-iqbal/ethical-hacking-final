"""Markdown report generation.

``ReportBuilder`` lays out the final report: a header with run metadata, a
summary table, a network topology section and one section per host with the
four required parts (Verified Information, Unverified Information, AI
Analysis, Command Outputs). The per-host tables come from the helpers in
``models.HostResult``; this module only arranges them.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from enumtool.config import VERSION, ScanConfig
from enumtool.models import AIAnalysis, HostResult, OSType
from enumtool.scope import ScopeResult

# nmap_parser stores the traceroute path as a note: "Network path: a -> b -> c"
_PATH_NOTE_RE = re.compile(r"^Network path: (.+)$")


def _cell(value: object) -> str:
    """Make a value safe for a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("\n", " ").strip() or "-"


def _anchor(title: str) -> str:
    """GitHub-style heading anchor so the summary table can link to each host."""
    return re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")


class ReportBuilder:
    """Builds the Markdown report and writes it to config.output_path."""

    def __init__(self, config: ScanConfig, scope: ScopeResult, hosts: list[HostResult]):
        self.config = config
        self.scope = scope
        self.hosts = hosts
        self.finished_utc = datetime.now(timezone.utc)

    # ------------------------------------------------------------- public
    def write(self) -> None:
        """Write the report. cli.py has already validated the output folder, so a
        missing folder raises OSError, which the pipeline reports as an error."""
        self.config.output_path.write_text(self.build(), encoding="utf-8")

    def build(self) -> str:
        """Return the whole report as a string."""
        parts = [self._header(), self._summary(), self._topology()]
        parts += [self.host_section(h) for h in self.hosts]
        return "\n".join(parts).rstrip() + "\n"

    # ------------------------------------------------------------ header
    def _header(self) -> str:
        start = self.config.start_time_utc.astimezone(timezone.utc)
        seconds = int((self.finished_utc - start).total_seconds())
        if self.config.no_ai:
            ai = "disabled (--no-ai)"
        else:
            ai = f"{self.config.ai_model} at {self.config.ollama_url} " \
                 f"(timeout {self.config.ai_timeout}s)"
        rows = [
            ("Tool version", VERSION),
            ("Scan started", f"{start:%Y-%m-%d %H:%M:%S} UTC"),
            ("Scan finished", f"{self.finished_utc:%Y-%m-%d %H:%M:%S} UTC"),
            ("Duration", f"{seconds // 60}m {seconds % 60}s"),
            ("Addresses in scope", str(len(self.scope.hosts))),
            ("Addresses excluded", self._short_list(self.scope.excluded) or "none"),
            ("Hosts up", str(len(self.hosts))),
            ("AI analysis", ai),
        ]
        if self.scope.hostnames:
            names = sorted(f"{name} -> {ip}" for ip, name in self.scope.hostnames.items())
            rows.append(("DNS targets", self._short_list(names)))
        lines = ["# Host Enumeration Report", "",
                 "> Authorized security assessment. Handle as confidential.", "",
                 "| Item | Value |", "|---|---|"]
        lines += [f"| {k} | {_cell(v)} |" for k, v in rows]
        if self.scope.warnings:
            lines += ["", "**Warnings**", ""] + [f"- {w}" for w in self.scope.warnings]
        return "\n".join(lines) + "\n"

    # ----------------------------------------------------------- summary
    def _summary(self) -> str:
        lines = ["## Summary", ""]
        if not self.hosts:
            return "\n".join(lines + ["No live hosts were found.", ""])
        lines += ["| IP | Hostname | OS | Domain | Open Ports |", "|---|---|---|---|---|"]
        for h in self.hosts:
            ports = ", ".join(f"{s.port}/{s.protocol}" for s in
                              sorted(h.services, key=lambda s: s.sort_key()))
            lines.append(f"| [{h.ip}](#{_anchor(self._title(h))}) | {_cell(h.hostname)} | "
                         f"{h.os_type.value} | {_cell(h.domain)} | {ports or '-'} |")
        return "\n".join(lines) + "\n"

    # ---------------------------------------------------------- topology
    @staticmethod
    def host_path(host: HostResult) -> list[str]:
        """Traceroute hops for a host, read back from its 'Network path' note."""
        for note in host.unverified_notes:
            match = _PATH_NOTE_RE.match(note)
            if match:
                return [hop.strip() for hop in match.group(1).split("->") if hop.strip()]
        return []

    def _topology(self) -> str:
        lines = ["## Network Topology", ""]
        paths = {h.ip: self.host_path(h) for h in self.hosts}
        paths = {ip: p for ip, p in paths.items() if p}
        if not paths:
            lines.append("No traceroute data is available (traceroute needs root, or "
                         "the hosts are on the scanner's local network).")
            return "\n".join(lines) + "\n"

        # Mermaid diagram (rendered by GitHub / VS Code), shared hops merge.
        nodes, edges = set(), set()
        for path in paths.values():
            previous = "scanner"
            for hop in path:
                node = "n" + hop.replace(".", "_")
                nodes.add(f'  {node}["{hop}"]')
                edges.add(f"  {previous} --> {node}")
                previous = node
        lines += ["```mermaid", "graph LR", '  scanner(["Scanner"])']
        lines += sorted(nodes) + sorted(edges) + ["```", ""]
        lines += ["| Host | Hops | Path |", "|---|---|---|"]
        lines += [f"| {ip} | {len(p)} | {' -> '.join(p)} |" for ip, p in paths.items()]
        return "\n".join(lines) + "\n"

    # -------------------------------------------------------------- host
    @staticmethod
    def _title(host: HostResult) -> str:
        return f"Host: {host.ip}" + (f" ({host.hostname})" if host.hostname else "")

    def ai_markdown(self, ai: AIAnalysis) -> str:
        """### AI Analysis with the required metadata line."""
        model = ai.model or self.config.ai_model
        if ai.text:
            return (f"### AI Analysis\n\n> Model: {model} | Analyzed: {ai.analyzed_utc}\n\n"
                    f"{ai.text.strip()}\n")
        reason = ai.skipped_reason or "AI analysis was not performed for this host."
        return f"### AI Analysis\n\n> Model: {model} | Analyzed: N/A\n\n_{reason}_\n"

    def host_section(self, host: HostResult) -> str:
        """One host: the four required subsections."""
        os_line = "" if host.os_type is not OSType.UNKNOWN else \
            "\n_OS type could not be verified; see Unverified Information._\n"
        return "\n".join([
            f"## {self._title(host)}", "",
            "### Verified Information", "", host.verified_markdown() + os_line,
            "### Unverified Information", "", host.unverified_markdown(),
            self.ai_markdown(host.ai),
            "### Command Outputs", "", host.commands_markdown(),
            "---", "",
        ])

    @staticmethod
    def _short_list(items: list[str], limit: int = 20) -> str:
        shown = ", ".join(items[:limit])
        return shown + (f" ... (+{len(items) - limit} more)" if len(items) > limit else "")
