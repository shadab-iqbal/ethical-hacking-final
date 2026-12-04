"""Unit tests for enumtool/report_builder.py.

Hosts are built by hand, so no scan is needed. One end-to-end test connects the
OllamaAnalyzer (with a fake HTTP session) to the ReportBuilder.
"""
import contextlib
import io
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

from enumtool.config import VERSION, ScanConfig
from enumtool.models import AIAnalysis, CommandRecord, HostResult, OSType, Service
from enumtool.ollama_analyzer import OllamaAnalyzer
from enumtool.report_builder import ReportBuilder, _anchor, _cell
from enumtool.scope import ScopeResult
from tests.test_ollama_analyzer import FakeSession, generated, tags

START = datetime(2026, 11, 30, 10, 0, 0, tzinfo=timezone.utc)
METADATA_RE = re.compile(r"^> Model: (\S+) \| Analyzed: (\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC)$",
                         re.MULTILINE)


def make_config(**overrides):
    values = dict(start_time_utc=START, output_path=Path("report.md"))
    values.update(overrides)
    return ScanConfig(**values)


def make_scope(**overrides):
    values = dict(hosts=["192.168.1.10", "192.168.1.20", "192.168.1.99"])
    values.update(overrides)
    return ScopeResult(**values)


def linux_host():
    host = HostResult(ip="192.168.1.20", os_type=OSType.LINUX)
    host.add_service(Service(80, "tcp", "http", "Apache httpd 2.4.52"))
    host.add_service(Service(22, "tcp", "ssh", "OpenSSH 8.9p1"))
    host.add_note("Network path: 192.168.1.1 -> 192.168.1.20")
    host.add_command(CommandRecord("nmap -sV 192.168.1.20",
                                   "PORT   STATE SERVICE\n22/tcp open  ssh"))
    host.ai = AIAnalysis(model="gemma4:e4b", analyzed_utc="2026-11-30 03:42 UTC",
                         text="#### Host Role\nA small web server.\n")
    return host


def windows_host():
    host = HostResult(ip="192.168.1.10", hostname="dc01.corp.local", domain="corp.local",
                      os_type=OSType.WINDOWS)
    host.add_service(Service(445, "tcp", "microsoft-ds"))
    host.add_note("Network path: 192.168.1.1 -> 192.168.1.10")
    host.add_command(CommandRecord("smbclient -L //192.168.1.10/ -N", "session setup failed"))
    host.ai = AIAnalysis(model="gemma4:e4b",
                         skipped_reason="AI analysis was skipped because --no-ai was specified.")
    return host


def unknown_host():
    return HostResult(ip="192.168.1.30")          # no services, no notes, empty AIAnalysis


def builder(hosts=(), config=None, scope=None):
    return ReportBuilder(config or make_config(), scope or make_scope(), list(hosts))


class HelperTests(unittest.TestCase):
    def test_cell_escapes_pipes_and_newlines(self):
        self.assertEqual(_cell("a|b\nc"), "a\\|b c")

    def test_cell_uses_a_dash_for_empty_values(self):
        self.assertEqual(_cell(""), "-")
        self.assertEqual(_cell("   "), "-")

    def test_anchor_matches_the_github_heading_style(self):
        self.assertEqual(_anchor("Host: 192.168.1.10 (dc01)"), "host-192168110-dc01")
        self.assertEqual(_anchor("Host: 10.0.0.5"), "host-10005")

    def test_host_path_reads_the_traceroute_note(self):
        host = HostResult(ip="10.0.0.5")
        host.add_note("Version note")
        host.add_note("Network path: 10.0.0.1 ->  10.0.0.2 -> 10.0.0.5")
        self.assertEqual(ReportBuilder.host_path(host), ["10.0.0.1", "10.0.0.2", "10.0.0.5"])

    def test_host_path_without_a_note(self):
        self.assertEqual(ReportBuilder.host_path(HostResult(ip="10.0.0.5")), [])


class HeaderTests(unittest.TestCase):
    def header(self, config=None, scope=None, hosts=()):
        b = builder(hosts, config, scope)
        b.finished_utc = START + timedelta(minutes=2, seconds=5)
        return b._header()

    def test_title_and_version(self):
        text = self.header()
        self.assertTrue(text.startswith("# Host Enumeration Report"))
        self.assertIn(f"| Tool version | {VERSION} |", text)

    def test_start_time_is_converted_to_utc(self):
        est = timezone(timedelta(hours=-5))
        config = make_config(start_time_utc=datetime(2026, 11, 30, 22, 0, 0, tzinfo=est))
        b = builder(config=config)
        b.finished_utc = datetime(2026, 12, 1, 3, 2, 5, tzinfo=timezone.utc)
        text = b._header()
        self.assertIn("| Scan started | 2026-12-01 03:00:00 UTC |", text)
        self.assertIn("| Scan finished | 2026-12-01 03:02:05 UTC |", text)
        self.assertIn("| Duration | 2m 5s |", text)

    def test_counts_and_exclusions(self):
        scope = make_scope(excluded=["192.168.1.1", "192.168.1.2"])
        text = self.header(scope=scope, hosts=[linux_host(), windows_host()])
        self.assertIn("| Addresses in scope | 3 |", text)
        self.assertIn("| Hosts up | 2 |", text)
        self.assertIn("| Addresses excluded | 192.168.1.1, 192.168.1.2 |", text)

    def test_no_exclusions(self):
        self.assertIn("| Addresses excluded | none |", self.header())

    def test_long_exclusion_list_is_shortened(self):
        scope = make_scope(excluded=[f"10.0.0.{i}" for i in range(25)])
        text = self.header(scope=scope)
        self.assertIn("(+5 more)", text)
        self.assertNotIn("10.0.0.24", text)

    def test_ai_disabled(self):
        self.assertIn("| AI analysis | disabled (--no-ai) |",
                      self.header(config=make_config(no_ai=True)))

    def test_ai_enabled_shows_model_url_and_timeout(self):
        text = self.header(config=make_config(ai_model="gemma4:e2b", ai_timeout=90))
        self.assertIn("gemma4:e2b at http://localhost:11434 (timeout 90s)", text)

    def test_dns_targets_and_warnings(self):
        scope = make_scope(hostnames={"192.168.1.20": "web.lab"},
                           warnings=["Could not resolve 'gone.lab' - skipping this target."])
        text = self.header(scope=scope)
        self.assertIn("web.lab -> 192.168.1.20", text)
        self.assertIn("**Warnings**", text)
        self.assertIn("- Could not resolve 'gone.lab' - skipping this target.", text)

    def test_no_warning_block_without_warnings(self):
        self.assertNotIn("Warnings", self.header())


class SummaryTests(unittest.TestCase):
    def test_no_live_hosts(self):
        text = builder()._summary()
        self.assertIn("## Summary", text)
        self.assertIn("No live hosts were found.", text)

    def test_row_per_host_with_sorted_ports(self):
        text = builder([linux_host(), windows_host()])._summary()
        self.assertIn("| IP | Hostname | OS | Domain | Open Ports |", text)
        self.assertIn("| 22/tcp, 80/tcp |", text)                  # sorted
        self.assertIn("| Linux |", text)
        self.assertIn("| Windows | corp.local | 445/tcp |", text)

    def test_empty_cells_use_a_dash(self):
        text = builder([unknown_host()])._summary()
        self.assertIn("| [192.168.1.30](#host-192168130) | - | Unknown | - | - |", text)

    def test_links_point_at_the_host_headings(self):
        b = builder([windows_host()])
        host = b.hosts[0]
        title = b._title(host)
        self.assertIn(f"[192.168.1.10](#{_anchor(title)})", b._summary())
        self.assertIn(f"## {title}", b.host_section(host))


class TopologyTests(unittest.TestCase):
    def test_no_traceroute_data(self):
        text = builder([unknown_host()])._topology()
        self.assertIn("## Network Topology", text)
        self.assertIn("No traceroute data is available", text)
        self.assertNotIn("mermaid", text)

    def test_diagram_and_table(self):
        text = builder([linux_host(), windows_host()])._topology()
        self.assertIn("```mermaid\ngraph LR", text)
        self.assertIn('scanner(["Scanner"])', text)
        self.assertIn('n192_168_1_1["192.168.1.1"]', text)
        self.assertIn("scanner --> n192_168_1_1", text)
        self.assertIn("n192_168_1_1 --> n192_168_1_20", text)
        self.assertIn("n192_168_1_1 --> n192_168_1_10", text)
        self.assertIn("| 192.168.1.20 | 2 | 192.168.1.1 -> 192.168.1.20 |", text)
        self.assertIn("| 192.168.1.10 | 2 | 192.168.1.1 -> 192.168.1.10 |", text)

    def test_shared_hops_are_drawn_once(self):
        text = builder([linux_host(), windows_host()])._topology()
        self.assertEqual(text.count('n192_168_1_1["192.168.1.1"]'), 1)
        self.assertEqual(text.count("scanner --> n192_168_1_1\n"), 1)

    def test_hosts_without_a_path_are_left_out_of_the_table(self):
        text = builder([linux_host(), unknown_host()])._topology()
        self.assertIn("| 192.168.1.20 |", text)
        self.assertNotIn("| 192.168.1.30 |", text)


class AiSectionTests(unittest.TestCase):
    def setUp(self):
        self.b = builder()

    def test_populated_analysis_has_the_metadata_line(self):
        ai = AIAnalysis(model="gemma4:e4b", analyzed_utc="2026-11-30 03:42 UTC",
                        text="  Analysis text.  \n")
        text = self.b.ai_markdown(ai)
        self.assertIn("### AI Analysis", text)
        self.assertIn("> Model: gemma4:e4b | Analyzed: 2026-11-30 03:42 UTC", text)
        self.assertTrue(text.rstrip().endswith("Analysis text."))
        self.assertTrue(text.endswith("\n"))

    def test_metadata_line_is_immediately_below_the_heading(self):
        # The assignment's example puts the "> Model: ..." line directly under the heading
        ai = AIAnalysis(model="gemma4:e4b", analyzed_utc="2026-11-30 03:42 UTC", text="Text.")
        lines = self.b.ai_markdown(ai).splitlines()
        self.assertEqual(lines[lines.index("### AI Analysis") + 1],
                         "> Model: gemma4:e4b | Analyzed: 2026-11-30 03:42 UTC")

    def test_metadata_line_is_immediately_below_the_heading_when_skipped(self):
        ai = AIAnalysis(model="gemma4:e4b", skipped_reason="Skipped.")
        lines = self.b.ai_markdown(ai).splitlines()
        self.assertTrue(lines[lines.index("### AI Analysis") + 1].startswith("> Model: "))

    def test_skipped_analysis_still_has_the_section_and_a_note(self):
        ai = AIAnalysis(model="gemma4:e4b", skipped_reason="Ollama is not reachable.")
        text = self.b.ai_markdown(ai)
        self.assertIn("### AI Analysis", text)
        self.assertIn("Analyzed: N/A", text)
        self.assertIn("_Ollama is not reachable._", text)

    def test_model_falls_back_to_the_configured_model(self):
        b = builder(config=make_config(ai_model="gemma4:e2b"))
        self.assertIn("> Model: gemma4:e2b |", b.ai_markdown(AIAnalysis(skipped_reason="x")))

    def test_default_note_when_nothing_was_recorded(self):
        text = self.b.ai_markdown(AIAnalysis())
        self.assertIn("### AI Analysis", text)
        self.assertIn("AI analysis was not performed for this host.", text)


class HostSectionTests(unittest.TestCase):
    def test_four_required_subsections_in_order(self):
        section = builder().host_section(linux_host())
        positions = [section.index(h) for h in (
            "### Verified Information", "### Unverified Information",
            "### AI Analysis", "### Command Outputs")]
        self.assertEqual(positions, sorted(positions))

    def test_section_contains_the_host_data(self):
        section = builder().host_section(linux_host())
        self.assertIn("## Host: 192.168.1.20", section)
        self.assertIn("| ssh | 22 | tcp | OpenSSH 8.9p1 |", section)
        self.assertIn("- Network path: 192.168.1.1 -> 192.168.1.20", section)
        self.assertIn("A small web server.", section)
        self.assertIn("Command: `nmap -sV 192.168.1.20`", section)
        self.assertIn("22/tcp open  ssh", section)

    def test_hostname_appears_in_the_title(self):
        self.assertIn("## Host: 192.168.1.10 (dc01.corp.local)",
                      builder().host_section(windows_host()))

    def test_unknown_os_is_called_out(self):
        marker = "_OS type could not be verified; see Unverified Information._"
        self.assertIn(marker, builder().host_section(unknown_host()))
        self.assertNotIn(marker, builder().host_section(linux_host()))

    def test_host_without_data_still_has_all_sections(self):
        section = builder().host_section(unknown_host())
        self.assertIn("No open services were detected.", section)
        self.assertIn("No unverified information was identified.", section)
        self.assertIn("### AI Analysis", section)
        self.assertIn("No commands were executed for this host.", section)


class BuildTests(unittest.TestCase):
    def test_whole_report_layout(self):
        text = builder([windows_host(), linux_host()]).build()
        order = [text.index(s) for s in (
            "# Host Enumeration Report", "## Summary", "## Network Topology",
            "## Host: 192.168.1.10", "## Host: 192.168.1.20")]
        self.assertEqual(order, sorted(order))
        self.assertTrue(text.endswith("\n"))
        self.assertFalse(text.endswith("\n\n"))

    def test_every_host_has_an_ai_section_whatever_happened(self):
        hosts = [linux_host(), windows_host(), unknown_host()]    # text, skipped, empty
        text = builder(hosts).build()
        self.assertEqual(text.count("### AI Analysis"), 3)
        self.assertEqual(text.count("### Verified Information"), 3)
        self.assertEqual(text.count("### Unverified Information"), 3)
        self.assertEqual(text.count("### Command Outputs"), 3)

    def test_report_without_hosts(self):
        text = builder().build()
        self.assertIn("No live hosts were found.", text)
        self.assertIn("No traceroute data is available", text)
        self.assertNotIn("## Host:", text)


class WriteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_write_creates_the_file(self):
        path = Path(self.tmp.name) / "report.md"
        b = builder([linux_host()], make_config(output_path=path))
        b.write()
        self.assertEqual(path.read_text(encoding="utf-8"), b.build())

    def test_write_handles_non_ascii_text(self):
        path = Path(self.tmp.name) / "report.md"
        host = linux_host()
        host.hostname = "serveur-é"
        builder([host], make_config(output_path=path)).write()
        self.assertIn("serveur-é", path.read_text(encoding="utf-8"))

    def test_missing_folder_raises_oserror_for_the_pipeline_to_report(self):
        path = Path(self.tmp.name) / "missing" / "report.md"
        with self.assertRaises(OSError):
            builder([linux_host()], make_config(output_path=path)).write()


class EndToEndTests(unittest.TestCase):
    """Analyzer output flows into the report exactly as the pipeline does it."""

    def analyzed_report(self, session, **config):
        hosts = [windows_host(), linux_host()]
        for host in hosts:
            host.ai = AIAnalysis()
        cfg = make_config(**config)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            OllamaAnalyzer(cfg, session).analyze_all(hosts)
        return builder(hosts, cfg).build(), err.getvalue()

    def test_real_analysis_appears_with_model_and_utc_timestamp(self):
        session = FakeSession(post_results=[generated("First host analysis."),
                                            generated("Second host analysis.")])
        report, _err = self.analyzed_report(session)
        self.assertIn("First host analysis.", report)
        self.assertIn("Second host analysis.", report)
        matches = METADATA_RE.findall(report)
        self.assertEqual(len(matches), 2)
        self.assertTrue(all(model == "gemma4:e4b" for model, _stamp in matches))

    def test_ai_model_flag_is_reflected_in_the_report(self):
        session = FakeSession(get_result=tags("gemma4:e2b"))
        report, _err = self.analyzed_report(session, ai_model="gemma4:e2b")
        self.assertEqual({m for m, _s in METADATA_RE.findall(report)}, {"gemma4:e2b"})

    def test_unavailable_ollama_still_gives_a_complete_report(self):
        session = FakeSession(get_result=requests.exceptions.ConnectionError("refused"))
        report, err = self.analyzed_report(session)
        self.assertEqual(report.count("### AI Analysis"), 2)
        self.assertEqual(report.count("Ollama is not reachable"), 2)
        self.assertIn("warning:", err)


if __name__ == "__main__":
    unittest.main()
