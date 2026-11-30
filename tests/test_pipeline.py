import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from enumtool.config import ScanConfig
from enumtool.models import CommandRecord, OSType, WindowsInfo
from enumtool.pipeline import ScanPipeline
from enumtool.scope import ScopeResult
from tests.test_nmap import SCAN_OUTPUT

PING = """Starting Nmap
Nmap scan report for 192.168.1.10
Host is up (0.00040s latency).
Nmap scan report for 192.168.1.20
Host is up (0.0010s latency).
Nmap done: 3 IP addresses (2 hosts up) scanned in 0.5 seconds
"""


class FakeNmap:
    """Returns canned nmap output instead of running nmap."""
    def __init__(self, ping=PING, fail_ip=None):
        self.ping, self.fail_ip, self.calls = ping, fail_ip, []

    def ping_sweep(self, hosts):
        self.calls.append(("ping", list(hosts)))
        return [CommandRecord("nmap -sn ...", self.ping, 0)]

    def tcp_quick(self, ip):
        self.calls.append(("quick", ip))
        if ip == self.fail_ip:
            raise RuntimeError("boom")
        return CommandRecord(f"nmap quick {ip}", SCAN_OUTPUT, 0)

    def tcp_full(self, ip):
        self.calls.append(("full", ip))
        return CommandRecord(f"nmap full {ip}", SCAN_OUTPUT, 0)

    def udp_top(self, ip):
        return CommandRecord(f"nmap udp {ip}", "[skipped] needs root", None)

    def traceroute(self, ip):
        return CommandRecord(f"nmap trace {ip}", "[skipped] needs root", None)


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "report.md"
        self.windows_calls = []

    def hook(self, host, runner):
        self.windows_calls.append(host.ip)
        host.windows = WindowsInfo(netbios_name="DC01")

    def make(self, nmap=None, hook=None, **config_kwargs):
        config = ScanConfig(start_time_utc=datetime(2026, 11, 28, tzinfo=timezone.utc),
                            output_path=self.out, no_ai=True, **config_kwargs)
        scope = ScopeResult(hosts=["192.168.1.10", "192.168.1.20", "192.168.1.99"],
                            hostnames={"192.168.1.20": "web.lab"})
        self.nmap = nmap or FakeNmap()
        return ScanPipeline(config, scope, nmap=self.nmap, runner=object(),
                            windows_hook=hook or self.hook)

    def test_end_to_end(self):
        pipe = self.make()
        self.assertEqual(pipe.run(), 0)
        by_ip = {h.ip: h for h in pipe.hosts}
        self.assertEqual(set(by_ip), {"192.168.1.10", "192.168.1.20"})   # .99 never answered
        self.assertEqual(by_ip["192.168.1.10"].os_type, OSType.WINDOWS)
        self.assertEqual(by_ip["192.168.1.20"].os_type, OSType.LINUX)
        self.assertEqual(by_ip["192.168.1.20"].hostname, "web.lab")
        self.assertEqual(self.windows_calls, ["192.168.1.10"])           # Windows only
        self.assertNotIn(("quick", "192.168.1.99"), self.nmap.calls)
        self.assertEqual(len(by_ip["192.168.1.10"].services), 5)
        commands = [c.command for c in by_ip["192.168.1.10"].commands]
        self.assertIn("nmap -sn ...", commands)                          # discovery recorded
        self.assertIn("nmap quick 192.168.1.10", commands)
        for host in pipe.hosts:
            self.assertIn("--no-ai", host.ai.skipped_reason)
        text = self.out.read_text()
        self.assertIn("192.168.1.10", text)
        self.assertIn("192.168.1.20", text)

    def test_full_scan_flag(self):
        self.make(full_scan=True).run()
        self.assertIn(("full", "192.168.1.10"), self.nmap.calls)

    def test_no_full_scan_by_default(self):
        self.make().run()
        self.assertFalse([c for c in self.nmap.calls if c[0] == "full"])

    def test_skip_discovery_scans_everything(self):
        pipe = self.make(skip_discovery=True)
        pipe.run()
        self.assertEqual(len(pipe.hosts), 3)
        self.assertFalse([c for c in self.nmap.calls if c[0] == "ping"])

    def test_one_failing_host_does_not_stop_the_scan(self):
        pipe = self.make(nmap=FakeNmap(fail_ip="192.168.1.10"))
        self.assertEqual(pipe.run(), 0)
        by_ip = {h.ip: h for h in pipe.hosts}
        self.assertIn("failed", "\n".join(by_ip["192.168.1.10"].unverified_notes))
        self.assertEqual(by_ip["192.168.1.20"].os_type, OSType.LINUX)

    def test_windows_hook_crash_is_contained(self):
        def bad_hook(host, runner):
            raise RuntimeError("smb exploded")
        pipe = self.make(hook=bad_hook)
        self.assertEqual(pipe.run(), 0)
        host = next(h for h in pipe.hosts if h.ip == "192.168.1.10")
        self.assertIn("Windows enumeration failed", "\n".join(host.unverified_notes))

    def test_nothing_up_still_writes_report(self):
        pipe = self.make(nmap=FakeNmap(ping="Nmap done: 3 IP addresses (0 hosts up)\n"))
        self.assertEqual(pipe.run(), 0)
        self.assertEqual(pipe.hosts, [])
        self.assertTrue(self.out.exists())

    def test_unwritable_report_returns_error(self):
        self.out = Path(self.tmp.name) / "missing_dir" / "report.md"
        self.assertEqual(self.make().run(), 1)


if __name__ == "__main__":
    unittest.main()
