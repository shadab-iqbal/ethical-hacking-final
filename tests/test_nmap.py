import shlex
import unittest

from enumtool.command_runner import CommandRunner
from enumtool.models import CommandRecord, HostResult
from enumtool.nmap_handler import PING_CHUNK, NmapHandler
from enumtool.nmap_parser import NmapParser

PING_OUTPUT = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-11-28 10:00 UTC
Nmap scan report for 192.168.1.1
Host is up (0.00030s latency).
Nmap scan report for 192.168.1.10
Host is up (0.00040s latency).
Nmap done: 8 IP addresses (2 hosts up) scanned in 0.50 seconds
"""

SCAN_OUTPUT = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-11-28 10:05 UTC
Nmap scan report for dc01.corp.local (192.168.1.10)
Host is up (0.00045s latency).
Not shown: 993 closed tcp ports (reset)
PORT     STATE SERVICE       VERSION
53/tcp   open  domain        Simple DNS Plus
135/tcp  open  msrpc         Microsoft Windows RPC
389/tcp  open  ldap          Microsoft Windows Active Directory LDAP (Domain: corp.local0., Site: Default-First-Site-Name)
445/tcp  open  microsoft-ds?
3389/tcp open  ms-wbt-server Microsoft Terminal Services
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled and required
MAC Address: 00:0C:29:AA:BB:CC (VMware)
Device type: general purpose
Running: Microsoft Windows 2019
OS CPE: cpe:/o:microsoft:windows_server_2019
OS details: Microsoft Windows Server 2019
Network Distance: 1 hop
Service Info: Host: DC01; OS: Windows; CPE: cpe:/o:microsoft:windows

Nmap scan report for 192.168.1.20
Host is up (0.0010s latency).
Not shown: 997 closed tcp ports (reset)
PORT    STATE         SERVICE VERSION
22/tcp  open          ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)
80/tcp  open          http    Apache httpd 2.4.52 ((Ubuntu))
161/udp open|filtered snmp
Aggressive OS guesses: Linux 5.0 - 5.14 (96%), Linux 4.15 - 5.8 (93%)
Network Distance: 2 hops
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
1   0.50 ms 192.168.1.1
2   1.20 ms 192.168.1.20
"""


class FakeRunner:
    """Records the commands instead of running them."""
    def __init__(self):
        self.calls = []

    def run(self, args, timeout=None):
        self.calls.append(args)
        return CommandRecord(shlex.join(args), "", 0)


class ParserTests(unittest.TestCase):
    def test_ping_sweep(self):
        self.assertEqual(NmapParser.parse_up_hosts(PING_OUTPUT), ["192.168.1.1", "192.168.1.10"])

    def test_two_hosts_parsed(self):
        hosts = NmapParser.parse_hosts(SCAN_OUTPUT)
        self.assertEqual(set(hosts), {"192.168.1.10", "192.168.1.20"})

    def test_windows_host_details(self):
        h = NmapParser.parse_hosts(SCAN_OUTPUT)["192.168.1.10"]
        self.assertEqual(h.hostname, "dc01.corp.local")
        self.assertEqual([s.port for s in h.services], [53, 135, 389, 445, 3389])
        self.assertEqual(h.services[3].name, "microsoft-ds")      # '?' stripped
        self.assertIn("Active Directory", h.services[2].version)
        self.assertEqual(h.os_details, "Microsoft Windows Server 2019")
        self.assertEqual(h.service_info_os, "Windows")
        self.assertEqual(h.service_info_host, "DC01")
        self.assertEqual(h.mac, "00:0C:29:AA:BB:CC")
        self.assertEqual(h.mac_vendor, "VMware")
        self.assertEqual(h.distance, 1)
        self.assertEqual(len(h.script_lines), 3)

    def test_linux_host_details(self):
        h = NmapParser.parse_hosts(SCAN_OUTPUT)["192.168.1.20"]
        self.assertEqual(h.hostname, "")
        self.assertEqual([(s.port, s.protocol) for s in h.services], [(22, "tcp"), (80, "tcp")])
        self.assertEqual(h.services[0].version,
                         "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)")
        self.assertEqual(len(h.uncertain), 1)                       # 161/udp open|filtered
        self.assertEqual(h.os_guesses, [("Linux 5.0 - 5.14", 96), ("Linux 4.15 - 5.8", 93)])
        self.assertEqual(h.service_info_os, "Linux")
        self.assertEqual(h.hops, [(1, "192.168.1.1"), (2, "192.168.1.20")])

    def test_empty_or_garbage_input(self):
        self.assertEqual(NmapParser.parse_hosts(""), {})
        self.assertEqual(NmapParser.parse_up_hosts("nmap: command not found"), [])

    def test_apply_to_host(self):
        parsed = NmapParser.parse_hosts(SCAN_OUTPUT)["192.168.1.20"]
        host = HostResult(ip="192.168.1.20")
        NmapParser.apply_to_host(parsed, host)
        self.assertEqual(len(host.services), 2)
        notes = "\n".join(host.unverified_notes)
        self.assertIn("Apache httpd 2.4.52", notes)
        self.assertIn("open|filtered", notes)
        self.assertIn("Linux 5.0 - 5.14", notes)
        self.assertIn("192.168.1.1 -> 192.168.1.20", notes)
        # verified fields stay free of guesses
        self.assertEqual(host.hostname, "")


class HandlerTests(unittest.TestCase):
    def test_ping_sweep_chunks(self):
        runner = FakeRunner()
        hosts = [f"10.0.{i // 256}.{i % 256}" for i in range(300)]
        records = NmapHandler(runner, privileged=True).ping_sweep(hosts)
        self.assertEqual(len(records), 2)
        self.assertEqual(len(runner.calls[0]) - runner.calls[0].index("-T4") - 1, PING_CHUNK)

    def test_privileged_flags(self):
        runner = FakeRunner()
        NmapHandler(runner, privileged=True).tcp_quick("10.0.0.5")
        args = runner.calls[0]
        self.assertIn("-sS", args)
        self.assertIn("-O", args)
        self.assertEqual(args[-1], "10.0.0.5")

    def test_unprivileged_flags_and_skips(self):
        runner = FakeRunner()
        handler = NmapHandler(runner, privileged=False)
        handler.tcp_quick("10.0.0.5")
        self.assertIn("-sT", runner.calls[0])
        self.assertNotIn("-O", runner.calls[0])
        self.assertIn("[skipped]", handler.udp_top("10.0.0.5").output)
        self.assertIn("[skipped]", handler.traceroute("10.0.0.5").output)
        self.assertEqual(len(runner.calls), 1)         # skipped ones never ran

    def test_full_scan_all_ports(self):
        runner = FakeRunner()
        NmapHandler(runner, privileged=True).tcp_full("10.0.0.5")
        self.assertIn("-p-", runner.calls[0])


class RunnerTests(unittest.TestCase):
    def test_success(self):
        rec = CommandRunner().run(["echo", "hello"])
        self.assertEqual(rec.command, "echo hello")
        self.assertEqual(rec.output.strip(), "hello")
        self.assertEqual(rec.return_code, 0)

    def test_missing_tool(self):
        rec = CommandRunner().run(["definitely-not-a-real-tool-xyz"])
        self.assertEqual(rec.return_code, 127)
        self.assertIn("not found", rec.output)

    def test_timeout(self):
        rec = CommandRunner().run(["sleep", "5"], timeout=1)
        self.assertIsNone(rec.return_code)
        self.assertIn("timed out", rec.output)

    def test_stderr_and_exit_code_kept(self):
        rec = CommandRunner().run(["sh", "-c", "echo oops >&2; exit 3"])
        self.assertEqual(rec.return_code, 3)
        self.assertIn("oops", rec.output)

    def test_no_shell_injection(self):
        rec = CommandRunner().run(["echo", "a; echo INJECTED"])
        self.assertEqual(rec.output.strip(), "a; echo INJECTED")


if __name__ == "__main__":
    unittest.main()
