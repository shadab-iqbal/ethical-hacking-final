import unittest

from enumtool.models import HostResult, OSType, Service
from enumtool.nmap_parser import NmapParser, ParsedHost
from enumtool.os_detector import OSDetector
from tests.test_nmap import SCAN_OUTPUT


def parsed(**kwargs):
    return ParsedHost(ip="10.0.0.1", up=True, **kwargs)


def tcp(port, name="x", version=""):
    return Service(port, "tcp", name, version)


class OSDetectorTests(unittest.TestCase):
    def setUp(self):
        self.det = OSDetector()

    def test_windows_host_from_nmap_output(self):
        p = NmapParser.parse_hosts(SCAN_OUTPUT)["192.168.1.10"]
        host = HostResult(ip=p.ip)
        result = self.det.detect_and_apply(p, host)
        self.assertEqual(result.confidence, "high")
        self.assertEqual(host.os_type, OSType.WINDOWS)

    def test_linux_host_from_nmap_output(self):
        p = NmapParser.parse_hosts(SCAN_OUTPUT)["192.168.1.20"]
        host = HostResult(ip=p.ip)
        result = self.det.detect_and_apply(p, host)
        self.assertEqual(result.confidence, "high")
        self.assertEqual(host.os_type, OSType.LINUX)

    def test_samba_is_not_windows(self):
        p = parsed(services=[tcp(139, "netbios-ssn", "Samba smbd 4.6.2"),
                             tcp(445, "netbios-ssn", "Samba smbd 4.6.2")],
                   service_info_os="Unix")
        host = HostResult(ip=p.ip)
        result = self.det.detect_and_apply(p, host)
        self.assertEqual(host.os_type, OSType.UNIX)
        self.assertEqual(result.confidence, "medium")

    def test_ports_only_stays_unverified(self):
        p = parsed(services=[tcp(135), tcp(445), tcp(3389)])
        host = HostResult(ip=p.ip)
        result = self.det.detect_and_apply(p, host)
        self.assertEqual(result.confidence, "low")
        self.assertEqual(result.probable, OSType.WINDOWS)
        self.assertEqual(host.os_type, OSType.UNKNOWN)          # not verified
        self.assertIn("probably Windows", "\n".join(host.unverified_notes))

    def test_freebsd(self):
        p = parsed(os_details="FreeBSD 13.2-RELEASE")
        host = HostResult(ip=p.ip)
        self.det.detect_and_apply(p, host)
        self.assertEqual(host.os_type, OSType.UNIX)

    def test_unknown_when_no_evidence(self):
        host = HostResult(ip="10.0.0.1")
        result = self.det.detect_and_apply(parsed(), host)
        self.assertEqual(host.os_type, OSType.UNKNOWN)
        self.assertEqual(result.confidence, "none")
        self.assertEqual(host.unverified_notes, [])

    def test_conflict_stays_unknown(self):
        p = parsed(os_details="Linux 5.4", service_info_os="Windows")
        host = HostResult(ip=p.ip)
        self.det.detect_and_apply(p, host)
        self.assertEqual(host.os_type, OSType.UNKNOWN)
        self.assertIn("Conflicting", "\n".join(host.unverified_notes))

    def test_low_accuracy_guess_ignored(self):
        p = parsed(os_guesses=[("Linux 3.2", 60)])
        self.assertEqual(self.det.detect(p).os_type, OSType.UNKNOWN)

    def test_linux_banner_beats_vague_unix(self):
        p = parsed(services=[tcp(22, "ssh", "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6")],
                   service_info_os="Unix")
        self.assertEqual(self.det.detect(p).os_type, OSType.LINUX)

    def test_smb_os_discovery_script(self):
        p = parsed(script_lines=["|   OS: Windows Server 2016 Standard 14393 (Windows Server 2016)"])
        self.assertEqual(self.det.detect(p).os_type, OSType.WINDOWS)

    def test_iis_version_note(self):
        p = parsed(services=[tcp(80, "http", "Microsoft IIS httpd 7.5")],
                   service_info_os="Windows")
        host = HostResult(ip=p.ip)
        self.det.detect_and_apply(p, host)
        self.assertIn("Windows Server 2008 R2", "\n".join(host.unverified_notes))

    def test_domain_controller_note(self):
        p = parsed(services=[tcp(88), tcp(389), tcp(445)], os_details="Windows Server 2019")
        host = HostResult(ip=p.ip)
        self.det.detect_and_apply(p, host)
        self.assertIn("domain controller", "\n".join(host.unverified_notes))

    def test_deterministic(self):
        p = NmapParser.parse_hosts(SCAN_OUTPUT)["192.168.1.10"]
        self.assertEqual(self.det.detect(p), self.det.detect(p))


if __name__ == "__main__":
    unittest.main()
