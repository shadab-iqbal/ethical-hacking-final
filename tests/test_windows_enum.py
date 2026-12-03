"""Unit tests for the Windows enumeration modules.

A FakeRunner returns saved tool output instead of running nmap, smbclient and
friends, and tool_available() is patched, so the tests need no network, root
privileges or installed tools.
"""
import importlib
import shlex
import unittest
from unittest import mock

from enumtool.models import CommandRecord, HostResult, OSType, Service, WindowsInfo
from enumtool.windows import (WINDOWS_SERVICE_PORTS, WindowsEnumerator,
                              run_windows_enumeration)
from enumtool.windows.ad_enum import ADEnumerator
from enumtool.windows.netbios_enum import NetBIOSEnumerator
from enumtool.windows.smb_enum import SMBEnumerator
from tests.test_windows_parser import (ENUM4LINUX_NG_OUTPUT, ENUM4LINUX_OUTPUT,
                                       LDAP_ROOTDSE, NBSTAT_OUTPUT, NMBLOOKUP_OUTPUT,
                                       RDP_NTLM, SMB_SAMBA, SMB_V1, SMB_WINDOWS,
                                       SMBCLIENT_OUTPUT)

IP = "192.168.1.10"


class FakeRunner:
    """Returns canned output for the first key found inside the command line."""

    def __init__(self, outputs=None, fail_on=None):
        self.outputs = outputs or {}
        self.fail_on = fail_on
        self.calls = []                      # (args, timeout)

    def run(self, args, timeout=None):
        command = shlex.join(args)
        self.calls.append((list(args), timeout))
        if self.fail_on and self.fail_on in command:
            raise RuntimeError("boom")
        output = next((text for key, text in self.outputs.items() if key in command), "")
        return CommandRecord(command, output, 0)

    def commands(self):
        return [shlex.join(args) for args, _timeout in self.calls]


def make_host(ports=(), os_type=OSType.UNKNOWN, **kwargs):
    host = HostResult(ip=IP, os_type=os_type, **kwargs)
    for port in ports:
        host.add_service(Service(port, "tcp", "x"))
    host.windows = WindowsInfo()
    return host


def notes(host):
    return "\n".join(host.unverified_notes)


class SMBEnumeratorTests(unittest.TestCase):
    def run_smb(self, host, nmap_output="", open_tcp=frozenset({445}),
                smbclient=False, smbclient_output=""):
        runner = FakeRunner({"smb-os-discovery": nmap_output, "smbclient": smbclient_output})
        with mock.patch("enumtool.windows.smb_enum.tool_available", return_value=smbclient):
            SMBEnumerator(runner).enumerate(host, host.windows, set(open_tcp))
        return runner

    def test_windows_host_is_fully_filled_in(self):
        host = make_host()
        self.run_smb(host, SMB_WINDOWS)
        info = host.windows
        self.assertEqual(info.smb_os,
                         "Windows Server 2019 Standard 17763 (Windows Server 2019 Standard 6.3)")
        self.assertEqual(info.netbios_name, "DC01")
        self.assertEqual(info.domain, "corp.local")
        self.assertEqual(info.smb_signing, "required")
        self.assertEqual(info.shares, ["ADMIN$", "IPC$", "NETLOGON"])
        self.assertEqual(info.users, ["Administrator", "Guest"])
        self.assertEqual(info.extra["FQDN"], "dc01.corp.local")
        self.assertEqual(info.extra["AD Forest"], "corp.local")
        self.assertEqual(info.extra["SMB Dialects"], "2:0:2, 2:1:0, 3:0:0, 3:0:2, 3:1:1")
        self.assertEqual(host.domain, "corp.local")
        self.assertEqual(host.hostname, "dc01.corp.local")

    def test_unknown_os_is_upgraded_from_the_smb_self_report(self):
        host = make_host()
        self.run_smb(host, SMB_WINDOWS)
        self.assertIs(host.os_type, OSType.WINDOWS)
        self.assertIn("SMB self-report", notes(host))

    def test_existing_os_type_is_not_overwritten(self):
        host = make_host(os_type=OSType.LINUX)
        self.run_smb(host, SMB_WINDOWS)
        self.assertIs(host.os_type, OSType.LINUX)
        self.assertNotIn("SMB self-report", notes(host))

    def test_version_floor_note_for_windows(self):
        host = make_host()
        self.run_smb(host, SMB_WINDOWS)
        self.assertIn("OS version is at least Windows 10 / Windows Server 2016 "
                      "(supports SMB 3:1:1)", notes(host))

    def test_samba_host_stays_unknown_and_gets_a_workgroup(self):
        host = make_host()
        samba = SMB_SAMBA + "| smb-protocols:\n|   dialects:\n|_    3:1:1\n"
        self.run_smb(host, samba)
        self.assertIs(host.os_type, OSType.UNKNOWN)
        self.assertEqual(host.windows.domain, "WORKGROUP")     # workgroup, not AD
        self.assertEqual(host.domain, "")
        self.assertIn("Samba", notes(host))
        self.assertNotIn("OS version is at least", notes(host))

    def test_smbv1_warning(self):
        host = make_host()
        self.run_smb(host, SMB_V1)
        self.assertIn("SMBv1 is enabled", notes(host))
        self.assertTrue(host.windows.extra["SMB Dialects"].startswith("SMBv1"))

    def test_signing_not_required_warning(self):
        host = make_host()
        output = ("| smb2-security-mode:\n|   3:1:1:\n"
                  "|_    Message signing enabled but not required\n")
        self.run_smb(host, output)
        self.assertEqual(host.windows.smb_signing, "not required")
        self.assertIn("NTLM relay", notes(host))

    def test_signing_required_adds_no_warning(self):
        host = make_host()
        self.run_smb(host, SMB_WINDOWS)
        self.assertNotIn("NTLM relay", notes(host))

    def test_nmap_command_uses_the_open_smb_ports(self):
        for open_tcp, expected in (({139, 445}, "139,445"), ({445}, "445"),
                                   ({139}, "139"), (set(), "445")):
            host = make_host()
            runner = self.run_smb(host, open_tcp=open_tcp)
            args, timeout = runner.calls[0]
            self.assertEqual(args[:5], ["nmap", "-n", "-Pn", "-p", expected])
            self.assertEqual(args[-1], IP)
            self.assertIn("smb-os-discovery", args[6])
            self.assertEqual(timeout, 300)

    def test_every_command_is_recorded_on_the_host(self):
        host = make_host()
        self.run_smb(host, SMB_WINDOWS, smbclient=True, smbclient_output=SMBCLIENT_OUTPUT)
        self.assertEqual(len(host.commands), 2)
        self.assertTrue(host.commands[0].command.startswith("nmap "))
        self.assertTrue(host.commands[1].command.startswith("smbclient "))

    def test_smbclient_missing_is_noted_and_skipped(self):
        host = make_host()
        runner = self.run_smb(host, SMB_WINDOWS, smbclient=False)
        self.assertEqual(len(runner.calls), 1)
        self.assertIn("smbclient is not installed", notes(host))

    def test_smbclient_shares_are_merged_with_nmap_shares(self):
        host = make_host()
        runner = self.run_smb(host, SMB_WINDOWS, smbclient=True,
                              smbclient_output=SMBCLIENT_OUTPUT)
        self.assertEqual(runner.calls[1], (["smbclient", "-L", f"//{IP}/", "-N"], 60))
        self.assertEqual(host.windows.shares,
                         ["ADMIN$", "C$", "IPC$", "NETLOGON", "printer1", "public"])
        self.assertIn("Anonymous (null session) share listing succeeded", notes(host))

    def test_denied_smbclient_adds_no_null_session_note(self):
        host = make_host()
        self.run_smb(host, smbclient=True,
                     smbclient_output="session setup failed: NT_STATUS_ACCESS_DENIED\n")
        self.assertNotIn("null session", notes(host))
        self.assertEqual(host.windows.shares, [])

    def test_empty_tool_output_does_not_crash(self):
        host = make_host()
        self.run_smb(host, "", smbclient=True, smbclient_output="")
        self.assertEqual(host.windows.smb_os, "")
        self.assertEqual(host.windows.users, [])
        self.assertIs(host.os_type, OSType.UNKNOWN)


class NetBIOSEnumeratorTests(unittest.TestCase):
    def run_nb(self, host, outputs, nmblookup=True, privileged=False):
        runner = FakeRunner(outputs)
        with mock.patch("enumtool.windows.netbios_enum.tool_available",
                        return_value=nmblookup):
            NetBIOSEnumerator(runner, privileged).enumerate(host, host.windows)
        return runner

    def test_nmblookup_domain_controller(self):
        host = make_host()
        runner = self.run_nb(host, {"nmblookup": NMBLOOKUP_OUTPUT})
        self.assertEqual(runner.calls, [(["nmblookup", "-A", IP], 60)])
        info = host.windows
        self.assertEqual(info.netbios_name, "DC01")
        self.assertEqual(info.domain, "CORP")
        self.assertEqual(info.extra["Domain Controller"], "Yes (CORP)")
        self.assertIn("probably a domain controller", notes(host))
        self.assertEqual(len(host.commands), 1)

    def test_existing_values_are_kept(self):
        host = make_host()
        host.windows = WindowsInfo(netbios_name="PRESET", domain="corp.local")
        self.run_nb(host, {"nmblookup": NMBLOOKUP_OUTPUT})
        self.assertEqual(host.windows.netbios_name, "PRESET")
        self.assertEqual(host.windows.domain, "corp.local")

    def test_workstation_is_not_flagged_as_a_domain_controller(self):
        host = make_host()
        output = ("Looking up status of 10.0.0.5\n"
                  "\tPC-7            <00> -         B <ACTIVE> \n"
                  "\tWORKGROUP       <00> - <GROUP> B <ACTIVE> \n")
        self.run_nb(host, {"nmblookup": output})
        self.assertEqual(host.windows.netbios_name, "PC-7")
        self.assertNotIn("Domain Controller", host.windows.extra)
        self.assertEqual(notes(host), "")

    def test_without_nmblookup_and_without_root_the_step_is_skipped(self):
        host = make_host()
        runner = self.run_nb(host, {}, nmblookup=False, privileged=False)
        self.assertEqual(runner.calls, [])                  # nothing was executed
        self.assertEqual(len(host.commands), 1)
        record = host.commands[0]
        self.assertIn("[skipped]", record.output)
        self.assertIn("nbstat", record.command)
        self.assertIsNone(record.return_code)

    def test_without_nmblookup_but_with_root_nbstat_is_used(self):
        host = make_host()
        runner = self.run_nb(host, {"nbstat": NBSTAT_OUTPUT}, nmblookup=False, privileged=True)
        args, timeout = runner.calls[0]
        self.assertEqual(args, ["nmap", "-n", "-Pn", "-sU", "-p", "137",
                                "--script", "nbstat", IP])
        self.assertEqual(timeout, 120)
        self.assertEqual(host.windows.netbios_name, "DC01")
        self.assertEqual(host.windows.domain, "CORP")

    def test_no_reply_leaves_the_info_empty(self):
        host = make_host()
        self.run_nb(host, {"nmblookup": "Looking up status of 10.0.0.9\n\tNo reply\n"})
        self.assertEqual(host.windows.netbios_name, "")
        self.assertEqual(host.windows.domain, "")


class ADEnumeratorTests(unittest.TestCase):
    def run_ad(self, host, open_tcp, outputs=None, installed=()):
        runner = FakeRunner(outputs or {})
        with mock.patch("enumtool.windows.ad_enum.tool_available",
                        side_effect=lambda name: name in installed):
            ADEnumerator(runner).enumerate(host, host.windows, set(open_tcp))
        return runner

    # ------------------------------------------------------------------ LDAP
    def test_ldap_rootdse_fills_the_domain_details(self):
        host = make_host()
        runner = self.run_ad(host, {389}, {"ldap-rootdse": LDAP_ROOTDSE})
        args, timeout = runner.calls[0]
        self.assertEqual(args[:5], ["nmap", "-n", "-Pn", "-p", "389"])
        self.assertIn("ldap-rootdse", args)
        self.assertEqual(timeout, 120)
        info = host.windows
        self.assertEqual(info.domain, "corp.local")
        self.assertEqual(host.domain, "corp.local")
        self.assertEqual(info.extra["AD Naming Context"], "DC=corp,DC=local")
        self.assertEqual(info.extra["AD Forest"], "corp.local")
        self.assertEqual(info.extra["FQDN"], "dc01.corp.local")
        self.assertEqual(info.extra["Domain Controller"], "Yes")
        self.assertEqual(host.hostname, "dc01.corp.local")
        self.assertIn("AD domain functional level 7", notes(host))

    def test_both_ldap_ports_are_scanned(self):
        runner = self.run_ad(make_host(), {389, 3268})
        self.assertEqual(runner.calls[0][0][4], "389,3268")

    def test_existing_hostname_is_kept(self):
        host = make_host(hostname="myname")
        self.run_ad(host, {389}, {"ldap-rootdse": LDAP_ROOTDSE})
        self.assertEqual(host.hostname, "myname")

    def test_no_ldap_port_means_no_ldap_command(self):
        runner = self.run_ad(make_host(), {445, 3389})
        self.assertFalse([c for c in runner.commands() if "ldap-rootdse" in c])

    def test_empty_ldap_output_does_not_crash(self):
        host = make_host()
        self.run_ad(host, {389}, {"ldap-rootdse": ""})
        self.assertEqual(host.windows.extra, {})
        self.assertEqual(host.domain, "")

    # ------------------------------------------------------------------- RDP
    def test_rdp_ntlm_info(self):
        host = make_host()
        runner = self.run_ad(host, {3389}, {"rdp-ntlm-info": RDP_NTLM})
        self.assertEqual(runner.calls[0][0],
                         ["nmap", "-n", "-Pn", "-p", "3389", "--script", "rdp-ntlm-info", IP])
        info = host.windows
        self.assertEqual(info.netbios_name, "DC01")
        self.assertEqual(info.domain, "corp.local")
        self.assertEqual(info.extra["Windows Build"], "10.0.17763")
        self.assertEqual(info.extra["FQDN"], "dc01.corp.local")
        self.assertEqual(info.extra["AD Forest"], "corp.local")
        self.assertEqual(host.hostname, "dc01.corp.local")
        self.assertIn("Windows build 10.0.17763 suggests Windows Server 2019 / "
                      "Windows 10 1809 (from RDP NTLM info, not verified)", notes(host))

    def test_rdp_upgrades_unknown_os_only(self):
        unknown = make_host()
        self.run_ad(unknown, {3389}, {"rdp-ntlm-info": RDP_NTLM})
        self.assertIs(unknown.os_type, OSType.WINDOWS)
        self.assertIn("RDP NTLM self-report", notes(unknown))

        linux = make_host(os_type=OSType.LINUX)
        self.run_ad(linux, {3389}, {"rdp-ntlm-info": RDP_NTLM})
        self.assertIs(linux.os_type, OSType.LINUX)

    def test_unknown_build_number_has_no_release_name(self):
        host = make_host()
        output = RDP_NTLM.replace("10.0.17763", "10.0.99999")
        self.run_ad(host, {3389}, {"rdp-ntlm-info": output})
        self.assertIn("Windows build 10.0.99999 (from RDP NTLM info, not verified)", notes(host))
        self.assertNotIn("suggests", notes(host))

    def test_rdp_does_not_overwrite_existing_domain_info(self):
        host = make_host(domain="existing.local")
        host.windows = WindowsInfo(domain="existing.local", netbios_name="PRESET")
        self.run_ad(host, {3389}, {"rdp-ntlm-info": RDP_NTLM})
        self.assertEqual(host.windows.domain, "existing.local")
        self.assertEqual(host.windows.netbios_name, "PRESET")
        self.assertEqual(host.domain, "existing.local")

    # ----------------------------------------------------------- enum4linux
    def test_enum4linux_ng_is_preferred(self):
        host = make_host()
        runner = self.run_ad(host, set(), {"enum4linux": ENUM4LINUX_NG_OUTPUT},
                             installed={"enum4linux-ng", "enum4linux"})
        self.assertEqual(runner.calls, [(["enum4linux-ng", "-A", IP], 600)])
        self.assertEqual(host.windows.users, ["Administrator", "svc_backup"])
        self.assertEqual(host.windows.domain, "corp.local")
        self.assertIn("2 account name(s) were listed without credentials", notes(host))

    def test_classic_enum4linux_fallback(self):
        host = make_host()
        runner = self.run_ad(host, set(), {"enum4linux": ENUM4LINUX_OUTPUT},
                             installed={"enum4linux"})
        self.assertEqual(runner.calls, [(["enum4linux", "-a", IP], 600)])
        self.assertEqual(host.windows.users, ["Administrator", "Guest", "krbtgt"])
        self.assertIn("3 account name(s)", notes(host))

    def test_enum4linux_domain_does_not_replace_a_known_domain(self):
        host = make_host()
        host.windows = WindowsInfo(domain="known.local")
        self.run_ad(host, set(), {"enum4linux": ENUM4LINUX_OUTPUT}, installed={"enum4linux"})
        self.assertEqual(host.windows.domain, "known.local")

    def test_enum4linux_missing_is_noted(self):
        host = make_host()
        runner = self.run_ad(host, set(), installed=())
        self.assertEqual(runner.calls, [])
        self.assertIn("enum4linux(-ng) is not installed", notes(host))

    def test_enum4linux_without_users_adds_no_null_session_note(self):
        host = make_host()
        self.run_ad(host, set(), {"enum4linux": "Server doesn't allow session using username ''"},
                    installed={"enum4linux"})
        self.assertNotIn("null sessions", notes(host))

    # ------------------------------------------------------ domain controller
    def test_kerberos_plus_ldap_marks_a_domain_controller(self):
        host = make_host()
        self.run_ad(host, {88, 389}, {"ldap-rootdse": ""})
        self.assertEqual(host.windows.extra["Domain Controller"], "Yes")

    def test_kerberos_alone_is_not_enough(self):
        host = make_host()
        self.run_ad(host, {88})
        self.assertNotIn("Domain Controller", host.windows.extra)

    def test_ldap_alone_is_not_enough(self):
        host = make_host()
        self.run_ad(host, {389}, {"ldap-rootdse": ""})
        self.assertNotIn("Domain Controller", host.windows.extra)


class WindowsEnumeratorTests(unittest.TestCase):
    DC_PORTS = (53, 88, 135, 389, 445, 3389, 5985)

    def run_all(self, host, runner, privileged=False):
        with mock.patch("enumtool.windows.smb_enum.tool_available", return_value=False), \
                mock.patch("enumtool.windows.netbios_enum.tool_available", return_value=False), \
                mock.patch("enumtool.windows.ad_enum.tool_available", return_value=False):
            return WindowsEnumerator(runner, privileged=privileged).enumerate(host)

    def test_full_domain_controller_run(self):
        host = HostResult(ip=IP)
        for port in self.DC_PORTS:
            host.add_service(Service(port, "tcp", "x"))
        runner = FakeRunner({"smb-os-discovery": SMB_WINDOWS, "ldap-rootdse": LDAP_ROOTDSE,
                             "rdp-ntlm-info": RDP_NTLM})
        info = self.run_all(host, runner)

        self.assertIs(host.windows, info)
        self.assertIs(host.os_type, OSType.WINDOWS)
        self.assertEqual(info.netbios_name, "DC01")
        self.assertEqual(info.domain, "corp.local")
        self.assertEqual(host.domain, "corp.local")
        self.assertEqual(info.extra["Domain Controller"], "Yes")
        services = info.extra["Windows Services"]
        for label in ("DNS (53)", "Kerberos (88)", "SMB (445)", "RDP (3389)",
                      "WinRM (HTTP) (5985)"):
            self.assertIn(label, services)
        self.assertIn("RDP is exposed", notes(host))
        self.assertIn("WinRM is exposed", notes(host))
        # SMB nmap, skipped NetBIOS record, LDAP nmap, RDP nmap
        self.assertEqual(len(host.commands), 4)
        self.assertTrue(any("[skipped]" in c.output for c in host.commands))

    def test_a_failing_step_does_not_stop_the_others(self):
        host = HostResult(ip=IP)
        for port in (445, 3389):
            host.add_service(Service(port, "tcp", "x"))
        runner = FakeRunner({"rdp-ntlm-info": RDP_NTLM}, fail_on="smb-os-discovery")
        self.run_all(host, runner)

        self.assertIn("SMB enumeration failed: boom", notes(host))
        self.assertEqual(host.windows.netbios_name, "DC01")          # from the RDP step
        self.assertIs(host.os_type, OSType.WINDOWS)
        self.assertIn("SMB (445)", host.windows.extra["Windows Services"])

    def test_existing_windows_info_is_reused(self):
        host = HostResult(ip=IP)
        host.add_service(Service(445, "tcp", "x"))
        preset = WindowsInfo(netbios_name="PRESET")
        host.windows = preset
        runner = FakeRunner({"smb-os-discovery": SMB_WINDOWS})
        info = self.run_all(host, runner)
        self.assertIs(info, preset)
        self.assertEqual(preset.netbios_name, "PRESET")
        self.assertEqual(preset.domain, "corp.local")

    def test_udp_services_do_not_count_as_open_tcp_ports(self):
        host = HostResult(ip=IP)
        host.add_service(Service(445, "udp", "x"))
        runner = FakeRunner()
        self.run_all(host, runner)
        self.assertNotIn("Windows Services", host.windows.extra)
        # SMB still runs (it falls back to port 445), but no LDAP/RDP commands
        self.assertFalse([c for c in runner.commands() if "ldap" in c or "rdp" in c])

    def test_privileged_run_uses_nbstat_when_nmblookup_is_missing(self):
        host = HostResult(ip=IP)
        host.add_service(Service(445, "tcp", "x"))
        runner = FakeRunner({"nbstat": NBSTAT_OUTPUT})
        self.run_all(host, runner, privileged=True)
        self.assertTrue(any("nbstat" in c for c in runner.commands()))
        self.assertEqual(host.windows.netbios_name, "DC01")


class CheckServicesTests(unittest.TestCase):
    def check(self, services, open_tcp):
        host = HostResult(ip=IP)
        for svc in services:
            host.add_service(svc)
        info = WindowsInfo()
        WindowsEnumerator.check_services(host, info, set(open_tcp))
        return host, info

    def test_known_ports_are_listed_in_port_order(self):
        _host, info = self.check([], {3389, 135, 445})
        self.assertEqual(info.extra["Windows Services"],
                         "MS-RPC endpoint mapper (135), SMB (445), RDP (3389)")

    def test_microsoft_banner_on_an_unusual_port_is_listed(self):
        svc = Service(8080, "tcp", "http", "Microsoft IIS httpd 10.0")
        _host, info = self.check([svc], {8080})
        self.assertEqual(info.extra["Windows Services"], "Microsoft IIS httpd 10.0 (8080)")

    def test_known_port_with_microsoft_banner_is_not_listed_twice(self):
        svc = Service(3389, "tcp", "ms-wbt-server", "Microsoft Terminal Services")
        _host, info = self.check([svc], {3389})
        self.assertEqual(info.extra["Windows Services"], "RDP (3389)")

    def test_non_microsoft_services_are_ignored(self):
        svc = Service(8080, "tcp", "http", "Apache httpd 2.4.52")
        _host, info = self.check([svc], {8080})
        self.assertNotIn("Windows Services", info.extra)

    def test_risky_services_produce_warnings(self):
        host, _info = self.check([], {3389, 5985, 5986, 1433})
        text = notes(host)
        self.assertIn("RDP is exposed", text)
        self.assertIn("WinRM is exposed", text)
        self.assertIn("MS-SQL is exposed", text)

    def test_no_windows_ports_means_no_notes(self):
        host, info = self.check([], {22, 80})
        self.assertEqual(host.unverified_notes, [])
        self.assertEqual(info.extra, {})

    def test_port_table_has_the_core_windows_ports(self):
        for port in (88, 135, 139, 389, 445, 3389, 5985):
            self.assertIn(port, WINDOWS_SERVICE_PORTS)


class EntryPointTests(unittest.TestCase):
    def test_pipeline_hook_name_exists(self):
        # pipeline._load_windows_hook looks this name up by importlib
        module = importlib.import_module("enumtool.windows")
        self.assertTrue(callable(module.run_windows_enumeration))

    def test_run_windows_enumeration_fills_host_windows(self):
        host = HostResult(ip=IP)
        host.add_service(Service(445, "tcp", "x"))
        runner = FakeRunner({"smb-os-discovery": SMB_WINDOWS})
        with mock.patch("enumtool.windows.running_as_root", return_value=False), \
                mock.patch("enumtool.windows.smb_enum.tool_available", return_value=False), \
                mock.patch("enumtool.windows.netbios_enum.tool_available", return_value=False), \
                mock.patch("enumtool.windows.ad_enum.tool_available", return_value=False):
            result = run_windows_enumeration(host, runner)
        self.assertIsNone(result)                                  # contract: returns None
        self.assertIsNotNone(host.windows)
        self.assertEqual(host.windows.netbios_name, "DC01")


if __name__ == "__main__":
    unittest.main()
