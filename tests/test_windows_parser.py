"""Unit tests for enumtool/windows/windows_parser.py.

All parsers are pure functions (text in, values out), so these tests use saved
tool output and need no network, root, or installed tools.
"""
import unittest

from enumtool.windows import windows_parser as wp

# nmap prints the NetBIOS padding as a literal backslash-x-0-0, hence raw strings.
SMB_WINDOWS = r"""Starting Nmap 7.95 ( https://nmap.org ) at 2026-11-30 10:00 UTC
Nmap scan report for 192.168.1.10
Host is up (0.00040s latency).

PORT    STATE SERVICE
445/tcp open  microsoft-ds

Host script results:
| smb-os-discovery:
|   OS: Windows Server 2019 Standard 17763 (Windows Server 2019 Standard 6.3)
|   Computer name: dc01
|   NetBIOS computer name: DC01\x00
|   Domain name: corp.local
|   Forest name: corp.local
|   FQDN: dc01.corp.local
|_  System time: 2026-11-30T10:00:00-05:00
| smb-protocols:
|   dialects:
|     2:0:2
|     2:1:0
|     3:0:0
|     3:0:2
|_    3:1:1
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled and required
| smb-enum-shares:
|   account_used: guest
|   \\192.168.1.10\ADMIN$:
|     Type: STYPE_DISKTREE_HIDDEN
|     Comment: Remote Admin
|   \\192.168.1.10\NETLOGON:
|     Type: STYPE_DISKTREE
|_  \\192.168.1.10\IPC$:
| smb-enum-users:
|   CORP\Administrator (RID: 500)
|     Flags: Normal user account
|_  CORP\Guest (RID: 501)

Nmap done: 1 IP address (1 host up) scanned in 4.20 seconds
"""

SMB_SAMBA = r"""Host script results:
| smb-os-discovery:
|   OS: Unix (Samba 4.15.13-Ubuntu)
|   Computer name: web01
|   NetBIOS computer name: WEB01\x00
|   Workgroup: WORKGROUP\x00
|_  System time: 2026-11-30T10:00:00+00:00
"""

SMB_V1 = r"""Host script results:
| smb-protocols:
|   dialects:
|     NT LM 0.12 (SMBv1) [dangerous, but default]
|     2:0:2
|_    2:1:0
"""

SMBCLIENT_OUTPUT = (
    "\n\tSharename       Type      Comment\n"
    "\t---------       ----      -------\n"
    "\tADMIN$          Disk      Remote Admin\n"
    "\tC$              Disk      Default share\n"
    "\tIPC$            IPC       Remote IPC\n"
    "\tpublic          Disk      \n"
    "\tprinter1        Printer   \n"
    "SMB1 disabled -- no workgroup available\n"
)

NMBLOOKUP_OUTPUT = (
    "Looking up status of 192.168.1.10\n"
    "\tDC01            <00> -         B <ACTIVE> \n"
    "\tCORP            <00> - <GROUP> B <ACTIVE> \n"
    "\tDC01            <20> -         B <ACTIVE> \n"
    "\tCORP            <1c> - <GROUP> B <ACTIVE> \n"
    "\n"
    "\tMAC Address = 00-0C-29-AA-BB-CC\n"
)

NBSTAT_OUTPUT = """Host script results:
| nbstat: NetBIOS name: DC01, NetBIOS user: <unknown>, NetBIOS MAC: 00:0c:29:aa:bb:cc (VMware)
| Names:
|   DC01<00>             Flags: <unique><active>
|   CORP<00>             Flags: <group><active>
|   CORP<1c>             Flags: <group><active>
|_  DC01<20>             Flags: <unique><active>
"""

LDAP_ROOTDSE = """389/tcp open  ldap
| ldap-rootdse:
| LDAP Results
|   <ROOT>
|       domainFunctionality: 7
|       forestFunctionality: 7
|       rootDomainNamingContext: DC=corp,DC=local
|       defaultNamingContext: DC=corp,DC=local
|       dnsHostName: dc01.corp.local
|_      supportedLDAPVersion: 3, 2
"""

RDP_NTLM = """3389/tcp open  ms-wbt-server
| rdp-ntlm-info:
|   Target_Name: CORP
|   NetBIOS_Domain_Name: CORP
|   NetBIOS_Computer_Name: DC01
|   DNS_Domain_Name: corp.local
|   DNS_Computer_Name: dc01.corp.local
|   DNS_Tree_Name: corp.local
|   Product_Version: 10.0.17763
|_  System_Time: 2026-11-30T15:00:00+00:00
"""

ENUM4LINUX_OUTPUT = """ ============( Users on 192.168.1.10 )============
user:[Administrator] rid:[0x1f4]
user:[Guest] rid:[0x1f5]
user:[krbtgt] rid:[0x1f6]
Domain Name: CORP
"""

ENUM4LINUX_NG_OUTPUT = """ ========( Domain Information )========
DNS domain: corp.local
 ========( Users )========
username: Administrator
username: svc_backup
"""


class NseScriptTests(unittest.TestCase):
    def test_splits_scripts_by_name(self):
        scripts = wp.parse_nse_scripts(SMB_WINDOWS)
        self.assertEqual(
            set(scripts),
            {"smb-os-discovery", "smb-protocols", "smb2-security-mode",
             "smb-enum-shares", "smb-enum-users"})

    def test_body_lines_lose_the_pipe_prefix(self):
        disc = wp.parse_nse_scripts(SMB_WINDOWS)["smb-os-discovery"]
        self.assertIn("Computer name: dc01", disc)
        self.assertNotIn("|", disc)

    def test_value_on_the_header_line_is_kept(self):
        scripts = wp.parse_nse_scripts("| test-script: one line value\n")
        self.assertEqual(scripts["test-script"], "one line value")

    def test_same_script_on_two_ports_is_joined(self):
        text = "| test-script: one\n445/tcp open x\n| test-script: two\n"
        self.assertEqual(wp.parse_nse_scripts(text)["test-script"], "one\ntwo")

    def test_ignores_text_without_scripts(self):
        self.assertEqual(wp.parse_nse_scripts(""), {})
        self.assertEqual(wp.parse_nse_scripts("nmap: command not found"), {})


class FieldHelperTests(unittest.TestCase):
    def test_field_value_is_case_insensitive(self):
        self.assertEqual(wp.field_value("  Label: some value  ", "label"), "some value")

    def test_field_value_missing_returns_empty(self):
        self.assertEqual(wp.field_value("Other: x", "Label"), "")

    def test_field_value_removes_netbios_padding(self):
        self.assertEqual(wp.field_value(r"NetBIOS computer name: DC01\x00", "NetBIOS computer name"),
                         "DC01")

    def test_field_value_only_matches_whole_label_at_line_start(self):
        text = "NetBIOS computer name: DC01\nComputer name: dc01"
        self.assertEqual(wp.field_value(text, "Computer name"), "dc01")

    def test_dn_to_domain(self):
        self.assertEqual(wp.dn_to_domain("DC=lab,DC=local"), "lab.local")
        self.assertEqual(wp.dn_to_domain("dc=a,dc=b,dc=c"), "a.b.c")
        self.assertEqual(wp.dn_to_domain(""), "")


class SmbScriptTests(unittest.TestCase):
    def test_windows_domain_controller(self):
        f = wp.parse_smb_scripts(SMB_WINDOWS)
        self.assertEqual(f.os, "Windows Server 2019 Standard 17763 (Windows Server 2019 Standard 6.3)")
        self.assertEqual(f.computer_name, "dc01")
        self.assertEqual(f.netbios_name, "DC01")
        self.assertEqual(f.domain, "corp.local")
        self.assertEqual(f.forest, "corp.local")
        self.assertEqual(f.fqdn, "dc01.corp.local")
        self.assertEqual(f.workgroup, "")
        self.assertEqual(f.dialects, ["2:0:2", "2:1:0", "3:0:0", "3:0:2", "3:1:1"])
        self.assertFalse(f.smbv1)
        self.assertEqual(f.signing, "required")
        self.assertEqual(f.shares, ["ADMIN$", "IPC$", "NETLOGON"])
        self.assertEqual(f.users, ["Administrator", "Guest"])

    def test_samba_workgroup_host(self):
        f = wp.parse_smb_scripts(SMB_SAMBA)
        self.assertEqual(f.os, "Unix (Samba 4.15.13-Ubuntu)")
        self.assertEqual(f.netbios_name, "WEB01")
        self.assertEqual(f.workgroup, "WORKGROUP")
        self.assertEqual(f.domain, "")

    def test_smbv1_is_detected_and_not_counted_as_a_dialect(self):
        f = wp.parse_smb_scripts(SMB_V1)
        self.assertTrue(f.smbv1)
        self.assertEqual(f.dialects, ["2:0:2", "2:1:0"])

    def test_signing_not_required(self):
        text = ("| smb2-security-mode:\n|   3:1:1:\n"
                "|_    Message signing enabled but not required\n")
        self.assertEqual(wp.parse_smb_scripts(text).signing, "not required")

    def test_legacy_signing_output(self):
        disabled = "| smb-security-mode:\n|_  message_signing: disabled (dangerous, but default)\n"
        required = "| smb-security-mode:\n|_  message_signing: required\n"
        self.assertEqual(wp.parse_smb_scripts(disabled).signing, "not required")
        self.assertEqual(wp.parse_smb_scripts(required).signing, "required")

    def test_empty_and_garbage_input(self):
        for text in ("", "nmap: command not found", "Host is up"):
            f = wp.parse_smb_scripts(text)
            self.assertEqual((f.os, f.domain, f.signing), ("", "", ""))
            self.assertEqual((f.dialects, f.shares, f.users), ([], [], []))
            self.assertFalse(f.smbv1)


class SmbclientTests(unittest.TestCase):
    def test_share_names(self):
        self.assertEqual(wp.parse_smbclient_shares(SMBCLIENT_OUTPUT),
                         ["ADMIN$", "C$", "IPC$", "printer1", "public"])

    def test_header_and_footer_are_not_shares(self):
        shares = wp.parse_smbclient_shares(SMBCLIENT_OUTPUT)
        self.assertNotIn("Sharename", shares)
        self.assertNotIn("---------", shares)

    def test_access_denied_gives_no_shares(self):
        self.assertEqual(wp.parse_smbclient_shares(
            "session setup failed: NT_STATUS_ACCESS_DENIED\n"), [])


class SmbVersionFloorTests(unittest.TestCase):
    def test_newest_dialect_decides(self):
        self.assertEqual(wp.smb_version_floor(["2:0:2", "3:1:1"]), "Windows 10 / Windows Server 2016")
        self.assertEqual(wp.smb_version_floor(["2:0:2", "3:0:2"]),
                         "Windows 8.1 / Windows Server 2012 R2")
        self.assertEqual(wp.smb_version_floor(["2:1:0"]), "Windows 7 / Windows Server 2008 R2")

    def test_unknown_or_empty_dialects(self):
        self.assertEqual(wp.smb_version_floor([]), "")
        self.assertEqual(wp.smb_version_floor(["9:9:9"]), "")


class NetBIOSTests(unittest.TestCase):
    def test_nmblookup_domain_controller(self):
        f = wp.parse_netbios(NMBLOOKUP_OUTPUT)
        self.assertEqual(f.name, "DC01")
        self.assertEqual(f.workgroup, "CORP")
        self.assertEqual(f.domain_controller_for, "CORP")

    def test_nmblookup_plain_workstation_is_not_a_dc(self):
        text = ("Looking up status of 10.0.0.5\n"
                "\tPC-7            <00> -         B <ACTIVE> \n"
                "\tWORKGROUP       <00> - <GROUP> B <ACTIVE> \n")
        f = wp.parse_netbios(text)
        self.assertEqual((f.name, f.workgroup), ("PC-7", "WORKGROUP"))
        self.assertEqual(f.domain_controller_for, "")

    def test_nbstat_script_output(self):
        f = wp.parse_netbios(NBSTAT_OUTPUT)
        self.assertEqual(f.name, "DC01")
        self.assertEqual(f.workgroup, "CORP")
        self.assertEqual(f.domain_controller_for, "CORP")

    def test_falls_back_to_the_nbstat_summary_line(self):
        f = wp.parse_netbios("| nbstat: NetBIOS name: DC01, NetBIOS user: <unknown>\n")
        self.assertEqual(f.name, "DC01")

    def test_no_reply(self):
        f = wp.parse_netbios("Looking up status of 10.0.0.9\n\tNo reply from 10.0.0.9\n")
        self.assertEqual((f.name, f.workgroup, f.domain_controller_for), ("", "", ""))


class LdapTests(unittest.TestCase):
    def test_rootdse_fields(self):
        f = wp.parse_ldap_rootdse(LDAP_ROOTDSE)
        self.assertEqual(f.naming_context, "DC=corp,DC=local")
        self.assertEqual(f.domain, "corp.local")
        self.assertEqual(f.forest, "corp.local")
        self.assertEqual(f.dns_hostname, "dc01.corp.local")
        self.assertEqual(f.functional_level, "7")

    def test_no_ldap_output(self):
        f = wp.parse_ldap_rootdse("389/tcp filtered ldap\n")
        self.assertEqual((f.naming_context, f.domain, f.forest, f.dns_hostname), ("", "", "", ""))


class RdpTests(unittest.TestCase):
    def test_ntlm_info_fields(self):
        f = wp.parse_rdp_ntlm(RDP_NTLM)
        self.assertEqual(f.netbios_domain, "CORP")
        self.assertEqual(f.netbios_computer, "DC01")
        self.assertEqual(f.dns_domain, "corp.local")
        self.assertEqual(f.dns_computer, "dc01.corp.local")
        self.assertEqual(f.dns_tree, "corp.local")
        self.assertEqual(f.product_version, "10.0.17763")

    def test_no_rdp_output(self):
        f = wp.parse_rdp_ntlm("")
        self.assertEqual((f.dns_domain, f.product_version), ("", ""))

    def test_build_to_release(self):
        self.assertEqual(wp.build_to_release("10.0.17763"), "Windows Server 2019 / Windows 10 1809")
        self.assertEqual(wp.build_to_release("10.0.20348"), "Windows Server 2022")
        self.assertEqual(wp.build_to_release("6.1.7601"), "Windows Server 2008 R2 SP1 / Windows 7 SP1")

    def test_build_to_release_unknown(self):
        self.assertEqual(wp.build_to_release("10.0.99999"), "")
        self.assertEqual(wp.build_to_release(""), "")


class Enum4LinuxTests(unittest.TestCase):
    def test_classic_enum4linux(self):
        f = wp.parse_enum4linux(ENUM4LINUX_OUTPUT)
        self.assertEqual(f.users, ["Administrator", "Guest", "krbtgt"])
        self.assertEqual(f.domain, "CORP")

    def test_enum4linux_ng(self):
        f = wp.parse_enum4linux(ENUM4LINUX_NG_OUTPUT)
        self.assertEqual(f.users, ["Administrator", "svc_backup"])
        self.assertEqual(f.domain, "corp.local")

    def test_workgroup_is_not_reported_as_a_domain(self):
        self.assertEqual(wp.parse_enum4linux("Domain Name: WORKGROUP\n").domain, "")

    def test_duplicate_users_are_merged(self):
        text = "user:[Guest] rid:[0x1f5]\nusername: Guest\n"
        self.assertEqual(wp.parse_enum4linux(text).users, ["Guest"])

    def test_empty_output(self):
        f = wp.parse_enum4linux("")
        self.assertEqual((f.users, f.domain), ([], ""))


if __name__ == "__main__":
    unittest.main()
