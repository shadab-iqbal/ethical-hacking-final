"""Regex parsers for Windows enumeration output.

Every function here takes raw text from one tool (nmap NSE scripts,
smbclient, nmblookup, enum4linux) and returns plain Python values. Keeping
all parsing in one module means the enumerators only run commands, and each
parser can be unit-tested with saved output and no network.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# "| script-name: first line" or "|_script-name: value"
_SCRIPT_HEAD_RE = re.compile(r"^\|[ _]([A-Za-z0-9_.-]+):(.*)$")
_SCRIPT_BODY_RE = re.compile(r"^\|_?\s?")

_DIALECT_RE = re.compile(r"^\s*(\d:\d:\d)\s*$", re.MULTILINE)
_NMAP_SHARE_RE = re.compile(r"^\s*\\\\[^\\]+\\([^:\\]+):\s*$", re.MULTILINE)
_NMAP_USER_RE = re.compile(r"\\([^\\\s(]+) \(RID")
# "\tpublic          Disk      comment" from `smbclient -L`
_SMBCLIENT_SHARE_RE = re.compile(r"^\t(\S+)\s+(?:Disk|IPC|Printer)\b", re.MULTILINE)
# nmblookup -A:  "\tDC01            <00> -         B <ACTIVE>"
_NMBLOOKUP_RE = re.compile(r"^\s+(\S+)\s+<([0-9a-fA-F]{2})>\s+-\s+(<GROUP>)?",
                           re.MULTILINE)
# nmap nbstat:   "|   DC01<00>             Flags: <unique><active>"
_NBSTAT_NAME_RE = re.compile(r"^[|_\s]*([\w.$-]+)<([0-9a-fA-F]{2})>\s+Flags: <(unique|group)>",
                             re.MULTILINE)
_NBSTAT_HOST_RE = re.compile(r"NetBIOS name: ([^,\s]+)")
# enum4linux: "user:[Administrator] rid:[0x1f4]"; enum4linux-ng: "username: Administrator"
_E4L_USER_RE = re.compile(r"user:\[([^\]]+)\]|^\s*username:\s*(\S+)", re.MULTILINE)
_E4L_DOMAIN_RE = re.compile(r"^\s*(?:DNS domain|Domain Name|Domain):\s*(\S+)",
                            re.MULTILINE | re.IGNORECASE)
_DC_COMPONENT_RE = re.compile(r"DC=([^,]+)", re.IGNORECASE)

# Newest SMB dialect -> oldest Windows release that supports it.
SMB_DIALECT_FLOOR = [
    ("3:1:1", "Windows 10 / Windows Server 2016"),
    ("3:0:2", "Windows 8.1 / Windows Server 2012 R2"),
    ("3:0:0", "Windows 8 / Windows Server 2012"),
    ("2:1:0", "Windows 7 / Windows Server 2008 R2"),
    ("2:0:2", "Windows Vista / Windows Server 2008"),
]

# Windows NT build number (from rdp-ntlm-info Product_Version) -> release.
WINDOWS_BUILDS = {
    "26100": "Windows 11 24H2 / Windows Server 2025",
    "22631": "Windows 11 23H2",
    "22621": "Windows 11 22H2",
    "22000": "Windows 11 21H2",
    "20348": "Windows Server 2022",
    "19045": "Windows 10 22H2",
    "19044": "Windows 10 21H2",
    "17763": "Windows Server 2019 / Windows 10 1809",
    "14393": "Windows Server 2016 / Windows 10 1607",
    "9600": "Windows Server 2012 R2 / Windows 8.1",
    "9200": "Windows Server 2012 / Windows 8",
    "7601": "Windows Server 2008 R2 SP1 / Windows 7 SP1",
    "7600": "Windows Server 2008 R2 / Windows 7",
}


# --------------------------------------------------------------- NSE helpers
def parse_nse_scripts(text: str) -> dict[str, str]:
    """Split nmap output into {script_name: script text}.

    Works for both port-level scripts and "Host script results". If the same
    script ran on several ports, the outputs are joined.
    """
    scripts: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if not line.startswith("|"):
            current = None
            continue
        head = _SCRIPT_HEAD_RE.match(line)
        if head:
            current = head.group(1)
            scripts.setdefault(current, [])
            if head.group(2).strip():
                scripts[current].append(head.group(2).strip())
        elif current:
            scripts[current].append(_SCRIPT_BODY_RE.sub("", line).rstrip())
    return {name: "\n".join(lines).strip() for name, lines in scripts.items()}


def field_value(text: str, label: str) -> str:
    """Return the value of a "Label: value" line (case-insensitive), or ""."""
    match = re.search(rf"^\s*{re.escape(label)}:\s*(.+?)\s*$", text,
                      re.MULTILINE | re.IGNORECASE)
    # smb-os-discovery pads NetBIOS names with a literal "\x00".
    return match.group(1).replace("\\x00", "").strip() if match else ""


def dn_to_domain(dn: str) -> str:
    """"DC=lab,DC=local" -> "lab.local"."""
    return ".".join(_DC_COMPONENT_RE.findall(dn))


# --------------------------------------------------------------------- SMB
@dataclass
class SMBFacts:
    """What the SMB NSE scripts revealed."""
    os: str = ""
    computer_name: str = ""
    netbios_name: str = ""
    domain: str = ""
    forest: str = ""
    fqdn: str = ""
    workgroup: str = ""
    dialects: list[str] = field(default_factory=list)
    smbv1: bool = False
    signing: str = ""          # "required" / "not required" / ""
    shares: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)


def parse_smb_scripts(text: str) -> SMBFacts:
    """Parse the output of nmap's SMB scripts."""
    scripts = parse_nse_scripts(text)
    facts = SMBFacts()

    disc = scripts.get("smb-os-discovery", "")
    facts.os = field_value(disc, "OS")
    facts.computer_name = field_value(disc, "Computer name")
    facts.netbios_name = field_value(disc, "NetBIOS computer name")
    facts.domain = field_value(disc, "Domain name")
    facts.forest = field_value(disc, "Forest name")
    facts.fqdn = field_value(disc, "FQDN")
    facts.workgroup = field_value(disc, "Workgroup")

    protocols = scripts.get("smb-protocols", "")
    facts.dialects = _DIALECT_RE.findall(protocols)
    facts.smbv1 = "SMBv1" in protocols

    security = scripts.get("smb2-security-mode", "") + "\n" + \
        scripts.get("smb-security-mode", "")
    if re.search(r"signing enabled and required|message_signing: required",
                 security, re.IGNORECASE):
        facts.signing = "required"
    elif re.search(r"signing enabled but not required|message_signing: disabled",
                   security, re.IGNORECASE):
        facts.signing = "not required"

    facts.shares = sorted(set(_NMAP_SHARE_RE.findall(scripts.get("smb-enum-shares", ""))))
    facts.users = sorted(set(_NMAP_USER_RE.findall(scripts.get("smb-enum-users", ""))))
    return facts


def parse_smbclient_shares(text: str) -> list[str]:
    """Share names from `smbclient -L //host -N`."""
    return sorted(set(_SMBCLIENT_SHARE_RE.findall(text)))


def smb_version_floor(dialects: list[str]) -> str:
    """Oldest Windows release that supports the newest dialect offered."""
    for dialect, release in SMB_DIALECT_FLOOR:
        if dialect in dialects:
            return release
    return ""


# ----------------------------------------------------------------- NetBIOS
@dataclass
class NetBIOSFacts:
    """NetBIOS name table facts."""
    name: str = ""
    workgroup: str = ""
    domain_controller_for: str = ""   # set when a <1C> group name is registered


def parse_netbios(text: str) -> NetBIOSFacts:
    """Parse `nmblookup -A` or nmap `nbstat` output into NetBIOS facts.

    Suffix <00> unique = computer name, <00> group = workgroup/domain,
    <1C> group = the host is a domain controller for that domain.
    """
    facts = NetBIOSFacts()
    entries = [(n, s.lower(), bool(g)) for n, s, g in _NMBLOOKUP_RE.findall(text)]
    entries += [(n, s.lower(), kind == "group")
                for n, s, kind in _NBSTAT_NAME_RE.findall(text)]
    for name, suffix, is_group in entries:
        if suffix == "00" and not is_group and not facts.name:
            facts.name = name
        elif suffix == "00" and is_group and not facts.workgroup:
            facts.workgroup = name
        elif suffix == "1c" and is_group:
            facts.domain_controller_for = name
    if not facts.name and (match := _NBSTAT_HOST_RE.search(text)):
        facts.name = match.group(1)
    return facts


# -------------------------------------------------------------- AD / LDAP
@dataclass
class LDAPFacts:
    """Active Directory facts from the LDAP rootDSE (readable anonymously)."""
    naming_context: str = ""
    domain: str = ""
    forest: str = ""
    dns_hostname: str = ""
    functional_level: str = ""


def parse_ldap_rootdse(text: str) -> LDAPFacts:
    """Parse nmap's ldap-rootdse script output."""
    root = parse_nse_scripts(text).get("ldap-rootdse", "")
    facts = LDAPFacts()
    facts.naming_context = field_value(root, "defaultNamingContext")
    facts.domain = dn_to_domain(facts.naming_context)
    facts.forest = dn_to_domain(field_value(root, "rootDomainNamingContext"))
    facts.dns_hostname = field_value(root, "dnsHostName")
    facts.functional_level = field_value(root, "domainFunctionality")
    return facts


@dataclass
class RDPFacts:
    """Facts from nmap's rdp-ntlm-info script (NTLM challenge over RDP)."""
    netbios_domain: str = ""
    netbios_computer: str = ""
    dns_domain: str = ""
    dns_computer: str = ""
    dns_tree: str = ""
    product_version: str = ""


def parse_rdp_ntlm(text: str) -> RDPFacts:
    """Parse nmap's rdp-ntlm-info script output."""
    info = parse_nse_scripts(text).get("rdp-ntlm-info", "")
    return RDPFacts(
        netbios_domain=field_value(info, "NetBIOS_Domain_Name"),
        netbios_computer=field_value(info, "NetBIOS_Computer_Name"),
        dns_domain=field_value(info, "DNS_Domain_Name"),
        dns_computer=field_value(info, "DNS_Computer_Name"),
        dns_tree=field_value(info, "DNS_Tree_Name"),
        product_version=field_value(info, "Product_Version"),
    )


def build_to_release(product_version: str) -> str:
    """"10.0.17763" -> "Windows Server 2019 / Windows 10 1809"."""
    return WINDOWS_BUILDS.get(product_version.rsplit(".", 1)[-1], "")


# -------------------------------------------------------------- enum4linux
@dataclass
class Enum4LinuxFacts:
    """Users/shares/domain from enum4linux or enum4linux-ng."""
    users: list[str] = field(default_factory=list)
    domain: str = ""


def parse_enum4linux(text: str) -> Enum4LinuxFacts:
    """Best-effort parse; the raw output is always kept in the report anyway."""
    users = {a or b for a, b in _E4L_USER_RE.findall(text)}
    facts = Enum4LinuxFacts(users=sorted(u for u in users if u))
    match = _E4L_DOMAIN_RE.search(text)
    if match and match.group(1).upper() not in ("WORKGROUP", "(NULL)", "-"):
        facts.domain = match.group(1)
    return facts
