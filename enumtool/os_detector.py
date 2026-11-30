"""OS detection: decides Windows / Linux / Unix / Unknown from parsed nmap data.

Instead of trusting one field, every clue adds weighted points to a family
(Windows, Linux, Unix). Only evidence that does not come from open ports alone
("direct" evidence) can make the result verified. Port-only guesses are kept
as unverified notes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from enumtool.models import HostResult, OSType
from enumtool.nmap_parser import ParsedHost

# ---- Tuning constants (documented so they can be explained in the Q&A) --------
MIN_DIRECT = 2.0       # minimum score when at least one non-port clue exists
MIN_PORTS = 3.0        # minimum score when only open ports point to the family
MIN_MARGIN = 1.0       # winner must beat the runner-up by this much
HIGH_SCORE = 5.0       # score and margin needed for "high" confidence
HIGH_MARGIN = 3.0
PORT_CAP = 4.0         # port hints can never outweigh real OS evidence
BARE_UNIX_FACTOR = 0.4  # the word "Unix" alone is vague (Linux services often say it)

# Family keyword patterns, applied to normalized text (lowercase, no _ : / -).
_FAMILY_PATTERNS = {
    OSType.WINDOWS: re.compile(r"\b(?:windows|microsoft)\b"),
    OSType.UNIX: re.compile(
        r"\b(?:freebsd|openbsd|netbsd|dragonfly|solaris|sunos|illumos|aix|hp ux|"
        r"irix|mac os x|macos|darwin|bsd)\b"),
    OSType.LINUX: re.compile(
        r"\b(?:linux|ubuntu|debian|centos|red hat|rhel|fedora|alpine|suse|kali|"
        r"raspbian|openwrt|busybox)\b"),
}
_BARE_UNIX_RE = re.compile(r"\bunix\b")
_NORMALIZE_RE = re.compile(r"[_:/\-]+")

# smb-os-discovery style line:  "|   OS: Windows Server 2016 Standard 14393 ..."
_SCRIPT_OS_RE = re.compile(r"\|\s*OS:\s*(.+?)\s*$")
_IIS_RE = re.compile(r"Microsoft IIS httpd (\d+\.\d+)", re.IGNORECASE)

# Open ports that suggest Windows, with their weight.
_WINDOWS_PORTS = {135: 2.0, 3389: 2.0, 5985: 2.0, 5986: 2.0, 445: 1.0, 139: 1.0}
_SMB_PORTS = {139, 445}          # Samba on Linux/Unix also listens here

# IIS version -> the Windows releases that ship it.
_IIS_TO_WINDOWS = {
    "10.0": "Windows Server 2016 or later, or Windows 10 or later",
    "8.5": "Windows Server 2012 R2 or Windows 8.1",
    "8.0": "Windows Server 2012 or Windows 8",
    "7.5": "Windows Server 2008 R2 or Windows 7",
    "7.0": "Windows Server 2008 or Windows Vista",
    "6.0": "Windows Server 2003 or Windows XP x64",
    "5.1": "Windows XP Professional",
    "5.0": "Windows 2000",
}
_DC_PORTS = {88, 389, 445}       # Kerberos + LDAP + SMB together => domain controller

_FAMILIES = (OSType.WINDOWS, OSType.LINUX, OSType.UNIX)


@dataclass
class OSResult:
    """Outcome of detection for one host."""
    os_type: OSType = OSType.UNKNOWN      # VERIFIED type (Unknown unless confidence >= medium)
    probable: OSType = OSType.UNKNOWN     # best guess, even when not verified
    confidence: str = "none"              # none / low / medium / high
    evidence: list[str] = field(default_factory=list)
    conflict: str = ""                    # non-empty when clues disagree


def _classify(text: str) -> tuple[OSType, float] | None:
    """Return (family, strength) for the first OS keyword in text, or None."""
    norm = _NORMALIZE_RE.sub(" ", text.lower())
    best: tuple[OSType, int] | None = None
    for family, pattern in _FAMILY_PATTERNS.items():
        match = pattern.search(norm)
        if match and (best is None or match.start() < best[1]):
            best = (family, match.start())     # earliest keyword wins
    if best:
        return best[0], 1.0
    if _BARE_UNIX_RE.search(norm):
        return OSType.UNIX, BARE_UNIX_FACTOR
    return None


class OSDetector:
    """Scores the evidence in a ParsedHost and records the result on a HostResult."""

    def detect(self, parsed: ParsedHost) -> OSResult:
        scores = {f: 0.0 for f in _FAMILIES}
        reasons: dict[OSType, list[str]] = {f: [] for f in _FAMILIES}
        direct = {f: False for f in _FAMILIES}      # any non-port evidence?

        def add(text: str, weight: float, label: str) -> None:
            """Classify text and credit the matching family."""
            hit = _classify(text)
            if hit:
                family, strength = hit
                scores[family] += weight * strength
                reasons[family].append(f"{label}: {text.strip()}")
                direct[family] = True

        # 1. Strong, explicit statements from nmap
        add(parsed.os_details, 5.0, "nmap OS details")
        add(parsed.running, 4.0, "nmap 'Running'")
        add(parsed.os_cpe, 4.0, "nmap OS CPE")
        add(parsed.service_info_os, 5.0, "service banner OS")

        # 2. Top OS guess, trusted only when nmap is fairly confident
        if parsed.os_guesses:
            name, accuracy = parsed.os_guesses[0]
            if accuracy >= 85:
                add(name, 3.0, f"nmap OS guess ({accuracy}%)")
            elif accuracy >= 70:
                add(name, 1.5, f"nmap OS guess ({accuracy}%)")

        # 3. NSE script lines such as smb-os-discovery
        for line in parsed.script_lines:
            match = _SCRIPT_OS_RE.search(line)
            if match:
                add(match.group(1), 5.0, "NSE script OS")

        # 4. Service banners (e.g. "Microsoft IIS httpd 10.0", "OpenSSH ... Ubuntu")
        for svc in sorted(parsed.services, key=lambda s: (s.protocol, s.port)):
            add(svc.version, 3.0, f"banner on {svc.port}/{svc.protocol}")

        # 5. Weak evidence: open ports typical for Windows
        samba = any("samba" in f"{s.name} {s.version}".lower() for s in parsed.services) \
            or any("samba" in line.lower() for line in parsed.script_lines)
        port_score = 0.0
        port_labels = []
        for svc in parsed.services:
            if svc.protocol != "tcp" or svc.port not in _WINDOWS_PORTS:
                continue
            if samba and svc.port in _SMB_PORTS:
                continue                     # SMB on a Samba host is not Windows evidence
            port_score += _WINDOWS_PORTS[svc.port]
            port_labels.append(str(svc.port))
        if port_score:
            scores[OSType.WINDOWS] += min(port_score, PORT_CAP)
            reasons[OSType.WINDOWS].append(
                "open ports typical for Windows: " + ", ".join(sorted(port_labels, key=int)))

        # ---- Decide ---------------------------------------------------------
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0].value))
        (top, top_score), (second, second_score) = ranked[0], ranked[1]
        margin = top_score - second_score
        result = OSResult(evidence=reasons[top])

        if top_score < (MIN_DIRECT if direct[top] else MIN_PORTS):
            result.evidence = []
            return result                    # not enough to say anything
        if margin < MIN_MARGIN:
            result.conflict = (f"Conflicting OS evidence ({top.value} {top_score:g} vs "
                               f"{second.value} {second_score:g})")
            return result

        result.probable = top
        if direct[top] and top_score >= HIGH_SCORE and margin >= HIGH_MARGIN:
            result.confidence = "high"
        elif direct[top]:
            result.confidence = "medium"
        else:
            result.confidence = "low"        # open ports only
        if result.confidence in ("high", "medium"):
            result.os_type = top             # only these become verified
        return result

    def apply(self, result: OSResult, parsed: ParsedHost, host: HostResult) -> None:
        """Write the result into the shared HostResult."""
        if result.os_type is not OSType.UNKNOWN:
            host.os_type = result.os_type

        evidence = "; ".join(result.evidence[:3])
        if result.confidence == "medium":
            host.add_note(f"OS type {result.probable.value} identified with medium "
                          f"confidence. Evidence: {evidence}")
        elif result.confidence == "low":
            host.add_note(f"OS is probably {result.probable.value} (low confidence, not "
                          f"verified). Evidence: {evidence}")
        if result.conflict:
            host.add_note(f"{result.conflict}; OS type left as Unknown")

        if result.probable is OSType.WINDOWS:
            self._windows_hints(parsed, host)

    def detect_and_apply(self, parsed: ParsedHost, host: HostResult) -> OSResult:
        result = self.detect(parsed)
        self.apply(result, parsed, host)
        return result

    @staticmethod
    def _windows_hints(parsed: ParsedHost, host: HostResult) -> None:
        """Probable (unverified) Windows details derived from banners and ports."""
        for svc in parsed.services:
            match = _IIS_RE.search(svc.version)
            if match:
                releases = _IIS_TO_WINDOWS.get(match.group(1))
                if releases:
                    host.add_note(f"IIS {match.group(1)} on port {svc.port} suggests "
                                  f"{releases} (not verified)")
        open_tcp = {s.port for s in parsed.services if s.protocol == "tcp"}
        if _DC_PORTS <= open_tcp:
            host.add_note("Kerberos (88), LDAP (389) and SMB (445) are all open: this host "
                          "is probably an Active Directory domain controller")
