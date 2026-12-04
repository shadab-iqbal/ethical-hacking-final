# Limitations and Edge Cases

This document lists what the tool cannot do, where its results can be wrong, and
the edge cases found while testing. Sections 1 to 6 describe limits that follow
from the design. Section 7 records what happened during the lab test runs.

## 1. Scope and targets

- **IPv4 only.** IPv6 addresses, subnets and AAAA records are not supported.
- **Subnet size limit.** A subnet with more than 65,536 addresses is refused
  (for example a `/8`). Use a smaller range or several targets.
- **DNS names use the system resolver only.** A name that resolves to several
  addresses is expanded to all of them. The tool shows the configured DNS server
  and asks for confirmation, but it cannot tell whether that server is trustworthy.
- **The DNS confirmation needs a terminal.** With no input available (for example
  when run from a script) the answer defaults to No and nothing is scanned.
- **An exclusion that cannot be resolved stops the run.** This is deliberate: if
  the tool cannot tell what to exclude, it cannot guarantee the scope is safe.
  An unresolvable *target* only produces a warning and is skipped.

## 2. Discovery and scanning

- **Hosts that drop all discovery probes look down.** Discovery uses ICMP echo and
  TCP probes to ports 22, 80, 443 and 3389/445. A host that blocks all of them
  (a typical Windows firewall) is skipped unless `--skip-discovery` is used.
- **Root privileges are needed for the best results.** Without root the tool falls
  back to TCP connect scans, and OS detection (`-O`), UDP scanning and traceroute
  are skipped. The report records each skipped step.
- **Limited port coverage by default.** The quick scan covers the 1000 most common
  TCP ports and the 20 most common UDP ports. Services on other ports are only
  found with `--full-scan`, which scans all 65,535 TCP ports and is much slower.
- **UDP results are uncertain.** Ports reported as `open|filtered` are listed only
  as unverified information.
- **Hosts are scanned one at a time.** Large ranges take a long time. There is no
  parallel scanning and no resume after an interruption (Ctrl-C writes a partial
  report).
- **Version detection is limited to what services reveal.** Banners can be hidden,
  changed or wrong, so versions are always reported as unverified.

## 3. Parsing and OS detection

- **Parsing depends on nmap's normal text output.** A different nmap version or
  unusual output can leave fields empty. The report always keeps the raw output.
- **OS detection is a heuristic.** Evidence is scored; port-only evidence is marked
  low confidence and stays under *Unverified Information*. Contradicting evidence
  leaves the OS as *Unknown*.
- **Shared ports can mislead.** Samba on Linux also opens ports 139 and 445. The
  detector discounts these when it sees a Samba banner, but a hidden banner can
  still cause a wrong low-confidence guess.
- **Windows version hints are approximate.** Mappings from SMB dialects, IIS
  versions or RDP build numbers give *at least* or *probably* statements, not
  facts. The domain controller hint (ports 88, 389 and 445) is also a guess.
- **Traceroute data is partial.** Routers that do not answer are missing from the
  path, and the topology section is empty without root privileges.

## 4. Windows enumeration

- **Everything is unauthenticated.** There is no option for credentials, so only
  information available to anonymous or guest access is collected.
- **Modern Windows hides most of it.** Null sessions, anonymous share listing and
  user enumeration are blocked by default on current Windows versions, so the
  Windows section can be thin even on a healthy Windows host. The LDAP rootDSE and
  RDP NTLM information usually still work when those ports are open.
- **nmap's `smb-enum-*` scripts mostly need SMBv1 or guest access.** `smbclient` is
  used as well because it can list shares over SMB2/3.
- **Required tools must be installed.** Missing `smbclient`, `nmblookup` or
  `enum4linux(-ng)` is recorded as a note and the step is skipped. NetBIOS
  fallback through nmap's `nbstat` script needs root and a reachable UDP port 137.
- **`enum4linux` can be slow.** It may run for several minutes per host (the tool
  stops it after 10 minutes), which slows scans of many Windows hosts.
- **Windows checks also run on probable Windows hosts.** A host guessed from open
  ports alone may be a non-Windows machine. The tool verifies the guess and adds a
  note when the tools do not confirm Windows.
- **Active Directory details are only collected from what a domain controller
  reveals anonymously.** There is no group, policy or trust enumeration.

## 5. AI analysis

- **Quality depends on the hardware and the model.** Small local models can be slow
  on modest machines (the default timeout is 120 seconds per host, adjustable
  with `--ai-timeout`) and can produce weaker analysis than large cloud models.
- **The model can be wrong.** It may name a CVE that does not fit the service or
  miss a real problem. The prompt tells it to cite a CVE number only when the
  listed version supports it, but its output must be checked before it is relied
  on. The tool performs no vulnerability database lookup of its own.
- **Output is repeatable, not identical.** The prompt for the same scan results is
  always identical, and the request uses temperature 0 and a fixed seed, but a
  model can still produce slightly different text on different machines or versions.
- **The analysis only sees summarized data.** Raw command output is deliberately
  not sent, so a detail that was not parsed into a field is invisible to the model.
- **AI runs after the scan, one host at a time.** Many hosts with a slow model
  make the AI phase the longest part of a run.
- **If Ollama or the model is unavailable,** the scan still completes and each
  host's AI section states why the analysis is missing.

## 6. Report format

- **The topology diagram is a Mermaid block.** It is drawn by viewers that support
  Mermaid (GitHub, VS Code with an extension). In other viewers the code block and
  the table below it are shown instead.
- **Large scans produce large files.** Raw output of every command is included for
  every host.
- **Reports are overwritten when the same name is used.** The default name includes
  the start minute in UTC; two runs started in the same minute use the same file
  name, and `-o` overwrites an existing file without asking.

## 7. Findings from the test runs

> Fill this in from the lab runs. Keep one short entry per finding: what
> happened, why, and the workaround.

| Target | What happened | Cause | Workaround |
|---|---|---|---|
| (Linux VM) | | | |
| (Windows VM) | | | |
| (Subnet scan) | | | |
| (Ollama stopped) | | | |

## 8. Possible future improvements

- Parallel scanning and resumable runs
- IPv6 support
- Authenticated Windows enumeration (credentials option)
- Parsing nmap's XML output instead of text
- JSON output next to the Markdown report
- Looking up CVEs in a local vulnerability database instead of relying only on the model
