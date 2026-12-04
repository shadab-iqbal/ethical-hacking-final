# User Guide

This guide explains how to run the enumeration tool, what every option does, how to
read the report and what to do when something goes wrong. For installation see
[README.md](README.md).

## 1. Before you start

- **Authorization.** Only scan systems you own or have explicit permission to test.
  The exclusion option (`-e`) exists so that out-of-scope hosts inside a range are never touched.
- **Use sudo with the virtual environment's Python:**
  ```bash
  source .venv/bin/activate
  sudo .venv/bin/python enum_tool.py <targets> [options]
  ```
  Plain `sudo python ...` would use the system Python and miss the installed packages.
  Without root the tool still works, but OS detection, UDP scanning and traceroute are skipped
  (the report lists each skipped step) and TCP connect scans replace SYN scans.
- **External tools.** `nmap` is required. `smbclient`, `nmblookup` and `enum4linux-ng` are optional and only
  used for Windows hosts. A missing tool is noted in the report and its step is skipped.
- **Ollama** is only needed for the AI section. Start it and pull the model once:
  `ollama pull gemma4:e4b`. Use `--no-ai` to skip the AI phase entirely.

## 2. Basic usage

```bash
sudo .venv/bin/python enum_tool.py 192.168.56.10
```

The tool prints its progress, then the path of the report:

```
Discovering live hosts among 1 address(es)...
1 host(s) up, 0 did not respond.
[1/1] Enumerating 192.168.56.10
    TCP quick scan...
    UDP scan...
    traceroute...
    OS: Windows (confidence: high), 5 open service(s)
    Windows enumeration...
Running AI analysis...
    [1/1] asking gemma4:e4b about 192.168.56.10...

Report written to /home/kali/ethical-hacking-final/host_enumeration_report_20261130_1542_UTC.md
```

## 3. Specifying targets

A target can be an IPv4 address, a DNS name or a CIDR subnet. Combine them with commas
(spaces between several arguments also work):

```bash
enum_tool.py 192.168.1.1
enum_tool.py server.example.com
enum_tool.py 192.168.1.0/24
enum_tool.py 192.168.1.1,server.example.com,10.0.0.0/28
enum_tool.py 192.168.1.1 10.0.0.5          # same as 192.168.1.1,10.0.0.5
```

Details:

- A CIDR range skips the network and broadcast addresses (`/31` and `/32` are used as written).
- A range larger than 65,536 addresses (for example a `/8`) is refused.
- Duplicate addresses are scanned once, and hosts are scanned in numeric order.
- A DNS name that resolves to several addresses scans all of them.
- A DNS name that cannot be resolved is skipped with a warning.
- Invalid entries (for example `999.1.1.1` or `10.0.0.0/33`) stop the run with an error and exit code 2.

## 4. Excluding hosts

Use `-e` / `--exclude` to protect hosts that must not be touched. It accepts the same
formats as targets, including comma-separated lists:

```bash
# scan a /24 but never the gateway or the production server
enum_tool.py 192.168.1.0/24 -e 192.168.1.1,192.168.1.50

# exclude a whole sub-range
enum_tool.py 192.168.1.0/24 -e 192.168.1.128/25

# exclude by name
enum_tool.py 192.168.1.0/24 -e fileserver.example.com
```

Excluded hosts are never pinged or scanned and do not appear in the host sections. The report header
lists them under *Addresses excluded*. If an excluded DNS name cannot be resolved the tool stops
with an error, because it could not guarantee the exclusion. Always check the scope first with `--dry-run`.

## 5. DNS names and the safety prompt

When any target or exclusion is a DNS name, the tool pauses before resolving it:

```
[!] DNS names were provided:
      - web.lab
    Configured DNS server(s): 192.168.56.2
    These names will be resolved with the server(s) above. A wrong or hijacked resolver
    could put out-of-scope hosts in your target list.
    Proceed? [y/N]:
```

Only `y` or `yes` continues. Pressing Enter, typing anything else, or running without an
interactive terminal means **No**: the tool prints `Aborted: DNS server was not confirmed. Nothing was
scanned.` and exits with code 1.

Tip: for lab names without a DNS server, add a line such as `192.168.56.10 web.lab` to `/etc/hosts`.

## 6. Choosing what to scan

| Option | Effect |
|---|---|
| (default) | ping sweep, then per live host: TCP quick scan (top 1000 ports, versions, OS detection when root), UDP scan (top 20 ports, root only), traceroute (root only) |
| `--skip-discovery` | skip the ping sweep and treat every in-scope host as up. Use it when hosts block ping (typical for Windows firewalls) |
| `--full-scan` | additionally scan all 65,535 TCP ports with version detection and default scripts. Much slower |
| `--dry-run` | validate input and print the resolved scope and report path; nothing is scanned and no report is written |
| `-v` | debug logging on stderr (shows each command that is run) |

Hosts are scanned one after another. Windows (or probably-Windows) hosts additionally get SMB, NetBIOS,
LDAP/AD, RDP and enum4linux checks, described in section 10.

## 7. Output file

By default the report is written to the **current directory** with the name
`host_enumeration_report_YYYYMMDD_HHMM_UTC.md`, using the time the script started, converted to UTC.

```bash
enum_tool.py 192.168.1.10 -o scan.md              # custom file name
enum_tool.py 192.168.1.10 -o /tmp/reports/scan.md # folders are created if missing
enum_tool.py 192.168.1.10 -o reports/             # existing folder: default name inside it
```

The location is checked before scanning starts, so a bad path fails immediately and not after a long scan.
An existing file with the same name is overwritten.

## 8. AI analysis options

| Option | Effect |
|---|---|
| `--no-ai` | skips the AI phase. No request is sent to Ollama and every host's AI section says it was skipped |
| `--ai-model MODEL` | model to use (default `gemma4:e4b`), for example `gemma4:e2b` on slower machines. The model name appears in the report |
| `--ollama-url URL` | Ollama server address (default `http://localhost:11434`) |
| `--ai-timeout SECONDS` | how long to wait for each host's answer (default 120) |

How the AI step behaves:

- Before the first request the tool checks that Ollama is reachable and the model is installed.
- If either check fails, a warning is printed to stderr, the scan finishes and each host's `### AI Analysis`
  section explains why it is empty (for example *Ollama is not reachable* or *model is not installed, run
  `ollama pull ...`*).
- If one host times out, only that host is marked as failed; the others are still analyzed.
- Large models can be slow on a virtual machine. If you see *did not answer within 120 seconds*, raise
  `--ai-timeout`, warm the model up once with `ollama run <model>`, or use a smaller model.

## 9. Reading the report

**Header and summary.** Tool version, start and finish time (UTC), duration, how many addresses were in scope and
excluded, how many hosts were up and the AI settings; then a table with one row per host linking to its section.

**Network Topology.** Built from traceroute data (needs root). Shown as a Mermaid diagram (rendered by GitHub and
VS Code) and a table with the hops to each host.

**One section per host**

1. *Verified Information*: facts the tools confirmed: IP, hostname, domain, OS type, Windows details (NetBIOS name,
   SMB OS, signing, shares, users, domain controller role) and a table of open services (name, port, protocol, version).
2. *Unverified Information*: probable but unconfirmed details. Examples: "OS version is at least Windows Server 2016",
   "OS is probably Windows (low confidence, not verified)", version-based hints to check against CVE databases,
   risky exposed services (RDP, WinRM), SMB signing not required, SMBv1 enabled.
3. *AI Analysis*: directly under the heading a line `> Model: gemma4:e4b | Analyzed: 2026-11-30 15:42 UTC`, followed
   by the model's answer (host role, high-risk services, recommended follow-up, relevant CVEs). If no analysis was
   done, the same section explains why. **Treat the AI text as a lead to verify, not as a finding.**
4. *Command Outputs*: every command that produced data for the host, each as a one-line code block followed by
   its raw output.

An OS shown as *Unknown* means the evidence was missing or contradictory; see the unverified notes for the reason.

## 10. Windows hosts

When the OS detector finds Windows (or probable Windows from the open ports), the tool runs:

| Check | Tool | Collects |
|---|---|---|
| SMB | nmap SMB scripts, `smbclient -L` | OS string, computer and domain name, SMB dialects, SMBv1, signing, shares, users |
| NetBIOS | `nmblookup -A` (or nmap `nbstat`, root only) | NetBIOS name, workgroup/domain, domain controller marker |
| Active Directory | nmap `ldap-rootdse` (if LDAP is open) | domain, forest, DC host name, functional level |
| RDP | nmap `rdp-ntlm-info` (if 3389 is open) | domain, FQDN, Windows build (mapped to a release) |
| Null sessions | `enum4linux-ng` / `enum4linux` | account names, domain, if allowed |
| Services | open ports and banners | Windows services found and risky exposures |

Modern Windows blocks most anonymous queries, so the Windows details of a hardened host can be short. That is
expected, not an error. All checks are unauthenticated.

## 11. Console messages and exit codes

| Code | Meaning |
|---|---|
| 0 | the scan finished and the report was written (also after Ctrl-C during host scanning: a partial report is written) |
| 1 | DNS server not confirmed, or the report file could not be written |
| 2 | invalid input: bad target or exclusion, bad output path, bad `--ai-timeout`, or no hosts left after exclusions |
| 130 | interrupted before the report phase |

Warnings (unresolvable names, skipped steps, Ollama problems) go to stderr.

## 12. Recipes

```bash
# 1. Check the scope before scanning
python enum_tool.py 10.0.0.0/24 -e 10.0.0.1,10.0.0.254 --dry-run

# 2. Quick baseline of one host, no AI
sudo .venv/bin/python enum_tool.py 10.0.0.20 --no-ai -o baseline.md

# 3. Thorough scan of a Windows server that blocks ping
sudo .venv/bin/python enum_tool.py 10.0.0.30 --skip-discovery --full-scan --no-ai

# 4. Full run with AI on slower hardware
sudo .venv/bin/python enum_tool.py 10.0.0.20 --ai-model gemma4:e2b --ai-timeout 300

# 5. Several hosts and a range, one report per day
sudo .venv/bin/python enum_tool.py 10.0.0.20,10.0.0.30,10.0.1.0/28 -o reports/
```

## 13. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Nothing printed at all | `enum_tool.py` is empty or an old copy. It must call `cli.main()` (see the file in the repository) |
| `ModuleNotFoundError: requests` | the system Python was used. Activate the venv and run `sudo .venv/bin/python ...` |
| `0 host(s) up` | the host blocks discovery or is off. Check it is reachable, then use `--skip-discovery` |
| OS shows *Unknown* or low confidence | no root, so no OS detection. Rerun with sudo. Read the unverified notes |
| Windows section nearly empty | anonymous access is blocked (normal on modern Windows); the RDP and LDAP sections may still fill in |
| `Aborted: DNS server was not confirmed` | you answered N or ran without a terminal. Answer `y` after checking the DNS server shown |
| `error: Could not resolve '<name>'` for an exclusion | fix the name or use IP addresses; the tool refuses to guess an exclusion |
| `warning: AI analysis disabled: Ollama is not reachable` | start Ollama (`ollama serve`) or use `--no-ai` |
| `model '<m>' is not installed` | `ollama pull <m>` or choose another with `--ai-model` |
| `did not answer within N seconds` | slow model or cold start: raise `--ai-timeout`, warm the model up, or use `gemma4:e2b` |
| `Output file ... is not writable` / `Cannot create output directory` | choose another `-o` path |
| A tool is reported as not installed in the notes | install it (see README) or accept that the step is skipped |
| Scan of a large range takes very long | hosts are scanned one at a time; use smaller ranges and avoid `--full-scan` |

## 14. Option reference

```
enum_tool.py [-h] [-e HOSTS] [-o PATH] [--no-ai] [--ai-model MODEL] [--ollama-url URL]
             [--ai-timeout SECONDS] [--full-scan] [--skip-discovery] [--dry-run]
             [-v] [--version] TARGET [TARGET ...]
```

Run `python enum_tool.py --help` for the built-in help with the same options and more examples.
