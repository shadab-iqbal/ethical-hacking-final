# Host Enumeration Tool

A command-line tool for **authorized** security assessments. It discovers live hosts,
detects their operating system and services, runs extra enumeration on Windows hosts,
asks a **local** Ollama model for a penetration-tester style analysis, and writes
everything to a Markdown report.

Built for CSCI 6658 (Ethical Hacking), Fall 2026, University of New Haven.
Authors: Shadab Iqbal and Kittidet Larpjaruwat.

> **Only scan systems you own or have explicit written permission to test.**

## Features

- Targets as IPv4 addresses, DNS names, CIDR subnets, or a comma-separated mix
- A mandatory-style **exclusion option** (`-e`) to keep out-of-scope hosts safe
- **DNS safety prompt**: shows the configured DNS server and asks `[y/N]` (default No)
- Host discovery, OS detection (Windows / Linux / Unix / Unknown), service and version detection
- Optional full port scan, UDP scan and traceroute-based topology section
- Windows enumeration: SMB, NetBIOS, Active Directory (LDAP rootDSE, RDP NTLM info), service checks
- Regex-based parsing of every tool's output into structured data
- **AI analysis through a local Ollama instance** (no cloud API), with graceful degradation
- Markdown report with verified facts, unverified (probable) facts, AI analysis and every raw command

## Requirements

| Needed | Purpose |
|---|---|
| Python **3.12** | the tool itself |
| `nmap` | discovery, port/service/OS detection, NSE scripts (required) |
| `smbclient`, `nmblookup` (package `samba-common-bin`) | anonymous share listing, NetBIOS name table (optional) |
| `enum4linux-ng` (or `enum4linux`) | null-session user enumeration on Windows hosts (optional) |
| Ollama + a pulled model | AI analysis (optional, see `--no-ai`) |
| root privileges (`sudo`) | OS detection, SYN scans, UDP scan, traceroute |

Python packages are listed in `requirements.txt` (currently only `requests`).
A missing optional tool never stops a scan: the step is skipped and the report says so.

## Installation

```bash
git clone <repository-url>
cd ethical-hacking-final

python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# external tools (Debian / Ubuntu / Kali)
sudo apt install nmap smbclient samba-common-bin enum4linux-ng

# AI analysis (optional)
ollama pull gemma4:e4b
```

Check the installation:

```bash
python enum_tool.py --help
python -m unittest discover -s tests -t . -v      # 228 tests, no network or root needed
```

## Quick start

Always run scans with the virtual environment's Python **through sudo**, so root
features work and your packages are found:

```bash
sudo .venv/bin/python enum_tool.py 192.168.56.10
```

More examples:

```bash
# one host, no AI step
sudo .venv/bin/python enum_tool.py 192.168.56.10 --no-ai

# a subnet, skipping the gateway and one out-of-scope server
sudo .venv/bin/python enum_tool.py 192.168.56.0/24 -e 192.168.56.1,192.168.56.50

# mixed targets, custom report location
sudo .venv/bin/python enum_tool.py 10.0.0.5,web.lab,172.16.0.0/28 -o reports/scan.md

# see what would be scanned without scanning anything
python enum_tool.py 192.168.56.0/24 -e 192.168.56.1 --dry-run

# smaller Ollama model and a longer timeout for slow hardware
sudo .venv/bin/python enum_tool.py 192.168.56.10 --ai-model gemma4:e2b --ai-timeout 300
```

The report is written to the **current directory** as
`host_enumeration_report_YYYYMMDD_HHMM_UTC.md` (time the script started, in UTC)
unless `-o` is given. See [USER_GUIDE.md](USER_GUIDE.md) for every option in detail.

## Command-line options

| Option | Description |
|---|---|
| `TARGET ...` | IPv4, DNS name, CIDR, or comma-separated list (required) |
| `-e`, `--exclude HOSTS` | hosts to exclude (same formats as targets) |
| `-o`, `--output PATH` | report file or directory (default: name above, in current directory) |
| `--no-ai` | skip the AI phase; no Ollama communication at all |
| `--ai-model MODEL` | Ollama model (default `gemma4:e4b`) |
| `--ollama-url URL` | Ollama server (default `http://localhost:11434`) |
| `--ai-timeout SECONDS` | per-request timeout (default 120) |
| `--full-scan` | also scan all 65,535 TCP ports with default scripts (slow) |
| `--skip-discovery` | treat every in-scope host as up (for hosts that block ping) |
| `--dry-run` | validate input and show the resolved scope, scan nothing |
| `-v`, `--verbose` | debug logging on stderr |
| `--version`, `--help` | version / full help with examples |

## How it works

```
cli.py  ->  scope.py (+ dns_safety.py)  ->  pipeline.py
                                              |-- nmap_handler.py -> command_runner.py -> nmap
                                              |-- nmap_parser.py   (regex -> structured data)
                                              |-- os_detector.py   (scores evidence)
                                              |-- windows/         (Windows hosts only)
                                              |-- ollama_analyzer.py
                                              '-- report_builder.py -> report.md
```

1. `cli.py` parses options, validates the output path and resolves the scope.
2. `scope.py` expands targets, resolves DNS names and removes excluded hosts.
   If DNS names were given, `dns_safety.py` asks for confirmation first.
3. `pipeline.py` runs a ping sweep, then for each live host a quick TCP scan
   (plus UDP, traceroute and optionally a full TCP scan), parses the output and
   detects the OS.
4. Windows (or probably-Windows) hosts get the SMB, NetBIOS and AD checks.
5. `ollama_analyzer.py` builds one structured prompt per host and stores the answer.
6. `report_builder.py` writes the Markdown report.

Every external command runs through one `CommandRunner` (argument lists, no shell),
so each command and its raw output is recorded for the report, a missing tool or
timeout never crashes the scan, and target values can never be interpreted as shell code.

### Project structure

```
enum_tool.py               entry point
requirements.txt
README.md  USER_GUIDE.md  limitations.md  contributions.md
samples/                   example reports from real test runs
tests/                     unit tests (unittest)
enumtool/
  config.py                defaults and the ScanConfig settings object
  models.py                shared data classes (HostResult, Service, CommandRecord, ...)
  scope.py                 target and exclusion parsing
  dns_safety.py            DNS server confirmation prompt
  cli.py                   argparse, --help, validation, exit codes
  command_runner.py        runs external tools, records command + output
  nmap_handler.py          builds and runs nmap commands (returns raw text)
  nmap_parser.py           regex parsing of nmap output
  os_detector.py           Windows / Linux / Unix / Unknown scoring
  pipeline.py              orchestrates the scan
  ollama_analyzer.py       all Ollama interaction (check, prompt, request, timeout)
  report_builder.py        Markdown report
  windows/
    __init__.py            run_windows_enumeration entry point + service checks
    smb_enum.py            SMB enumeration
    netbios_enum.py        NetBIOS name table
    ad_enum.py             LDAP rootDSE, RDP NTLM info, enum4linux
    windows_parser.py      regex parsers for the Windows tools
```

## Report format

Each report starts with a header table (tool version, start/finish time in UTC,
scope and exclusions, AI settings), a summary table and a network topology section.
Each host then has its own section:

1. **Verified Information**: IP, hostname, domain, OS type, Windows details, active services
2. **Unverified Information**: probable but unconfirmed details (version-based hints, OS guesses, risky services)
3. **`### AI Analysis`**: with the line `> Model: <model> | Analyzed: <UTC time>` directly below the heading,
   or a note explaining why the analysis is missing
4. **Command Outputs**: every command in a one-line code block, raw output in a multi-line block

## AI analysis: model selection and prompt design

### Model selection

- **Local only.** Scan results are sensitive, so analysis runs on a local Ollama
  instance and nothing is sent to a cloud service.
- **Default model: `gemma4:e4b`**, as specified for the project
  Override it with `--ai-model`.
- **Smaller fallback: `gemma4:e2b`**, which the assignment allows for machines that cannot run
  `gemma4:e4b` comfortably.

### Prompt design

The prompt (`PROMPT_TEMPLATE` in `ollama_analyzer.py`) is built per host from
**structured fields only**: IP, hostname, OS, domain, services with versions,
Windows details and the unverified notes. Raw multi-line command output is never sent.

- **Role and guard rails.** The model is told to act as an experienced penetration tester,
  analyze *only* the supplied data, not invent services or versions, and say so when the
  data is too limited.
- **Fixed output structure.** Four headings (Host Role, High-Risk Services, Recommended
  Follow-Up, Relevant CVEs) and a limit of 350 words keep answers short, comparable between
  hosts and quick to generate on slow hardware.
- **CVE honesty.** A CVE number may only be cited when the listed version supports it;
  otherwise the model names the vulnerability class and says the version must be confirmed.
- **Deterministic and reproducible.** The same scan results always produce the same prompt:
  one fixed template, services sorted by protocol and port, notes sorted, no timestamps or
  random content. A short SHA-256 of each prompt is logged so identical prompts can be shown
  to match. Requests use temperature 0 and a fixed seed (4449) to make the answers as
  repeatable as the model allows.
- **Availability check.** Before the first request the tool checks that Ollama answers and
  that the model is installed. If not, it prints a warning to stderr, the scan finishes
  normally and each host's AI section states the reason.

## Testing

```bash
python -m unittest discover -s tests -t . -v
```

The 228 unit tests need no network, no root and no installed tools: parsers run on saved
tool output, external commands and the Ollama server are replaced by fakes. Live runs
against Windows and Linux lab hosts are in `samples/` (see list below).


Known limits and edge cases are documented in [limitations.md](limitations.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | scan finished and the report was written |
| 1 | DNS server not confirmed (nothing scanned), or the report could not be written |
| 2 | invalid input (bad target, bad output path, bad option value, nothing left to scan) |
| 130 | interrupted before the report phase |

## Third-party software

- [requests](https://requests.readthedocs.io/) (Python HTTP library, Apache 2.0)
- [nmap](https://nmap.org/), [Samba client tools](https://www.samba.org/) (`smbclient`, `nmblookup`),
  [enum4linux-ng](https://github.com/cddmp/enum4linux-ng), [Ollama](https://ollama.com/)
  are run as external programs and are not included in this repository.

## Documentation

- [USER_GUIDE.md](USER_GUIDE.md): detailed usage, report reading, troubleshooting
- [limitations.md](limitations.md): limitations and edge cases
- [contributions.md](contributions.md): who built what
