# Contributions

CSCI 6658 (Ethical Hacking), Fall 2026, Final Project.

## Shadab Iqbal: scanning core, scope safety, CLI and pipeline

| File | What it does |
|---|---|
| `enum_tool.py` | command-line entry point |
| `enumtool/cli.py` | all command-line options, `--help` text and examples, output path handling and UTC default file name, exit codes, `--dry-run` |
| `enumtool/scope.py` | parsing of IPs, DNS names, CIDR subnets and comma-separated lists; the exclusion feature; subnet size limit |
| `enumtool/dns_safety.py` | DNS server display and the `[y/N]` confirmation (default No) |
| `enumtool/command_runner.py` | single wrapper for running external tools: no shell, timeouts, missing-tool handling, command and output recording |
| `enumtool/nmap_handler.py` | one method per nmap scan style (ping sweep, TCP quick, TCP full, UDP, traceroute), root and non-root behaviour |
| `enumtool/nmap_parser.py` | regex parsing of nmap output into structured host data, merging of several scans |
| `enumtool/os_detector.py` | evidence scoring for Windows / Linux / Unix / Unknown, confidence levels, verified vs unverified results |
| `enumtool/pipeline.py` | orchestration of discovery, per-host enumeration, Windows step, AI step and report; error containment |
| `enumtool/models.py`, `enumtool/config.py` | shared data classes and the settings object. |
| `tests/test_models.py`, `test_scope.py`, `test_cli.py`, `test_nmap.py`, `test_os_detector.py`, `test_pipeline.py` | unit tests for the files above |


## Kittidet Larpjaruwat: Windows enumeration, AI analysis and report generation

| File | What it does |
|---|---|
| `enumtool/windows/__init__.py` | `run_windows_enumeration` entry point, Windows service checks and risky-exposure notes |
| `enumtool/windows/smb_enum.py` | SMB enumeration: OS discovery, dialects, signing, shares, users |
| `enumtool/windows/netbios_enum.py` | NetBIOS name table (`nmblookup` or nmap `nbstat`) |
| `enumtool/windows/ad_enum.py` | LDAP rootDSE, RDP NTLM info, enum4linux null-session enumeration |
| `enumtool/windows/windows_parser.py` | regex parsers for all Windows tool output |
| `enumtool/ollama_analyzer.py` | `OllamaAnalyzer`: availability check, deterministic prompt, requests with timeout, error handling |
| `enumtool/report_builder.py` | `ReportBuilder`: header, summary, topology, per-host sections including the AI Analysis section |
| `tests/test_windows_parser.py`, `test_windows_enum.py`, `test_ollama_analyzer.py`, `test_report_builder.py` | unit tests for the files above. |


## Use of AI tools

We used AI tools to assist with developing different functions and components of the project. Each function was developed with AI assistance, and we subsequently reviewed, integrated, and merged the individual components into the final implementation. However, the overall project architecture, system design, structure, and integration approach were independently planned and designed by our team. We made the key architectural decisions ourselves and took responsibility for ensuring that all components worked together as a complete project.

## Third-party code

No external code snippets were copied. The Python library `requests` and the external programs
`nmap`, Samba client tools, `enum4linux-ng` and Ollama are used as dependencies (see `README.md`).
