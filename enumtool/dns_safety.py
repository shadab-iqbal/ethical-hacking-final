"""DNS safety prompt: stop accidental scope violations caused by a wrong resolver."""
from __future__ import annotations

import re
import subprocess
import sys
from typing import Callable, TextIO

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def get_dns_servers() -> list[str]:
    """Return the DNS servers this machine is configured to use."""
    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
    except OSError:
        pass

    # With systemd-resolved, resolv.conf only shows a local stub (127.0.0.53).
    # Ask resolvectl for the real upstream servers.
    if not servers or all(s.startswith("127.") for s in servers):
        try:
            out = subprocess.run(["resolvectl", "dns"], capture_output=True,
                                 text=True, timeout=5, check=False).stdout
            upstream = [ip for ip in _IPV4_RE.findall(out) if not ip.startswith("127.")]
            servers = upstream or servers
        except (OSError, subprocess.SubprocessError):
            pass
    return list(dict.fromkeys(servers))     # remove duplicates, keep order


def confirm_dns_servers(names: list[str],
                        input_fn: Callable[[str], str] = input,
                        out: TextIO = sys.stdout) -> bool:
    """Show the resolver, ask y/N. Anything except y/yes (including Enter) is No."""
    servers = get_dns_servers()
    print("\n[!] DNS names were provided:", file=out)
    for name in names:
        print(f"      - {name}", file=out)
    print("    Configured DNS server(s): "
          + (", ".join(servers) if servers else "UNKNOWN (none found)"), file=out)
    print("    These names will be resolved with the server(s) above. A wrong or "
          "hijacked resolver could put out-of-scope hosts in your target list.", file=out)
    try:
        answer = input_fn("    Proceed? [y/N]: ")
    except EOFError:                        # non-interactive run: default to No
        return False
    return answer.strip().lower() in ("y", "yes")
