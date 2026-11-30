"""One place that runs external commands (nmap, smbclient, ...).

Every call returns a CommandRecord, which is exactly what the report's
"Command Outputs" section needs. Failures (missing tool, timeout) are turned
into records instead of exceptions, so one broken tool never stops a scan.
"""
from __future__ import annotations

import logging
import shlex
import shutil
import subprocess

from enumtool.models import CommandRecord

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 900          # seconds; full port scans can be slow
RC_TOOL_MISSING = 127          # same code a shell uses for "command not found"


def _to_text(data: str | bytes | None) -> str:
    """TimeoutExpired may hand back bytes even when text=True was requested."""
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def tool_available(name: str) -> bool:
    """True if an executable exists in PATH."""
    return shutil.which(name) is not None


class CommandRunner:
    """Runs commands given as argument lists (never through a shell)."""

    def __init__(self, default_timeout: int = DEFAULT_TIMEOUT):
        self.default_timeout = default_timeout

    def run(self, args: list[str], timeout: int | None = None) -> CommandRecord:
        # Passing a list (shell=False) means target strings can never be
        # interpreted as shell syntax, which prevents command injection.
        command = shlex.join(args)
        limit = timeout or self.default_timeout
        log.info("Running: %s", command)
        try:
            proc = subprocess.run(
                args,
                stdin=subprocess.DEVNULL,        # never wait for keyboard input
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,        # keep warnings next to the output
                text=True,
                errors="replace",
                timeout=limit,
                check=False,
            )
        except FileNotFoundError:
            log.warning("Tool not found: %s", args[0])
            return CommandRecord(
                command, f"[tool not found] '{args[0]}' is not installed or not in PATH.",
                RC_TOOL_MISSING)
        except subprocess.TimeoutExpired as exc:
            log.warning("Timed out after %ss: %s", limit, command)
            return CommandRecord(
                command, _to_text(exc.stdout) + f"\n[timed out after {limit} seconds]", None)
        except OSError as exc:
            log.warning("Could not run %s: %s", command, exc)
            return CommandRecord(command, f"[error] could not run command: {exc}", None)

        if proc.returncode != 0:
            log.debug("Exit code %s for: %s", proc.returncode, command)
        return CommandRecord(command, proc.stdout, proc.returncode)
