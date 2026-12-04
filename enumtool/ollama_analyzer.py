"""AI-assisted analysis through a local Ollama instance.

``OllamaAnalyzer`` is the only code that talks to Ollama. It:

1. checks that Ollama is reachable and the model is pulled (once per run);
2. builds a deterministic, structured prompt per host from extracted fields
   only (never raw command output);
3. sends it to ``/api/generate`` with a configurable timeout;
4. stores the answer, or the reason it is missing, in ``host.ai``.

It never raises: if anything goes wrong it prints a warning to stderr and the
report explains why the AI section is empty.

The pipeline handles ``--no-ai`` itself and does not create this class in
that case, so no request is ever sent when AI is disabled.
"""
from __future__ import annotations

import hashlib
import logging
import sys
from datetime import datetime, timezone

import requests

from enumtool.config import ScanConfig
from enumtool.models import AIAnalysis, HostResult, Service

log = logging.getLogger(__name__)

SEED = 4449            # fixed seed + temperature 0 => answers as repeatable as possible
CHECK_TIMEOUT = 10     # seconds for the availability check

PROMPT_TEMPLATE = """\
You are an experienced penetration tester reviewing enumeration results from an
authorized security assessment. Analyze ONLY the host data below. Do not invent
services, versions or findings that are not listed. If the data is too limited
to support a conclusion, say so.

=== HOST DATA ===
IP address: {ip}
Hostname: {hostname}
Operating system: {os}
Domain: {domain}
Open services:
{services}
Windows details:
{windows}
Unverified / probable information:
{unverified}
=== END HOST DATA ===

Answer in Markdown with exactly these four headings and keep the whole answer
under 350 words:

#### Host Role
One or two sentences on the host's likely role and why.

#### High-Risk Services
Bullet list of the riskiest services or misconfigurations, most severe first.

#### Recommended Follow-Up
Bullet list of concrete next enumeration steps or attack vectors, naming the
tool or technique for each.

#### Relevant CVEs
Bullet list of CVEs or vulnerability classes that plausibly apply. Only cite a
CVE number when the listed version supports it; otherwise name the
vulnerability class and say the version must be confirmed.
"""


def _bullets(items: list[str]) -> str:
    return "\n".join(f"- {item}" for item in items) if items else "- none"


def utc_now() -> str:
    """Timestamp format used in the report's metadata line."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


class OllamaAnalyzer:
    """Sends one structured prompt per host to a local Ollama server."""

    def __init__(self, config: ScanConfig, session: requests.Session | None = None):
        self.model = config.ai_model
        self.base_url = config.ollama_url.rstrip("/")
        self.timeout = config.ai_timeout
        self.session = session or requests.Session()   # injectable for tests
        self.unavailable_reason: str | None = None      # None = not checked yet

    # --------------------------------------------------------- availability
    def check_available(self) -> bool:
        """True if Ollama answers and the model is installed. Never raises."""
        try:
            resp = self.session.get(f"{self.base_url}/api/tags", timeout=CHECK_TIMEOUT)
            resp.raise_for_status()
            installed = {m.get("name", "") for m in resp.json().get("models", [])}
        except requests.exceptions.ConnectionError:
            return self._unavailable(f"Ollama is not reachable at {self.base_url} "
                                     f"(is 'ollama serve' running?)")
        except requests.exceptions.Timeout:
            return self._unavailable(f"Ollama at {self.base_url} did not respond within "
                                     f"{CHECK_TIMEOUT} seconds")
        except (requests.exceptions.RequestException, ValueError, AttributeError, TypeError) as exc:
            return self._unavailable(f"Ollama API error: {exc}")

        # "llama3.2" is stored by Ollama as "llama3.2:latest".
        wanted = {self.model} if ":" in self.model else {self.model, f"{self.model}:latest"}
        if not wanted & installed:
            return self._unavailable(
                f"model '{self.model}' is not installed in Ollama "
                f"(run 'ollama pull {self.model}'); installed: "
                f"{', '.join(sorted(installed)) or 'none'}")
        self.unavailable_reason = ""
        return True

    def _unavailable(self, reason: str) -> bool:
        self.unavailable_reason = reason
        print(f"warning: AI analysis disabled: {reason}. The scan continues without it.",
              file=sys.stderr)
        return False

    # --------------------------------------------------------------- prompt
    @staticmethod
    def build_prompt(host: HostResult) -> str:
        """Deterministic prompt: fixed template, fixed field order, sorted lists."""
        services = [f"{s.port}/{s.protocol} {s.name}" + (f" ({s.version})" if s.version else "")
                    for s in sorted(host.services, key=Service.sort_key)]
        windows = ([f"{k}: {v}" for k, v in sorted(host.windows.rows())]
                   if host.windows else [])
        return PROMPT_TEMPLATE.format(
            ip=host.ip,
            hostname=host.hostname or "unknown",
            os=host.os_type.value,
            domain=host.domain or "none detected",
            services=_bullets(services),
            windows=_bullets(windows),
            unverified=_bullets(sorted(host.unverified_notes)),
        )

    @staticmethod
    def prompt_hash(prompt: str) -> str:
        """Short SHA-256, logged so identical prompts can be shown to match."""
        return hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:12]

    # ------------------------------------------------------------- analysis
    def analyze(self, host: HostResult) -> AIAnalysis:
        """Analyze one host. Returns an AIAnalysis with text or skipped_reason."""
        if self.unavailable_reason is None:
            self.check_available()
        if self.unavailable_reason:
            return AIAnalysis(model=self.model,
                              skipped_reason=f"AI analysis was skipped: "
                                             f"{self.unavailable_reason}.")

        prompt = self.build_prompt(host)
        log.info("AI analysis for %s (prompt sha256 %s)", host.ip, self.prompt_hash(prompt))
        payload = {"model": self.model, "prompt": prompt, "stream": False,
                   "options": {"temperature": 0, "seed": SEED}}
        try:
            resp = self.session.post(f"{self.base_url}/api/generate", json=payload,
                                     timeout=self.timeout)
            resp.raise_for_status()
            text = resp.json().get("response", "").strip()
        except requests.exceptions.Timeout:
            return self._failed(host, f"Ollama did not answer within {self.timeout} "
                                      f"seconds (use --ai-timeout to allow more time)")
        except requests.exceptions.ConnectionError:
            return self._failed(host, "the connection to Ollama was lost")
        except (requests.exceptions.RequestException, ValueError, AttributeError, TypeError) as exc:
            return self._failed(host, f"Ollama API error: {exc}")
        if not text:
            return self._failed(host, "Ollama returned an empty response")
        return AIAnalysis(model=self.model, analyzed_utc=utc_now(), text=text)

    def _failed(self, host: HostResult, reason: str) -> AIAnalysis:
        print(f"warning: AI analysis failed for {host.ip}: {reason}", file=sys.stderr)
        return AIAnalysis(model=self.model,
                          skipped_reason=f"AI analysis failed: {reason}.")

    def analyze_all(self, hosts: list[HostResult]) -> None:
        """Entry point used by the pipeline: fills host.ai for every host."""
        if self.unavailable_reason is None:
            self.check_available()             # once, before any host
        for number, host in enumerate(hosts, start=1):
            if not self.unavailable_reason:
                print(f"    [{number}/{len(hosts)}] asking {self.model} about {host.ip}...")
            host.ai = self.analyze(host)
