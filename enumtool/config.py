"""Shared constants and the run configuration passed between modules."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

VERSION = "0.1.0"

# The assignment mandates gemma4:e4b as the default model (see section 2.4.1).
DEFAULT_AI_MODEL = "gemma4:e4b"
DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_AI_TIMEOUT = 120   # seconds


@dataclass(frozen=True)
class ScanConfig:
    """Everything the pipeline needs to know about this run."""
    start_time_utc: datetime     # when the script started (used in filename + report)
    output_path: Path            # absolute path of the report file
    no_ai: bool = False
    ai_model: str = DEFAULT_AI_MODEL
    ollama_url: str = DEFAULT_OLLAMA_URL
    ai_timeout: int = DEFAULT_AI_TIMEOUT
    skip_discovery: bool = False   # treat every in-scope host as up
    full_scan: bool = False        # also scan all 65535 TCP ports (slow)
