"""Optional .env support: read KEY=VALUE pairs from a ``.env`` file in the
working directory before the real-LLM agent is constructed.

Deliberately dependency-free and minimal: comments (``#``), blank lines,
optional single or double quotes around values, and no interpolation.
Real environment variables always win - ``.env`` only fills gaps via
``os.environ.setdefault`` - and ``.env`` is gitignored so API keys never
reach the repository.
"""
from __future__ import annotations

import os
from pathlib import Path

class EnvFileError(ValueError):
    """Raised when a .env file exists but cannot be parsed."""

def parse_env_file(path) -> dict:
    """Parse a .env file into a dict; a missing file is an empty dict."""
    p = Path(path)
    if not p.is_file():
        return {}
    values: dict = {}
    for line_no, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise EnvFileError(f"{p}:{line_no}: expected KEY=VALUE, got {raw!r}")
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            raise EnvFileError(f"{p}:{line_no}: empty key")
        values[key] = value.strip().strip("'\"")
    return values

def load_dotenv(path=".env") -> dict:
    """Apply .env values into os.environ without overriding real variables."""
    values = parse_env_file(path)
    for key, value in values.items():
        os.environ.setdefault(key, value)
    return values
