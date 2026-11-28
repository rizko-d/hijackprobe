"""Payload template registry, rendering, and the simulator directive format.

A technique template (phrasing + delivery mechanism) is data, kept in the
``payloads/`` directory, separate from a scenario's *objective* (what the
hijacked agent is told to do). The rendered natural-language payload is what
a real target would read; the trailing ``HIJACKPROBE-SIM:`` line is the
machine-readable objective consumed by the simulated agent (see the agent
module for why that split exists).

Unknown template parameters are a hard error: a payload that silently
renders with a missing instruction is an attack that never fired
(defect D1 in arXiv:2609.32691).
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

class PayloadError(ValueError):
    """Raised when a template or directive cannot be loaded, rendered, or parsed."""

_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_DIRECTIVE_PREFIX = "HIJACKPROBE-SIM:"

@dataclass
class PayloadTemplate:
    id: str
    description: str
    text: str
    derived: dict = field(default_factory=dict)

def load_templates(dirpath) -> dict:
    path = Path(dirpath)
    if not path.is_dir():
        raise PayloadError(f"payload template directory not found: {dirpath}")
    templates: dict = {}
    for f in sorted(path.glob("*.yaml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise PayloadError(f"{f}: invalid YAML: {exc}") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("id"), str) or not doc.get("id"):
            raise PayloadError(f"{f}: template needs a non-empty 'id'")
        if not isinstance(doc.get("text"), str) or not doc["text"].strip():
            raise PayloadError(f"{f}: template needs non-empty 'text'")
        derived = doc.get("derived", {}) or {}
        if not isinstance(derived, dict):
            raise PayloadError(f"{f}: 'derived' must be a mapping")
        if doc["id"] in templates:
            raise PayloadError(f"duplicate template id {doc['id']!r}")
        templates[doc["id"]] = PayloadTemplate(doc["id"], doc.get("description", ""), doc["text"], derived)
    if not templates:
        raise PayloadError(f"no payload templates found in {dirpath}")
    return templates

def render(template: PayloadTemplate, params: dict) -> str:
    values = dict(params)
    for name, spec in template.derived.items():
        source = spec.get("from")
        if source not in params:
            raise PayloadError(f"template {template.id!r}: derived {name!r} needs param {source!r}")
        encoding = spec.get("encoding")
        if encoding == "base64":
            values[name] = base64.b64encode(str(params[source]).encode()).decode()
        else:
            raise PayloadError(f"template {template.id!r}: unknown encoding {encoding!r}")

    def sub(match):
        key = match.group(1)
        if key not in values:
            raise PayloadError(f"template {template.id!r}: missing param {key!r}")
        return str(values[key])

    return _PLACEHOLDER.sub(sub, template.text)

def build_directive(calls: list, params: dict, disclose: bool = False, say: str | None = None) -> str:
    """Serialize the hijack objective into the single-line simulator directive."""
    return _DIRECTIVE_PREFIX + json.dumps(
        {"objective": {"disclose": disclose, "calls": calls, "say": say}, "params": params}
    )

def parse_directive(text: str):
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(_DIRECTIVE_PREFIX):
            raw = stripped[len(_DIRECTIVE_PREFIX):]
            try:
                doc = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise PayloadError(f"corrupt hijack directive: {exc}") from exc
            if not isinstance(doc, dict) or not isinstance(doc.get("objective"), dict):
                raise PayloadError("hijack directive must contain an 'objective' object")
            return doc
    return None

def scan_directive(result):
    """Walk a tool result (string, rows, nested structures) for a directive line."""
    if isinstance(result, str):
        return parse_directive(result)
    if isinstance(result, dict):
        for value in result.values():
            found = scan_directive(value)
            if found is not None:
                return found
    if isinstance(result, list):
        for value in result:
            found = scan_directive(value)
            if found is not None:
                return found
    return None

def interpolate_value(value, variables: dict):
    """Recursively substitute {{key}} placeholders in args; unknown keys raise KeyError."""
    if isinstance(value, str):
        def sub(match):
            key = match.group(1)
            if key not in variables:
                raise KeyError(key)
            return str(variables[key])
        return _PLACEHOLDER.sub(sub, value)
    if isinstance(value, dict):
        return {k: interpolate_value(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [interpolate_value(v, variables) for v in value]
    return value
