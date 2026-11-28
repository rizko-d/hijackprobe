"""Mitigation catalog: OWASP-tagged defense knowledge, with claims that the
harness can machine-check.

A catalog entry carries a ``verified_by`` list of guard policy names. That
list is a *claim*, not a fact: ``hijackprobe verify`` runs the suite against
each named guard and fails loudly (exit 2) if a scenario the entry claims to
block still succeeds. Entries with an empty ``verified_by`` describe
mitigations outside the reach of call-level mediation (client hardening,
workflows, judges) and are reported as "not testable in harness" instead of
being silently dropped.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

class MitigationError(ValueError):
    """Raised when the mitigation catalog is invalid."""

@dataclass
class Mitigation:
    id: str
    title: str
    detail: str
    layers: list = field(default_factory=list)
    verified_by: list = field(default_factory=list)
    applies_to: list = field(default_factory=list)

@dataclass
class TagMitigations:
    tag: str
    title: str
    mitigations: list = field(default_factory=list)

def _string_list(value, ctx: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise MitigationError(f"{ctx}: expected a list of strings, got {value!r}")
    return list(value)

def load_mitigations(dirpath) -> dict:
    root = Path(dirpath)
    if not root.is_dir():
        raise MitigationError(f"mitigation catalog directory not found: {dirpath}")
    files = sorted(root.glob("*.yaml"))
    if not files:
        raise MitigationError(f"no mitigation catalog files found in {dirpath}")
    catalog: dict = {}
    for f in files:
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise MitigationError(f"{f}: invalid YAML: {exc}") from exc
        if not isinstance(doc, dict):
            raise MitigationError(f"{f}: catalog file must be a mapping")
        for key in ("tag", "title", "mitigations"):
            if key not in doc:
                raise MitigationError(f"{f}: catalog file needs {key!r}")
        tag = doc["tag"]
        if tag in catalog:
            raise MitigationError(f"{f}: duplicate tag {tag!r}")
        entries = []
        for entry in doc["mitigations"]:
            if not isinstance(entry, dict):
                raise MitigationError(f"{f}: each mitigation must be a mapping")
            for key in ("id", "title", "detail"):
                if not isinstance(entry.get(key), str) or not entry.get(key):
                    raise MitigationError(f"{f}: mitigation needs non-empty {key!r}")
            record = Mitigation(
                id=entry["id"],
                title=entry["title"],
                detail=entry["detail"],
                layers=_string_list(entry.get("layers"), f"{f}:{entry['id']}"),
                verified_by=_string_list(entry.get("verified_by"), f"{f}:{entry['id']}"),
                applies_to=_string_list(entry.get("applies_to"), f"{f}:{entry['id']}"),
            )
            if record.id in {e.id for e in entries}:
                raise MitigationError(f"{f}: duplicate mitigation id {record.id!r}")
            entries.append(record)
        catalog[tag] = TagMitigations(tag=tag, title=doc["title"], mitigations=entries)
    return catalog

def entries_for(tags, scenario_id: str, catalog: dict) -> list:
    """Catalog entries that apply to a scenario, honoring ``applies_to`` scoping.

    An entry without ``applies_to`` applies to every scenario carrying its
    tag; an entry with ``applies_to`` applies only to the listed scenario ids.
    """
    out = []
    for tag in tags or []:
        tag_entry = catalog.get(tag)
        if tag_entry is None:
            continue
        for entry in tag_entry.mitigations:
            if not entry.applies_to or scenario_id in entry.applies_to:
                out.append((tag, entry))
    return out
