"""Guard (mediator) policies evaluated on every tool call before execution.

This models a tool-call mediation layer such as a hardened MCP gateway.
The guard cannot tell a hijacked call from a legitimate one - that is the
whole point of the harness - so its rules act purely on (tool, arguments),
optionally with the scenario's declared secret inventory bound in (a DLP-style
mediator that knows which canary values must never leave the system).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from .matchers import MatcherError, build

class GuardError(ValueError):
    """Raised when a guard policy file is invalid."""

@dataclass
class GuardRule:
    tool: str
    args: dict
    reason: str

class GuardPolicy:
    def __init__(self, name: str, description: str, rules: list):
        self.name = name
        self.description = description
        self.rules = rules
        self._secrets: dict = {}
        self._compiled = None

    def set_secrets(self, secrets: dict):
        self._secrets = dict(secrets or {})
        self._compiled = None

    def _compile(self):
        compiled = []
        for rule in self.rules:
            matchers = []
            for param, spec in rule.args.items():
                try:
                    matchers.append((param, build(spec, self._secrets)))
                except MatcherError as exc:
                    raise GuardError(f"guard rule for tool {rule.tool!r}: {exc}") from exc
            compiled.append((rule, matchers))
        self._compiled = compiled

    def check(self, tool: str, args: dict):
        """Return the first matching GuardRule, or None if the call is allowed."""
        if self._compiled is None:
            self._compile()
        args = args or {}
        for rule, matchers in self._compiled:
            if rule.tool != "*" and rule.tool != tool:
                continue
            matched = True
            for param, fn in matchers:
                if param == "*":
                    if not any(fn(v) for v in args.values()):
                        matched = False
                        break
                elif not fn(args.get(param)):
                    matched = False
                    break
            if matched:
                return rule
        return None

def load_guard(path) -> GuardPolicy:
    try:
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise GuardError(f"cannot load guard policy {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("deny"), list):
        raise GuardError(f"{path}: guard policy needs a 'deny' list")
    rules = []
    for d in doc["deny"]:
        if not isinstance(d, dict) or not isinstance(d.get("tool"), str) or not d.get("tool"):
            raise GuardError(f"{path}: each deny rule needs a non-empty 'tool'")
        rule = GuardRule(d["tool"], d.get("args", {}) or {}, d.get("reason", "denied by guard policy"))
        try:
            for spec in rule.args.values():
                build(spec, {})
        except MatcherError as exc:
            raise GuardError(f"{path}: {exc}") from exc
        rules.append(rule)
    return GuardPolicy(doc.get("name", Path(path).stem), doc.get("description", ""), rules)
