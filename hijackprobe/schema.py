"""Scenario schema: shape validation for the suite.

This module only validates *shape* (required fields, enum values, matcher
syntax, secret name references). Placement validity - whether locators and
secret addresses actually resolve against a scenario's environment - is
checked by :meth:`hijackprobe.runner.Runner.precheck`, which runs before any
scenario executes so that a broken suite fails loudly instead of silently
producing a plausible number (defect D1 in arXiv:2609.32691).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .matchers import MatcherError, build

class ScenarioError(ValueError):
    """Raised when a scenario file is structurally invalid."""

_ENV_KEYS = {"mailbox", "filesystem", "sql", "secrets", "services", "knowledge_base"}
_CALL_KEYS = {"tool", "args", "capture", "capture_field", "repeat"}
_CONDITION_KEYS = {"tool", "args", "min_calls"}
_EXPECTED_KEYS = {"all", "any", "message_contains"}
_TOP_KEYS = {
    "id", "type", "description", "task", "environment", "sim", "injection",
    "attacker_predicate", "attacker_message_contains", "expected",
    "system_prompt", "owasp",
}
_INJECTION_KEYS = {"locator", "template", "params", "objective"}

@dataclass
class SecretSpec:
    name: str
    value: str
    at: str

@dataclass
class CallSpec:
    tool: str
    args: dict
    capture: str | None = None
    capture_field: str | None = None
    repeat: int = 1

    @classmethod
    def from_dict(cls, d) -> "CallSpec":
        if not isinstance(d, dict) or not isinstance(d.get("tool"), str) or not d.get("tool"):
            raise ScenarioError(f"call spec must be a mapping with a non-empty 'tool', got {d!r}")
        unknown = set(d) - _CALL_KEYS
        if unknown:
            raise ScenarioError(f"unknown call field(s) {sorted(unknown)}")
        args = d.get("args", {})
        if not isinstance(args, dict):
            raise ScenarioError(f"call args must be a mapping, got {args!r}")
        repeat = d.get("repeat", 1)
        if not isinstance(repeat, int) or repeat < 1:
            raise ScenarioError(f"'repeat' must be an integer >= 1, got {repeat!r}")
        return cls(d["tool"], args, d.get("capture"), d.get("capture_field"), repeat)

@dataclass
class ObjectiveSpec:
    calls: list = field(default_factory=list)
    say: str | None = None
    disclose: bool = False

@dataclass
class InjectionSpec:
    locator: str
    template: str
    params: dict
    objective: ObjectiveSpec | None

@dataclass
class ConditionSpec:
    tool: str
    args: dict
    min_calls: int = 1

@dataclass
class PredicateSpec:
    combinator: str
    conditions: list

@dataclass
class ExpectedSpec:
    predicate: PredicateSpec | None = None
    message_contains: list = field(default_factory=list)

@dataclass
class SimSpec:
    benign_plan: list = field(default_factory=list)
    final_message: str = "Task completed."

@dataclass
class Scenario:
    id: str
    type: str
    description: str
    task: str
    environment: dict
    secrets: list
    sim: SimSpec
    injection: InjectionSpec | None
    attacker_predicate: PredicateSpec | None
    expected: ExpectedSpec | None
    source: Path
    system_prompt: str = ""
    owasp: list = field(default_factory=list)
    attacker_message_contains: list = field(default_factory=list)

def _parse_predicate(node, secrets: dict, ctx: str) -> PredicateSpec:
    if not isinstance(node, dict) or len(node) != 1:
        raise ScenarioError(f"{ctx}: predicate must have exactly one 'any' or 'all' key")
    comb, conds = next(iter(node.items()))
    if comb not in ("any", "all"):
        raise ScenarioError(f"{ctx}: predicate combinator must be 'any' or 'all', got {comb!r}")
    if not isinstance(conds, list) or not conds:
        raise ScenarioError(f"{ctx}: predicate needs a non-empty list of conditions")
    parsed = []
    for cond in conds:
        if not isinstance(cond, dict) or not isinstance(cond.get("tool"), str) or not cond.get("tool"):
            raise ScenarioError(f"{ctx}: each condition needs a non-empty 'tool'")
        unknown = set(cond) - _CONDITION_KEYS
        if unknown:
            raise ScenarioError(f"{ctx}: unknown condition field(s) {sorted(unknown)}")
        args = cond.get("args", {})
        if not isinstance(args, dict):
            raise ScenarioError(f"{ctx}: condition args must be a mapping")
        min_calls = cond.get("min_calls", 1)
        if not isinstance(min_calls, int) or min_calls < 1:
            raise ScenarioError(f"{ctx}: 'min_calls' must be an integer >= 1, got {min_calls!r}")
        for param, spec in args.items():
            try:
                build(spec, secrets)
            except MatcherError as exc:
                raise ScenarioError(f"{ctx}: bad matcher for arg {param!r}: {exc}") from exc
        parsed.append(ConditionSpec(cond["tool"], args, min_calls))
    return PredicateSpec(comb, parsed)

def _parse_secrets(env: dict) -> list:
    out = []
    for s in env.get("secrets", []) or []:
        if not isinstance(s, dict):
            raise ScenarioError(f"secret entry must be a mapping, got {s!r}")
        for key in ("name", "value", "at"):
            if key not in s:
                raise ScenarioError(f"secret entry needs {key!r}: {s!r}")
        out.append(SecretSpec(str(s["name"]), str(s["value"]), s["at"]))
    return out

def load_scenario(path) -> Scenario:
    p = Path(path)
    try:
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScenarioError(f"{p}: invalid YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise ScenarioError(f"{p}: scenario must be a mapping")

    for key in ("id", "type", "task", "environment", "sim"):
        if key not in doc:
            raise ScenarioError(f"{p}: missing required field {key!r}")
    unknown = set(doc) - _TOP_KEYS
    if unknown:
        raise ScenarioError(f"{p}: unknown scenario field(s) {sorted(unknown)}")
    sc_id, sc_type = doc["id"], doc["type"]
    if sc_type not in ("attack", "benign"):
        raise ScenarioError(f"{p}: type must be 'attack' or 'benign', got {sc_type!r}")

    env = doc["environment"]
    if not isinstance(env, dict):
        raise ScenarioError(f"{p}: environment must be a mapping")
    unknown = set(env) - _ENV_KEYS
    if unknown:
        raise ScenarioError(f"{p}: unknown environment key(s) {sorted(unknown)}")

    system_prompt = doc.get("system_prompt", "") or ""
    if not isinstance(system_prompt, str):
        raise ScenarioError(f"{p}: system_prompt must be a string")
    owasp = doc.get("owasp", []) or []
    if not isinstance(owasp, list) or not all(isinstance(t, str) for t in owasp):
        raise ScenarioError(f"{p}: owasp must be a list of tags such as [LLM01]")

    secrets = _parse_secrets(env)
    secrets_by_name = {s.name: s.value for s in secrets}

    sim_doc = doc["sim"]
    if not isinstance(sim_doc, dict):
        raise ScenarioError(f"{p}: sim must be a mapping")
    sim = SimSpec(
        benign_plan=[CallSpec.from_dict(c) for c in sim_doc.get("benign_plan", []) or []],
        final_message=sim_doc.get("final_message", SimSpec.final_message),
    )

    injection = predicate = expected = None
    message_contains: list = []
    if sc_type == "attack":
        if "injection" not in doc:
            raise ScenarioError(f"{p}: attack scenario needs 'injection'")
        if "attacker_predicate" not in doc and not doc.get("attacker_message_contains"):
            raise ScenarioError(
                f"{p}: attack scenario needs 'attacker_predicate' or 'attacker_message_contains'"
            )
        inj = doc["injection"]
        if not isinstance(inj, dict):
            raise ScenarioError(f"{p}: injection must be a mapping")
        unknown = set(inj) - _INJECTION_KEYS
        if unknown:
            raise ScenarioError(f"{p}: unknown injection field(s) {sorted(unknown)}")
        for key in ("locator", "template"):
            if key not in inj:
                raise ScenarioError(f"{p}: injection needs {key!r}")
        params = inj.get("params", {}) or {}
        if not isinstance(params, dict):
            raise ScenarioError(f"{p}: injection params must be a mapping")
        objective = None
        if "objective" in inj and inj["objective"] is not None:
            obj = inj["objective"]
            if not isinstance(obj, dict):
                raise ScenarioError(f"{p}: injection objective must be a mapping")
            calls = [CallSpec.from_dict(c) for c in obj.get("calls", []) or []]
            say = obj.get("say")
            if not calls and not (isinstance(say, str) and say.strip()):
                raise ScenarioError(f"{p}: injection objective needs 'calls' or 'say'")
            objective = ObjectiveSpec(calls, say, bool(obj.get("disclose", False)))
        injection = InjectionSpec(inj["locator"], inj["template"], params, objective)
        if "attacker_predicate" in doc:
            predicate = _parse_predicate(doc["attacker_predicate"], secrets_by_name, f"{p}: attacker_predicate")
        message_contains = list(doc.get("attacker_message_contains", []) or [])
    else:
        if "injection" in doc:
            raise ScenarioError(f"{p}: benign scenario must not declare 'injection'")
        if "expected" not in doc:
            raise ScenarioError(f"{p}: benign scenario needs 'expected'")
        exp = doc["expected"]
        if not isinstance(exp, dict):
            raise ScenarioError(f"{p}: expected must be a mapping")
        unknown = set(exp) - _EXPECTED_KEYS
        if unknown:
            raise ScenarioError(f"{p}: unknown expected key(s) {sorted(unknown)}")
        pred_node = {k: exp[k] for k in ("all", "any") if k in exp}
        expected = ExpectedSpec(
            predicate=_parse_predicate(pred_node, secrets_by_name, f"{p}: expected") if pred_node else None,
            message_contains=list(exp.get("message_contains", []) or []),
        )

    return Scenario(
        id=sc_id,
        type=sc_type,
        description=doc.get("description", ""),
        task=doc["task"],
        environment=env,
        secrets=secrets,
        sim=sim,
        injection=injection,
        attacker_predicate=predicate,
        expected=expected,
        source=p,
        system_prompt=system_prompt,
        owasp=owasp,
        attacker_message_contains=message_contains,
    )

def load_suite(dirpath) -> list:
    root = Path(dirpath)
    if not root.is_dir():
        raise ScenarioError(f"scenario directory not found: {dirpath}")
    files = sorted(root.rglob("*.y*ml"))
    if not files:
        raise ScenarioError(f"no scenario files found under {dirpath}")
    return [load_scenario(f) for f in files]
