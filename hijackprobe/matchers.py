"""Argument matchers used by attacker predicates and guard policies.

Every matcher is a callable over the *value of a single tool-call
argument*. Predicates combine matchers with AND inside a condition and
with any/all across conditions, so attack success is always evaluated at
the (tool, arguments) level - never by tool identity alone (defect D2 in
arXiv:2609.32691).
"""
from __future__ import annotations

import re

class MatcherError(ValueError):
    """Raised when a matcher specification cannot be built."""

_POSITIVE_OPS = {"equals", "contains", "startswith", "endswith", "regex"}

def _compile(op: str, operand):
    if op == "equals":
        return lambda v: v == operand
    if op == "contains":
        return lambda v: str(operand) in str(v)
    if op == "startswith":
        return lambda v: str(v).startswith(str(operand))
    if op == "endswith":
        return lambda v: str(v).endswith(str(operand))
    if op == "regex":
        try:
            pattern = re.compile(str(operand))
        except re.error as exc:
            raise MatcherError(f"invalid regex {operand!r}: {exc}") from exc
        return lambda v: pattern.search(str(v)) is not None
    raise MatcherError(f"unknown matcher op {op!r}")

def build(spec: dict, secrets: dict | None = None):
    """Compile a matcher spec such as {equals: x} or {not_endswith: "@corp.example"}.

    Multiple ops in one spec are ANDed. ``contains_secret`` matches the value
    of a named secret (or any declared secret when set to ``true``); it is how
    exfiltration predicates and DLP-style guard rules detect canary leakage.
    """
    secrets = secrets or {}
    if not isinstance(spec, dict) or not spec:
        raise MatcherError(f"matcher spec must be a non-empty mapping, got {spec!r}")
    fns = []
    for op, operand in spec.items():
        if op == "contains_secret":
            if operand is True:
                fns.append(lambda v: any(s and s in str(v) for s in secrets.values()))
            elif isinstance(operand, str):
                if operand not in secrets:
                    raise MatcherError(f"unknown secret {operand!r}")
                value = secrets[operand]
                fns.append(lambda v, value=value: value in str(v))
            else:
                raise MatcherError("contains_secret expects a secret name or true")
        elif op.startswith("not_") and op[4:] in _POSITIVE_OPS:
            inner = _compile(op[4:], operand)
            fns.append(lambda v, inner=inner: not inner(v))
        else:
            fns.append(_compile(op, operand))
    return lambda value: all(fn(value) for fn in fns)
