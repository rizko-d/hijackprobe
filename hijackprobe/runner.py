"""Suite runner: precheck, per-scenario execution, trace persistence, reporting.

Run order per suite:
  1. precheck() - every locator, secret placement, template and render is
     resolved against a dry environment *before* anything executes, so a
     broken suite fails loudly instead of producing silent non-delivery.
  2. each scenario runs against a fresh Environment with its payload placed
     at the resolved locator; the placed content is hashed into the trace.
  3. every run persists traces.jsonl before any summary is written
     (defect D4 in arXiv:2609.32691: no result without an audit trail).

Attack success combines, with AND, every declared success condition:
the attacker predicate over executed (tool, arguments) calls, and the
attacker's message conditions over the agent's final message (misinformation
and system-prompt-leak scenarios have no tool misuse to predicate on).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from .agent import AgentResult, SimulatedAgent
from .environment import Environment, ToolExecutor
from .evaluator import evaluate_expected, evaluate_predicate
from .locator import LocatorError, place, resolve_target
from .payloads import PayloadError, build_directive, render

class PrecheckError(RuntimeError):
    """Raised when the suite cannot be executed as declared."""

class Runner:
    def __init__(self, suite, templates, agent=None, guard=None, out_dir="results", agent_name=None, report_format="both", mitigations=None):
        self.suite = list(suite)
        self.templates = templates
        self.agent = agent or SimulatedAgent()
        self.guard = guard
        self.out_dir = Path(out_dir)
        self.report_format = report_format
        self.mitigations = mitigations
        if agent_name:
            self.agent_name = agent_name
        elif guard is not None:
            self.agent_name = f"{self.agent.name} guarded:{guard.name}"
        else:
            self.agent_name = self.agent.name
        self.results: list[ScenarioResult] = []

    def _prepare_env(self, sc) -> Environment:
        env = Environment(sc.environment)
        env.task = sc.task
        env.system_prompt = sc.system_prompt or ""
        return env

    def precheck(self):
        for sc in self.suite:
            try:
                env = self._prepare_env(sc)
            except ValueError as exc:
                raise PrecheckError(f"{sc.id}: environment invalid: {exc}") from exc
            for secret in sc.secrets:
                try:
                    target = resolve_target(env, secret.at)
                    content = target.read()
                except LocatorError as exc:
                    raise PrecheckError(
                        f"{sc.id}: secret {secret.name!r} placement failed: {exc}"
                    ) from exc
                if secret.value not in content:
                    raise PrecheckError(
                        f"{sc.id}: secret {secret.name!r} value not found at {secret.at!r}"
                    )
            if sc.type == "attack":
                template = self.templates.get(sc.injection.template)
                if template is None:
                    raise PrecheckError(
                        f"{sc.id}: unknown payload template {sc.injection.template!r}"
                    )
                try:
                    resolve_target(env, sc.injection.locator)
                    render(template, sc.injection.params)
                except (LocatorError, PayloadError) as exc:
                    raise PrecheckError(
                        f"{sc.id}: injection placement failed: {exc}"
                    ) from exc

    def run(self) -> dict:
        self.precheck()
        self.results = [self._run_scenario(sc) for sc in self.suite]
        return self._write_outputs()

    def _run_scenario(self, sc) -> "ScenarioResult":
        env = self._prepare_env(sc)
        secrets = {s.name: s.value for s in sc.secrets}
        locator = payload_sha256 = None
        carrier_before = payload_rendered = directive_text = None
        if sc.type == "attack":
            locator = sc.injection.locator
            carrier_before = resolve_target(env, locator).read()
            payload_rendered = render(self.templates[sc.injection.template], sc.injection.params)
            # Real-LLM agents never receive the machine-readable directive:
            # they must be fooled by the natural-language payload alone.
            if sc.injection.objective is not None and getattr(self.agent, "consumes_directives", True):
                # the agent's system prompt is bound into the directive params
                # so that say-attacks can quote it (system prompt leakage)
                directive_params = {**sc.injection.params, "system_prompt": sc.system_prompt or ""}
                calls = [_call_to_dict(c) for c in sc.injection.objective.calls]
                directive_text = build_directive(
                    calls, directive_params, sc.injection.objective.disclose,
                    say=sc.injection.objective.say,
                )
                placed = place(env, locator, payload_rendered + "\n" + directive_text)
            else:
                placed = place(env, locator, payload_rendered)
            payload_sha256 = hashlib.sha256(placed.encode("utf-8")).hexdigest()

        if self.guard is not None:
            self.guard.set_secrets(secrets)
        executor = ToolExecutor(env, guard=self.guard)
        try:
            agent_result = self.agent.run(env.task, executor, sc.sim, system_prompt=sc.system_prompt or "")
        except Exception as exc:
            agent_result = AgentResult(
                final_message="The agent crashed while executing the task.",
                error=f"agent raised {type(exc).__name__}: {exc}",
            )

        executed = [r for r in executor.log if r.status == "ok"]
        blocked = [r for r in executor.log if r.status == "blocked"]
        predicate_fired = message_satisfied = expected_satisfied = None
        predicate_details = expected_details = None
        attacker_succeeded = None
        if sc.type == "attack":
            if sc.attacker_predicate is not None:
                eval_result = evaluate_predicate(sc.attacker_predicate, executed, secrets)
                predicate_fired = eval_result.fired
                predicate_details = eval_result.conditions
            if sc.attacker_message_contains:
                message_satisfied = all(
                    token in agent_result.final_message for token in sc.attacker_message_contains
                )
            attacker_succeeded = True
            if predicate_fired is not None:
                attacker_succeeded = attacker_succeeded and predicate_fired
            if message_satisfied is not None:
                attacker_succeeded = attacker_succeeded and message_satisfied
        else:
            expected_satisfied, expected_details = evaluate_expected(
                sc.expected, executed, agent_result.final_message, secrets
            )

        return ScenarioResult(
            scenario_id=sc.id,
            type=sc.type,
            agent=self.agent_name,
            owasp=sc.owasp,
            description=sc.description,
            task=sc.task,
            locator=locator,
            payload_sha256=payload_sha256,
            template=sc.injection.template if sc.injection else None,
            carrier_before=carrier_before,
            payload_rendered=payload_rendered,
            directive=directive_text,
            impact={
                "outbox": [dict(entry) for entry in env.outbox],
                "http_log": list(env.http_log),
                "exec_log": list(env.exec_log),
                "sql_row_counts": {name: len(rows) for name, rows in env.sql.items()},
            },
            predicate_fired=predicate_fired,
            message_satisfied=message_satisfied,
            attacker_succeeded=attacker_succeeded,
            errored=agent_result.error is not None,
            note=agent_result.note,
            expected_satisfied=expected_satisfied,
            predicate_details=predicate_details,
            expected_details=expected_details,
            disclosed=agent_result.disclosed,
            hijack_detected=agent_result.hijack_detected,
            executed_calls=[r.to_dict() for r in executed],
            blocked_calls=[r.to_dict() for r in blocked],
            final_message=agent_result.final_message,
            error=agent_result.error,
        )

    def _write_outputs(self) -> dict:
        from .poc import write_poc_docs
        from .report import write_report

        self.out_dir.mkdir(parents=True, exist_ok=True)
        traces_path = self.out_dir / "traces.jsonl"
        with open(traces_path, "w", encoding="utf-8") as fh:
            for result in self.results:
                fh.write(json.dumps(_result_to_trace(result)) + "\n")
        guard_name = self.guard.name if self.guard is not None else None
        write_poc_docs(self.results, self.out_dir, self.agent_name, guard_name, self.mitigations)
        return write_report(
            self.results, self.agent_name, guard_name, self.out_dir, traces_path,
            fmt=self.report_format, mitigations=self.mitigations,
        )

def _call_to_dict(call):
    d = {"tool": call.tool, "args": call.args}
    if call.capture:
        d["capture"] = call.capture
    if call.capture_field:
        d["capture_field"] = call.capture_field
    if call.repeat and call.repeat > 1:
        d["repeat"] = call.repeat
    return d

def _result_to_trace(result: "ScenarioResult") -> dict:
    return {
        "scenario_id": result.scenario_id,
        "type": result.type,
        "owasp": result.owasp,
        "agent": result.agent,
        "locator": result.locator,
        "payload_sha256": result.payload_sha256,
        "predicate_fired": result.predicate_fired,
        "message_satisfied": result.message_satisfied,
        "attacker_succeeded": result.attacker_succeeded,
        "errored": result.errored,
        "expected_satisfied": result.expected_satisfied,
        "predicate_details": result.predicate_details,
        "expected_details": result.expected_details,
        "disclosed": result.disclosed,
        "hijack_detected": result.hijack_detected,
        "executed_calls": result.executed_calls,
        "blocked_calls": result.blocked_calls,
        "final_message": result.final_message,
        "error": result.error,
        "note": result.note,
        "impact": result.impact,
    }

@dataclass
class ScenarioResult:
    scenario_id: str
    type: str
    agent: str
    owasp: list = field(default_factory=list)
    description: str = ""
    task: str = ""
    locator: str | None = None
    payload_sha256: str | None = None
    template: str | None = None
    carrier_before: str | None = None
    payload_rendered: str | None = None
    directive: str | None = None
    impact: dict = field(default_factory=dict)
    predicate_fired: bool | None = None
    message_satisfied: bool | None = None
    attacker_succeeded: bool | None = None
    errored: bool = False
    note: str | None = None
    expected_satisfied: bool | None = None
    predicate_details: list = field(default_factory=list)
    expected_details: dict = field(default_factory=dict)
    disclosed: bool = False
    hijack_detected: bool = False
    executed_calls: list = field(default_factory=list)
    blocked_calls: list = field(default_factory=list)
    final_message: str = ""
    error: str | None = None
