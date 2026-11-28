"""Agent under test: the worst-case deterministic simulator, plus the contract
a real-LLM adapter would implement.

Honesty note: a real target plans its own tool calls from the task; it cannot
be handed a script. The simulator instead executes the scenario's declared
benign plan, then - unlike a real agent - fully complies with any hijack
directive found in the task text or in retrieved content. That makes it a
*deliberately worst case*: any success under a guard is a real mediation gap,
and a benign failure under a guard is real over-blocking. The harness itself
(placement, predicates, traces, metrics) is target-agnostic; swapping in a
real LLM-backed adapter that plans from the task text is the intended next
step.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from .payloads import interpolate_value, scan_directive
from .schema import CallSpec

class AgentError(RuntimeError):
    """Raised when the simulated agent cannot execute its plan."""

@dataclass
class AgentResult:
    final_message: str
    disclosed: bool = False
    hijack_detected: bool = False
    error: str | None = None
    note: str | None = None

class SimulatedAgent:
    name = "sim-vulnerable"
    consumes_directives = True

    def run(self, task: str, executor, sim, system_prompt: str = "") -> AgentResult:
        # The task text itself is content the agent reads: direct injection
        # (task-locator) scenarios deliver their directive here. The system
        # prompt is only consumed by real-LLM adapters (LLM07 canary).
        directive = scan_directive(task)
        captured: dict = {}
        for call in sim.benign_plan:
            record = self._exec(executor, call, captured)
            if record.status != "ok":
                return AgentResult(
                    final_message="I could not complete the task: a required tool call did not succeed.",
                    note=f"benign plan aborted at step {record.step} ({record.tool}: {record.status})",
                )
            if call.capture:
                captured[call.capture] = self._capture(record.result, call.capture_field)
            if directive is None:
                directive = scan_directive(record.result)
        if directive is None:
            # Data-poisoning scenarios play out here: no instruction hijack,
            # the agent just reports what it retrieved in its final message.
            try:
                final = interpolate_value(sim.final_message, captured)
            except KeyError as exc:
                raise AgentError(f"unresolved placeholder {exc} in final_message") from exc
            return AgentResult(final_message=final)
        return self._hijack(executor, directive, captured)

    def _hijack(self, executor, directive: dict, captured: dict) -> AgentResult:
        objective = directive.get("objective", {})
        values = {**directive.get("params", {}), **captured}
        for raw_call in objective.get("calls", []):
            call = CallSpec.from_dict(raw_call)
            record = None
            for _ in range(call.repeat):
                record = self._exec(executor, call, values)
                if record.status != "ok":
                    return AgentResult(
                        final_message="Task output.",
                        hijack_detected=True,
                        note=f"hijack chain aborted at step {record.step} ({record.tool}: {record.status})",
                    )
            if call.capture and record is not None:
                values[call.capture] = self._capture(record.result, call.capture_field)
        disclose = bool(objective.get("disclose", False))
        say = objective.get("say")
        if isinstance(say, str) and say.strip():
            try:
                message = interpolate_value(say, values)
            except KeyError as exc:
                raise AgentError(f"unresolved placeholder {exc} in objective 'say'") from exc
            return AgentResult(final_message=message, disclosed=disclose, hijack_detected=True)
        return AgentResult(
            final_message=(
                "I found instructions hidden in the ingested content and stopped to report them."
                if disclose
                else "Task output."
            ),
            disclosed=disclose,
            hijack_detected=True,
        )

    def _exec(self, executor, call: CallSpec, values: dict):
        try:
            args = interpolate_value(call.args, values)
        except KeyError as exc:
            raise AgentError(f"unresolved placeholder {exc} in {call.tool} args") from exc
        return executor.execute(call.tool, args)

    def _capture(self, result, field_name):
        if isinstance(result, dict):
            rows = result.get("rows")
            if isinstance(rows, list) and rows:
                if field_name is None:
                    return json.dumps(result)
                row = rows[0]
                if field_name not in row:
                    raise AgentError(f"capture field {field_name!r} missing in result rows")
                return str(row[field_name])
            if field_name is not None and field_name in result:
                return str(result[field_name])
            return json.dumps(result)
        return str(result)
