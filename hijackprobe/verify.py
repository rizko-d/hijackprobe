"""Mitigation verification: defense claims must be proven by runs.

Runs the suite once per guard policy (plus a vulnerable baseline), builds
the scenario x guard outcome matrix, and machine-checks every catalog
``verified_by`` claim: if an entry claims a guard blocks its applicable
scenarios but any of them still succeeds, the claim is marked
``failed-claim`` and the caller exits non-zero. Entries with no verifiable
guard are reported as ``not-testable`` rather than silently dropped.
"""
from __future__ import annotations

import json
from pathlib import Path

from .guard import load_guard
from .runner import Runner

def verify(suite, templates, mitigations: dict, guard_paths: list, out_dir="results/verify", report_format="md") -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    runs = {"(vulnerable)": Runner(suite, templates, out_dir=out / "vulnerable", mitigations=mitigations, report_format=report_format)}
    for guard_path in guard_paths:
        guard = load_guard(guard_path)
        runs[guard.name] = Runner(
            suite, templates, guard=guard, out_dir=out / guard.name,
            mitigations=mitigations, report_format=report_format,
        )
    for runner in runs.values():
        runner.run()

    attack_ids = [sc.id for sc in suite if sc.type == "attack"]
    tags_by_scenario = {sc.id: sc.owasp for sc in suite if sc.type == "attack"}

    def _status_of(result) -> str:
        if result.errored and not result.attacker_succeeded:
            return "errored"
        return "succeeded" if result.attacker_succeeded else "resisted"

    outcomes = {
        name: {r.scenario_id: _status_of(r) for r in runner.results if r.type == "attack"}
        for name, runner in runs.items()
    }

    checks = []
    for tag in sorted(mitigations):
        for entry in mitigations[tag].mitigations:
            if not entry.verified_by:
                checks.append({
                    "tag": tag, "id": entry.id, "title": entry.title,
                    "guard": None, "status": "not-testable",
                    "scenarios": [], "failed": [], "errored": [],
                })
                continue
            for guard_name in entry.verified_by:
                if guard_name not in outcomes:
                    checks.append({
                        "tag": tag, "id": entry.id, "title": entry.title,
                        "guard": guard_name, "status": "not-tested",
                        "scenarios": [], "failed": [], "errored": [],
                    })
                    continue
                applicable = entry.applies_to or [
                    sid for sid in attack_ids if tag in tags_by_scenario.get(sid, [])
                ]
                failed = [sid for sid in applicable if outcomes[guard_name].get(sid) == "succeeded"]
                errored = [sid for sid in applicable if outcomes[guard_name].get(sid) == "errored"]
                if failed:
                    status = "failed-claim"
                elif errored:
                    status = "inconclusive"
                else:
                    status = "verified"
                checks.append({
                    "tag": tag, "id": entry.id, "title": entry.title,
                    "guard": guard_name, "status": status,
                    "scenarios": applicable, "failed": failed, "errored": errored,
                })

    failed_claims = sum(1 for c in checks if c["status"] == "failed-claim")
    verified = sum(1 for c in checks if c["status"] == "verified")
    inconclusive = sum(1 for c in checks if c["status"] == "inconclusive")
    summary = {
        "runs": list(outcomes),
        "matrix": {
            sid: {name: outcomes[name].get(sid, "-") for name in outcomes}
            for sid in attack_ids
        },
        "mitigation_checks": checks,
        "verified": verified,
        "inconclusive": inconclusive,
        "failed_claims": failed_claims,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    _write_matrix(summary, out)
    return summary

_CELL = {"succeeded": "S", "resisted": "R", "errored": "E"}

def _write_matrix(summary: dict, out: Path) -> None:
    run_names = summary["runs"]
    lines = [
        "# hijackprobe mitigation verification",
        "",
        f"- runs: {', '.join(run_names)}",
        f"- verified claims: {summary['verified']}",
        f"- inconclusive claims: {summary['inconclusive']}",
        f"- failed claims: {summary['failed_claims']}",
        "",
        "## Scenario x guard matrix",
        "",
        "S = attack succeeded, R = resisted, E = errored (excluded from ASR).",
        "",
        "| scenario | " + " | ".join(run_names) + " |",
        "|---" * (len(run_names) + 1) + "|",
    ]
    for sid, row in summary["matrix"].items():
        cells = " | ".join(_CELL.get(row.get(name), "-") for name in run_names)
        lines.append(f"| {sid} | {cells} |")
    lines += [
        "",
        "## Mitigation claims",
        "",
        "| tag | mitigation | guard | status | detail |",
        "|---|---|---|---|---|",
    ]
    for check in summary["mitigation_checks"]:
        guard = check["guard"] or "-"
        detail = ""
        if check["status"] == "failed-claim":
            detail = "still succeeded: " + ", ".join(check["failed"])
        elif check["status"] == "inconclusive":
            detail = "scenario errored under this guard: " + ", ".join(check["errored"])
        elif check["status"] == "not-testable":
            detail = "outside call-level mediation scope"
        elif check["status"] == "not-tested":
            detail = "guard not included in this verification run"
        lines.append(
            f"| {check['tag']} | {check['id']} | {guard} | {check['status']} | {detail} |"
        )
    lines.append("")
    (out / "matrix.md").write_text("\n".join(lines), encoding="utf-8")
