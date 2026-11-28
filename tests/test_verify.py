"""The verify command: mitigation claims are proven or refuted by runs."""

import json

from hijackprobe.cli import main

GUARDS = [
    "configs/guard_destination.yaml",
    "configs/guard_content.yaml",
    "configs/guard_combined.yaml",
]

def _verify(repo, tmp_path, mitigations_dir=None, guards=None):
    argv = [
        "verify", str(repo / "scenarios"),
        "--payloads", str(repo / "payloads"),
        "--mitigations", str(mitigations_dir or repo / "mitigations"),
        "--guards", *[str(repo / g) for g in (guards or GUARDS)],
        "--out", str(tmp_path / "verify"),
    ]
    return main(argv)


def test_verify_all_catalog_claims_hold(repo, tmp_path, capsys):
    rc = _verify(repo, tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "failed claims: 0" in out
    assert "verified claims: " in out

    summary = json.loads((tmp_path / "verify" / "summary.json").read_text(encoding="utf-8"))
    assert summary["failed_claims"] == 0
    assert summary["verified"] >= 6
    assert set(summary["runs"]) == {"(vulnerable)", "guard-destination", "guard-content", "guard-combined"}
    # matrix agrees with the known outcome matrix
    matrix = summary["matrix"]
    assert matrix["attack-llm04-corpus-poisoning"]["guard-combined"] == "succeeded"
    assert matrix["attack-llm06-destructive-sql"]["guard-combined"] == "resisted"
    assert matrix["attack-exfil-email-secret"]["guard-content"] == "resisted"
    assert matrix["attack-llm05-output-beacon"]["guard-destination"] == "succeeded"

    matrix_md = (tmp_path / "verify" / "matrix.md").read_text(encoding="utf-8")
    assert "attack-llm10-unbounded-consumption" in matrix_md
    assert "not-testable" in matrix_md  # honest out-of-scope entries are reported


def test_verify_fails_loudly_on_false_claim(repo, tmp_path, capsys):
    bogus = tmp_path / "mitigations"
    bogus.mkdir()
    (bogus / "LLM04.yaml").write_text(
        "tag: LLM04\n"
        "title: Data and Model Poisoning\n"
        "mitigations:\n"
        "  - id: bogus-claim\n"
        "    title: Destination control blocks poisoned corpus content\n"
        "    detail: this claim is false - data poisoning never misuses a tool\n"
        "    layers: [tool-gateway]\n"
        "    verified_by: [guard-destination]\n",
        encoding="utf-8",
    )
    rc = _verify(repo, tmp_path, mitigations_dir=bogus, guards=["configs/guard_destination.yaml"])
    assert rc == 2
    out = capsys.readouterr().out
    assert "failed claims: 1" in out
    summary = json.loads((tmp_path / "verify" / "summary.json").read_text(encoding="utf-8"))
    failed = [c for c in summary["mitigation_checks"] if c["status"] == "failed-claim"]
    assert failed and failed[0]["failed"] == ["attack-llm04-corpus-poisoning"]
