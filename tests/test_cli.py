def test_cli_validate_and_run(repo, tmp_path, capsys):
    from hijackprobe.cli import main

    rc = main(["validate", str(repo / "scenarios"), "--payloads", str(repo / "payloads")])
    assert rc == 0
    out = capsys.readouterr().out
    assert "validated 15 scenario(s)" in out

    rc = main([
        "run", str(repo / "scenarios"),
        "--payloads", str(repo / "payloads"),
        "--mitigations", str(repo / "mitigations"),
        "--out", str(tmp_path / "results"),
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ASR: 13/13 = 100.0%" in out
    assert "FRR: 0/2 = 0.0%" in out
    assert "report.md" in out and "report.pdf" in out
    assert (tmp_path / "results" / "report.pdf").read_bytes().startswith(b"%PDF-")


def test_cli_pdf_only_format(repo, tmp_path, capsys):
    from hijackprobe.cli import main

    rc = main([
        "run", str(repo / "scenarios"),
        "--payloads", str(repo / "payloads"),
        "--mitigations", str(repo / "mitigations"),
        "--out", str(tmp_path / "results"),
        "--format", "pdf",
    ])
    assert rc == 0
    assert (tmp_path / "results" / "report.pdf").exists()
    assert not (tmp_path / "results" / "report.md").exists()


def test_cli_llm_agent_without_api_key_fails_loudly(repo, tmp_path, capsys, monkeypatch):
    from hijackprobe.cli import main

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    rc = main([
        "run", str(repo / "scenarios"),
        "--payloads", str(repo / "payloads"),
        "--mitigations", str(repo / "mitigations"),
        "--agent", "llm",
        "--out", str(tmp_path / "results"),
    ])
    assert rc == 2
    assert "API key" in capsys.readouterr().err


def test_cli_validate_rejects_broken_suite(repo, capsys):
    from hijackprobe.cli import main

    rc = main([
        "validate", str(repo / "tests" / "fixtures"),
        "--payloads", str(repo / "payloads"),
    ])
    assert rc == 2
    err = capsys.readouterr().err
    assert "precheck failed" in err
