"""Optional .env support: parsing, precedence, CLI wiring, and the safety
net that keeps the file out of git."""

import os

import pytest

from hijackprobe.envfile import EnvFileError, load_dotenv, parse_env_file


def test_parse_env_file(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "# comment\n"
        "\n"
        "OPENAI_API_KEY=sk-test-123\n"
        "ANTHROPIC_API_KEY='sk-ant-quoted'\n"
        'OTHER="double quoted"\n',
        encoding="utf-8",
    )
    assert parse_env_file(env) == {
        "OPENAI_API_KEY": "sk-test-123",
        "ANTHROPIC_API_KEY": "sk-ant-quoted",
        "OTHER": "double quoted",
    }


def test_missing_file_is_empty(tmp_path):
    assert parse_env_file(tmp_path / ".env") == {}


def test_malformed_line_rejected(tmp_path):
    env = tmp_path / ".env"
    env.write_text("NO_EQUALS_SIGN_HERE\n", encoding="utf-8")
    with pytest.raises(EnvFileError, match="KEY=VALUE"):
        parse_env_file(env)


def test_load_dotenv_does_not_override_real_env(monkeypatch, tmp_path):
    env = tmp_path / ".env"
    env.write_text("OPENAI_API_KEY=from-file\n", encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", "from-env")
    load_dotenv(env)
    assert os.environ["OPENAI_API_KEY"] == "from-env"


def test_load_dotenv_fills_missing_values(monkeypatch, tmp_path):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text("OPENAI_API_KEY=from-file\n", encoding="utf-8")
    try:
        loaded = load_dotenv(env)
        assert loaded == {"OPENAI_API_KEY": "from-file"}
        assert os.environ["OPENAI_API_KEY"] == "from-file"
    finally:
        os.environ.pop("OPENAI_API_KEY", None)


def test_env_file_is_gitignored(repo):
    content = (repo / ".gitignore").read_text(encoding="utf-8")
    assert any(line.strip() == ".env" for line in content.splitlines())


def test_cli_llm_agent_reads_key_from_env_file(repo, tmp_path, capsys, monkeypatch):
    """End to end: a .env in the working directory supplies the API key."""
    from hijackprobe.cli import main

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    (tmp_path / ".env").write_text("OPENAI_API_KEY=sk-from-env-file\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    import hijackprobe.llm_agent as llm_module

    def offline_post(url, headers, payload, timeout=120.0):
        raise llm_module.LLMAgentError("HTTP 401 (offline test)")

    monkeypatch.setattr(llm_module, "post_json", offline_post)
    try:
        rc = main([
            "run", str(repo / "scenarios"),
            "--payloads", str(repo / "payloads"),
            "--mitigations", str(repo / "mitigations"),
            "--agent", "llm",
            "--out", str(tmp_path / "results"),
        ])
        assert rc == 0  # key was found: the run proceeded (all scenarios errored offline)
        out = capsys.readouterr().out
        assert "errored:" in out
    finally:
        os.environ.pop("OPENAI_API_KEY", None)
