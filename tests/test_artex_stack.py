"""ARTEX stack helper: .env creation and doctor output, no Docker needed."""
import importlib.util
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "artex_stack", ROOT / "scripts" / "artex_stack.py")
stack = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(stack)

EXAMPLE = (ROOT / "third_party" / "artex" / ".env.example").read_text(encoding="utf-8")


def test_create_env_writes_random_secrets(tmp_path, monkeypatch):
    example = tmp_path / "example.env"
    example.write_text(EXAMPLE, encoding="utf-8")
    env = tmp_path / ".env"
    monkeypatch.setattr(stack, "ROOT", tmp_path)
    monkeypatch.setattr(stack, "ENV_FILE", env)
    monkeypatch.setattr(stack, "ENV_EXAMPLE", example)

    assert stack.create_env() is True
    text = env.read_text(encoding="utf-8")
    password = re.search(r"(?m)^POSTGRES_PASSWORD=(\S+)$", text).group(1)
    token = re.search(r"(?m)^ARTEX_RUNNER_TOKEN=(\S+)$", text).group(1)
    assert password != "change-me-please"
    assert len(password) >= 24
    assert len(token) >= 32
    assert stack._env_problems() == []
    assert stack.create_env() is False          # never overwrite existing secrets
    assert env.read_text(encoding="utf-8") == text


def test_setup_token_hint_can_hide_token(monkeypatch, capsys):
    monkeypatch.setenv("ARTEX_HIDE_SETUP_TOKEN", "1")
    monkeypatch.setattr(stack, "_quiet",
                        lambda *_: (_ for _ in ()).throw(AssertionError("must not read logs")))
    stack.setup_token_hint()
    out = capsys.readouterr().out
    assert "read it with" in out.lower()


def test_setup_token_hint_prints_token(monkeypatch, capsys):
    monkeypatch.delenv("ARTEX_HIDE_SETUP_TOKEN", raising=False)
    monkeypatch.setattr(stack, "_quiet", lambda *_:
                        SimpleNamespace(stdout="Setup token for the /setup page: abc123\n"))
    stack.setup_token_hint()
    out = capsys.readouterr().out
    assert "abc123" in out


def test_doctor_reports_missing_docker_and_env(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(stack, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(stack, "_docker_problems",
                        lambda: ["Docker is not installed or not on PATH."])
    monkeypatch.setattr(stack, "_health_ok", lambda: False)
    monkeypatch.setattr(stack, "_port_free", lambda port: True)
    monkeypatch.setattr(stack, "_llm_configured", lambda: False)

    with pytest.raises(stack.StackError, match="Docker is not ready"):
        stack.cmd_doctor()
    out = capsys.readouterr().out
    assert "FAIL  Docker is not installed" in out
    assert "WARN  .env is missing" in out
    assert "WARN  No LLM key" in out
    assert "INFO  Go and PostgreSQL run inside Docker" in out


def test_doctor_reports_ready_stack(tmp_path, monkeypatch, capsys):
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PASSWORD=secret123\n"
                   "ARTEX_RUNNER_TOKEN=runner123\n"
                   "ANTHROPIC_API_KEY=key\n", encoding="utf-8")
    monkeypatch.setattr(stack, "ENV_FILE", env)
    monkeypatch.setattr(stack, "_docker_problems", lambda: [])
    monkeypatch.setattr(stack, "_health_ok", lambda: False)
    monkeypatch.setattr(stack, "_port_free", lambda port: True)

    stack.cmd_doctor()
    out = capsys.readouterr().out
    assert "OK    port 8787 is free" in out
    assert "FAIL" not in out
    assert "Docker is ready" in out
