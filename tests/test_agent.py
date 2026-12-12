"""Prompt and wiring for the local tool agent."""
import pytest

from core.agent import build_messages, run_agent


def _result(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"MZ" + b"\x00" * 6 + b"Hello")
    return {
        "ok": True,
        "kind": "executable",
        "file": {"path": str(path), "name": path.name,
                 "size": path.stat().st_size, "size_h": "13 B"},
        "filetype": {"description": "Windows PE"},
        "score": {"score": 12, "level": "LOW"},
        "report": {"analyzers": {}},
    }


def test_messages_keep_path_out_and_question_in(tmp_path):
    result = _result(tmp_path)
    messages = build_messages("Was ist das?", result)
    assert messages[0]["role"] == "system"
    assert "UNTRUSTED" in messages[0]["content"]
    user = messages[1]["content"]
    assert "Was ist das?" in user
    assert "sample.bin" in user
    assert str(tmp_path) not in user
    assert "12" in user


def test_empty_question_is_refused(tmp_path):
    with pytest.raises(ValueError):
        build_messages("   ", _result(tmp_path))


def test_run_agent_calls_tools_and_returns_answer(tmp_path):
    result = _result(tmp_path)

    class FakeClient:
        def __init__(self):
            self.schemas = None
            self.outcome = None

        def chat_with_tools(self, messages, tools, runner, on_token=None,
                            on_tool=None):
            self.schemas = tools
            self.outcome = runner("get_file_info", {"path": "/etc/passwd"})
            on_tool("get_file_info", {}, self.outcome)
            on_token("answer")
            return "answer"

    client = FakeClient()
    seen = []
    text = run_agent(client, "Prüfe die Datei", result,
                     on_token=lambda _t: None,
                     on_tool=lambda n, a, o: seen.append((n, o)))
    assert text == "answer"
    assert {s["function"]["name"] for s in client.schemas} >= {"read_hex"}
    assert client.outcome.ok
    assert seen and seen[0][0] == "get_file_info"


def test_run_agent_refuses_missing_file(tmp_path):
    result = _result(tmp_path)
    result["file"]["path"] = str(tmp_path / "gone.bin")

    class FakeClient:
        def chat_with_tools(self, *args, **kwargs):
            raise AssertionError("must not run")

    with pytest.raises(ValueError):
        run_agent(FakeClient(), "frage", result)
