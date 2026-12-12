"""Native Ollama tool calls: stream parsing, tool result, unsupported model."""
import io
import json
import urllib.error
from types import SimpleNamespace

import pytest

import engines.ollama_client as oc


class _Response:
    def __init__(self, payloads):
        self.lines = [json.dumps(p).encode() + b"\n" for p in payloads]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def __iter__(self):
        return iter(self.lines)


class _Client(oc.OllamaClient):
    def guard_status(self, detailed=True):
        return SimpleNamespace(blocked=False, num_gpu=None)


def _turn(args, name="read_hex", content=""):
    return {"message": {"content": content, "tool_calls": [{
        "function": {"index": 0, "name": name, "arguments": args}}]}}


def test_streamed_tool_fragments_are_merged_and_answered(monkeypatch):
    requests = []
    answers = [
        _Response([_turn({"offset": 0}), _turn({"length": 4})]),
        _Response([{"message": {"content": "The header is MZ."}, "done": True}]),
    ]

    def fake_urlopen(req, timeout=None):
        requests.append(json.loads(req.data))
        return answers.pop(0)

    monkeypatch.setattr(oc.urllib.request, "urlopen", fake_urlopen)
    seen = []

    def runner(name, args):
        seen.append((name, args))
        return SimpleNamespace(text='{"ok": true, "hex": "4d 5a 00 00"}')

    text = _Client("http://test", "m").chat_with_tools(
        [{"role": "user", "content": "header?"}],
        [{"type": "function", "function": {"name": "read_hex"}}],
        runner,
        on_token=lambda _t: None,
        on_tool=lambda n, a, o: None,
    )
    assert text == "The header is MZ."
    assert seen == [("read_hex", {"offset": 0, "length": 4})]
    assert requests[0]["tools"]
    second = requests[1]["messages"]
    assert second[-1]["role"] == "tool"
    assert second[-1]["tool_name"] == "read_hex"
    assert "4d 5a" in second[-1]["content"]
    assistant = [m for m in second if m.get("role") == "assistant"][-1]
    assert assistant["tool_calls"][0]["function"]["name"] == "read_hex"


def test_model_without_tool_support_raises(monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 400, "Bad Request", {},
            io.BytesIO(b'{"error":"model does not support tools"}'))

    monkeypatch.setattr(oc.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(oc.ToolsUnsupported):
        _Client("http://test", "phi3").chat_with_tools(
            [{"role": "user", "content": "hi"}],
            [{"type": "function", "function": {"name": "read_hex"}}],
            lambda _n, _a: SimpleNamespace(text="{}"),
        )


def test_tool_call_limit_and_final_turn(monkeypatch):
    requests = []
    tool_turn = _turn({})
    answers = [
        _Response([tool_turn]), _Response([tool_turn]),
        _Response([{"message": {"content": "final"}, "done": True}]),
    ]

    def fake_urlopen(req, timeout=None):
        requests.append(json.loads(req.data))
        return answers.pop(0)

    monkeypatch.setattr(oc.urllib.request, "urlopen", fake_urlopen)
    text = _Client("http://test", "m").chat_with_tools(
        [{"role": "user", "content": "hi"}],
        [{"type": "function", "function": {"name": "read_hex"}}],
        lambda _n, _a: SimpleNamespace(text='{"ok": true}'),
        max_rounds=2,
    )
    assert text == "final"
    # The last request must not offer tools, so the model has to answer.
    assert "tools" not in requests[-1]
