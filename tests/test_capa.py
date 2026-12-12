"""Tests for the optional capa bridge. No real capa and no Qt are needed."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

from core import capa


def _fake(tmp_path, body):
    """A tiny executable that behaves like capa for the flags we use."""
    if os.name == "nt":
        pytest.skip("POSIX script shim; the Windows build is checked by hand")
    path = Path(tmp_path) / "capa"
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _use(monkeypatch, path):
    monkeypatch.setenv("DGKN_CAPA", str(path))


JSON_BODY = """
import json, sys
if "--version" in sys.argv:
    print("capa 9.9.9 test")
    raise SystemExit(0)
if "-j" in sys.argv:
    print(json.dumps({"meta": {"version": "9.9.9"},
        "rules": [
          {"meta": {"name": "Create Process", "namespace": "host-interaction/process/create",
                    "scope": "function", "attck": ["Execution::Command and Scripting Interpreter [T1059]"]},
           "matches": [{}, {}]},
          {"meta": {"name": "Create Process", "namespace": "host-interaction/process/create"}},
          {"meta": {"name": "Encode Data", "namespace": "data-manipulation/encoding",
                    "scope": "basic block", "mbc": ["E1027"]}}
        ]}))
    raise SystemExit(0)
print("unexpected arguments", sys.argv)
raise SystemExit(2)
"""


def test_locate_and_analyze_parse_and_dedupe(tmp_path, monkeypatch):
    exe = _fake(tmp_path, JSON_BODY)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ" + b"\x00" * 64)
    _use(monkeypatch, exe)

    tool = capa.locate_capa()
    assert tool["found"] is True
    assert tool["path"] == str(exe)
    assert "9.9.9" in tool["version"]

    result = capa.analyze(str(sample), timeout=20)
    assert result["ok"] is True, result
    assert [c["name"] for c in result["capabilities"]] == ["Encode Data", "Create Process"]
    create = [c for c in result["capabilities"] if c["name"] == "Create Process"][0]
    assert create["matches_count"] == 2
    assert create["attck"] == ["Execution::Command and Scripting Interpreter [T1059]"]
    assert result["by_namespace"]["host-interaction/process/create"] == 1
    assert result["attck"] == ["Execution::Command and Scripting Interpreter [T1059]"]
    assert result["meta"]["path"] == str(exe)
    assert result["meta"]["seconds"] >= 0


def test_not_found_is_a_normal_result(tmp_path, monkeypatch):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    monkeypatch.setattr(capa, "locate_capa", lambda: {"found": False, "path": None,
                                                      "version": "", "source": None})
    result = capa.analyze(str(sample))
    assert result["ok"] is False
    assert "not found" in result["error"]
    assert result["capabilities"] == []


def test_bad_json_and_path(tmp_path, monkeypatch):
    exe = _fake(tmp_path, "import sys\nprint('this is not json')\n")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    _use(monkeypatch, exe)
    result = capa.analyze(str(sample), timeout=20)
    assert result["ok"] is False
    assert "valid JSON" in result["error"]

    result = capa.analyze(str(tmp_path / "missing.bin"))
    assert result["ok"] is False
    assert "regular file" in result["error"]


def test_timeout_stops_the_process(tmp_path, monkeypatch):
    exe = _fake(tmp_path, "import time\nif '--version' in __import__('sys').argv:\n"
                          "    print('capa test')\nelse:\n    time.sleep(30)\n")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    _use(monkeypatch, exe)
    started = time.monotonic()
    result = capa.analyze(str(sample), timeout=1)
    elapsed = time.monotonic() - started
    assert result["ok"] is False
    assert "did not finish" in result["error"]
    assert elapsed < 15


def test_version_failure_is_quiet(tmp_path):
    assert capa.version(str(tmp_path / "no-such-capa")) == ""


def test_parse_tolerates_unknown_shapes():
    parsed = capa._parse({"rules": {"x": {"meta": {"name": "X", "namespace": "ns",
                                                    "att&ck": {"id": "T1"}}}}})
    assert parsed["capabilities"][0]["name"] == "X"
    assert parsed["capabilities"][0]["attck"] == ["T1"]
    assert capa._parse({"unexpected": True})["capabilities"] == []
