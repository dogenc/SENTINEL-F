"""Read-only tools for the local forensic agent."""
import json
import os

from core.agent_tools import (
    AgentContext, MAX_TOOL_RESULT, call_tool, tool_names, tool_schemas,
)


def _context(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(
        b"MZ" + b"\x00" * 6
        + b"Hello SENTINEL"
        + b"\x00" * 20
        + b"http://evil.example/x"
        + os.urandom(8192)
    )
    result = {
        "file": {"path": str(path), "name": path.name, "size": path.stat().st_size},
        "hashes": {"sha256": "a" * 64, "sha1": "b" * 40, "md5": "c" * 32},
        "filetype": {"description": "Test binary"},
        "score": {
            "score": 42, "level": "ELEVATED", "total_signals": 2,
            "findings": [
                {"code": "test_crit", "severity": "CRIT", "weight": 40,
                 "source": "pe", "desc": "critical finding"},
                {"code": "test_info", "severity": "INFO", "weight": 1,
                 "source": "baseline", "desc": "weak hint"},
            ],
        },
        "threat": {"families": ["Windows-Programm"], "headline": "critical finding"},
        "report": {"analyzers": {}},
    }
    return AgentContext(path, result)


def test_schemas_are_valid_and_unique():
    schemas = tool_schemas()
    names = [s["function"]["name"] for s in schemas]
    assert len(names) == len(set(names)) == 7
    assert set(names) == set(tool_names())
    for schema in schemas:
        assert schema["type"] == "function"
        params = schema["function"]["parameters"]
        assert params["type"] == "object"
        json.dumps(schema)                      # must be JSON serializable
        # Ollama rejects unanchored regex patterns in tool schemas.
        assert '"pattern":' not in json.dumps(params)


def test_file_info_has_no_path_argument(tmp_path):
    ctx = _context(tmp_path)
    out = call_tool("get_file_info", {"path": "/etc/passwd"}, ctx)
    assert out.ok
    assert out.data["name"] == "sample.bin"
    assert "path" not in out.data
    assert out.data["sha256"] == "a" * 64
    assert out.data["hash_note"] is None


def test_read_hex_is_bounded(tmp_path):
    ctx = _context(tmp_path)
    out = call_tool("read_hex", {"offset": 0, "length": 4}, ctx)
    assert out.ok
    assert out.data["hex"] == "4d 5a 00 00"
    assert out.data["ascii"] == "MZ.."
    assert out.data["offset"] == 0

    # Integer strings come from some small models.
    out = call_tool("read_hex", {"offset": "8", "length": "8"}, ctx)
    assert out.ok
    assert out.data["ascii"].startswith("Hello")

    out = call_tool("read_hex", {"offset": 0, "length": 99999}, ctx)
    assert not out.ok
    assert "between" in out.data["error"]

    out = call_tool("read_hex", {"offset": 10 ** 9}, ctx)
    assert not out.ok


def test_extract_strings_finds_ascii_and_utf16(tmp_path):
    ctx = _context(tmp_path)
    with open(ctx.path, "ab") as fh:
        fh.write("Ünïcode Pfad".encode("utf-16le"))
    out = call_tool("extract_strings", {
        "min_length": 5, "max_results": 20, "encoding": "auto"}, ctx)
    assert out.ok
    texts = [s["text"] for s in out.data["strings"]]
    assert any("Hello SENTINEL" == t for t in texts)
    assert any(t.startswith("http://evil.example/x") for t in texts)
    for item in out.data["strings"]:
        assert 0 <= item["offset"] < 64 * 1024
        assert len(item["text"]) <= 200

    # Auto output is bounded and dominated by ASCII noise; ask for UTF-16 alone.
    out = call_tool("extract_strings", {
        "min_length": 5, "max_results": 50, "encoding": "utf-16le"}, ctx)
    assert out.ok
    assert any("Ünïcode Pfad" in s["text"] for s in out.data["strings"])


def test_search_bytes_and_validation(tmp_path):
    ctx = _context(tmp_path)
    out = call_tool("search_bytes", {"pattern_hex": "48 65 6c 6c 6f"}, ctx)
    assert out.ok
    assert out.data["hit_count"] == 1
    assert out.data["hits"] == [8]

    out = call_tool("search_bytes", {"pattern_hex": "0xZZ"}, ctx)
    assert not out.ok
    out = call_tool("search_bytes", {"pattern_hex": "abc"}, ctx)
    assert not out.ok


def test_entropy_scan_reports_high_blocks(tmp_path):
    ctx = _context(tmp_path)
    out = call_tool("scan_entropy", {"block_size": 512, "max_blocks": 32}, ctx)
    assert out.ok
    assert out.data["blocks_analyzed"] > 0
    assert 0 <= out.data["average_entropy"] <= 8
    assert out.data["top_blocks"]
    assert out.data["high_entropy_blocks"] >= 1


def test_report_findings_filter_and_limit(tmp_path):
    ctx = _context(tmp_path)
    out = call_tool("get_report_findings", {"severity": "CRIT"}, ctx)
    assert out.ok
    assert out.data["matching"] == 1
    assert out.data["findings"][0]["code"] == "test_crit"

    out = call_tool("get_report_findings", {"limit": 1}, ctx)
    assert out.ok
    assert len(out.data["findings"]) == 1
    assert out.data["findings"][0]["weight"] == 40


def test_pe_summary_requires_pe_data(tmp_path):
    ctx = _context(tmp_path)
    out = call_tool("get_pe_summary", {}, ctx)
    assert not out.ok
    assert "no PE data" in out.data["error"]


def test_unknown_tool_and_output_cap(tmp_path):
    ctx = _context(tmp_path)
    out = call_tool("run_shell", {"command": "whoami"}, ctx)
    assert not out.ok
    assert "unknown tool" in out.data["error"]
    assert "get_file_info" in out.data["available"]

    with open(ctx.path, "ab") as fh:
        for i in range(120):
            fh.write((f"STRING_{i}_" + "A" * 180 + "\n").encode())
    out = call_tool("extract_strings", {"max_results": 100}, ctx)
    assert out.ok
    assert len(out.text) <= MAX_TOOL_RESULT
    assert out.data.get("truncated") is True or "preview" in out.data
