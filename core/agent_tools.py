"""
Read-only tools for the local forensic agent.

The model never gets a path. Every tool works on the one file that the user
loaded, and only reads bytes. There is no shell, no network, no write and no
second path. All outputs have fixed bounds so a small local model cannot be
flooded and a crafted file cannot make the app allocate without limit.
"""
from __future__ import annotations

import datetime
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path

from config.settings import OLLAMA_TOOL_RESULT_CHARS
from core.utils import all_hashes, human_size

MAX_HEX_BYTES = 1024
MAX_STRING_SCAN = 32 * 1024 * 1024
MAX_STRING_HITS = 100
MAX_SEARCH_BYTES = 64 * 1024 * 1024
MAX_ENTROPY_SCAN = 16 * 1024 * 1024
MAX_TOOL_RESULT = max(1000, int(OLLAMA_TOOL_RESULT_CHARS))

SEVERITY_ORDER = {"INFO": 0, "WARN": 1, "CRIT": 2}


@dataclass(frozen=True)
class AgentContext:
    """The current file and the finished analysis result."""

    path: Path
    result: dict

    @property
    def size(self) -> int:
        return self.path.stat().st_size


@dataclass(frozen=True)
class ToolOutcome:
    name: str
    ok: bool
    data: dict
    text: str


def _error(message: str, **extra) -> dict:
    out = {"error": str(message)[:500]}
    out.update(extra)
    return out


def _as_int(value, default, low, high):
    """Accept JSON integers and integer strings from small local models."""
    if value is None or value == "":
        value = default
    if isinstance(value, bool):
        raise ValueError("must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError("must be an integer") from None
    if number < low or number > high:
        raise ValueError(f"must be between {low} and {high}")
    return number


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    return -sum((n / length) * math.log2(n / length) for n in counts if n)


def _text(value, limit=240) -> str:
    return str(value or "").replace("\x00", " ")[:limit]


_INTERESTING = re.compile(
    r"https?://|\\\\|^[a-zA-Z]:\\|(?:^|\W)(?:cmd|powershell|pwsh|rundll32|"
    r"regsvr32|wscript|cscript|mshta|schtasks|bitsadmin|curl|wget)(?:\.exe)?(?:\W|$)",
    re.IGNORECASE,
)


def _string_priority(text: str) -> int:
    return 0 if _INTERESTING.search(text) else 1


# ─── Tools ────────────────────────────────────────────────────────────────────

def _file_info(ctx: AgentContext, args: dict) -> dict:
    st = ctx.path.stat()
    result = ctx.result or {}
    hashes = result.get("hashes") or {}
    if not all(hashes.get(k) for k in ("sha256", "md5", "sha1")):
        try:
            hashes = all_hashes(ctx.path)
        except OSError as exc:
            hashes = {"note": f"hashes unavailable: {exc}"}
    info = result.get("file") or {}
    ft = result.get("filetype") or {}
    return {
        "name": ctx.path.name,
        "size": st.st_size,
        "size_h": human_size(st.st_size),
        "modified": datetime.datetime.fromtimestamp(
            st.st_mtime).isoformat(sep=" ", timespec="seconds"),
        "extension": ctx.path.suffix.lower(),
        "type": _text(ft.get("description") or info.get("type") or "unknown", 120),
        "sha256": hashes.get("sha256"),
        "sha1": hashes.get("sha1"),
        "md5": hashes.get("md5"),
        "hash_note": hashes.get("note"),
    }


def _read_hex(ctx: AgentContext, args: dict) -> dict:
    size = ctx.size
    if size <= 0:
        return _error("the file is empty")
    offset = _as_int(args.get("offset"), 0, 0, max(0, size - 1))
    length = _as_int(args.get("length"), 256, 1, MAX_HEX_BYTES)
    with open(ctx.path, "rb") as fh:
        fh.seek(offset)
        data = fh.read(length)
    if not data:
        return _error("offset is outside the file", size=size)
    return {
        "offset": offset,
        "length": len(data),
        "end_offset": offset + len(data),
        "size": size,
        "hex": " ".join(f"{b:02x}" for b in data),
        "ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in data),
        "truncated": offset + len(data) < size,
    }


def _extract_strings(ctx: AgentContext, args: dict) -> dict:
    min_length = _as_int(args.get("min_length"), 4, 3, 32)
    max_results = _as_int(args.get("max_results"), 50, 1, MAX_STRING_HITS)
    encoding = str(args.get("encoding") or "auto").lower()
    if encoding not in ("auto", "ascii", "utf-16le"):
        return _error("encoding must be auto, ascii or utf-16le")

    size = ctx.size
    with open(ctx.path, "rb") as fh:
        data = fh.read(MAX_STRING_SCAN)
    patterns = []
    if encoding in ("auto", "ascii"):
        patterns.append(("ascii", re.compile(rb"[\x20-\x7e]{%d,200}" % min_length)))
    if encoding in ("auto", "utf-16le"):
        # Latin-1 range with a zero high byte; also covers ASCII in UTF-16.
        patterns.append(("utf-16le", re.compile(
            rb"(?:[^\x00]\x00){%d,200}" % min_length)))

    found = {}
    for enc, pattern in patterns:
        for match in pattern.finditer(data):
            raw = match.group(0)
            text = raw.decode("ascii" if enc == "ascii" else "utf-16le",
                              "replace").strip()
            if len(text) < min_length or not text.isprintable():
                continue
            key = (match.start(), enc, text[:200])
            found[key] = {
                "offset": match.start(),
                "encoding": enc,
                "text": text[:200],
            }
            if len(found) >= 5000:            # hard bound before sorting
                break
    # Commands, URLs and paths are more useful than random printable noise.
    items = sorted(found.values(),
                   key=lambda s: (_string_priority(s["text"]), s["offset"]))
    items = items[:max_results]
    items.sort(key=lambda s: s["offset"])
    return {
        "strings": items,
        "returned": len(items),
        "scanned_bytes": len(data),
        "file_size": size,
        "truncated": len(data) < size or len(found) > len(items),
    }


def _search_bytes(ctx: AgentContext, args: dict) -> dict:
    raw = str(args.get("pattern_hex") or "").strip()
    raw = raw.replace(" ", "").replace(":", "").replace("-", "")
    if raw.lower().startswith("0x"):
        raw = raw[2:]
    if not re.fullmatch(r"[0-9a-fA-F]+", raw or ""):
        return _error("pattern_hex must contain only hex digits")
    if len(raw) % 2:
        return _error("pattern_hex must have an even number of digits")
    pattern = bytes.fromhex(raw)
    if not 1 <= len(pattern) <= 64:
        return _error("pattern_hex must be 1 to 64 bytes")
    max_hits = _as_int(args.get("max_hits"), 20, 1, 50)

    size = ctx.size
    hits = []
    scanned = 0
    overlap = len(pattern) - 1
    with open(ctx.path, "rb") as fh:
        carry = b""
        while scanned < min(size, MAX_SEARCH_BYTES) and len(hits) < max_hits:
            chunk = fh.read(min(1024 * 1024, MAX_SEARCH_BYTES - scanned))
            if not chunk:
                break
            block = carry + chunk
            base = scanned - len(carry)
            start = 0
            while True:
                pos = block.find(pattern, start)
                if pos < 0:
                    break
                hits.append(base + pos)
                start = pos + 1
                if len(hits) >= max_hits:
                    break
            carry = block[-overlap:] if overlap else b""
            scanned += len(chunk)
    return {
        "pattern_hex": pattern.hex(),
        "hits": hits,
        "hit_count": len(hits),
        "scanned_bytes": scanned,
        "file_size": size,
        "truncated": scanned < size or len(hits) >= max_hits,
    }


def _scan_entropy(ctx: AgentContext, args: dict) -> dict:
    block_size = _as_int(args.get("block_size"), 4096, 256, 65536)
    max_blocks = _as_int(args.get("max_blocks"), 64, 1, 4096)
    want = min(ctx.size, MAX_ENTROPY_SCAN, block_size * max_blocks)
    with open(ctx.path, "rb") as fh:
        data = fh.read(want)
    if not data:
        return _error("the file is empty")
    blocks = []
    for offset in range(0, len(data), block_size):
        block = data[offset:offset + block_size]
        blocks.append({"offset": offset, "entropy": round(_entropy(block), 3)})
    values = [b["entropy"] for b in blocks]
    top = sorted(blocks, key=lambda b: (-b["entropy"], b["offset"]))[:20]
    return {
        "block_size": block_size,
        "blocks_analyzed": len(blocks),
        "scanned_bytes": len(data),
        "file_size": ctx.size,
        "average_entropy": round(sum(values) / len(values), 3),
        "high_entropy_blocks": sum(1 for v in values if v >= 7.5),
        "top_blocks": top,
        "truncated": len(data) < ctx.size,
    }


def _report_findings(ctx: AgentContext, args: dict) -> dict:
    score = (ctx.result or {}).get("score") or {}
    findings = score.get("findings") or []
    if not findings:
        return _error("no scored findings are available for this file")
    limit = _as_int(args.get("limit"), 15, 1, 30)
    severity = str(args.get("severity") or "ALL").upper()
    if severity not in ("ALL", "INFO", "WARN", "CRIT"):
        return _error("severity must be ALL, INFO, WARN or CRIT")
    minimum = 0 if severity == "ALL" else SEVERITY_ORDER[severity]
    selected = [f for f in findings
                if SEVERITY_ORDER.get(str(f.get("severity", "")).upper(), 0) >= minimum]
    selected.sort(key=lambda f: -float(f.get("weight") or 0))
    items = []
    for f in selected[:limit]:
        items.append({
            "code": _text(f.get("code"), 80),
            "severity": _text(f.get("severity"), 8),
            "weight": f.get("weight"),
            "source": _text(f.get("source"), 40),
            "desc": _text(f.get("desc"), 300),
        })
    threat = ctx.result.get("threat") or {}
    return {
        "score": score.get("score"),
        "level": score.get("level"),
        "total_signals": score.get("total_signals"),
        "matching": len(selected),
        "findings": items,
        "families": threat.get("families") or [],
        "headline": _text(threat.get("headline"), 300),
    }


def _pe_summary(ctx: AgentContext, args: dict) -> dict:
    report = (ctx.result or {}).get("report") or {}
    pe = ((report.get("analyzers") or {}).get("pe") or {}).get("data") or {}
    if not pe or pe.get("_error"):
        return _error("this analysis has no PE data")
    imports = {}
    for dll, names in list((pe.get("imports") or {}).items())[:20]:
        imports[_text(dll, 80)] = [_text(n, 80) for n in (names or [])[:8]]
    caps = {}
    for group, body in list((pe.get("api_capabilities") or {}).items())[:15]:
        if isinstance(body, dict):
            caps[_text(group, 40)] = {
                "desc": _text(body.get("desc"), 160),
                "apis": [_text(a, 80) for a in (body.get("apis") or [])[:10]],
            }
    sections = []
    for s in (pe.get("sections") or [])[:40]:
        sections.append({
            "name": _text(s.get("name"), 40),
            "vsize": s.get("vsize"),
            "rsize": s.get("rsize"),
            "entropy": s.get("entropy"),
            "flags": _text(s.get("flags"), 4),
        })
    keys = ("type", "machine", "subsystem", "compile_time", "entrypoint",
            "entrypoint_section", "imphash", "dotnet", "signed",
            "signature_names", "packers", "overlay", "import_count")
    out = {k: pe.get(k) for k in keys if pe.get(k) is not None}
    out.update(sections=sections, imports=imports, api_capabilities=caps)
    return out


_HANDLERS = {
    "get_file_info": _file_info,
    "read_hex": _read_hex,
    "extract_strings": _extract_strings,
    "search_bytes": _search_bytes,
    "scan_entropy": _scan_entropy,
    "get_report_findings": _report_findings,
    "get_pe_summary": _pe_summary,
}

_SCHEMAS = [
    ("get_file_info",
     "Read only the current file's name, size, timestamps, type and hashes.",
     {"type": "object", "properties": {}, "additionalProperties": False}),
    ("read_hex",
     "Read a small byte range of the current file as hex and ASCII. Use this "
     "to inspect headers, magic bytes or an offset from another tool. Maximum "
     f"{MAX_HEX_BYTES} bytes per call.",
     {"type": "object", "properties": {
         "offset": {"type": "integer", "description": "Start byte, 0-based.",
                    "minimum": 0},
         "length": {"type": "integer", "description": "Bytes to read.",
                    "minimum": 1, "maximum": MAX_HEX_BYTES},
     }, "required": []}),
    ("extract_strings",
     "Find printable ASCII or UTF-16LE strings in the first 32 MB of the "
     "current file. Useful for URLs, paths, messages and command fragments.",
     {"type": "object", "properties": {
         "min_length": {"type": "integer", "minimum": 3, "maximum": 32},
         "max_results": {"type": "integer", "minimum": 1,
                         "maximum": MAX_STRING_HITS},
         "encoding": {"type": "string", "enum": ["auto", "ascii", "utf-16le"]},
     }, "required": []}),
    ("search_bytes",
     "Search the current file for a short hex byte pattern. Returns byte "
     "offsets. Use this to locate a marker or verify a structure.",
     {"type": "object", "properties": {
         "pattern_hex": {"type": "string",
                         "description": "1 to 64 bytes as hex, e.g. 4d5a9000."},
         "max_hits": {"type": "integer", "minimum": 1, "maximum": 50},
     }, "required": ["pattern_hex"]}),
    ("scan_entropy",
     "Measure Shannon entropy in blocks of the current file. High entropy can "
     "mean compression, encryption or packing, but is not proof by itself.",
     {"type": "object", "properties": {
         "block_size": {"type": "integer", "minimum": 256, "maximum": 65536},
         "max_blocks": {"type": "integer", "minimum": 1, "maximum": 4096},
     }, "required": []}),
    ("get_report_findings",
     "Read the scored findings of the finished analysis. Optionally filter by "
     "severity. This is the same evidence that the report shows.",
     {"type": "object", "properties": {
         "limit": {"type": "integer", "minimum": 1, "maximum": 30},
         "severity": {"type": "string", "enum": ["ALL", "INFO", "WARN", "CRIT"]},
     }, "required": []}),
    ("get_pe_summary",
     "Read the PE structure from the finished analysis: sections, imports, "
     "API capabilities, signature state. Returns an error for non-PE files.",
     {"type": "object", "properties": {}, "additionalProperties": False}),
]


def tool_schemas() -> list[dict]:
    """Ollama/OpenAI tool definitions for the local model."""
    return [{
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": parameters,
        },
    } for name, description, parameters in _SCHEMAS]


def tool_names() -> list[str]:
    return [name for name, _description, _parameters in _SCHEMAS]


def call_tool(name, args, ctx: AgentContext) -> ToolOutcome:
    """Run one whitelisted tool. Never raises; errors go back to the model."""
    name = str(name or "")[:80]
    handler = _HANDLERS.get(name)
    if handler is None:
        data = _error(f"unknown tool '{name}'",
                      available=tool_names())
        ok = False
    else:
        if not isinstance(args, dict):
            args = {}
        try:
            data = handler(ctx, args)
            ok = not (isinstance(data, dict) and data.get("error"))
        except (OSError, ValueError) as exc:
            data = _error(f"{type(exc).__name__}: {exc}")
            ok = False
        except Exception as exc:               # a tool must never kill the agent
            data = _error(f"{type(exc).__name__}: {exc}")
            ok = False
    payload = {"ok": ok, "tool": name}
    payload.update(data if isinstance(data, dict) else {"data": data})
    text = json.dumps(payload, ensure_ascii=False, default=str)
    if len(text) > MAX_TOOL_RESULT:
        budget = MAX_TOOL_RESULT - 300
        while True:
            wrapper = {"ok": ok, "tool": name, "truncated": True,
                       "note": "Tool output was cut to protect the model context.",
                       "preview": text[:max(0, budget)]}
            candidate = json.dumps(wrapper, ensure_ascii=False, default=str)
            if len(candidate) <= MAX_TOOL_RESULT or budget <= 0:
                payload, text = wrapper, candidate
                break
            budget -= max(32, len(candidate) - MAX_TOOL_RESULT + 32)
    return ToolOutcome(name=name, ok=ok, data=payload, text=text)
