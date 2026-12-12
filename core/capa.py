"""
Optional bridge to capa (Mandiant, Apache-2.0).

capa is a separate static-analysis program. It runs OUTSIDE the SENTINEL-F
sandbox, in a normal process, and parses the sample itself. Nothing here
downloads, installs or starts it automatically: the user must press a button.

    locate_capa()   find an existing capa.exe/capa
    version(path)   read the first version line, never raise
    analyze(path)   run `capa -j <file>` with a hard time and output limit

The result is a compact, JSON-safe dict for the GUI. Unknown capa JSON keys
are ignored, so a newer capa release does not break the dialog.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

CAPA_PAGE = "https://github.com/mandiant/capa/releases/latest"
MAX_INPUT_BYTES = 2 << 30          # 2 GiB
MAX_OUTPUT_BYTES = 64 << 20        # 64 MiB stdout
MAX_STDERR_CHARS = 4_000
MAX_CAPABILITIES = 500
VERSION_TIMEOUT = 15


def _tool_names():
    return ("capa.exe", "capa") if os.name == "nt" else ("capa", "capa.exe")


def _as_file(candidate):
    try:
        p = Path(os.path.expanduser(str(candidate)))
    except (TypeError, ValueError):
        return None
    if p.is_dir():
        for name in _tool_names():
            q = p / name
            if q.is_file():
                return q
        return None
    return p if p.is_file() else None


def _candidates():
    """Yield (path, source) in priority order, without duplicates."""
    seen = set()

    def add(path, source):
        p = _as_file(path)
        if not p:
            return None
        try:
            key = str(p.resolve()).lower()
        except OSError:
            key = str(p).lower()
        if key in seen:
            return None
        seen.add(key)
        return p, source

    env = os.environ.get("DGKN_CAPA")
    if env:
        item = add(env, "DGKN_CAPA")
        if item:
            yield item

    for name in _tool_names():
        found = shutil.which(name)
        if found:
            item = add(found, "PATH")
            if item:
                yield item

    try:
        from config.settings import APP_DIR, USER_DIR
        roots = (
            (Path(USER_DIR) / "tools" / "capa", "tools"),
            (Path(APP_DIR), "app"),
            (Path(APP_DIR) / "tools" / "capa", "app"),
        )
        for root, source in roots:
            for name in _tool_names():
                item = add(root / name, source)
                if item:
                    yield item
    except Exception:
        # Config is normally present; a broken config must not crash detection.
        return


def locate_capa():
    """Find capa. Returns {found, path, version, source}; never raises."""
    for path, source in _candidates():
        return {"found": True, "path": str(path), "version": version(str(path)), "source": source}
    return {"found": False, "path": None, "version": "", "source": None}


def version(path):
    """First non-empty version line of `capa --version`; '' on any failure."""
    try:
        p = subprocess.run(
            [str(path), "--version"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=VERSION_TIMEOUT,
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    text = (p.stdout or p.stderr or "").strip()
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:200]
    return ""


def _drain(stream, sink, limit):
    """Read a pipe to EOF; keep at most `limit` bytes, discard the rest."""
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            kept = sink[0]
            if len(kept) < limit:
                kept.extend(chunk[: limit - len(kept)])
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _kill_tree(proc):
    """Stop the process and its children. Best effort; never raises."""
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=10,
                stdin=subprocess.DEVNULL,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_limited(cmd, cwd, timeout):
    """Run a command with bounded stdout. Returns (stdout, stderr, code, timed_out)."""
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = (getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                                  | getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        **kwargs,
    )
    out, err = [bytearray()], [bytearray()]
    import threading
    threads = [
        threading.Thread(target=_drain, args=(proc.stdout, out, MAX_OUTPUT_BYTES), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, err, MAX_STDERR_CHARS * 4), daemon=True),
    ]
    for t in threads:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    for t in threads:
        t.join(timeout=3)
    return bytes(out[0]), bytes(err[0]), proc.returncode, timed_out


def _text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("id", "name", "technique", "tactic", "value"):
            if value.get(key):
                return str(value[key])
        return str(value)[:200]
    if isinstance(value, (list, tuple)):
        return ", ".join(_text(v) for v in value if v is not None)
    return str(value) if value is not None else ""


def _list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _rules_of(doc):
    """Accept the known capa JSON shapes without trusting their keys."""
    if not isinstance(doc, dict):
        return []
    rules = doc.get("rules")
    if rules is None:
        rules = doc.get("capabilities")
    if isinstance(rules, dict):
        out = []
        for name, body in rules.items():
            if isinstance(body, dict):
                item = dict(body)
                item.setdefault("name", name)
                out.append(item)
        return out
    if isinstance(rules, list):
        return [r for r in rules if isinstance(r, dict)]
    return []


def _capability(rule):
    meta = rule.get("meta") if isinstance(rule.get("meta"), dict) else rule
    name = str(meta.get("name") or rule.get("name") or "unnamed")[:300]
    namespace = str(meta.get("namespace") or "unknown")[:200]
    scope = str(meta.get("scope") or "")[:40]
    attck = [_text(t)[:120] for t in _list(meta.get("att&ck") or meta.get("attck") or meta.get("attack"))]
    mbc = [_text(t)[:120] for t in _list(meta.get("mbc"))]
    matches = rule.get("matches")
    count = len(matches) if isinstance(matches, (list, tuple)) else 0
    if not count:
        try:
            count = int(meta.get("matches_count") or meta.get("match_count") or 0)
        except (TypeError, ValueError):
            count = 0
    return {
        "name": name,
        "namespace": namespace or "unknown",
        "scope": scope,
        "attck": sorted({t for t in attck if t}),
        "mbc": sorted({t for t in mbc if t}),
        "matches_count": max(0, count),
    }


def _parse(doc):
    """Map a capa JSON document to the compact result shape. Never raises."""
    caps = []
    seen = set()
    for rule in _rules_of(doc):
        try:
            cap = _capability(rule)
        except Exception:
            continue
        key = cap["name"].lower()
        if key in seen:
            continue
        seen.add(key)
        caps.append(cap)
    caps.sort(key=lambda c: (c["namespace"].lower(), c["name"].lower()))
    caps = caps[:MAX_CAPABILITIES]
    by_ns = {}
    attck = set()
    for cap in caps:
        by_ns[cap["namespace"]] = by_ns.get(cap["namespace"], 0) + 1
        attck.update(cap["attck"])
    meta = doc.get("meta") if isinstance(doc, dict) and isinstance(doc.get("meta"), dict) else {}
    return {
        "capabilities": caps,
        "by_namespace": dict(sorted(by_ns.items())),
        "attck": sorted(attck),
        "engine": {
            "version": str(meta.get("version") or meta.get("capa_version") or "")[:200],
            "timestamp": str(meta.get("timestamp") or "")[:80],
        },
    }


def analyze(path, timeout=180):
    """
    Run capa on one file. Static only; the file is never executed.

    Returns {ok, error, capabilities, by_namespace, attck, meta, raw_error}.
    Missing capa, bad input, timeout and invalid JSON are normal results, not
    exceptions.
    """
    result = {
        "ok": False,
        "error": None,
        "capabilities": [],
        "by_namespace": {},
        "attck": [],
        "meta": {"version": "", "path": "", "seconds": 0.0},
        "raw_error": "",
    }
    try:
        src = Path(path)
        if not src.is_file():
            result["error"] = "Not a regular file."
            return result
        size = src.stat().st_size
        if size > MAX_INPUT_BYTES:
            result["error"] = f"File is too large for capa ({size:,} bytes; limit {MAX_INPUT_BYTES:,})."
            return result
        tool = locate_capa()
        if not tool.get("found"):
            result["error"] = ("capa was not found. Install capa or set DGKN_CAPA to capa.exe "
                               f"({CAPA_PAGE}).")
            return result
        exe = tool["path"]
        result["meta"]["version"] = tool.get("version") or ""
        result["meta"]["path"] = exe

        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="sentinel_capa_") as tmp:
            out, err, code, timed_out = _run_limited([exe, "-j", str(src)], tmp, timeout)
        seconds = round(time.monotonic() - started, 2)
        result["meta"]["seconds"] = seconds
        result["raw_error"] = err.decode("utf-8", "replace")[:MAX_STDERR_CHARS]

        if timed_out:
            result["error"] = f"capa did not finish within {timeout} s and was stopped."
            return result
        if not out:
            detail = result["raw_error"].strip()
            result["error"] = f"capa returned no JSON (exit {code})." + (f" {detail[:600]}" if detail else "")
            return result

        text = out.decode("utf-8", "replace")
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            start, end = text.find("{"), text.rfind("}")
            if start >= 0 and end > start:
                try:
                    doc = json.loads(text[start:end + 1])
                except json.JSONDecodeError:
                    doc = None
            else:
                doc = None
            if doc is None:
                detail = (result["raw_error"] or text).strip()
                result["error"] = "capa output is not valid JSON." + (f" {detail[:600]}" if detail else "")
                return result

        parsed = _parse(doc)
        result.update(parsed)
        result["meta"]["version"] = result["meta"]["version"] or str(parsed["engine"].get("version") or "")
        result["ok"] = True
        if code not in (0, None) and not result["capabilities"]:
            result["error"] = f"capa exited with code {code}."
            result["ok"] = False
        return result
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result["error"] = f"capa could not run: {type(exc).__name__}: {exc}"
        return result
    except Exception as exc:                     # a broken engine must not kill the GUI
        result["error"] = f"capa failed: {type(exc).__name__}: {exc}"
        return result
