"""RAM/GPU guard for the local Ollama model."""
import ctypes
import json

import pytest

from core import resources
from core.resources import ResourceSnapshot
from engines import ollama_client as oc


class _Response:
    def __init__(self, payload=b"{}", lines=()):
        self._payload = payload
        self._lines = lines

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def __iter__(self):
        return iter(self._lines)

    def read(self):
        return self._payload


def _line(text, done=False):
    return (json.dumps({"response": text, "done": done}) + "\n").encode()


def _fake_ollama(monkeypatch, *, loaded=(), tags=(), generate_lines=(),
                 loaded_vram_mb=None, loaded_size_mb=None):
    captured = {"urls": [], "body": None}

    def fake_urlopen(req, timeout=None):
        url = req.full_url
        captured["urls"].append(url)
        if url.endswith("/api/ps"):
            models = []
            for name in loaded:
                item = {"name": name}
                if loaded_vram_mb is not None:
                    item["size_vram"] = loaded_vram_mb * 1024 * 1024
                if loaded_size_mb is not None:
                    item["size"] = loaded_size_mb * 1024 * 1024
                models.append(item)
            body = {"models": models}
            return _Response(json.dumps(body).encode())
        if url.endswith("/api/tags"):
            body = {"models": [
                {"name": name, "size": size_mb * 1024 * 1024}
                for name, size_mb in tags
            ]}
            return _Response(json.dumps(body).encode())
        if url.endswith("/api/generate"):
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return _Response(lines=generate_lines)
        raise AssertionError(f"unexpected URL: {url}")

    monkeypatch.setattr(oc.urllib.request, "urlopen", fake_urlopen)
    return captured


class _FakeKernel32:
    def __init__(self, free_mb, ok=True):
        self.free_mb = free_mb
        self.ok = ok

    def GlobalMemoryStatusEx(self, ptr):
        status = ctypes.cast(
            ptr, ctypes.POINTER(resources._WindowsMemoryStatusEx)).contents
        assert status.dwLength == ctypes.sizeof(resources._WindowsMemoryStatusEx)
        status.ullAvailPhys = self.free_mb * 1024 * 1024
        return 1 if self.ok else 0


def test_resource_parsers(tmp_path):
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal: 16000000 kB\nMemAvailable: 8388608 kB\n", encoding="utf-8")
    assert resources._linux_ram_mb(meminfo) == 8192
    assert resources.parse_nvidia_smi("6144, 12288\n") == (6144, 12288)
    assert resources.parse_nvidia_smi("N/A, N/A\n") is None


def test_windows_ram_path():
    assert resources._windows_ram_mb(_FakeKernel32(3072)) == 3072
    assert resources._windows_ram_mb(_FakeKernel32(0, ok=False)) is None


def test_generate_sets_resource_limits(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "OLLAMA_RAM_HEADROOM_MB", 512)
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_VRAM_MB", 128)
    monkeypatch.setattr(oc, "OLLAMA_NUM_GPU", None)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(
        ram_free_mb=8192, vram_free_mb=128, vram_total_mb=8192))
    captured = _fake_ollama(
        monkeypatch, tags=(("m", 900),),
        generate_lines=[_line("hello"), _line("", True)])

    out = oc.OllamaClient("http://test", "m")._generate_stream("prompt")

    assert out == "hello"
    body = captured["body"]
    assert body["keep_alive"] == oc.OLLAMA_KEEP_ALIVE
    assert body["options"]["num_predict"] == oc.OLLAMA_NUM_PREDICT
    assert body["options"]["num_ctx"] == 4096
    assert body["options"].get("num_gpu") is None   # 128 MB is the exact GPU threshold


def test_ram_limit_follows_model_size(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "OLLAMA_RAM_HEADROOM_MB", 512)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(ram_free_mb=1500))
    captured = _fake_ollama(monkeypatch, tags=(("m", 2400),))

    with pytest.raises(oc.ResourceGuardError, match="2912 MB free RAM"):
        oc.OllamaClient("http://test", "m")._generate_stream("prompt")

    assert captured["body"] is None                     # no generation request


def test_offline_state_is_not_a_ram_block(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(ram_free_mb=100))

    def offline(req, timeout=None):
        raise oc.urllib.error.URLError("offline")

    monkeypatch.setattr(oc.urllib.request, "urlopen", offline)
    status = oc.OllamaClient("http://test", "m").guard_status()

    assert status.blocked is False
    assert status.ram_required_mb is None
    assert status.loaded is None and status.installed is None
    assert "RAM check is skipped" in status.reason


def test_missing_model_is_not_a_ram_block(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(ram_free_mb=100))
    captured = _fake_ollama(
        monkeypatch, tags=(), generate_lines=[_line("missing")])

    out = oc.OllamaClient("http://test", "m")._generate_stream("prompt")

    assert out == "missing"
    assert captured["body"] is not None                 # Ollama reports the missing model


def test_loaded_model_skips_check_and_cpu_switch(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_NUM_GPU", None)

    def no_snapshot():
        raise AssertionError("a loaded model must not be memory-checked again")

    monkeypatch.setattr(oc, "snapshot", no_snapshot)
    captured = _fake_ollama(
        monkeypatch, loaded=("m",), generate_lines=[_line("hello")])

    out = oc.OllamaClient("http://test", "m")._generate_stream("prompt")

    assert out == "hello"
    assert captured["urls"][0].endswith("/api/ps")       # state check comes first
    assert captured["body"]["options"].get("num_gpu") is None
    assert not any(url.endswith("/api/tags") for url in captured["urls"])


def test_low_vram_uses_cpu_when_not_loaded(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_NUM_GPU", None)
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_VRAM_MB", 128)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(
        ram_free_mb=8192, vram_free_mb=64, vram_total_mb=8192))
    captured = _fake_ollama(
        monkeypatch, tags=(("m", 900),), generate_lines=[_line("hello")])

    oc.OllamaClient("http://test", "m")._generate_stream("prompt")

    assert captured["body"]["options"]["num_gpu"] == 0


def test_answer_is_capped(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MAX_RESPONSE_CHARS", 5)
    _fake_ollama(monkeypatch, loaded=("m",),
                 generate_lines=[_line("abcdefgh"), _line("ij")])

    out = oc.OllamaClient("http://test", "m")._generate_stream("prompt")

    assert out.startswith("abcde")
    assert "gh" not in out
    assert "[GUARD] Answer stopped at 5 characters" in out


def test_unload_releases_model(monkeypatch):
    captured = _fake_ollama(monkeypatch)

    assert oc.OllamaClient("http://test", "m").unload() is True

    body = captured["body"]
    assert body["model"] == "m"
    assert body["keep_alive"] == 0
    assert body["stream"] is False


def test_guard_status_shows_ram_block_and_gpu_choice(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "OLLAMA_RAM_HEADROOM_MB", 512)
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_VRAM_MB", 128)
    monkeypatch.setattr(oc, "OLLAMA_NUM_GPU", None)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(
        ram_free_mb=1500, vram_free_mb=6144, vram_total_mb=8192))
    _fake_ollama(monkeypatch, tags=(("m", 2400),))

    status = oc.OllamaClient("http://test", "m").guard_status()

    assert status.blocked is True
    assert status.ram_free_mb == 1500
    assert status.ram_required_mb == 2912
    assert status.vram_free_mb == 6144
    assert status.mode == "GPU"
    assert "only 1500 MB free" in status.reason


def test_guard_status_shows_cpu_fallback(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_VRAM_MB", 128)
    monkeypatch.setattr(oc, "OLLAMA_NUM_GPU", None)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(
        ram_free_mb=8192, vram_free_mb=64, vram_total_mb=8192))
    _fake_ollama(monkeypatch, tags=(("m", 900),))

    status = oc.OllamaClient("http://test", "m").guard_status()

    assert status.blocked is False
    assert status.mode == "CPU"
    assert status.num_gpu == 0
    assert "64 MB free GPU memory" in status.reason

    # At exactly 128 MB the strict "below" check keeps the GPU.
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(
        ram_free_mb=8192, vram_free_mb=128, vram_total_mb=8192))
    status = oc.OllamaClient("http://test", "m").guard_status()
    assert status.mode == "GPU"
    assert status.num_gpu is None


def test_guard_status_shows_loaded_gpu(monkeypatch):
    monkeypatch.setattr(oc, "OLLAMA_MIN_FREE_RAM_MB", 0)
    monkeypatch.setattr(oc, "OLLAMA_NUM_GPU", None)
    monkeypatch.setattr(oc, "snapshot", lambda: ResourceSnapshot(
        ram_free_mb=100, vram_free_mb=1024, vram_total_mb=8192))
    _fake_ollama(
        monkeypatch, loaded=("m",), loaded_size_mb=900, loaded_vram_mb=900,
        tags=(("m", 900),))

    status = oc.OllamaClient("http://test", "m").guard_status()

    assert status.loaded is True
    assert status.mode == "GPU"
    assert status.blocked is False
    assert "already loaded" in status.reason

    _fake_ollama(
        monkeypatch, loaded=("m",), loaded_size_mb=900, loaded_vram_mb=0,
        tags=(("m", 900),))
    status = oc.OllamaClient("http://test", "m").guard_status()
    assert status.mode == "CPU"


def test_resource_summary_has_guard_values():
    from gui.ai_panel import format_resource_status

    status = oc.GuardStatus(
        model="m", installed=True, loaded=False,
        ram_free_mb=1500, ram_required_mb=2912,
        vram_free_mb=6144, vram_total_mb=8192,
        mode="GPU", blocked=True, reason="not enough RAM",
    )

    text = format_resource_status(status)

    assert "RAM FREE 1500 MB / NEED 2912 MB" in text
    assert "VRAM FREE 6144 MB" in text
    assert "MODE GPU" in text and "BLOCKED" in text
