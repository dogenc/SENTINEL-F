"""Plattformunabhängige Teile des AppContainer-Betriebs (Staging, Pfad-Rückabbildung)."""
import json

import pytest

from core import appcontainer as ac
from core import sandbox


def test_stage_file_copies_evidence_without_touching_it(tmp_path):
    src = tmp_path / "Beweis.docx"
    src.write_bytes(b"PK\x03\x04 evidence")
    before = src.stat()
    job = tmp_path / "job"
    job.mkdir()
    dst = ac.stage_file(str(src), job)
    assert dst.endswith("Beweis.docx") and "input" in dst
    assert open(dst, "rb").read() == src.read_bytes()
    after = src.stat()
    assert (before.st_mtime_ns, before.st_mode) == (after.st_mtime_ns, after.st_mode)


def test_remap_paths_restores_original_locations():
    orig = r"C:\Users\A\Downloads\Rechnung.pdf"
    copy = r"C:\Users\A\AppData\LocalLow\DGKN_Sentinel\jobs\x\input\Rechnung.pdf"
    text = json.dumps({"file": {"path": copy}, "report": {"note": f"read {copy}"}})
    out = json.loads(sandbox.remap_paths(text, {orig: copy}))
    assert out["file"]["path"] == orig and out["report"]["note"] == f"read {orig}"


def test_read_paths_cover_python_and_program():
    paths = [str(p) for p in ac.read_paths()]
    import sys
    from pathlib import Path
    assert any(Path(sys.base_prefix).resolve() == Path(p).resolve() for p in paths)
    assert any(Path(p).resolve() == Path(__file__).resolve().parent.parent for p in paths)


def test_setting_exists():
    from config.settings import SANDBOX_BLOCK_NETWORK
    assert SANDBOX_BLOCK_NETWORK is True


def test_worker_gets_no_access_to_history_or_keys():
    """Freigaben nur für Code – nicht data/ (Verlauf), reports/, .cache/ oder local_secrets.py."""
    from pathlib import Path
    root = Path(ac.__file__).resolve().parent.parent
    paths = {Path(p).resolve() for p in ac.read_paths()}
    for forbidden in ("data", "reports", ".cache", "config/local_secrets.py", "gui"):
        assert (root / forbidden).resolve() not in paths
    assert (root / "engines").resolve() in paths and (root / "main.py").resolve() in paths


# ─── Härtung: Eingaben, Umgebung, Ausgaben ───────────────────────────────────
def test_validate_input_accepts_regular_file(tmp_path):
    p = tmp_path / "Beweis.bin"
    p.write_bytes(b"1234")
    info = sandbox.validate_input(p)
    assert info == {"kind": "file", "size": 4, "entries": 1}


def test_validate_input_rejects_symlink(tmp_path):
    target = tmp_path / "target.bin"
    target.write_bytes(b"x")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks sind in dieser Umgebung nicht verfügbar")
    with pytest.raises(sandbox.SandboxInputError):
        sandbox.validate_input(link)


def test_validate_input_rejects_link_inside_folder(tmp_path):
    target = tmp_path / "target.bin"
    target.write_bytes(b"x")
    folder = tmp_path / "folder"
    folder.mkdir()
    link = folder / "link.bin"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks sind in dieser Umgebung nicht verfügbar")
    with pytest.raises(sandbox.SandboxInputError):
        sandbox.validate_input(folder, allow_dir=True)


def test_validate_input_rejects_oversized_file(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "MAX_STAGE_BYTES", 2)
    p = tmp_path / "big.bin"
    p.write_bytes(b"123")
    with pytest.raises(sandbox.SandboxInputError):
        sandbox.validate_input(p)


def test_validate_input_rejects_drive_root(tmp_path):
    from pathlib import Path
    with pytest.raises(sandbox.SandboxInputError):
        sandbox.validate_input(Path(tmp_path.anchor), allow_dir=True)


def test_validate_input_rejects_too_many_entries(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "MAX_STAGE_ENTRIES", 2)
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "a").write_bytes(b"a")
    (folder / "b").write_bytes(b"b")
    with pytest.raises(sandbox.SandboxInputError):
        sandbox.validate_input(folder, allow_dir=True)


def test_stage_file_copies_folder_safely(tmp_path):
    from pathlib import Path
    src = tmp_path / "mailbox"
    src.mkdir()
    (src / "a.eml").write_text("Subject: test\n\nbody", encoding="utf-8")
    job = tmp_path / "job"
    job.mkdir()
    dst = ac.stage_file(str(src), job)
    assert (Path(dst) / "a.eml").read_text(encoding="utf-8") == "Subject: test\n\nbody"


def test_stage_file_gives_each_file_a_unique_name(tmp_path):
    from pathlib import Path
    d1 = tmp_path / "one"
    d2 = tmp_path / "two"
    d1.mkdir()
    d2.mkdir()
    (d1 / "same.txt").write_text("one", encoding="utf-8")
    (d2 / "same.txt").write_text("two", encoding="utf-8")
    job = tmp_path / "job"
    job.mkdir()
    a = ac.stage_file(str(d1 / "same.txt"), job)
    b = ac.stage_file(str(d2 / "same.txt"), job)
    assert a != b
    assert Path(a).read_text(encoding="utf-8") == "one"
    assert Path(b).read_text(encoding="utf-8") == "two"


def test_stage_file_rejects_symlink(tmp_path):
    target = tmp_path / "target.bin"
    target.write_bytes(b"x")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks sind in dieser Umgebung nicht verfügbar")
    job = tmp_path / "job"
    job.mkdir()
    with pytest.raises(sandbox.SandboxInputError):
        ac.stage_file(str(link), job)


def test_stage_file_rejects_oversized_file(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "MAX_STAGE_BYTES", 2)
    p = tmp_path / "big.bin"
    p.write_bytes(b"123")
    job = tmp_path / "job"
    job.mkdir()
    with pytest.raises(sandbox.SandboxInputError):
        ac.stage_file(str(p), job)


def test_worker_environment_has_no_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("DGKN_ARTEX_URL", "http://secret.invalid")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
    monkeypatch.setenv("HTTPS_PROXY", "http://user:pass@proxy.invalid")
    env = sandbox.worker_env(tmp_path)
    assert "DGKN_ARTEX_URL" not in env
    assert "OPENAI_API_KEY" not in env
    assert "HTTPS_PROXY" not in env
    assert env["TEMP"] == str(tmp_path / "tmp")
    assert env["TMP"] == str(tmp_path / "tmp")
    assert env["QT_QPA_PLATFORM"] == "offscreen"


def test_read_text_limited_rejects_oversize(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("abc", encoding="utf-8")
    assert sandbox._read_text_limited(p, 3) == "abc"
    with pytest.raises(OSError):
        sandbox._read_text_limited(p, 2)


def test_capped_log_stops_at_limit(tmp_path):
    from engines import sandbox_worker as sw
    p = tmp_path / "worker.log"
    with open(p, "w", encoding="utf-8") as f:
        log = sw._CappedLog(f, 5)
        log.write("123456789")
        log.flush()
    assert p.read_text(encoding="utf-8") == "12345"


def test_progress_writer_stops_at_limit(tmp_path, monkeypatch):
    from engines import sandbox_worker as sw
    monkeypatch.setattr(sw, "MAX_PROGRESS_BYTES", 120)
    progress = sw._progress_writer(tmp_path)
    for i in range(100):
        progress("Schritt", i)
    size = (tmp_path / "progress.jsonl").stat().st_size
    assert 0 < size <= 120


def test_safe_rmtree_does_not_follow_links(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "keep.txt"
    keep.write_text("keep", encoding="utf-8")
    job = tmp_path / "job"
    job.mkdir()
    (job / "local.txt").write_text("local", encoding="utf-8")
    link = job / "link"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks sind in dieser Umgebung nicht verfügbar")
    sandbox._safe_rmtree(job)
    assert not job.exists()
    assert keep.read_text(encoding="utf-8") == "keep"
