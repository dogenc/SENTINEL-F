"""Ghidra bridge: detection, verified download/unpack, export bundle, panel."""
import hashlib
import json
import os
import zipfile
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from core import ghidra


def fake_ghidra(root: Path, version="12.2", release="12.2") -> Path:
    home = root / f"ghidra_{release}_PUBLIC"
    (home / "support").mkdir(parents=True)
    (home / "Ghidra").mkdir()
    (home / "Ghidra" / "application.properties").write_text(
        f"application.version={version}\napplication.release.name=Ghidra_{release}_build\n",
        encoding="utf-8")
    (home / "ghidraRun").write_text("#!/bin/sh\n", encoding="utf-8")
    (home / "ghidraRun.bat").write_text("@echo off\n", encoding="utf-8")
    return home


def sample_result(tmp_path) -> dict:
    p = tmp_path / "sample.exe"
    p.write_bytes(b"MZ" + b"\x00" * 64)
    sha = hashlib.sha256(p.read_bytes()).hexdigest()
    return {
        "kind": "executable",
        "file": {"name": p.name, "size": p.stat().st_size, "path": str(p)},
        "hashes": {"md5": "a" * 32, "sha1": "b" * 40, "sha256": sha},
        "filetype": {"description": "Windows PE"},
        "score": {"level": "HIGH RISK", "score": 72, "total_signals": 3, "findings": [
            {"severity": "CRIT", "code": "pe_injection_apis", "desc": "Injection APIs",
             "source": "pe", "weight": 35},
            {"severity": "WARN", "code": "pe_packed", "desc": "Packed", "source": "pe",
             "weight": 15},
        ]},
        "threat": {"headline": "Program with injection capability", "critical": 1, "warnings": 1},
        "report": {"analyzers": {
            "pe": {"machine": "x64", "type": "EXE", "subsystem": "Windows GUI",
                   "entrypoint": "0x1000", "sections": [{"name": ".text", "entropy": 7.9}],
                   "imports": {"kernel32.dll": ["CreateFileW", "VirtualAlloc"]},
                   "api_capabilities": {"injection": {"desc": "Injection",
                                                     "apis": ["virtualalloc"]}}},
            "baseline": {"iocs": {"ipv4": ["203.0.113.9"], "domain": ["bad.example"]}},
        }},
    }


# ── detection ────────────────────────────────────────────────────────────────
def test_looks_like_ghidra_and_version(tmp_path):
    home = fake_ghidra(tmp_path)
    assert ghidra.looks_like_ghidra(home)
    assert ghidra.ghidra_version(home) == "12.2"
    assert not ghidra.looks_like_ghidra(tmp_path / "nothing")


def test_find_ghidra_prefers_newer_install(tmp_path):
    old = fake_ghidra(tmp_path / "old", version="11.4", release="11.4")
    new = fake_ghidra(tmp_path / "new", version="12.2", release="12.2")
    found = ghidra.find_ghidra(extra=[old, new])
    assert found == new.resolve()


@pytest.mark.parametrize("text,expected", [
    ('openjdk version "25.0.5.1" 2026-11-20', 25),
    ('openjdk version "25" 2026-09-15', 25),
    ('openjdk version "1.8.0_402"', 8),
    ('java version "17.0.9" 2024-01-01', 17),
    ("", 0),
    ("not java", 0),
])
def test_java_major(text, expected):
    assert ghidra.java_major(text) == expected


def test_detect_ready(tmp_path, monkeypatch):
    home = fake_ghidra(tmp_path)
    java = fake_java(tmp_path)
    monkeypatch.setattr(ghidra, "_run_java",
                        lambda exe: (True, 'openjdk version "25.0.5" 2026-11-20'))
    status = ghidra.detect(ghidra_home=home, java_exe=java)
    assert status["state"] == "ready"
    assert status["java"]["jdk"] is True
    assert status["ghidra"]["version"] == "12.2"
    assert status["java"]["major"] == 25
    assert status["links"]["ghidra"].startswith("https://github.com/NationalSecurityAgency/ghidra")


def fake_java(tmp_path, jdk=True, version="25.0.5"):
    bin_dir = tmp_path / "jdk" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    name = "java.exe" if os.name == "nt" else "java"
    exe = bin_dir / name
    exe.write_text("")
    if jdk:
        (bin_dir / ("javac.exe" if os.name == "nt" else "javac")).write_text("")
    return exe


def test_find_java_below_an_unpacked_archive(tmp_path, monkeypatch):
    name = "java.exe" if os.name == "nt" else "java"
    bin_dir = tmp_path / "jdk" / "jdk-25.0.5+2" / "bin"
    bin_dir.mkdir(parents=True)
    exe = bin_dir / name
    exe.write_text("", encoding="utf-8")
    (bin_dir / ("javac.exe" if os.name == "nt" else "javac")).write_text("")
    # A stub cannot run on every OS: Windows will not execute a script as .exe.
    monkeypatch.setattr(ghidra, "_run_java",
                        lambda path: (True, 'openjdk version "25.0.5" 2026-11-20'))
    found = ghidra.find_java(extra=[tmp_path / "jdk"])
    assert found is not None
    assert found["exe"] == str(exe.resolve())
    assert found["major"] == 25
    assert found["jdk"] is True
    assert found["home"].endswith("jdk-25.0.5+2")


def test_detect_reports_old_java(tmp_path, monkeypatch):
    home = fake_ghidra(tmp_path)
    java = fake_java(tmp_path)
    monkeypatch.setattr(ghidra, "_run_java",
                        lambda exe: (True, 'openjdk version "17.0.2" 2024-01-16'))
    status = ghidra.detect(ghidra_home=home, java_exe=java)
    assert status["state"] == "java"
    assert "17" in status["detail"]


def test_detect_reports_a_jre(tmp_path, monkeypatch):
    home = fake_ghidra(tmp_path)
    java = fake_java(tmp_path, jdk=False)
    monkeypatch.setattr(ghidra, "_run_java",
                        lambda exe: (True, 'openjdk version "25.0.5" 2026-11-20'))
    status = ghidra.detect(ghidra_home=home, java_exe=java)
    assert status["state"] == "java"
    assert "JRE" in status["detail"]


def test_launcher_command_quotes_a_windows_path():
    run = r"C:\Users\John Doe\AppData\Local\DGKN-FileForensic\tools\ghidraRun.bat"
    cmd = ghidra._launcher_command(run, windows=True)
    assert cmd[:3] == ["cmd", "/s", "/c"]
    assert cmd[3] == f'""{run}""'
    assert ghidra._launcher_command("/opt/ghidra/ghidraRun", windows=False) == [
        "/opt/ghidra/ghidraRun"]


def test_detect_without_ghidra(monkeypatch):
    monkeypatch.setattr(ghidra, "find_ghidra", lambda *a, **k: None)
    monkeypatch.setattr(ghidra, "find_java", lambda *a, **k: None)
    status = ghidra.detect()
    assert status["state"] == "missing"
    assert status["ghidra"] is None


def test_detect_finds_ghidra_from_marker(tmp_path, monkeypatch):
    home = fake_ghidra(tmp_path)
    marker = tmp_path / "ghidra.json"
    marker.write_text(json.dumps({"ghidra_home": str(home)}), encoding="utf-8")
    monkeypatch.setattr(ghidra, "marker_path", lambda: marker)
    monkeypatch.setattr(ghidra, "tool_root", lambda: tmp_path / "tools")
    monkeypatch.setattr(ghidra, "_path_candidate", lambda: None)
    monkeypatch.setattr(ghidra, "_system_candidates", lambda: [])
    assert ghidra.find_ghidra() == home.resolve()


# ── download / unpack ────────────────────────────────────────────────────────
def test_download_checks_sha256(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"abc" * 1000)
    good = hashlib.sha256(src.read_bytes()).hexdigest()
    dest = tmp_path / "out.bin"
    ghidra._download(src.as_uri(), dest, sha256=good, size=3000)
    assert dest.read_bytes() == src.read_bytes()


def test_download_deletes_a_bad_file(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"abc")
    with pytest.raises(ghidra.GhidraError, match="SHA-256"):
        ghidra._download(src.as_uri(), tmp_path / "out.bin", sha256="0" * 64)
    assert not (tmp_path / "out.bin").exists()


def test_safe_extract_rejects_path_traversal(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../evil.txt", "x")
    with pytest.raises(ghidra.GhidraError, match="unsafe path"):
        ghidra.safe_extract(archive, tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_safe_extract_reads_tar_gz(tmp_path):
    import tarfile
    archive = tmp_path / "jdk.tar.gz"
    payload = b"#!/bin/sh\n"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("jdk-25/bin/java")
        info.size = len(payload)
        info.mode = 0o755
        import io
        tf.addfile(info, io.BytesIO(payload))
    out = ghidra.safe_extract(archive, tmp_path / "out")
    target = out / "jdk-25" / "bin" / "java"
    assert target.read_bytes() == payload


def test_safe_extract_rejects_a_tar_link(tmp_path):
    import tarfile
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    with pytest.raises(ghidra.GhidraError, match="link"):
        ghidra.safe_extract(archive, tmp_path / "out")


def test_safe_extract_copies_a_relative_tar_link(tmp_path):
    import io
    import tarfile
    archive = tmp_path / "jdk.tar.gz"
    payload = b"license text\n"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("jdk-25/legal/LICENSE")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
        link = tarfile.TarInfo("jdk-25/legal/ADDITIONAL_LICENSE_INFO")
        link.type = tarfile.SYMTYPE
        link.linkname = "LICENSE"
        tf.addfile(link)
    out = ghidra.safe_extract(archive, tmp_path / "out")
    target = out / "jdk-25" / "legal" / "ADDITIONAL_LICENSE_INFO"
    assert target.read_bytes() == payload
    assert not target.is_symlink()


def test_safe_extract_copies_a_tar_hardlink(tmp_path):
    import io
    import tarfile
    archive = tmp_path / "jdk.tar.gz"
    payload = b"license text\n"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("jdk-25/legal/LICENSE")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
        link = tarfile.TarInfo("jdk-25/legal/COPY")
        link.type = tarfile.LNKTYPE
        link.linkname = "jdk-25/legal/LICENSE"
        tf.addfile(link)
    out = ghidra.safe_extract(archive, tmp_path / "out")
    target = out / "jdk-25" / "legal" / "COPY"
    assert target.read_bytes() == payload
    assert not target.is_symlink()


def test_safe_extract_rejects_a_tar_link_that_escapes(tmp_path):
    import tarfile
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        link = tarfile.TarInfo("jdk-25/legal/ESCAPE")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../../etc/passwd"
        tf.addfile(link)
    with pytest.raises(ghidra.GhidraError, match="unsafe link"):
        ghidra.safe_extract(archive, tmp_path / "out")
    assert not (tmp_path / "etc" / "passwd").exists()


def test_safe_extract_writes_files(tmp_path):
    archive = tmp_path / "ok.zip"
    info = zipfile.ZipInfo("ghidra_12.2_PUBLIC/ghidraRun")
    info.external_attr = 0o755 << 16
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(info, "#!/bin/sh\n")
    out = ghidra.safe_extract(archive, tmp_path / "out")
    target = out / "ghidra_12.2_PUBLIC" / "ghidraRun"
    assert target.read_text() == "#!/bin/sh\n"
    if os.name != "nt":
        assert os.access(target, os.X_OK)


# ── full install with local archives ───────────────────────────────────────
def fake_ghidra_zip(tmp_path, extra=None) -> Path:
    archive = tmp_path / "ghidra_fake.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("ghidra_12.2_PUBLIC/support/", "")
        zf.writestr("ghidra_12.2_PUBLIC/Ghidra/", "")
        zf.writestr("ghidra_12.2_PUBLIC/Ghidra/application.properties",
                    "application.version=12.2\n")
        zf.writestr("ghidra_12.2_PUBLIC/ghidraRun", "#!/bin/sh\n")
        zf.writestr("ghidra_12.2_PUBLIC/ghidraRun.bat", "@echo off\n")
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return archive


def fake_jdk_tar(tmp_path) -> Path:
    import io
    import tarfile
    archive = tmp_path / "jdk_fake.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        folder = tarfile.TarInfo("jdk-25.0.5+2")
        folder.type = tarfile.DIRTYPE
        folder.mode = 0o755
        tf.addfile(folder)
        for name in ("java", "javac"):
            binary = tarfile.TarInfo(f"jdk-25.0.5+2/bin/{name}")
            payload = b"#!/bin/sh\n"
            binary.size = len(payload)
            binary.mode = 0o755
            tf.addfile(binary, io.BytesIO(payload))
    return archive


def patch_installer(monkeypatch, tmp_path, ghidra_zip, jdk_tar):
    tools = tmp_path / "tools"
    marker = tmp_path / "data" / "ghidra.json"
    digest = hashlib.sha256(ghidra_zip.read_bytes()).hexdigest()
    monkeypatch.setattr(ghidra, "tool_root", lambda: tools)
    monkeypatch.setattr(ghidra, "marker_path", lambda: marker)
    monkeypatch.setattr(ghidra, "GHIDRA_ZIP_URL", ghidra_zip.as_uri())
    monkeypatch.setattr(ghidra, "GHIDRA_ZIP_SHA256", digest)
    monkeypatch.setattr(ghidra, "GHIDRA_ZIP_BYTES", ghidra_zip.stat().st_size)
    monkeypatch.setattr(ghidra, "jdk_asset", lambda: {
        "link": jdk_tar.as_uri(), "name": jdk_tar.name,
        "checksum": hashlib.sha256(jdk_tar.read_bytes()).hexdigest(),
        "size": jdk_tar.stat().st_size, "release": "jdk-25.0.5+2"})
    monkeypatch.setattr(ghidra, "_run_java",
                        lambda exe: (True, 'openjdk version "25.0.5" 2026-11-20'))
    monkeypatch.setattr(ghidra, "install_script",
                        lambda home=None: [str(tmp_path / "scripts" / "sentinel_import.py")])
    return tools, marker


def test_install_script_goes_to_the_user_script_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    written = ghidra.install_script()
    target = tmp_path / "ghidra_scripts" / ghidra.SCRIPT_NAME
    assert written == [str(target)]
    assert "SENTINEL-F" in target.read_text(encoding="utf-8")


def test_install_end_to_end_with_local_archives(tmp_path, monkeypatch):
    ghidra_zip, jdk_tar = fake_ghidra_zip(tmp_path), fake_jdk_tar(tmp_path)
    tools, marker = patch_installer(monkeypatch, tmp_path, ghidra_zip, jdk_tar)
    messages = []

    status = ghidra.install(log=messages.append)

    assert status["state"] == "ready"
    assert status["ghidra"]["version"] == "12.2"
    assert (tools / "ghidra_12.2_PUBLIC" / "ghidraRun").exists()
    assert (tools / "jdk" / "jdk-25.0.5+2" / "bin" / "java").exists()
    data = json.loads(marker.read_text(encoding="utf-8"))
    assert data["ghidra_home"].endswith("ghidra_12.2_PUBLIC")
    assert data["java_major"] == 25
    assert data["ghidra_version"] == "12.2"
    assert list((tools / "_download").iterdir()) == []          # zips removed
    assert not list(tools.glob(".staging-*"))                     # no leftovers
    assert any("Free space" in m for m in messages)
    assert any("Setup complete" in m for m in messages)
    assert (tools / "ghidra_12.2_PUBLIC").is_dir()
    assert len(json.loads(marker.read_text(encoding="utf-8"))["ghidra_home"]) > 0


def test_install_leaves_no_partial_tree_on_a_bad_archive(tmp_path, monkeypatch):
    bad = fake_ghidra_zip(tmp_path, extra={"ghidra_12.2_PUBLIC/../../evil.txt": "x"})
    jdk_tar = fake_jdk_tar(tmp_path)
    tools, marker = patch_installer(monkeypatch, tmp_path, bad, jdk_tar)

    with pytest.raises(ghidra.GhidraError, match="unsafe path"):
        ghidra.install()

    assert not (tools / "ghidra_12.2_PUBLIC").exists()
    assert not list(tools.glob(".staging-*"))
    assert not marker.exists()


def test_install_stops_before_download_without_free_space(tmp_path, monkeypatch):
    ghidra_zip, jdk_tar = fake_ghidra_zip(tmp_path), fake_jdk_tar(tmp_path)
    tools, marker = patch_installer(monkeypatch, tmp_path, ghidra_zip, jdk_tar)
    monkeypatch.setattr(ghidra.shutil, "disk_usage",
                        lambda path: type("U", (), {"total": 10, "used": 9, "free": 1})())
    downloads = []
    monkeypatch.setattr(ghidra, "_download", lambda *a, **k: downloads.append(a))

    with pytest.raises(ghidra.GhidraError, match="free disk space"):
        ghidra.install()

    assert downloads == []
    assert not marker.exists()


def test_disk_space_reports_path_and_limit(tmp_path):
    info = ghidra.disk_space(tmp_path / "not-created-yet")
    assert info["path"] == str(tmp_path)
    assert info["required"] == ghidra.INSTALL_NEEDED_BYTES
    assert isinstance(info["ok"], bool)


# ── export ───────────────────────────────────────────────────────────────────
def test_build_manifest_keeps_the_useful_parts(tmp_path):
    manifest = ghidra.build_manifest(sample_result(tmp_path))
    assert manifest["schema"] == "sentinel-f/ghidra-bundle/1"
    assert manifest["verdict"]["level"] == "HIGH RISK"
    assert manifest["file"]["sha256"] == hashlib.sha256(b"MZ" + b"\x00" * 64).hexdigest()
    assert manifest["findings"][0]["code"] == "pe_injection_apis"
    assert manifest["iocs"]["domain"] == ["bad.example"]
    assert manifest["pe"]["imports"]["kernel32.dll"][0] == "CreateFileW"
    assert "not proof" in manifest["notice"]


def test_export_bundle_writes_sample_manifest_and_script(tmp_path):
    result = sample_result(tmp_path)
    dest = tmp_path / "out"
    dest.mkdir()
    info = ghidra.export_bundle(result, dest, sample_path=result["file"]["path"])
    bundle = Path(info["dir"])
    assert bundle.is_dir()
    data = json.loads((bundle / ghidra.MANIFEST_NAME).read_text(encoding="utf-8"))
    assert data["bundle"]["sample"] == "sample/sample.exe"
    assert (bundle / "sample" / "sample.exe").read_bytes() == b"MZ" + b"\x00" * 64
    assert (bundle / ghidra.SCRIPT_NAME).exists()
    assert (bundle / "README.txt").exists()
    assert "Ghidra" in (bundle / "README.txt").read_text(encoding="utf-8")


def test_export_bundle_without_sample_is_report_only(tmp_path):
    result = sample_result(tmp_path)
    dest = tmp_path / "out"
    dest.mkdir()
    info = ghidra.export_bundle(result, dest, sample_path=str(tmp_path / "gone.exe"))
    assert info["sample"] == ""
    assert "report" in (Path(info["dir"]) / ghidra.MANIFEST_NAME).read_text(encoding="utf-8")


def test_bundle_readme_shows_a_zero_score(tmp_path):
    result = sample_result(tmp_path)
    result["score"]["score"] = 0
    text = ghidra._bundle_readme(ghidra.build_manifest(result), True)
    assert "(0/100)" in text
    assert "(?/100)" not in text


def test_export_marks_a_file_that_changed_after_the_analysis(tmp_path):
    result = sample_result(tmp_path)
    result["hashes"]["sha256"] = "0" * 64          # the analysis saw another hash
    dest = tmp_path / "out"
    dest.mkdir()
    info = ghidra.export_bundle(result, dest, sample_path=result["file"]["path"])
    data = json.loads((Path(info["dir"]) / ghidra.MANIFEST_NAME).read_text(encoding="utf-8"))
    assert "changed since the analysis" in data["bundle"]["note"]


def test_export_needs_an_existing_folder(tmp_path):
    with pytest.raises(ghidra.GhidraError):
        ghidra.export_bundle({}, tmp_path / "missing")


def test_ghidra_script_is_valid_python():
    compile(ghidra.GHIDRA_SCRIPT, "sentinel_import.py", "exec")
    assert "sentinel-ghidra.json" in ghidra.GHIDRA_SCRIPT


# ── panel ────────────────────────────────────────────────────────────────────
def test_panel_shows_a_ready_status(tmp_path):
    QtWidgets = pytest.importorskip("PyQt6.QtWidgets")
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])  # noqa: F841
    from gui.ghidra_view import GhidraView

    home = fake_ghidra(tmp_path)
    view = GhidraView(detector=lambda: ghidra.detect(
        ghidra_home=home, java_exe=tmp_path / "java"))
    view._on_detected({"state": "ready", "detail": "ok",
                       "ghidra": {"home": str(home), "version": "12.2"},
                       "java": {"exe": "java", "major": 25},
                       "tools_dir": str(tmp_path / "tools")})
    assert view.lbl_state.text() == "READY"
    assert view.btn_launch.isEnabled()
    assert not view.btn_export.isEnabled()

    view.set_result(sample_result(tmp_path), str(tmp_path / "sample.exe"))
    assert view.btn_export.isEnabled()
    view.reset()
