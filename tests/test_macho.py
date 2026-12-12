"""Mach-O-Analyzer: Signatur, verdächtige Dylibs, ausführbarer Stack, Fat."""
import struct
from types import SimpleNamespace

from engines.analyzers.macho import MachOAnalyzer

LC_LOAD_DYLIB = 0xc
LC_CODE_SIGNATURE = 0x1d


def _cmd(cmd, payload=b""):
    size = 8 + len(payload)
    size = (size + 7) & ~7
    return struct.pack("<II", cmd, size) + payload.ljust(size - 8, b"\0")


def _dylib(path):
    raw = (path.encode("utf-8") if isinstance(path, str) else path) + b"\0"
    # name offset is relative to the command start: 8 header + 16 fields
    return _cmd(LC_LOAD_DYLIB, struct.pack("<IIII", 24, 0, 0, 0) + raw)


def _thin(dylib=b"/tmp/evil.dylib", signed=True, flags=0):
    cmds = [_dylib(dylib)] if dylib else []
    if signed:
        cmds.append(_cmd(LC_CODE_SIGNATURE, struct.pack("<II", 0, 0)))
    body = b"".join(cmds)
    header = struct.pack("<IiiIIIII", 0xfeedfacf, 0x0100000c, 0, 2,
                         len(cmds), len(body), flags, 0)
    return header + body


def test_applies_to_both_subtypes():
    a = MachOAnalyzer()
    assert a.applies(SimpleNamespace(subtype="macho"))
    assert a.applies(SimpleNamespace(subtype="macho_fat"))
    assert not a.applies(SimpleNamespace(subtype="pe"))
    assert a.name == "macho"


def test_signed_binary_with_temp_dylib(tmp_path):
    p = tmp_path / "sample.bin"
    p.write_bytes(_thin(dylib=b"/tmp/evil.dylib", signed=True))
    res = MachOAnalyzer().run(SimpleNamespace(path=str(p), subtype="macho"))
    d = res["data"]
    assert d["arch"] == "arm64"
    assert d["filetype"] == "execute"
    assert d["signed"] is True
    assert "/tmp/evil.dylib" in d["dylibs"]
    codes = {f["code"] for f in res["findings"]}
    assert "macho_suspicious_dylib" in codes
    assert "macho_unsigned" not in codes
    assert any(f["severity"] == "CRIT" for f in res["findings"])


def test_unsigned_binary_and_exec_stack(tmp_path):
    p = tmp_path / "unsigned.bin"
    p.write_bytes(_thin(dylib=b"@rpath/libz.dylib", signed=False, flags=0x20000))
    res = MachOAnalyzer().run(SimpleNamespace(path=str(p), subtype="macho"))
    codes = {f["code"] for f in res["findings"]}
    assert "macho_unsigned" in codes
    assert "macho_exec_stack" in codes
    assert res["data"]["signed"] is False


def test_fat_binary(tmp_path):
    thin = _thin(dylib=b"/usr/lib/libSystem.B.dylib", signed=True)
    fat = struct.pack(">II", 0xcafebabe, 1)
    fat += struct.pack(">IIIII", 0x0100000c, 0, 0x100, len(thin), 0)
    fat += b"\0" * (0x100 - len(fat)) + thin
    p = tmp_path / "fat.bin"
    p.write_bytes(fat)
    res = MachOAnalyzer().run(SimpleNamespace(path=str(p), subtype="macho_fat"))
    d = res["data"]
    assert d["fat"] is True
    assert d["fat_slices"] and d["fat_slices"][0]["arch"].startswith("arm64")
    assert d["signed"] is True
    assert "macho_fat" in {f["code"] for f in res["findings"]}


def test_malformed_binary_never_raises(tmp_path):
    p = tmp_path / "bad.bin"
    p.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 8)
    res = MachOAnalyzer().run(SimpleNamespace(path=str(p), subtype="macho"))
    assert res["data"]["error"]
    assert "macho_parse_error" in {f["code"] for f in res["findings"]}
