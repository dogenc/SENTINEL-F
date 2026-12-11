"""7z-, ISO-9660- und RAR-Unterstützung — nur synthetische, harmlose Dateien."""
import io
import struct
import zipfile
import zlib

import py7zr

from core.filetype import identify
from engines import payloads
from tests.helpers import analyze, codes

SECTOR = 2048


# ─── Hilfsfunktionen: 7z ────────────────────────────────────────────────────
def _sevenz(path, files):
    with py7zr.SevenZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(data, name)
    return path


# ─── Hilfsfunktionen: ISO-9660 ──────────────────────────────────────────────
def _iso_rec(name, lba, size, flags):
    rlen = 33 + len(name)
    if rlen % 2:
        rlen += 1
    rec = bytearray(rlen)
    rec[0] = rlen
    struct.pack_into("<I", rec, 2, lba)
    struct.pack_into(">I", rec, 6, lba)
    struct.pack_into("<I", rec, 10, size)
    struct.pack_into(">I", rec, 14, size)
    rec[18:25] = bytes([126, 1, 1, 0, 0, 0, 0])
    rec[25] = flags
    rec[28:32] = b"\x01\x00\x00\x01"
    rec[32] = len(name)
    rec[33:33 + len(name)] = name
    return bytes(rec)


def _build_iso(path, files):
    """Minimales ISO-9660 mit einer Wurzel und Dateien ab Sektor 20."""
    root_lba = 18
    root = bytearray()
    root += _iso_rec(b"\x00", root_lba, SECTOR, 2)
    root += _iso_rec(b"\x01", root_lba, SECTOR, 2)
    for i, (name, data) in enumerate(files.items()):
        root += _iso_rec(name.encode("ascii"), 20 + i, len(data), 0)
    assert len(root) <= SECTOR
    root += b"\x00" * (SECTOR - len(root))

    img = bytearray(SECTOR * 20)
    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    struct.pack_into("<I", pvd, 80, 20)
    struct.pack_into(">I", pvd, 84, 20)
    struct.pack_into("<H", pvd, 128, SECTOR)
    struct.pack_into(">H", pvd, 130, SECTOR)
    pvd[156:156 + 34] = _iso_rec(b"\x00", root_lba, SECTOR, 2)
    img[16 * SECTOR:17 * SECTOR] = pvd
    term = bytearray(SECTOR)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1
    img[17 * SECTOR:18 * SECTOR] = term
    img[18 * SECTOR:19 * SECTOR] = root
    for i, data in enumerate(files.values()):
        off = (20 + i) * SECTOR
        need = off + len(data)
        if len(img) < need:
            img += bytes(need - len(img))
        img[off:off + len(data)] = data
    path.write_bytes(bytes(img))
    return path


# ─── Hilfsfunktionen: RAR4 / RAR5 ───────────────────────────────────────────
def _vint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _rar5_block(htype, flags, body=b"", data=b"", extra=b""):
    common = _vint(htype) + _vint(flags)
    if flags & 1:
        common += _vint(len(extra))
    if flags & 2:
        common += _vint(len(data))
    payload = common + body
    header = _vint(len(payload) + len(extra)) + payload + extra
    crc = zlib.crc32(header) & 0xFFFFFFFF
    return struct.pack("<I", crc) + header + data


def _build_rar5(files, encrypted=False):
    out = bytearray(b"Rar!\x1a\x07\x01\x00")
    out += _rar5_block(1, 0)                      # Haupt-Header
    for name, data in files.items():
        extra = b""
        flags = 2
        if encrypted:
            rec = _vint(1) + _vint(0)             # Typ 1 = Verschlüsselung
            extra = _vint(len(rec)) + rec
            flags |= 1
        body = (_vint(0) + _vint(len(data)) + _vint(0) + _vint(0) + _vint(0)
                + _vint(len(name.encode())) + name.encode())
        out += _rar5_block(2, flags, body, data, extra)
    out += _rar5_block(5, 0)                      # Ende
    return bytes(out)


def _rar4_block(htype, hflags, body=b"", data=b""):
    head = struct.pack("<BHH", htype, hflags, 7 + len(body)) + body
    crc = zlib.crc32(head) & 0xFFFF
    return struct.pack("<H", crc) + head + data


def _build_rar4(files, encrypted=False):
    out = bytearray(b"Rar!\x1a\x07\x00")
    out += _rar4_block(0x73, 0)                   # Haupt-Header
    for name, data in files.items():
        raw = name.encode()
        body = struct.pack("<IIBIIBBHI", len(data), len(data), 0,
                           zlib.crc32(data) & 0xFFFFFFFF, 0, 20, 0x30, len(raw), 0x20) + raw
        out += _rar4_block(0x74, 0x04 if encrypted else 0, body, data)
    out += _rar4_block(0x7B, 0)                   # Ende
    return bytes(out)


# ─── 7z ─────────────────────────────────────────────────────────────────────
def test_7z_lists_entries_and_flags_executable(tmp_path):
    p = _sevenz(tmp_path / "a.7z", {"setup.exe": b"MZ" + b"\x00" * 100, "notes.txt": b"hi" * 100})
    data, f = analyze(p, only={"archive"})
    assert "archive_executable" in codes(f)
    assert data["archive"]["stats"]["entries"] == 2


def test_7z_nested_zip_is_opened(tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("../../evil.txt", b"x")
    p = _sevenz(tmp_path / "nested.7z", {"inner.zip": inner.getvalue()})
    data, f = analyze(p, only={"archive"})
    assert "path_traversal" in codes(f)
    assert "nested_archives" in codes(f)
    assert data["archive"]["stats"]["max_depth"] >= 1


def test_7z_bomb_ratio_detected(tmp_path):
    p = _sevenz(tmp_path / "bomb.7z", {"zeros.bin": b"\x00" * (2 << 20)})
    data, f = analyze(p, only={"archive"})
    assert "zip_bomb" in codes(f)
    assert data["archive"]["stats"]["declared_ratio"] > 1000


def test_corrupt_7z_does_not_crash(tmp_path):
    p = tmp_path / "broken.7z"
    p.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64)
    data, f = analyze(p, only={"archive"})
    assert "archive_corrupt" in codes(f)
    assert "_error" not in data["archive"]


# ─── ISO ────────────────────────────────────────────────────────────────────
def test_iso_lists_files_and_flags_executable(tmp_path):
    p = _build_iso(tmp_path / "disk.iso", {"EVIL.EXE;1": b"MZ" + b"\x00" * 64,
                                           "README.TXT;1": b"hello iso"})
    data, f = analyze(p, only={"archive"})
    assert "archive_executable" in codes(f)
    assert "container_executable" in codes(f)
    names = {e["name"] for e in data["archive"]["entries"]}
    assert {"EVIL.EXE", "README.TXT"} <= names


def test_iso_payload_is_extracted(tmp_path):
    p = _build_iso(tmp_path / "payload.iso", {"SETUP.EXE;1": b"MZ" + b"\x00" * 128})
    kids = payloads.extract(p, identify(p), {})
    assert any(name == "SETUP.EXE" and data.startswith(b"MZ") for _src, name, data in kids)


def test_corrupt_iso_does_not_crash(tmp_path):
    p = tmp_path / "broken.iso"
    img = bytearray(SECTOR * 17)
    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1                    # Wurzelverzeichnis fehlt absichtlich
    img[16 * SECTOR:17 * SECTOR] = pvd
    p.write_bytes(bytes(img))
    data, f = analyze(p, only={"archive"})
    assert "archive_corrupt" in codes(f)
    assert "_error" not in data["archive"]


# ─── RAR (nur Namen, kein Entpacken) ────────────────────────────────────────
def test_rar5_lists_names_without_extracting(tmp_path):
    p = tmp_path / "a.rar"
    p.write_bytes(_build_rar5({"evil.exe": b"MZ" + b"\x00" * 100, "doc.txt": b"hello"}))
    data, f = analyze(p, only={"archive"})
    assert "archive_executable" in codes(f)
    assert "archive_scan_incomplete" in codes(f)
    assert {e["name"] for e in data["archive"]["entries"]} >= {"evil.exe", "doc.txt"}
    assert data["archive"]["stats"]["measurement_complete"] is False


def test_rar4_lists_names_and_encryption(tmp_path):
    p = tmp_path / "old.rar"
    p.write_bytes(_build_rar4({"evil.exe": b"MZ" + b"\x00" * 100}, encrypted=True))
    data, f = analyze(p, only={"archive"})
    assert "archive_executable" in codes(f)
    assert data["archive"]["stats"]["encrypted"] == 1


def test_corrupt_rar_does_not_crash(tmp_path):
    p = tmp_path / "broken.rar"
    p.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"\xff" * 64)
    data, f = analyze(p, only={"archive"})
    assert "archive_corrupt" in codes(f)
    assert "_error" not in data["archive"]
