import io
import sqlite3
import struct
import zlib

import pytest

from core import case_log
from core.history import HistoryDB, SCHEMA, SCHEMA_VERSION
from engines.analyzers.artifacts import capture, minidump, volume


def test_packet_boundaries():
    head = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    frame = bytes(12) + b"\x08\x00\x45" + bytes(8) + b"\x06" + bytes(10)
    data = head + struct.pack("<IIII", 10, 0, 34, 34) + frame
    report = capture(io.BytesIO(data), len(data))
    assert report["protocols"] == {"IPv4 / TCP": 1}
    assert capture(io.BytesIO(data[:-1]), len(data)-1)["packets"] == 0
    assert capture(io.BytesIO(data[:25]), 25)["coverage"] == "short packet header"


def test_minidump_directory():
    data = struct.pack("<4sIIIIIQIII", b"MDMP", 0xa793, 1, 32, 0, 100, 0, 7, 4, 44) + bytes(4)
    assert minidump(io.BytesIO(data), len(data))["streams"][0]["kind"] == "system info"
    with pytest.raises(ValueError):
        minidump(io.BytesIO(data), len(data)-1)


def test_fat_root_candidates():
    image = bytearray(1536)
    image[510:512] = b"\x55\xaa"
    image[54:62] = b"FAT12   "
    struct.pack_into("<HBHBH", image, 11, 512, 1, 1, 1, 16)
    image[22] = 1
    image[1024] = image[1056] = 0xe5
    image[1067] = 15
    assert volume(io.BytesIO(image), len(image))["deleted_candidates"] == 1


def test_primary_partition_checks():
    image = bytearray(2048)
    image[510:512] = b"\x55\xaa"
    image[450] = 7
    assert volume(io.BytesIO(image), len(image))["format"] == "MBR"
    image[450] = 0xee
    image[512:520] = b"EFI PART"
    image[524] = 92
    struct.pack_into("<QIII", image, 584, 2, 1, 128, zlib.crc32(bytes(128)))
    struct.pack_into("<I", image, 528, zlib.crc32(image[512:604]))
    assert volume(io.BytesIO(image), len(image))["format"] == "GPT"
    image[1024] = 1
    with pytest.raises(ValueError, match="CRC"):
        volume(io.BytesIO(image), len(image))


@pytest.fixture
def case(tmp_path):
    path = tmp_path / "cases.sqlite"
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    con.close()
    db = HistoryDB(path)
    cid = db.create_case("alpha")
    with db._conn() as con:
        con.execute("INSERT INTO analyses(case_id,analyzed_at,result_json) VALUES(?,?,?)",
                    (cid, "today", '{"path":"private"}'))
    return db, db.list_analyses()[0]


def test_note_integrity(case):
    db, row = case
    for note in ("first", "second"):
        case_log.append(db, row, "Examiner", note)
    data = case_log.manifest(db, row["case_id"])
    assert data["journal_head"] == data["journal"][-1]["digest"]
    assert b"private" not in case_log.encode(data)
    with db._conn() as con:
        con.execute("UPDATE case_log SET digest='bad' WHERE id=1")
    with pytest.raises(ValueError, match="mismatch"):
        case_log.manifest(db, row["case_id"])


def test_reassigned_case(case):
    db, row = case
    db.assign([row["id"]], None)
    with pytest.raises(ValueError, match="assigned"):
        case_log.append(db, row, "Examiner", "stale")


def test_signed_export(case, tmp_path, monkeypatch):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    import zipfile
    from core import signing
    sign, verify = signing.sign_file, signing.verify_file
    keys = tmp_path / "keys"
    monkeypatch.setattr(signing, "sign_file", lambda p, signer: sign(p, signer=signer, key_dir=keys))
    monkeypatch.setattr(signing, "verify_file", lambda p: verify(p, key_dir=keys))
    db, row = case
    dest = tmp_path / "case.zip"
    case_log.export_case(db, row["case_id"], dest, "Examiner")
    with zipfile.ZipFile(dest) as z:
        assert set(z.namelist()) == {"manifest.json", "manifest.json.sig"}
        for name in z.namelist():
            (tmp_path / name).write_bytes(z.read(name))
    assert signing.verify_file(tmp_path / "manifest.json")["valid"]
