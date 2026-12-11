"""
Erkennungs-Korpus: Prüfviren und Bomben, alle Muster werden im Speicher gebaut.

Die vollständige EICAR-Zeichenkette wird nie als Datei geschrieben und nie als
Ganzes in den Quelltext gesetzt: Defender würde die Testdatei löschen.
"""
import gzip
import io
import struct
import sys
import tarfile
import zipfile
import zlib

import pytest

from config.settings import SCORE_WEIGHTS
from engines import run_forensic
from engines.analyzers.baseline import detect_test_patterns
from engines.attack import CODE_MAP, TECHNIQUES
from tests.helpers import analyze, codes


def _eicar():
    """68-Byte-Standardprüfmuster, in Teilen zusammengesetzt."""
    return b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _gtube():
    """GTUBE-Testzeile für Spamfilter, in Teilen zusammengesetzt."""
    return b"XJS*C4JDBQADN1.NSBN3*2IDNEN*" + b"GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"


def _found(findings):
    return {f["code"] for f in findings or []}


# ─── Prüfviren ───────────────────────────────────────────────────────────────
def test_eicar_exact_detected_in_memory():
    sample = _eicar()
    assert len(sample) == 68
    assert "test_virus_eicar" in _found(detect_test_patterns(sample))


def test_eicar_embedded_in_text_detected():
    assert "test_virus_eicar" in _found(detect_test_patterns(b"Kopf\n" + _eicar() + b"\nEnde"))


def test_gtube_detected():
    assert "test_spam_gtube" in _found(detect_test_patterns(b"Subject: test\n\n" + _gtube()))


def test_gtube_in_email_file(tmp_path):
    p = tmp_path / "spam.eml"
    p.write_bytes(b"From: a@example.com\r\nTo: b@example.com\r\nSubject: test\r\n\r\n"
                  + _gtube() + b"\r\n")
    _, f = analyze(p, only={"baseline"})
    assert "test_spam_gtube" in codes(f)


def test_eicar_inside_zip_detected_in_memory():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("eicar.com", _eicar())
    with zipfile.ZipFile(io.BytesIO(buf.getvalue())) as z:
        assert z.namelist() == ["eicar.com"]
        assert "test_virus_eicar" in _found(detect_test_patterns(z.read("eicar.com")))


@pytest.mark.skipif(sys.platform == "win32",
                    reason="Defender quarantines archives that contain the EICAR test string")
def test_eicar_inside_zip_reaches_the_pipeline(tmp_path):
    p = tmp_path / "eicar.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("eicar.com", _eicar())
    res = run_forensic(str(p))
    stage_codes = {f["code"] for st in res.get("payloads") or [] for f in st.get("findings") or []}
    assert "test_virus_eicar" in stage_codes
    assert "nested_payload_critical" in _found(res["score"]["findings"])


# ─── Bomben ──────────────────────────────────────────────────────────────────
def _zip_bomb_bytes(mib=20):
    """42.zip-Stil: ein Eintrag aus Nullen, extrem stark komprimiert."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_BZIP2) as z:
        with z.open("zeros.bin", "w") as fh:
            for _ in range(mib):
                fh.write(b"\x00" * (1 << 20))
    return buf.getvalue()


def test_zip_bomb_42_style(tmp_path):
    p = tmp_path / "bomb.zip"
    p.write_bytes(_zip_bomb_bytes())
    data, f = analyze(p, only={"archive"})
    assert "zip_bomb" in codes(f)
    assert data["archive"]["stats"]["declared_ratio"] > 1000


def test_nested_zip_bomb(tmp_path):
    p = tmp_path / "nested.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_STORED) as z:
        z.writestr("inner.zip", _zip_bomb_bytes(8))
    _, f = analyze(p, only={"archive"})
    assert {"zip_bomb", "nested_archives"} <= codes(f)


def test_gzip_tar_bomb(tmp_path):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        info = tarfile.TarInfo("zeros.bin")
        info.size = 32 << 20
        t.addfile(info, io.BytesIO(b"\x00" * (32 << 20)))
    p = tmp_path / "bomb.tar.gz"
    with gzip.open(p, "wb") as fh:
        fh.write(raw.getvalue())
    _, f = analyze(p, only={"archive"})
    assert "zip_bomb" in codes(f)


def _png_chunk(kind, payload):
    return (struct.pack(">I", len(payload)) + kind + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))


def test_png_bomb_detected_from_header(tmp_path):
    ihdr = struct.pack(">IIBBBBB", 100_000, 100_000, 8, 2, 0, 0, 0)
    p = tmp_path / "bomb.png"
    p.write_bytes(b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IEND", b""))
    data, f = analyze(p, only={"baseline"})
    assert "image_bomb" in codes(f)
    assert data["baseline"]["image"]["pixels"] == 10_000_000_000


def test_xml_bomb_detected(tmp_path):
    p = tmp_path / "bomb.xml"
    p.write_bytes(b"""<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
]>
<lolz>&lol4;</lolz>""")
    data, f = analyze(p, only={"baseline"})
    assert "xml_bomb" in codes(f)
    assert data["baseline"]["xml"]["nested"] >= 1


# ─── Keine Fehlalarme und vollständige Abdeckung ─────────────────────────────
def test_normal_files_have_no_bomb_or_test_codes(tmp_path):
    from PIL import Image
    txt = tmp_path / "notes.txt"
    txt.write_text("hallo welt\n" * 20)
    zp = tmp_path / "ok.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("a.txt", b"hello " * 100)
    png = tmp_path / "pic.png"
    Image.new("RGB", (40, 30), (10, 20, 30)).save(png)
    bad = {"zip_bomb", "image_bomb", "xml_bomb", "test_virus_eicar", "test_spam_gtube"}
    for p in (txt, zp, png):
        _, f = analyze(p)
        assert not (codes(f) & bad), (p.name, codes(f))


DETECTION_CODES = {"test_virus_eicar", "test_spam_gtube", "xml_bomb", "zip_bomb",
                   "image_bomb", "nested_archives"}


def test_detection_codes_are_scored_and_mapped_correctly():
    for code in DETECTION_CODES:
        assert code in SCORE_WEIGHTS, f"{code} fehlt in SCORE_WEIGHTS"
        for tid in CODE_MAP.get(code, []):
            assert tid in TECHNIQUES, f"{code}: unbekannte Technik {tid}"
    # Prüfmuster sind keine Angriffe und bekommen bewusst keine ATT&CK-Technik.
    assert CODE_MAP.get("test_virus_eicar") is None
    assert CODE_MAP.get("test_spam_gtube") is None
    assert CODE_MAP["xml_bomb"] == ["T1499"]
