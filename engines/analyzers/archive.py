"""
Archiv- und Zipbomb-Analyse — OHNE Entpacken auf die Platte.

Erkennt:
  * Zipbombs über drei unabhängige Wege:
      1. deklariertes Kompressionsverhältnis (Header)
      2. tatsächlich gestreamtes Verhältnis (gezählt, sofort verworfen, mit Obergrenze)
      3. überlappende Einträge (Fifield-Bombe: viele Einträge teilen sich einen Datenblock)
  * rekursive Bomben (42.zip-Stil): verschachtelte Archive, kumuliertes Verhältnis
  * lügende Header (deklarierte ≠ tatsächliche Größe)
  * Zip-Slip / Pfad-Traversal, absolute Pfade, Symlinks
  * verschlüsselte Einträge, ausführbare Dateien, Doppel-Endungen im Archiv
Formate: ZIP-Familie (inkl. JAR/APK/OOXML), TAR, GZIP, BZIP2, XZ, ZSTD, 7z (Inhalt im
Speicher), CAB, ISO-9660 (Inhalt), RAR4/RAR5 (nur Namen – kein Entpacker in der Sandbox).
"""
import bz2
import gzip
import io
import lzma
import posixpath
import stat
import struct
import tarfile
import time
import zipfile
import zlib

from core.filetype import DANGEROUS_EXTS
from . import limits
from .base import finding

ARCHIVE_MAGIC = [
    (b"PK\x03\x04", "zip"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"MSCF", "cab"),
]
DECOYS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".rtf", ".mp4", ".csv"}
OOXML = {"docx", "xlsx", "pptx", "odf", "epub"}


def _magic(head):
    for sig, kind in ARCHIVE_MAGIC:
        if head.startswith(sig):
            return kind
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    return None


def _size(n):
    return f"{n / limits.GiB:.2f} GiB" if n >= limits.GiB else f"{n / limits.MiB:,.0f} MiB"


def _ext(name):
    base = posixpath.basename(name.replace("\\", "/")).lower()
    return "." + base.rsplit(".", 1)[1] if "." in base else ""


class Budget:
    """Gemeinsames Limit über alle Verschachtelungsebenen hinweg."""

    def __init__(self):
        self.decompressed = 0
        self.deadline = time.monotonic() + limits.ARCHIVE_TIME_BUDGET
        self.exhausted = None

    def take(self, n):
        self.decompressed += n
        if self.decompressed > limits.DECOMP_CAP_TOTAL:
            self.exhausted = "size"
        elif time.monotonic() > self.deadline:
            self.exhausted = "time"
        return self.exhausted is None


def _stream_count(readable, budget, cap=None, keep_head=0):
    """Liest einen Strom in Blöcken, zählt Bytes, behält optional den Anfang."""
    cap = cap or limits.DECOMP_CAP_ENTRY
    total, head = 0, b""
    while True:
        chunk = readable.read(1 << 20)
        if not chunk:
            return total, head, False
        if len(head) < keep_head:
            head += chunk[:keep_head - len(head)]
        total += len(chunk)
        if total > cap or not budget.take(len(chunk)):
            return total, head, True


class ArchiveReport:
    def __init__(self):
        self.findings = []
        self.entries = []
        self.nested = []
        self.stats = {"entries": 0, "declared_uncompressed": 0, "compressed": 0,
                      "measured_uncompressed": 0, "measurement_complete": True,
                      "max_depth": 0, "encrypted": 0, "executables": 0, "dirs": 0}
        self._seen = set()

    def add(self, code, desc, severity):
        key = (code, desc)
        if key not in self._seen:
            self._seen.add(key)
            self.findings.append(finding(code, desc, severity))


def _check_name(rep, name, where, is_ooxml=False):
    n = name.replace("\\", "/")
    if n.startswith("/") or (len(n) > 1 and n[1] == ":") or n.startswith("//"):
        rep.add("path_traversal", f"Absoluter Pfad im Archiv{where}: {name[:100]}", "CRIT")
    elif ".." in n.split("/"):
        rep.add("path_traversal", f"Zip-Slip / Pfad-Traversal{where}: {name[:100]}", "CRIT")
    ext = _ext(n)
    if ext in DANGEROUS_EXTS and not is_ooxml:
        rep.stats["executables"] += 1
        base = posixpath.basename(n).lower()
        parts = base.split(".")
        if len(parts) >= 3 and "." + parts[-2] in DECOYS:
            rep.add("archive_double_extension", f"Getarnte Datei im Archiv{where}: {base[:80]}", "CRIT")
        else:
            rep.add("archive_executable", f"Ausführbare/aktive Datei im Archiv{where}: {base[:80]}", "WARN")
    if "‮" in name:
        rep.add("rtlo_filename", f"RTLO-Trick in Archiv-Dateiname{where}", "CRIT")


# ─── ZIP ────────────────────────────────────────────────────────────────────
def _zip_overlaps(fobj, infos):
    """Prüft, ob sich Datenbereiche von Einträgen überschneiden (Fifield-Zipbomb)."""
    spans = []
    for zi in infos:
        try:
            fobj.seek(zi.header_offset)
            lh = fobj.read(30)
            if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
                continue
            nlen, xlen = struct.unpack("<HH", lh[26:30])
            start = zi.header_offset
            end = zi.header_offset + 30 + nlen + xlen + zi.compress_size
            spans.append((start, end, zi.filename))
        except Exception:
            continue
    spans.sort()
    overlaps, shared = 0, 0
    offsets = {}
    for s, e, n in spans:
        offsets[s] = offsets.get(s, 0) + 1
    shared = sum(c - 1 for c in offsets.values() if c > 1)
    for (s1, e1, _), (s2, _, _) in zip(spans, spans[1:]):
        if s2 < e1 and s2 != s1:
            overlaps += 1
    return overlaps, shared


def analyze_zip(fobj, rep, budget, depth, where, archive_size, subtype="zip"):
    is_ooxml = subtype in OOXML
    try:
        z = zipfile.ZipFile(fobj)
    except zipfile.BadZipFile as e:
        rep.add("archive_corrupt", f"ZIP nicht lesbar{where}: {e}", "WARN")
        return
    with z:
        infos = z.infolist()
        rep.stats["entries"] += len(infos)
        if len(infos) > limits.MAX_ENTRIES:
            rep.add("archive_too_many_entries", f"{len(infos):,} Einträge{where} (Ressourcen-Angriff?)", "WARN")
            infos_scan = infos[:limits.MAX_ENTRIES]
        else:
            infos_scan = infos

        declared = sum(zi.file_size for zi in infos)
        compressed = sum(zi.compress_size for zi in infos)
        if depth == 0:
            rep.stats["declared_uncompressed"] += declared
            rep.stats["compressed"] += compressed

        overlaps, shared = _zip_overlaps(fobj, infos_scan)
        if overlaps or shared:
            rep.add("zip_overlap",
                    f"Überlappende ZIP-Einträge{where}: {overlaps} Überlappungen, {shared} geteilte Datenblöcke "
                    f"– Merkmal einer Non-Recursive-Zipbomb", "CRIT")

        for zi in infos_scan:
            if zi.is_dir():
                rep.stats["dirs"] += 1
                continue
            _check_name(rep, zi.filename, where, is_ooxml)
            unix_mode = zi.external_attr >> 16
            if unix_mode and stat.S_ISLNK(unix_mode):
                rep.add("archive_symlink", f"Symlink im Archiv{where}: {zi.filename[:80]}", "WARN")
            enc = bool(zi.flag_bits & 0x1)
            ratio = zi.file_size / zi.compress_size if zi.compress_size else (float("inf") if zi.file_size else 0)
            entry = {"name": zi.filename[:200], "size": zi.file_size, "compressed": zi.compress_size,
                     "ratio": round(ratio, 1) if ratio != float("inf") else "inf", "encrypted": enc,
                     "method": zi.compress_type, "depth": depth, "crc": f"{zi.CRC:08x}"}
            if enc:
                rep.stats["encrypted"] += 1
            if len(rep.entries) < limits.MAX_LISTED_ENTRIES:
                rep.entries.append(entry)
            if enc or budget.exhausted:
                if budget.exhausted:
                    rep.stats["measurement_complete"] = False
                continue
            # Tatsächlich streamen & zählen
            try:
                with z.open(zi) as fh:
                    measured, head, capped = _stream_count(fh, budget, keep_head=512)
            except NotImplementedError:
                entry["note"] = "Kompressionsmethode nicht unterstützt"
                rep.stats["measurement_complete"] = False
                continue
            except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, ValueError, lzma.LZMAError) as e:
                msg = str(e)
                if "overlap" in msg.lower():
                    rep.add("zip_overlap", f"Überlappende Einträge{where} (von zipfile gemeldet)", "CRIT")
                elif "crc" in msg.lower():
                    rep.add("archive_size_mismatch",
                            f"Prüfsumme falsch{where}: „{zi.filename[:60]}“ – Header manipuliert oder Datei beschädigt", "WARN")
                entry["error"] = msg[:120]
                continue
            entry["measured"] = measured
            if depth == 0:
                rep.stats["measured_uncompressed"] += measured
            if capped:
                rep.stats["measurement_complete"] = False
                # Vom Gesamtbudget gestoppt → die Gesamtmeldung im Analysator sagt es bereits
                if not budget.exhausted:
                    rep.add("zip_bomb",
                            f"Eintrag „{zi.filename[:60]}“{where} entpackt über {_size(measured)} "
                            f"(abgebrochen) aus {zi.compress_size:,} Bytes", "CRIT")
            elif measured != zi.file_size:
                rep.add("archive_size_mismatch",
                        f"Header lügt{where}: „{zi.filename[:60]}“ deklariert {zi.file_size:,} B, "
                        f"tatsächlich {measured:,} B", "WARN")
            inner = _magic(head)
            if inner and not capped and depth < limits.MAX_NEST_DEPTH:
                _nested(z, zi, inner, rep, budget, depth, where)
            elif inner and depth >= limits.MAX_NEST_DEPTH:
                rep.add("nested_archives", f"Verschachtelung tiefer als {limits.MAX_NEST_DEPTH} Ebenen{where}", "CRIT")


def _nested(z, zi, inner, rep, budget, depth, where):
    rep.stats["max_depth"] = max(rep.stats["max_depth"], depth + 1)
    rep.nested.append({"name": zi.filename[:200], "type": inner, "depth": depth + 1})
    if zi.file_size > limits.NESTED_READ_CAP:
        rep.add("nested_archives", f"Großes inneres Archiv nicht geöffnet{where}: {zi.filename[:60]}", "INFO")
        return
    with z.open(zi) as fh:
        buf = fh.read(limits.NESTED_READ_CAP + 1)
    if len(buf) > limits.NESTED_READ_CAP:
        return
    sub_where = f"{where} › {posixpath.basename(zi.filename)[:40]}"
    analyze_blob(io.BytesIO(buf), inner, rep, budget, depth + 1, sub_where, len(buf))


def analyze_blob(fobj, kind, rep, budget, depth, where, size):
    if kind == "zip":
        analyze_zip(fobj, rep, budget, depth, where, size)
    elif kind in ("gzip", "bzip2", "xz", "zstd"):
        analyze_stream(fobj, kind, rep, budget, depth, where, size)
    elif kind == "tar":
        analyze_tar(fobj, rep, depth, where)
    elif kind == "7z":
        analyze_7z(fobj, rep, budget, depth, where, size)
    elif kind in ("rar", "rar5"):
        scan_rar(fobj, rep, size, where)
    elif kind == "iso":
        analyze_iso(fobj, rep, budget, depth, where, size)
    else:
        rep.add("nested_archives", f"Inneres {kind.upper()}-Archiv{where} (nicht weiter geöffnet)", "INFO")


# ─── Einzelstrom-Kompression ────────────────────────────────────────────────
def _open_stream(fobj, kind):
    if kind == "gzip":
        return gzip.GzipFile(fileobj=fobj)
    if kind == "bzip2":
        return bz2.BZ2File(fobj)
    if kind == "xz":
        return lzma.LZMAFile(fobj)
    if kind == "zstd":
        from compression import zstd  # Python ≥ 3.14
        return zstd.ZstdFile(fobj)
    raise ValueError(kind)


def analyze_stream(fobj, kind, rep, budget, depth, where, size):
    fobj.seek(0)
    try:
        s = _open_stream(fobj, kind)
    except ImportError:
        rep.add("archive_scan_incomplete", f"{kind.upper()} kann nicht gelesen werden (Modul fehlt)", "INFO")
        return
    try:
        with s:
            measured, head, capped = _stream_count(s, budget, keep_head=4096)
    except (OSError, EOFError, lzma.LZMAError, ValueError) as e:
        rep.add("archive_corrupt", f"{kind.upper()}-Strom defekt{where}: {str(e)[:80]}", "WARN")
        return
    if depth == 0:
        rep.stats["compressed"] += size
        rep.stats["declared_uncompressed"] += measured
        rep.stats["measured_uncompressed"] += measured
        rep.stats["entries"] += 1
    rep.entries.append({"name": f"[{kind}-stream]", "size": measured, "compressed": size, "depth": depth,
                        "ratio": round(measured / size, 1) if size else 0})
    if capped:
        rep.stats["measurement_complete"] = False
        if not budget.exhausted:
            rep.add("zip_bomb", f"{kind.upper()}-Strom{where} entpackt über {_size(measured)} "
                                f"aus {size:,} Bytes (abgebrochen)", "CRIT")
        return
    inner = _magic(head)
    if inner == "tar":
        fobj.seek(0)
        with _open_stream(fobj, kind) as s2:
            analyze_tar(s2, rep, depth, where, streaming=True)
    elif inner and depth < limits.MAX_NEST_DEPTH and measured <= limits.NESTED_READ_CAP:
        fobj.seek(0)
        with _open_stream(fobj, kind) as s2:
            buf = s2.read(limits.NESTED_READ_CAP)
        rep.stats["max_depth"] = max(rep.stats["max_depth"], depth + 1)
        rep.nested.append({"name": f"[{kind}-inhalt]", "type": inner, "depth": depth + 1})
        analyze_blob(io.BytesIO(buf), inner, rep, budget, depth + 1, f"{where} › {kind}", len(buf))


# ─── TAR ────────────────────────────────────────────────────────────────────
def analyze_tar(fobj, rep, depth, where, streaming=False):
    try:
        tf = tarfile.open(fileobj=fobj, mode="r|" if streaming else "r:")
    except tarfile.TarError as e:
        rep.add("archive_corrupt", f"TAR nicht lesbar{where}: {e}", "WARN")
        return
    count = 0
    with tf:
        for m in tf:
            count += 1
            if count > limits.MAX_ENTRIES:
                rep.add("archive_too_many_entries", f"Mehr als {limits.MAX_ENTRIES:,} TAR-Einträge{where}", "WARN")
                break
            if m.isdir():
                rep.stats["dirs"] += 1
                continue
            _check_name(rep, m.name, where)
            if m.issym() or m.islnk():
                tgt = m.linkname.replace("\\", "/")
                bad = tgt.startswith("/") or ".." in tgt.split("/")
                rep.add("archive_symlink", f"{'Symlink' if m.issym() else 'Hardlink'}{where}: {m.name[:60]} → {tgt[:60]}",
                        "CRIT" if bad else "WARN")
            if m.isdev():
                rep.add("archive_device_file", f"Gerätedatei im TAR{where}: {m.name[:60]}", "WARN")
            if m.mode & (stat.S_ISUID | stat.S_ISGID):
                rep.add("archive_setuid", f"SetUID/SetGID-Datei{where}: {m.name[:60]}", "WARN")
            if len(rep.entries) < limits.MAX_LISTED_ENTRIES:
                rep.entries.append({"name": m.name[:200], "size": m.size, "depth": depth,
                                    "mode": oct(m.mode), "type": "link" if (m.issym() or m.islnk()) else "file"})
            if depth == 0 and not streaming:
                rep.stats["declared_uncompressed"] += m.size
    if depth == 0:
        rep.stats["entries"] += count


# ─── 7z ─────────────────────────────────────────────────────────────────────
def _read_7z_entry(z, name, cap):
    """Einen 7z-Eintrag im Speicher lesen, hart auf `cap` begrenzt."""
    try:
        from py7zr.io import BytesIOFactory
    except ImportError:
        return None
    factory = BytesIOFactory(cap)
    try:
        z.reset()
    except Exception:
        pass
    try:
        z.extract(targets=[name], factory=factory)
    except Exception:
        return None
    product = factory.products.get(name)
    if product is None and factory.products:
        product = next(iter(factory.products.values()))
    if product is None:
        return None
    try:
        product.seek(0)
        data = product.read(cap + 1)
    except Exception:
        return None
    return None if len(data) > cap else data


def analyze_7z(source, rep, budget, depth, where, size):
    """7z-Inhaltsverzeichnis und verschachtelte Stufen, ohne Entpacken auf die Platte."""
    try:
        import py7zr
    except ImportError:
        rep.add("archive_scan_incomplete", f"7z-Inhalt nicht prüfbar (py7zr fehlt){where}", "INFO")
        return
    try:
        z = py7zr.SevenZipFile(source, mode="r")
    except py7zr.exceptions.PasswordRequired:
        rep.stats["encrypted"] += 1
        rep.add("archive_encrypted", f"7z mit verschlüsselten Dateinamen{where}", "WARN")
        return
    except Exception as e:
        rep.add("archive_corrupt", f"7z nicht lesbar{where}: {str(e)[:100]}", "WARN")
        return
    with z:
        try:
            encrypted = bool(z.needs_password())
            items = z.list()
        except py7zr.exceptions.PasswordRequired:
            rep.stats["encrypted"] += 1
            rep.add("archive_encrypted", f"7z mit verschlüsselten Dateinamen{where}", "WARN")
            return
        except Exception as e:
            rep.add("archive_corrupt", f"7z nicht lesbar{where}: {str(e)[:100]}", "WARN")
            return
        if encrypted:
            rep.stats["encrypted"] += 1
            rep.add("archive_encrypted", f"7z ist passwortgeschützt{where}", "INFO")
        if depth == 0:
            rep.stats["entries"] += len(items)
            rep.stats["compressed"] += size
        if len(items) > limits.MAX_ENTRIES:
            rep.add("archive_too_many_entries", f"{len(items):,} 7z-Einträge{where} (Ressourcen-Angriff?)", "WARN")
        rep.stats["measurement_complete"] = False   # 7z: nur deklarierte Größen
        seen = 0
        for it in items[:limits.MAX_LISTED_ENTRIES]:
            if it.is_directory:
                rep.stats["dirs"] += 1
                continue
            seen += 1
            declared = int(it.uncompressed or 0)
            if depth == 0:
                rep.stats["declared_uncompressed"] += declared
            _check_name(rep, it.filename, f"{where} (7z)")
            entry = {"name": it.filename[:200], "size": declared, "compressed": it.compressed,
                     "depth": depth, "encrypted": encrypted,
                     "method": "stored" if not it.compressed else "lzma2"}
            if getattr(it, "is_symlink", False):
                rep.add("archive_symlink", f"Symlink im 7z{where}: {it.filename[:80]}", "WARN")
            if len(rep.entries) < limits.MAX_LISTED_ENTRIES:
                rep.entries.append(entry)
            if encrypted or not getattr(it, "archivable", True) or budget.exhausted:
                continue
            if declared <= 0 or declared > limits.NESTED_READ_CAP:
                continue
            if seen > 40 or time.monotonic() > budget.deadline:
                budget.exhausted = budget.exhausted or "time"
                break
            data = _read_7z_entry(z, it.filename, limits.NESTED_READ_CAP)
            if data is None:
                rep.add("archive_scan_incomplete",
                        f"7z-Eintrag nicht lesbar{where}: {it.filename[:60]}", "INFO")
                continue
            entry["measured"] = len(data)
            if depth == 0:
                rep.stats["measured_uncompressed"] += len(data)
            inner = _magic(data[:512])
            if inner and depth < limits.MAX_NEST_DEPTH and budget.take(len(data)):
                rep.stats["max_depth"] = max(rep.stats["max_depth"], depth + 1)
                rep.nested.append({"name": it.filename[:200], "type": inner, "depth": depth + 1})
                sub = f"{where} › {posixpath.basename(it.filename)[:40]}"
                analyze_blob(io.BytesIO(data), inner, rep, budget, depth + 1, sub, len(data))


# ─── RAR (nur Namen, kein Entpacken) ────────────────────────────────────────
RAR_MAX_HEADER = 2 << 20


def _rar_vint(buf, pos, limit=10):
    """RAR5-vint aus einem Puffer. → (Wert, neue Position)"""
    value = shift = 0
    for _ in range(limit):
        if pos >= len(buf):
            raise ValueError("Datenende im vint")
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, pos
        shift += 7
    raise ValueError("vint zu lang")


def _rar_vint_file(f):
    """RAR5-vint direkt aus der Datei. → (Wert, Rohbytes)"""
    value = shift = 0
    raw = bytearray()
    for _ in range(10):
        b = f.read(1)
        if not b:
            raise ValueError("Datenende im vint")
        raw += b
        value |= (b[0] & 0x7F) << shift
        if not b[0] & 0x80:
            return value, bytes(raw)
        shift += 7
    raise ValueError("vint zu lang")


def _rar5_encrypted(extra):
    """Verschlüsselungs-Record (Typ 1) im Extra-Bereich eines RAR5-Headers."""
    pos = 0
    while pos < len(extra):
        try:
            size, pos = _rar_vint(extra, pos)
        except ValueError:
            return False
        start = pos
        if size < 2 or start + size > len(extra):
            return False
        try:
            rtype, _ = _rar_vint(extra, start)
        except ValueError:
            return False
        if rtype == 1:
            return True
        pos = start + size
    return False


def _rar_name(raw, flags):
    """RAR4-Namen sind ASCII/latin-1 oder (Flag 0x200) ein eigenes Unicode-Format."""
    raw = raw.split(b"\x00", 1)[0]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", "replace")


def scan_rar4(f, rep, where):
    f.seek(7)
    count = 0
    while count < limits.MAX_LISTED_ENTRIES:
        base = f.read(7)
        if len(base) < 7:
            return True
        crc16, htype, hflags, hsize = struct.unpack("<HBHH", base)
        if hsize < 7 or hsize > RAR_MAX_HEADER:
            rep.add("archive_corrupt", f"RAR4-Header unplausibel{where}", "WARN")
            return False
        body = f.read(hsize - 7)
        if len(body) < hsize - 7:
            rep.add("archive_corrupt", f"RAR4-Header abgeschnitten{where}", "WARN")
            return False
        if zlib.crc32(base[2:] + body) & 0xFFFF != crc16:
            rep.add("archive_corrupt", f"RAR4-Header-CRC falsch{where}", "WARN")
            return False
        if htype == 0x7B:         # Ende des Archivs
            return True
        if htype == 0x74:         # Datei-Header
            if len(body) < 25:
                rep.add("archive_corrupt", f"RAR4-Dateiheader zu kurz{where}", "WARN")
                return False
            pack, unp, _host, _crc, _time, _ver, method, nlen, attr = struct.unpack_from("<IIBIIBBHI", body, 0)
            pos = 25
            if hflags & 0x0100:   # LHD_LARGE: 64-Bit-Größen
                if len(body) < pos + 8:
                    rep.add("archive_corrupt", f"RAR4-Header zu kurz{where}", "WARN")
                    return False
                pack |= struct.unpack_from("<I", body, pos)[0] << 32
                unp |= struct.unpack_from("<I", body, pos + 4)[0] << 32
                pos += 8
            raw = body[pos:pos + min(nlen, max(0, len(body) - pos))]
            name = _rar_name(raw, hflags) or "(unbenannt)"
            count += 1
            rep.stats["entries"] += 1
            if attr & 0x10 or raw.endswith(b"\\") or raw.endswith(b"/"):
                rep.stats["dirs"] += 1
            else:
                rep.stats["declared_uncompressed"] += unp
                _check_name(rep, name, f"{where} (RAR)")
                enc = bool(hflags & 0x04)
                if enc:
                    rep.stats["encrypted"] += 1
                if len(rep.entries) < limits.MAX_LISTED_ENTRIES:
                    rep.entries.append({"name": name[:200], "size": unp, "compressed": pack,
                                        "method": "stored" if method == 0x30 else f"rar-{method:#x}",
                                        "encrypted": enc, "depth": 0})
            if pack:
                f.seek(min(pack, 1 << 40), 1)
    rep.add("archive_too_many_entries", f"RAR: mehr als {limits.MAX_LISTED_ENTRIES} Einträge{where}", "WARN")
    return True


def scan_rar5(f, rep, where):
    f.seek(8)
    count = 0
    while count < limits.MAX_LISTED_ENTRIES:
        crc_raw = f.read(4)
        if len(crc_raw) < 4:
            return True
        try:
            hsize, size_raw = _rar_vint_file(f)
        except ValueError:
            rep.add("archive_corrupt", f"RAR5-Header defekt{where}", "WARN")
            return False
        if hsize <= 0 or hsize > RAR_MAX_HEADER:
            rep.add("archive_corrupt", f"RAR5-Header unplausibel{where}", "WARN")
            return False
        body = f.read(hsize)
        if len(body) < hsize:
            rep.add("archive_corrupt", f"RAR5-Header abgeschnitten{where}", "WARN")
            return False
        if zlib.crc32(size_raw + body) & 0xFFFFFFFF != struct.unpack("<I", crc_raw)[0]:
            rep.add("archive_corrupt", f"RAR5-Header-CRC falsch{where}", "WARN")
            return False
        try:
            pos = 0
            htype, pos = _rar_vint(body, pos)
            hflags, pos = _rar_vint(body, pos)
            extra_size = data_size = 0
            if hflags & 0x01:
                extra_size, pos = _rar_vint(body, pos)
            if hflags & 0x02:
                data_size, pos = _rar_vint(body, pos)
            if hflags & 0x18:     # Multi-Volume: Rest liegt in anderen Teilen
                rep.add("archive_scan_incomplete", f"RAR5 über mehrere Teile{where} – nur dieser Teil gelesen", "INFO")
            if htype == 5:        # Ende des Archivs
                return True
            if htype in (4,):     # verschlüsselte Header
                rep.stats["encrypted"] += 1
                rep.add("archive_encrypted", f"RAR5-Archiv ist verschlüsselt{where}", "WARN")
            if htype == 2:        # Datei-Header
                fflags, pos = _rar_vint(body, pos)
                unp, pos = _rar_vint(body, pos)
                _attr, pos = _rar_vint(body, pos)
                if fflags & 0x02:
                    pos += 4      # mtime
                if fflags & 0x04:
                    pos += 4      # crc32
                _comp, pos = _rar_vint(body, pos)
                _host, pos = _rar_vint(body, pos)
                nlen, pos = _rar_vint(body, pos)
                raw = body[pos:pos + min(nlen, max(0, len(body) - pos))]
                name = raw.decode("utf-8", "replace") or "(unbenannt)"
                extra = body[len(body) - extra_size:] if 0 < extra_size <= len(body) else b""
                enc = _rar5_encrypted(extra)
                count += 1
                rep.stats["entries"] += 1
                if fflags & 0x01:
                    rep.stats["dirs"] += 1
                else:
                    rep.stats["declared_uncompressed"] += unp
                    _check_name(rep, name, f"{where} (RAR)")
                    if enc:
                        rep.stats["encrypted"] += 1
                    if len(rep.entries) < limits.MAX_LISTED_ENTRIES:
                        rep.entries.append({"name": name[:200], "size": unp, "compressed": data_size,
                                            "method": "stored" if (_comp >> 7) & 0x07 == 0 else "rar5",
                                            "encrypted": enc, "depth": 0})
            if data_size:
                f.seek(min(data_size, 1 << 40), 1)
        except ValueError:
            rep.add("archive_corrupt", f"RAR5-Header unlesbar{where}", "WARN")
            return False
    rep.add("archive_too_many_entries", f"RAR: mehr als {limits.MAX_LISTED_ENTRIES} Einträge{where}", "WARN")
    return True


def scan_rar(source, rep, size, where=""):
    """RAR4/RAR5: Namen, Größen, Methode und Verschlüsselung lesen – nichts entpacken."""
    own = not hasattr(source, "read")
    f = open(source, "rb") if own else source
    try:
        sig = f.read(8)
        rep.stats["compressed"] = size
        rep.stats["measurement_complete"] = False
        if sig.startswith(b"Rar!\x1a\x07\x01"):
            scan_rar5(f, rep, where)
        elif sig.startswith(b"Rar!\x1a\x07\x00"):
            scan_rar4(f, rep, where)
        else:
            rep.add("archive_corrupt", f"RAR-Signatur fehlt{where}", "WARN")
            return
        rep.add("archive_scan_incomplete",
                f"RAR-Archiv{where}: nur Namen gelesen, Inhalt nicht entpackt "
                f"(kein Entpacker in der Sandbox)", "INFO")
    finally:
        if own:
            try:
                f.close()
            except OSError:
                pass


# ─── CAB ────────────────────────────────────────────────────────────────────
def analyze_cab(path, rep, size):
    with open(path, "rb") as f:
        hdr = f.read(36)
        if len(hdr) < 36:
            return
        cb_cab, coff_files = struct.unpack_from("<I4xI", hdr, 8)
        n_folders, n_files, flags = struct.unpack_from("<HHH", hdr, 26)
        rep.stats["entries"] = n_files
        rep.stats["compressed"] = size
        rep.stats["measurement_complete"] = False
        f.seek(coff_files)
        for _ in range(min(n_files, limits.MAX_ENTRIES)):
            fh = f.read(16)
            if len(fh) < 16:
                break
            cb_file = struct.unpack_from("<I", fh, 0)[0]
            name = b""
            while len(name) < 512:
                c = f.read(1)
                if not c or c == b"\x00":
                    break
                name += c
            n = name.decode("latin-1")
            rep.stats["declared_uncompressed"] += cb_file
            _check_name(rep, n, "")
            if len(rep.entries) < limits.MAX_LISTED_ENTRIES:
                rep.entries.append({"name": n, "size": cb_file, "depth": 0})


# ─── ISO-9660 ───────────────────────────────────────────────────────────────
ISO_SECTOR = 2048
ISO_MAX_DEPTH = 8
ISO_DIR_CAP = 8 << 20          # max. Bytes eines Verzeichnis-Extents
ISO_NAME_MAX = 512


def _iso_record(rec):
    """Directory Record → (Name-Bytes, LBA, Größe, Flags) oder None."""
    if len(rec) < 34:
        return None
    nlen = rec[32]
    if 33 + nlen > len(rec):
        return None
    name = rec[33:33 + nlen]
    lba = struct.unpack_from("<I", rec, 2)[0]
    size = struct.unpack_from("<I", rec, 10)[0]
    return name, lba, size, rec[25]


class IsoImage:
    """Kleiner, rein lesender ISO-9660-Leser (Primary + Joliet), mit harten Grenzen."""

    def __init__(self, source):
        self._own = not hasattr(source, "read")
        self.f = open(source, "rb") if self._own else source
        try:
            pos = self.f.tell()
            self.f.seek(0, 2)
            self._size = self.f.tell()
            self.f.seek(pos)
            pvd = self._sector(16)
            if len(pvd) < 190 or pvd[0] != 1 or pvd[1:6] != b"CD001":
                raise ValueError("kein ISO-9660 Primary Volume Descriptor")
            self.joliet = False
            self.root = self._root(pvd)
            svd = self._sector(17)
            if (len(svd) >= 191 and svd[0] == 2 and svd[1:6] == b"CD001"
                    and svd[88:91] in (b"%/@", b"%/C", b"%/E")):
                self.joliet = True
                self.root = self._root(svd)
        except Exception:
            if self._own:
                self.f.close()
            raise

    def _sector(self, n):
        if n < 0 or (n + 1) * ISO_SECTOR > self._size:
            return b""
        self.f.seek(n * ISO_SECTOR)
        return self.f.read(ISO_SECTOR)

    @staticmethod
    def _root(pvd):
        rec = _iso_record(pvd[156:190])
        if not rec or rec[1] <= 0:
            raise ValueError("ISO-Wurzelverzeichnis fehlt")
        return int(rec[1]), int(rec[2])

    def _extent(self, lba, size, cap):
        if lba <= 0 or lba * ISO_SECTOR >= self._size:
            return b""
        self.f.seek(lba * ISO_SECTOR)
        return self.f.read(min(int(size), cap))

    def _name(self, raw):
        try:
            n = raw.decode("utf-16-be", "replace") if self.joliet else raw.decode("latin-1")
        except Exception:
            return ""
        n = n.split(";")[0].strip()
        if not self.joliet and n.endswith(".") and len(n) > 1:
            n = n[:-1]
        return n[:ISO_NAME_MAX]

    def entries(self, deadline=None):
        """Alle Einträge, iterativ und begrenzt. → dicts mit name/size/is_dir/lba."""
        stack = [(self.root[0], self.root[1], 0, "")]
        seen, count = set(), 0
        while stack and count < limits.MAX_ENTRIES:
            lba, size, depth, prefix = stack.pop()
            if depth > ISO_MAX_DEPTH or (lba, size) in seen:
                continue
            seen.add((lba, size))
            data = self._extent(lba, size, ISO_DIR_CAP)
            pos = 0
            while pos < len(data) and count < limits.MAX_ENTRIES:
                rlen = data[pos]
                if rlen == 0:
                    pos = (pos // ISO_SECTOR + 1) * ISO_SECTOR
                    continue
                if rlen < 34 or pos + rlen > len(data):
                    break
                rec = _iso_record(data[pos:pos + rlen])
                pos += rlen
                if rec is None:
                    continue
                raw, lba2, size2, flags = rec
                if raw in (b"\x00", b"\x01"):
                    continue
                name = self._name(raw)
                if not name:
                    continue
                count += 1
                full = prefix + name
                if flags & 0x02:
                    stack.append((lba2, size2, depth + 1, full + "/"))
                    yield {"name": full, "size": 0, "is_dir": True, "multi": False, "depth": depth}
                else:
                    yield {"name": full, "size": int(size2), "is_dir": False,
                           "multi": bool(flags & 0x80), "depth": depth, "lba": int(lba2)}
                if deadline and time.monotonic() > deadline:
                    return

    def read(self, entry, cap):
        size = int(entry.get("size") or 0)
        if size <= 0 or size > cap:
            return None
        data = self._extent(entry.get("lba") or 0, size, cap)
        return data if len(data) == size else None

    def close(self):
        if self._own:
            try:
                self.f.close()
            except OSError:
                pass


def analyze_iso(source, rep, budget, depth, where, size):
    try:
        iso = IsoImage(source)
    except (OSError, ValueError, struct.error) as e:
        rep.add("archive_corrupt", f"ISO nicht lesbar{where}: {str(e)[:100]}", "WARN")
        return
    try:
        rep.stats["compressed"] = size
        rep.stats["measurement_complete"] = False
        checked = 0
        for ent in iso.entries(budget.deadline):
            if ent["is_dir"]:
                rep.stats["dirs"] += 1
                continue
            if depth == 0:
                rep.stats["entries"] += 1
                rep.stats["declared_uncompressed"] += ent["size"]
            _check_name(rep, ent["name"], f"{where} (ISO)")
            if ent["multi"]:
                rep.add("archive_scan_incomplete",
                        f"Multi-Extent-Eintrag im ISO{where}: {ent['name'][:60]}", "INFO")
            if len(rep.entries) < limits.MAX_LISTED_ENTRIES:
                rep.entries.append({"name": ent["name"][:200], "size": ent["size"],
                                    "depth": depth + ent["depth"]})
            checked += 1
            if checked > 400 or budget.exhausted:
                break
            if time.monotonic() > budget.deadline:
                budget.exhausted = "time"
                break
            if ent["size"] <= 0 or ent["size"] > limits.NESTED_READ_CAP or depth >= limits.MAX_NEST_DEPTH:
                continue
            head = iso.read(ent, 4096) or b""
            inner = _magic(head)
            if not inner:
                continue
            data = iso.read(ent, limits.NESTED_READ_CAP)
            if not data or not budget.take(len(data)):
                continue
            rep.stats["max_depth"] = max(rep.stats["max_depth"], depth + 1)
            rep.nested.append({"name": ent["name"][:200], "type": inner, "depth": depth + 1})
            sub = f"{where} › {posixpath.basename(ent['name'])[:40]}"
            analyze_blob(io.BytesIO(data), inner, rep, budget, depth + 1, sub, len(data))
        if rep.stats["executables"]:
            rep.add("container_executable",
                    "Disk-Image mit ausführbarem Inhalt – klassischer Trick, um Mark-of-the-Web zu umgehen", "CRIT")
    finally:
        iso.close()


# ─── Analysator ─────────────────────────────────────────────────────────────
class ArchiveAnalyzer:
    name = "archive"
    ZIP_SUBTYPES = {"zip", "jar", "apk", "appx", "vsix", "docx", "xlsx", "pptx", "odf", "epub"}

    def applies(self, ctx):
        return ctx.subtype in self.ZIP_SUBTYPES | {"tar", "gzip", "bzip2", "xz", "zstd", "7z", "rar", "rar5", "cab", "iso"}

    def run(self, ctx):
        rep, budget = ArchiveReport(), Budget()
        st = ctx.subtype
        if st in self.ZIP_SUBTYPES:
            with open(ctx.path, "rb") as f:
                analyze_zip(f, rep, budget, 0, "", ctx.size, st)
        elif st in ("gzip", "bzip2", "xz", "zstd"):
            with open(ctx.path, "rb") as f:
                analyze_stream(f, st, rep, budget, 0, "", ctx.size)
        elif st == "tar":
            with open(ctx.path, "rb") as f:
                analyze_tar(f, rep, 0, "")
        elif st == "7z":
            analyze_7z(ctx.path, rep, budget, 0, "", ctx.size)
        elif st == "cab":
            analyze_cab(ctx.path, rep, ctx.size)
        elif st == "iso":
            analyze_iso(ctx.path, rep, budget, 0, "", ctx.size)
        elif st in ("rar", "rar5"):
            scan_rar(ctx.path, rep, ctx.size)

        s = rep.stats
        comp = max(1, ctx.size)   # echte Bytes auf der Platte (geteilte Blöcke zählen nur einmal)
        s["declared_ratio"] = round(s["declared_uncompressed"] / comp, 1)
        s["measured_ratio"] = round(s["measured_uncompressed"] / comp, 1) if s["measured_uncompressed"] else None
        s["decompressed_total_scanned"] = budget.decompressed
        # kumuliert über alle Ebenen (42.zip-Stil: jede Ebene klein, zusammen riesig)
        s["cumulative_ratio"] = round(budget.decompressed / comp, 1)
        ratio = max(s["declared_ratio"], s["measured_ratio"] or 0, s["cumulative_ratio"])
        if budget.exhausted:
            s["measurement_complete"] = False
            s["stopped_because"] = budget.exhausted
            if budget.exhausted == "size":
                rep.add("zip_bomb", f"Entpackte Gesamtgröße überschreitet {limits.DECOMP_CAP_TOTAL // limits.GiB} GiB "
                                    f"(aus {ctx.size:,} Bytes) – Analyse sicher abgebrochen", "CRIT")
            else:
                rep.add("archive_scan_incomplete", "Zeitbudget erschöpft – Archiv nur teilweise geprüft", "INFO")

        is_doc = st in OOXML
        if s["declared_uncompressed"] >= limits.DECLARED_SIZE_CRIT:
            rep.add("zip_bomb", f"Header deklarieren {s['declared_uncompressed'] / limits.GiB:,.1f} GiB entpackt "
                                f"aus {ctx.size:,} Bytes", "CRIT")
        if ratio >= limits.RATIO_CRIT:
            rep.add("zip_bomb", f"Kompressionsverhältnis {ratio:,.0f}:1 – typische Zipbomb", "CRIT")
        elif ratio >= limits.RATIO_WARN and not is_doc:
            rep.add("decompression_ratio_high", f"Ungewöhnlich hohes Kompressionsverhältnis {ratio:,.0f}:1", "WARN")

        if s["max_depth"] >= 3:
            rep.add("nested_archives", f"{s['max_depth']} Ebenen verschachtelter Archive (rekursive Bombe / Verschleierung)", "CRIT")
        elif rep.nested:
            rep.add("nested_archives", f"{len(rep.nested)} verschachtelte(s) Archiv(e)", "INFO")

        if s["encrypted"]:
            sev = "WARN" if s["executables"] else "INFO"
            rep.add("archive_encrypted", f"{s['encrypted']} verschlüsselte(r) Eintrag/Einträge"
                                         + (" – zusammen mit ausführbaren Dateien (Malware-Zustellung?)" if s["executables"] else ""), sev)

        ctx.shared["archive_stats"] = s
        return {"data": {"stats": s, "entries": rep.entries, "nested": rep.nested}, "findings": rep.findings}
