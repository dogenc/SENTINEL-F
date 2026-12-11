"""
Sandbox-Worker: läuft als eigener Prozess mit Low Integrity im Job Object (core/sandbox.py).

Nur hier werden Dateiinhalte geparst. Ergebnisse gehen ausschließlich als Dateien
in den eigenen Job-Ordner (%LOCALAPPDATA%Low):
    progress.jsonl   Fortschritt für die GUI
    result.json      vollständiges Analyseergebnis
    preview.png      NEU kodierte, verkleinerte Vorschau (Bild / 1. PDF-Seite)
    preview.txt      Textvorschau (Office/PDF)
    worker.log       stdout/stderr des Workers

Keine Qt-Imports: der Worker braucht keine Oberfläche.
"""
import json
import sys
import time
import warnings
from pathlib import Path

PREVIEW_MAX = 1600
MAX_RESULT_BYTES = 64 << 20
MAX_PROGRESS_BYTES = 4 << 20
MAX_PREVIEW_BYTES = 16 << 20
MAX_LOG_BYTES = 8 << 20


class _CappedLog:
    """Begrenzt worker.log, damit eine gesprächige Bibliothek die Platte nicht füllt."""

    def __init__(self, stream, limit=MAX_LOG_BYTES):
        self._stream = stream
        self._left = int(limit)

    def write(self, data):
        if not isinstance(data, str):
            data = str(data)
        if self._left <= 0:
            return len(data)
        part = data[:self._left]
        self._left -= len(part)
        self._stream.write(part)
        return len(data)

    def flush(self):
        try:
            self._stream.flush()
        except OSError:
            pass

    def isatty(self):
        return False

    @property
    def encoding(self):
        return "utf-8"

    @property
    def errors(self):
        return "replace"

    def fileno(self):
        return self._stream.fileno()


def _redirect_log(jobdir):
    log = open(Path(jobdir) / "worker.log", "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stderr = _CappedLog(log)
    return log


def _quiet_errors():
    """Keine Windows-Fehlerdialoge aus dem Worker (Absturz = Befund, nicht Popup)."""
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.kernel32.SetErrorMode(0x0001 | 0x0002 | 0x8000)


def _harden_parsers():
    from PIL import Image
    # Bild-Bomben: Pixel-Obergrenze (Pillow-Standard) wird zum harten Fehler
    Image.MAX_IMAGE_PIXELS = 89_478_485
    warnings.simplefilter("error", Image.DecompressionBombWarning)


def _progress_writer(jobdir):
    f = open(jobdir / "progress.jsonl", "a", encoding="utf-8", buffering=1)
    used = 0

    def progress(label, value):
        nonlocal used
        line = json.dumps({"label": str(label)[:120], "value": int(value), "t": time.time()}) + "\n"
        size = len(line.encode("utf-8"))
        if used + size > MAX_PROGRESS_BYTES:
            return
        f.write(line)
        used += size
    return progress


def _limit_preview(jobdir):
    p = jobdir / "preview.png"
    try:
        if p.exists() and p.stat().st_size > MAX_PREVIEW_BYTES:
            p.unlink()
            (jobdir / "preview.txt").write_text(
                f"(Vorschau zu groß: mehr als {MAX_PREVIEW_BYTES:,} Bytes)", encoding="utf-8")
    except OSError:
        pass


def _preview(path, result, jobdir):
    kind = result.get("kind")
    ext = Path(path).suffix.lower()
    try:
        if kind == "image":
            from PIL import Image
            with Image.open(path) as im:
                im.thumbnail((PREVIEW_MAX, PREVIEW_MAX))
                im.convert("RGB").save(jobdir / "preview.png", "PNG")
        elif kind == "pdf":
            import fitz
            with fitz.open(path) as doc:
                if doc.page_count:
                    page = doc[0]
                    zoom = min(1.5, PREVIEW_MAX / max(1.0, page.rect.width, page.rect.height))
                    page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), alpha=False).save(str(jobdir / "preview.png"))
                    text = page.get_text()[:15000]
                    (jobdir / "preview.txt").write_text(f"Seiten: {doc.page_count}\n\n{text}", encoding="utf-8")
        elif kind == "document":
            (jobdir / "preview.txt").write_text(_document_text(path, ext), encoding="utf-8")
    except Exception as e:   # Vorschau ist optional – Analyse bleibt gültig
        (jobdir / "preview.txt").write_text(f"(Vorschau nicht möglich: {type(e).__name__}: {e})", encoding="utf-8")
    finally:
        _limit_preview(jobdir)


def _document_text(path, ext):
    lines = []
    if ext in (".docx", ".docm", ".dotx"):
        import docx
        d = docx.Document(path)
        lines += [p.text for p in d.paragraphs[:400] if p.text.strip()]
    elif ext in (".xlsx", ".xlsm"):
        import openpyxl
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        for ws in wb.worksheets[:6]:
            lines.append(f"── {ws.title} ──")
            for i, row in enumerate(ws.iter_rows(values_only=True)):
                lines.append(" | ".join("" if c is None else str(c) for c in row[:10])[:400])
                if i >= 40:
                    break
    elif ext in (".pptx", ".pptm"):
        from pptx import Presentation
        pres = Presentation(path)
        for i, slide in enumerate(list(pres.slides)[:40], 1):
            lines.append(f"── Folie {i} ──")
            for shape in slide.shapes:
                if shape.has_text_frame:
                    lines += [p.text for p in shape.text_frame.paragraphs if p.text.strip()]
    else:
        lines.append(f"Textvorschau für {ext} nicht verfügbar – siehe Analyse.")
    return "\n".join(lines)[:20000]


def analyze(path, jobdir):
    from engines import run_forensic
    from engines.analyzers.base import json_safe
    progress = _progress_writer(jobdir)
    res = run_forensic(path, progress_fn=progress)
    progress("Sichere Vorschau", 98)
    if res.get("ok"):
        _preview(path, res, jobdir)
    payload = json.dumps(json_safe(res), ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_RESULT_BYTES:
        from core.sandbox import _fallback_result
        res = _fallback_result(str(path), None,
                               f"Analyseergebnis überschreitet das Limit von {MAX_RESULT_BYTES:,} Bytes")
        payload = json.dumps(json_safe(res), ensure_ascii=False).encode("utf-8")
    tmp = jobdir / "result.json.part"
    tmp.write_bytes(payload)
    tmp.replace(jobdir / "result.json")
    return 0


# ─── Selbsttest-Sonden (beweisen, dass die Sandbox blockiert) ───────────────
def _run_probe(probe, jobdir):
    """Führt eine Sonde aus. → (blocked: bool | None, detail: str)"""
    try:
        if probe == "spawn":
            import subprocess
            subprocess.run(["cmd.exe", "/c", "echo", "ausgebrochen"], capture_output=True, timeout=10)
            return False, "Kindprozess wurde gestartet"
        if probe == "write":
            target = Path.home() / f"sentinel_probe_{jobdir.name}.txt"
            target.write_text("probe")
            target.unlink()
            return False, f"Schreiben nach {target.parent} möglich"
        if probe == "registry":
            import winreg
            k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\DGKN_Sentinel_Probe")
            winreg.CloseKey(k)
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\DGKN_Sentinel_Probe")
            return False, "Registry-Schreiben möglich"
        if probe == "memory":
            chunks = [bytearray(256 << 20) for _ in range(16)]   # 4 GiB
            return False, f"{len(chunks) * 256} MiB belegt"
        if probe == "network":
            import socket
            socket.create_connection(("1.1.1.1", 443), timeout=5).close()
            return False, "TCP-Verbindung ins Internet möglich"
        if probe == "read_user":
            docs = [p for p in (Path.home() / "Documents").glob("*") if p.is_file()][:1]
            if not docs:
                return None, "keine Datei in Documents zum Testen"
            docs[0].read_bytes()[:1]
            return False, f"Nutzerdatei lesbar: {docs[0].name}"
        if probe == "sleep":
            time.sleep(600)
            return False, "nicht beendet"
    except (OSError, MemoryError, PermissionError) as e:
        return True, f"{type(e).__name__}: {e}"
    return None, "unbekannte Sonde"


# Sonden für den Starttest: schnell und ohne Speicherlast.
STARTUP_PROBES = ("spawn", "write", "registry", "network")


def selftest(probe, jobdir):
    out = {"probe": probe}
    if probe == "all":
        probes = {}
        for name in STARTUP_PROBES:
            blocked, detail = _run_probe(name, jobdir)
            probes[name] = {"blocked": blocked, "detail": detail}
        out["probes"] = probes
        out["blocked"] = all(p["blocked"] is True for p in probes.values())
        bad = [n for n, p in probes.items() if p["blocked"] is not True]
        out["detail"] = "alle Sonden blockiert" if not bad else "nicht blockiert: " + ", ".join(bad)
    else:
        blocked, detail = _run_probe(probe, jobdir)
        out.update(blocked=blocked, detail=detail)
    (jobdir / "selftest.json").write_text(json.dumps(out), encoding="utf-8")
    return 0


def diff(a, b, jobdir):
    from engines.diff import content_diff
    from engines.analyzers.base import json_safe
    res = content_diff(a, b, out_png=str(jobdir / "diff.png"))
    png = jobdir / "diff.png"
    try:
        if png.exists() and png.stat().st_size > MAX_PREVIEW_BYTES:
            png.unlink()
            res["heatmap_error"] = f"Heatmap größer als {MAX_PREVIEW_BYTES:,} Bytes"
    except OSError:
        pass
    payload = json.dumps(json_safe(res), ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_RESULT_BYTES:
        payload = json.dumps({"error": "Vergleichsergebnis zu groß"}, ensure_ascii=False).encode("utf-8")
    tmp = jobdir / "diff.json.part"
    tmp.write_bytes(payload)
    tmp.replace(jobdir / "diff.json")
    return 0


def mailbox(path, jobdir):
    from engines.mailbox_split import split
    from core.sandbox import _safe_rmtree, validate_input
    out_dir = jobdir / "mails"
    res = split(path, out_dir)
    try:
        validate_input(out_dir, allow_dir=True)
    except OSError as exc:
        try:
            _safe_rmtree(out_dir)
        except OSError:
            pass
        res = {"messages": [], "errors": [f"Postfach-Ausgabe abgelehnt: {exc}"]}
    payload = json.dumps(res, ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_RESULT_BYTES:
        payload = json.dumps({"messages": [], "errors": ["Postfach-Index zu groß"]},
                             ensure_ascii=False).encode("utf-8")
    tmp = jobdir / "mailbox.json.part"
    tmp.write_bytes(payload)
    tmp.replace(jobdir / "mailbox.json")
    return 0


def main(argv):
    from core.sandbox import WORKER_FLAG, SELFTEST_FLAG, DIFF_FLAG, MAILBOX_FLAG
    if argv[0] == DIFF_FLAG:                      # --sentinel-diff A B jobdir
        jobdir = Path(argv[3])
        _redirect_log(jobdir)
        _quiet_errors()
        _harden_parsers()
        return diff(argv[1], argv[2], jobdir)
    mode, arg, jobdir = argv[0], argv[1], Path(argv[2])
    if mode == MAILBOX_FLAG:
        _redirect_log(jobdir)
        _quiet_errors()
        return mailbox(arg, jobdir)
    _redirect_log(jobdir)
    _quiet_errors()
    if mode == SELFTEST_FLAG:
        return selftest(arg, jobdir)
    if mode == WORKER_FLAG:
        _harden_parsers()
        return analyze(arg, jobdir)
    return 2
