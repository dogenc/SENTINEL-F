"""
╔══════════════════════════════════════════════════════════════╗
║   Falschmeldungs-Paket                                       ║
╚══════════════════════════════════════════════════════════════╝

Ein Nutzer hält ein Urteil für falsch. Ein Klick legt ein kleines,
signiertes Paket ab. Es enthält nur Signale und Hashes, keinen
Dateiinhalt, keinen Pfad und keinen Dateinamen.

    data/fp_reports/fp_<zeit>_<sha8>.json
    data/fp_reports/fp_<zeit>_<sha8>.json.sig

Der Entwickler kann das Paket importieren und die Bewertung mit echten
Fällen nachjustieren. Kein Server, keine Telemetrie.
"""
import datetime
import json
import platform
import re
import sys
from pathlib import Path

from config.settings import APP_VERSION, DATA_DIR

FORMAT = "SENTINEL-F-FALSE-POSITIVE-1"
MAX_FINDINGS = 200


def _safe_note(note, limit=2000):
    """Freitext des Nutzers begrenzen; Zeilenumbrüche bleiben erhalten."""
    text = str(note or "").strip()
    return text[:limit]


def build(result, note=""):
    """
    → dict mit Signalen und Hashes, ohne Inhalte und ohne Pfade.
    """
    result = result or {}
    fi = result.get("file") or {}
    hs = result.get("hashes") or {}
    sc = result.get("score") or {}
    ft = result.get("filetype") or {}
    findings = []
    for f in (sc.get("findings") or [])[:MAX_FINDINGS]:
        if not isinstance(f, dict):
            continue
        findings.append({
            "code": str(f.get("code") or "")[:80],
            "severity": str(f.get("severity") or "")[:16],
            "weight": f.get("weight"),
            "message": str(f.get("message") or "")[:400],
        })
    return {
        "format": FORMAT,
        "created": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "app": {"version": APP_VERSION, "platform": sys.platform,
                "os": f"{platform.system()} {platform.release()}"},
        "file": {
            # bewusst ohne Pfad und ohne Namen
            "extension": str(fi.get("extension") or "")[:32],
            "size": fi.get("size"),
            "kind": str(result.get("kind") or "")[:40],
            "magic": str((result.get("magic") or [""])[0] if isinstance(result.get("magic"), (list, tuple))
                         else result.get("magic") or "")[:120],
            "true_type": str(ft.get("description") or "")[:120],
        },
        "hashes": {k: hs.get(k) for k in ("md5", "sha1", "sha256") if hs.get(k)},
        "score": {"score": sc.get("score"), "level": sc.get("level"),
                  "total_signals": sc.get("total_signals")},
        "findings": findings,
        "sandbox": {k: (result.get("sandbox") or {}).get(k)
                    for k in ("isolated", "integrity", "network")},
        "note": _safe_note(note),
        "privacy": ("No file content, no path and no file name. The note is written by the "
                    "user and may contain personal data."),
    }


def save(result, note="", out_dir=None):
    """
    Schreibt JSON + Signatur. → dict(path, sig, sha256, fingerprint, error)
    """
    out = Path(out_dir or (DATA_DIR / "fp_reports"))
    out.mkdir(parents=True, exist_ok=True)
    bundle = build(result, note)
    sha = (bundle["hashes"].get("sha256") or "nohash")[:8]
    stamp = re.sub(r"[^0-9]", "", bundle["created"])[:14]
    path = out / f"fp_{stamp}_{sha}.json"
    path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")

    info = {"path": str(path), "sig": None, "sha256": None, "fingerprint": None, "error": None}
    try:
        import hashlib
        info["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        info["error"] = str(exc)
    try:
        from core import signing
        sig = signing.sign_file(path)
        info["sig"] = str(sig.get("sig_path") or (str(path) + ".sig"))
        info["fingerprint"] = sig.get("key_fingerprint")
    except Exception as exc:          # Signatur ist Zusatz, das Paket bleibt nutzbar
        info["error"] = f"signing failed: {exc}"
    return info
