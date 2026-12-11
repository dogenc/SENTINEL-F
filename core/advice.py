"""
╔══════════════════════════════════════════════════════════════╗
║   Klartext-Entscheidung für Nicht-Fachleute                  ║
╚══════════════════════════════════════════════════════════════╝

Aus einem Analyse-Ergebnis wird eine kurze Handlungsanweisung:

    DO NOT OPEN  ·  Hand this file to IT security.

Die Karte ist bewusst regelbasiert und ohne KI. Sie nennt nur, was im
Ergebnis steht, und wiederholt keine Zahl, die nicht belegt ist.
"""
import html

from config.settings import APP_CODENAME, APP_VERSION

# Reihenfolge der Stufen wie in config/settings.py SCORE_LEVELS
_ACTIONS = {
    "CRITICAL": ("DO NOT OPEN", "crit",
                 "Hand this file to IT security. Do not double-click it and do not open it on a work PC."),
    "HIGH RISK": ("DO NOT OPEN WITHOUT CHECKING", "err",
                  "Ask IT security before you open this file. Send them the file and this page."),
    "ELEVATED": ("CHECK BEFORE OPENING", "warn",
                 "Open this file only if you expect it. If you do not know the sender, ask first."),
    "LOW RISK": ("PROBABLY SAFE — STAY CAREFUL", "ok",
                 "Nothing serious was found. Still open it only if you expect it."),
    "CLEAN": ("NO DANGER FOUND", "ok",
              "Nothing dangerous was found. That is not a promise: new malware can look clean."),
}

_TEST_CODES = {"test_virus_eicar", "test_spam_gtube"}


def _score(result):
    return (result or {}).get("score") or {}


def _findings(result):
    return [f for f in (_score(result).get("findings") or []) if isinstance(f, dict)]


def _codes(result):
    return {str(f.get("code") or "") for f in _findings(result)}


def _top_reasons(result, limit=3):
    """Die drei schwersten Befunde in Kurzform, ohne Dopplungen."""
    rows = sorted(_findings(result), key=lambda f: float(f.get("weight") or 0), reverse=True)
    out, seen = [], set()
    for f in rows:
        text = str(f.get("message") or f.get("code") or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= limit:
            break
    return out


def decision(result):
    """
    → dict(headline, tone, action, reasons, level, score, test_file, share_text)
    Funktioniert auch für ein fehlgeschlagenes Ergebnis.
    """
    result = result or {}
    sc = _score(result)
    level = str(sc.get("level") or "").upper()
    score = sc.get("score")
    codes = _codes(result)
    test_file = bool(codes & _TEST_CODES)

    if not result.get("ok"):
        headline, tone, action = (
            "ANALYSIS NOT POSSIBLE", "err",
            "Do not open the file. The sandbox could not analyse it, so there is no verdict.")
    elif test_file:
        headline, tone, action = (
            "TEST FILE — DETECTION WORKS", "info",
            "This is a harmless antivirus test file. It proves that SENTINEL-F detects test "
            "patterns. You can delete it.")
        level = level or "TEST"
    elif level in _ACTIONS:
        headline, tone, action = _ACTIONS[level]
    else:
        headline, tone, action = (
            "VERDICT UNCLEAR", "warn",
            "Do not open the file until someone checks the report.")

    reasons = _top_reasons(result)
    return {
        "headline": headline,
        "tone": tone,
        "action": action,
        "reasons": reasons,
        "level": level or "UNKNOWN",
        "score": score,
        "test_file": test_file,
        "share_text": share_text(result, headline, action, reasons),
    }


def share_text(result, headline=None, action=None, reasons=None):
    """Fertiger Text zum Weiterleiten an IT, Chef oder Absender."""
    d = decision(result) if headline is None else {
        "headline": headline, "action": action, "reasons": reasons or []}
    fi = (result or {}).get("file") or {}
    hs = (result or {}).get("hashes") or {}
    sc = _score(result)
    lines = [
        f"{APP_CODENAME} v{APP_VERSION} — file check",
        f"File: {fi.get('name') or 'unknown'}",
        f"Size: {fi.get('size_h') or fi.get('size') or '?'}",
        f"Verdict: {sc.get('level') or '?'} {sc.get('score', '?')}/100 — {d['headline']}",
        f"SHA-256: {hs.get('sha256') or '—'}",
        "",
        d["action"],
    ]
    if d["reasons"]:
        lines += ["", "Main reasons:"] + [f"- {r}" for r in d["reasons"]]
    lines += ["", "This is an automated heuristic check, not proof."]
    return "\n".join(lines)


def print_html(result):
    """Einseitige HTML-Zusammenfassung für den Druck (ohne Bilder, ohne Skripte)."""
    d = decision(result)
    fi = (result or {}).get("file") or {}
    hs = (result or {}).get("hashes") or {}
    reasons = "".join(f"<li>{html.escape(r)}</li>" for r in d["reasons"]) or "<li>No single signal stands out.</li>"
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>{html.escape(str(fi.get('name') or 'File check'))}</title>
<style>
 body {{ font-family: "Segoe UI", Arial, sans-serif; color:#111; margin:28px; }}
 h1 {{ font-size:22pt; margin:0 0 4px 0; }}
 h2 {{ font-size:12pt; margin:22px 0 6px 0; text-transform:uppercase; letter-spacing:1px; color:#555; }}
 .big {{ font-size:20pt; font-weight:bold; margin:10px 0; }}
 .meta td {{ padding:2px 14px 2px 0; font-size:10pt; }}
 .mono {{ font-family: Consolas, monospace; font-size:9pt; }}
 .note {{ border-left:4px solid #999; padding-left:10px; color:#333; }}
</style></head><body>
<h1>{html.escape(str(fi.get('name') or 'File check'))}</h1>
<p>Checked with {html.escape(APP_CODENAME)} v{html.escape(APP_VERSION)} · single-page summary</p>
<div class="big">{html.escape(d['headline'])}</div>
<p class="note">{html.escape(d['action'])}</p>
<h2>What was found</h2><ul>{reasons}</ul>
<h2>File</h2><table class="meta">
<tr><td>Size</td><td>{html.escape(str(fi.get('size_h') or fi.get('size') or '—'))}</td></tr>
<tr><td>Verdict</td><td>{html.escape(str(d['level']))} {html.escape(str(d['score'] if d['score'] is not None else '—'))}/100</td></tr>
<tr><td>SHA-256</td><td class="mono">{html.escape(str(hs.get('sha256') or '—'))}</td></tr>
</table>
<p class="note">Automated heuristic check. It is not proof that the file is safe or dangerous.
The file was not executed.</p>
</body></html>"""
