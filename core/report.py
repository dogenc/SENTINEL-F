"""
Forensische Berichte (HTML, optional PDF) – je Datei oder je Fall.

Grundsätze:
  * eigenständig: kein JavaScript, keine externen Ressourcen, offline lesbar
  * alles, was aus der untersuchten Datei stammt, wird HTML-escaped
  * IOCs werden entschärft (hxxp, [.]) – niemand klickt versehentlich auf C2
  * Beweiskette: SHA-256 zum Analysezeitpunkt, beim Berichtserstellen erneut
    geprüft; neben dem Bericht wird <bericht>.sha256 geschrieben
  * Vorschaubild nur aus der Sandbox (neu kodiertes PNG), nie das Original
  * das HTML nutzt nur Tabellen/Inline-Stile, damit Qt es 1:1 als PDF druckt

Gestaltung (Dossier-Layout):
  dunkles Deckblatt-Band · Aktenzeichen und Klassifizierung · Kennzahlen-Zeile
  · nummerierte Abschnitte · farbige Beweisketten-Leiste (MATCH/MISMATCH) ·
  Befundtabelle mit Schweregrad-Spalte. Alles nur aus Tabellen, Rahmen,
  Hintergrundfarben und Schriften – der Qt-Drucker kennt kein CSS3.
"""
import base64
import datetime
import getpass
import hashlib
import html
import platform
import re
import uuid
from pathlib import Path

from config.settings import APP_NAME, APP_VERSION, APP_CODENAME, SCORE_LEVELS

SEV_COLOR = {"CRIT": "#c4001d", "WARN": "#b36b00", "INFO": "#56606b"}
LEVEL_COLOR = {"CLEAN": "#1b7f3b", "LOW RISK": "#4d7f1b", "ELEVATED": "#b36b00",
               "HIGH RISK": "#c44a00", "CRITICAL": "#c4001d"}
CUSTODY_COLOR = {"MATCH": "#1b7f3b", "MISMATCH": "#c4001d", "UNAVAILABLE": "#b36b00"}
IOC_TYPES = ("url", "domain", "ipv4", "email", "onion", "btc", "xmr", "unc_path", "registry")

# ── Gestaltungs-Palette (nur 6-stellige Hex-Werte: Qt kennt nichts anderes) ──
INK = "#0b1320"          # Deckblatt-Band, Überschriften
INK_SOFT = "#16243a"
BRAND = "#0e7c86"        # Aktenzeichen-Leiste
RULE = "#c8d1db"         # Rahmen
MUTED = "#5b6675"


def esc(v):
    return html.escape("" if v is None else str(v), quote=True)


def defang(v):
    s = str(v)
    for a, b in (("https://", "hxxps://"), ("http://", "hxxp://"), ("ftp://", "fxp://")):
        s = s.replace(a, b).replace(a.upper(), b)
    if "@" in s and "://" not in s:
        s = s.replace("@", "[@]")
    return s.replace(".", "[.]")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_custody(result):
    """SHA-256 der Datei jetzt erneut bilden (nur Hash, kein Parsen) und vergleichen."""
    fi = result.get("file") or {}
    want = ((result.get("hashes") or {}).get("sha256") or "").lower()
    path = fi.get("path")
    now = datetime.datetime.now().isoformat(sep=" ", timespec="seconds")
    if not path or not Path(path).is_file():
        return {"status": "UNAVAILABLE", "checked_at": now, "detail": "File no longer at the recorded path"}
    try:
        got = sha256_file(path)
    except OSError as e:
        return {"status": "UNAVAILABLE", "checked_at": now, "detail": str(e)}
    if got == want:
        return {"status": "MATCH", "checked_at": now, "detail": "File unchanged since analysis", "sha256": got}
    return {"status": "MISMATCH", "checked_at": now, "sha256": got,
            "detail": "File CHANGED since analysis – re-analyse before relying on this report"}


# ── Bausteine ────────────────────────────────────────────────────────────────
CSS = """
body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 9.5pt; color: #1b2330; background: #ffffff;
       margin: 24px; }
p { margin: 3px 0; }
h1 { font-size: 19pt; margin: 0 0 3px 0; color: #0b1320; }
h2 { font-size: 11.5pt; margin: 20px 0 6px 0; padding: 0 0 4px 0; border-bottom: 1.5px solid #0b1320;
     color: #0b1320; }
h3 { font-size: 10.5pt; margin: 14px 0 5px 0; padding: 0 0 3px 0; border-bottom: 1px solid #c8d1db;
     color: #0b1320; }
table { border-collapse: collapse; width: 100%; margin: 4px 0 8px 0; }
th { background: #0b1320; text-align: left; padding: 5px 6px; font-size: 8pt; color: #e8f1f6;
     border: 1px solid #0b1320; }
td { padding: 4px 6px; border: 1px solid #c8d1db; vertical-align: top; font-size: 9pt; }
td.k { width: 168px; color: #3a4657; background: #f2f5f8; font-size: 8.5pt; }
td.num { width: 34px; text-align: center; color: #5b6675; background: #f2f5f8; font-size: 8pt; }
.mono { font-family: Consolas, 'DejaVu Sans Mono', monospace; font-size: 8pt; color: #16243a; }
.muted { color: #5b6675; }
.small { font-size: 8pt; }
a { color: #0b57d0; }
/* Druck (Chromium): Abschnitte nie vom Inhalt trennen, Zeilen nie zerteilen */
@page { size: A4; margin: 0; }
h2, h3 { break-after: avoid; page-break-after: avoid; }
tr, img { break-inside: avoid; page-break-inside: avoid; }
.pb { break-before: page; page-break-before: always; height: 0; margin: 0; }
* { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
"""


def _section(n, title, note=""):
    """Nummerierte Abschnittsüberschrift – Dossier-Gliederung."""
    tail = (f'&nbsp;&nbsp;<span style="font-size:8pt; font-weight:normal; color:{MUTED};">{note}</span>'
            if note else "")
    return (f'<h2><span style="color:{BRAND}; font-weight:bold;">{n:02d}</span> &nbsp;·&nbsp; '
            f'{title}{tail}</h2>')


def _figures(items):
    """Kennzahlen-Zeile: (Beschriftung, Wert, Farbe) je Zelle."""
    cells = "".join(
        f'<td align="center" style="padding:8px 4px; background:#f6f8fa;">'
        f'<span class="small muted">{esc(label)}</span><br>'
        f'<span style="font-size:15pt; font-weight:bold; color:{color};">{esc(value)}</span></td>'
        for label, value, color in items)
    return f'<table width="100%" align="left"><tr>{cells}</tr></table>'


def _banner(label, value, detail, color):
    """Kräftige Status-Leiste (Beweiskette, Klassifizierung)."""
    return ('<table width="100%" align="left"><tr>'
            f'<td style="background:{color}; color:#ffffff; border:1px solid {color}; width:210px;'
            ' padding:7px 8px;">'
            f'<span style="font-size:7.5pt;">{esc(label)}</span><br>'
            f'<b style="font-size:11pt;">{esc(value)}</b></td>'
            f'<td style="background:#f6f8fa; border:1px solid {color}; padding:7px 8px;">{detail}</td>'
            '</tr></table>')


def _kv(rows):
    out = ['<table width="100%" align="left">']
    for k, v, *mono in rows:
        cls = ' class="mono"' if mono and mono[0] else ""
        out.append(f'<tr><td class="k">{esc(k)}</td><td{cls}>{v}</td></tr>')
    out.append("</table>")
    return "".join(out)


def _verdict_box(result):
    sc, th = result.get("score") or {}, result.get("threat") or {}
    level = sc.get("level") or th.get("verdict") or "—"
    col = LEVEL_COLOR.get(level, "#56606b")
    fam = " · ".join(th.get("families") or []) or "—"
    signals = sc.get("total_signals", len(sc.get("findings") or []))
    return ('<table width="100%" align="left"><tr>'
            f'<td style="background:{col}; color:#ffffff; border:1px solid {col}; width:148px;'
            ' text-align:center; padding:12px 8px;">'
            f'<span style="font-size:7.5pt;">ASSESSMENT</span><br>'
            f'<b style="font-size:14pt;">{esc(level)}</b><br>'
            f'<span style="font-size:11pt;">{esc(sc.get("score", "—"))} / 100</span></td>'
            '<td style="padding:10px 12px;">'
            f'<b style="font-size:10pt;">{esc(th.get("headline") or "No summary available")}</b><br>'
            '<span style="font-size:8pt; color:#5b6675;">'
            f'{esc(th.get("critical", 0))} critical · {esc(th.get("warnings", 0))} warnings · '
            f'{esc(signals)} signals · areas: {esc(fam)}</span><br>'
            '<span style="font-size:8pt; color:#5b6675;">Score, mapping and narrative are '
            'deterministic indicators, not proof.</span>'
            '</td></tr></table>')


def _findings(result, limit=None):
    fs = [f for f in (result.get("score") or {}).get("findings", []) if isinstance(f, dict)]
    fs.sort(key=lambda f: ({"CRIT": 0, "WARN": 1}.get(f.get("severity"), 2), -(f.get("weight") or 0)))
    if limit:
        fs = fs[:limit]
    if not fs:
        return '<p class="muted">No findings.</p>'
    rows = "".join(
        f'<tr><td class="num" width="5%">{i + 1}</td>'
        f'<td width="12%" style="color:{SEV_COLOR.get(f.get("severity"), "#333")}; font-weight:bold;">'
        f'{esc(f.get("severity"))}</td>'
        f'<td class="mono" width="22%">{esc(f.get("code"))}</td>'
        f'<td width="33%">{esc(f.get("desc"))}</td><td width="14%">{esc(f.get("source") or "")}</td>'
        f'<td width="14%" style="text-align:right;">{esc(f.get("weight", ""))}</td></tr>'
        for i, f in enumerate(fs))
    return ('<table width="100%" align="left"><tr><th width="5%">#</th><th width="12%">SEV</th>'
            '<th width="22%">CODE</th><th width="33%">EVIDENCE</th><th width="14%">SOURCE</th>'
            '<th width="14%" align="right">WEIGHT</th></tr>'
            f'{rows}</table>')


def _attack(result):
    from engines.attack import map_result
    techs = map_result(result)["techniques"]
    if not techs:
        return '<p class="muted">No signal maps to a MITRE ATT&amp;CK technique.</p>'
    rows = "".join(
        f'<tr><td class="mono" width="18%"><a href="{esc(t["url"])}">{esc(t["id"])}</a></td>'
        f'<td width="28%">{esc(t["name"])}</td><td width="22%">{esc(", ".join(t["tactics"]))}</td>'
        f'<td width="10%" style="color:{SEV_COLOR.get(t["severity"], "#333")}; font-weight:bold;">'
        f'{esc(t["severity"])}</td>'
        f'<td class="mono small" width="22%">{esc(", ".join(t["codes"]))}</td></tr>' for t in techs)
    return ('<table width="100%" align="left"><tr><th width="18%">TECHNIQUE</th><th width="28%">NAME</th>'
            '<th width="22%">TACTIC(S)</th><th width="10%">SEV</th><th width="22%">SIGNALS</th></tr>'
            f'{rows}</table><p class="small muted">Static indicators mapped to ATT&amp;CK – '
            'not observed behaviour.</p>')


def _timeline(result):
    from engines.timeline import build_timeline
    try:
        tl = result.get("timeline") or build_timeline(result)
    except Exception:
        return '<p class="muted">Timeline unavailable.</p>'
    out = []
    for a in tl["anomalies"]:
        col = SEV_COLOR["CRIT"] if a["severity"] == "WARN" else SEV_COLOR["INFO"]
        out.append(f'<p style="color:{col}; margin:2px 0;"><b>{"⚠" if a["severity"] == "WARN" else "ℹ"}</b> '
                   f'{esc(a["desc"])}</p>')
    if not tl["anomalies"]:
        out.append('<p class="muted">No timestamp contradictions.</p>')
    rows = "".join(f'<tr><td class="mono" width="23%">{esc(e["ts"])}</td>'
                   f'<td width="18%">{esc(e["source"])}</td><td width="34%">{esc(e["label"])}</td>'
                   f'<td class="mono small" width="25%">{esc(e["raw"])}</td></tr>' for e in tl["events"])
    out.append(f'<table width="100%" align="left"><tr><th width="23%">TIME (local)</th><th width="18%">'
               f'SOURCE</th><th width="34%">EVENT</th><th width="25%">RAW</th></tr>{rows}</table>')
    return "".join(out)


def _iocs(result):
    iocs = ((((result.get("report") or {}).get("analyzers") or {}).get("baseline") or {}).get("iocs") or {})
    rows = []
    for t in IOC_TYPES:
        for v in (iocs.get(t) or [])[:40]:
            if isinstance(v, str):
                rows.append(f'<tr><td style="width:90px;">{esc(t)}</td>'
                            f'<td class="mono">{esc(defang(v))}</td></tr>')
    if not rows:
        return '<p class="muted">No network or host indicators extracted.</p>'
    return ('<table width="100%" align="left"><tr><th width="14%">TYPE</th>'
            '<th width="86%">INDICATOR (defanged)</th></tr>' + "".join(rows) + '</table>')


def _decision(result):
    """Klartext-Urteil für Nicht-Fachleute, mit fertigem Text zum Weiterleiten."""
    from core import advice
    d = advice.decision(result)
    color = {"crit": "#a8001c", "err": "#c0392b", "warn": "#b36b00",
             "ok": "#1b7f3b", "info": "#1f5f8b"}.get(d["tone"], "#56606b")
    reasons = "".join(f"<li>{esc(r)}</li>" for r in d["reasons"]) or "<li>No single signal stands out.</li>"
    return (f'<div style="border-left:5px solid {color}; padding:8px 12px; margin:6px 0;">'
            f'<p style="font-size:15pt; font-weight:bold; color:{color}; margin:2px 0;">'
            f'{esc(d["headline"])}</p><p style="margin:4px 0;">{esc(d["action"])}</p></div>'
            f'<p><b>What was found</b></p><ul>{reasons}</ul>'
            f'<p class="small muted">Ready-to-send text:</p>'
            f'<pre style="white-space:pre-wrap; font-size:8.5pt; background:#f4f6f8; '
            f'padding:8px; border:1px solid #dde3e8;">{esc(d["share_text"])}</pre>')


def _coverage(result):
    """Wie viel des Urteils beruht auf direkten Belegen?"""
    from core import evidence
    c = evidence.coverage(result)
    if c["percent"] is None:
        bar = '<p class="muted">No signal fired, so there is nothing to weigh.</p>'
    elif c["hard"] == 0:
        hint_word = "hint" if c["hint"] == 1 else "hints"
        bar = (f'<p>Only hints fired ({c["hint"]} {hint_word}); there is no direct proof in this '
               f'result.</p>')
    else:
        hint_word = "hint" if c["hint"] == 1 else "hints"
        bar = (f'<p><b>{c["percent"]}%</b> of the score comes from direct proof '
               f'({c["hard"]} direct, {c["hint"]} {hint_word}).</p>'
               f'<table width="100%"><tr><td style="background:#e9eef2; height:8px;">'
               f'<table width="{max(1, min(100, c["percent"]))}%" style="background:#1f5f8b;">'
               f'<tr><td style="height:8px;"></td></tr></table></td></tr></table>')
    gaps = "".join(f"<li>{esc(m)}</li>" for m in c["missing"])
    return (bar + f'<p class="small muted">{esc(c["note"])}</p>'
            f'<p><b>Missing checks</b></p><ul class="small">{gaps}</ul>')


def _narrative(result, similar):
    from engines import detective
    ev = detective.build_evidence(result, similar=similar)
    text = detective.narrative(ev, lang="en")
    lines = "".join(f'<p style="margin:3px 0;">{esc(l)}</p>' for l in text.splitlines())
    items = "".join(f'<tr><td class="mono" width="7%">{esc(e["id"])}</td>'
                    f'<td width="11%">{esc(e["kind"])}</td><td width="82%">{esc(e["text"])}</td></tr>'
                    for e in ev)
    return (f'{lines}<p class="small muted">Rule-based and deterministic: every statement cites the evidence '
            f'items below.</p><table width="100%" align="left"><tr><th width="7%">ID</th>'
            f'<th width="11%">KIND</th><th width="82%">EVIDENCE</th></tr>{items}</table>')


def _chain(result):
    from engines.payloads import flatten
    rows = list(flatten(result.get("payloads")))
    if not rows:
        return '<p class="muted">No hidden stages found.</p>'
    body = "".join(
        f'<tr><td width="30%" style="padding-left:{6 + 18 * (d - 1)}px;">{"└ " if d > 1 else ""}{esc(n.get("name"))}</td>'
        f'<td width="12%">{esc(n.get("source"))}</td>'
        f'<td width="12%">{esc(n.get("true_type") or n.get("kind"))}</td>'
        f'<td width="14%" style="color:{LEVEL_COLOR.get(n.get("level"), "#333")}; font-weight:bold;">'
        f'{esc(n.get("level"))} {esc(n.get("score"))}</td>'
        f'<td class="mono small" width="18%">{esc((n.get("sha256") or "")[:16])}…</td>'
        f'<td width="14%">{esc(n.get("cause") or n.get("error") or "")}</td></tr>' for d, n in rows)
    return ('<table width="100%" align="left"><tr><th width="30%">STAGE</th><th width="12%">FOUND AS</th>'
            '<th width="12%">TRUE TYPE</th><th width="14%">VERDICT</th><th width="18%">SHA-256</th>'
            f'<th width="14%">CAUSE</th></tr>{body}</table><p class="small muted">Extracted in memory and analysed; '
            'nothing was executed.</p>')


def _similar(rows):
    if not rows:
        return '<p class="muted">No similar file in the local history.</p>'
    body = "".join(
        f'<tr><td width="27%">{esc(r.get("name"))}</td>'
        f'<td width="16%">{esc("TLSH " + str(r["distance"]) if r.get("distance") is not None else ("camera noise r=" + str(r["ncc"])) if r.get("ncc") is not None else "exact")}</td>'
        f'<td width="17%">{esc(", ".join(r.get("match") or []))}</td>'
        f'<td width="14%">{esc(r.get("level"))} {esc(r.get("score"))}</td>'
        f'<td width="13%">{esc(r.get("case_name") or "—")}</td>'
        f'<td class="mono small" width="13%">{esc((r.get("sha256") or "")[:16])}…</td></tr>'
        for r in rows)
    return ('<table width="100%" align="left"><tr><th width="28%">FILE</th><th width="15%">MATCH</th>'
            '<th width="14%">BY</th><th width="15%">VERDICT</th><th width="13%">CASE</th>'
            f'<th width="15%">SHA-256</th></tr>{body}</table>')


def _preview(result):
    sb = result.get("sandbox") or {}
    png = sb.get("preview_png")
    if not (sb.get("isolated") and png and Path(png).is_file()):
        return ""
    try:
        data = Path(png).read_bytes()
    except OSError:
        return ""
    if len(data) > 4 << 20 or not data.startswith(b"\x89PNG"):
        return ""
    return (f'<p class="small muted">Re-encoded inside the sandbox – the original file was never '
            f'rendered by the report.</p><img src="data:image/png;base64,{base64.b64encode(data).decode()}" '
            f'width="420">')


def _header(title, subtitle, examiner, report_id, kicker="FORENSIC DOSSIER"):
    """Deckblatt-Band: Produkt, Aktenzeichen, Prüfer, Zeitstempel, Klassifizierung."""
    now = datetime.datetime.now().isoformat(sep=" ", timespec="seconds")
    return (
        '<table width="100%" align="left"><tr>'
        f'<td colspan="2" style="background:{INK}; border:1px solid {INK}; padding:13px 16px;">'
        f'<span style="color:#7fe3d4; font-size:7.5pt;">{esc(APP_CODENAME)} · '
        f'{esc(APP_NAME)} v{esc(APP_VERSION)}</span><br>'
        f'<span style="color:#ffffff; font-size:17pt; font-weight:bold;">{esc(kicker)}</span><br>'
        f'<span style="color:#e8f1f6; font-size:10.5pt;">{esc(title)}</span><br>'
        f'<span style="color:#8fa3b5; font-size:8pt;">{esc(subtitle)}</span></td>'
        '</tr><tr>'
        f'<td style="background:{INK_SOFT}; border:1px solid {INK}; padding:6px 16px; width:62%;'
        ' color:#c9d4dc; font-size:8pt;">'
        f'<span style="color:#7fe3d4;">REPORT ID</span> '
        f'<b style="color:#ffffff;">{esc(report_id)}</b><br>'
        f'<span style="color:#7fe3d4;">GENERATED</span> {esc(now)}</td>'
        f'<td style="background:{INK_SOFT}; border:1px solid {INK}; padding:6px 16px;'
        ' color:#c9d4dc; font-size:8pt;" align="right">'
        f'<span style="color:#7fe3d4;">EXAMINER</span> '
        f'<b style="color:#ffffff;">{esc(examiner or "—")}</b></td>'
        '</tr><tr>'
        f'<td colspan="2" style="background:{BRAND}; border:1px solid {BRAND}; padding:5px 16px;'
        ' color:#ffffff; font-size:7.5pt; font-weight:bold;">'
        'CLASSIFICATION: INTERNAL FORENSIC WORKING PAPER · GENERATED OFFLINE · '
        'INTEGRITY VIA SHA-256 SIDECAR</td>'
        '</tr></table>')


def _footer():
    return ('<table width="100%" align="left" style="margin-top:22px;"><tr>'
            f'<td style="border:none; border-top:1px solid {RULE}; padding-top:6px;" class="small muted">'
            'Heuristic scores and mappings are indicators, not proof. Verify critical findings manually. '
            'Indicators are defanged. This report contains no executable content. Integrity: compare the '
            'SHA-256 of this file with the accompanying <span class="mono">.sha256</span> file.'
            '</td></tr></table>'
            f'<p class="small" style="text-align:center; color:{MUTED}; margin-top:10px;">'
            f'— END OF REPORT · {esc(APP_CODENAME)} · {esc(APP_VERSION)} —</p>')


def _wrap(title, body):
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>{esc(title)}</title>'
            f'<style>{CSS}</style></head><body>{body}</body></html>')


# ── Datei-Bericht ────────────────────────────────────────────────────────────
def file_report_html(result, examiner="", similar=None, custody=None):
    fi, hs = result.get("file") or {}, result.get("hashes") or {}
    ft = result.get("filetype") or {}
    fp = result.get("fingerprints") or {}
    sb = result.get("sandbox") or {}
    custody = custody or verify_custody(result)
    rid = uuid.uuid4().hex[:12].upper()
    name = fi.get("name") or "—"
    cust_col = CUSTODY_COLOR.get(custody["status"], "#b36b00")

    iso = ("Isolated worker · integrity {} · no child processes · RAM ≤ {} GiB · {} s".format(
        sb.get("integrity", "?"), (sb.get("memory_limit") or 0) >> 30, sb.get("seconds", "?"))
        if sb.get("isolated") else "Analysed in-process (sandbox not available on this platform)")
    hist = result.get("history") or {}

    n = [0]

    def sec(title, note=""):
        n[0] += 1
        return _section(n[0], title, note)

    parts = [_header(name, "Single-file analysis · heuristic assessment", examiner, rid,
                     kicker="FORENSIC REPORT"),
             sec("Verdict"),
             _verdict_box(result),
             sec("Decision for the user"),
             _decision(result)]
    parts += [sec("Chain of custody"),
              _banner("CHAIN OF CUSTODY", custody["status"],
                      f'<b>Re-hashed at report time</b> · {esc(custody["checked_at"])} · '
                      f'{esc(custody["detail"])}', cust_col),
              _kv([
                  ("Analysed at", esc(result.get("timestamp"))),
                  ("Analysis environment", esc(iso)),
                  ("Workstation / user", esc(f"{platform.node()} / {getpass.getuser()}")),
                  ("History record", esc(f"#{hist['id']} (stored result)" if hist.get("id") else "live analysis")),
                  ("SHA-256 at analysis", esc(hs.get("sha256")), True),
                  ("Re-verified at report time", f'<b style="color:{cust_col};">{esc(custody["status"])}</b> · '
                                                f'{esc(custody["checked_at"])}'),
                  ("File modified / created (FS)", esc(f'{fi.get("modified", "—")} / {fi.get("created", "—")}')),
              ])]
    parts += [sec("Evidence item"), _kv([
        ("File name", esc(name)), ("Recorded path", esc(fi.get("path")), True),
        ("Size", f'{esc(fi.get("size_h"))} ({esc(fi.get("size"))} bytes)'),
        ("True type", esc(ft.get("description") or result.get("kind"))),
        ("Extension", esc(fi.get("extension"))),
        ("MD5", esc(hs.get("md5")), True), ("SHA-1", esc(hs.get("sha1")), True),
        ("SHA-256", esc(hs.get("sha256")), True),
        ("TLSH", esc(fp.get("tlsh") or "—"), True), ("Imphash", esc(fp.get("imphash") or "—"), True),
        ("Rich header", esc(fp.get("rich") or "—"), True),
    ])]
    parts += [sec("Investigator narrative"), _narrative(result, similar)]
    parts += [sec("Findings"), _findings(result)]
    parts += [sec("Evidence coverage"), _coverage(result)]
    parts += [sec("Payload chain"), _chain(result)]
    parts += [sec("MITRE ATT&amp;CK"), _attack(result)]
    parts += [sec("Timeline"), _timeline(result)]
    parts += [sec("Indicators of compromise"), _iocs(result)]
    if similar is not None:
        parts += [sec("Similar files"), _similar(similar)]
    if result.get("intel"):
        rows = "".join(f'<tr><td width="22%">{esc(k)}</td><td width="18%">'
                       f'{esc(v.get("status"))}</td><td width="60%">{esc(v.get("detail"))}</td></tr>'
                       for k, v in result["intel"].items() if not k.startswith("_"))
        parts += [sec("Threat intelligence (hash lookup)"),
                  f'<table width="100%" align="left"><tr><th width="22%">SERVICE</th>'
                  f'<th width="18%">RESULT</th><th width="60%">DETAIL</th></tr>{rows}</table>'
                  '<p class="small muted">Only the SHA-256 was sent to these services.</p>']
    meta = (result.get("report") or {}).get("metadata")
    if isinstance(meta, dict) and meta:
        rows = [(k, esc(str(v)[:300])) for k, v in list(meta.items())[:60] if not str(k).startswith("piexif.")]
        parts += [sec("Metadata"), _kv(rows)]
    prev = _preview(result)
    if prev:
        parts += [sec("Preview"), prev]
    parts.append(_footer())
    return _wrap(f"{APP_CODENAME} report · {name}", "".join(parts))


# ── Fall-Bericht ─────────────────────────────────────────────────────────────
def case_report_html(db, case_id, examiner="", per_file_findings=5):
    from engines.attack import map_result
    from core.iocgraph import graph_from_db
    case = next((c for c in db.list_cases() if c["id"] == case_id), None)
    if case is None:
        raise ValueError(f"case {case_id} not found")
    rows = db.list_analyses(case_id=case_id, limit=5000)
    results = [(r, db.get_result(r["id"])) for r in rows]
    rid = uuid.uuid4().hex[:12].upper()
    levels = {}
    for r in rows:
        levels[r["level"]] = levels.get(r["level"], 0) + 1
    order = [lab for _, lab, _k in SCORE_LEVELS][::-1]
    dist = " · ".join(f'<b style="color:{LEVEL_COLOR.get(l, "#333")}">{esc(l)}</b> {levels[l]}'
                      for l in order if levels.get(l)) or "—"

    n = [0]

    def sec(title, note=""):
        n[0] += 1
        return _section(n[0], title, note)

    techs = {}
    for _r, res in results:
        for t in map_result(res or {})["techniques"]:
            if t["severity"] == "INFO":
                continue
            e = techs.setdefault(t["id"], dict(t, files=0))
            e["files"] += 1
    g = graph_from_db(db, case_id=case_id)
    unique = len({r["sha256"] for r in rows})
    parts = [_header(f"Case Report · {case['name']}", case.get("description") or "Case summary",
                     examiner, rid, kicker="CASE DOSSIER"),
             _figures([("ANALYSES", len(rows), INK_SOFT), ("UNIQUE FILES", unique, INK_SOFT),
                       ("HIGHEST SCORE", max((r["score"] or 0) for r in rows) if rows else "—",
                        LEVEL_COLOR.get(max(rows, key=lambda r: r["score"] or 0)["level"], INK)
                        if rows else INK_SOFT),
                       ("TECHNIQUES", len(techs), INK_SOFT),
                       ("SHARED IOCS", len(g["iocs"]), INK_SOFT)]),
             sec("Case summary"),
             _kv([("Case", esc(case["name"])), ("Opened", esc(case["created_at"])),
                  ("Analyses", esc(len(rows))), ("Unique files", esc(unique)),
                  ("Verdicts", dist),
                  ("Highest score", esc(max((r["score"] or 0) for r in rows) if rows else "—"))])]
    body = "".join(
        f'<tr><td class="mono small" width="20%">{esc(r["analyzed_at"])}</td>'
        f'<td width="24%">{esc(r["name"])}</td>'
        f'<td width="14%" style="color:{LEVEL_COLOR.get(r["level"], "#333")}; font-weight:bold;">'
        f'{esc(r["level"])} {esc(r["score"])}</td>'
        f'<td width="27%">{esc(r["headline"])}</td>'
        f'<td class="mono small" width="15%">{esc(r["sha256"][:16])}…</td></tr>'
        for r in sorted(rows, key=lambda r: -(r["score"] or 0)))
    parts += [sec("Evidence items"),
              f'<table width="100%" align="left"><tr><th width="20%">ANALYSED</th><th width="24%">FILE</th>'
              '<th width="14%">VERDICT</th><th width="27%">HEADLINE</th>'
              f'<th width="15%">SHA-256</th></tr>{body}</table>']

    if techs:
        trs = "".join(f'<tr><td class="mono" width="18%"><a href="{esc(t["url"])}">{esc(t["id"])}</a></td>'
                      f'<td width="28%">{esc(t["name"])}</td><td width="38%">{esc(", ".join(t["tactics"]))}</td>'
                      f'<td align="right" width="16%">{t["files"]}</td></tr>'
                      for t in sorted(techs.values(), key=lambda t: -t["files"]))
        parts += [sec("MITRE ATT&amp;CK"),
                  f'<table width="100%" align="left"><tr><th width="18%">TECHNIQUE</th><th width="28%">NAME</th>'
                  f'<th width="38%">TACTIC(S)</th><th width="16%" align="right">FILES</th></tr>'
                  f'{trs}</table>']

    parts.append(sec("Shared infrastructure"))
    if g["iocs"] or g["clusters"]:
        trs = "".join(f'<tr><td style="width:90px;">{esc(i["type"])}</td>'
                      f'<td class="mono">{esc(defang(i["value"]))}</td>'
                      f'<td>{esc(", ".join(g["files"][s]["name"] for s in i["files"]))}</td></tr>'
                      for i in g["iocs"][:60])
        parts.append(f'<table width="100%" align="left"><tr><th>TYPE</th><th>INDICATOR (defanged)</th><th>SEEN IN</th></tr>{trs}</table>')
        for c in g["clusters"]:
            parts.append(f'<p><b>{esc(c["name"])}</b> – {len(c["files"])} files, {len(c["iocs"])} shared IOCs, '
                         f'max score {esc(c["max_score"])}: {esc(", ".join(g["files"][s]["name"] for s in c["files"]))}</p>')
    else:
        parts.append('<p class="muted">No indicators shared between files of this case.</p>')

    parts.append(sec("Per-file detail"))
    for r, res in results:
        if not res:
            continue
        hs = res.get("hashes") or {}
        # Eine Datei bleibt als Block zusammen: Überschrift, Verdikt, Hashes und
        # Befunde rutschen gemeinsam auf die nächste Seite.
        parts.append('<div class="group">'
                     + f'<h3>{esc(r["name"])}</h3>' + _verdict_box(res)
                     + _kv([("SHA-256", esc(hs.get("sha256")), True),
                            ("Path", esc((res.get("file") or {}).get("path")), True),
                            ("Analysed", esc(r["analyzed_at"]))])
                     + _findings(res, limit=per_file_findings) + '</div>')
    parts.append(_footer())
    return _wrap(f"{APP_CODENAME} case report · {case['name']}", "".join(parts))


# ── Schreiben ────────────────────────────────────────────────────────────────
def write_report(html_text, path):
    """HTML oder PDF (nach Endung) schreiben + <datei>.sha256. → SHA-256 des Berichts."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix.lower() == ".pdf":
        _write_pdf(html_text, path)
    else:
        path.write_text(html_text, encoding="utf-8")
    digest = sha256_file(path)
    Path(str(path) + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return digest


def _write_pdf(html_text, path):
    """PDF schreiben: Chromium druckt (echtes CSS-Paging), sonst Qt."""
    if not _pdf_via_webengine(html_text, path):
        _pdf_via_qt(html_text, path)


def _pdf_via_webengine(html_text, path):
    """HTML mit Chromium als PDF drucken.

    Qt zerreißt beim eigenen PDF-Druck Tabellenzeilen und lässt Überschriften
    allein am Seitenende stehen. Chromium versteht `break-inside: avoid` und
    druckt die Seiten wie im Browser. Ohne QtWebEngine → False.
    """
    import os
    import tempfile
    os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS",
                          "--no-sandbox --disable-gpu --disable-dev-shm-usage")
    try:
        from PyQt6.QtCore import QEventLoop, QMarginsF, QTimer, QUrl
        from PyQt6.QtGui import QPageLayout, QPageSize
        from PyQt6.QtWidgets import QApplication
        from PyQt6.QtWebEngineWidgets import QWebEngineView
    except ImportError:
        return False
    app = QApplication.instance()
    if app is None or not app.arguments():
        return False      # Chromium bricht ohne Programmnamen im argv ab
    fd, tmp_name = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    tmp = Path(tmp_name)
    view = None
    try:
        tmp.write_text(html_text.replace("margin: 24px;", "margin: 0;"), encoding="utf-8")
        view = QWebEngineView()
        page = view.page()
        state = {}
        loaded = QEventLoop()
        page.loadFinished.connect(lambda ok: (state.update(loaded=ok), loaded.quit()))
        view.load(QUrl.fromLocalFile(str(tmp)))
        QTimer.singleShot(20000, loaded.quit)
        loaded.exec()
        if not state.get("loaded"):
            return False
        settled = QEventLoop()          # Schriften und Layout abwarten
        QTimer.singleShot(600, settled.quit)
        settled.exec()
        printed = QEventLoop()
        page.pdfPrintingFinished.connect(
            lambda _p, ok: (state.update(printed=ok), printed.quit()))
        page.printToPdf(str(path), QPageLayout(
            QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Portrait,
            QMarginsF(12, 12, 12, 12), QPageLayout.Unit.Millimeter))
        QTimer.singleShot(40000, printed.quit)
        printed.exec()
        data = Path(path).read_bytes() if Path(path).is_file() else b""
        return bool(state.get("printed")) and data.startswith(b"%PDF") and len(data) > 2000
    except Exception:
        return False
    finally:
        if view is not None:
            view.deleteLater()
        try:
            tmp.unlink()
        except OSError:
            pass


def _pdf_via_qt(html_text, path):
    from PyQt6.QtGui import QTextDocument, QPageSize, QPageLayout
    from PyQt6.QtCore import QMarginsF
    from PyQt6.QtPrintSupport import QPrinter
    printer = QPrinter(QPrinter.PrinterMode.HighResolution)
    printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
    printer.setOutputFileName(str(path))
    printer.setPageLayout(QPageLayout(QPageSize(QPageSize.PageSizeId.A4), QPageLayout.Orientation.Portrait,
                                      QMarginsF(12, 12, 12, 12), QPageLayout.Unit.Millimeter))
    doc = QTextDocument()
    doc.setDocumentMargin(0)
    doc.setHtml(html_text.replace("margin: 24px;", "margin: 0;"))
    page = printer.pageRect(QPrinter.Unit.Point).size()
    doc.setPageSize(page)                     # volle Druckbreite nutzen
    try:
        _break_before_sections(doc, html_text, page)
    except Exception:      # Paginierung ist Kosmetik – der Bericht muss trotzdem raus
        pass
    doc.print(printer)


def _break_before_sections(doc, html_text, page):
    """Qt lässt eine Abschnitts-Überschrift allein am Seitenende stehen und
    schiebt die zugehörige Tabelle auf die nächste Seite.

    Die Seitenfüllung wird auf einer kontinuierlichen Kopie gemessen – dort
    sind die Blockhöhen stabil – und dann als Seitenumbruch vor die betroffene
    Überschrift im Druckdokument gesetzt.
    """
    from PyQt6.QtCore import QSizeF
    from PyQt6.QtGui import QTextCursor, QTextDocument, QTextFormat
    flag = QTextFormat.PageBreakFlag.PageBreak_AlwaysBefore
    probe = QTextDocument()
    probe.setDocumentMargin(0)
    probe.setHtml(html_text.replace("margin: 24px;", "margin: 0;"))
    probe.setPageSize(QSizeF(page.width(), 1e7))       # eine lange Seite
    lay = probe.documentLayout()
    tops, block = [], probe.begin()
    while block.isValid():
        if block.blockFormat().headingLevel() == 2:
            tops.append(lay.blockBoundingRect(block).top())
        block = block.next()
    if len(tops) < 2:
        return
    tops.append(lay.documentSize().height())
    heights = [tops[i + 1] - tops[i] for i in range(len(tops) - 1)]

    # Seitenfluss nachrechnen: Abschnitt nur umbrechen, wenn er nicht mehr passt
    page_h = page.height()
    cursor, pushed = 0.0, set()
    for i, h in enumerate(heights):
        if cursor > 1 and cursor + h > page_h - 2:
            pushed.add(i)
            cursor = 0.0
        cursor += h
        if cursor > page_h - 2:                       # Abschnitt länger als Seite
            cursor %= page_h
    if not pushed:
        return

    index, block = 0, doc.begin()
    while block.isValid():
        if block.blockFormat().headingLevel() == 2:
            if index in pushed:
                fmt = block.blockFormat()
                if not (fmt.pageBreakPolicy() & flag):
                    fmt.setPageBreakPolicy(fmt.pageBreakPolicy() | flag)
                    QTextCursor(block).setBlockFormat(fmt)
            index += 1
        block = block.next()
