"""
Windows-Ereignisprotokolle (.evtx) mit einem kleinen, ehrlichen Sigma-Prüfer.

Was geprüft wird
---------------
* EVTX-Datensätze werden mit ``python-evtx`` gelesen (höchstens 20.000 Stück,
  Dateien über 512 MiB werden nicht geöffnet).
* Systemfelder (EventID, Provider, Computer, Kanal, Zeit) und die EventData-
  Werte werden aus dem XML gezogen. Kaputte Datensätze werden gezählt, nicht
  als Ausnahme nach oben gereicht.
* Regeln liegen als YAML unter ``resources/sigma``. Unterstützt wird die
  übliche Auswahlform ``selection`` mit Feld/Wert-Paaren, Listen (ODER),
  ``|all`` sowie ``|contains``, ``|startswith``, ``|endswith`` und ``|re``.
  Bedingungen dürfen ``and``, ``or``, ``not`` und Klammern enthalten.

Bewusste Grenzen
----------------
* Kein vollständiger Sigma-Übersetzer: ``1 of ...``, ``|base64``, ``|cidr``,
  ``|windash``, Korrelationen und Logsource-Filter werden nicht ausgewertet.
  Regeln mit unbekannten Zusätzen werden mit einer Meldung übersprungen.
* Keine Channel-Erzwingung: Die Regeln filtern über EventID und Felder. Das
  hält den Prüfer klein, kann aber bei gleichnamigen Feldern anderer Kanäle
  treffen. Die Regeln sind entsprechend eng gefasst.
* Die Regeln sind unsere eigenen (GPL-3.0-or-later), keine SigmaHQ-Sammlung.

Der Analyzer läuft im Sandbox-Worker: nur lesen, keine Unterprozesse.
"""
from __future__ import annotations

import fnmatch
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime
from pathlib import Path

from .base import finding

MAX_RECORDS = 20_000
MAX_BYTES = 512 * 1024 * 1024
MAX_MATCHES = 50
MAX_FINDINGS = 50
MAX_VALUE = 4_000
MAX_FIELD_CHARS = 120

LEVEL_SEVERITY = {
    "critical": "CRIT",
    "high": "CRIT",
    "medium": "WARN",
    "low": "INFO",
    "informational": "INFO",
}
ALLOWED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all"}

try:
    from config.settings import RESOURCE_DIR
    SIGMA_DIR = Path(RESOURCE_DIR) / "sigma"
except Exception:                       # source tree or a broken config
    SIGMA_DIR = Path(__file__).resolve().parents[2] / "resources" / "sigma"


class _Unsupported(Exception):
    pass


# ─── Sigma: Regeln laden und prüfen ──────────────────────────────────────────
def _rule_files():
    if not SIGMA_DIR.is_dir():
        return []
    return sorted(SIGMA_DIR.glob("*.yml"))


def _validate_selection(sel):
    """Prüft eine Auswahl, ohne ein Ereignis zu brauchen."""
    if isinstance(sel, list):
        for item in sel:
            if isinstance(item, dict):
                _validate_selection(item)
        return
    if not isinstance(sel, dict):
        raise _Unsupported("Auswahl ist keine Abbildung")
    for key in sel:
        field, *mods = str(key).split("|")
        if not field.strip():
            raise _Unsupported(f"Feldname fehlt in {key!r}")
        for mod in mods:
            if mod.lower() not in ALLOWED_MODIFIERS:
                raise _Unsupported(f"Zusatz |{mod} wird nicht unterstützt")


def load_rules(directory=None):
    """Lädt die YAML-Regeln. → (rules, errors). Fehler brechen nichts ab."""
    import yaml

    rules, errors = [], []
    for path in sorted(Path(directory or SIGMA_DIR).glob("*.yml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("kein YAML-Objekt")
            det = doc.get("detection")
            if not isinstance(det, dict):
                raise ValueError("detection fehlt")
            for name, sel in det.items():
                if name == "condition":
                    continue
                _validate_selection(sel)
            condition = det.get("condition")
            if not (isinstance(condition, str) and condition.strip()):
                raise ValueError("condition fehlt")
            _parse_condition(condition)
            title = str(doc.get("title") or "").strip()
            if not title:
                raise ValueError("title fehlt")
            doc["_file"] = path.name
            rules.append(doc)
        except Exception as e:
            errors.append({"file": path.name, "error": f"{type(e).__name__}: {e}"})
    return rules, errors


# ─── Sigma: Bedingung (sicher, ohne eval) ────────────────────────────────────
_TOKEN = re.compile(r"\s*(\(|\)|\b(?:and|or|not)\b|[A-Za-z_][A-Za-z0-9_.-]*)")


def _tokenize(text):
    pos, out = 0, []
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise ValueError(f"unerwartetes Zeichen bei {text[pos:pos + 20]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


class _ConditionParser:
    def __init__(self, tokens, selections):
        self.tokens, self.i, self.sel = tokens, 0, selections

    def peek(self):
        return self.tokens[self.i].lower() if self.i < len(self.tokens) else None

    def take(self):
        tok = self.tokens[self.i]
        self.i += 1
        return tok

    def expr(self):
        value = self.term()
        while self.peek() == "or":
            self.take()
            value = self.term() or value
        return value

    def term(self):
        value = self.factor()
        while self.peek() == "and":
            self.take()
            value = self.factor() and value
        return value

    def factor(self):
        tok = self.peek()
        if tok == "not":
            self.take()
            return not self.factor()
        if tok == "(":
            self.take()
            value = self.expr()
            if self.peek() != ")":
                raise ValueError("schließende Klammer fehlt")
            self.take()
            return value
        if tok is None or tok in (")", "and", "or"):
            raise ValueError("Ausdruck unvollständig")
        name = self.take()
        if name not in self.sel:
            raise ValueError(f"unbekannte Auswahl {name!r}")
        return self.sel[name]()

    def parse(self):
        value = self.expr()
        if self.i != len(self.tokens):
            raise ValueError("unerwarteter Rest in der Bedingung")
        return value


def _parse_condition(text):
    """Prüft die Bedingung, ohne sie auszuführen (Namen gelten als bekannt)."""
    tokens = _tokenize(text)
    names = {t for t in tokens if t.lower() not in ("and", "or", "not", "(", ")")}
    _ConditionParser(tokens, {n: (lambda: False) for n in names}).parse()


def _eval_condition(text, selections):
    return _ConditionParser(_tokenize(text), selections).parse()


# ─── Sigma: Feldvergleich ────────────────────────────────────────────────────
def _lookup(event, field):
    """Case-insensitive Feldzugriff; Punkte gehen in verschachtelte Werte."""
    parts = str(field).split(".")
    cur = event
    for part in parts:
        found = None
        if isinstance(cur, dict):
            for key, value in cur.items():
                if str(key).lower() == part.lower():
                    found = value
                    break
        if found is None:
            # EventData als Rückfallebene: Sigma-Felder stehen oft nur dort.
            data = event.get("EventData") if isinstance(event, dict) else None
            if isinstance(data, dict) and "." not in str(field):
                for key, value in data.items():
                    if str(key).lower() == str(field).lower():
                        return value
            return None
        cur = found
    return cur


def _match_one(actual, expected, mods):
    if actual is None:
        return expected in (None, "")
    if isinstance(actual, (list, tuple, set)):
        return any(_match_one(v, expected, mods) for v in actual)
    if isinstance(expected, bool):
        return str(actual).strip().lower() == str(expected).lower()
    a = str(actual)
    e = str(expected)
    if "re" in mods:
        try:
            return re.search(e, a, re.I) is not None
        except re.error as exc:
            raise _Unsupported(f"ungültiger regulärer Ausdruck: {exc}")
    if "contains" in mods:
        return e.lower() in a.lower()
    if "startswith" in mods:
        return a.lower().startswith(e.lower())
    if "endswith" in mods:
        return a.lower().endswith(e.lower())
    if "*" in e or "?" in e:
        return fnmatch.fnmatchcase(a.lower(), e.lower())
    return a.strip().lower() == e.strip().lower()


def _selection_matches(sel, event):
    if isinstance(sel, list):
        return any(_selection_matches(s, event) for s in sel if isinstance(s, dict))
    if not isinstance(sel, dict) or not sel:
        return False
    for key, expected in sel.items():
        field, *mods = str(key).split("|")
        mods = [m.lower() for m in mods]
        actual = _lookup(event, field)
        values = expected if isinstance(expected, list) else [expected]
        if not values:
            return False
        if "all" in mods:
            ok = all(_match_one(actual, v, [m for m in mods if m != "all"]) for v in values)
        else:
            ok = any(_match_one(actual, v, mods) for v in values)
        if not ok:
            return False
    return True


def _rule_matches(rule, event):
    det = rule.get("detection") or {}
    selections = {}
    for name, sel in det.items():
        if name == "condition":
            continue
        selections[name] = (lambda s=sel: _selection_matches(s, event))
    conditions = det.get("condition")
    if isinstance(conditions, list):
        return any(_eval_condition(str(c), selections) for c in conditions)
    return _eval_condition(str(conditions), selections)


# ─── EVTX lesen ──────────────────────────────────────────────────────────────
def _local(tag):
    return str(tag).rsplit("}", 1)[-1]


def _event_from_xml(xml):
    root = ET.fromstring(xml)
    system = next((c for c in root.iter() if _local(c.tag) == "System"), None)
    if system is None:
        raise ValueError("System-Abschnitt fehlt")
    event = {}
    for child in system:
        name = _local(child.tag)
        if name == "EventID":
            event["EventID"] = (child.text or "").strip()
        elif name == "Provider":
            event["Provider"] = child.attrib.get("Name", "")
        elif name == "Computer":
            event["Computer"] = (child.text or "").strip()
        elif name == "Channel":
            event["Channel"] = (child.text or "").strip()
        elif name == "TimeCreated":
            event["TimeCreated"] = child.attrib.get("SystemTime", "")
        elif name == "EventRecordID":
            event["EventRecordID"] = (child.text or "").strip()
    data = {}
    index = 0
    for node in root.iter():
        if _local(node.tag) != "Data":
            continue
        index += 1
        key = node.attrib.get("Name") or f"Data{index}"
        value = (node.text or "").strip()
        if len(value) > MAX_VALUE:
            value = value[:MAX_VALUE] + "…"
        if key not in data:
            data[key] = value
    event["EventData"] = data
    for key, value in data.items():
        event.setdefault(key, value)
    if not event.get("EventID"):
        raise ValueError("EventID fehlt")
    return event


def _safe_time(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).isoformat()
    except (TypeError, ValueError):
        return str(value or "")


def _sample_fields(event):
    out = {}
    for key, value in (event.get("EventData") or {}).items():
        if key.lower() in ("scriptblocktext", "scriptblock"):
            continue                     # can be huge; rule already matched it
        text = str(value)
        out[str(key)[:40]] = text[:MAX_FIELD_CHARS]
        if len(out) >= 8:
            break
    return out


class EvtxAnalyzer:
    name = "evtx"

    def applies(self, ctx):
        return ctx.subtype == "evtx" or ctx.ext == ".evtx"

    def run(self, ctx):
        rules, rule_errors = load_rules()
        d = {
            "records_total": 0, "records_bad": 0, "rules_loaded": len(rules),
            "rule_errors": rule_errors[:20], "matches": [], "matched": 0,
            "channels": {}, "event_ids_top": {}, "time_span": None,
        }
        findings = []
        if ctx.size > MAX_BYTES:
            d["error"] = f"Datei ist größer als {MAX_BYTES // (1024 * 1024)} MiB und wird nicht geöffnet"
            findings.append(finding("evtx_parse_error", d["error"], "INFO"))
            return {"data": d, "findings": findings}

        try:
            from Evtx.Evtx import Evtx
        except Exception as e:
            d["error"] = f"python-evtx nicht verfügbar: {type(e).__name__}: {e}"
            findings.append(finding("evtx_parse_error", d["error"], "INFO"))
            return {"data": d, "findings": findings}

        channels, ids = Counter(), Counter()
        times = []
        matched_rules = Counter()
        try:
            with Evtx(ctx.path) as log:
                for i, record in enumerate(log.records()):
                    if i >= MAX_RECORDS:
                        d["truncated"] = True
                        break
                    d["records_total"] += 1
                    try:
                        event = _event_from_xml(record.xml())
                    except Exception:
                        d["records_bad"] += 1
                        continue
                    channels[str(event.get("Channel") or "?")[:80]] += 1
                    ids[str(event.get("EventID") or "?")[:20]] += 1
                    when = _safe_time(event.get("TimeCreated"))
                    if when:
                        times.append(when)
                    for rule in rules:
                        try:
                            if not _rule_matches(rule, event):
                                continue
                        except _Unsupported as e:
                            name = rule.get("_file", "?")
                            if not any(x.get("file") == name for x in rule_errors):
                                rule_errors.append({"file": name, "error": str(e)})
                            continue
                        except Exception as e:
                            name = rule.get("_file", "?")
                            if not any(x.get("file") == name for x in rule_errors):
                                rule_errors.append({"file": name, "error": f"{type(e).__name__}: {e}"})
                            continue
                        d["matched"] += 1
                        matched_rules[str(rule.get("title") or rule.get("_file"))] += 1
                        if len(d["matches"]) < MAX_MATCHES:
                            d["matches"].append({
                                "rule": str(rule.get("title") or rule.get("_file"))[:120],
                                "id": str(rule.get("id") or "")[:60],
                                "level": str(rule.get("level") or "medium"),
                                "event_id": event.get("EventID"),
                                "time": when,
                                "computer": str(event.get("Computer") or "")[:80],
                                "fields": _sample_fields(event),
                            })
                        if len(findings) < MAX_FINDINGS:
                            level = str(rule.get("level") or "medium").lower()
                            sev = LEVEL_SEVERITY.get(level, "WARN")
                            where = " · ".join(x for x in (str(event.get("Computer") or ""),
                                                           when.replace("+00:00", "Z")) if x)
                            desc = (f"{rule.get('title') or 'Sigma-Treffer'} · "
                                    f"EventID {event.get('EventID')} · {where}").strip(" ·")
                            findings.append(finding("evtx_match", desc[:200], sev,
                                                    rule_id=str(rule.get("id") or ""),
                                                    event_id=event.get("EventID")))
        except Exception as e:
            d["error"] = f"EVTX nicht lesbar: {type(e).__name__}: {e}"
            findings.append(finding("evtx_parse_error", d["error"], "INFO"))
            return {"data": d, "findings": findings}

        if d["records_total"] == 0:
            d["error"] = "Keine lesbaren Ereignisse gefunden"
            findings.append(finding("evtx_parse_error", d["error"], "INFO"))
        elif d["records_bad"]:
            findings.append(finding("evtx_parse_error",
                                    f"{d['records_bad']:,} von {d['records_total']:,} Datensätzen nicht lesbar",
                                    "INFO"))
        if times:
            d["time_span"] = [min(times), max(times)]
        d["channels"] = dict(channels.most_common(8))
        d["event_ids_top"] = dict(ids.most_common(10))
        d["rules_matched"] = dict(matched_rules.most_common(20))
        d["rule_errors"] = rule_errors[:20]
        if d["matched"]:
            findings.append(finding("evtx_events",
                                    f"{d['matched']:,} Sigma-Treffer in {d['records_total']:,} Ereignissen "
                                    f"({len(matched_rules)} Regeln)", "INFO"))
        return {"data": d, "findings": findings}
