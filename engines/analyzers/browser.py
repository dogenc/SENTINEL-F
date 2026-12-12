"""
Browser-Artefakte: Chromium (Chrome/Edge/Brave) und Firefox.

Die Datenbank wird nur lesend geöffnet (mode=ro&immutable=1, query_only).
Es werden keine Cookies, Passwörter oder anderen Geheimnisse gelesen.
"""
import ipaddress
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .base import finding

MAX_HISTORY = 200
MAX_DOWNLOADS = 100
MAX_SUSPICIOUS = 50
CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
DANGEROUS_EXT = {".exe", ".scr", ".msi", ".ps1", ".bat", ".cmd", ".js", ".vbs", ".hta", ".com", ".pif", ".cpl", ".jar"}
TEMP_OR_DOWNLOADS = re.compile(r"(?:^|[\\/])(?:temp|tmp|downloads)(?:[\\/]|$)", re.I)


def _clip(value, limit):
    text = "" if value is None else str(value)
    return text[:limit]


def _connect(path):
    uri = Path(path).resolve().as_uri() + "?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True, timeout=2)
    con.execute("PRAGMA query_only = ON")
    return con


def _tables(path):
    con = _connect(path)
    try:
        rows = con.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')").fetchall()
        return {str(r[0]).lower() for r in rows}
    finally:
        con.close()


def _columns(con, table):
    try:
        return {str(r[1]).lower(): str(r[1]) for r in con.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error:
        return {}


def _chrome_time(value):
    try:
        value = int(value)
        if value <= 0:
            return None
        return (CHROME_EPOCH + timedelta(microseconds=value)).replace(
            microsecond=0).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError):
        return None


def _firefox_time(value):
    try:
        value = int(value)
        if value <= 0:
            return None
        return datetime.fromtimestamp(value / 1_000_000, tz=timezone.utc).replace(
            microsecond=0).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _suspicious_url(url):
    """→ Grund oder None. Prüft nur die URL, öffnet sie nie."""
    text = _clip(url, 500)
    if not text:
        return None
    low = text.strip().lower()
    if low.startswith("file:") or low.startswith("\\\\"):
        return "lokale Datei/UNC-Pfad"
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if parts.scheme.lower() in ("http", "https", "ftp"):
        if host.startswith("xn--") or ".xn--" in host:
            return "Punycode-Hostname"
        try:
            ipaddress.ip_address(host.strip("[]"))
            return "IP-Adresse statt Hostname"
        except ValueError:
            pass
        if parts.username or parts.password:
            return "Zugangsdaten in der URL"
    if len(parts.query or "") > 300:
        return "sehr lange URL-Parameter"
    return None


def _is_pe(path):
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"
    except (OSError, TypeError, ValueError):
        return False


def _dedupe(items):
    seen, out = set(), []
    for item in items:
        key = item.get("key")
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


class BrowserAnalyzer:
    name = "browser"

    def applies(self, ctx):
        if ctx.subtype != "sqlite":
            return False
        try:
            tables = _tables(ctx.path)
        except (sqlite3.Error, OSError, ValueError):
            return False
        return bool(tables & {"urls", "visits", "downloads", "moz_places", "moz_historyvisits", "moz_downloads",
                              "logins", "moz_logins"})

    def run(self, ctx):
        data = {
            "browser": None, "profile": None, "history_count": 0, "downloads_count": 0,
            "history": [], "downloads": [], "credential_store": False, "suspicious": [], "error": None,
        }
        findings = []
        try:
            con = _connect(ctx.path)
            try:
                tables = {str(r[0]).lower() for r in
                          con.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
                if {"urls", "visits"} & tables or "downloads" in tables:
                    self._chromium(con, tables, data)
                elif {"moz_places", "moz_historyvisits", "moz_downloads", "moz_logins"} & tables:
                    self._firefox(con, tables, data)
                else:
                    data["error"] = "keine bekannten Browser-Tabellen"
            finally:
                con.close()
        except (sqlite3.Error, OSError, ValueError) as exc:
            data["error"] = f"{type(exc).__name__}: {exc}"[:200]

        data["profile"] = data["profile"] or _clip(Path(ctx.path).parent.name or "—", 80)
        if data["error"]:
            findings.append(finding("browser_unreadable", f"Browser-Datenbank nicht lesbar: {data['error']}", "INFO"))
            return {"data": data, "findings": findings}

        if data["history_count"]:
            findings.append(finding("browser_history",
                                    _clip(f"{data['history_count']} Verlaufseinträge · {data['browser']}, "
                                          f"Profil {data['profile']}", 200), "INFO"))
        if data["credential_store"]:
            findings.append(finding("browser_credentials_store",
                                    "Passwort-Speicher der Browser-Datenbank vorhanden; Geheimnisse werden nicht gelesen",
                                    "INFO"))

        suspicious, downloads = [], []
        for entry in data["history"]:
            reason = _suspicious_url(entry.get("url"))
            if reason:
                suspicious.append({
                    "key": entry.get("url"),
                    "url": _clip(entry.get("url"), 500),
                    "reason": reason,
                    "desc": _clip(f"Verdächtige URL ({reason}): {entry.get('url')}", 200),
                })
        for dl in data["downloads"]:
            path = dl.get("path") or ""
            ext = Path(str(path)).suffix.lower()
            risky = ext in DANGEROUS_EXT or _is_pe(path)
            if risky:
                in_temp = bool(TEMP_OR_DOWNLOADS.search(str(path)))
                downloads.append({
                    "key": path,
                    "path": _clip(path, 300),
                    "desc": _clip(f"Heruntergeladene ausführbare Datei: {path}", 200),
                    "severity": "CRIT" if in_temp else "WARN",
                })
            reason = _suspicious_url(dl.get("url"))
            if reason:
                suspicious.append({
                    "key": dl.get("url"),
                    "url": _clip(dl.get("url"), 500),
                    "reason": reason,
                    "desc": _clip(f"Verdächtige Download-URL ({reason}): {dl.get('url')}", 200),
                })

        for item in _dedupe(suspicious)[:MAX_SUSPICIOUS]:
            data["suspicious"].append({"url": item["url"], "reason": item["reason"]})
            findings.append(finding("browser_suspicious_url", item["desc"], "WARN"))
        for item in _dedupe(downloads)[:MAX_SUSPICIOUS]:
            findings.append(finding("browser_download_executable", item["desc"], item["severity"]))
        return {"data": data, "findings": findings}

    # ── Chromium ─────────────────────────────────────────────────────────
    def _chromium(self, con, tables, data):
        data["browser"] = "Chromium (Chrome/Edge/Brave)"
        if "urls" in tables:
            try:
                data["history_count"] = int(con.execute("SELECT COUNT(*) FROM urls").fetchone()[0])
            except (sqlite3.Error, TypeError):
                pass
            try:
                rows = con.execute(
                    "SELECT url, title, visit_count, last_visit_time FROM urls "
                    "WHERE last_visit_time > 0 ORDER BY last_visit_time DESC LIMIT ?",
                    (MAX_HISTORY,)).fetchall()
                data["history"] = [{
                    "time": _chrome_time(r[3]),
                    "title": _clip(r[1], 200),
                    "url": _clip(r[0], 500),
                    "visits": int(r[2] or 0),
                } for r in rows]
            except sqlite3.Error:
                pass
        if "downloads" in tables:
            try:
                data["downloads_count"] = int(con.execute("SELECT COUNT(*) FROM downloads").fetchone()[0])
            except (sqlite3.Error, TypeError):
                pass
            cols = _columns(con, "downloads")
            time_col = cols.get("start_time")
            fields = ["target_path", "tab_url", "total_bytes"] + ([time_col] if time_col else [])
            try:
                rows = con.execute(
                    f"SELECT {', '.join(fields)} FROM downloads "
                    f"{'ORDER BY ' + time_col + ' DESC' if time_col else ''} LIMIT ?",
                    (MAX_DOWNLOADS,)).fetchall()
                data["downloads"] = [{
                    "time": _chrome_time(r[3]) if time_col else None,
                    "path": _clip(r[0], 300),
                    "url": _clip(r[1], 500),
                    "bytes": int(r[2] or 0),
                } for r in rows]
            except sqlite3.Error:
                pass
        data["credential_store"] = "logins" in tables

    # ── Firefox ──────────────────────────────────────────────────────────
    def _firefox(self, con, tables, data):
        data["browser"] = "Firefox"
        if "moz_places" in tables:
            try:
                data["history_count"] = int(
                    con.execute("SELECT COUNT(*) FROM moz_places WHERE last_visit_date IS NOT NULL").fetchone()[0])
            except (sqlite3.Error, TypeError):
                pass
            try:
                rows = con.execute(
                    "SELECT url, title, visit_count, last_visit_date FROM moz_places "
                    "WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT ?",
                    (MAX_HISTORY,)).fetchall()
                data["history"] = [{
                    "time": _firefox_time(r[3]),
                    "title": _clip(r[1], 200),
                    "url": _clip(r[0], 500),
                    "visits": int(r[2] or 0),
                } for r in rows]
            except sqlite3.Error:
                pass
        if "moz_downloads" in tables:
            try:
                data["downloads_count"] = int(con.execute("SELECT COUNT(*) FROM moz_downloads").fetchone()[0])
            except (sqlite3.Error, TypeError):
                pass
            cols = _columns(con, "moz_downloads")
            target = cols.get("target") or cols.get("target_path")
            source = cols.get("source") or cols.get("source_url")
            time_col = cols.get("starttime") or cols.get("start_time")
            size = cols.get("maxbytes") or cols.get("max_bytes") or cols.get("totalbytes")
            if target and source:
                fields = [target, source]
                size_idx = time_idx = None
                if size:
                    size_idx = len(fields)
                    fields.append(size)
                if time_col:
                    time_idx = len(fields)
                    fields.append(time_col)
                try:
                    rows = con.execute(
                        f"SELECT {', '.join(fields)} FROM moz_downloads "
                        f"{'ORDER BY ' + time_col + ' DESC' if time_col else ''} LIMIT ?",
                        (MAX_DOWNLOADS,)).fetchall()
                    data["downloads"] = [{
                        "time": _firefox_time(r[time_idx]) if time_idx is not None else None,
                        "path": _clip(r[0], 300),
                        "url": _clip(r[1], 500),
                        "bytes": int((r[size_idx] if size_idx is not None else 0) or 0),
                    } for r in rows]
                except sqlite3.Error:
                    pass
        data["credential_store"] = "moz_logins" in tables
