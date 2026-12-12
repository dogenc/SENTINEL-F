"""
Windows-Registry-Hives (SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat, Amcache.hve).

Gelesen wird nur, im Sandbox-Worker, ohne Schreiben und ohne Subprozesse.
Gesucht werden Autostarts, Dienste, USB-Speicher, Amcache, UserAssist,
ShellBags und RecentDocs. Alle Listen sind begrenzt; Binärwerte werden nie
vollständig ausgegeben.
"""
import codecs
import datetime as _dt
import re
from pathlib import Path

from .base import finding

MAX_ITEMS = 500          # pro Bereich
MAX_TEXT = 200           # Zeichen je Wert
MAX_FINDINGS = 20        # je Bereich, damit ein voller Hive den Score nicht flutet
MAX_HIVE_BYTES = 512 << 20   # regipy liest den Hive in den Speicher

_CRIT_CMD = re.compile(
    r"https?://|\bpowershell(?:\.exe)?\b|\bpwsh(?:\.exe)?\b|\bcmd(?:\.exe)?\s*/c\b|"
    r"\bmshta(?:\.exe)?\b|\bwscript(?:\.exe)?\b|\bcscript(?:\.exe)?\b|"
    r"\brundll32(?:\.exe)?\b|\bregsvr32(?:\.exe)?\b|\bcertutil(?:\.exe)?\b|"
    r"\bbitsadmin(?:\.exe)?\b|%temp%|\\temp\\|\\tmp\\|\\appdata\\|"
    r"\\users\\public\\|\\downloads\\|\\startup\\",
    re.I,
)
_TRUSTED = (
    "c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\",
    "c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\",
    "%systemroot%\\", "%windir%\\", "%systemdrive%\\windows\\",
    "%programfiles%\\", "%programdata%\\", "\\systemroot\\",
    "system32\\", "syswow64\\", "\\??\\c:\\windows\\", "\\??\\systemroot\\",
)
_SCRIPT_EXT = re.compile(r"\.(?:bat|cmd|ps1|vbs|vbe|js|jse|hta|scr|pif|com|msi)\b", re.I)

_AUTORUNS = {
    "ntuser": (
        r"\Software\Microsoft\Windows\CurrentVersion\Run",
        r"\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"\Software\Microsoft\Windows NT\CurrentVersion\Windows",
    ),
    "usrclass": (
        r"\Local Settings\Software\Microsoft\Windows\CurrentVersion\Run",
        r"\Local Settings\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    "software": (
        r"\Microsoft\Windows\CurrentVersion\Run",
        r"\Microsoft\Windows\CurrentVersion\RunOnce",
        r"\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"\Microsoft\Windows\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"\Microsoft\Windows NT\CurrentVersion\Windows",
    ),
    "system": (
        r"\Microsoft\Windows\CurrentVersion\Run",
        r"\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
}

_SHELLBAGS = {
    "ntuser": (
        r"\Software\Microsoft\Windows\Shell\BagMRU",
        r"\Software\Microsoft\Windows\ShellNoRoam\BagMRU",
    ),
    "usrclass": (
        r"\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
        r"\Local Settings\Software\Microsoft\Windows\ShellNoRoam\BagMRU",
    ),
}

_RECENTDOCS = r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"


def _text(value, limit=MAX_TEXT):
    """Wert als kurzen, druckbaren Text. Keine Binärdaten ausgeben."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        raw = value
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            s = raw.decode("utf-16", "replace")
        elif len(raw) >= 4 and raw[1::2].count(0) >= max(2, len(raw) // 4):
            s = raw.decode("utf-16-le", "replace")
        else:
            s = raw.decode("utf-8", "replace")
    elif isinstance(value, (list, tuple)):
        s = " ".join(_text(v, limit) for v in value[:20])
    elif isinstance(value, _dt.datetime):
        s = _iso(value) or ""
    else:
        s = str(value)
    s = "".join(ch for ch in s if ch.isprintable() or ch in "\t ")
    return " ".join(s.split())[:limit]


def _filetime_to_iso(value):
    """FILETIME (100 ns seit 1601, UTC) → ISO-8601 oder None."""
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if n <= 0 or n > 2650467743999999999:      # year > 9999
        return None
    try:
        t = _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc) + _dt.timedelta(microseconds=n // 10)
    except (OverflowError, ValueError):
        return None
    if t.year < 1980 or t.year > 3000:
        return None
    return t.isoformat(timespec="seconds")


def _iso(value):
    """datetime/Wintime/ISO-String sicher als UTC-ISO-String."""
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.timezone.utc)
        return value.astimezone(_dt.timezone.utc).isoformat(timespec="seconds")
    if isinstance(value, str) and value.strip():
        try:
            return _iso(_dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00")))
        except ValueError:
            return None
    return _filetime_to_iso(value)


def _get(hive, path):
    try:
        return hive.get_key(path)
    except Exception:
        return None


def _values(key):
    """Werte eines Keys als {Name: Wert}; begrenzt und ohne Ausnahmen."""
    out = {}
    if key is None:
        return out
    try:
        vals = key.iter_values(trim_values=False, as_json=False)
    except Exception:
        return out
    if vals is None:
        return out
    try:
        for i, v in enumerate(vals):
            if i >= MAX_ITEMS:
                break
            try:
                out[str(v.name)] = v.value
            except Exception:
                continue
    except Exception:
        pass
    return out


def _subkeys(key, limit=MAX_ITEMS):
    if key is None:
        return []
    out = []
    try:
        it = key.iter_subkeys()
        if it is None:
            return out
        for sub in it:
            out.append(sub)
            if len(out) >= limit:
                break
    except Exception:
        pass
    return out


def _last_write(key):
    try:
        return _filetime_to_iso(key.header.last_modified)
    except Exception:
        return None


def _infer_hive_type(hive, path):
    """Hive-Typ aus Dateiname, Wurzelname und vorhandenen Schlüsseln."""
    name = Path(path).name.lower()
    root = (_text(getattr(getattr(hive, "root", None), "name", ""), 120) or "").lower()
    auto = (_text(getattr(hive, "hive_type", ""), 40) or "").lower()
    if auto in ("system", "software", "ntuser", "usrclass", "sam", "security", "amcache"):
        return auto
    if "amcache" in name or "amcache" in root:
        return "amcache"
    if name.startswith("ntuser") or root in ("$$$proto.hiv", "root"):
        if _get(hive, r"\Software\Microsoft\Windows\CurrentVersion"):
            return "ntuser"
    if name.startswith("usrclass") or _get(hive, r"\Local Settings\Software\Microsoft\Windows\Shell"):
        return "usrclass"
    if name == "system" or _get(hive, r"\Select") or _get(hive, r"\ControlSet001\Services"):
        return "system"
    if name == "software" or _get(hive, r"\Microsoft\Windows NT\CurrentVersion"):
        return "software"
    if name == "sam" or root == "sam" or _get(hive, r"\SAM\Domains"):
        return "sam"
    if name == "security" or root == "security" or _get(hive, r"\Policy\Secrets"):
        return "security"
    if _get(hive, r"\Software\Microsoft\Windows\CurrentVersion"):
        return "ntuser"
    return "unknown"


def _is_trusted_path(command):
    c = command.strip().strip('"').lower()
    if c.startswith("\\??\\"):
        c = c[4:]
    return c.startswith(_TRUSTED)


def _command_risk(command):
    """Gibt (severity, grund) für einen Autostart-Befehl zurück oder None."""
    cmd = (command or "").strip()
    if not cmd:
        return None
    m = _CRIT_CMD.search(cmd)
    if m:
        return "CRIT", f"verdächtiger Aufruf „{m.group(0)}“"
    # Programmteil vor den Argumenten
    exe = cmd.split(" -", 1)[0].split(" /", 1)[0].strip().strip('"')
    if not _is_trusted_path(exe):
        return "WARN", "Programm liegt außerhalb von System32/Program Files/ProgramData"
    if _SCRIPT_EXT.search(exe):
        return "WARN", "Autostart zeigt auf ein Skript"
    return None


def _service_risk(image):
    img = (image or "").strip()
    if not img:
        return None
    m = _CRIT_CMD.search(img)
    if m:
        return "CRIT", f"verdächtiger Aufruf „{m.group(0)}“"
    if not _is_trusted_path(img):
        return "CRIT", "ImagePath liegt außerhalb von System32/Program Files/ProgramData"
    if _SCRIPT_EXT.search(img):
        return "WARN", "Dienst startet ein Skript"
    return None


def _rx(text):
    """Anzeigename aus einem binären Shell-Item (UTF-16LE/ASCII)."""
    if not isinstance(text, bytes):
        return _text(text, 120)
    found = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", text[:4096]):
        try:
            s = m.group(0).decode("utf-16-le", "replace")
        except Exception:
            continue
        s = "".join(ch for ch in s if ch.isprintable()).strip()
        if len(s) >= 4 and not set(s) <= {".", " "}:
            found.append(s)
    if not found:
        for m in re.finditer(rb"[\x20-\x7e]{5,}", text[:4096]):
            s = m.group(0).decode("ascii", "replace").strip()
            if len(s) >= 5 and not set(s) <= {".", " "}:
                found.append(s)
    return _text(found[0] if found else "", 120)


def _mru_order(raw):
    """MRUListEx (uint32-Liste, 0xFFFFFFFF = Ende) → Liste von Indizes."""
    if not isinstance(raw, bytes):
        return []
    out = []
    for i in range(0, min(len(raw), 400), 4):
        n = int.from_bytes(raw[i:i + 4], "little")
        if n == 0xFFFFFFFF:
            break
        out.append(n)
    return out


class RegistryAnalyzer:
    name = "registry"

    def applies(self, ctx):
        return ctx.subtype == "registry_hive"

    def run(self, ctx):
        try:
            if Path(ctx.path).stat().st_size > MAX_HIVE_BYTES:
                return {"data": {"error": "Hive größer als 512 MiB", "unreadable": ["hive"]},
                        "findings": [finding("registry_unreadable",
                                             "Hive größer als 512 MiB – nicht im Speicher geöffnet", "INFO")]}
        except OSError:
            pass
        try:
            from regipy.registry import RegistryHive
        except Exception as e:                       # pragma: no cover - Bundle ohne regipy
            return {"data": {"error": f"regipy fehlt: {e}", "unreadable": ["regipy"]},
                    "findings": [finding("registry_unreadable", "Registry-Prüfung nicht verfügbar: regipy fehlt", "INFO")]}

        data = {"hive_type": "unknown", "root_key": "", "dirty": False,
                "counts": {}, "autoruns": [], "services": [], "usb": [], "amcache": [],
                "userassist": [], "shellbags": [], "recent_docs": [], "shimcache": [],
                "unreadable": []}
        findings = []
        try:
            hive = RegistryHive(ctx.path)
        except Exception as e:
            data["error"] = f"{type(e).__name__}: {_text(e, 160)}"
            data["unreadable"].append("hive")
            return {"data": data,
                    "findings": [finding("registry_unreadable",
                                         f"Hive nicht lesbar: {_text(e, 120)}", "INFO")]}

        try:
            data["root_key"] = _text(getattr(hive.root, "name", ""), 120)
            data["dirty"] = (hive.header.primary_sequence_num != hive.header.secondary_sequence_num)
        except Exception:
            pass
        hive_type = _infer_hive_type(hive, ctx.path)
        data["hive_type"] = hive_type

        # ── Autostarts ────────────────────────────────────────────────
        try:
            seen = set()
            paths = list(_AUTORUNS.get(hive_type, ()))
            if hive_type == "unknown":
                paths += list(_AUTORUNS["ntuser"][:3]) + list(_AUTORUNS["software"][:3])
            for path in paths:
                key = _get(hive, path)
                if key is None:
                    continue
                vals = _values(key)
                if path.lower().endswith(r"\currentversion\windows"):
                    vals = {k: v for k, v in vals.items() if k.lower() in ("load", "run", "appinit_dlls")}
                for name, value in vals.items():
                    cmd = _text(value, MAX_TEXT)
                    if not cmd:
                        continue
                    ident = (path.lower(), name.lower(), cmd.lower())
                    if ident in seen:
                        continue
                    seen.add(ident)
                    data["autoruns"].append({"key": _text(path, 160), "value": _text(name, 80),
                                             "command": cmd})
                    risk = _command_risk(cmd)
                    if risk and len(data["autoruns"]) <= MAX_ITEMS:
                        sev, why = risk
                        findings.append(finding("registry_run_key",
                                                f"Autostart „{_text(name, 60)}“: {why} – {cmd[:110]}",
                                                sev))
                        if sum(1 for f in findings if f["code"] == "registry_run_key") >= MAX_FINDINGS:
                            break
                if len(data["autoruns"]) >= MAX_ITEMS:
                    break
        except Exception as e:
            data["unreadable"].append(f"autoruns: {_text(e, 80)}")

        # ── Dienste ───────────────────────────────────────────────────
        if hive_type == "system":
            try:
                for cs in hive.get_control_sets("Services")[:2]:
                    key = _get(hive, cs)
                    for sub in _subkeys(key)[:MAX_ITEMS]:
                        vals = _values(sub)
                        image = _text(vals.get("ImagePath"), MAX_TEXT)
                        if not image:
                            continue
                        try:
                            start = int(vals.get("Start", 4))
                        except Exception:
                            start = None
                        entry = {"name": _text(sub.name, 80), "image": image, "start": start,
                                 "account": _text(vals.get("ObjectName"), 120)}
                        data["services"].append(entry)
                        risk = _service_risk(image)
                        if risk and sum(1 for f in findings if f["code"] == "registry_service") < MAX_FINDINGS:
                            sev, why = risk
                            findings.append(finding("registry_service",
                                                    f"Dienst „{entry['name']}“: {why} – {image[:110]}",
                                                    sev))
            except Exception as e:
                data["unreadable"].append(f"services: {_text(e, 80)}")

        # ── USB-Speicher ──────────────────────────────────────────────
        if hive_type == "system":
            try:
                for cs in hive.get_control_sets(r"Enum\USBSTOR")[:2]:
                    key = _get(hive, cs)
                    for dev in _subkeys(key)[:100]:
                        dev_vals = _values(dev)
                        friendly = _text(dev_vals.get("FriendlyName") or dev_vals.get("DeviceDesc"), 100)
                        for inst in _subkeys(dev)[:50]:
                            if len(data["usb"]) >= MAX_ITEMS:
                                break
                            inst_vals = _values(inst)
                            data["usb"].append({
                                "name": friendly or _text(inst_vals.get("FriendlyName") or dev.name, 100),
                                "serial": _text(inst.name, 120),
                                "last_connected": _last_write(inst),
                            })
                if data["usb"]:
                    findings.append(finding("registry_usb",
                                            f"{len(data['usb'])} USB-Speichergerät(e) in USBSTOR gefunden",
                                            "INFO"))
            except Exception as e:
                data["unreadable"].append(f"usb: {_text(e, 80)}")

        # ── Amcache (nur mit regipy-Plugin) ───────────────────────────
        if hive_type == "amcache":
            try:
                from regipy.plugins import AmCachePlugin
                plugin = AmCachePlugin(hive, as_json=True)
                if plugin.can_run():
                    plugin.run()
                    for e in (plugin.entries or [])[:MAX_ITEMS]:
                        path = _text(e.get("full_path") or e.get("lower_case_long_path") or
                                     e.get("path") or "", MAX_TEXT)
                        sha1 = _text(e.get("sha1") or e.get("file_id") or "", 40)
                        if path or sha1:
                            data["amcache"].append({"path": path, "sha1": sha1})
                    if data["amcache"]:
                        findings.append(finding("registry_amcache",
                                                f"{len(data['amcache'])} Amcache-Programmeinträge "
                                                f"(Ausführungshinweise)", "INFO"))
            except Exception as e:
                data["unreadable"].append(f"amcache: {_text(e, 80)}")

        # ── ShimCache (nur mit regipy-Plugin) ──────────────────────────
        if hive_type == "system":
            try:
                from regipy.plugins import ShimCachePlugin
                plugin = ShimCachePlugin(hive, as_json=True)
                if plugin.can_run():
                    plugin.run()
                    for e in (plugin.entries or [])[:MAX_ITEMS]:
                        path = _text(e.get("path"), MAX_TEXT)
                        if not path:
                            continue
                        flag = e.get("exec_flag")
                        data["shimcache"].append({
                            "path": path,
                            "last_run": _iso(e.get("last_mod_date")),
                            "executed": flag is True or str(flag).lower() == "true",
                        })
                    if data["shimcache"]:
                        findings.append(finding("registry_amcache",
                                                f"{len(data['shimcache'])} ShimCache-Einträge "
                                                f"(Ausführungshinweise)", "INFO"))
            except Exception as e:
                data["unreadable"].append(f"shimcache: {_text(e, 80)}")

        # ── UserAssist ────────────────────────────────────────────────
        if hive_type == "ntuser":
            try:
                root = _get(hive, r"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")
                for guid in _subkeys(root)[:20]:
                    count = None
                    try:
                        count = guid.get_subkey("Count", raise_on_missing=False)
                    except Exception:
                        count = None
                    for name, raw in _values(count).items():
                        if len(data["userassist"]) >= MAX_ITEMS:
                            break
                        run_count, ts = None, None
                        if isinstance(raw, bytes) and len(raw) >= 16:
                            try:
                                run_count = int.from_bytes(raw[4:8], "little")
                                ts = _filetime_to_iso(int.from_bytes(raw[60:68], "little")) \
                                    if len(raw) >= 68 else _filetime_to_iso(int.from_bytes(raw[8:16], "little"))
                            except Exception:
                                pass
                        if run_count is None and ts is None:
                            continue            # z. B. reine UEME-Sitzungszähler
                        data["userassist"].append({
                            "name": _text(codecs.decode(name, "rot-13"), 180),
                            "run_count": run_count, "last_run": ts,
                        })
                if data["userassist"]:
                    findings.append(finding("registry_userassist",
                                            f"{len(data['userassist'])} UserAssist-Einträge "
                                            f"(gestartete Programme)", "INFO"))
            except Exception as e:
                data["unreadable"].append(f"userassist: {_text(e, 80)}")

        # ── ShellBags ─────────────────────────────────────────────────
        try:
            bag_paths = _SHELLBAGS.get(hive_type, ())
            seen_nodes = 0

            def walk(key, path, depth):
                nonlocal seen_nodes
                if key is None or depth > 6 or seen_nodes >= 300:
                    return
                seen_nodes += 1
                data["shellbags"].append({"path": _text(path, MAX_TEXT),
                                          "last_write": _last_write(key),
                                          "mru": _mru_order(_values(key).get("MRUListEx"))[:30]})
                for sub in _subkeys(key)[:40]:
                    walk(sub, path + "\\" + _text(sub.name, 40), depth + 1)

            for bp in bag_paths:
                walk(_get(hive, bp), bp, 0)
            if data["shellbags"]:
                findings.append(finding("registry_shellbag",
                                        f"{len(data['shellbags'])} ShellBag-Einträge "
                                        f"(Ordnerzugriffe)", "INFO"))
        except Exception as e:
            data["unreadable"].append(f"shellbags: {_text(e, 80)}")

        # ── RecentDocs ────────────────────────────────────────────────
        if hive_type == "ntuser":
            try:
                key = _get(hive, _RECENTDOCS)
                vals = _values(key)
                for name, raw in vals.items():
                    if name == "MRUListEx" or len(data["recent_docs"]) >= MAX_ITEMS:
                        continue
                    data["recent_docs"].append({"ext": _text(name, 16),
                                                "name": _rx(raw)})
                if data["recent_docs"]:
                    findings.append(finding("registry_shellbag",
                                            f"{len(data['recent_docs'])} RecentDocs-Einträge "
                                            f"(zuletzt geöffnete Dateien)", "INFO"))
            except Exception as e:
                data["unreadable"].append(f"recentdocs: {_text(e, 80)}")

        data["counts"] = {k: len(data[k]) for k in
                          ("autoruns", "services", "usb", "amcache", "userassist",
                           "shellbags", "recent_docs", "shimcache")}

        if data["unreadable"]:
            findings.append(finding("registry_unreadable",
                                    "Teilweise nicht lesbar: " + ", ".join(data["unreadable"][:4]),
                                    "INFO"))

        # Doppelte INFO-Funde für denselben Code zusammenfassen ist Aufgabe des
        # Score-Engine; hier bleiben die Meldungen konkret.
        return {"data": data, "findings": findings[:MAX_ITEMS]}
