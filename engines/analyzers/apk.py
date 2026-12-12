"""
Android-Pakete (APK): Manifest, Rechte, exportierte Komponenten, Zertifikat,
native Bibliotheken und eingebettete Archive. Es wird nichts entpackt oder
ausgeführt; alle Zip-Einträge werden nur gelesen.
"""
import re
import zipfile
from pathlib import Path

from .base import finding

# Rechte, die allein schon eine gefährliche Wirkung erlauben.
CRIT_PERMISSIONS = {
    "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_MMS",
    "CALL_PHONE", "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS",
    "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN",
}
WARN_PERMISSIONS = {
    "CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION", "READ_CONTACTS", "WRITE_CONTACTS",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
    "RECEIVE_BOOT_COMPLETED", "QUERY_ALL_PACKAGES", "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS", "GET_ACCOUNTS", "READ_CALENDAR", "WRITE_CALENDAR",
}
ARCHIVE_SUFFIXES = (".apk", ".jar", ".zip", ".dex", ".aar")
URL_RE = re.compile(rb"https?://[^\s\"'<>\x00]{4,300}", re.I)
PERM_RE = re.compile(r"android[.:]permission[.:]([A-Za-z0-9_]+)")


def _short(permission):
    return str(permission or "").rsplit(".", 1)[-1].upper()


def _urls(*chunks):
    out = []
    for chunk in chunks:
        if not isinstance(chunk, (bytes, bytearray)) or not chunk:
            continue
        for m in URL_RE.findall(bytes(chunk)):
            url = m.decode("utf-8", "replace").rstrip(".,;:)]}")
            if url not in out:
                out.append(url)
            if len(out) >= 50:
                return out
    return out


def _cert_info(cert):
    d = {}
    try:
        d["subject"] = str(cert.subject.human_friendly)[:200]
    except Exception:
        pass
    try:
        d["issuer"] = str(cert.issuer.human_friendly)[:200]
    except Exception:
        pass
    try:
        sha = cert.sha256
        d["sha256"] = sha.hex() if isinstance(sha, (bytes, bytearray)) else str(sha)[:80]
    except Exception:
        pass
    return d


class ApkAnalyzer:
    name = "apk"

    def applies(self, ctx):
        return ctx.subtype == "apk"

    def run(self, ctx):
        path = Path(ctx.path)
        d = {
            "package": "", "version": "", "permissions": [], "dangerous_permissions": [],
            "components": {}, "exported_components": [], "native_libs": [],
            "dex_count": 0, "embedded_archives": [], "cert": {}, "urls": [],
            "signed": False, "debuggable": False, "cleartext": False,
            "manifest_parse": "none", "entries": 0, "error": None,
        }
        findings = []
        manifest_raw = b""
        dex_chunks = []
        try:
            with zipfile.ZipFile(path) as z:
                infos = z.infolist()[:20000]
                d["entries"] = len(infos)
                names = [i.filename for i in infos]
                lower = [n.lower() for n in names]
                d["dex_count"] = sum(1 for n in lower if n.endswith(".dex"))
                d["native_libs"] = [n for n in names if n.lower().startswith("lib/")
                                    and n.lower().endswith(".so")][:50]
                d["embedded_archives"] = [n for n in names if n.lower().endswith(ARCHIVE_SUFFIXES)
                                          and not n.lower().startswith("meta-inf/")][:50]
                if "AndroidManifest.xml" in names:
                    try:
                        info = z.getinfo("AndroidManifest.xml")
                        if info.file_size <= 4 << 20:
                            manifest_raw = z.read(info)
                    except Exception:
                        manifest_raw = b""
                # DEX nur für IOC-Strings lesen, nie ausführen.
                budget = 24 << 20
                for info in infos:
                    if budget <= 0:
                        break
                    if info.filename.lower().endswith(".dex") and not info.is_dir():
                        take = min(info.file_size, 8 << 20, budget)
                        try:
                            with z.open(info) as fh:
                                dex_chunks.append(fh.read(take))
                            budget -= take
                        except Exception:
                            continue
        except Exception as e:
            d["error"] = f"{type(e).__name__}: {e}"
            findings.append(finding("apk_parse_error", "APK nicht lesbar: " + str(e)[:160], "INFO"))
            return {"data": d, "findings": findings}

        # 1) Manifest mit androguard lesen, wenn möglich.
        text = ""
        try:
            from androguard.core.apk import APK
            if path.stat().st_size > 512 << 20:
                raise ValueError("APK größer als 512 MiB – Manifest-Parser übersprungen")
            a = APK(str(path))
            d["package"] = str(a.get_package() or "")[:200]
            d["version"] = str(a.get_androidversion_name() or "")[:80]
            perms = [str(p)[:160] for p in (a.get_permissions() or [])][:100]
            d["permissions"] = perms
            d["signed"] = bool(a.is_signed())
            d["debuggable"] = str(a.get_attribute_value("application", "debuggable") or "").lower() in (
                "true", "1", "0xffffffff")
            d["cleartext"] = str(a.get_attribute_value("application", "usescleartexttraffic") or "").lower() in (
                "true", "1", "0xffffffff")
            comps = {
                "activities": list(a.get_activities() or []),
                "services": list(a.get_services() or []),
                "receivers": list(a.get_receivers() or []),
                "providers": list(a.get_providers() or []),
            }
            d["components"] = {k: len(v) for k, v in comps.items()}
            d["manifest_parse"] = "androguard"
            try:
                exported = []
                root = a.get_android_manifest_xml()
                if root is not None:
                    for el in root.iter():
                        tag = str(el.tag).rsplit("}", 1)[-1].lower()
                        if tag not in ("activity", "activity-alias", "service", "receiver", "provider"):
                            continue
                        vals = {str(k).rsplit("}", 1)[-1].lower(): v for k, v in el.attrib.items()}
                        if str(vals.get("exported", "")).lower() == "true":
                            exported.append(f"{tag}:{str(vals.get('name') or '')[:160]}")
                d["exported_components"] = sorted(set(exported))[:50]
            except Exception as e:
                d["exported_error"] = f"{type(e).__name__}: {e}"[:200]
            try:
                certs = a.get_certificates() or []
                if certs:
                    d["cert"] = _cert_info(certs[0])
            except Exception as e:
                d["cert_error"] = f"{type(e).__name__}: {e}"[:200]
        except Exception as e:
            # Kein gültiges AXML oder androguard fehlt: Strings aus dem Manifest.
            d["manifest_parse"] = "strings"
            d["error"] = f"{type(e).__name__}: {e}"[:300]
            text = "\n".join([
                manifest_raw.decode("utf-16-le", "ignore"),
                manifest_raw.decode("utf-8", "ignore"),
                manifest_raw.decode("latin-1", "ignore"),
            ])
            perms = []
            for name in PERM_RE.findall(text):
                full = "android.permission." + name
                if full not in perms:
                    perms.append(full)
            d["permissions"] = perms[:100]
            d["debuggable"] = bool(re.search(r"debuggable[\"'\s:=]{0,10}(true|1|0xffffffff)", text, re.I))
            d["cleartext"] = bool(re.search(r"usescleartexttraffic[\"'\s:=]{0,10}(true|1|0xffffffff)", text, re.I))
            m = re.search(r"package\s*=\s*[\"']([A-Za-z][\w.]{2,180})[\"']", text)
            if m:
                d["package"] = m.group(1)
            exported = re.findall(
                r"<(activity|service|receiver|provider)\b[^>]*?exported\s*=\s*[\"']true[\"'][^>]*>", text, re.I)
            d["exported_components"] = [x.lower() for x in exported][:50]
            d["signed"] = any(n.upper().startswith("META-INF/") and
                              n.upper().endswith((".RSA", ".DSA", ".EC")) for n in names)

        # 2) Rechte und Zustand bewerten.
        perms = d.get("permissions") or []
        crit = [p for p in perms if _short(p) in CRIT_PERMISSIONS]
        warn = [p for p in perms if _short(p) in WARN_PERMISSIONS and p not in crit]
        d["dangerous_permissions"] = crit + warn
        if crit:
            findings.append(finding("apk_permission_dangerous",
                                    "Gefährliche Rechte: " + ", ".join(_short(p) for p in crit[:8]), "CRIT"))
        elif warn:
            findings.append(finding("apk_permission_dangerous",
                                    "Sensible Rechte: " + ", ".join(_short(p) for p in warn[:8]), "WARN"))
        if d["debuggable"]:
            findings.append(finding("apk_debuggable", "App ist als debuggable markiert – Debugger können eingreifen", "WARN"))
        if d["cleartext"]:
            findings.append(finding("apk_cleartext", "Klartext-HTTP ist erlaubt (usesCleartextTraffic)", "WARN"))
        if d["exported_components"]:
            findings.append(finding("apk_exported_component",
                                    f"{len(d['exported_components'])} exportierte Komponente(n) ohne Aufrufer-Prüfung", "INFO"))
        if d["native_libs"]:
            findings.append(finding("apk_native_lib",
                                    f"{len(d['native_libs'])} native Bibliothek(en), z. B. {d['native_libs'][0][:100]}", "INFO"))
        if d["embedded_archives"]:
            findings.append(finding("apk_embedded_archive",
                                    f"Eingebettete Archive/Code: {', '.join(d['embedded_archives'][:3])[:170]}", "WARN"))
        if not d["signed"]:
            findings.append(finding("apk_unsigned", "Keine APK-Signatur gefunden – Herkunft nicht prüfbar", "WARN"))
        urls = _urls(manifest_raw, *dex_chunks)
        d["urls"] = urls
        if urls:
            findings.append(finding("apk_url", f"{len(urls)} URL(s), z. B. {urls[0][:150]}", "INFO"))
        return {"data": d, "findings": findings}
