"""
╔══════════════════════════════════════════════════════════════╗
║   Evidenz-Deckung eines Urteils                              ║
╚══════════════════════════════════════════════════════════════╝

Nicht jeder Punkt im Score ist gleich viel wert. Ein eingebettetes
Programm oder ein EICAR-Muster ist ein harter Beleg. "Hohe Entropie"
oder ein Zeitstempel sind Hinweise.

`coverage()` trennt beides und nennt, welche Prüfungen gefehlt haben.
Das ist keine Statistik, sondern eine ehrliche Einordnung.
"""
from collections import Counter

# Signale, die eine Eigenschaft direkt belegen (Struktur, Muster, Grenze).
HARD_CODES = frozenset({
    # Programme und Code
    "pe_injection_apis", "pe_ransomware_combo", "pe_dropper_combo", "pe_keylogger_apis",
    "pe_fake_vendor", "pe_signed_appended", "pe_wx_section", "pe_malformed",
    "embedded_executable", "container_executable", "nested_payload_critical",
    "script_webshell", "script_amsi_bypass", "script_reflective_load",
    "script_ransom", "script_credential", "script_dropper",
    "rtf_equation_exploit", "base64_executable", "elf_wx_segment",
    # Testmuster und Regel-Treffer
    "test_virus_eicar", "yara_match",
    # Archive und Grenzen
    "zip_bomb", "image_bomb", "zip_overlap", "path_traversal",
    "archive_executable", "archive_device_file", "archive_symlink",
    "archive_double_extension", "archive_too_many_entries",
    "sandbox_violation", "network_iocs", "tor_address",
    # Datei-Tarnung
    "rtlo_filename", "double_extension", "disguised_executable",
    "extension_mismatch", "polyglot",
})

# Hinweise: wahrscheinlich, aber ohne direkten Beweis.
HEURISTIC_HINTS = frozenset({
    "entropy_suspicious", "appended_data", "metadata_stripped",
    "metadata_inconsistent", "timestamp_anomaly", "ai_generated",
    "ai_generated_hint", "c2pa_ai_declared", "motw_internet",
    "pe_packed", "pe_overhead", "pe_high_entropy_section", "pe_entrypoint_anomaly",
    "pe_antidebug", "pe_tls_callback", "pe_timestamp_anomaly", "pe_unsigned",
    "script_obfuscation", "script_encoded", "script_downloader",
    "crypto_wallet", "crypto_miner", "lolbin", "persistence",
    "web_redirect", "hidden_iframe", "archive_encrypted",
    "archive_scan_incomplete", "archive_corrupt", "archive_size_mismatch",
    "contained_text", "nested_archives", "similar_variant",
})


def kind_of(code):
    """→ 'hard', 'hint' oder 'other'."""
    code = str(code or "")
    if code in HARD_CODES:
        return "hard"
    if code in HEURISTIC_HINTS:
        return "hint"
    return "other"


def coverage(result):
    """
    → dict(percent, hard, hint, other, label, missing, note)
    percent ist der Gewichtsanteil der harten Belege an allen Signalen;
    None, wenn es keine Signale gibt.
    """
    result = result or {}
    findings = [f for f in ((result.get("score") or {}).get("findings") or [])
                if isinstance(f, dict)]
    buckets = Counter()
    weights = {"hard": 0.0, "hint": 0.0, "other": 0.0}
    for f in findings:
        cat = kind_of(f.get("code"))
        buckets[cat] += 1
        try:
            weights[cat] += float(f.get("weight") or 0)
        except (TypeError, ValueError):
            pass

    total = sum(weights.values())
    percent = None if not findings or total <= 0 else round(100 * weights["hard"] / total)
    if percent is None:
        label = "none"
    elif percent >= 60:
        label = "strong"
    elif percent >= 30:
        label = "mixed"
    else:
        label = "weak"

    return {
        "percent": percent,
        "hard": buckets["hard"],
        "hint": buckets["hint"],
        "other": buckets["other"],
        "label": label,
        "missing": _missing(result, findings),
        "note": _NOTE,
    }


_NOTE = ("Coverage is the share of the score that comes from direct proof, not from "
         "guesses. A low value does not mean the file is safe.")


def _missing(result, findings):
    """Konkrete Lücken, die der Nutzer leicht versteht."""
    gaps = []
    sb = result.get("sandbox") or {}
    if not sb.get("isolated"):
        gaps.append("The file was not analysed in the isolated sandbox.")
    codes = {str(f.get("code") or "") for f in findings}
    if "archive_scan_incomplete" in codes:
        gaps.append("Part of an archive could not be read. Packed content may be unseen.")
    if not result.get("intel"):
        gaps.append("No online hash lookup was run. It is optional and sends only the SHA-256.")
    ft = result.get("filetype") or {}
    if not (ft.get("description") or result.get("kind")):
        gaps.append("The true file type is unknown.")
    if not findings:
        gaps.append("No signal fired. Silent files are not automatically safe.")
    gaps.append("Static analysis only: the file was never executed.")
    return gaps
