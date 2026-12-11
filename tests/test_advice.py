"""Klartext-Entscheidung, Evidenz-Deckung und Falschmeldungs-Paket."""
import json

from core import advice, evidence, fp_report


def _res(level="HIGH RISK", score=70, codes=(), ok=True, sha="a" * 64):
    findings = [{"code": c, "message": f"signal {c}", "weight": 30, "severity": "WARN"}
                for c in codes]
    return {
        "ok": ok, "kind": "pe", "magic": ("executable", "pe", ""),
        "file": {"name": "invoice.pdf.exe", "size": 1000, "size_h": "1000 B",
                 "extension": ".exe", "path": r"C:\Users\A\invoice.pdf.exe"},
        "hashes": {"sha256": sha, "md5": "b" * 32, "sha1": "c" * 40},
        "filetype": {"description": "Windows program"},
        "score": {"score": score, "level": level, "findings": findings, "total_signals": len(findings)},
        "sandbox": {"isolated": True, "integrity": "appcontainer"},
    }


def test_critical_says_do_not_open():
    d = advice.decision(_res("CRITICAL", 95, ("pe_ransomware_combo",)))
    assert d["headline"] == "DO NOT OPEN"
    assert d["tone"] == "crit"
    assert "IT security" in d["action"]


def test_test_file_is_not_called_malware():
    d = advice.decision(_res("HIGH RISK", 60, ("test_virus_eicar",)))
    assert "TEST FILE" in d["headline"]
    assert d["test_file"] is True


def test_clean_and_failed_states():
    assert advice.decision(_res("CLEAN", 0))["headline"] == "NO DANGER FOUND"
    assert advice.decision({"ok": False, "error": "boom"})["headline"] == "ANALYSIS NOT POSSIBLE"


def test_share_text_has_hash_and_verdict():
    text = advice.share_text(_res("HIGH RISK", 70, ("pe_injection_apis",)))
    assert "a" * 64 in text
    assert "HIGH RISK 70/100" in text
    assert "static" in text.lower() or "automated" in text.lower()


def test_coverage_separates_proof_from_hints():
    c = evidence.coverage(_res(codes=("pe_injection_apis", "entropy_suspicious", "timestamp_anomaly")))
    assert c["hard"] == 1 and c["hint"] == 2
    assert c["percent"] is not None and 0 < c["percent"] < 100
    assert c["label"] in ("weak", "mixed", "strong")
    assert any("Static analysis only" in m for m in c["missing"])


def test_coverage_without_signals():
    c = evidence.coverage(_res("CLEAN", 0, ()))
    assert c["percent"] is None and c["label"] == "none"
    assert c["hard"] == 0 and c["hint"] == 0


def test_false_positive_bundle_has_no_content_or_path(tmp_path):
    info = fp_report.save(_res(codes=("pe_injection_apis",)), note="looks wrong", out_dir=tmp_path)
    raw = open(info["path"], encoding="utf-8").read()
    data = json.loads(raw)
    assert data["format"] == fp_report.FORMAT
    assert data["note"] == "looks wrong"
    assert data["hashes"]["sha256"] == "a" * 64
    assert "invoice.pdf.exe" not in raw
    assert "Users" not in raw
    assert "signature" not in raw.lower()
    assert info["sig"] and info["sig"].endswith(".sig")


def test_false_positive_bundle_is_signed():
    from core import signing
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        info = fp_report.save(_res(), out_dir=Path(td))
        assert signing.verify_file(info["path"])["valid"] is True
