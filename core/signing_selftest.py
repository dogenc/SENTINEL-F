"""
Self-test for hybrid report signing, used by the built EXE in CI.

    DGKN-FileForensic.exe --sentinel-sign-selftest <result.json>

Signs a throw-away report with a fresh key pair, verifies it, checks that an
old SIG-1 file (Ed25519 only) still verifies, and checks that a SIG-2 file
relabelled as SIG-1 is rejected. Writes a small JSON report and exits 0 only if
everything matches. No window, no user data, no network.
"""
import base64
import json
import sys
import tempfile
from pathlib import Path

from core import signing


def _legacy_sig(path, key):
    """Write a SIG-1 file exactly as older releases did."""
    digest = signing.sha256_file(path)
    signed_at = "2026-01-01T00:00:00+00:00"
    msg = signing._message(digest, signed_at, "Legacy", path.name)
    pub = signing._pub_raw(key.public_key())
    doc = {"format": signing.FORMAT, "alg": "Ed25519", "file": path.name, "sha256": digest,
           "signed_at": signed_at, "signer": "Legacy",
           "public_key": base64.b64encode(pub).decode(), "key_fingerprint": signing.fingerprint(pub),
           "signature": base64.b64encode(key.sign(msg)).decode()}
    path.with_name(path.name + ".sig").write_text(json.dumps(doc), encoding="utf-8")


def run(out_path=None, base_dir=None):
    """Sign and verify in a temporary folder. → result dict (ok = True/False)."""
    root = Path(base_dir) if base_dir else Path(tempfile.mkdtemp(prefix="sentinel_sign_"))
    root.mkdir(parents=True, exist_ok=True)
    key_dir = root / "keys"

    report = root / "report.html"
    report.write_text("<html><body>hybrid signing self-test</body></html>", encoding="utf-8")
    doc = signing.sign_file(report, signer="CI self-test", key_dir=key_dir)
    res = signing.verify_file(report, key_dir=key_dir)

    legacy_report = root / "legacy.html"
    legacy_report.write_text("<html><body>legacy signature</body></html>", encoding="utf-8")
    _legacy_sig(legacy_report, signing.load_or_create_key(key_dir))
    legacy = signing.verify_file(legacy_report, key_dir=key_dir)

    # A SIG-2 file relabelled as SIG-1, with the PQ fields removed, must fail.
    downgraded_report = root / "downgraded.html"
    downgraded_report.write_text("<html><body>downgrade attempt</body></html>", encoding="utf-8")
    signing.sign_file(downgraded_report, signer="CI self-test", key_dir=key_dir)
    downgraded_sig = downgraded_report.with_name(downgraded_report.name + ".sig")
    downgraded_doc = json.loads(downgraded_sig.read_text(encoding="utf-8"))
    downgraded_doc["format"] = signing.FORMAT
    for key in ("pq_public_key", "pq_signature", "pq_key_fingerprint"):
        downgraded_doc.pop(key, None)
    downgraded_sig.write_text(json.dumps(downgraded_doc), encoding="utf-8")
    downgraded = signing.verify_file(downgraded_report, key_dir=key_dir)

    result = {
        "format": doc.get("format"),
        "alg": doc.get("alg"),
        "ml_dsa_signature_bytes": len(base64.b64decode(doc.get("pq_signature", ""))),
        "ml_dsa_public_key_bytes": len(base64.b64decode(doc.get("pq_public_key", ""))),
        "hybrid_valid": bool(res.get("valid")),
        "post_quantum": bool(res.get("post_quantum")),
        "legacy_valid": bool(legacy.get("valid")),
        "legacy_format": legacy.get("format"),
        "downgrade_rejected": (not downgraded.get("valid")
                               and "altered" in downgraded.get("reason", "")),
    }
    result["ok"] = (result["format"] == signing.FORMAT_HYBRID
                    and result["alg"] == "Ed25519+ML-DSA-65"
                    and result["ml_dsa_signature_bytes"] == 3309      # FIPS 204 ML-DSA-65 signature
                    and result["ml_dsa_public_key_bytes"] == 1952     # FIPS 204 ML-DSA-65 public key
                    and result["hybrid_valid"] and result["post_quantum"] and result["legacy_valid"]
                    and result["downgrade_rejected"])
    if out_path:
        Path(out_path).write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    out = argv[0] if argv else None
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel_sign_") as td:
            result = run(out, td)
    except Exception as e:                      # report the reason instead of a dialog
        result = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        if out:
            Path(out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    sys.exit(main())
