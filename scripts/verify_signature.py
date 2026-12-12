#!/usr/bin/env python3
"""Verify a SENTINEL-F report signature without the app.

    python scripts/verify_signature.py report.html [report.html.sig]

Checks the SHA-256 of the report and both signatures of a hybrid SIG-2 file
(Ed25519 + ML-DSA-65). Old SIG-1 files (Ed25519 only) are still accepted.
Needs Python 3.10+ and cryptography>=48. Exit code: 0 valid, 1 invalid, 2 usage.
"""
import base64
import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fingerprint(raw):
    h = hashlib.sha256(raw).hexdigest()[:24].upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def signed_message(fmt, digest, signed_at, signer, file_name):
    return f"{fmt}\n{digest}\n{signed_at}\n{signer}\n{file_name}".encode("utf-8")


def verify(report_path, sig_path=None):
    """→ (ok, lines). Checks the format, the hash and every signature."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    report = Path(report_path)
    sig_file = Path(sig_path) if sig_path else report.with_name(report.name + ".sig")
    doc = json.loads(sig_file.read_text(encoding="utf-8"))
    fmt = doc.get("format", "SENTINEL-F-SIG-1")
    if fmt not in ("SENTINEL-F-SIG-1", "SENTINEL-F-SIG-2"):
        return False, [f"unsupported signature format: {fmt}"]
    digest = sha256_file(report)
    if digest != doc.get("sha256"):
        return False, ["REPORT WAS MODIFIED after signing (SHA-256 differs)"]
    pub = base64.b64decode(doc["public_key"])
    sig = base64.b64decode(doc["signature"])
    msg = signed_message(fmt, doc["sha256"], doc["signed_at"], doc.get("signer", ""),
                         doc.get("file", report.name))
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
    except (InvalidSignature, ValueError):
        return False, ["Ed25519 signature does not match"]
    lines = [f"Ed25519: valid · key {fingerprint(pub)}"]
    if fmt == "SENTINEL-F-SIG-2":
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
        pq_pub = base64.b64decode(doc["pq_public_key"])
        pq_sig = base64.b64decode(doc["pq_signature"])
        try:
            MLDSA65PublicKey.from_public_bytes(pq_pub).verify(pq_sig, msg)
        except (InvalidSignature, ValueError):
            return False, lines + ["ML-DSA-65 signature does not match"]
        lines.append(f"ML-DSA-65: valid · key {fingerprint(pq_pub)}")
    else:
        lines.append("legacy SIG-1: Ed25519 only (still valid)")
    return True, lines


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 2
    report = argv[0]
    sig = argv[1] if len(argv) > 1 else None
    try:
        ok, lines = verify(report, sig)
    except Exception as e:
        print(f"INVALID: {type(e).__name__}: {e}")
        return 1
    print(("OK: " if ok else "INVALID: ") + report)
    for line in lines:
        print("  " + line)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
