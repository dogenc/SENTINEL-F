"""APK-Analyzer: Manifest-Fallback, Rechte, native Libs, Signatur, URLs."""
import struct
import zipfile
from types import SimpleNamespace

from engines.analyzers.apk import ApkAnalyzer


def _apk(path, signed=False, manifest=None):
    manifest = manifest or (
        '<manifest package="com.example.bad">'
        '<uses-permission android:name="android.permission.SEND_SMS"/>'
        '<uses-permission android:name="android.permission.CAMERA"/>'
        '<application android:debuggable="true" android:usesCleartextTraffic="true">'
        '<activity android:name=".Main" android:exported="true"/>'
        '</application></manifest>'
    )
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", manifest.encode("utf-16-le"))
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64 + b"http://198.51.100.7/x.apk")
        z.writestr("lib/arm64-v8a/libx.so", b"\x7fELF" + b"\x00" * 32)
        z.writestr("assets/payload.apk", b"PK\x03\x04" + b"\x00" * 16)
        if signed:
            z.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 16)
    return path


def test_applies_only_to_apk():
    a = ApkAnalyzer()
    assert a.applies(SimpleNamespace(subtype="apk"))
    assert not a.applies(SimpleNamespace(subtype="zip"))
    assert a.name == "apk"


def test_apk_flags_permissions_embedded_archive_and_signature(tmp_path):
    p = _apk(tmp_path / "bad.apk", signed=False)
    res = ApkAnalyzer().run(SimpleNamespace(path=str(p), subtype="apk"))
    d, findings = res["data"], res["findings"]
    codes = {f["code"] for f in findings}
    assert d["dex_count"] == 1
    assert any(n.endswith("libx.so") for n in d["native_libs"])
    assert any(n.endswith("payload.apk") for n in d["embedded_archives"])
    assert "SEND_SMS" in {x.rsplit(".", 1)[-1] for x in d["dangerous_permissions"]}
    assert "apk_permission_dangerous" in codes
    assert "apk_debuggable" in codes
    assert "apk_cleartext" in codes
    assert "apk_native_lib" in codes
    assert "apk_embedded_archive" in codes
    assert "apk_unsigned" in codes
    assert "apk_url" in codes
    assert any("198.51.100.7" in u for u in d["urls"])
    assert d["package"] == "com.example.bad"
    # Fallback must not raise and must say which parser was used.
    assert d["manifest_parse"] in ("strings", "androguard")


def test_signed_apk_has_no_unsigned_finding(tmp_path):
    p = _apk(tmp_path / "signed.apk", signed=True)
    res = ApkAnalyzer().run(SimpleNamespace(path=str(p), subtype="apk"))
    assert "apk_unsigned" not in {f["code"] for f in res["findings"]}
    assert res["data"]["signed"] is True


def test_broken_zip_returns_error_not_exception(tmp_path):
    p = tmp_path / "broken.apk"
    p.write_bytes(b"not a zip at all")
    res = ApkAnalyzer().run(SimpleNamespace(path=str(p), subtype="apk"))
    assert res["data"]["error"]
    assert "apk_parse_error" in {f["code"] for f in res["findings"]}
    assert isinstance(res["data"], dict)
