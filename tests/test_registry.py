"""Registry-Hive-Analyzer: Klassifikation, Zeitstempel und begrenzte Ausgabe."""
import codecs
import struct
from types import SimpleNamespace

import pytest

from engines.analyzers.registry import (
    RegistryAnalyzer, _command_risk, _filetime_to_iso, _iso, _text,
)


class _V:
    def __init__(self, name, value, value_type="REG_SZ"):
        self.name, self.value, self.value_type = name, value, value_type


class _Header:
    def __init__(self, ts=132000000000000000):
        self.last_modified = ts
        self.primary_sequence_num = 1
        self.secondary_sequence_num = 1


class _K:
    def __init__(self, name, values=None, subs=None, ts=132000000000000000):
        self.name = name
        self._values = values or {}
        self.subs = subs or []
        self.header = _Header(ts)
        self.values_count = len(self._values)
        self.subkey_count = len(self.subs)

    def iter_values(self, **kwargs):
        return iter([_V(k, v) for k, v in self._values.items()])

    def iter_subkeys(self):
        return iter(self.subs)

    def get_subkey(self, name, raise_on_missing=True):
        for s in self.subs:
            if s.name.lower() == name.lower():
                return s
        if raise_on_missing:
            raise KeyError(name)
        return None


class _Hive:
    def __init__(self, root, mapping, control_sets=None, hive_type="ntuser", dirty=False):
        self.root = root
        self.mapping = {k.lower(): v for k, v in mapping.items()}
        self._control_sets = control_sets or {}
        self.hive_type = hive_type
        self.header = _Header()
        self.header.secondary_sequence_num = 2 if dirty else 1

    def get_key(self, path):
        k = self.mapping.get(path.lower())
        if k is None:
            raise KeyError(path)
        return k

    def get_control_sets(self, path):
        return self._control_sets.get(path, [])


def test_applies_only_to_registry_hive():
    a = RegistryAnalyzer()
    assert a.applies(SimpleNamespace(subtype="registry_hive"))
    assert not a.applies(SimpleNamespace(subtype="sqlite"))


def test_command_risk():
    assert _command_risk(r"C:\Windows\System32\notepad.exe") is None
    assert _command_risk(r'"C:\Program Files\App\app.exe"') is None
    assert _command_risk(r"C:\Windows\System32\cmd.exe /c whoami")[0] == "CRIT"
    assert _command_risk(r"C:\Users\Public\dropper.exe")[0] == "CRIT"
    assert _command_risk("https://example.invalid/a.exe")[0] == "CRIT"
    sev, why = _command_risk(r"D:\Tools\start.exe")
    assert sev == "WARN" and "außerhalb" in why
    assert _command_risk("") is None


def test_filetime_and_text():
    assert _filetime_to_iso(0) is None
    assert _filetime_to_iso(-1) is None
    assert _filetime_to_iso(132000000000000000) == "2019-04-17T18:40:00+00:00"
    assert _iso("2014-03-18T10:30:27.940660+00:00") == "2014-03-18T10:30:27+00:00"
    assert _iso("not-a-date") is None
    assert _text(b"h\x00e\x00l\x00l\x00o\x00") == "hello"
    assert _text(b"A\x00B\x00\n\x00") == "AB"
    assert _text(b"x" * 500).__len__() == 200


def test_invalid_hive_is_reported_not_raised(tmp_path):
    p = tmp_path / "broken.hive"
    p.write_bytes(b"regf" + b"\x00" * 64)
    r = RegistryAnalyzer().run(SimpleNamespace(subtype="registry_hive", path=str(p)))
    assert r["data"]["unreadable"]
    assert any(f["code"] == "registry_unreadable" and f["severity"] == "INFO"
               for f in r["findings"])


def test_mock_ntuser_hive(monkeypatch):
    run_path = r"\Software\Microsoft\Windows\CurrentVersion\Run"
    ua_root = _K("UserAssist", subs=[])
    raw = bytearray(72)
    struct.pack_into("<I", raw, 4, 7)
    struct.pack_into("<Q", raw, 60, 132000000000000000)
    encoded = codecs.encode(r"C:\Tools\calc.exe", "rot-13")
    ua_root.subs = [_K("{GUID}", subs=[_K("Count", values={encoded: bytes(raw)})])]
    bag_root = _K("BagMRU", values={"MRUListEx": b"\x00\x00\x00\x00\xff\xff\xff\xff"},
                  subs=[_K("0", subs=[], ts=132000000000000000)])
    recent = _K("RecentDocs", values={".txt": "secret.txt".encode("utf-16-le")})
    root = _K("ROOT")
    hive = _Hive(root, {
        run_path: _K("Run", values={
            "Good": r"C:\Program Files\App\app.exe",
            "Bad": r"powershell -enc SQBFAFgA",
        }),
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist": ua_root,
        r"\Software\Microsoft\Windows\Shell\BagMRU": bag_root,
        r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs": recent,
    })
    import regipy.registry
    monkeypatch.setattr(regipy.registry, "RegistryHive", lambda path: hive)

    r = RegistryAnalyzer().run(SimpleNamespace(subtype="registry_hive", path="NTUSER.DAT"))
    d = r["data"]
    assert d["hive_type"] == "ntuser"
    assert d["counts"]["autoruns"] == 2
    assert any(f["code"] == "registry_run_key" and f["severity"] == "CRIT" for f in r["findings"])
    assert d["userassist"][0]["name"] == r"C:\Tools\calc.exe"
    assert d["userassist"][0]["run_count"] == 7
    assert d["userassist"][0]["last_run"] == "2019-04-17T18:40:00+00:00"
    assert d["shellbags"] and d["shellbags"][0]["mru"] == [0]
    assert d["recent_docs"][0]["name"] == "secret.txt"


def test_mock_system_services_and_usb(monkeypatch):
    services = _K("Services", subs=[
        _K("Good", values={"ImagePath": r"\SystemRoot\System32\svchost.exe -k netsvcs", "Start": 2}),
        _K("Bad", values={"ImagePath": r"C:\Users\Public\svc.exe -run", "Start": 2,
                          "ObjectName": "LocalSystem"}),
    ])
    device = _K("Disk&Ven_Test", values={"FriendlyName": "Test Stick"}, subs=[
        _K("SERIAL123", ts=132000000000000000),
    ])
    usbstor = _K("USBSTOR", subs=[device])
    hive = _Hive(_K("SYSTEM"), {
        r"\ControlSet001\Services": services,
        r"\ControlSet001\Enum\USBSTOR": usbstor,
        r"\Select": _K("Select", values={"Current": 1}),
    }, control_sets={r"Services": [r"\ControlSet001\Services"],
                    r"Enum\USBSTOR": [r"\ControlSet001\Enum\USBSTOR"]},
        hive_type="system", dirty=True)
    import regipy.registry
    monkeypatch.setattr(regipy.registry, "RegistryHive", lambda path: hive)

    r = RegistryAnalyzer().run(SimpleNamespace(subtype="registry_hive", path="SYSTEM"))
    d = r["data"]
    assert d["dirty"] is True
    assert [s["name"] for s in d["services"]] == ["Good", "Bad"]
    assert any(f["code"] == "registry_service" and f["severity"] == "CRIT" for f in r["findings"])
    assert not any("Good" in f["desc"] for f in r["findings"])
    assert d["usb"] == [{"name": "Test Stick", "serial": "SERIAL123",
                         "last_connected": "2019-04-17T18:40:00+00:00"}]
