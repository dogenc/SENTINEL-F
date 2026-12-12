"""EVTX-Analyzer und der kleine Sigma-Prüfer."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from engines.analyzers.evtx import (
    EvtxAnalyzer, _eval_condition, _event_from_xml, _rule_matches, load_rules,
)

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def _rules():
    rules, errors = load_rules()
    assert not errors
    assert len(rules) >= 8
    return rules


def _event(**fields):
    e = {"EventData": {}}
    e.update(fields)
    return e


def test_all_rules_load():
    rules = _rules()
    ids = {r.get("id") for r in rules}
    for expected in ("sentinel-evtx-4625", "sentinel-evtx-7045", "sentinel-evtx-4698",
                     "sentinel-evtx-4104", "sentinel-evtx-1102", "sentinel-evtx-4719",
                     "sentinel-evtx-4720", "sentinel-evtx-5007"):
        assert expected in ids


@pytest.mark.parametrize("event_id,rule_id", [
    ("4625", "sentinel-evtx-4625"),
    ("7045", "sentinel-evtx-7045"),
    ("4698", "sentinel-evtx-4698"),
    ("4104", "sentinel-evtx-4104"),
    ("1102", "sentinel-evtx-1102"),
    ("4719", "sentinel-evtx-4719"),
    ("4720", "sentinel-evtx-4720"),
])
def test_rule_matches_its_event(event_id, rule_id):
    rules = {r["id"]: r for r in _rules()}
    extra = {"ScriptBlockText": "powershell -EncodedCommand SQBFAFgA"} if event_id == "4104" else {}
    event = _event(EventID=event_id, **extra)
    assert _rule_matches(rules[rule_id], event)


def test_defender_exclusion_rule():
    rules = {r["id"]: r for r in _rules()}
    event = _event(EventID="5007", **{"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"})
    assert _rule_matches(rules["sentinel-evtx-5007"], event)
    plain = _event(EventID="5007", **{"New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection"})
    assert not _rule_matches(rules["sentinel-evtx-5007"], plain)


def test_unrelated_event_matches_no_rule():
    event = _event(EventID="4688", NewProcessName="C:\\Windows\\notepad.exe")
    assert not [r for r in _rules() if _rule_matches(r, event)]


def test_condition_parser_and_precedence():
    sel = {"sel1": lambda: True, "sel2": lambda: False, "filter": lambda: False}
    assert _eval_condition("sel1 and not filter", sel)
    assert not _eval_condition("filter", sel)
    assert _eval_condition("sel1 or sel2", sel)
    assert _eval_condition("sel1 and (sel2 or not filter)", sel)
    with pytest.raises(ValueError):
        _eval_condition("sel1 and", sel)


def test_selection_modifiers():
    rule = {
        "detection": {
            "selection": {
                "EventID": 4688,
                "Image|endswith": "\\cmd.exe",
                "CommandLine|contains": ["/c", "whoami"],
                "ParentImage|startswith": "C:\\Windows\\System32\\",
            },
            "condition": "selection",
        }
    }
    event = _event(EventID="4688", Image=r"C:\Windows\System32\cmd.exe",
                   CommandLine="cmd.exe /c whoami", ParentImage=r"C:\Windows\System32\services.exe")
    assert _rule_matches(rule, event)
    assert not _rule_matches(rule, _event(EventID="4688", Image=r"C:\Windows\explorer.exe",
                                          CommandLine="explorer.exe", ParentImage="C:\\Windows\\explorer.exe"))


def test_rule_with_all_modifier():
    rule = {
        "detection": {
            "selection": {"EventID": 1, "Tags|all": ["a", "b"]},
            "condition": "selection",
        }
    }
    assert _rule_matches(rule, _event(EventID="1", Tags=["a", "b", "c"]))
    assert not _rule_matches(rule, _event(EventID="1", Tags=["a"]))


def test_event_xml_extraction():
    xml = f"""<Event xmlns="{NS}">
      <System>
        <EventID>1102</EventID>
        <Provider Name="Microsoft-Windows-Eventlog"/>
        <Computer>PC1</Computer>
        <TimeCreated SystemTime="2026-12-12T10:00:00.0000000Z"/>
        <Channel>Security</Channel>
      </System>
      <EventData><Data Name="SubjectUserName">bob</Data></EventData>
    </Event>"""
    event = _event_from_xml(xml)
    assert event["EventID"] == "1102"
    assert event["Computer"] == "PC1"
    assert event["EventData"]["SubjectUserName"] == "bob"
    assert event["SubjectUserName"] == "bob"


def test_invalid_evtx_is_graceful(tmp_path):
    p = tmp_path / "broken.evtx"
    p.write_bytes(b"this is not an event log")
    ctx = SimpleNamespace(path=str(p), size=p.stat().st_size, subtype="evtx", ext=".evtx")
    res = EvtxAnalyzer().run(ctx)
    assert res["data"]["error"]
    assert any(f["code"] == "evtx_parse_error" for f in res["findings"])


def test_unsupported_modifier_is_reported(tmp_path):
    (tmp_path / "bad.yml").write_text(
        "title: bad\nlevel: low\ndetection:\n  selection:\n    Ip|cidr: 10.0.0.0/8\n  condition: selection\n",
        encoding="utf-8")
    rules, errors = load_rules(tmp_path)
    assert not rules
    assert errors and "cidr" in errors[0]["error"]


def test_applies():
    a = EvtxAnalyzer()
    assert a.applies(SimpleNamespace(subtype="evtx", ext=".bin"))
    assert a.applies(SimpleNamespace(subtype="binary", ext=".evtx"))
    assert not a.applies(SimpleNamespace(subtype="sqlite", ext=".db"))
