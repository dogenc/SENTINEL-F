"""
Starttest der Sandbox ohne Windows: der Worker ist gemockt.

Eine frische Installation hat noch keine AppContainer-Freigaben. Der Starttest muss sie
deshalb zuerst anlegen – genau wie eine normale Analyse – und darf erst danach den
Worker starten. Nur ein echter Durchbruch sperrt Analysen.
"""
import json
from pathlib import Path

import pytest

from core import appcontainer, sandbox

PROBES = ("spawn", "write", "registry", "network")
ALL_OK = {n: {"blocked": True, "detail": "blockiert"} for n in PROBES}


class _Run:
    def __init__(self, jobdir, integrity="appcontainer", timed_out=False, exit_code=0):
        self.jobdir = Path(jobdir)
        self.integrity = integrity
        self.timed_out = timed_out
        self.exit_code = exit_code


@pytest.fixture
def fresh(monkeypatch, tmp_path):
    """Frische Installation: Windows, AppContainer vorhanden, aber noch keine Freigaben."""
    jobs = tmp_path / "jobs"
    state = {"grants": [], "worker": [], "granted": False, "probes": dict(ALL_OK),
             "integrity": "appcontainer", "grant_error": None, "logs": []}

    monkeypatch.setattr(sandbox, "IS_WINDOWS", True)
    monkeypatch.setattr(sandbox, "available", lambda: True)
    monkeypatch.setattr(sandbox, "jobs_root", lambda: jobs)
    monkeypatch.setattr(sandbox, "_CHECK", dict(sandbox._CHECK))
    monkeypatch.setattr(appcontainer, "supported", lambda: True)

    def ensure_access(jobs_root, marker):
        if state["grant_error"]:
            raise state["grant_error"]
        state["grants"].append((Path(jobs_root), Path(marker)))
        state["granted"] = True
        Path(marker).parent.mkdir(parents=True, exist_ok=True)
        Path(marker).write_text("{}", encoding="utf-8")
        return "S-1-15-2-1", []

    monkeypatch.setattr(appcontainer, "ensure_access", ensure_access)

    def run_worker(args, **kw):
        assert state["granted"], "Worker startet vor den AppContainer-Freigaben"
        jobdir = tmp_path / "job"
        jobdir.mkdir(exist_ok=True)
        state["worker"].append({"args": list(args), **kw})
        (jobdir / "selftest.json").write_text(json.dumps({"probes": state["probes"]}), encoding="utf-8")
        (jobdir / "result.json").write_text("{}", encoding="utf-8")
        return _Run(jobdir, integrity=state["integrity"])

    monkeypatch.setattr(sandbox, "run_worker", run_worker)

    def log(msg, level="INFO"):
        state["logs"].append((msg, level))

    state["log"] = log
    return state


def test_starttest_grants_sandbox_like_an_analysis(fresh):
    res = sandbox.check_sandbox(log=fresh["log"])
    assert res["state"] == "verified", res
    assert len(fresh["grants"]) == 1
    root, marker = fresh["grants"][0]
    assert root == sandbox.jobs_root()
    assert marker.name == "appcontainer.json"
    assert fresh["worker"][0]["appcontainer"] is True
    assert fresh["worker"][0]["args"] == [sandbox.SELFTEST_FLAG, "all"]


def test_starttest_and_analysis_use_the_same_grant(fresh):
    _run, net = sandbox._run_best([sandbox.SELFTEST_FLAG, "all"], [], None, 5, fresh["log"])
    assert fresh["grants"] and net.startswith("blocked")
    sandbox.check_sandbox(log=fresh["log"])
    assert len(fresh["grants"]) == 2
    assert fresh["grants"][0] == fresh["grants"][1]


def test_failed_grant_is_an_error_not_a_break(fresh):
    fresh["grant_error"] = OSError(5, "icacls verweigert")
    res = sandbox.check_sandbox(log=fresh["log"])
    assert res["state"] == "error", res
    assert "icacls" in res["detail"]
    assert fresh["worker"] == []
    assert sandbox.analysis_block_reason() is None


def test_probe_that_gets_through_blocks_analysis(fresh):
    fresh["probes"]["network"] = {"blocked": False, "detail": "TCP-Verbindung möglich"}
    res = sandbox.check_sandbox(log=fresh["log"])
    assert res["state"] == "failed", res
    assert "network" in res["detail"]
    assert sandbox.analysis_block_reason()


def test_worker_outside_appcontainer_is_an_error(fresh):
    fresh["integrity"] = "low"
    res = sandbox.check_sandbox(log=fresh["log"])
    assert res["state"] == "error", res
    assert "AppContainer" in res["detail"]
    assert sandbox.analysis_block_reason() is None
