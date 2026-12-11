"""ARTEX HTTP client: login, tasks, findings, control — against a local stub."""
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from core.artex_client import ArtexClient, ArtexError, goal_problem, normalize_base_url

TASKS = [
    {
        "id": "1",
        "name": "Staging web",
        "description": "staging.example.com only",
        "goal": "Find admin interfaces on staging.example.com and prove default logins.",
        "status": "running",
        "in_flight": 2,
        "last_activity_unix": 1765000000,
        "findings": {"critical": 0, "high": 1, "medium": 2, "low": 0},
    },
    {
        "id": "2",
        "name": "",
        "description": "lab host",
        "goal": "Check 10.0.0.5 for exposed services.",
        "status": "paused",
        "in_flight": 0,
        "last_activity_unix": 0,
        "findings": {},
    },
]

FINDINGS = [
    {
        "id": "f1",
        "vulnclass": "sqli",
        "name": "SQL injection in /search",
        "severity": "high",
        "status": "confirmed",
        "summary": "The q parameter is injectable.",
        "evidence": "GET /search?q=' returned a SQL error.",
        "assets": [{"id": "a1", "label": "staging.example.com"}],
        "ts": "2026-12-10T12:00:00Z",
    }
]


class _Stub(BaseHTTPRequestHandler):
    created = []
    controls = []

    def log_message(self, *args):
        pass

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(length) or b"{}")

    def _authed(self):
        return self.headers.get("Authorization") == "Bearer tok-123"

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/api/health":
            return self._send(200, {"ok": True, "service": "artex"})
        if url.path == "/api/ready":
            return self._send(200, {"ready": True})
        if url.path == "/api/auth/status":
            return self._send(200, {"initialized": True})
        if url.path == "/api/tasks":
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            return self._send(200, {"tasks": TASKS, "active": "1"})
        if url.path == "/api/exploration/findings":
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            return self._send(200, FINDINGS if url.query == "task=1" else [])
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/api/auth/login":
            data = self._body()
            if data.get("username") == "ARTEX" and data.get("password") == "secret":
                return self._send(200, {"token": "tok-123"})
            return self._send(401, {"error": "Incorrect username or password"})
        if path == "/api/tasks":
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            data = self._body()
            _Stub.created.append(data)
            return self._send(201, {
                "id": "3",
                "description": data.get("description", ""),
                "goal": data.get("goal", ""),
                "status": "created",
            })
        if path == "/api/tasks/1/control":
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            data = self._body()
            _Stub.controls.append(data)
            return self._send(200, {"id": "1", "paused": True, "status": "paused"})
        return self._send(404, {"error": "not found"})


@pytest.fixture
def stub_url(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    _Stub.created = []
    _Stub.controls = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_normalize_base_url():
    assert normalize_base_url("127.0.0.1:8787/") == "http://127.0.0.1:8787"
    assert normalize_base_url("https://artex.lab/panel/") == "https://artex.lab/panel"
    with pytest.raises(ArtexError):
        normalize_base_url("")
    with pytest.raises(ArtexError):
        normalize_base_url("ftp://artex.lab")
    with pytest.raises(ArtexError):
        normalize_base_url("http://alice:secret@127.0.0.1:8787")
    with pytest.raises(ArtexError):
        normalize_base_url("https://alice@artex.lab")


def test_goal_problem():
    assert goal_problem("short") != ""
    assert goal_problem("[targetless] analyse the findings only") == ""
    assert goal_problem("Check https://staging.example.com for weak logins and prove it") != ""
    long_goal = ("Test staging.example.com for exposed admin interfaces and prove "
                 "whether default credentials work.")
    assert goal_problem(long_goal) == ""
    no_target = ("Test the application thoroughly for weaknesses and write a clear "
                 "report about every step that was taken and every result.")
    assert goal_problem(no_target) != ""
    assert goal_problem("Prüfe example.xyz gründlich auf offene Admin-Panels und sehr schwache Passwörter.") == ""
    assert goal_problem("[Targetless] only") != ""


def test_login_tasks_findings_control(stub_url):
    client = ArtexClient(stub_url)
    assert client.health()["ok"] is True
    assert client.ready() is True
    assert client.auth_status() is True
    assert client.login("secret") == "tok-123"

    tasks = client.tasks()
    assert [t["id"] for t in tasks] == ["1", "2"]

    findings = client.findings("1")
    assert findings[0]["name"] == "SQL injection in /search"
    assert client.findings("2") == []

    assert client.control("1", "pause")["status"] == "paused"
    assert _Stub.controls[-1] == {"action": "pause"}
    with pytest.raises(ValueError):
        client.control("1", "delete")

    client.logout()                     # no logout route: token is dropped locally
    assert client.token == ""


def test_create_task_sends_expected_fields(stub_url):
    client = ArtexClient(stub_url)
    client.login("secret")
    task = client.create_task("staging.example.com only",
                              "Find admin panels on staging.example.com and prove weak logins.",
                              "Staging web")
    assert task["id"] == "3"
    assert _Stub.created[-1] == {
        "name": "Staging web",
        "description": "staging.example.com only",
        "goal": "Find admin panels on staging.example.com and prove weak logins.",
    }


def test_bad_password_reports_server_error(stub_url):
    client = ArtexClient(stub_url)
    with pytest.raises(ArtexError) as err:
        client.login("wrong")
    assert err.value.status == 401
    assert "Incorrect" in str(err.value)


def test_missing_token_is_rejected(stub_url):
    client = ArtexClient(stub_url)
    with pytest.raises(ArtexError) as err:
        client.tasks()
    assert err.value.status == 401
    assert str(err.value) == "Unauthorized"


def test_unreachable_server_has_status_zero():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    client = ArtexClient(f"http://127.0.0.1:{port}", timeout=2)
    with pytest.raises(ArtexError) as err:
        client.health()
    assert err.value.status == 0
    assert "Cannot reach ARTEX" in str(err.value)


class _Redirect(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://example.invalid/")
        self.end_headers()


@pytest.fixture
def redirect_url(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_redirect_is_refused(redirect_url):
    client = ArtexClient(redirect_url, token="tok-secret", timeout=2)
    with pytest.raises(ArtexError) as err:
        client.tasks()
    assert err.value.status == 302
    assert "redirect" in str(err.value).lower()
