"""ARTEX panel: tables, connect, login and refresh against a local stub."""
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
QtCore = pytest.importorskip("PyQt6.QtCore")
QtWidgets = pytest.importorskip("PyQt6.QtWidgets")


@pytest.fixture(scope="module")
def app():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


def _view(tmp_path):
    from gui.artex_view import ArtexView
    settings = QtCore.QSettings(str(tmp_path / "artex.ini"),
                                QtCore.QSettings.Format.IniFormat)
    return ArtexView(settings=settings)


TASK = {
    "id": "7",
    "name": "Staging web",
    "description": "staging.example.com only",
    "goal": "Find admin panels on staging.example.com and prove weak logins.",
    "status": "running",
    "in_flight": 2,
    "last_activity_unix": 1765000000,
    "findings": {"critical": 1, "high": 2, "medium": 0, "low": 0},
}

MEDIUM = {
    "id": "f2",
    "vulnclass": "info-leak",
    "name": "Stack traces in error responses",
    "severity": "medium",
    "status": "in_progress",
    "summary": "Errors reveal library versions.",
    "evidence": "GET /missing returned a trace with version strings.",
    "assets": [{"id": "a1", "label": "staging.example.com"}],
    "ts": "2026-12-10T11:00:00Z",
}

FINDING = {
    "id": "f1",
    "vulnclass": "sqli",
    "name": "SQL injection in /search",
    "severity": "critical",
    "status": "confirmed",
    "summary": "The q parameter is injectable.",
    "evidence": "GET /search?q=' returned a SQL error.",
    "assets": [{"id": "a1", "label": "staging.example.com"}],
    "ts": "2026-12-10T12:00:00Z",
}


def test_tables_render_tasks_and_findings(app, tmp_path):
    view = _view(tmp_path)
    view._show_tasks([TASK])

    assert view.tbl_tasks.rowCount() == 1
    assert view.tbl_tasks.item(0, 0).text() == "RUNNING"
    assert view.tbl_tasks.item(0, 1).text() == "Staging web"
    assert "3 FINDINGS" in view.lbl_counts.text()
    assert view._task_id == "7"

    view._show_findings([MEDIUM, FINDING])
    assert view.tbl_findings.rowCount() == 2
    assert view.tbl_findings.item(0, 0).text() == "CRITICAL"       # sorted by severity
    assert "SQL injection" in view.txt_detail.toPlainText()

    view.tbl_findings.selectRow(1)                                 # pick the medium finding
    view._show_findings([FINDING, MEDIUM])                         # next refresh
    assert view.tbl_findings.currentRow() == 1                     # selection survives
    assert "Stack traces" in view.txt_detail.toPlainText()

    view._show_tasks([])
    assert view.tbl_tasks.rowCount() == 0
    assert view._task_id is None


def test_malformed_rows_are_ignored(app, tmp_path):
    view = _view(tmp_path)
    view._timer.stop()
    view._show_tasks([TASK, "not-a-task", None,
                      {"id": "x", "findings": "bad"},
                      {"id": "y", "findings": {"critical": "many"}}])
    assert view.tbl_tasks.rowCount() == 3
    assert view.tbl_tasks.item(2, 3).text() == "C0 H0 M0 L0"
    assert not view.tbl_tasks.signalsBlocked()
    broken_assets = dict(FINDING, assets="one, two")
    view._show_findings([FINDING, "not-a-finding", None, broken_assets])
    assert view.tbl_findings.rowCount() == 2
    assert not view.tbl_findings.signalsBlocked()
    view.deleteLater()


def test_stale_session_results_are_ignored(app, tmp_path):
    from core.artex_client import ArtexError

    view = _view(tmp_path)
    view._timer.stop()
    view._session_id = 2
    view._connected = True
    view._client = object()
    view._on_tasks(1, [TASK])
    assert view.tbl_tasks.rowCount() == 0
    view._on_failed(1, ArtexError("Unauthorized", 401))
    assert view._connected
    view.deleteLater()


def test_setup_help_explains_local_models(app):
    from gui.artex_view import HELP_TEXT, _SetupHelpDialog
    dlg = _SetupHelpDialog()
    assert dlg.windowTitle() == "ARTEX setup guide"
    text = HELP_TEXT.lower()
    assert "separate program" in text
    assert ".gguf" in text
    assert "ollama" in text
    assert "lm studio" in text
    assert "does not search your computer" in text
    dlg.deleteLater()


def test_new_task_dialog_validates_goal(app, tmp_path):
    from gui.artex_view import _NewTaskDialog
    dlg = _NewTaskDialog()
    dlg.ed_desc.setText("staging.example.com")
    dlg.ed_goal.setPlainText("short")
    assert dlg.payload()["description"] == "staging.example.com"
    # The dialog refuses a short goal; the pure helper mirrors the server rule.
    from core.artex_client import goal_problem
    assert goal_problem(dlg.payload()["goal"]) != ""


TASK8 = {
    "id": "8",
    "name": "API surface",
    "description": "api.example.com read-only",
    "goal": "Check api.example.com for missing session checks and prove them.",
    "status": "paused",
    "in_flight": 0,
    "last_activity_unix": 1765000000,
    "findings": {},
}


class _PanelStub(BaseHTTPRequestHandler):
    """Minimal ARTEX server for the panel flow tests."""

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
        return self.headers.get("Authorization") == "Bearer tok-panel"

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/health":
            return self._send(200, {"ok": True})
        if path == "/api/auth/status":
            return self._send(200, {"initialized": True})
        if path == "/api/tasks":
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            tasks = getattr(self.server, "tasks", [])
            return self._send(200, {"tasks": tasks,
                                    "active": tasks[0]["id"] if tasks else ""})
        if path == "/api/exploration/findings":
            if not self._authed():
                return self._send(401, {"error": "Unauthorized"})
            return self._send(200, [])
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if urlsplit(self.path).path != "/api/auth/login":
            return self._send(404, {"error": "not found"})
        data = self._body()
        if data.get("username") == "ARTEX" and data.get("password") == "secret":
            return self._send(200, {"token": "tok-panel"})
        return self._send(401, {"error": "Incorrect username or password"})


@pytest.fixture
def panel_server(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _PanelStub)
    server.daemon_threads = True
    server.tasks = [dict(TASK), dict(TASK8)]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _wait(app, predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    app.processEvents()
    return predicate()


def test_panel_connects_and_refreshes(app, tmp_path, panel_server):
    url, server = panel_server
    view = _view(tmp_path)
    view._timer.stop()
    view.ed_url.setText(url)
    view.ed_pw.setText("secret")
    view.connect_to_server()

    assert _wait(app, lambda: view._connected and view.tbl_tasks.rowCount() == 2
                 and not view._busy), view.lbl_hint.text()
    assert view.btn_connect.text() == "DISCONNECT"
    assert "New tasks and control commands go to this server" in view.lbl_hint.text()
    assert view.tbl_tasks.item(0, 0).text() == "RUNNING"
    assert view._task_id == "7"
    assert view.settings.value("url") == url
    assert "password" not in [key.lower() for key in view.settings.allKeys()]

    server.tasks.append({
        "id": "9", "name": "Lab recon", "description": "lab.example.com",
        "goal": "Check lab.example.com and report every exposed service.",
        "status": "done", "in_flight": 0, "last_activity_unix": 1765000000,
        "findings": {},
    })
    view.refresh()
    assert _wait(app, lambda: view.tbl_tasks.rowCount() == 3 and not view._busy)
    assert view.tbl_tasks.item(2, 0).text() == "DONE"
    assert view._task_id == "7"          # selected task survives the refresh
    view._timer.stop()
    view.deleteLater()


def test_panel_login_401_shows_error(app, tmp_path, panel_server):
    url, _server = panel_server
    view = _view(tmp_path)
    view._timer.stop()
    view.ed_url.setText(url)
    view.ed_pw.setText("wrong")
    view.connect_to_server()

    assert _wait(app, lambda: "Incorrect username or password" in view.lbl_hint.text()
                 and not view._busy), view.lbl_hint.text()
    assert not view._connected
    assert "OFFLINE" in view.lbl_state.text()
    assert view.tbl_tasks.rowCount() == 0
    assert view.settings.allKeys() == []  # no URL saved after a failed login
    assert view.btn_connect.text() == "CONNECT"
    view._timer.stop()
    view.deleteLater()
