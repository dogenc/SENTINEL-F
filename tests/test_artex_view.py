"""ARTEX panel: renders tasks and findings without a server (headless)."""
import os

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


def test_new_task_dialog_validates_goal(app, tmp_path):
    from gui.artex_view import _NewTaskDialog
    dlg = _NewTaskDialog()
    dlg.ed_desc.setText("staging.example.com")
    dlg.ed_goal.setPlainText("short")
    assert dlg.payload()["description"] == "staging.example.com"
    # The dialog refuses a short goal; the pure helper mirrors the server rule.
    from core.artex_client import goal_problem
    assert goal_problem(dlg.payload()["goal"]) != ""
