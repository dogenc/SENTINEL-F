"""Regression tests for scaled desktops and reinstalls at the same path."""
import json
import os
from types import SimpleNamespace

import pytest


def test_frozen_worker_refreshes_stale_grants_once(tmp_path, monkeypatch):
    from core import appcontainer as ac

    exe = tmp_path / "app.exe"
    runtime = tmp_path / "_internal"
    jobs = tmp_path / "jobs"
    marker = tmp_path / "appcontainer.json"
    paths = [tmp_path, exe, runtime]
    sid = "test-worker"
    marker.write_text(json.dumps({"sid": sid, "read": list(map(str, paths)),
                                  "write": str(jobs)}), encoding="utf-8")
    monkeypatch.setattr(ac, "sys", SimpleNamespace(frozen=True, executable=str(exe)))
    monkeypatch.setattr(ac, "adv", SimpleNamespace(FreeSid=lambda ptr: None), raising=False)
    monkeypatch.setattr(ac, "profile_sid", lambda: 1)
    monkeypatch.setattr(ac, "sid_string", lambda ptr: sid)
    monkeypatch.setattr(ac, "read_paths", lambda: paths)
    monkeypatch.setattr(ac, "_frozen_grants", None)
    calls = []

    def grant(path, worker, rights, inherit=True):
        calls.append((path, worker, rights, inherit))
        return True, ""

    monkeypatch.setattr(ac, "_icacls", grant)
    monkeypatch.setattr(ac, "_icacls_plain", lambda *args: grant(*args, inherit=False))
    for _ in range(2):
        assert ac.ensure_access(jobs, marker) == (sid, [])
    assert calls == [(str(tmp_path), sid, "(RX)", False),
                     (str(exe), sid, "(RX)", True),
                     (str(runtime), sid, "(RX)", True),
                     (jobs, sid, "(M)", True)]


def test_scaled_window_can_restore_and_shrink(tmp_path, monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PyQt6.QtWidgets")
    from PyQt6.QtCore import QRect, QSize, Qt
    import core.history as history
    from gui import dashboard
    from gui.main_window import MainWindow

    app = widgets.QApplication.instance() or widgets.QApplication([])
    monkeypatch.setattr(dashboard, "WEB_OK", False)
    monkeypatch.setattr(history, "_default", history.HistoryDB(tmp_path / "h.db"))
    monkeypatch.setattr(MainWindow, "_start_sandbox_check", lambda self: None)
    w = MainWindow()
    try:
        screen = QRect(-1280, 40, 1280, 672)
        w.fit_to_screen(screen)
        assert screen.contains(w.geometry())
        assert not w.windowFlags() & Qt.WindowType.FramelessWindowHint
        w.show()
        app.processEvents()
        normal = w.size()
        w.showMaximized()
        app.processEvents()
        w.showNormal()
        app.processEvents()
        assert w.size() == normal
        w.status_op.setText("loaded: " + "x" * 230)
        w.resize(800, 500)
        app.processEvents()
        assert w.size() == QSize(800, 500)
        assert w.content_scroll.verticalScrollBar().maximum() > 0
        w.stack.setCurrentWidget(w.log_view)
        app.processEvents()
        assert w.content_scroll.horizontalScrollBar().maximum() == 0
    finally:
        w.close()
