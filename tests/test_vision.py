"""Offline regression checks for the VISION UI."""
import os
import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
widgets = pytest.importorskip("PyQt6.QtWidgets")


@pytest.fixture(scope="module")
def app():
    return widgets.QApplication.instance() or widgets.QApplication([])


def test_paged_graph_and_source_navigation(app):
    from gui.vision import EvidenceGraph, Sources
    graph, panel = EvidenceGraph(), Sources()
    graph.inspect.connect(panel.reveal)
    rows = [dict(id=f"E{i}", kind="file" if i == 1 else "case", text=f"<b>{i}</b>")
            for i in range(1, 10)]
    panel.bind(rows)
    graph.bind(rows)
    graph.resize(820, 460)
    graph.show()
    app.processEvents()
    assert len(graph.orbit.nodes) == 7
    graph.next.click()
    assert not graph.next.isEnabled()
    assert [r["id"] for r, _ in graph.orbit.nodes] == ["E1","E8","E9"]
    graph.orbit.nodes[-1][1].click()
    assert graph.kind.text() == "Context only"
    panel.search.setText("absent")
    assert not panel.detail.toPlainText()
    graph.open.click()
    assert panel.rows.currentRow() == 8
    assert "<b>9</b>" in panel.detail.toPlainText()
    graph.prev.click()
    assert not graph.prev.isEnabled()
    graph.bind([])
    assert not graph.note.toPlainText() and not graph.open.isEnabled()
    graph.close()


def test_source_reset_and_late_tokens(app, monkeypatch):
    from gui.ai_panel import AIPanel
    monkeypatch.setattr(AIPanel, "_probe_worker", lambda self: None)
    monkeypatch.setattr(AIPanel, "_refresh_resources", lambda *args: None)
    panel = AIPanel()
    panel.load_result({"ok": True, "file": {"name": "a.jpg"}, "kind": "jpg"})
    panel.set_context(case_rows=[{"name":"b.jpg"}])
    assert panel.sources.items == panel.evidence()
    assert panel.sources.items[-1]["kind"] == "case"
    panel.txt.appendPlainText("old citations")
    panel.set_context(case_rows=[])
    assert not panel.txt.toPlainText()
    assert all(item["kind"] != "case" for item in panel.sources.items)
    panel._busy = True
    panel.reset()
    panel._append_token("previous report")
    panel._on_done()
    assert not panel.sources.items and not panel.txt.toPlainText()
    assert not panel._busy
    panel.close()


def test_geo_switch(app, monkeypatch):
    from gui import dashboard
    monkeypatch.setattr(dashboard, "WEB_OK", False)
    view = dashboard.DashboardView()
    assert view.views.currentWidget() is view.graph
    view.pin_file_location(7.46, 51.51, "Dortmund")
    assert view.views.currentIndex() == 1
    view.reset()
    assert view.views.currentWidget() is view.graph
    view.close()


def test_offline_globe_paints_real_texture_and_tracks_route(app):
    from gui.dashboard import DashboardView
    view = DashboardView()
    view.views.setCurrentIndex(1)
    view.show()
    app.processEvents()
    earth = view.geo
    assert view.web is None and earth.isVisible()
    assert earth._timer.isActive()
    image = earth.grab().toImage()
    # Actual map pixels, not a solid rectangle or just an outline.
    x, y = image.width() // 2, image.height() // 2
    r = min(x, y) // 2
    assert len({image.pixel(x+i, y+j) for i in range(-r, r, 3)
                for j in range(-r, r, 3)}) > 100
    view.show_route({"points": [
        {"id": 1, "lon": 13.4, "lat": 52.52, "name": "Berlin"},
        {"id": 2, "lon": 11.6, "lat": 48.14, "name": "Munich"}],
        "legs": [{"to_id": 2, "flag": "flight"}]})
    assert not earth._timer.isActive()
    assert earth._project(earth.points[0]).manhattanLength() < 1e-6
    assert earth.points[1]["flag"] == "flight"
    assert earth._project({"lon": -166.6, "lat": -52.52}) is None
    view.reset()
    assert not earth.points and not earth._timer.isActive()
    view.close()


def test_web_failure_keeps_pin_on_local_map(app, monkeypatch):
    from types import SimpleNamespace
    from PyQt6.QtCore import pyqtSignal
    from gui import dashboard

    class BrokenView(widgets.QWidget):
        loadFinished = pyqtSignal(bool)
        renderProcessTerminated = pyqtSignal(int, int)

        def settings(self):
            return self

        def setAttribute(self, *args):
            pass

    monkeypatch.setattr(dashboard, "WEB_OK", True)
    monkeypatch.setattr(dashboard, "QWebEngineView", BrokenView, raising=False)
    monkeypatch.setattr(dashboard.DashboardView, "_load_globe", lambda self: None)
    settings = SimpleNamespace(WebAttribute=SimpleNamespace(LocalContentCanAccessRemoteUrls=1))
    monkeypatch.setattr(dashboard, "QWebEngineSettings", settings, raising=False)
    view = dashboard.DashboardView()
    view.pin_file_location(7.46, 51.51, "Dortmund")
    for failure in ("load", "crash", "timeout"):
        view.web_button.click()
        assert view.maps.currentWidget() is view.geo
        if failure == "load":
            view.web.loadFinished.emit(False)
        elif failure == "crash":
            view.web.renderProcessTerminated.emit(2, -1073741515)
        else:
            view._timeout.timeout.emit()
        assert view.web is None and view.maps.currentWidget() is view.geo
        assert view.geo.points[0]["label"] == "Dortmund"
    view.close()
