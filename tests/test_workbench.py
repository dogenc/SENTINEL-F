import os
from types import SimpleNamespace

import pytest

from core.history import HistoryDB, SCHEMA, SCHEMA_VERSION
from core.workbench import artex_hits, matches, peers, snapshot


@pytest.fixture
def db(tmp_path):
    import sqlite3
    path = tmp_path / "history.sqlite"
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    con.close()
    db = HistoryDB(path)
    db.create_case("alpha")
    db.create_case("beta")
    with db._conn() as con:
        for i, (case, digest) in enumerate([(1, "a"), (1, "a"), (1, "b"),
                                             (2, "c"), (None, "d"), (1, "")], 1):
            con.execute("""INSERT INTO analyses
                (id,case_id,name,sha256,analyzed_at,score,level,result_json)
                VALUES (?,?,?,?,?,?,?,?)""",
                (i, case, f"sample_{i}", digest * 64, str(i), i,
                 "CRITICAL" if i == 3 else "LOW", "{}"))
            con.execute("INSERT INTO iocs VALUES (?,?,?)", (i, "url", "example.invalid/A"))
    return db


def test_scope_and_exact_links(db):
    totals, rows, links, _ = snapshot(db, 1)
    assert totals == dict(total=4, files=2, high=1, peak=6)
    assert links == [dict(type="url", value="example.invalid/A", files=2)]
    assert snapshot(db, 1, high=True)[0]["total"] == 1
    assert snapshot(db, 0)[0]["total"] == 1
    assert snapshot(db, 1, search="%")[0]["total"] == 0
    assert snapshot(db, 1, search="sample_2")[2] == []
    assert snapshot(db, pivot=("url", "example.invalid/a"))[0]["total"] == 0
    assert snapshot(db, pivot=("url", "example.invalid/A"))[0]["total"] == 6
    db.delete_analyses([3])
    assert snapshot(db, 1)[2] == []


def test_peer_and_selection_boundaries(db):
    rows = {r["id"]: r for r in snapshot(db)[1]}
    assert [r["id"] for r in peers(db, rows[3])] == [2]
    assert peers(db, rows[5]) == peers(db, rows[6]) == []
    result = db.get_result(3)
    result["hashes"] = {"sha256": "b" * 64}
    assert matches(rows[3], result)
    result["history"]["case_id"] = 2
    assert not matches(rows[3], result)
    assert not matches(rows[3], None)


def test_paging(db):
    with db._conn() as con:
        con.executemany("INSERT INTO analyses (analyzed_at,result_json) VALUES (?,?)",
                        [("2026", "{}")] * 104)
    assert len(snapshot(db)[1]) == 100
    assert len(snapshot(db, offset=100)[1]) == 10
    assert snapshot(db, offset=300)[3] == 100


def test_artifacts_match_only_full_hashes():
    sha = "a" * 64
    findings = [{"data": [{"digest": sha.upper()}]}, {"text": "SHA256: " + sha},
                {"text": sha + "b"}, {"text": sha[:16]}, {"text": "x" + sha}]
    assert artex_hits(sha, findings) == [0, 1]
    assert artex_hits("", findings) == []


def test_workbench_render(db):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    qt = pytest.importorskip("PyQt6.QtWidgets")
    from gui.workbench import Workbench
    app = qt.QApplication.instance() or qt.QApplication([])
    host = qt.QWidget()
    host.history = SimpleNamespace(db=db)
    panel = Workbench(host)
    panel.refresh()
    panel.timer.stop()
    panel.render(panel.generation, snapshot(db))
    assert panel.selected()["id"] == 6
    assert panel.indicators.rowCount() == 1
    panel.filter_ioc(0, 2)
    panel.timer.stop()
    panel.render(panel.generation - 1, snapshot(db))
    assert panel.selected() is None
    assert not panel.actions[0].isEnabled()
    host.close()
    app.processEvents()


def test_history_preview_uses_stored_text_only(monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PyQt6.QtWidgets")
    from gui import analysis_view
    from unittest.mock import Mock
    view = Mock()
    monkeypatch.setattr(analysis_view, "Path", Mock(side_effect=AssertionError("path touched")))
    analysis_view.AnalysisView._render_preview(view, {
        "history": {"id": 3}, "file": {"path": "changed.pdf"},
        "sandbox": {"isolated": True, "preview_text": "stored evidence"}})
    view.preview_text.setPlainText.assert_called_once_with("stored evidence")
