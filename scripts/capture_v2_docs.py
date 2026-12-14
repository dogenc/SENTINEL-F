from capture_screenshots import ROOT, DEMO, USER_DIR, Capture, drive, delay, wait_for
import sys
import shutil
from PyQt6.QtCore import QTimer
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication
from gui.main_window import MainWindow
from gui.styles import qss_main
from config.settings import FONT_MONO

app = QApplication(["capture"])
app.setStyleSheet(qss_main())
app.setFont(QFont(FONT_MONO, 10))
w = MainWindow()
w.resize(1680, 1000)
w.show()
cap = Capture(app, w, ROOT / "docs" / "screenshots", False)
folder = USER_DIR / "Example"
folder.mkdir()
db = w.history.db
cid = db.create_case("DF-2026-042   /   Attachment review")
w.history.reload_cases()

def flow():
    for name in ("dispatch.txt", "invoice.txt", "receipt.txt", "delivery.txt"):
        file = folder / name
        file.write_text("Training record: " + name + "\nhttps://portal.example.org/files/042\n", encoding="utf-8")
        cap.load(file)
        yield wait_for(lambda: cap.analysis_done(file), 30000)
        if not cap.analysis_done(file):
            print("Unable to load fixture", flush=True)
            break
    file = folder / "SENTINEL-F.png"
    shutil.copyfile(ROOT / "resources" / "sentinel.png", file)
    cap.load(file)
    yield wait_for(lambda: cap.analysis_done(file), 45000)
    assert cap.analysis_done(file)
    cap.goto(0)
    w.setFixedSize(1680, 1000)
    w.dashboard.views.setCurrentIndex(1)
    yield delay(9500)
    assert w.dashboard.web.isVisible()
    cap.shot("v2-dashboard.png")
    ids = [row["id"] for row in db.list_analyses()]
    assert len(ids) >= 1
    db.assign(ids,cid)
    w.history.reload_cases()
    cap.goto(12)
    yield delay(500)
    w.cases.scope.setCurrentIndex(w.cases.scope.findData(cid))
    yield wait_for(lambda: len(w.cases.rows)==len(ids), 10000)
    assert len(w.cases.rows)==len(ids)
    yield delay(800)
    cap.shot("v2-workbench.png")

QTimer.singleShot(5000, lambda: drive(app,flow()))
QTimer.singleShot(180000,app.quit)
app.exec()
assert len(cap.done)==2
