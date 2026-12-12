"""
CAPA dialog: optional, explicit, and outside the sandbox.

capa is a separate static-analysis program (Apache-2.0). It parses the file
in its own process, not in the SENTINEL-F worker. Nothing starts without the
RUN CAPA button, and nothing is downloaded here.
"""
from PyQt6.QtCore import QObject, QThread, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QColor, QDesktopServices, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from config.settings import FONT_MONO, T

CAPA_PAGE = "https://github.com/mandiant/capa/releases/latest"


class _Worker(QObject):
    done = pyqtSignal(dict)

    def __init__(self, fn):
        super().__init__()
        self._fn = fn

    def run(self):
        try:
            result = self._fn()
        except Exception as exc:                 # the dialog must always get an answer
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        self.done.emit(result)


class CapaDialog(QDialog):
    """Show capa status and capabilities for one file. Never blocks the UI."""

    def __init__(self, parent, path):
        super().__init__(parent)
        self.path = str(path or "")
        self._tool = {"found": False}
        self._thread = None
        self._worker = None
        self._running = False

        self.setWindowTitle("capa · capability mapping")
        self.resize(1100, 680)
        self.setStyleSheet(
            f"QDialog{{background:{T['bg_alt']};}} QLabel{{color:{T['text']};}}"
            f"QTableWidget{{background:{T['bg']}; color:{T['text']}; "
            f"gridline-color:{T['border']}; border:1px solid {T['border']};}}"
            f"QHeaderView::section{{background:{T['card']}; color:{T['text_dim']}; "
            f"border:1px solid {T['border']}; padding:4px;}}"
        )
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        title = QLabel("▸  CAPA  ·  CAPABILITY MAPPING")
        title.setObjectName("SectionHeader")
        lay.addWidget(title)

        self.lbl_info = QLabel(
            "capa is an optional separate program (Apache-2.0, Mandiant). It runs "
            "<b>outside the SENTINEL-F sandbox</b> in its own process and only reads the "
            "file. It never executes the sample. Files up to 2 GiB. Output is capped."
        )
        self.lbl_info.setWordWrap(True)
        self.lbl_info.setTextFormat(Qt.TextFormat.RichText)
        self.lbl_info.setStyleSheet(
            f"padding:8px; background:{T['card']}; border:1px solid {T['border']};"
        )
        lay.addWidget(self.lbl_info)

        self.lbl_status = QLabel("Looking for capa…")
        self.lbl_status.setWordWrap(True)
        self.lbl_status.setTextFormat(Qt.TextFormat.RichText)
        self.lbl_status.setStyleSheet(f"color:{T['text_dim']}; padding:2px;")
        lay.addWidget(self.lbl_status)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["NAMESPACE", "CAPABILITY", "ATT&CK"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 260)
        self.table.setColumnWidth(1, 520)
        self.table.setFont(QFont(FONT_MONO, 9))
        lay.addWidget(self.table, stretch=1)

        row = QHBoxLayout()
        self.btn_run = QPushButton("RUN CAPA")
        self.btn_run.setObjectName("PrimaryBtn")
        self.btn_run.setEnabled(False)
        self.btn_run.setToolTip("Run capa on this file in a separate process")
        self.btn_run.clicked.connect(self._run)
        row.addWidget(self.btn_run)

        self.btn_page = QPushButton("OPEN DOWNLOAD PAGE")
        self.btn_page.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl(CAPA_PAGE))
        )
        row.addWidget(self.btn_page)
        row.addStretch(1)

        self.btn_close = QPushButton("CLOSE")
        self.btn_close.clicked.connect(self.accept)
        row.addWidget(self.btn_close)
        lay.addLayout(row)

        self._start_status()

    # ── threads ──────────────────────────────────────────────────────────
    def _start_thread(self, fn, on_done):
        thread = QThread(self)
        worker = _Worker(fn)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.done.connect(on_done)
        worker.done.connect(thread.quit)
        worker.done.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(self._thread_finished)
        self._thread, self._worker = thread, worker
        thread.start()

    def _thread_finished(self):
        self._thread = None
        self._worker = None
        self._running = False
        self.btn_close.setEnabled(True)
        self.btn_run.setEnabled(bool(self._tool.get("found")))

    def _start_status(self):
        def probe():
            from core.capa import locate_capa
            return {"tool": locate_capa()}

        self.btn_close.setEnabled(False)
        self._start_thread(probe, self._status_done)

    def _status_done(self, result):
        self._tool = (result or {}).get("tool") or {"found": False}
        if self._tool.get("found"):
            ver = self._tool.get("version") or "version unknown"
            self.lbl_status.setText(
                f"<span style='color:{T['ok']}'>capa found</span> · {ver}<br>"
                f"<span style='color:{T['text_mute']}'>{self._tool.get('path')}</span>"
            )
        else:
            self.lbl_status.setText(
                f"<span style='color:{T['warn']}'>capa not found.</span> "
                "Install it from the download page, then set <b>DGKN_CAPA</b> to "
                "capa.exe or place it under <b>tools\\capa\\capa.exe</b> in the "
                "user data folder."
            )
        # RUN stays disabled until the status thread has finished. Usually
        # _thread_finished runs after this slot; the guard covers the other order.
        if self._thread is None:
            self.btn_run.setEnabled(bool(self._tool.get("found")))

    # ── run ──────────────────────────────────────────────────────────────
    def _run(self):
        if self._running or not self._tool.get("found"):
            return
        self._running = True
        self.btn_run.setEnabled(False)
        self.btn_close.setEnabled(False)
        self.table.setRowCount(0)
        self.lbl_status.setText(f"<span style='color:{T['cyan']}'>capa is running…</span> "
                                "The file is not executed.")

        path = self.path

        def work():
            from core.capa import analyze
            return analyze(path, timeout=180)

        self._start_thread(work, self._analysis_done)

    def _analysis_done(self, result):
        result = result or {}
        caps = result.get("capabilities") or []
        self.table.setRowCount(len(caps))
        for i, cap in enumerate(caps):
            values = (
                str(cap.get("namespace") or "unknown"),
                str(cap.get("name") or ""),
                " · ".join(cap.get("attck") or []),
            )
            for c, value in enumerate(values):
                item = QTableWidgetItem(value)
                if c == 0:
                    item.setForeground(QColor(T["cyan"]))
                elif c == 2:
                    item.setForeground(QColor(T["accent"]))
                self.table.setItem(i, c, item)

        if result.get("ok"):
            meta = result.get("meta") or {}
            ns = result.get("by_namespace") or {}
            self.lbl_status.setText(
                f"<span style='color:{T['ok']}'>capa finished</span> · "
                f"{len(caps)} capabilities · {len(ns)} namespaces · "
                f"{len(result.get('attck') or [])} ATT&CK techniques · "
                f"{meta.get('seconds', '?')} s"
            )
        else:
            self.lbl_status.setText(
                f"<span style='color:{T['err']}'>capa did not finish:</span> "
                f"{result.get('error') or 'unknown error'}"
            )
        if not caps and result.get("ok"):
            self.lbl_status.setText(
                self.lbl_status.text()
                + f"<br><span style='color:{T['text_dim']}'>No capabilities matched.</span>"
            )

    # ── close guard ──────────────────────────────────────────────────────
    def closeEvent(self, event):
        if self._thread is not None and self._thread.isRunning():
            event.ignore()
            self.lbl_status.setText(
                f"<span style='color:{T['warn']}'>capa is still running. Wait for the result.</span>"
            )
            return
        super().closeEvent(event)
