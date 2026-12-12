"""Case triage for SENTINEL-F. Navigation never starts a model or launches a sample."""
from concurrent.futures import ThreadPoolExecutor
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox,
    QLineEdit, QCheckBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QAbstractItemView, QSplitter, QPlainTextEdit, QMessageBox, QDialog, QListWidget,
)
from core.workbench import PAGE, snapshot, matches, peers, artex_hits

POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="case-read")


def table(headers, stretch):
    view = QTableWidget(0, len(headers))
    view.setHorizontalHeaderLabels(headers)
    view.verticalHeader().hide()
    view.verticalHeader().setDefaultSectionSize(32)
    view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    view.setAlternatingRowColors(True)
    view.setWordWrap(False)
    view.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
    view.horizontalHeader().setMinimumSectionSize(65)
    return view


def fill(view, rows, fields):
    view.clearSelection()
    view.setRowCount(0)
    view.setRowCount(len(rows))
    for i, row in enumerate(rows):
        for j, field in enumerate(fields):
            value = row[field]
            item = QTableWidgetItem(str(value if value is not None else "—"))
            if field == "level" and value in ("HIGH RISK", "CRITICAL"):
                item.setForeground(QColor("#ff8491"))
            view.setItem(i, j, item)


class Workbench(QWidget):
    ready = pyqtSignal(int, object)

    def __init__(self, host):
        super().__init__(host)
        self.host = host
        self.rows, self.links = [], []
        self.offset = self.generation = 0
        self.pending = self.pivot = None
        self.setObjectName("Cases")
        self.setStyleSheet("""
            QWidget#Cases {background:#0b1018}
            QLabel#Heading {font:600 17pt 'Segoe UI'; color:#eff6ff}
            QLabel#Stat {background:#121d29; color:#b6edff; padding:10px;
                border:1px solid #253b4c; border-radius:8px; font-size:10pt}
            QPushButton#Primary {background:#79edbd;color:#09171b;font-weight:bold}
            QPushButton#Primary:disabled {background:#21343a;color:#a0b7bc}
            QTableWidget {background:#0e151f; alternate-background-color:#111b26;
                selection-background-color:#1d4655; selection-color:white; gridline-color:#203041}
            QPushButton:focus, QLineEdit:focus {border:1px solid #79edbd}
        """)
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 12, 18, 12)
        root.setSpacing(9)

        def line():
            box = QHBoxLayout()
            root.addLayout(box)
            return box

        def button(box, title, action):
            b = QPushButton(title)
            b.clicked.connect(lambda: action())
            box.addWidget(b)
            return b

        top = line()
        title = QLabel("Case workbench")
        title.setObjectName("Heading")
        top.addWidget(title)
        top.addStretch()
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        top.addWidget(self.status)
        button(top, "Refresh", self.refresh)
        button(top, "Manage cases", lambda: host._goto(6))
        filters = line()
        self.scope = QComboBox()
        self.scope.setMaximumWidth(250)
        self.scope.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.scope.setMinimumContentsLength(12)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filename, SHA-256, headline or IOC")
        self.search.setClearButtonEnabled(True)
        self.high = QCheckBox("High / critical")
        filters.addWidget(self.scope)
        filters.addWidget(self.search, 1)
        filters.addWidget(self.high)
        self.clear = button(filters, "Clear IOC", self.clear_pivot)
        self.clear.hide()
        metrics = line()
        self.stats = []
        for name in ("ANALYSES", "UNIQUE SHA-256", "HIGH / CRITICAL", "PEAK SCORE"):
            label = QLabel(name + "   —")
            label.setObjectName("Stat")
            metrics.addWidget(label, 1)
            self.stats.append((name, label))
        split = QSplitter(Qt.Orientation.Vertical)
        root.addWidget(split, 1)
        self.files = table(["ID", "File", "Format", "Risk", "Score", "Analysed"], 1)
        for column, width in enumerate((68, 210, 94, 122, 70, 180)):
            self.files.setColumnWidth(column, width)
        split.addWidget(self.files)
        lower = QSplitter()
        split.addWidget(lower)
        left = QWidget()
        lay = QVBoxLayout(left)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(QLabel("Shared IOCs  ·  top 50  ·  double-click to filter"))
        self.indicators = table(["Files", "Type", "Exact value"], 2)
        self.indicators.setColumnWidth(0, 68)
        lay.addWidget(self.indicators)
        lower.addWidget(left)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        lower.addWidget(self.detail)
        lower.setSizes([430, 460])
        split.setSizes([320, 190])
        pager = line()
        self.range = QLabel()
        pager.addWidget(self.range)
        pager.addStretch()
        button(pager, "Case journal", self.case_journal)
        self.back = button(pager, "Previous", lambda: self.request(self.offset - PAGE))
        self.next = button(pager, "Next", lambda: self.request(self.offset + PAGE))
        actions = line()
        self.actions = []
        for title, target in (("Open analysis", 1), ("Timeline", 5), ("ATT&CK", 4),
                              ("AI brief", 2), ("ARTEX match", 10), ("Ghidra", 11)):
            self.actions.append(button(actions, title.replace("&", "&&"), lambda t=target: self.open(t)))
        self.actions[0].setObjectName("Primary")
        self.actions[-1].setToolTip("History export includes only the report. No sample is opened.")
        self.actions[-2].setToolTip("Find this SHA-256 in currently displayed ARTEX findings locally")
        self.actions[3].setToolTip("Prepare Detective context. You decide when to run the model.")
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.submit)
        self.ready.connect(self.render)
        self.scope.currentIndexChanged.connect(self.clear_pivot)
        self.search.textChanged.connect(lambda: self.request(0, 300))
        self.high.toggled.connect(lambda: self.request(0))
        self.files.itemSelectionChanged.connect(self.selection)
        self.files.cellDoubleClicked.connect(lambda *_: self.open(1))
        self.indicators.cellDoubleClicked.connect(self.filter_ioc)
        self.selection()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def refresh(self):
        old = self.scope.currentData()
        try:
            self.db = self.host.history.db
            cases = self.db.list_cases()
        except Exception as exc:
            self.request(0)
            self.timer.stop()
            self.render(self.generation, exc)
            return
        self.scope.blockSignals(True)
        self.scope.clear()
        self.scope.addItem("All cases + unassigned", None)
        self.scope.addItem("Unassigned", 0)
        for case in cases:
            self.scope.addItem(case["name"], case["id"])
        idx = self.scope.findData(old) if old is not None else 0
        self.scope.setCurrentIndex(max(0, idx))
        self.scope.blockSignals(False)
        if idx < 0:
            self.clear_pivot()
        else:
            self.request(self.offset)

    def clear_pivot(self):
        self.pivot = None
        self.clear.hide()
        self.request(0)

    def filter_ioc(self, index, _column):
        link = self.links[index]
        self.pivot = (link["type"], link["value"])
        self.clear.show()
        self.request(0)

    def request(self, offset, wait=0):
        self.generation += 1
        self.offset = offset
        if self.pending:
            self.pending.cancel()
        self.rows, self.links = [], []
        self.files.setRowCount(0)
        self.indicators.setRowCount(0)
        self.selection()
        for name, label in self.stats:
            label.setText(name + "   —")
        self.range.clear()
        self.back.setEnabled(False)
        self.next.setEnabled(False)
        self.status.setText("Reading history…")
        self.timer.start(wait)

    def submit(self):
        generation = self.generation
        self.pending = POOL.submit(snapshot, self.db, self.scope.currentData(),
                                   self.search.text(), self.high.isChecked(), self.offset, self.pivot)

        def complete(future):
            if future.cancelled():
                return
            try:
                self.ready.emit(generation, future.exception() or future.result())
            except RuntimeError:
                pass  # Qt closed before the read finished
        self.pending.add_done_callback(complete)

    def render(self, generation, data):
        if generation != self.generation:
            return
        if isinstance(data, Exception):
            self.status.setText("History unavailable")
            self.detail.setPlainText(str(data))
            return
        totals, self.rows, self.links, self.offset = data
        for (name, label), key in zip(self.stats, ("total", "files", "high", "peak")):
            value = totals[key]
            label.setText(f"{name}   {value if value is not None else '—'}")
        fill(self.files, self.rows, ("id", "name", "kind", "level", "score", "analyzed_at"))
        fill(self.indicators, self.links, ("files", "type", "value"))
        end = self.offset + len(self.rows)
        self.range.setText(f"{self.offset + bool(end)}–{end} of {totals['total']}   ·   Highest score first")
        self.status.setText("Exact IOC filter" if self.pivot else "Local history")
        self.back.setEnabled(self.offset > 0)
        self.next.setEnabled(end < totals["total"])
        if self.rows:
            self.files.selectRow(0)
        else:
            self.detail.setPlainText("No matches. Adjust the filters or analyse a file with Ctrl+O.")

    def selected(self):
        indices = self.files.selectionModel().selectedRows()
        return self.rows[indices[0].row()] if indices and indices[0].row() < len(self.rows) else None

    def selection(self):
        row = self.selected()
        for action in self.actions:
            action.setEnabled(bool(row))
        self.detail.clear()
        if row:
            self.detail.setPlainText(
                f"#{row['id']}  ·  {row['name']}\n{row['headline']}\n\nSHA-256\n{row['sha256'] or 'Unavailable'}"
                + (f"\n\nIOC filter · {self.pivot[0]}\n{self.pivot[1]}" if self.pivot else ""))

    def case_journal(self):
        from core import case_log
        from PyQt6.QtWidgets import QFileDialog
        row = self.selected()
        if not row or not row["case_id"]:
            QMessageBox.information(self, "Journal", "Select an analysis assigned to a case in History.")
            return
        cid = row["case_id"]
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Case #{cid}   /   Journal")
        dlg.resize(760, 550)
        lay = QVBoxLayout(dlg)
        history = QPlainTextEdit()
        history.setReadOnly(True)
        lay.addWidget(history, 2)
        actor = QLineEdit()
        actor.setPlaceholderText("Examiner name (self-declared)")
        actor.setMaxLength(100)
        lay.addWidget(actor)
        note = QPlainTextEdit()
        note.setPlaceholderText(f"Record an observation for analysis #{row['id']} (up to 4000 characters)")
        lay.addWidget(note, 1)
        controls = QHBoxLayout()
        lay.addLayout(controls)
        add = QPushButton("Append note")
        save = QPushButton("Export full case · signed ZIP")
        controls.addWidget(add)
        controls.addWidget(save)

        def refresh():
            data = case_log.manifest(self.db, cid)
            history.setPlainText(f"{data['case']['name']}  ·  {len(data['analyses'])} analyses"
                                 f"\nJournal head   {data['journal_head']}\n\n" +
                                 "\n\n".join(f"{e['utc']}   /   #{e['analysis']}   /   {e['examiner']}\n{e['note']}"
                                             for e in data["journal"]))

        def perform(export=False):
            try:
                if not actor.text().strip():
                    raise ValueError("Enter the examiner name.")
                if export:
                    if note.toPlainText().strip():
                        raise ValueError("Append or clear your draft note before export.")
                    dest, _ = QFileDialog.getSaveFileName(dlg, "Choose a new file", f"case-{cid}.zip", "ZIP (*.zip)")
                    if dest:
                        fp = case_log.export_case(self.db, cid, dest, actor.text().strip())
                        QMessageBox.information(dlg, "Hybrid signature checked", f"Ed25519 fingerprint\n{fp}")
                else:
                    case_log.append(self.db, row, actor.text(), note.toPlainText())
                    note.clear()
                    refresh()
            except Exception as exc:
                QMessageBox.warning(dlg, "Journal", str(exc))

        add.clicked.connect(lambda: perform())
        save.clicked.connect(lambda: perform(True))
        try:
            refresh()
            dlg.exec()
        except Exception as exc:
            QMessageBox.warning(self, "Journal", str(exc))
        finally:
            dlg.deleteLater()

    def open(self, target):
        row = self.selected()
        if not row:
            return
        host = self.host
        if host._analyzing or host.ai_panel._busy:
            QMessageBox.information(self, "Analysis", "Wait for the current analysis to finish.")
            return
        try:
            result = self.db.get_result(row["id"])
            if not matches(row, result):
                self.refresh()
                QMessageBox.warning(self, "History changed", "Select the analysis again.")
                return
            if target == 10:
                view = host.artex.tbl_findings
                hits = artex_hits(row["sha256"], [
                    view.item(i, 0).data(Qt.ItemDataRole.UserRole) for i in range(view.rowCount())])
                if hits:
                    view.selectRow(hits[0])
                    host._goto(10)
                else:
                    self.detail.appendPlainText("\nNo exact SHA-256 match in loaded ARTEX findings.")
                return
            siblings = peers(self.db, row) if target == 2 else []
            if not host._open_from_history(row["id"], result):
                return
            host.ai_panel.set_context(similar=[], previous={})
            if target in (4, 5):
                host.analysis.tabs.setCurrentWidget(host.analysis.attack if target == 4 else host.analysis.timeline)
            elif target == 2:
                panel = host.ai_panel
                panel.set_context(case_rows=siblings)
                panel.txt.appendPlainText(
                    f"\nCASE BRIEF  ·  #{row['id']}  ·  {len(siblings)} related case files\n"
                    "Use Detective to analyse the numbered evidence. Shared case membership alone "
                    "does not establish a connection.")
                panel._write_evidence(panel.evidence())
                host._goto(2)
            elif target == 11:
                host._goto(11)
        except Exception as exc:
            QMessageBox.warning(self, "Case workbench", str(exc))


def find_view(host):
    """Keyboard navigation across modules and analysis tabs, without running actions."""
    dialog = QDialog(host)
    dialog.setWindowTitle("SENTINEL-F   /   Find view")
    dialog.resize(510, 440)
    layout = QVBoxLayout(dialog)
    field = QLineEdit()
    field.setPlaceholderText("Search modules and analysis tabs…")
    results = QListWidget()
    layout.addWidget(field)
    layout.addWidget(results)
    tabs = host.analysis.tabs
    entries = [(b.text().split("]")[-1].strip(), host.btn_group.id(b), None)
               for b in host.btn_group.buttons()]
    entries.extend(("ANALYSIS   /   " + tabs.tabText(i).replace("&&", "&"), 1, i)
                   for i in range(tabs.count()))
    visible = []

    def search(text):
        visible[:] = [e for e in entries if all(w in e[0].casefold() for w in text.casefold().split())]
        results.clear()
        results.addItems([v[0] for v in visible])
        if visible:
            results.setCurrentRow(0)

    def choose():
        if results.currentRow() >= 0:
            dialog.accept()

    from PyQt6.QtGui import QKeySequence, QShortcut
    for key, step in (("Down", 1), ("Up", -1)):
        QShortcut(QKeySequence(key), dialog, activated=lambda s=step: results.setCurrentRow(
            max(0, min(len(visible)-1, results.currentRow()+s))))
    field.textChanged.connect(search)
    field.returnPressed.connect(choose)
    results.itemActivated.connect(choose)
    search("")
    field.setFocus()
    if dialog.exec() == QDialog.DialogCode.Accepted:
        _, page, tab = visible[results.currentRow()]
        host._goto(page)
        if tab is not None:
            tabs.setCurrentIndex(tab)
    dialog.deleteLater()
