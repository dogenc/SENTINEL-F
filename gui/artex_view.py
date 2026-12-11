"""
╔══════════════════════════════════════════════════════════════╗
║   ARTEX VIEW — optional link to a self-hosted ARTEX server   ║
╚══════════════════════════════════════════════════════════════╝

ARTEX is a separate service (Go + PostgreSQL + LLM) for autonomous
penetration testing. This panel does not run it. It logs in over HTTP and
shows tasks and findings, so a test started in ARTEX can be watched from
SENTINEL-F. The password is never stored; only the URL is saved.
"""
import datetime
import threading

from PyQt6.QtCore import Qt, QObject, pyqtSignal, QTimer, QSettings, QUrl
from PyQt6.QtGui import QColor, QDesktopServices
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QFrame,
    QTableWidget, QTableWidgetItem, QHeaderView, QAbstractItemView, QSplitter,
    QPlainTextEdit, QDialog, QDialogButtonBox, QFormLayout, QMessageBox
)

from config.settings import T, FONT_MONO, DATA_DIR, ARTEX_URL, ARTEX_TIMEOUT
from core.artex_client import ArtexClient, ArtexError, goal_problem, normalize_base_url
from core.utils import LOG

TASK_COLUMNS = ["STATUS", "TASK", "DESCRIPTION / TARGET", "SEVERITY", "RUNNING", "LAST ACTIVITY"]
FINDING_COLUMNS = ["SEV", "FINDING", "ASSET", "STATUS", "FOUND"]

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_COLOR = {
    "critical": T["crit"],
    "high": T["score_3"],
    "medium": T["score_2"],
    "low": T["cyan"],
}
STATUS_COLOR = {
    "running": T["accent"],
    "created": T["cyan"],
    "queued": T["cyan"],
    "paused": T["warn"],
    "done": T["text_dim"],
    "failed": T["err"],
    "timeout": T["err"],
}
REFRESH_MS = 5000

HELP_TEXT = """ARTEX SETUP — IN SIMPLE WORDS

What is ARTEX?
ARTEX is a separate program. It tests a system you are allowed to test.
It plans the test in steps, runs tools in a sandbox and records every
finding with evidence. SENTINEL-F does not run ARTEX. It only sends
commands to the ARTEX server and shows its tasks and findings.

Before you connect
1. Install Docker Desktop and start it.
2. In the SENTINEL-F folder, run:
   python scripts/artex_stack.py up
3. Wait until the output says: ARTEX answers.
4. Open http://127.0.0.1:8787 in your browser.
5. Paste the setup token from the ARTEX log. Choose a password with at
   least 12 characters.

Connect in this panel
URL:      http://127.0.0.1:8787
Password: the password you just chose
Press CONNECT.

Create a task
Press + NEW TASK.
- DESCRIPTION: name the target and what ARTEX may test.
- GOAL: name the target and what counts as success.
  The goal needs at least 80 characters. The server counts UTF-8
  bytes, so some characters count more than once. Use [targetless]
  only for an analysis task without a target.

Read the results
- TASKS: select a task to see its findings.
- FINDINGS: select a finding to see its evidence.
- PAUSE / RESUME: stop or continue a task.

What about a local AI model?
ARTEX needs an AI model to plan its work. The model helps ARTEX decide
what to try next. You can connect without a model; starting a task needs one.
ARTEX cannot use a model file directly.

A .gguf file is a model file, not a running model.
Load it with a program that serves models, for example:
- Ollama
- LM Studio
- llama.cpp

Then give ARTEX the web address of that program. Set it in the ARTEX
web UI or in third_party/artex/.env.

SENTINEL-F does not search your computer for Ollama, LM Studio or .gguf
files. The model is configured on the ARTEX server.

Safety
- Only test systems you own or have written permission to test.
- The password stays in memory. Only the URL is saved.
- Use HTTPS when ARTEX runs on another computer.

More detail: docs/ARTEX.md
"""


class _SetupHelpDialog(QDialog):
    """Plain-language setup help, including local models and GGUF files."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("ARTEX setup guide")
        self.setMinimumSize(740, 600)
        self.setStyleSheet(f"QDialog{{background:{T['bg_alt']};}} QLabel{{color:{T['text']};}}")

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        title = QLabel("▸  ARTEX SETUP  ·  SIMPLE GUIDE")
        title.setObjectName("SectionHeader")
        lay.addWidget(title)

        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        text.setPlainText(HELP_TEXT)
        text.setStyleSheet(
            f"QPlainTextEdit{{background:{T['bg']}; color:{T['text']};"
            f"border:1px solid {T['border']}; padding:10px;}}"
        )
        lay.addWidget(text, stretch=1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)


class _Bridge(QObject):
    connected   = pyqtSignal(int, object, str)   # session, client, base URL
    connectFail = pyqtSignal(int, str)
    tasks       = pyqtSignal(int, object)
    findings    = pyqtSignal(int, object)
    created     = pyqtSignal(int, str)
    actionDone  = pyqtSignal(int, str)
    failed      = pyqtSignal(int, object)         # session, ArtexError


class _NewTaskDialog(QDialog):
    """Name, target description and goal for a new ARTEX task."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("New ARTEX task")
        self.setMinimumWidth(660)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        title = QLabel("▸  NEW ARTEX TASK")
        title.setObjectName("SectionHeader")
        lay.addWidget(title)

        form = QFormLayout()
        form.setSpacing(8)
        self.ed_name = QLineEdit()
        self.ed_name.setPlaceholderText("Optional short name")
        form.addRow("NAME", self.ed_name)

        self.ed_desc = QLineEdit()
        self.ed_desc.setPlaceholderText("Target and rules of engagement, e.g. staging.example.com only")
        form.addRow("DESCRIPTION", self.ed_desc)

        self.ed_goal = QPlainTextEdit()
        self.ed_goal.setPlaceholderText(
            "What must be proven? Name the target and the success criterion, "
            "e.g. Find all reachable admin interfaces on staging.example.com "
            "and prove whether default credentials work."
        )
        self.ed_goal.setFixedHeight(120)
        form.addRow("GOAL", self.ed_goal)
        lay.addLayout(form)

        hint = QLabel("ARTEX refuses a goal shorter than 80 characters. The server counts "
                      "UTF-8 bytes, so some characters count more than once. The goal must "
                      "name a target. Use [targetless] only for an analysis task without a target.")
        hint.setWordWrap(True)
        hint.setStyleSheet(f"color:{T['text_mute']}; font-size:8pt;")
        lay.addWidget(hint)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)

    def payload(self):
        return {
            "name": self.ed_name.text().strip(),
            "description": self.ed_desc.text().strip(),
            "goal": self.ed_goal.toPlainText().strip(),
        }

    def accept(self):
        data = self.payload()
        if not data["description"]:
            QMessageBox.warning(self, "Description missing",
                                "Name the target or the test scope.")
            return
        problem = goal_problem(data["goal"])
        if problem:
            QMessageBox.warning(self, "Goal not usable", problem)
            return
        super().accept()


class ArtexView(QWidget):
    def __init__(self, parent=None, settings=None, client_factory=ArtexClient):
        super().__init__(parent)
        self._factory = client_factory
        self._settings = settings
        self._client = None
        self._connected = False
        self._busy = False
        self._session_id = 0
        self._tasks = []
        self._task_id = None
        self._select_after = None

        self.bridge = _Bridge()
        self.bridge.connected.connect(self._on_connected)
        self.bridge.connectFail.connect(self._on_connect_failed)
        self.bridge.tasks.connect(self._on_tasks)
        self.bridge.findings.connect(self._on_findings)
        self.bridge.created.connect(self._on_created)
        self.bridge.actionDone.connect(self._on_action_done)
        self.bridge.failed.connect(self._on_failed)

        self._build()
        self._load_settings()

        self._timer = QTimer(self)
        self._timer.setInterval(REFRESH_MS)
        self._timer.timeout.connect(self._tick)
        self._timer.start()

    # ── settings ─────────────────────────────────────────────────────────
    @property
    def settings(self):
        if self._settings is None:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            self._settings = QSettings(str(DATA_DIR / "artex.ini"),
                                       QSettings.Format.IniFormat)
        return self._settings

    def _load_settings(self):
        self.ed_url.setText(self.settings.value("url", ARTEX_URL, type=str) or ARTEX_URL)

    def _save_settings(self):
        self.settings.setValue("url", self.ed_url.text().strip())
        self.settings.sync()

    # ── UI ───────────────────────────────────────────────────────────────
    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)

        top = QHBoxLayout()
        title = QLabel("▸  ARTEX  ·  AUTONOMOUS PENTEST  ·  EXTERNAL SERVICE")
        title.setObjectName("SectionHeader")
        top.addWidget(title)
        top.addStretch(1)
        self.lbl_state = QLabel("●  OFFLINE")
        self.lbl_state.setStyleSheet(
            f"color:{T['text_mute']}; font-size:9pt; letter-spacing:1.5px;"
            f"font-family:'{FONT_MONO}',monospace;"
        )
        top.addWidget(self.lbl_state)
        root.addLayout(top)

        # Connection card
        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(6)

        row = QHBoxLayout()
        row.setSpacing(8)
        lbl_url = QLabel("URL")
        lbl_url.setObjectName("CardTitle")
        row.addWidget(lbl_url)
        self.ed_url = QLineEdit()
        self.ed_url.setPlaceholderText("http://127.0.0.1:8787")
        self.ed_url.setMinimumWidth(230)
        self.ed_url.returnPressed.connect(self._toggle_connect)
        row.addWidget(self.ed_url, stretch=2)

        lbl_pw = QLabel("PASSWORD")
        lbl_pw.setObjectName("CardTitle")
        row.addWidget(lbl_pw)
        self.ed_pw = QLineEdit()
        self.ed_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.ed_pw.setPlaceholderText("ARTEX admin password")
        self.ed_pw.setMinimumWidth(200)
        self.ed_pw.returnPressed.connect(self._toggle_connect)
        row.addWidget(self.ed_pw, stretch=1)

        self.btn_connect = QPushButton("CONNECT")
        self.btn_connect.setObjectName("PrimaryBtn")
        self.btn_connect.setMinimumHeight(30)
        self.btn_connect.clicked.connect(self._toggle_connect)
        row.addWidget(self.btn_connect)

        self.btn_open = QPushButton("OPEN ARTEX UI")
        self.btn_open.setObjectName("NavBtn")
        self.btn_open.clicked.connect(self._open_browser)
        row.addWidget(self.btn_open)

        self.btn_help = QPushButton("SETUP HELP")
        self.btn_help.setObjectName("NavBtn")
        self.btn_help.setToolTip("Simple steps for ARTEX, local models and GGUF files")
        self.btn_help.clicked.connect(self._show_help)
        row.addWidget(self.btn_help)
        cl.addLayout(row)

        self.ed_url.setToolTip("Address of the ARTEX server. First time? Press SETUP HELP.")
        self.ed_pw.setToolTip("ARTEX admin password. It stays in memory and is not saved.")

        self.lbl_hint = QLabel(
            "ARTEX runs as a separate service. Start it on port 8787, then connect here. "
            "First time? Press SETUP HELP for a simple guide."
        )
        self.lbl_hint.setWordWrap(True)
        self.lbl_hint.setStyleSheet(f"color:{T['text_mute']}; font-size:8pt;")
        cl.addWidget(self.lbl_hint)
        root.addWidget(card)

        # Action row
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.btn_new = QPushButton("+  NEW TASK")
        self.btn_new.setObjectName("NavBtn")
        self.btn_new.clicked.connect(self._new_task)
        actions.addWidget(self.btn_new)

        self.btn_pause = QPushButton("PAUSE")
        self.btn_pause.setObjectName("NavBtn")
        self.btn_pause.clicked.connect(lambda: self._control("pause"))
        actions.addWidget(self.btn_pause)

        self.btn_resume = QPushButton("RESUME")
        self.btn_resume.setObjectName("NavBtn")
        self.btn_resume.clicked.connect(lambda: self._control("resume"))
        actions.addWidget(self.btn_resume)

        self.btn_refresh = QPushButton("REFRESH")
        self.btn_refresh.setObjectName("NavBtn")
        self.btn_refresh.clicked.connect(self.refresh)
        actions.addWidget(self.btn_refresh)

        actions.addStretch(1)
        self.lbl_counts = QLabel("NO TASK SELECTED")
        self.lbl_counts.setStyleSheet(f"color:{T['text_mute']}; font-size:8pt; letter-spacing:1px;")
        actions.addWidget(self.lbl_counts)
        root.addLayout(actions)

        # Tasks and findings
        split = QSplitter(Qt.Orientation.Vertical)
        split.setChildrenCollapsible(False)

        tasks_w = QWidget()
        tl = QVBoxLayout(tasks_w)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(4)
        lt = QLabel("▸  TASKS")
        lt.setObjectName("CardTitle")
        tl.addWidget(lt)
        self.tbl_tasks = self._table(TASK_COLUMNS, (95, 210, 380, 150, 90, 130))
        self.tbl_tasks.itemSelectionChanged.connect(self._on_task_selected)
        tl.addWidget(self.tbl_tasks, stretch=1)
        split.addWidget(tasks_w)

        find_w = QWidget()
        fl = QVBoxLayout(find_w)
        fl.setContentsMargins(0, 0, 0, 0)
        fl.setSpacing(4)
        self.lbl_findings = QLabel("▸  FINDINGS")
        self.lbl_findings.setObjectName("CardTitle")
        fl.addWidget(self.lbl_findings)
        self.tbl_findings = self._table(FINDING_COLUMNS, (85, 320, 260, 120, 140))
        self.tbl_findings.itemSelectionChanged.connect(self._show_finding_detail)
        fl.addWidget(self.tbl_findings, stretch=1)
        self.txt_detail = QPlainTextEdit()
        self.txt_detail.setReadOnly(True)
        self.txt_detail.setFixedHeight(130)
        self.txt_detail.setPlaceholderText("Select a finding to see its evidence.")
        fl.addWidget(self.txt_detail)
        split.addWidget(find_w)

        split.setSizes([330, 420])
        root.addWidget(split, stretch=1)

        self._set_enabled(False)

    @staticmethod
    def _table(columns, widths):
        table = QTableWidget(0, len(columns))
        table.setHorizontalHeaderLabels(columns)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.verticalHeader().setVisible(False)
        header = table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        for col, width in enumerate(widths):
            table.setColumnWidth(col, width)
        table.setStyleSheet(
            f"QTableWidget{{background:{T['bg']}; alternate-background-color:{T['bg_alt']};"
            f"gridline-color:{T['grid']}; border:1px solid {T['border']}; color:{T['text']};}}"
            f"QTableWidget::item:selected{{background:{T['border_hot']}; color:{T['accent']};}}"
            f"QHeaderView::section{{background:{T['panel']}; color:{T['text_mute']};"
            f"padding:6px 8px; border:none; border-bottom:1px solid {T['border']};}}"
        )
        return table

    # ── state helpers ────────────────────────────────────────────────────
    def _set_state(self, text, color):
        self.lbl_state.setText(text)
        self.lbl_state.setStyleSheet(
            f"color:{color}; font-size:9pt; letter-spacing:1.5px;"
            f"font-family:'{FONT_MONO}',monospace;"
        )

    def _set_enabled(self, on):
        for b in (self.btn_new, self.btn_pause, self.btn_resume, self.btn_refresh):
            b.setEnabled(on)

    def _set_busy(self, busy):
        self._busy = busy
        if busy:
            self._set_state("●  WORKING", T["warn"])
        self._set_enabled(self._connected and not busy)
        self.btn_connect.setEnabled(not busy)
        if not busy and self._connected:
            self._set_state("●  ONLINE", T["accent"])
            self._update_buttons()

    def _selected_task(self):
        row = self.tbl_tasks.currentRow()
        if row < 0 or not self._tasks:
            return None
        item = self.tbl_tasks.item(row, 0)
        task_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        for task in self._tasks:
            if str(task.get("id")) == str(task_id):
                return task
        return None

    # ── connection ───────────────────────────────────────────────────────
    def _toggle_connect(self):
        if self._connected:
            self._disconnect()
        else:
            self.connect_to_server()

    def connect_to_server(self):
        if self._busy:
            return
        password = self.ed_pw.text()
        if not password:
            self.lbl_hint.setText("Enter the ARTEX admin password. The user name is always ARTEX.")
            self.ed_pw.setFocus()
            return
        try:
            url = normalize_base_url(self.ed_url.text())
        except ArtexError as exc:
            self.lbl_hint.setText(str(exc))
            self.ed_url.setFocus()
            return

        self._session_id += 1
        session = self._session_id
        self._set_busy(True)
        self.lbl_hint.setText(f"Connecting to {url} …")

        def work():
            try:
                client = self._factory(url, timeout=ARTEX_TIMEOUT)
                health = client.health()
                if not health.get("ok"):
                    raise ArtexError("This address does not answer like an ARTEX server.")
                if not client.auth_status():
                    raise ArtexError(
                        "ARTEX is not set up yet. Open the ARTEX web UI and set the admin "
                        "password with the setup token from the server console. "
                        "Press SETUP HELP for a simple guide."
                    )
                client.login(password)
            except ArtexError as exc:
                self.bridge.connectFail.emit(session, str(exc))
                return
            except Exception as exc:  # noqa: BLE001 - shown in the panel
                self.bridge.connectFail.emit(session, f"Unexpected error: {exc}")
                return
            self.bridge.connected.emit(session, client, client.base_url)

        self._spawn(work)

    def _disconnect(self):
        self._session_id += 1
        client, self._client = self._client, None
        self._connected = False
        self._busy = False
        self._task_id = None
        self._tasks = []
        self.tbl_tasks.setRowCount(0)
        self.tbl_findings.setRowCount(0)
        self.txt_detail.clear()
        self.lbl_counts.setText("NO TASK SELECTED")
        self.lbl_findings.setText("▸  FINDINGS")
        self._set_enabled(False)
        self.btn_connect.setText("CONNECT")
        self.ed_pw.clear()
        self._set_state("●  OFFLINE", T["text_mute"])
        self.lbl_hint.setText("Disconnected. Start ARTEX on port 8787, then connect here. "
                              "Press SETUP HELP for a simple guide.")
        if client is not None:
            self._spawn(client.logout)

    def _on_connected(self, session, client, base_url):
        if session != self._session_id:
            return
        self._client = client
        self._connected = True
        self.ed_url.setText(base_url)
        self._save_settings()
        self.btn_connect.setText("DISCONNECT")
        self._set_busy(False)
        self.lbl_hint.setText(
            f"Connected to {base_url}. New tasks and control commands go to this server. "
            "The password is not stored."
        )
        LOG.log(f"ARTEX connected: {base_url}", "OK")
        self.refresh()

    def _on_connect_failed(self, session, message):
        if session != self._session_id:
            return
        self._set_busy(False)
        self._connected = False
        self._set_state("●  OFFLINE", T["err"])
        self.lbl_hint.setText(message)
        LOG.log("ARTEX connect failed: " + message, "WARN")

    def _on_failed(self, session, exc):
        if session != self._session_id:
            return
        self._set_busy(False)
        message = str(exc)
        if isinstance(exc, ArtexError) and exc.status == 401:
            self._disconnect()
            message = "The ARTEX session ended. Log in again."
        self.lbl_hint.setText(message)
        LOG.log("ARTEX: " + message, "WARN")

    # ── tasks ────────────────────────────────────────────────────────────
    def refresh(self):
        client = self._client
        if not (self._connected and client) or self._busy:
            return
        self._set_busy(True)
        session = self._session_id

        def work():
            try:
                data = client.tasks()
            except ArtexError as exc:
                self.bridge.failed.emit(session, exc)
                return
            self.bridge.tasks.emit(session, data)

        self._spawn(work)

    def _on_tasks(self, session, tasks):
        if session != self._session_id:
            return
        self._set_busy(False)
        if not self._connected:
            return
        self._show_tasks(list(tasks or []))

    def _show_tasks(self, tasks):
        tasks = [task for task in (tasks or []) if isinstance(task, dict)]
        previous = str(self._task_id) if self._task_id is not None else None
        self._tasks = tasks
        self.tbl_tasks.blockSignals(True)
        try:
            self.tbl_tasks.setRowCount(0)
            for row, task in enumerate(tasks):
                tid = str(task.get("id", ""))
                status = str(task.get("status", "created")).lower()
                findings = task.get("findings")
                if not isinstance(findings, dict):
                    findings = {}
                sev = "C{} H{} M{} L{}".format(
                    self._safe_count(findings.get("critical")),
                    self._safe_count(findings.get("high")),
                    self._safe_count(findings.get("medium")),
                    self._safe_count(findings.get("low")),
                )
                name = task.get("name") or f"TASK {tid}"
                desc = task.get("description") or ""
                activity = self._fmt_unix(task.get("last_activity_unix"))

                self.tbl_tasks.insertRow(row)
                values = [status.upper(), name, desc, sev,
                          str(task.get("in_flight", 0)), activity]
                for col, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    if col == 0:
                        item.setData(Qt.ItemDataRole.UserRole, tid)
                        item.setForeground(QColor(STATUS_COLOR.get(status, T["text"])))
                    elif col == 2:
                        item.setToolTip(task.get("goal") or desc)
                    self.tbl_tasks.setItem(row, col, item)
            wanted = self._select_after or previous
            self._select_after = None
            target_row = -1
            for row in range(self.tbl_tasks.rowCount()):
                item = self.tbl_tasks.item(row, 0)
                if item and str(item.data(Qt.ItemDataRole.UserRole)) == str(wanted):
                    target_row = row
                    break
            if target_row < 0 and tasks:
                target_row = 0
            if target_row >= 0:
                self.tbl_tasks.selectRow(target_row)
            else:
                self._task_id = None
                self._show_findings([])
                self.txt_detail.clear()
        finally:
            self.tbl_tasks.blockSignals(False)
        self._on_task_selected()

    def _on_task_selected(self):
        task = self._selected_task()
        if task is None:
            self._task_id = None
            self.lbl_counts.setText("NO TASK SELECTED")
            self._update_buttons()
            return
        self._task_id = str(task.get("id"))
        findings = task.get("findings")
        if not isinstance(findings, dict):
            findings = {}
        total = sum(self._safe_count(findings.get(k))
                    for k in ("critical", "high", "medium", "low"))
        self.lbl_counts.setText(
            f"TASK {self._task_id}  ·  {str(task.get('status', '')).upper()}  ·  {total} FINDINGS"
        )
        self._update_buttons()
        self._load_findings()

    def _update_buttons(self):
        task = self._selected_task()
        if not task or not self._connected:
            self.btn_pause.setEnabled(False)
            self.btn_resume.setEnabled(False)
            return
        status = str(task.get("status", "")).lower()
        self.btn_pause.setEnabled(not self._busy and status in ("running", "queued", "created"))
        self.btn_resume.setEnabled(not self._busy and status == "paused")

    def _new_task(self):
        if not self._connected or self._busy:
            return
        dlg = _NewTaskDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        data = dlg.payload()
        client = self._client
        self._set_busy(True)
        session = self._session_id

        def work():
            try:
                task = client.create_task(data["description"], data["goal"], data["name"])
            except ArtexError as exc:
                self.bridge.failed.emit(session, exc)
                return
            self.bridge.created.emit(session, str(task.get("id", "")))

        self._spawn(work)

    def _on_created(self, session, task_id):
        if session != self._session_id:
            return
        self._set_busy(False)
        if not self._connected:
            return
        self._select_after = task_id
        self.lbl_hint.setText(f"Task {task_id} created. ARTEX now plans the first intents.")
        self.refresh()

    def _control(self, action):
        task = self._selected_task()
        if not task or not self._connected or self._busy:
            return
        client = self._client
        tid = str(task.get("id"))
        self._set_busy(True)
        session = self._session_id

        def work():
            try:
                client.control(tid, action)
            except ArtexError as exc:
                self.bridge.failed.emit(session, exc)
                return
            self.bridge.actionDone.emit(session, f"Task {tid}: {action} sent.")

        self._spawn(work)

    def _on_action_done(self, session, message):
        if session != self._session_id:
            return
        self._set_busy(False)
        if not self._connected:
            return
        self.lbl_hint.setText(message)
        self.refresh()

    # ── findings ─────────────────────────────────────────────────────────
    def _load_findings(self):
        client = self._client
        tid = self._task_id
        if not (self._connected and client and tid) or self._busy:
            return
        self._set_busy(True)
        session = self._session_id

        def work():
            try:
                data = client.findings(tid)
            except ArtexError as exc:
                self.bridge.failed.emit(session, exc)
                return
            self.bridge.findings.emit(session, (tid, data))

        self._spawn(work)

    def _on_findings(self, session, payload):
        if session != self._session_id:
            return
        self._set_busy(False)
        if not self._connected:
            return
        task_id, rows = payload
        if str(task_id) != str(self._task_id):
            return
        self._show_findings(list(rows or []))

    def _show_findings(self, rows):
        rows = [finding for finding in (rows or []) if isinstance(finding, dict)]
        keep = self._selected_finding_key()
        rows = sorted(rows,
                      key=lambda f: SEV_ORDER.get(str(f.get("severity", "")).lower(), 4))
        self.tbl_findings.blockSignals(True)
        try:
            self.tbl_findings.setRowCount(0)
            for row, finding in enumerate(rows):
                severity = str(finding.get("severity", "")).lower()
                name, assets = self._finding_labels(finding)
                values = [severity.upper(), name, assets,
                          str(finding.get("status", "")).upper(),
                          str(finding.get("ts", ""))[:16].replace("T", " ")]
                self.tbl_findings.insertRow(row)
                for col, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    if col == 0:
                        item.setForeground(QColor(SEV_COLOR.get(severity, T["text"])))
                        item.setData(Qt.ItemDataRole.UserRole, finding)
                    elif col == 1:
                        item.setToolTip(finding.get("summary") or "")
                    self.tbl_findings.setItem(row, col, item)
        finally:
            self.tbl_findings.blockSignals(False)
        self.lbl_findings.setText(f"▸  FINDINGS  ·  {len(rows)}")
        if rows:
            target = 0
            if keep is not None:
                for row, finding in enumerate(rows):
                    if self._finding_key(finding) == keep:
                        target = row
                        break
            self.tbl_findings.selectRow(target)
            self._show_finding_detail()
        else:
            self.txt_detail.setPlainText("No findings yet. ARTEX reports them while the task runs.")

    def _selected_finding_key(self):
        row = self.tbl_findings.currentRow()
        if row < 0:
            return None
        item = self.tbl_findings.item(row, 0)
        finding = item.data(Qt.ItemDataRole.UserRole) if item else None
        return self._finding_key(finding) if isinstance(finding, dict) else None

    @staticmethod
    def _finding_key(finding):
        return str(finding.get("id") or
                   f"{finding.get('name') or finding.get('vulnclass') or ''}|{finding.get('ts') or ''}")

    def _show_finding_detail(self):
        row = self.tbl_findings.currentRow()
        if row < 0:
            return
        item = self.tbl_findings.item(row, 0)
        finding = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(finding, dict):
            return
        severity = str(finding.get("severity", "")).upper()
        status = str(finding.get("status", "")).replace("_", " ").upper()
        name, assets = self._finding_labels(finding)
        assets = assets or "-"
        lines = [
            f"{name}",
            f"{severity}  ·  {status}  ·  {assets}",
            "",
            str(finding.get("summary") or "").strip(),
            "",
            "EVIDENCE",
            str(finding.get("evidence") or "").strip(),
        ]
        self.txt_detail.setPlainText("\n".join(lines)[:6000])

    # ── misc ─────────────────────────────────────────────────────────────
    def _show_help(self):
        _SetupHelpDialog(self).exec()

    def _open_browser(self):
        url = self._client.base_url if self._client else self.ed_url.text().strip()
        try:
            url = normalize_base_url(url)
        except ArtexError as exc:
            self.lbl_hint.setText(str(exc))
            return
        QDesktopServices.openUrl(QUrl(url))

    def _tick(self):
        if self._connected and not self._busy and self.isVisible():
            self.refresh()

    def on_shown(self):
        if self._connected:
            self.refresh()
        elif not self.ed_url.text().strip():
            self.ed_url.setFocus()

    def showEvent(self, event):
        super().showEvent(event)
        self._timer.start()

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)

    @staticmethod
    def _safe_count(value):
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _finding_labels(finding):
        name = finding.get("name") or finding.get("vulnclass") or "Finding"
        raw = finding.get("assets")
        if isinstance(raw, list):
            labels = []
            for asset in raw:
                if isinstance(asset, dict):
                    label = asset.get("label") or asset.get("id") or ""
                else:
                    label = asset or ""
                if label:
                    labels.append(str(label))
            assets = ", ".join(labels)
        else:
            assets = str(raw or "")
        return name, assets

    @staticmethod
    def _spawn(fn):
        threading.Thread(target=fn, daemon=True).start()

    @staticmethod
    def _fmt_unix(value):
        try:
            stamp = int(value or 0)
        except (TypeError, ValueError):
            return "-"
        if stamp <= 0:
            return "-"
        return datetime.datetime.fromtimestamp(stamp).strftime("%Y-%m-%d %H:%M")
