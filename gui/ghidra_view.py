"""
╔══════════════════════════════════════════════════════════════╗
║   GHIDRA VIEW — detect, install, export                      ║
╚══════════════════════════════════════════════════════════════╝

One panel for the Ghidra link:

  - shows if Ghidra and a JDK 25+ are on this computer,
  - opens the official download pages, with the exact links to copy,
  - runs the auto-setup (download, SHA-256 check, unpack, script),
  - exports the current analysis, so Ghidra starts with the verdict.

Ghidra runs outside the sandbox. The panel says so, and nothing starts
without a click.
"""
import threading

from PyQt6.QtCore import Qt, QObject, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFrame, QLineEdit,
    QPlainTextEdit, QProgressBar, QScrollArea, QFileDialog, QMessageBox, QApplication,
)

from config.settings import T
from core.utils import LOG
from core.ghidra import (
    GHIDRA_VERSION, GHIDRA_PAGE, GHIDRA_ZIP_URL, GHIDRA_ZIP_BYTES, GHIDRA_DOCS,
    JDK_MAJOR, JDK_PAGE, GhidraError,
    detect, disk_space, gb, install, launch, export_bundle,
)

STATE_STYLE = {
    "ready":   ("READY", T["ok"]),
    "java":    ("JAVA MISSING", T["warn"]),
    "missing": ("NOT INSTALLED", T["text_dim"]),
    "busy":    ("WORKING…", T["cyan"]),
    "error":   ("CHECK FAILED", T["err"]),
}


class _Bridge(QObject):
    detected = pyqtSignal(dict)
    progress = pyqtSignal(str, object, object)
    installed = pyqtSignal(dict)
    exported = pyqtSignal(dict)
    failed = pyqtSignal(str)


class GhidraView(QWidget):
    """Ghidra bridge panel. All slow work runs in a worker thread."""

    def __init__(self, parent=None, detector=detect, installer=install,
                 launcher=launch, exporter=export_bundle):
        super().__init__(parent)
        self._detector = detector
        self._installer = installer
        self._launcher = launcher
        self._exporter = exporter
        self._status = None
        self._result = None
        self._source = None
        self._busy = False
        self._last_bundle = ""
        self._exporting = False

        self.bridge = _Bridge()
        self.bridge.detected.connect(self._on_detected)
        self.bridge.progress.connect(self._on_progress)
        self.bridge.installed.connect(self._on_installed)
        self.bridge.exported.connect(self._on_exported)
        self.bridge.failed.connect(self._on_failed)

        self._build()

    # ── layout ───────────────────────────────────────────────────────────
    def _build(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(8)

        head = QHBoxLayout()
        title = QLabel("▸  GHIDRA BRIDGE  ·  DEEP CODE ANALYSIS")
        title.setObjectName("SectionHeader")
        head.addWidget(title)
        head.addStretch(1)
        self.lbl_state = QLabel("CHECKING…")
        self.lbl_state.setStyleSheet(
            f"color:{T['cyan']}; font-size:11pt; font-weight:bold; letter-spacing:2px;"
        )
        head.addWidget(self.lbl_state)
        outer.addLayout(head)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 4, 2, 4)
        lay.setSpacing(10)

        lay.addWidget(self._build_status_card())
        lay.addWidget(self._build_setup_card())
        lay.addWidget(self._build_export_card())

        note = QLabel(
            "Ghidra is a separate program (Apache-2.0, NSA). It runs outside the "
            "SENTINEL-F sandbox: it reads the file in a normal Java process with "
            "network access. Open only files you are allowed to examine. "
            "A detector gives evidence, not a guarantee."
        )
        note.setWordWrap(True)
        note.setStyleSheet(f"color:{T['text_mute']}; font-size:8pt;")
        lay.addWidget(note)
        lay.addStretch(1)

        scroll.setWidget(body)
        outer.addWidget(scroll, stretch=1)

    def _build_status_card(self):
        card = QFrame()
        card.setObjectName("Card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(6)

        head = QLabel("STATUS")
        head.setObjectName("CardTitle")
        lay.addWidget(head)

        self.lbl_detail = QLabel("Looking for Ghidra and Java…")
        self.lbl_detail.setWordWrap(True)
        self.lbl_detail.setStyleSheet(f"color:{T['text']}; font-size:9pt;")
        lay.addWidget(self.lbl_detail)

        self.lbl_ghidra = QLabel("Ghidra: —")
        self.lbl_java = QLabel("Java: —")
        self.lbl_tools = QLabel("Folder: —")
        self.lbl_space = QLabel("Disk: —")
        for label in (self.lbl_ghidra, self.lbl_java, self.lbl_tools, self.lbl_space):
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            label.setStyleSheet(
                f"color:{T['text_dim']}; font-size:8pt;"
                f"font-family:'JetBrains Mono','Consolas',monospace;"
            )
            lay.addWidget(label)
        return card

    def _build_setup_card(self):
        card = QFrame()
        card.setObjectName("Card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(8)

        head = QLabel("SETUP")
        head.setObjectName("CardTitle")
        lay.addWidget(head)

        info = QLabel(
            f"The auto-setup downloads Ghidra {GHIDRA_VERSION} "
            f"({GHIDRA_ZIP_BYTES // (1024 * 1024)} MB) and Temurin JDK {JDK_MAJOR} "
            f"from the official release pages. It checks both SHA-256 values, unpacks "
            "them under the SENTINEL-F data folder and copies the import script into "
            "your Ghidra user script folder. About 3 GB on disk, so the setup needs "
            "4 GB free. No admin rights, no PATH change, no registry entry. Ghidra "
            "needs an internet connection "
            "only for this step."
        )
        info.setWordWrap(True)
        info.setStyleSheet(f"color:{T['text_dim']}; font-size:8pt;")
        lay.addWidget(info)

        row1 = QHBoxLayout()
        self.btn_check = QPushButton("CHECK AGAIN")
        self.btn_check.clicked.connect(self.refresh)
        self.btn_install = QPushButton(f"AUTO-SETUP  ·  GHIDRA {GHIDRA_VERSION} + JDK {JDK_MAJOR}")
        self.btn_install.setObjectName("PrimaryBtn")
        self.btn_install.clicked.connect(self._start_install)
        row1.addWidget(self.btn_check)
        row1.addWidget(self.btn_install, stretch=1)
        lay.addLayout(row1)

        row2 = QHBoxLayout()
        self.btn_get_ghidra = QPushButton("GHIDRA DOWNLOAD PAGE")
        self.btn_get_ghidra.clicked.connect(lambda: self._open(GHIDRA_PAGE))
        self.btn_get_jdk = QPushButton(f"JAVA {JDK_MAJOR} DOWNLOAD PAGE")
        self.btn_get_jdk.clicked.connect(lambda: self._open(JDK_PAGE))
        self.btn_docs = QPushButton("SETUP GUIDE")
        self.btn_docs.clicked.connect(lambda: self._open(GHIDRA_DOCS))
        row2.addWidget(self.btn_get_ghidra)
        row2.addWidget(self.btn_get_jdk)
        row2.addWidget(self.btn_docs)
        lay.addLayout(row2)

        row3 = QHBoxLayout()
        self.btn_launch = QPushButton("LAUNCH GHIDRA")
        self.btn_launch.clicked.connect(self._start_ghidra)
        self.btn_script = QPushButton("INSTALL IMPORT SCRIPT")
        self.btn_script.clicked.connect(self._install_script_clicked)
        self.btn_folder = QPushButton("OPEN TOOLS FOLDER")
        self.btn_folder.clicked.connect(self._open_tools)
        row3.addWidget(self.btn_launch)
        row3.addWidget(self.btn_script)
        row3.addWidget(self.btn_folder)
        lay.addLayout(row3)

        link_row = QHBoxLayout()
        lbl = QLabel("DIRECT LINK")
        lbl.setStyleSheet(f"color:{T['text_mute']}; font-size:7pt; letter-spacing:1px;")
        self.ed_link = QLineEdit(GHIDRA_ZIP_URL)
        self.ed_link.setReadOnly(True)
        self.ed_link.setToolTip("Official Ghidra zip, SHA-256 2c2cd776…be67")
        btn_copy = QPushButton("COPY")
        btn_copy.clicked.connect(self._copy_link)
        link_row.addWidget(lbl)
        link_row.addWidget(self.ed_link, stretch=1)
        link_row.addWidget(btn_copy)
        lay.addLayout(link_row)

        self.progress = QProgressBar()
        self.progress.setMaximum(100)
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        self.progress.setVisible(False)
        lay.addWidget(self.progress)

        self.txt_log = QPlainTextEdit()
        self.txt_log.setReadOnly(True)
        self.txt_log.setMaximumHeight(86)
        self.txt_log.setPlaceholderText("Download and setup messages appear here.")
        self.txt_log.setStyleSheet(f"font-size:8pt; color:{T['text_dim']};")
        lay.addWidget(self.txt_log)
        return card

    def _build_export_card(self):
        card = QFrame()
        card.setObjectName("Card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(8)

        head = QLabel("EXPORT FOR GHIDRA")
        head.setObjectName("CardTitle")
        lay.addWidget(head)

        self.lbl_export = QLabel("Load and analyse a file first. A program file (.exe, .dll, "
                                 ".sys, .elf, .so) gives the most useful export.")
        self.lbl_export.setWordWrap(True)
        self.lbl_export.setStyleSheet(f"color:{T['text_dim']}; font-size:9pt;")
        lay.addWidget(self.lbl_export)

        hint = QLabel(
            "The export writes a folder with the file copy, a JSON manifest and a Ghidra "
            "script. The script writes the verdict, the findings and the indicators into "
            "the program. The file is copied out of the sandbox only when you press the "
            "button. Store the bundle like the evidence itself."
        )
        hint.setWordWrap(True)
        hint.setStyleSheet(f"color:{T['text_mute']}; font-size:8pt;")
        lay.addWidget(hint)

        row = QHBoxLayout()
        self.btn_export = QPushButton("EXPORT BUNDLE")
        self.btn_export.setObjectName("PrimaryBtn")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self._export)
        self.btn_open_bundle = QPushButton("OPEN LAST BUNDLE")
        self.btn_open_bundle.setEnabled(False)
        self.btn_open_bundle.clicked.connect(self._open_bundle)
        row.addWidget(self.btn_export, stretch=1)
        row.addWidget(self.btn_open_bundle)
        lay.addLayout(row)

        self.lbl_bundle = QLabel("")
        self.lbl_bundle.setWordWrap(True)
        self.lbl_bundle.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lbl_bundle.setStyleSheet(
            f"color:{T['text_mute']}; font-size:8pt;"
            f"font-family:'JetBrains Mono','Consolas',monospace;"
        )
        lay.addWidget(self.lbl_bundle)
        return card

    # ── state ────────────────────────────────────────────────────────────
    def on_shown(self):
        if not self._busy:
            self.refresh()

    def refresh(self):
        if self._busy:
            return
        self._busy = True
        self._set_state("busy")
        self._update_buttons()

        def worker():
            try:
                status = self._detector()
                self.bridge.detected.emit(status)
            except Exception as exc:
                self.bridge.failed.emit(f"Ghidra check failed: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _set_state(self, state):
        text, color = STATE_STYLE.get(state, ("?", T["text_dim"]))
        self.lbl_state.setText(text)
        self.lbl_state.setStyleSheet(
            f"color:{color}; font-size:11pt; font-weight:bold; letter-spacing:2px;"
        )

    def _on_detected(self, status):
        self._busy = False
        self._status = status or {}
        state = self._status.get("state", "missing")
        self._set_state(state)
        self.lbl_detail.setText(self._status.get("detail") or "")
        ghidra = self._status.get("ghidra") or {}
        java = self._status.get("java") or {}
        self.lbl_ghidra.setText(
            f"Ghidra: {ghidra.get('home') or 'not found'}"
            + (f"   ·   v{ghidra.get('version')}" if ghidra.get("version") else "")
        )
        self.lbl_java.setText(
            f"Java:   {java.get('exe') or 'not found'}"
            + (f"   ·   v{java.get('major')}" if java.get("major") else "")
            + ("" if not java or java.get("major", 0) >= JDK_MAJOR else
               f"   ·   JDK {JDK_MAJOR}+ needed")
        )
        self.lbl_tools.setText(f"Folder: {self._status.get('tools_dir') or '—'}")
        try:
            space = disk_space()
            self.lbl_space.setText(
                f"Disk:   {gb(space['free'])} free on {space['path']} "
                f"(setup needs {gb(space['required'])})"
                + ("" if space["ok"] else "   ·   NOT ENOUGH"))
        except GhidraError as exc:
            self.lbl_space.setText(f"Disk:   {exc}")
        self._update_buttons()
        LOG.log(f"Ghidra: {state} — {self._status.get('detail', '')}", "INFO")

    def _update_buttons(self):
        ready = bool(self._status and self._status.get("state") == "ready")
        self.btn_launch.setEnabled(ready and not self._busy)
        self.btn_install.setEnabled(not self._busy and not self._exporting)
        self.btn_check.setEnabled(not self._busy)
        self.btn_script.setEnabled(not self._busy)
        self.btn_export.setEnabled(bool(self._result) and not self._exporting)
        self.btn_open_bundle.setEnabled(bool(self._last_bundle))

    def set_result(self, result, source_path=None):
        self._result = result or None
        self._source = source_path or None
        info = (result or {}).get("file") or {}
        verdict = (result or {}).get("score") or {}
        if result and info.get("name"):
            self.lbl_export.setText(
                f"{info.get('name')}  ·  {verdict.get('level', '?')} "
                f"{verdict.get('score', '?')}/100  ·  "
                + (f"sample will be copied from {source_path}"
                   if source_path else "no sample path (report-only export)")
            )
        else:
            self.lbl_export.setText("Load and analyse a file first.")
        self._update_buttons()

    def reset(self):
        self._result = None
        self._source = None
        self.lbl_export.setText("Load and analyse a file first.")
        self._update_buttons()

    # ── install ──────────────────────────────────────────────────────────
    def _start_install(self):
        target = (self._status or {}).get("tools_dir") or "the SENTINEL-F data folder"
        try:
            space = disk_space()
        except GhidraError as exc:
            QMessageBox.warning(self, "Disk space", str(exc))
            return
        if not space["ok"]:
            QMessageBox.warning(
                self, "Not enough disk space",
                f"Free space on {space['path']}: {gb(space['free'])}.\n"
                f"The setup needs about {gb(space['required'])} for the download "
                "and the unpacked files.\n\nFree some space and try again. "
                "Nothing will be downloaded.")
            return
        answer = QMessageBox.question(
            self, "Set up Ghidra?",
            f"Download Ghidra {GHIDRA_VERSION} and Temurin JDK {JDK_MAJOR}?\n\n"
            f"About 700 MB download, about 3 GB on disk.\n"
            f"Free on {space['path']}: {gb(space['free'])}.\n"
            f"Target: {target}\n\n"
            "Both archives are checked against the official SHA-256 values. "
            "Nothing outside the data folder changes.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._busy = True
        self._set_state("busy")
        self.progress.setVisible(True)
        self.progress.setValue(0)
        self.txt_log.clear()
        self._log_line("Setup started.")
        self._update_buttons()

        def progress(label, done, total):
            self.bridge.progress.emit(str(label), int(done or 0), int(total or 0))

        def worker():
            try:
                status = self._installer(progress=progress, log=self._log_threadsafe)
                self.bridge.installed.emit(status)
            except Exception as exc:
                self.bridge.failed.emit(str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _log_threadsafe(self, msg, level="INFO"):
        LOG.log(msg, level)
        self.bridge.progress.emit(f"§{msg}", 0, 0)

    def _log_line(self, text):
        self.txt_log.appendPlainText(text)

    def _on_progress(self, label, done, total):
        if label.startswith("§"):
            self._log_line(label[1:])
            return
        if total:
            percent = min(100, int(done * 100 / total))
            self.progress.setValue(percent)
            self.progress.setFormat(f"{label}  ·  {percent}%")
        else:
            self.progress.setFormat(label)

    def _on_installed(self, status):
        self._busy = False
        self.progress.setValue(100)
        self.progress.setFormat("Setup complete")
        self._log_line("Setup complete.")
        self._on_detected(status)
        self._update_buttons()

    def _install_script_clicked(self):
        from core.ghidra import install_script
        try:
            written = install_script()
        except GhidraError as exc:
            QMessageBox.warning(self, "Import script", str(exc))
            return
        if written:
            QMessageBox.information(
                self, "Import script",
                "The script is ready:\n\n" + "\n".join(written) +
                "\n\nGhidra reads this folder by default. In Ghidra: "
                "Window → Script Manager → sentinel_import.py")
        else:
            QMessageBox.warning(
                self, "Import script",
                "The script could not be written. Check the write access to "
                "your home folder, then try again.")

    # ── launch / open ────────────────────────────────────────────────────
    def _start_ghidra(self):
        java = (self._status or {}).get("java") or {}
        try:
            self._launcher(java_home=java.get("home"))
        except Exception as exc:
            QMessageBox.warning(self, "Ghidra", str(exc))
            return
        self._log_line("Ghidra started. It runs outside the sandbox.")

    def _open(self, url):
        QDesktopServices.openUrl(QUrl(url))

    def _open_tools(self):
        from core.ghidra import tool_root
        path = tool_root()
        try:
            path.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def _copy_link(self):
        QApplication.clipboard().setText(self.ed_link.text())
        self._log_line("Link copied.")

    def _open_bundle(self):
        if self._last_bundle:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._last_bundle))

    # ── export ───────────────────────────────────────────────────────────
    def _export(self):
        if not self._result or self._exporting:
            return
        folder = QFileDialog.getExistingDirectory(
            self, "Select the folder for the Ghidra bundle")
        if not folder:
            return
        self._exporting = True
        self._update_buttons()
        result, source = self._result, self._source

        def worker():
            try:
                info = self._exporter(result, folder, sample_path=source,
                                      note="Exported for Ghidra from SENTINEL-F.")
                self.bridge.exported.emit(info)
            except Exception as exc:
                self.bridge.failed.emit(str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _on_exported(self, info):
        self._exporting = False
        self._last_bundle = (info or {}).get("dir") or ""
        self.lbl_bundle.setText(self._last_bundle)
        self._update_buttons()
        QMessageBox.information(
            self, "Ghidra bundle",
            "The bundle is ready:\n\n" + self._last_bundle +
            "\n\nOpen the sample in Ghidra and run sentinel_import.py."
        )

    # ── errors ───────────────────────────────────────────────────────────
    def _on_failed(self, message):
        self._busy = False
        self._exporting = False
        if self._status is None:       # a failed check leaves no status to show
            self._set_state("error")
        self.progress.setVisible(False)
        self._log_line(message)
        self._update_buttons()
        QMessageBox.warning(self, "Ghidra", message)

