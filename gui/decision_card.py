"""
╔══════════════════════════════════════════════════════════════╗
║   Entscheidungskarte + Evidenz-Deckung                       ║
╚══════════════════════════════════════════════════════════════╝

Eine Zeile für Menschen, die keine Forensiker sind:

    DO NOT OPEN  ·  Hand this file to IT security.

Dazu die Evidenz-Deckung, ein Copy-Text, ein Ein-Seiten-Druck und der
Knopf für eine Falschmeldung.
"""
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QFrame, QLabel, QVBoxLayout, QHBoxLayout, QPushButton, QProgressBar,
    QApplication, QDialog, QPlainTextEdit, QDialogButtonBox, QMessageBox,
)

from config.settings import T, FONT_MONO
from core import advice, evidence, fp_report


class DecisionCard(QFrame):
    """Klartext-Urteil über den Analyse-Tabs."""

    falseAlarmRequested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("DecisionCard")
        self._result = None
        self._build()
        self.clear()

    # ── Aufbau ───────────────────────────────────────────────────────
    def _build(self):
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 8, 14, 8)
        lay.setSpacing(14)

        left = QVBoxLayout()
        left.setSpacing(2)
        self.lbl_head = QLabel("NO FILE ANALYSED")
        self.lbl_head.setFont(QFont(FONT_MONO, 13, QFont.Weight.Bold))
        self.lbl_action = QLabel("Drop a file, or open one from the sidebar.")
        self.lbl_action.setWordWrap(True)
        self.lbl_action.setStyleSheet(f"color:{T['text_dim']}; font-size:9pt;")
        self.lbl_reasons = QLabel("")
        self.lbl_reasons.setWordWrap(True)
        self.lbl_reasons.setStyleSheet(f"color:{T['text_mute']}; font-size:8pt;")
        left.addWidget(self.lbl_head)
        left.addWidget(self.lbl_action)
        left.addWidget(self.lbl_reasons)
        lay.addLayout(left, stretch=1)

        right = QVBoxLayout()
        right.setSpacing(4)
        self.lbl_cov = QLabel("EVIDENCE COVERAGE —")
        self.lbl_cov.setStyleSheet(
            f"color:{T['text_dim']}; font-size:8pt; font-weight:bold; letter-spacing:1px;")
        self.lbl_cov.setAlignment(Qt.AlignmentFlag.AlignRight)
        self.bar_cov = QProgressBar()
        self.bar_cov.setRange(0, 100)
        self.bar_cov.setFixedWidth(190)
        self.bar_cov.setFixedHeight(8)
        self.bar_cov.setTextVisible(False)
        right.addWidget(self.lbl_cov, alignment=Qt.AlignmentFlag.AlignRight)
        right.addWidget(self.bar_cov, alignment=Qt.AlignmentFlag.AlignRight)

        buttons = QHBoxLayout()
        buttons.setSpacing(6)
        self.btn_copy = QPushButton("COPY FOR IT")
        self.btn_copy.setToolTip("Copy a ready-to-send message with verdict and SHA-256")
        self.btn_copy.clicked.connect(self._copy)
        self.btn_print = QPushButton("PRINT")
        self.btn_print.setToolTip("Print a one-page summary for the file")
        self.btn_print.clicked.connect(self._print)
        self.btn_wrong = QPushButton("REPORT FALSE ALARM")
        self.btn_wrong.setToolTip("Save a signed bundle with signals only — no file content, no path")
        self.btn_wrong.clicked.connect(self._false_alarm)
        for b in (self.btn_copy, self.btn_print, self.btn_wrong):
            b.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            b.setEnabled(False)
            buttons.addWidget(b)
        right.addLayout(buttons)
        lay.addLayout(right)

        self._set_tone("mute")

    def _set_tone(self, tone):
        color = {
            "ok": T["ok"], "info": T["info"], "warn": T["warn"],
            "err": T["err"], "crit": T["crit"],
        }.get(tone, T["text_dim"])
        self.lbl_head.setStyleSheet(f"color:{color};")
        self.bar_cov.setStyleSheet(
            f"QProgressBar {{ background:{T['bg_alt']}; border:1px solid {T['border']};"
            f" border-radius:4px; }}"
            f" QProgressBar::chunk {{ background:{color}; border-radius:3px; }}"
        )
        self.setStyleSheet(
            f"QFrame#DecisionCard {{ background:{T['card']}; border:1px solid {T['border']};"
            f" border-left:3px solid {color}; border-radius:8px; }}"
        )

    # ── Daten ────────────────────────────────────────────────────────
    def load_result(self, result):
        self._result = result or {}
        d = advice.decision(self._result)
        c = evidence.coverage(self._result)
        self.lbl_head.setText(d["headline"])
        self.lbl_action.setText(d["action"])
        self.lbl_reasons.setText("  ·  ".join(d["reasons"][:3]))
        self.lbl_reasons.setVisible(bool(d["reasons"]))
        self._set_tone(d["tone"])

        if c["percent"] is None:
            self.lbl_cov.setText("EVIDENCE COVERAGE — no signals")
            self.bar_cov.setValue(0)
            self.lbl_cov.setToolTip("No signal fired, so there is nothing to weigh.")
        else:
            hint_word = "hint" if c['hint'] == 1 else "hints"
            if c["hard"] == 0:
                self.lbl_cov.setText(
                    f"EVIDENCE COVERAGE — hints only  ·  {c['hint']} {hint_word}")
            else:
                self.lbl_cov.setText(
                    f"EVIDENCE COVERAGE {c['percent']}%  ·  {c['hard']} direct, {c['hint']} {hint_word}")
            self.bar_cov.setValue(int(c["percent"]))
            self.lbl_cov.setToolTip("Missing checks:\n" + "\n".join(f"• {m}" for m in c["missing"]))
        for b in (self.btn_copy, self.btn_print, self.btn_wrong):
            b.setEnabled(bool(self._result.get("ok")))

    def clear(self):
        self._result = None
        self.lbl_head.setText("NO FILE ANALYSED")
        self.lbl_action.setText("Drop a file, or open one from the sidebar.")
        self.lbl_reasons.setText("")
        self.lbl_cov.setText("EVIDENCE COVERAGE —")
        self.lbl_cov.setToolTip("")
        self.bar_cov.setValue(0)
        self._set_tone("mute")
        for b in (self.btn_copy, self.btn_print, self.btn_wrong):
            b.setEnabled(False)

    # ── Aktionen ─────────────────────────────────────────────────────
    def _copy(self):
        if not self._result:
            return
        QApplication.clipboard().setText(advice.share_text(self._result))
        self.lbl_action.setText("Copied. Paste it into an e-mail or a chat.")

    def _print(self):
        if not self._result:
            return
        from PyQt6.QtGui import QTextDocument
        from PyQt6.QtPrintSupport import QPrintDialog, QPrinter
        printer = QPrinter(QPrinter.PrinterMode.HighResolution)
        dialog = QPrintDialog(printer, self)
        dialog.setWindowTitle("Print one-page summary")
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        doc = QTextDocument()
        doc.setHtml(advice.print_html(self._result))
        doc.print(printer)

    def _false_alarm(self):
        if not self._result:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Report false alarm")
        dlg.resize(460, 260)
        lay = QVBoxLayout(dlg)
        info = QLabel(
            "Saves a signed bundle with the signals, hashes and app version.\n"
            "No file content, no path and no file name are included.")
        info.setWordWrap(True)
        info.setStyleSheet(f"color:{T['text_dim']}; font-size:9pt;")
        lay.addWidget(info)
        note = QPlainTextEdit()
        note.setPlaceholderText("Optional: what is wrong? (may contain personal data)")
        lay.addWidget(note, stretch=1)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        lay.addWidget(buttons)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        info = fp_report.save(self._result, note.toPlainText())
        msg = (f"Saved:\n{info['path']}\n\nSHA-256:\n{info['sha256']}")
        if info.get("fingerprint"):
            msg += f"\n\nSigned with key {info['fingerprint']}"
        if info.get("error"):
            msg += f"\n\nNote: {info['error']}"
        QMessageBox.information(self, "False alarm saved", msg)
        self.falseAlarmRequested.emit()
