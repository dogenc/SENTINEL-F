"""
╔══════════════════════════════════════════════════════════════╗
║          OLLAMA AI PANEL — local second-opinion analyst      ║
╚══════════════════════════════════════════════════════════════╝
"""
import datetime
import json
import threading

from PyQt6.QtCore import QObject, QTimer, pyqtSignal
from PyQt6.QtGui import QFont, QTextCursor
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPlainTextEdit, QLineEdit,
    QPushButton, QFrame, QComboBox, QCheckBox, QMessageBox
)

from config.settings import T, FONT_MONO, OLLAMA_MODEL
from engines.ollama_client import OllamaClient, ToolsUnsupported
from engines import detective
from .vision import Sources
from PyQt6.QtWidgets import QSplitter


def format_tool_event(name, args, outcome=None):
    """One compact transcript block for a tool call and its result."""
    try:
        args_txt = json.dumps(args or {}, ensure_ascii=False)
    except Exception:
        args_txt = str(args)
    if outcome is None:
        body = "[not executed: tool-call limit reached]"
    else:
        body = getattr(outcome, "text", None) or str(outcome)
    if len(body) > 1400:
        body = body[:1400] + "…"
    return f"\n[TOOL] {name}({args_txt[:180]})\n{body}\n"


def format_resource_status(status):
    """One-line RAM/GPU summary for the AI panel."""
    if status is None:
        return "RESOURCES  ·  status unavailable"
    free = "—" if status.ram_free_mb is None else f"{status.ram_free_mb} MB"
    need = "—" if status.ram_required_mb is None else f"{status.ram_required_mb} MB"
    vram = "—" if status.vram_free_mb is None else f"{status.vram_free_mb} MB"
    mode = status.mode
    if status.installed is False or (
            status.loaded is None and status.installed is None):
        mode = "—"
    parts = [
        f"RAM FREE {free} / NEED {need}",
        f"VRAM FREE {vram}",
        f"MODE {mode}",
    ]
    if status.blocked:
        parts.append("BLOCKED")
    if status.installed is False:
        parts.append("MODEL NOT INSTALLED")
    elif status.loaded is None and status.installed is None:
        parts.append("OLLAMA OFFLINE")
    return "RESOURCES  ·  " + "  ·  ".join(parts)


# ── Qt signal bridge so Ollama threads can safely update the UI ───────────────
class _Bridge(QObject):
    token   = pyqtSignal(str)
    done    = pyqtSignal()
    failed  = pyqtSignal(str)
    status  = pyqtSignal(bool, str)
    models  = pyqtSignal(list)
    unloaded = pyqtSignal(str, bool)
    resources = pyqtSignal(object)
    tool = pyqtSignal(str)


class AIPanel(QWidget):
    sourcesChanged = pyqtSignal(list)
    _discard_stream = False

    def __init__(self, parent=None):
        super().__init__(parent)
        self.client = OllamaClient()
        self.bridge = _Bridge()
        self._last_result = None
        self._busy = False
        self._online = False
        self._context = {}           # similar / previous / case_rows für die Beweisliste
        self._verify_ev = None       # aktive Beweisliste, gegen die die Antwort geprüft wird
        self._answer_start = 0
        self._status_seq = 0         # discard stale resource checks

        self.bridge.token.connect(self._append_token)
        self.bridge.done.connect(self._on_done)
        self.bridge.failed.connect(self._on_failed)
        self.bridge.status.connect(self._on_status)
        self.bridge.models.connect(self._on_models)
        self.bridge.unloaded.connect(self._on_unloaded)
        self.bridge.resources.connect(self._on_resources)
        self.bridge.tool.connect(self._on_tool_event)

        self._build()
        self._resource_timer = QTimer(self)
        self._resource_timer.setInterval(30_000)
        self._resource_timer.timeout.connect(self._periodic_refresh)
        self._resource_timer.start()
        # probe on startup
        threading.Thread(target=self._probe_worker, daemon=True).start()

    # ─── UI ──────────────────────────────────────────────────────────
    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)

        # Header bar
        hdr_row = QHBoxLayout()
        title = QLabel("▸  SENTINEL-F · AI ANALYST (OLLAMA · LOCAL)")
        title.setObjectName("SectionHeader")
        hdr_row.addWidget(title)
        hdr_row.addStretch(1)

        # Status dot
        self.lbl_status = QLabel("◉  probing…")
        self.lbl_status.setStyleSheet(
            f"color:{T['text_mute']}; font-size:9pt; letter-spacing:1.5px;"
            f"font-family:'{FONT_MONO}',monospace;"
        )
        hdr_row.addWidget(self.lbl_status)
        root.addLayout(hdr_row)

        # Config strip
        cfg_frame = QFrame()
        cfg_frame.setObjectName("Card")
        cfg_lay = QHBoxLayout(cfg_frame)
        cfg_lay.setContentsMargins(10, 8, 10, 8)
        cfg_lay.setSpacing(10)

        lbl_model = QLabel("MODEL")
        lbl_model.setStyleSheet(f"color:{T['text_dim']}; font-size:9pt; letter-spacing:2px;")
        cfg_lay.addWidget(lbl_model)

        self.cb_model = QComboBox()
        self.cb_model.setEditable(True)
        self.cb_model.addItem(OLLAMA_MODEL)
        self.cb_model.setMinimumWidth(320)
        self.cb_model.currentIndexChanged.connect(self._refresh_resources)
        self.cb_model.lineEdit().editingFinished.connect(self._refresh_resources)
        cfg_lay.addWidget(self.cb_model)

        self.btn_probe = QPushButton("PROBE")
        self.btn_probe.clicked.connect(
            lambda: threading.Thread(target=self._probe_worker, daemon=True).start()
        )
        cfg_lay.addWidget(self.btn_probe)

        cfg_lay.addStretch(1)

        self.btn_detective = QPushButton("DETECTIVE")
        self.btn_detective.setObjectName("PrimaryBtn")
        self.btn_detective.setToolTip("Evidence-linked incident narrative – every statement cites a finding.\n"
                                        "Works offline (rule-based) and with the local model (verified).")
        self.btn_detective.clicked.connect(self.run_detective)
        self.btn_detective.setEnabled(False)
        cfg_lay.addWidget(self.btn_detective)

        self.btn_analyze = QPushButton("RUN SECOND-OPINION")
        self.btn_analyze.setObjectName("PrimaryBtn")
        self.btn_analyze.clicked.connect(self._run_analysis)
        self.btn_analyze.setEnabled(False)
        cfg_lay.addWidget(self.btn_analyze)

        self.btn_clear = QPushButton("CLEAR")
        self.btn_clear.clicked.connect(self._clear_output)
        cfg_lay.addWidget(self.btn_clear)

        self.btn_unload = QPushButton("UNLOAD")
        self.btn_unload.setToolTip(
            "Remove the local model from RAM and GPU now.\n"
            "It reloads automatically on the next AI run."
        )
        self.btn_unload.clicked.connect(self._unload_model)
        cfg_lay.addWidget(self.btn_unload)

        self.chk_tools = QCheckBox("TOOLS")
        self.chk_tools.setChecked(False)
        self.chk_tools.setToolTip(
            "Let a tool-capable local model inspect the current file with "
            "read-only tools: file info, hex, strings, byte search, entropy, "
            "scored findings, PE summary.\n"
            "No network, no writes, no shell, no other paths. Tool text is "
            "untrusted evidence.\n"
            "Needs a model with tool support, for example llama3.1, qwen2.5 "
            "or mistral-nemo. The default phi3 model does not support tools."
        )
        self.chk_tools.setEnabled(False)
        cfg_lay.addWidget(self.chk_tools)

        root.addWidget(cfg_frame)

        self.lbl_guard = QLabel(
            "RESOURCE GUARD  ·  RAM check for a new model load  ·  capped answer  ·  "
            "UNLOAD frees the model"
        )
        self.lbl_guard.setWordWrap(True)
        self.lbl_guard.setStyleSheet(
            f"color:{T['text_dim']}; font-size:8pt; letter-spacing:0.5px;"
        )
        self.lbl_guard.setToolTip(
            "The local model runs in Ollama. SENTINEL-F checks free RAM before "
            "Ollama loads a model. The limit follows the model size plus 512 MB; "
            "DGKN_OLLAMA_MIN_FREE_RAM_MB raises it. An already loaded model "
            "is neither blocked nor moved to the CPU. Answers are limited to "
            "512 tokens. Ollama unloads the model after 2 minutes idle; UNLOAD "
            "frees it immediately. Below 128 MB free NVIDIA VRAM a new model "
            "runs on the CPU. Set DGKN_OLLAMA_NUM_GPU=0 to keep it off the GPU."
        )
        root.addWidget(self.lbl_guard)

        self.lbl_resources = QLabel("RESOURCES  ·  checking free RAM and GPU …")
        self.lbl_resources.setWordWrap(True)
        self.lbl_resources.setStyleSheet(
            f"color:{T['text_dim']}; font-size:9pt; font-weight:bold;"
            "letter-spacing:0.5px;"
        )
        root.addWidget(self.lbl_resources)

        # Output transcript
        self.txt = QPlainTextEdit()
        self.txt.setReadOnly(True)
        self.txt.setFont(QFont(FONT_MONO, 10))
        self.txt.setPlaceholderText(
            " SENTINEL-F standing by.\n"
            " ▸  Load a file & run a forensic analysis, then press "
            "'RUN SECOND-OPINION' to have the local AI review the findings.\n"
            " ▸  Or use the chat box below for freeform forensic questions."
        )
        split = QSplitter()
        split.addWidget(self.txt)
        self.sources = Sources()
        self.sourcesChanged.connect(self.sources.bind)
        split.addWidget(self.sources)
        split.setSizes([720, 280])
        split.setStretchFactor(0, 1)
        root.addWidget(split, stretch=1)

        # Chat input
        input_frame = QFrame()
        input_frame.setObjectName("Card")
        il = QHBoxLayout(input_frame)
        il.setContentsMargins(8, 6, 8, 6)
        il.setSpacing(6)

        prompt_label = QLabel("▸")
        prompt_label.setStyleSheet(
            f"color:{T['accent']}; font-size:12pt; font-weight:bold;"
        )
        il.addWidget(prompt_label)

        self.review = QComboBox()
        self.review.addItems(["Review…", "Three perspectives", "Timeline", "False positives", "Evidence gaps"])
        self.review.activated.connect(self._review)
        self.review.setToolTip("Runs the selected review on the configured Ollama model using numbered evidence")
        il.addWidget(self.review)
        self.input = QLineEdit()
        self.input.setPlaceholderText("Ask SENTINEL-F anything about the current file or forensics …")
        self.input.returnPressed.connect(self._send_chat)
        il.addWidget(self.input, stretch=1)

        self.btn_send = QPushButton("SEND")
        self.btn_send.setObjectName("PrimaryBtn")
        self.btn_send.clicked.connect(self._send_chat)
        il.addWidget(self.btn_send)

        root.addWidget(input_frame)

    # ─── Probe ───────────────────────────────────────────────────────
    def _probe_worker(self):
        try:
            self.bridge.status.emit(False, "probing…")
            ok, info = self.client.probe(timeout=3)
            self.bridge.status.emit(ok, info)
            if ok:
                self.bridge.models.emit(self.client.list_models())
        except RuntimeError:          # Fenster wurde inzwischen geschlossen
            pass

    def _on_status(self, ok, info):
        self._online = ok and "NOT installed" not in info
        if ok:
            self.lbl_status.setText(f"◉  ONLINE  ·  {info}")
            self.lbl_status.setStyleSheet(
                f"color:{T['ok']}; font-size:9pt; letter-spacing:1.5px; font-weight:bold;"
                f"font-family:'{FONT_MONO}',monospace;"
            )
        else:
            self.lbl_status.setText("OFFLINE  ·  OLLAMA NOT REACHED")
            self.lbl_status.setToolTip(f"{info}\nStart Ollama with: ollama serve")
            self.lbl_status.setStyleSheet(
                f"color:{T['err']}; font-size:9pt; letter-spacing:1.5px; font-weight:bold;"
                f"font-family:'{FONT_MONO}',monospace;"
            )
            if "probing" not in info.lower():
                self._show_resources_offline(info)
        # find parent main window to update dashboard card
        self._bubble_status(ok, info)

    def _bubble_status(self, ok, info):
        # find DashboardView through parent chain
        parent = self.parent()
        while parent is not None:
            if hasattr(parent, "dashboard"):
                try:
                    parent.dashboard.set_ollama_status(ok, info)
                except Exception:
                    pass
                break
            parent = parent.parent()

    def _on_models(self, models):
        current = self.cb_model.currentText()
        self.cb_model.blockSignals(True)
        try:
            self.cb_model.clear()
            if models:
                self.cb_model.addItems(models)
            if current and current not in models:
                self.cb_model.addItem(current)
                self.cb_model.setCurrentText(current)
        finally:
            self.cb_model.blockSignals(False)
        self._refresh_resources()

    def showEvent(self, event):
        super().showEvent(event)
        self._refresh_resources()

    # ─── Resource status ─────────────────────────────────────────────
    def _periodic_refresh(self):
        if self.isVisible() and self._online and not self._busy:
            self._refresh_resources()

    def _refresh_resources(self, *_args):
        """Read RAM, GPU and model state without blocking the UI."""
        if self._busy:
            return
        model = self.cb_model.currentText().strip() or OLLAMA_MODEL
        self._status_seq += 1
        seq = self._status_seq
        self.lbl_resources.setText("RESOURCES  ·  checking free RAM, GPU and model …")
        self.lbl_resources.setStyleSheet(
            f"color:{T['text_dim']}; font-size:9pt; font-weight:bold;"
            "letter-spacing:0.5px;"
        )
        self.lbl_resources.setToolTip(
            "The guard reads free RAM, NVIDIA memory and the loaded model state."
        )
        host = self.client.host

        def worker():
            try:
                status = OllamaClient(host, model).guard_status()
            except Exception:
                status = None
            if seq != self._status_seq:
                return
            try:
                self.bridge.resources.emit((seq, status))
            except RuntimeError:       # window closed while the check ran
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _on_resources(self, payload):
        if not payload:
            return
        seq, status = payload
        if seq != self._status_seq:
            return
        current = self.cb_model.currentText().strip() or OLLAMA_MODEL
        if status is not None and status.model != current:
            return

        self.lbl_resources.setText(format_resource_status(status))
        if status is None:
            color = T["text_dim"]
            tip = "Could not read free RAM or GPU memory."
        else:
            if status.blocked:
                color = T["err"]
            elif status.installed is False or (
                    status.loaded is None and status.installed is None):
                color = T["text_dim"]
            elif status.mode in ("CPU", "GPU+CPU"):
                color = T["warn"]
            elif status.mode == "GPU":
                color = T["ok"]
            else:
                color = T["text_dim"]
            tip = status.reason
            if status.ram_detail and status.ram_required_mb is not None:
                tip += (f"\nRAM need: {status.ram_required_mb} MB "
                        f"({status.ram_detail}).")
            tip += f"\nChecked: {datetime.datetime.now().strftime('%H:%M:%S')}"
        self.lbl_resources.setStyleSheet(
            f"color:{color}; font-size:9pt; font-weight:bold;"
            "letter-spacing:0.5px;"
        )
        self.lbl_resources.setToolTip(tip)

    def _show_resources_offline(self, info):
        self._status_seq += 1
        self.lbl_resources.setText(
            "RESOURCES  ·  OLLAMA OFFLINE  ·  RAM and GPU are not checked"
        )
        self.lbl_resources.setStyleSheet(
            f"color:{T['text_dim']}; font-size:9pt; font-weight:bold;"
            "letter-spacing:0.5px;"
        )
        self.lbl_resources.setToolTip(f"{info}\nStart Ollama with: ollama serve")

    # ─── Result ingestion ────────────────────────────────────────────
    def refresh_sources(self):
        try:
            rows = self.evidence() if (self._last_result or {}).get("ok") else []
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            # Incomplete legacy reports can still be opened in Analysis.
            rows = []
            self.txt.appendPlainText("Source index unavailable for this report.")
        if self.sources.items and self.sources.items != rows:
            self._change_report()
        self.sourcesChanged.emit(rows)

    def _change_report(self):
        self._discard_stream = self._busy
        self._verify_ev = None
        self.txt.clear()

    def load_result(self, result):
        self._change_report()
        self._last_result = result
        self._context = {}
        self.refresh_sources()
        self.btn_analyze.setEnabled(bool(result and result.get("ok")))
        self.btn_detective.setEnabled(bool(result and result.get("ok")))
        self._sync_tools()

    def _sync_tools(self):
        result = self._last_result or {}
        if result.get("history"):
            self.chk_tools.setChecked(False)
        self.chk_tools.setEnabled(bool(result.get("ok") and not result.get("history") and not self._busy))

    def set_context(self, similar=None, previous=None, case_rows=None):
        """Vom Hauptfenster: ähnliche/frühere Dateien und Fall-Geschwister als zusätzliche Belege."""
        self._context.update({k: v for k, v in (("similar", similar), ("previous", previous),
                                                ("case_rows", case_rows)) if v is not None})

        self.refresh_sources()

    def evidence(self):
        return detective.build_evidence(self._last_result or {}, **self._context)

    def reset(self):
        self._change_report()
        self._last_result = None
        self._context = {}
        self.refresh_sources()
        self.btn_analyze.setEnabled(False)
        self.btn_detective.setEnabled(False)
        self.chk_tools.setChecked(False)
        self.chk_tools.setEnabled(False)

    # ─── Detektiv ────────────────────────────────────────────────────
    def run_detective(self):
        if self._busy or not (self._last_result and self._last_result.get("ok")):
            return
        ev = self.evidence()
        name = (self._last_result.get("file") or {}).get("name", "?")
        self._write_system(f"─── DETECTIVE  ·  {name}  ·  {len(ev)} evidence items  · "
                           f"{datetime.datetime.now().strftime('%H:%M:%S')}  ────────")
        self._write_evidence(ev)
        if not self._online:
            text = detective.narrative(ev, lang="de")
            annotated, summary, _v = detective.annotate(text, ev)
            self.txt.appendPlainText("NARRATIVE (offline · rule-based · deterministic):\n")
            self.txt.appendPlainText(annotated)
            self.txt.appendPlainText(f"\n✔ {summary}\n")
            return
        self._stream_llm(detective.llm_prompt(ev), ev, header="NARRATIVE (local model · verified):\n")

    def _write_evidence(self, ev):
        self.txt.appendPlainText("EVIDENCE:")
        for e in ev:
            self.txt.appendPlainText(f" [{e['id']}] {e['kind']:<8} {e['text']}")
        self.txt.appendPlainText("")

    def _review(self, index):
        self.review.setCurrentIndex(0)
        if not index or self._busy:
            return
        if not self._online or not (self._last_result or {}).get("ok"):
            QMessageBox.information(self, "Review", "Load a result and connect Ollama first.")
            return
        ev = self.evidence()
        jobs = [
            ("Chronology", "Order observable facts by time. Distinguish collection time from event time. Flag gaps."),
            ("Alternative explanations", "Challenge the verdict. Identify benign explanations and contrary evidence."),
            ("Coverage", "State evidence limitations, missing data and which conclusions remain uncertain."),
        ]
        if index != 1:
            jobs = [jobs[index-2]]
        self._write_evidence(ev)
        prompts = [(name, detective.llm_prompt(ev, task)) for name, task in jobs]
        self._stream_llm(prompts, ev, "EVIDENCE REVIEW  ·  one local model  ·  separate prompts")

    def _stream_llm(self, prompt, ev, header=""):
        model = self.cb_model.currentText().strip() or OLLAMA_MODEL
        self.client.model = model
        self._refresh_resources()
        if header:
            self.txt.appendPlainText(header)
        self._verify_ev = ev
        self.txt.moveCursor(QTextCursor.MoveOperation.End)
        self._answer_start = len(self.txt.toPlainText())
        self._busy = True
        for b in (self.btn_analyze, self.btn_send, self.btn_detective,
                  self.btn_unload, self.chk_tools):
            b.setEnabled(False)

        def worker():
            try:
                for name, task in (prompt if isinstance(prompt, list) else [("", prompt)]):
                    if name:
                        self.bridge.token.emit(f"\n\n── {name} ──\n")
                    self.client._generate_stream(task, system=detective.SYSTEM,
                                                 on_token=lambda t: self.bridge.token.emit(t))
                self.bridge.done.emit()
            except Exception as e:
                self.bridge.failed.emit(str(e))
        threading.Thread(target=worker, daemon=True).start()

    # ─── Actions ─────────────────────────────────────────────────────
    def _run_analysis(self):
        if self._busy:
            return
        if not self._last_result or not self._last_result.get("ok"):
            QMessageBox.information(self, "AI Analysis",
                "Run a forensic analysis first.")
            return
        model = self.cb_model.currentText().strip() or OLLAMA_MODEL
        self.client.model = model

        self._write_system(
            f"─── SENTINEL-F SECOND-OPINION  ·  {model} "
            f"·  {datetime.datetime.now().strftime('%H:%M:%S')}  ────────"
        )
        self._refresh_resources()
        self._busy = True
        self.btn_analyze.setEnabled(False)
        self.btn_send.setEnabled(False)
        self.btn_unload.setEnabled(False)
        self.chk_tools.setEnabled(False)

        def worker():
            try:
                self.client.analyze_report(
                    file_kind = self._last_result.get("kind", "unknown"),
                    file_info = self._last_result.get("file", {}),
                    heuristic_result = self._last_result.get("score", {}),
                    on_token  = lambda t: self.bridge.token.emit(t),
                )
                self.bridge.done.emit()
            except Exception as e:
                self.bridge.failed.emit(str(e))

        threading.Thread(target=worker, daemon=True).start()

    def _send_chat(self):
        if self._busy:
            return
        text = self.input.text().strip()
        if not text:
            return
        self.input.clear()
        model = self.cb_model.currentText().strip() or OLLAMA_MODEL
        self.client.model = model

        self._write_user(text)

        # Mit geladenem Befund: read-only Tools oder die geprüfte Beweisliste
        if (self._last_result and self._last_result.get("ok")
                and self.chk_tools.isChecked()):
            self._run_agent_chat(text)
            return
        self._write_system_inline("▸ SENTINEL-F: ")
        if self._last_result and self._last_result.get("ok"):
            ev = self.evidence()
            self._stream_llm(detective.llm_prompt(ev, question=text), ev)
            return
        context = ""
        if self._last_result and self._last_result.get("ok"):
            fi = self._last_result.get("file", {})
            sc = self._last_result.get("score", {})
            th = self._last_result.get("threat") or {}
            context = (
                f"[context: current file = {fi.get('name','?')}, "
                f"kind={self._last_result.get('kind','?')}, "
                f"heuristic_score={sc.get('score','?')}/100 ({sc.get('level','?')}), "
                f"threat_areas={', '.join(th.get('families') or []) or 'none'}, "
                f"top_signal={th.get('headline','-')}]\n\n"
            )
        full_prompt = context + text

        self._refresh_resources()
        self._busy = True
        self.btn_analyze.setEnabled(False)
        self.btn_send.setEnabled(False)
        self.btn_unload.setEnabled(False)
        self.chk_tools.setEnabled(False)

        def worker():
            try:
                self.client.chat(full_prompt, on_token=lambda t: self.bridge.token.emit(t))
                self.bridge.done.emit()
            except Exception as e:
                self.bridge.failed.emit(str(e))
        threading.Thread(target=worker, daemon=True).start()

    def _run_agent_chat(self, question):
        """Chat with the local model and its read-only forensic tools."""
        if (self._last_result or {}).get("history"):
            return
        if self._busy or not (self._last_result and self._last_result.get("ok")):
            return
        model = self.cb_model.currentText().strip() or OLLAMA_MODEL
        self.client.model = model
        from core.agent import run_agent

        self._write_system(
            f"─── LOCAL AGENT  ·  {model}  ·  read-only tools  ·  "
            f"{datetime.datetime.now().strftime('%H:%M:%S')}  ────────"
        )
        self._refresh_resources()
        self._busy = True
        for b in (self.btn_analyze, self.btn_send, self.btn_detective,
                  self.btn_unload, self.chk_tools):
            b.setEnabled(False)

        result = self._last_result

        def worker():
            try:
                run_agent(
                    self.client, question, result,
                    on_token=lambda t: self.bridge.token.emit(t),
                    on_tool=lambda n, a, o: self.bridge.tool.emit(
                        format_tool_event(n, a, o)),
                )
                self.bridge.done.emit()
            except ToolsUnsupported as exc:
                self.bridge.tool.emit(f"\n[TOOLS] {exc}\n")
                self.bridge.failed.emit(
                    "Tool calls are unavailable for this model. Uncheck TOOLS "
                    "to ask without tools, or select llama3.1 / qwen2.5."
                )
            except Exception as exc:
                self.bridge.failed.emit(str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _on_tool_event(self, text):
        if self._discard_stream:
            return
        self.txt.appendPlainText(text)

    def _unload_model(self):
        if self._busy:
            return
        self._busy = True
        for b in (self.btn_analyze, self.btn_send, self.btn_detective,
                  self.btn_unload, self.chk_tools):
            b.setEnabled(False)

        def worker():
            try:
                self.client.unload()
                self.bridge.unloaded.emit(
                    "Selected model unloaded. Its RAM and GPU memory are free.", True)
            except Exception as e:
                self.bridge.unloaded.emit(f"Unload failed: {e}", False)

        threading.Thread(target=worker, daemon=True).start()

    def _on_unloaded(self, message, ok):
        self._set_idle()
        prefix = "[GUARD] " if ok else "[ERROR] "
        self.txt.appendPlainText(f"\n{prefix}{message}\n")

    def _clear_output(self):
        self.txt.clear()

    # ─── Output helpers ──────────────────────────────────────────────
    def _append_token(self, text):
        if self._discard_stream:
            return
        self.txt.moveCursor(QTextCursor.MoveOperation.End)
        self.txt.insertPlainText(text)
        self.txt.moveCursor(QTextCursor.MoveOperation.End)

    def _write_system(self, text):
        self.txt.appendPlainText("")
        self.txt.appendPlainText(text)
        self.txt.appendPlainText("")

    def _write_system_inline(self, text):
        self.txt.appendPlainText("")
        self.txt.moveCursor(QTextCursor.MoveOperation.End)
        self.txt.insertPlainText(text)

    def _write_user(self, text):
        self.txt.appendPlainText("")
        self.txt.appendPlainText(
            f"▸ YOU: {text}"
        )

    def _set_idle(self):
        self._discard_stream = False
        self._busy = False
        self.btn_analyze.setEnabled(bool(self._last_result and self._last_result.get("ok")))
        self.btn_detective.setEnabled(bool(self._last_result and self._last_result.get("ok")))
        self.btn_send.setEnabled(True)
        self.btn_unload.setEnabled(True)
        self._sync_tools()
        self._refresh_resources()

    def _on_done(self):
        if self._discard_stream:
            self._set_idle()
            return
        self._set_idle()
        if self._verify_ev is not None:
            answer = self.txt.toPlainText()[self._answer_start:]
            annotated, summary, v = detective.annotate(answer, self._verify_ev)
            self._verify_ev = None
            if any(not ok for _s, ok, _i in v["sentences"]):
                self.txt.appendPlainText("\nCITATION CHECK (⚠ = missing or unknown reference, factual accuracy requires review):")
                self.txt.appendPlainText(annotated)
            self.txt.appendPlainText(f"\n✔ {summary}")
        self.txt.appendPlainText("")
        self.txt.appendPlainText("─── END ───────────────────────────────────────────────")
        self.txt.appendPlainText("")

    def _on_failed(self, err):
        if self._discard_stream:
            self._set_idle()
            return
        self._verify_ev = None
        self._set_idle()
        self.txt.appendPlainText(f"\n[ERROR] {err}\n")
