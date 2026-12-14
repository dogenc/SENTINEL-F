"""
╔══════════════════════════════════════════════════════════════╗
║          DASHBOARD VIEW                                      ║
║  Mission header · 3D globe · manipulation gauge · stat tiles ║
╚══════════════════════════════════════════════════════════════╝
"""
import base64
import json
from pathlib import Path

from PyQt6.QtCore import Qt, QUrl, QRectF, QTimer
from PyQt6.QtGui import QPainter, QColor, QPen, QBrush
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QFrame,
    QScrollArea, QStackedWidget, QPushButton,
)

try:
    from PyQt6.QtWebEngineWidgets import QWebEngineView
    from PyQt6.QtWebEngineCore import QWebEngineSettings
    WEB_OK = True
except ImportError:
    WEB_OK = False

from config.settings import (
    T, CESIUM_ION_TOKEN, MAPTILER_KEY, RESOURCE_DIR, FONT_MONO, FONT_MONO_ALT,
    APP_CODENAME
)
from .globe import EarthGlobe
from .vision import EvidenceGraph
from PyQt6.QtWidgets import QTabWidget
from .widgets import (
    LiveClock, ScoreGauge, StatCard, MiniBar, SeverityPill, Chip, PulseDot,
    tint
)


class _GaugePanel(QFrame):
    """Panel behind the gauge — painted corner marks like an instrument."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Panel")

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(T['border_hot']), 1))
        w, h, s = self.width(), self.height(), 10
        for x, y, dx, dy in ((0, 0, 1, 1), (w - 1, 0, -1, 1),
                             (0, h - 1, 1, -1), (w - 1, h - 1, -1, -1)):
            p.drawLine(x, y, x + dx * s, y)
            p.drawLine(x, y, x, y + dy * s)
        p.end()


class DashboardView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("DashboardView")
        self._last_result = None
        self._build()

    # ─── UI ────────────────────────────────────────────────────────────
    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(11)

        root.addWidget(self._build_header())

        # Main grid: assessment | globe
        grid_wrap = QHBoxLayout()
        grid_wrap.setSpacing(11)
        grid_wrap.addWidget(self._build_assessment())
        self.views = QTabWidget()
        self.views.setDocumentMode(True)
        self.views.setStyleSheet("QTabBar::tab { background:#0b1c2a; color:#aecadb; padding:8px 18px; }"
                                 "QTabBar::tab:selected { background:#123647; color:#7efaff; border-bottom:2px solid #35e5ff; }")
        self.graph = EvidenceGraph()
        self.views.addTab(self.graph, "Evidence Graph")
        self.views.addTab(self._build_globe(), "Geo · Globe")
        grid_wrap.addWidget(self.views, stretch=1)
        root.addLayout(grid_wrap, stretch=1)

        self.stats = self._build_stats()
        root.addLayout(self.stats)
        self._compact = False

    def set_compact(self, compact):
        """Fit the dashboard to the available viewport on scaled displays."""
        if compact == self._compact:
            return
        self._compact = compact
        self.clock.setVisible(not compact)
        columns = 3 if compact else 6
        for i, card in enumerate(self.stat_cards):
            self.stats.setColumnStretch(i, int(i < columns))
            self.stats.addWidget(card, i // columns, i % columns)

    def _build_header(self):
        header = QFrame()
        header.setObjectName("Panel")
        header.setMinimumHeight(84)
        header_l = QHBoxLayout(header)
        header_l.setContentsMargins(16, 8, 16, 8)
        header_l.setSpacing(18)

        left_col = QVBoxLayout()
        left_col.setSpacing(1)
        l1 = QLabel("DGKN@LABS   /   VISION")
        l1.setObjectName("CardTitle")
        l2 = QLabel(f"▶ {APP_CODENAME}  ·  Evidence overview")
        l2.setStyleSheet(
            f"color:{T['accent']}; font-size:12pt; font-weight:bold; letter-spacing:2px;"
            f"font-family:'{FONT_MONO}','{FONT_MONO_ALT}',monospace;"
        )
        l3 = QLabel("Recorded data  /  Assessments  /  Case context")
        l3.setStyleSheet(f"color:{T['text_mute']}; font-size:8pt; letter-spacing:2px;")
        left_col.addWidget(l1)
        left_col.addWidget(l2)
        left_col.addWidget(l3)
        header_l.addLayout(left_col, stretch=0)

        header_l.addStretch(1)

        # Live posture chips
        chips = QVBoxLayout()
        chips.setSpacing(4)
        row1 = QHBoxLayout()
        row1.setSpacing(6)
        self.chip_sandbox = Chip("SANDBOX · ISOLATED", "ok")
        self.chip_network = Chip("NET · BLOCKED", "ok")
        row1.addWidget(self.chip_sandbox)
        row1.addWidget(self.chip_network)
        row2 = QHBoxLayout()
        row2.setSpacing(6)
        self.chip_scope = Chip("SCOPE · FILE", "cyan")
        self.chip_ai = Chip("AI · PROBING", "mute")
        row2.addWidget(self.chip_scope)
        row2.addWidget(self.chip_ai)
        chips.addLayout(row1)
        chips.addLayout(row2)
        chips_w = QWidget()
        chips_w.setLayout(chips)
        header_l.addWidget(chips_w)

        self.clock = LiveClock(self)
        header_l.addWidget(self.clock)
        return header

    def _build_assessment(self):
        left_panel = _GaugePanel()
        left_panel.setMinimumWidth(330)
        left_panel.setMaximumWidth(372)

        lp_lay = QVBoxLayout(left_panel)
        lp_lay.setContentsMargins(12, 10, 12, 10)
        lp_lay.setSpacing(8)

        hdr_row = QHBoxLayout()
        hdr = QLabel("▸  MANIPULATION ASSESSMENT")
        hdr.setObjectName("SectionHeader")
        hdr_row.addWidget(hdr)
        hdr_row.addStretch(1)
        lp_lay.addLayout(hdr_row)

        self.gauge = ScoreGauge(size=236)
        lp_lay.addWidget(self.gauge, alignment=Qt.AlignmentFlag.AlignCenter)

        self.lbl_verdict = QLabel("—  AWAITING FILE INPUT  —")
        self.lbl_verdict.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_verdict.setMinimumHeight(30)
        self._verdict_style(T['text_dim'])
        lp_lay.addWidget(self.lbl_verdict)

        # Signal mix bars
        mix_hdr = QLabel("▸  SIGNAL MIX")
        mix_hdr.setObjectName("SectionHeader")
        lp_lay.addWidget(mix_hdr)

        self._mix_rows = {}
        mix = QFrame()
        mix.setObjectName("Card")
        mix_l = QVBoxLayout(mix)
        mix_l.setContentsMargins(10, 8, 10, 8)
        mix_l.setSpacing(5)
        for key, label, color in (("crit", "CRITICAL", T['crit']),
                                  ("warn", "WARN", T['warn']),
                                  ("info", "INFO", T['info']),
                                  ("ok",  "OK",   T['ok'])):
            row = QHBoxLayout()
            row.setSpacing(8)
            lbl = QLabel(label)
            lbl.setStyleSheet(
                f"color:{color}; font-size:8pt; font-weight:bold; letter-spacing:1px; background:transparent;"
            )
            lbl.setFixedWidth(66)
            bar = MiniBar(0, 1, color)
            val = QLabel("0")
            val.setStyleSheet(
                f"color:{T['text_dim']}; font-size:8pt; background:transparent;"
            )
            val.setFixedWidth(28)
            val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row.addWidget(lbl)
            row.addWidget(bar, stretch=1)
            row.addWidget(val)
            mix_l.addLayout(row)
            self._mix_rows[key] = (bar, val)
        lp_lay.addWidget(mix)

        # Top signals
        sig_hdr = QLabel("▸  TOP SIGNALS")
        sig_hdr.setObjectName("SectionHeader")
        lp_lay.addWidget(sig_hdr)

        self.findings_frame = QFrame()
        self.findings_frame.setStyleSheet("background: transparent;")
        self.findings_layout = QVBoxLayout(self.findings_frame)
        self.findings_layout.setContentsMargins(0, 0, 0, 0)
        self.findings_layout.setSpacing(6)
        self._empty_findings_label()

        scroll = QScrollArea()
        scroll.setWidget(self.findings_frame)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setStyleSheet("background: transparent;")
        lp_lay.addWidget(scroll, stretch=1)
        return left_panel

    def _build_globe(self):
        center_panel = QFrame()
        center_panel.setObjectName("Panel")
        cp_lay = QVBoxLayout(center_panel)
        cp_lay.setContentsMargins(12, 10, 12, 10)
        cp_lay.setSpacing(8)

        head = QHBoxLayout()
        globe_hdr = QLabel("▸  EARTH")
        globe_hdr.setObjectName("SectionHeader")
        head.addWidget(globe_hdr)
        head.addStretch(1)
        self.chip_geo = Chip("GEO · IDLE", "mute")
        head.addWidget(self.chip_geo)
        cp_lay.addLayout(head)

        # Always draw the local sphere first. WebEngine can import successfully
        # even when its child renderer cannot start on this machine.
        self.maps = QStackedWidget()
        self.geo = EarthGlobe()
        self.maps.addWidget(self.geo)
        cp_lay.addWidget(self.maps, stretch=1)
        self.web = None
        self._probe = QTimer(self)
        self._probe.setInterval(350)
        self._probe.timeout.connect(self._check_web)
        self._timeout = QTimer(self)
        self._timeout.setSingleShot(True)
        self._timeout.timeout.connect(self._offline)
        self.web_button = QPushButton("Online 3D")
        self.web_button.setToolTip("Load Cesium and online map tiles")
        self.web_button.clicked.connect(self._toggle_map)
        self.web_button.setVisible(WEB_OK)
        head.addWidget(self.web_button)
        return center_panel

    def _toggle_map(self):
        if self.web is not None:
            self._offline(failed=False)
            return
        try:
            self.web = QWebEngineView()
            self.maps.addWidget(self.web)
            self.web.settings().setAttribute(
                QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, True)
            self.web.loadFinished.connect(self._web_loaded)
            self.web.renderProcessTerminated.connect(self._web_terminated)
            self.web_button.setText("Cancel 3D")
            self._timeout.start(15000)
            self._load_globe()
        except (OSError, RuntimeError, ValueError):
            self._offline()

    def _web_loaded(self, ok):
        if self.sender() is not self.web:
            return
        if not ok:
            self._offline()
        else:
            self._probe.start()

    def _check_web(self):
        web = self.web
        if web is None:
            return

        def ready(state):
            if self.web is not web or not self._probe.isActive():
                return
            if state == "offline":
                self._offline()
            elif state == "ready":
                self._probe.stop()
                self._timeout.stop()
                self.maps.setCurrentWidget(web)
                self.web_button.setText("Offline")
                self._sync_points()

        web.page().runJavaScript("""
            window.__sentinelGlobe && window.drawRoute ? 'ready' :
            (window.drawRoute ? 'offline' : 'loading')
        """, ready)

    def _web_terminated(self, *_):
        if self.sender() is self.web:
            self._offline()

    def _offline(self, failed=True):
        self._probe.stop()
        self._timeout.stop()
        self.maps.setCurrentWidget(self.geo)
        self.web_button.setText("Retry 3D" if failed else "Online 3D")
        self.web_button.setToolTip("3D unavailable · Offline Earth is active" if failed
                                   else "Load Cesium and online map tiles")
        if self.web is not None:
            old, self.web = self.web, None
            self.maps.removeWidget(old)
            old.deleteLater()

    def _sync_points(self):
        if self.web is None or self.maps.currentWidget() is not self.web:
            return
        payload = json.dumps(self.geo.points, allow_nan=False)
        self.web.page().runJavaScript(f"window.drawRoute && drawRoute({payload});")

    def _build_stats(self):
        stat_grid = QGridLayout()
        stat_grid.setSpacing(10)

        self.card_file    = StatCard("FILE",   "—", "no file loaded")
        self.card_size    = StatCard("SIZE",   "—", "bytes / human-readable")
        self.card_type    = StatCard("TYPE",   "—", "detected category · magic")
        self.card_hash    = StatCard("SHA-256", "—", "cryptographic digest", color=T['cyan'])
        self.card_signals = StatCard("SIGNALS", "0", "heuristic findings", color=T['accent'])
        self.card_ai      = StatCard("OLLAMA", "…", "probing local AI", color=T['text_dim'])

        self.stat_cards = (self.card_file, self.card_size, self.card_type,
                           self.card_hash, self.card_signals, self.card_ai)
        for i, card in enumerate(self.stat_cards):
            for label in (card.lbl_value, card.lbl_sub):
                label.setMinimumWidth(1)
            stat_grid.addWidget(card, 0, i)
            stat_grid.setColumnStretch(i, 1)
        return stat_grid

    # ─── Helpers ──────────────────────────────────────────────────────
    def _verdict_style(self, color, hot=False):
        border = color if hot else T['border']
        self.lbl_verdict.setStyleSheet(
            f"color:{color}; font-size:9pt; letter-spacing:2.5px; padding:5px;"
            f"border-top:1px solid {border}; border-bottom:1px solid {border};"
            f"font-weight:bold; background:{tint(color, 16).name(QColor.NameFormat.HexArgb)};"
        )

    def _clear_findings_layout(self):
        while self.findings_layout.count():
            item = self.findings_layout.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()

    def _empty_findings_label(self):
        self._clear_findings_layout()
        lbl = QLabel(" No signals — run an analysis to populate this panel.")
        lbl.setWordWrap(True)
        lbl.setStyleSheet(
            f"color:{T['text_mute']}; font-size:9pt; padding:10px 4px; background:transparent;"
        )
        self.findings_layout.addWidget(lbl)
        self.findings_layout.addStretch(1)

    def _set_mix(self, counts):
        peak = max(list(counts.values()) + [1])
        for key, (bar, val) in self._mix_rows.items():
            n = counts.get(key, 0)
            bar.set_value(n, max(peak, 1))
            val.setText(str(n))

    # ─── Cesium globe loader ──────────────────────────────────────────
    def _load_globe(self):
        """
        Render the Cesium HTML template with tokens substituted, then write
        to a cached file and load via file:// URL. Loading via load() rather
        than setHtml() gives WebEngine a real origin, which is required for
        remote tile services (MapTiler, OSM, Cesium Ion) to work.
        """
        from config.settings import CACHE_DIR
        src = Path(RESOURCE_DIR) / "cesium_globe.html"
        out = Path(CACHE_DIR) / "cesium_globe.rendered.html"
        html = src.read_text(encoding="utf-8")
        html = html.replace("__CESIUM_TOKEN__", CESIUM_ION_TOKEN)
        html = html.replace("__MAPTILER_KEY__", MAPTILER_KEY)
        # Real Earth at Night texture, embedded so file:// can load it.
        tex = Path(RESOURCE_DIR) / "earth_night.jpg"
        if tex.is_file():
            data = base64.b64encode(tex.read_bytes()).decode("ascii")
            html = html.replace("__EARTH_NIGHT__", "data:image/jpeg;base64," + data)
        out.write_text(html, encoding="utf-8")
        self.web.load(QUrl.fromLocalFile(str(out.resolve())))

    # ─── Public API ───────────────────────────────────────────────────
    def set_ollama_status(self, ok, info):
        color = T['ok'] if ok else T['err']
        label = "ONLINE" if ok else "OFFLINE"
        sub = info
        if not ok:
            sub = "not running · ollama serve"
        self.card_ai.set_value(label, sub, color=color)
        self.chip_ai.set(("AI · ONLINE" if ok else "AI · OFFLINE"),
                        "ok" if ok else "err")

    def set_scope(self, text, tone="cyan"):
        self.chip_scope.set(f"SCOPE · {text}", tone)
        self.chip_geo.set(f"GEO · {text}" if text == "ROUTE" else "GEO · IDLE",
                            "warn" if text == "ROUTE" else "mute")

    def load_result(self, result):
        """result = dict from engines.run_forensic()"""
        self._last_result = result
        self.views.setCurrentIndex(0)
        self.geo.set_points([])
        self._sync_points()
        self.set_scope("FILE")

        fi = result.get("file") or {}
        self.card_file.set_value(
            (fi.get("name") or "—")[:24],
            (fi.get("path") or "")[-40:],
        )
        self.card_size.set_value(
            fi.get("size_h", "—"),
            f"{fi.get('size', 0):,} bytes" if fi.get("size") else "—",
        )

        magic = result.get("magic") or ("—", "—", "")
        self.card_type.set_value(
            result.get("kind", "—").upper(),
            f"{magic[0]}/{magic[1]}  ·  {magic[2][:24]}",
        )

        hashes = result.get("hashes") or {}
        sha = hashes.get("sha256", "—")
        self.card_hash.set_value(sha[:14] + "…", f"MD5 {hashes.get('md5','—')[:16]}…")

        score = result.get("score") or {}
        if score:
            self.gauge.set_score(score.get("score", 0),
                                 score.get("level", "—"),
                                 score.get("color", T['text_mute']))
            findings = score.get("findings") or []
            top_w = max([f.get("weight", 0) for f in findings] + [0])
            self.card_signals.set_value(
                str(score.get("total_signals", 0)),
                f"Top weight {round(top_w, 1)}",
                color=score.get("color", T['accent'])
            )
            verdict = score.get("level", "—")
            vcolor = score.get("color", T['text_dim'])
            th = result.get("threat") or {}
            self.lbl_verdict.setText(f" VERDICT  ·  {verdict} ")
            # Bereiche + Kernaussage als Tooltip: das Label ist schmal
            tip = []
            if th.get("families"):
                tip.append(" · ".join(th["families"]))
            if th.get("headline"):
                tip.append(th["headline"])
            self.lbl_verdict.setToolTip("\n".join(tip))
            self._verdict_style(vcolor, hot=(score.get("score", 0) >= 40))

            counts = {"crit": 0, "warn": 0, "info": 0, "ok": 0}
            for f in findings:
                sev = (f.get("severity") or "INFO").upper()
                key = {"CRIT": "crit", "WARN": "warn", "OK": "ok"}.get(sev, "info")
                counts[key] += 1
            self._set_mix(counts)
            self._populate_findings(score)
        else:
            self.gauge.reset()
            self.card_signals.set_value("0", "—")
            self.lbl_verdict.setText("—  ANALYSIS FAILED  —")
            self._set_mix({})
            self._empty_findings_label()

    def reset(self):
        self._last_result = None
        self.views.setCurrentIndex(0)
        self.geo.set_points([])
        self._sync_points()
        self.graph.bind([])
        self.set_scope("FILE")
        self.gauge.reset()
        for card, title, sub in [
            (self.card_file,   "—", "no file loaded"),
            (self.card_size,   "—", "bytes / human-readable"),
            (self.card_type,   "—", "detected category · magic"),
            (self.card_hash,   "—", "cryptographic digest"),
            (self.card_signals, "0", "heuristic findings"),
        ]:
            card.set_value(title, sub)
        self.lbl_verdict.setText("—  AWAITING FILE INPUT  —")
        self._verdict_style(T['text_dim'])
        self._set_mix({})
        self._empty_findings_label()

    # ─── Populate findings list ───────────────────────────────────────
    def _populate_findings(self, score):
        self._clear_findings_layout()
        findings = score.get("findings") or []
        if not findings:
            self._empty_findings_label()
            return

        findings = sorted(findings, key=lambda f: f.get("weight", 0), reverse=True)
        max_w = max(f.get("weight", 1) for f in findings) or 1

        for f in findings[:30]:
            sev = (f.get("severity") or "INFO").upper()
            sev_color = {
                "CRIT": T['err'], "WARN": T['warn'], "INFO": T['info'], "OK": T['ok'],
            }.get(sev, T['info'])

            row = QFrame()
            row.setStyleSheet(
                f"background:{T['bg']}; border:1px solid {T['border']};"
                f"border-left:2px solid {sev_color}; border-radius:4px;"
            )
            rl = QVBoxLayout(row)
            rl.setContentsMargins(8, 5, 8, 6)
            rl.setSpacing(3)

            top_row = QHBoxLayout()
            top_row.setSpacing(6)

            pill = SeverityPill(sev)
            top_row.addWidget(pill)
            top_row.addStretch(1)

            w = QLabel(f"+{f.get('weight', 0):.1f}")
            w.setStyleSheet(
                f"color:{T['accent']}; font-size:8pt; font-weight:bold; background:transparent;"
            )
            top_row.addWidget(w)

            rl.addLayout(top_row)

            code = QLabel(f.get("code", "?").upper())
            code.setWordWrap(True)
            code.setStyleSheet(
                f"color:{T['cyan']}; font-size:8pt; font-weight:bold; letter-spacing:1px;"
                f"background:transparent;"
            )
            rl.addWidget(code)

            desc = QLabel(f.get("desc", ""))
            desc.setWordWrap(True)
            desc.setStyleSheet(f"color:{T['text']}; font-size:8pt; background:transparent;")
            rl.addWidget(desc)

            rl.addWidget(MiniBar(f.get("weight", 0), max_w, color=sev_color))

            self.findings_layout.addWidget(row)

        self.findings_layout.addStretch(1)

    def pin_file_location(self, lon, lat, label):
        """If a file has GPS EXIF, pin it on the globe."""
        self.views.setCurrentIndex(1)
        self.geo.set_points([{"lon": float(lon), "lat": float(lat), "label": str(label)}])
        self._sync_points()
        self.chip_geo.set(f"GEO · {float(lat):.2f} / {float(lon):.2f}", "ok")

    def show_route(self, route):
        """Bewegungsprofil (core.geo.build_route) auf dem Globus zeichnen."""
        points = route.get("points", [])
        if points:
            self.views.setCurrentIndex(1)
        flags = {leg["to_id"]: leg["flag"] for leg in route.get("legs", [])}
        pts = [{"lon": float(p["lon"]), "lat": float(p["lat"]), "label": str(p["name"]),
                "flag": flags.get(p["id"])} for p in points]
        self.geo.set_points(pts)
        self._sync_points()
        self.chip_geo.set(f"ROUTE · {len(pts)} PINS", "warn")
        return True
