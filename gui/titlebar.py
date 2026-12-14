"""
╔══════════════════════════════════════════════════════════════╗
║          APPLICATION STATUS HEADER                           ║
╚══════════════════════════════════════════════════════════════╝
"""
from PyQt6.QtCore import QTimer
from PyQt6.QtGui import QPainter, QColor, QPen
from PyQt6.QtWidgets import (
    QWidget, QLabel, QHBoxLayout
)

from config.settings import (
    T, APP_NAME, APP_VERSION, APP_CODENAME, APP_BUILD, FONT_MONO
)
from .widgets import Chip


class BrandGlyph(QWidget):
    """Animated scanning reticle — pure SVG/QPainter."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(26, 26)
        self._angle = 0
        self._t = QTimer(self)
        self._t.timeout.connect(self._tick)
        self._t.start(40)

    def _tick(self):
        self._angle = (self._angle + 4) % 360
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy = w / 2, h / 2
        r = min(w, h) / 2 - 3

        # outer ring
        p.setPen(QPen(QColor(T['accent_dim']), 1))
        p.drawEllipse(int(cx - r), int(cy - r), int(r * 2), int(r * 2))

        # inner ring
        p.setPen(QPen(QColor(T['accent_dim']), 1))
        p.drawEllipse(int(cx - r * 0.55), int(cy - r * 0.55),
                      int(r * 1.1), int(r * 1.1))

        # crosshair
        p.setPen(QPen(QColor(T['accent']), 1))
        p.drawLine(int(cx - r), int(cy), int(cx - r * 0.6), int(cy))
        p.drawLine(int(cx + r * 0.6), int(cy), int(cx + r), int(cy))
        p.drawLine(int(cx), int(cy - r), int(cx), int(cy - r * 0.6))
        p.drawLine(int(cx), int(cy + r * 0.6), int(cx), int(cy + r))

        # rotating dot
        import math
        rad = math.radians(self._angle)
        px = cx + r * 0.78 * math.cos(rad)
        py = cy + r * 0.78 * math.sin(rad)
        p.setBrush(QColor(T['accent']))
        p.setPen(QPen(QColor(T['accent']), 0))
        p.drawEllipse(int(px - 2), int(py - 2), 4, 4)

        # core dot
        p.setBrush(QColor(T['cyan']))
        p.drawEllipse(int(cx - 2), int(cy - 2), 4, 4)
        p.end()


class TitleBar(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("TitleBar")
        self.setFixedHeight(40)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(6, 0, 0, 0)
        lay.setSpacing(0)

        # Brand glyph
        self._glyph = BrandGlyph(self)
        lay.addSpacing(8)
        lay.addWidget(self._glyph)

        # App name
        self.lbl_title = QLabel(APP_NAME.upper())
        self.lbl_title.setObjectName("TitleText")
        lay.addWidget(self.lbl_title)

        # Version/codename tag
        self.lbl_ver = QLabel(f"v{APP_VERSION}  ·  {APP_CODENAME}  ·  BUILD {APP_BUILD}")
        self.lbl_ver.setObjectName("TitleVersion")
        lay.addWidget(self.lbl_ver)

        lay.addStretch(1)

        # Live state: isolated worker + classification banner
        self.chip_state = Chip("ISOLATED WORKER · NO NETWORK", "ok")
        lay.addWidget(self.chip_state)
        lay.addSpacing(10)

        # Classification banner (purely aesthetic)
        self.lbl_class = QLabel("◈  CLASSIFIED · OPERATOR ONLY  ◈")
        self.lbl_class.setStyleSheet(
            f"color:{T['accent']}; font-size:8pt; letter-spacing:3px; font-weight:bold;"
            f"font-family:'{FONT_MONO}',monospace;"
            f"border:1px solid {T['accent_dim']}; border-radius:4px; padding:2px 10px;"
            f"background:rgba(53,255,138,0.06);"
        )
        lay.addWidget(self.lbl_class)
        lay.addSpacing(12)

        # Decorative labels must not force a wide minimum window size.
        for label in (self.lbl_class, self.lbl_ver):
            label.setMinimumWidth(1)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.lbl_class.setVisible(self.width() >= 1120)
        self.lbl_ver.setVisible(self.width() >= 820)
