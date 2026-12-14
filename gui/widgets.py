"""
╔══════════════════════════════════════════════════════════════╗
║          REUSABLE GUI COMPONENTS                             ║
║  LiveClock · ScoreGauge · StatCard · MiniBar · SeverityPill  ║
║  PulseDot · Chip · DropZone · GeoFallback                    ║
╚══════════════════════════════════════════════════════════════╝
"""
import datetime
import math
import os

from PyQt6.QtCore import Qt, QTimer, QRectF, QPointF, pyqtSignal, QSize
from PyQt6.QtGui import (
    QPainter, QColor, QPen, QFont, QRadialGradient, QLinearGradient, QBrush
)
from PyQt6.QtWidgets import (
    QWidget, QLabel, QVBoxLayout, QHBoxLayout, QFrame, QSizePolicy
)

from config.settings import T, FONT_MONO, FONT_MONO_ALT


# ═══════════════════════════════════════════════════════════════════════════════
# Colour helpers
# ═══════════════════════════════════════════════════════════════════════════════
def tint(hex_color, alpha):
    """QColor from '#rrggbb' with an alpha value 0-255."""
    c = QColor(hex_color)
    c.setAlpha(max(0, min(255, int(alpha))))
    return c


SCORE_RAMP = [T["score_0"], T["score_1"], T["score_2"], T["score_3"], T["score_4"]]


def ramp_color(pct):
    """Colour for a 0.0-1.0 position on the risk ramp (green → yellow → red)."""
    pct = max(0.0, min(1.0, pct))
    seg = pct * (len(SCORE_RAMP) - 1)
    i = min(int(seg), len(SCORE_RAMP) - 2)
    f = seg - i
    a, b = QColor(SCORE_RAMP[i]), QColor(SCORE_RAMP[i + 1])
    return QColor(
        int(a.red() + (b.red() - a.red()) * f),
        int(a.green() + (b.green() - a.green()) * f),
        int(a.blue() + (b.blue() - a.blue()) * f),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# Pulse dot — blinking status LED
# ═══════════════════════════════════════════════════════════════════════════════
class PulseDot(QWidget):
    """Small blinking LED; use it wherever a live state must be visible."""

    def __init__(self, color=None, size=10, parent=None):
        super().__init__(parent)
        self._color = color or T['accent']
        self._on = 0.0
        self._dir = 1.0
        self.setFixedSize(size, size)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self._t = QTimer(self)
        self._t.timeout.connect(self._step)
        self._t.start(60)

    def set_color(self, color):
        self._color = color
        self.update()

    def _step(self):
        self._on += 0.06 * self._dir
        if self._on >= 1.0:
            self._on, self._dir = 1.0, -1.0
        elif self._on <= 0.0:
            self._on, self._dir = 0.0, 1.0
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = min(self.width(), self.height()) / 2
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(tint(self._color, 40 + 90 * self._on)))
        p.drawEllipse(QRectF(0, 0, r * 2, r * 2))
        p.setBrush(QBrush(QColor(self._color)))
        p.drawEllipse(QRectF(r - r * 0.30, r - r * 0.30, r * 2 * 0.30, r * 2 * 0.30))
        p.end()


# ═══════════════════════════════════════════════════════════════════════════════
# Chip — compact status tag with optional LED
# ═══════════════════════════════════════════════════════════════════════════════
class Chip(QFrame):
    """Rounded status tag: [● SANDBOX · ACTIVE]."""

    def __init__(self, text="", tone="info", dot=True, parent=None):
        super().__init__(parent)
        self._tone = tone
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(8, 2, 10, 2)
        lay.setSpacing(6)
        self._dot = PulseDot(self._color(), 7, self) if dot else None
        if self._dot:
            lay.addWidget(self._dot)
        self.lbl = QLabel(text)
        self.lbl.setStyleSheet(
            f"color:{self._color()}; font-size:8pt; font-weight:bold; letter-spacing:1.4px;"
        )
        lay.addWidget(self.lbl)
        self._refresh()

    def _color(self):
        return {
            "ok": T['ok'], "info": T['info'], "warn": T['warn'],
            "err": T['err'], "crit": T['crit'], "mute": T['text_dim'],
            "accent": T['accent'], "cyan": T['cyan'],
        }.get(self._tone, T['info'])

    def _refresh(self):
        c = self._color()
        self.setStyleSheet(
            f"Chip {{ background:{tint(c, 18).name(QColor.NameFormat.HexArgb)};"
            f" border:1px solid {tint(c, 90).name(QColor.NameFormat.HexArgb)};"
            f" border-radius:9px; }}"
        )

    def set(self, text, tone=None):
        if tone is not None:
            self._tone = tone
            self.lbl.setStyleSheet(
                f"color:{self._color()}; font-size:8pt; font-weight:bold; letter-spacing:1.4px;"
            )
            if self._dot:
                self._dot.set_color(self._color())
            self._refresh()
        self.lbl.setText(text)


# ═══════════════════════════════════════════════════════════════════════════════
# Live Clock — UTC + Local
# ═══════════════════════════════════════════════════════════════════════════════
class LiveClock(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(56)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        root = QVBoxLayout(self)
        root.setContentsMargins(4, 2, 4, 2)
        root.setSpacing(0)

        self.lbl_title = QLabel("MISSION CLOCK")
        self.lbl_title.setObjectName("CardTitle")

        row = QHBoxLayout()
        row.setSpacing(18)

        self.lbl_utc = QLabel("00:00:00 UTC")
        self.lbl_utc.setStyleSheet(
            f"color:{T['accent']}; font-size:16pt; font-weight:bold; letter-spacing:2px;"
            f"font-family:'{FONT_MONO}','{FONT_MONO_ALT}',monospace;"
        )

        self.lbl_local = QLabel("00:00:00")
        self.lbl_local.setStyleSheet(
            f"color:{T['cyan']}; font-size:11pt; letter-spacing:2px;"
            f"font-family:'{FONT_MONO}','{FONT_MONO_ALT}',monospace;"
        )

        row.addWidget(self.lbl_utc)
        row.addStretch(1)
        row.addWidget(self.lbl_local)

        self.lbl_date = QLabel("")
        self.lbl_date.setStyleSheet(
            f"color:{T['text_mute']}; font-size:8pt; letter-spacing:2px;"
        )

        root.addWidget(self.lbl_title)
        root.addLayout(row)
        root.addWidget(self.lbl_date)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)
        self._tick()

    def _tick(self):
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        now_local = datetime.datetime.now()
        self.lbl_utc.setText(now_utc.strftime("%H:%M:%S  UTC"))
        self.lbl_local.setText(now_local.strftime("%H:%M:%S  LOCAL"))
        self.lbl_date.setText(
            now_utc.strftime("%Y-%m-%d · DAY %j · WEEK %V · ZULU")
        )


# ═══════════════════════════════════════════════════════════════════════════════
# Score Gauge — 0-100 circular meter with color-coded risk
# ═══════════════════════════════════════════════════════════════════════════════
class ScoreGauge(QWidget):
    """Circular 0-100 gauge with risk ramp, ticks and level label."""

    def __init__(self, parent=None, size=240):
        super().__init__(parent)
        self.setMinimumSize(size, size)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self._score = 0
        self._display = 0.0          # animated value
        self._level = "—"
        self._color = T['text_mute']
        self._sweep = 0.0            # idle scanner angle

        self._anim = QTimer(self)
        self._anim.timeout.connect(self._step)
        self._anim.start(20)

    def sizeHint(self):
        return QSize(240, 240)

    def set_score(self, score, level, color):
        self._score = max(0, min(100, int(score)))
        self._level = (level or "—").upper()
        self._color = color or self._ramp()
        self.update()

    def reset(self):
        self._score = 0
        self._display = 0.0
        self._level = "—"
        self._color = T['text_mute']
        self.update()

    def _ramp(self):
        return ramp_color(self._score / 100.0).name()

    def _step(self):
        diff = self._score - self._display
        if abs(diff) < 0.3:
            if self._display != self._score:
                self._display = float(self._score)
                self.update()
        else:
            self._display += diff * 0.10
            self.update()
        if self._display < 1.0 and self._level == "—":
            self._sweep = (self._sweep + 1.4) % 360.0
            self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        side = min(w, h) - 18
        rect = QRectF((w - side) / 2, (h - side) / 2, side, side)
        cx, cy = rect.center().x(), rect.center().y()

        # Inner glow behind the dial
        glow_r = side * 0.46
        grad = QRadialGradient(QPointF(cx, cy), glow_r)
        glow = QColor(self._color if self._display >= 1.0 else T['accent_dim'])
        grad.setColorAt(0.0, tint(glow.name(), 26 if self._display < 1 else 42))
        grad.setColorAt(1.0, tint(glow.name(), 0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(grad))
        p.drawEllipse(QRectF(cx - glow_r, cy - glow_r, glow_r * 2, glow_r * 2))

        # Background ring
        p.setPen(QPen(QColor(T['border']), 9))
        p.drawArc(rect, 0, 360 * 16)

        # Tick marks inside the ring, longer every 25 points
        for i in range(0, 101, 5):
            ang = math.radians(-90 + i * 3.6)
            major = (i % 25 == 0)
            r_out = side / 2 - 11
            r_in = r_out - (8 if major else 4)
            col = QColor(T['border_hot'] if major else T['grid'])
            p.setPen(QPen(col, 1))
            p.drawLine(
                QPointF(cx + r_in * math.cos(ang), cy + r_in * math.sin(ang)),
                QPointF(cx + r_out * math.cos(ang), cy + r_out * math.sin(ang)),
            )

        arc_rect = rect.adjusted(0, 0, 0, 0)

        if self._display < 0.5 and self._level == "—":
            # Idle radar sweep — the dial is alive before the first file
            pen = QPen(QColor(T['accent']), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            pen.setColor(tint(T['accent'], 150))
            p.setPen(pen)
            p.drawArc(arc_rect, int((90 - self._sweep) * 16), int(-40 * 16))
        else:
            # Score arc, drawn as 100 small segments with the risk ramp
            steps = max(0, min(100, int(round(self._display))))
            span = -3.6
            for i in range(steps):
                col = ramp_color(steps / 100.0)
                pen = QPen(col, 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
                p.setPen(pen)
                p.drawArc(arc_rect, int((90 - i * 3.6) * 16), int(span * 16 * (0.50 if i % 4 == 3 else 1.03)))
            # Soft dot at the leading end of the arc
            end = math.radians(90 - self._display * 3.6)
            r_mid = side / 2
            ex, ey = cx + r_mid * math.cos(end), cy - r_mid * math.sin(end)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(tint(self._color, 70)))
            p.drawEllipse(QPointF(ex, ey), 8.0, 8.0)
            p.setBrush(QBrush(QColor(self._color)))
            p.drawEllipse(QPointF(ex, ey), 2.6, 2.6)

        # Center value
        col = self._color if self._display >= 1.0 else T['text_mute']
        p.setPen(QPen(QColor(col)))
        p.setFont(QFont(FONT_MONO, 34, QFont.Weight.Bold))
        p.drawText(QRectF(rect.x(), rect.y() + rect.height() * 0.30,
                          rect.width(), rect.height() * 0.30),
                   Qt.AlignmentFlag.AlignCenter, f"{int(round(self._display))}")

        p.setPen(QPen(QColor(T['text_mute'])))
        p.setFont(QFont(FONT_MONO, 9))
        p.drawText(QRectF(rect.x(), rect.y() + rect.height() * 0.58,
                          rect.width(), 18),
                   Qt.AlignmentFlag.AlignCenter, "/ 100")

        # Level label
        p.setPen(QPen(QColor(col)))
        p.setFont(QFont(FONT_MONO, 11, QFont.Weight.Bold))
        p.drawText(QRectF(rect.x(), rect.y() + rect.height() * 0.68,
                          rect.width(), 20),
                   Qt.AlignmentFlag.AlignCenter, self._level)

        # Hint under the level label
        p.setPen(QPen(QColor(T['text_mute'])))
        p.setFont(QFont(FONT_MONO, 7))
        p.drawText(QRectF(rect.x(), rect.y() + rect.height() * 0.79,
                          rect.width(), 14),
                   Qt.AlignmentFlag.AlignCenter, "MANIPULATION INDEX")
        p.end()


# ═══════════════════════════════════════════════════════════════════════════════
# Stat Card — dashboard tile with accent rail
# ═══════════════════════════════════════════════════════════════════════════════
class StatCard(QFrame):
    def __init__(self, title, value="—", sub="", color=None, parent=None, icon=""):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumHeight(96)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self._accent = color or T['accent']
        self._icon = icon

        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 12, 10)
        lay.setSpacing(3)

        head = QHBoxLayout()
        head.setSpacing(6)
        self.lbl_title = QLabel(title.upper())
        self.lbl_title.setObjectName("CardTitle")
        head.addWidget(self.lbl_title)
        head.addStretch(1)
        if icon:
            self.lbl_icon = QLabel(icon)
            self.lbl_icon.setStyleSheet(
                f"color:{self._accent}; font-size:11pt; background:transparent;"
            )
            head.addWidget(self.lbl_icon)

        self.lbl_value = QLabel(str(value))
        self.lbl_value.setObjectName("CardValue")
        self._style_value(self._accent)

        self.lbl_sub = QLabel(sub)
        self.lbl_sub.setObjectName("CardSub")
        self.lbl_value.setToolTip(str(value))
        self.lbl_sub.setToolTip(sub)
        self.lbl_sub.setWordWrap(False)

        lay.addLayout(head)
        lay.addWidget(self.lbl_value)
        lay.addWidget(self.lbl_sub)

    def _style_value(self, color):
        self.lbl_value.setStyleSheet(
            f"color:{color}; font-size:17pt; font-weight:bold; background:transparent;"
            f"font-family:'{FONT_MONO}','{FONT_MONO_ALT}',monospace;"
        )

    def set_value(self, value, sub=None, color=None):
        self.lbl_value.setText(str(value))
        self.lbl_value.setToolTip(str(value))
        if sub is not None:
            self.lbl_sub.setText(sub)
            self.lbl_sub.setToolTip(sub)
        if color:
            self._accent = color
            self._style_value(color)
        self.update()

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        # Accent rail on the left edge
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(tint(self._accent, 210)))
        p.drawRoundedRect(QRectF(0, 10, 3, self.height() - 20), 1.5, 1.5)
        p.end()


# ═══════════════════════════════════════════════════════════════════════════════
# Severity Pill
# ═══════════════════════════════════════════════════════════════════════════════
class SeverityPill(QLabel):
    def __init__(self, severity="INFO", parent=None):
        super().__init__(severity, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_severity(severity)

    def set_severity(self, severity):
        severity = (severity or "INFO").upper()
        self.setText(severity)
        mapping = {
            "INFO": T['info'],
            "OK":   T['ok'],
            "WARN": T['warn'],
            "ERR":  T['err'],
            "CRIT": T['crit'],
        }
        c = mapping.get(severity, T['info'])
        self.setStyleSheet(
            f"background:{tint(c, 22).name(QColor.NameFormat.HexArgb)};"
            f" color:{c}; border:1px solid {tint(c, 110).name(QColor.NameFormat.HexArgb)};"
            f"border-radius:3px; padding:0px 6px; font-size:8pt; font-weight:bold;"
            f"letter-spacing:1.2px; font-family:'{FONT_MONO}',monospace;"
        )
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)


# ═══════════════════════════════════════════════════════════════════════════════
# Mini horizontal bar — for sub-signals in score breakdown
# ═══════════════════════════════════════════════════════════════════════════════
class MiniBar(QWidget):
    def __init__(self, value=0.0, maximum=20.0, color=T['accent'], parent=None):
        super().__init__(parent)
        self._val = value
        self._max = maximum
        self._col = color
        self.setFixedHeight(5)
        self.setMinimumWidth(60)

    def set_value(self, value, maximum=None, color=None):
        self._val = value
        if maximum is not None:
            self._max = maximum
        if color is not None:
            self._col = color
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(QColor(T['bg'])))
        p.drawRoundedRect(QRectF(0, 0, self.width(), self.height()), 2.5, 2.5)
        if self._max <= 0:
            p.end()
            return
        pct = max(0.0, min(1.0, self._val / self._max))
        w = max(2.0, self.width() * pct)
        p.setBrush(QBrush(QColor(self._col)))
        p.drawRoundedRect(QRectF(0, 0, w, self.height()), 2.5, 2.5)
        p.end()


# ═══════════════════════════════════════════════════════════════════════════════
# Geo fallback — painted radar globe when the Cesium layer is unavailable
# ═══════════════════════════════════════════════════════════════════════════════
class GeoFallback(QWidget):
    """Wireframe globe with graticule, rotating sweep and optional pins."""

    def __init__(self, reason="3-D globe unavailable", parent=None):
        super().__init__(parent)
        self._angle = 0.0
        self._reason = reason
        self._pins = []                      # (lon, lat, label)
        self._t = QTimer(self)
        self._t.timeout.connect(self._tick)
        self._t.start(40)

    def set_reason(self, text):
        self._reason = text
        self.update()

    def add_pin(self, lon, lat, label=""):
        self._pins.append((float(lon), float(lat), str(label)))
        self.update()

    def _tick(self):
        self._angle = (self._angle + 0.35) % 360.0
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QColor(T['bg']))

        cx, cy = w / 2, h / 2
        r = min(w, h) * 0.36

        # background grid
        p.setPen(QPen(QColor(T['grid']), 1))
        for x in range(0, w, 32):
            p.drawLine(x, 0, x, h)
        for y in range(0, h, 32):
            p.drawLine(0, y, w, y)

        # globe glow
        grad = QRadialGradient(QPointF(cx, cy), r * 1.5)
        grad.setColorAt(0.0, tint(T['accent'], 26))
        grad.setColorAt(0.65, tint(T['cyan'], 10))
        grad.setColorAt(1.0, tint(T['bg'], 0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QBrush(grad))
        p.drawEllipse(QRectF(cx - r * 1.5, cy - r * 1.5, r * 3, r * 3))

        # sphere
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor(T['accent_dim']), 1.4))
        p.drawEllipse(QRectF(cx - r, cy - r, r * 2, r * 2))

        # graticule
        p.setPen(QPen(tint(T['accent_dim'], 110), 1))
        for lat in (-60, -30, 0, 30, 60):
            ry = r * math.cos(math.radians(lat))
            yy = cy - r * math.sin(math.radians(lat))
            p.drawEllipse(QRectF(cx - ry, yy - ry * 0.16, ry * 2, ry * 0.32))
        for i in range(6):
            lon = self._angle + i * 30
            rx = abs(r * math.cos(math.radians(lon)))
            p.drawEllipse(QRectF(cx - rx, cy - r, rx * 2, r * 2))

        # sweep
        ang = math.radians(-self._angle * 2)
        p.setPen(QPen(QColor(T['accent']), 1.6))
        p.drawLine(QPointF(cx, cy), QPointF(cx + r * math.cos(ang), cy + r * math.sin(ang)))
        p.setPen(QPen(tint(T['accent'], 60), 1))
        p.drawLine(QPointF(cx, cy),
                   QPointF(cx + r * math.cos(ang - 0.25), cy + r * math.sin(ang - 0.25)))

        # pins
        for lon, lat, label in self._pins:
            lx = cx + r * math.cos(math.radians(lat)) * math.sin(math.radians(lon + self._angle))
            ly = cy - r * math.sin(math.radians(lat))
            p.setPen(QPen(QColor(T['cyan']), 1))
            p.setBrush(QBrush(QColor(T['accent'])))
            p.drawEllipse(QPointF(lx, ly), 3.4, 3.4)
            if label:
                p.setPen(QPen(QColor(T['cyan']), 1))
                p.setFont(QFont(FONT_MONO, 7))
                p.drawText(QRectF(lx + 7, ly - 8, 150, 14),
                           Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, label)

        # caption
        p.setPen(QPen(QColor(T['text_mute']), 1))
        p.setFont(QFont(FONT_MONO, 8))
        p.drawText(QRectF(0, h - 34, w, 14), Qt.AlignmentFlag.AlignCenter,
                    "OFFLINE GEO MODEL · WIREFRAME")
        p.drawText(QRectF(0, h - 20, w, 14), Qt.AlignmentFlag.AlignCenter, self._reason)
        p.end()


# ═══════════════════════════════════════════════════════════════════════════════
# Drop Zone — accepts file drag & drop
# ═══════════════════════════════════════════════════════════════════════════════
class DropZone(QFrame):
    fileDropped  = pyqtSignal(str)
    pathsDropped = pyqtSignal(list)      # Ordner oder mehrere Dateien → Stapelanalyse

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setMinimumHeight(112)
        self._hover = False
        self._glow = 0
        self._build()
        self._anim = QTimer(self)
        self._anim.timeout.connect(self._step)
        self._anim.start(40)

    def _build(self):
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        lay.setSpacing(3)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)

        lbl = QLabel("DROP FILE HERE")
        lbl.setStyleSheet(
            f"color:{T['accent']}; font-size:10pt; letter-spacing:2px; font-weight:bold;"
            f"font-family:'{FONT_MONO}',monospace; background:transparent;"
        )
        lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        sub = QLabel("or double-click")
        sub.setStyleSheet(
            f"color:{T['text_dim']}; font-size:8pt; letter-spacing:1px; background:transparent;"
        )
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)

        sub2 = QLabel("ANY FILE · FOLDER · SANDBOXED")
        sub2.setStyleSheet(
            f"color:{T['text_mute']}; font-size:7pt; letter-spacing:1.2px; background:transparent;"
        )
        sub2.setAlignment(Qt.AlignmentFlag.AlignCenter)

        lay.addWidget(lbl)
        lay.addWidget(sub)
        lay.addWidget(sub2)

    def _step(self):
        target = 1.0 if self._hover else 0.0
        if self._glow != target:
            self._glow += 0.15 if target > self._glow else -0.15
            self._glow = max(0.0, min(1.0, self._glow))
            self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(self.rect()).adjusted(1.5, 1.5, -1.5, -1.5)
        base = tint(T['accent'], int(70 + 140 * self._glow))
        p.setPen(QPen(base, 1.4, Qt.PenStyle.DashLine))
        # Glas-Fläche wie die Panels: oben heller, unten dunkler
        glass = QLinearGradient(0, rect.top(), 0, rect.bottom())
        glass.setColorAt(0.0, tint(T['card_hover'], 240))
        glass.setColorAt(1.0, tint(T['card'], 232))
        p.setBrush(QBrush(glass))
        p.drawRoundedRect(rect, 10, 10)
        p.end()

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
            self._hover = True
            self.update()

    def dragLeaveEvent(self, _):
        self._hover = False
        self.update()

    def dropEvent(self, e):
        self._hover = False
        self.update()
        paths = [u.toLocalFile() for u in e.mimeData().urls() if u.toLocalFile()]
        if len(paths) == 1 and not os.path.isdir(paths[0]):
            self.fileDropped.emit(paths[0])
        elif paths:
            self.pathsDropped.emit(paths)

    def mouseDoubleClickEvent(self, _):
        from PyQt6.QtWidgets import QFileDialog
        path, _f = QFileDialog.getOpenFileName(
            self, "Select File for Forensic Analysis", "", "All Files (*.*)"
        )
        if path:
            self.fileDropped.emit(path)
