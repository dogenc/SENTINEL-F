"""Orthographic Earth at Night, independent of Chromium, WebGL and networking."""
import math

import numpy as np
from PyQt6.QtCore import QPointF, QRectF, Qt, QTimer
from PyQt6.QtGui import QColor, QFont, QImage, QPainter, QPen, QRadialGradient
from PyQt6.QtWidgets import QWidget

from config.settings import FONT_MONO, RESOURCE_DIR


class EarthGlobe(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(380)
        self.setCursor(Qt.CursorShape.OpenHandCursor)
        self.setAccessibleName("Offline Earth at Night")
        self.setToolTip("Drag to rotate · Scroll to zoom · Double-click to reset")
        self._texture = None
        self._grid = None
        self._drag = None
        self._timer = QTimer(self)
        self._timer.setInterval(80)
        self._timer.timeout.connect(self._rotate)
        self.set_points([])

    def set_points(self, points):
        self.points = points
        self.lon, self.lat = (points[0]["lon"], points[0]["lat"]) if points else (12., 22.)
        self.zoom = 1.
        self._spinning = not points
        self._sync_timer()
        self.update()

    def _sync_timer(self):
        if self._spinning and self.isVisible():
            self._timer.start()
        else:
            self._timer.stop()

    def showEvent(self, event):
        super().showEvent(event)
        self._sync_timer()

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)

    def _rotate(self):
        self.lon = (self.lon + 0.16) % 360
        self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._drag = event.position()
            self._spinning = False
            self._sync_timer()
            self.setCursor(Qt.CursorShape.ClosedHandCursor)

    def mouseMoveEvent(self, event):
        if self._drag is not None:
            delta = event.position() - self._drag
            self._drag = event.position()
            scale = 140 / (min(self.width(), self.height()) * self.zoom)
            self.lon = (self.lon - delta.x() * scale) % 360
            self.lat = max(-90., min(90., self.lat + delta.y() * scale))
            self.update()

    def mouseReleaseEvent(self, event):
        self._drag = None
        self.setCursor(Qt.CursorShape.OpenHandCursor)

    def mouseDoubleClickEvent(self, event):
        self.set_points(self.points)

    def wheelEvent(self, event):
        self._spinning = False
        self._sync_timer()
        self.zoom = min(5., max(1., self.zoom * 1.15 ** (event.angleDelta().y() / 120)))
        self.update()
        event.accept()

    def _sphere(self, size):
        if self._texture is None:
            image = QImage(str(RESOURCE_DIR / "earth_night.jpg"))
            if image.isNull():
                return QImage()
            image = image.convertToFormat(QImage.Format.Format_RGB32)
            self._texture = np.frombuffer(image.constBits().asstring(image.sizeInBytes()),
                                          dtype=np.uint32).reshape(image.height(), image.width())
        h, w = self._texture.shape
        # Cache the inverse projection. Spinning only changes the longitude offset.
        key = (size, self.lat)
        if self._grid != key:
            axis = (np.arange(size, dtype=np.float32) + .5) * (2 / size) - 1
            x, y = axis[None, :], -axis[:, None]
            depth = 1 - x*x - y*y
            z = np.sqrt(np.maximum(depth, 0))
            tilt = math.radians(self.lat)
            c, s = math.cos(tilt), math.sin(tilt)
            lon = np.arctan2(x, z*c - y*s)
            lat = np.arcsin(np.clip(y*c + z*s, -1, 1))
            self._cols = ((.5 + lon / (2*math.pi)) * w).astype(np.int32)
            self._rows = np.clip((.5 - lat / math.pi) * h, 0, h-1).astype(np.int32)
            self._outside = depth < 0
            self._grid = key
        pixels = self._texture[self._rows, (self._cols + round(self.lon * w / 360)) % w]
        pixels[self._outside] = 0
        return QImage(pixels.data, size, size, 4*size, QImage.Format.Format_ARGB32).copy()

    def _project(self, point):
        lat, tilt = math.radians(point["lat"]), math.radians(self.lat)
        lon = math.radians(point["lon"] - self.lon)
        y, z = math.sin(lat), math.cos(lat) * math.cos(lon)
        if y * math.sin(tilt) + z * math.cos(tilt) < 0:
            return None
        return QPointF(math.cos(lat) * math.sin(lon), z * math.sin(tilt) - y * math.cos(tilt))

    def paintEvent(self, event):
        w, h = self.width(), self.height()
        center = QPointF(w/2, h/2)
        r = min(w, h) * .44 * self.zoom
        bounds = QRectF(center.x()-r, center.y()-r, 2*r, 2*r)
        # Bound CPU and memory use on high-DPI monitors.
        size = min(768 if self._spinning else 1200, max(2, round(2*r*self.devicePixelRatioF())))
        sphere = self._sphere(size)
        p = QPainter(self)
        p.setRenderHints(QPainter.RenderHint.Antialiasing | QPainter.RenderHint.SmoothPixmapTransform)
        p.fillRect(self.rect(), QColor("#050b13"))
        p.setPen(QPen(QColor("#10202d"), 1))
        for x in range(0, w, 32):
            p.drawLine(x, 0, x, h)
        for y in range(0, h, 32):
            p.drawLine(0, y, w, y)
        if sphere.isNull():
            p.setPen(QColor("#ffcc75"))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Missing map · resources/earth_night.jpg")
            return
        glow = QRadialGradient(center, r * 1.12)
        glow.setColorAt(.89, QColor(53, 200, 245, 70))
        glow.setColorAt(1., Qt.GlobalColor.transparent)
        p.fillRect(self.rect(), glow)
        p.drawImage(bounds, sphere)
        p.setPen(QPen(QColor("#51d9da"), 1.1))
        p.drawEllipse(bounds)
        last = None
        p.setFont(QFont(FONT_MONO, 9))
        for point in self.points:
            offset = self._project(point)
            if offset is None:
                last = None
                continue
            pos = center + offset * r
            color = QColor({"impossible": "#ff6578", "flight": "#ffcc75"}.get(point.get("flag"), "#49ffbb"))
            if last is not None:
                p.setPen(QPen(color, 2))
                p.drawLine(last, pos)
            last = pos
            p.setBrush(color)
            p.setPen(QPen(QColor("#06111c"), 2))
            p.drawEllipse(pos, 5, 5)
            p.setPen(QColor("#ecfeff"))
            p.drawText(pos + QPointF(9, -6), point["label"][:24])
        p.setPen(QColor("#88cdde"))
        p.setFont(QFont(FONT_MONO, 8))
        p.drawText(10, h-8, "EARTH AT NIGHT  ·  OFFLINE")
