"""VISION: local, read-only projections of Detective's numbered evidence."""
import math
from PyQt6.QtCore import Qt, QPointF, QVariantAnimation, QEasingCurve, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPen, QRadialGradient
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
                             QPlainTextEdit, QListWidget, QLineEdit, QSplitter)

CYAN = "#48e5ed"
AMBER = "#ffbf58"
PURPLE = "#be9aff"
OBSERVED = {"file", "stage", "ioc", "email", "artifact", "history"}
CONTEXT = {"case", "similar"}


def relation(kind):
    if kind in OBSERVED:
        return "Recorded", CYAN
    if kind in CONTEXT:
        return "Context only", PURPLE
    return "Assessment", AMBER


def describe(item):
    return f"[{item['id']}]  {item['kind'].upper()}\n\n{item['text']}"


class Orbit(QWidget):
    selected = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.nodes = []
        self.focus_id = ""
        self.setMinimumSize(310, 260)
        self.fade = QVariantAnimation(self)
        self.fade.setStartValue(0.0)
        self.fade.setEndValue(1.0)
        self.fade.setDuration(240)
        self.fade.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.fade.valueChanged.connect(lambda _: self.update())

    def bind(self, items):
        for _, button in self.nodes:
            button.hide()
            button.deleteLater()
        self.nodes = []
        for item in items:
            key = item["id"]
            button = QPushButton(key + "\n" + item["kind"].upper(), self)
            button.setAccessibleName(key + " " + item["kind"])
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _, k=key: self.selected.emit(k))
            self.nodes.append((item, button))
            button.show()
        self.arrange()
        self.update()

    def highlight(self, key):
        self.focus_id = key
        for item, button in self.nodes:
            active = item["id"] == key
            color = relation(item["kind"])[1]
            bg = "#17394a" if active else "#0a1927"
            button.setStyleSheet(
                f"QPushButton {{color:{color};background:{bg};padding:0;"
                f"border:{2 if active else 1}px solid {color};border-radius:15px;"
                "font: bold 9pt 'Segoe UI';} QPushButton:hover,QPushButton:focus"
                "{background:#22445a;border:2px solid white;}")
        self.fade.stop()
        if self.isVisible():
            self.fade.start()
        self.update()

    def arrange(self):
        x, y = self.width()/2, self.height()/2
        for index, (_, button) in enumerate(self.nodes):
            a = (index-1)*math.tau/max(1, len(self.nodes)-1) - math.pi/2
            dx = (x-49)*math.cos(a) if index else 0
            dy = (y-32)*math.sin(a) if index else 0
            button.setGeometry(round(x+dx)-43, round(y+dy)-22, 86, 44)

    def resizeEvent(self, event):
        self.arrange()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        center = QPointF(self.width()/2, self.height()/2)
        gradient = QRadialGradient(center, max(self.width(), self.height())*.65)
        gradient.setColorAt(0, QColor("#123346"))
        gradient.setColorAt(1, QColor("#050c15"))
        p.fillRect(self.rect(), gradient)
        p.setPen(QColor("#26495c"))
        for x in range(10, self.width(), 22):
            for y in range(10, self.height(), 22):
                p.drawPoint(x, y)
        if not self.nodes:
            p.setPen(QColor("#ceeaf7"))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter,
                       "SENTINEL-F   /   VISION\n\nOpen a file or select a stored analysis.")
        for item, button in self.nodes[1:]:
            active = item["id"] == self.focus_id
            color = QColor(relation(item["kind"])[1])
            color.setAlpha(245 if active else 112)
            width = 1.2 + 1.8 * (self.fade.currentValue() or 0) if active else 1
            pen = QPen(color, width)
            if item["kind"] not in OBSERVED:
                pen.setStyle(Qt.PenStyle.DashLine)
            p.setPen(pen)
            p.drawLine(center, QPointF(button.geometry().center()))
        p.end()


class EvidenceGraph(QWidget):
    inspect = pyqtSignal(str)
    PAGE = 6

    def __init__(self):
        super().__init__()
        self.items = []
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        bar = QHBoxLayout()
        self.title = QLabel()
        self.title.setStyleSheet("color:#b4dce6;font:bold 10pt 'Segoe UI'")
        bar.addWidget(self.title, 1)
        self.prev = QPushButton("‹")
        self.next = QPushButton("›")
        for b, step, name in [(self.prev,-1,"Previous evidence"), (self.next,1,"Next evidence")]:
            b.setAccessibleName(name)
            b.setToolTip(name)
            b.clicked.connect(lambda _, n=step: self.page(self.offset+n*self.PAGE))
            bar.addWidget(b)
        root.addLayout(bar)
        split = QSplitter()
        self.orbit = Orbit()
        self.orbit.selected.connect(self.select)
        split.addWidget(self.orbit)
        inspector = QWidget()
        column = QVBoxLayout(inspector)
        self.kind = QLabel()
        column.addWidget(self.kind)
        self.note = QPlainTextEdit()
        self.note.setReadOnly(True)
        self.note.setPlaceholderText("Select a node to inspect its source.")
        column.addWidget(self.note)
        self.open = QPushButton("View in AI analyst  →")
        self.open.clicked.connect(lambda: self.inspect.emit(self.orbit.focus_id))
        column.addWidget(self.open)
        split.addWidget(inspector)
        split.setSizes([520, 220])
        split.setStretchFactor(0, 1)
        root.addWidget(split, 1)
        root.addWidget(QLabel("Solid · recorded     /     Dashed · assessment or context"))
        self.bind([])

    def bind(self, items):
        self.items = list(items)
        self.page(0)

    def page(self, offset):
        self.offset = offset
        end = min(len(self.items), offset+1+self.PAGE)
        self.title.setText(f"Evidence   ·   {offset//self.PAGE+1} / "
                           f"{max(1,math.ceil((len(self.items)-1)/self.PAGE))}")
        self.prev.setEnabled(offset > 0)
        self.next.setEnabled(end < len(self.items))
        nodes = self.items[:1] + self.items[offset+1:end]
        self.orbit.bind(nodes)
        self.open.setEnabled(bool(nodes))
        self.select(nodes[0 if len(nodes) == 1 else 1]["id"] if nodes else "")

    def select(self, key):
        self.orbit.highlight(key)
        self.note.clear()
        self.kind.clear()
        for item in self.items:
            if item["id"] == key:
                label, color = relation(item["kind"])
                self.kind.setText(label)
                self.kind.setStyleSheet(f"color:{color};font:bold 11pt 'Segoe UI'")
                self.note.setPlainText(describe(item))
                break


class Sources(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("VISION   /   Current sources"))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Find E1, type or text…")
        layout.addWidget(self.search)
        self.rows = QListWidget()
        self.rows.currentRowChanged.connect(self.show_item)
        layout.addWidget(self.rows)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        layout.addWidget(self.detail)
        self.items = []
        self.search.textChanged.connect(self.filter)

    def bind(self, items):
        self.rows.clear()
        self.items = list(items)
        self.search.clear()
        self.detail.clear()
        for item in self.items:
            self.rows.addItem(f"[{item['id']}]  {item['kind'].upper()}")
            self.rows.item(self.rows.count()-1).setForeground(QColor(relation(item["kind"])[1]))
        self.rows.setCurrentRow(0 if self.items else -1)

    def show_item(self, index):
        self.detail.setPlainText(describe(self.items[index]) if 0 <= index < len(self.items) else "")

    def filter(self, text):
        first = -1
        for i, item in enumerate(self.items):
            match = text.casefold() in describe(item).casefold()
            self.rows.item(i).setHidden(not match)
            if match and first == -1:
                first = i
        self.rows.setCurrentRow(first)

    def reveal(self, key):
        self.search.clear()
        for i, item in enumerate(self.items):
            if item["id"] == key:
                self.rows.setCurrentRow(i)
                break
