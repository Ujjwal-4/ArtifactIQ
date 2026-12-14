from __future__ import annotations

from datetime import datetime, timezone

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QPainter
from PySide6.QtWidgets import QWidget


def fmt_time(ts) -> str:
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def fmt_size(n) -> str:
    if n is None:
        return ""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


class RowsModel(QAbstractTableModel):
    """Generic read-only table model. columns = [(header, fn(row) -> (display, sort_value))]."""

    def __init__(self, columns, parent=None):
        super().__init__(parent)
        self.columns = columns
        self.rows = []
        self.icon_fn = None
        self.alert_fn = None

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = list(rows)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.columns[section][0]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row, col = self.rows[index.row()], index.column()
        if role == Qt.DisplayRole:
            return self.columns[col][1](row)[0]
        if role == Qt.UserRole:
            return self.columns[col][1](row)[1]
        if role == Qt.DecorationRole and col == 0 and self.icon_fn:
            return self.icon_fn(row)
        if role == Qt.ForegroundRole and self.alert_fn and self.alert_fn(row):
            return QBrush(QColor("#b42318"))
        return None

    def row_at(self, i):
        return self.rows[i]


class Histogram(QWidget):
    """Tiny bar chart of events per month. Click a bar to filter, click again to clear."""
    monthSelected = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(110)
        self.setMaximumHeight(110)
        self.items, self.selected, self._rects = [], None, []

    def set_data(self, items):
        self.items, self.selected = items, None
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QColor("#ffffff"))
        p.setPen(QColor("#d0d5dd"))
        p.drawRect(0, 0, w - 1, h - 1)
        self._rects = []
        if not self.items:
            p.setPen(QColor("#98a2b3"))
            p.drawText(self.rect(), Qt.AlignCenter, "No timestamps to show")
            return
        mx, n = max(c for _, c in self.items), len(self.items)
        left, right, top, bottom = 12, 12, 12, 24
        bw = (w - left - right) / n
        for i, (label, count) in enumerate(self.items):
            bh = max((h - top - bottom) * count / mx, 2)
            r = QRectF(left + i * bw + 1, h - bottom - bh, max(bw - 2, 1), bh)
            self._rects.append((r, label))
            p.fillRect(r, QColor("#1d4ed8") if label == self.selected else QColor("#8fb0f5"))
        p.setPen(QColor("#475467"))
        p.drawText(left, h - 7, self.items[0][0])
        last = self.items[-1][0]
        if len(self.items) > 1:
            p.drawText(w - right - p.fontMetrics().horizontalAdvance(last), h - 7, last)
        if self.selected:
            p.drawText(w // 2 - 40, h - 7, f"Filter: {self.selected}")

    def mousePressEvent(self, e):
        x = e.position().x()
        for r, label in self._rects:
            if r.left() - 1 <= x <= r.right() + 1:
                self.selected = None if self.selected == label else label
                self.monthSelected.emit(self.selected)
                self.update()
                return
