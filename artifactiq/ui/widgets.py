from __future__ import annotations

from .theme import color
import json
import re
from html import escape
from datetime import datetime, timezone

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QObject, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QPainter, QKeySequence, QShortcut
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QComboBox, QDialog, QDialogButtonBox, QListView,
                               QMenu, QPlainTextEdit, QVBoxLayout, QWidget)


def tip(value):
    return "<qt>" + escape(str(value)).replace("\n", "<br>") + "</qt>" if value else ""


class PathField(QObject):
    """Keep the drive visible when a path is loaded without disrupting typing."""
    def __init__(self, edit):
        super().__init__(edit)
        edit.textChanged.connect(self.update)
        self.update(edit.text())

    def update(self, text):
        edit = self.parent()
        edit.setToolTip(tip(text))
        if not edit.hasFocus():
            edit.setCursorPosition(0)


class TableActions(QObject):
    def __init__(self, view):
        super().__init__(view)
        # Qt's default word wrapping can elide an entire path at its first slash.
        view.setWordWrap(False)
        view.setTextElideMode(Qt.ElideMiddle)
        view.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        view.setContextMenuPolicy(Qt.CustomContextMenu)
        view.customContextMenuRequested.connect(self.menu_at)
        for key, action in ((QKeySequence.Copy, self.copy), (QKeySequence("F2"), self.show_value)):
            shortcut = QShortcut(key, view)
            shortcut.setContext(Qt.WidgetShortcut)
            shortcut.activated.connect(action)

    def copy(self):
        index = self.parent().currentIndex()
        if index.isValid():
            QApplication.clipboard().setText(str(index.data() if index.data() is not None else ""))

    def show_value(self):
        view = self.parent()
        index = view.currentIndex()
        if not index.isValid():
            return
        dialog = QDialog(view)
        dialog.setWindowTitle(str(index.model().headerData(index.column(), Qt.Horizontal)))
        dialog.resize(720, 280)
        layout = QVBoxLayout(dialog)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(str(index.data() if index.data() is not None else ""))
        layout.addWidget(text)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.addButton("Copy full value", QDialogButtonBox.ActionRole).clicked.connect(self.copy)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()
        dialog.deleteLater()

    def menu_at(self, pos):
        view = self.parent()
        index = view.indexAt(pos)
        if index.isValid():
            view.setCurrentIndex(index)
            menu = QMenu(view)
            menu.addAction("View full value", self.show_value).setShortcut(QKeySequence("F2"))
            menu.addAction("Copy full value", self.copy).setShortcut(QKeySequence.Copy)
            menu.exec(view.viewport().mapToGlobal(pos))
            menu.deleteLater()



def fmt_time(ts) -> str:
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def source_local_time(details):
    """SetupAPI stores a wall clock without a UTC offset, including in legacy cases."""
    if not details:
        return ""
    data = json.loads(details)
    raw = str(data.get("local_time", ""))
    match = re.search(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d+)?", raw)
    return match[0].replace("/", "-") if match else ""


def artifact_time(row):
    utc = fmt_time(row["ts"])
    if utc:
        return utc + " UTC"
    local = source_local_time(row["local_details"]) if "local_details" in row.keys() else ""
    return local + " local" if local else "Unknown"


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
        if role == Qt.ToolTipRole:
            return tip(self.columns[col][1](row)[0])
        if role == Qt.UserRole:
            return self.columns[col][1](row)[1]
        if role == Qt.DecorationRole and col == 0 and self.icon_fn:
            return self.icon_fn(row)
        if role == Qt.ForegroundRole and self.alert_fn and self.alert_fn(row):
            return QBrush(QColor(color("#b42318")))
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
        p.fillRect(self.rect(), QColor(color("#ffffff")))
        p.setPen(QColor(color("#d0d5dd")))
        p.drawRect(0, 0, w - 1, h - 1)
        self._rects = []
        if not self.items:
            p.setPen(QColor(color("#98a2b3")))
            p.drawText(self.rect(), Qt.AlignCenter, "No timestamps to show")
            return
        mx, n = max(c for _, c in self.items), len(self.items)
        left, right, top, bottom = 12, 12, 12, 24
        bw = (w - left - right) / n
        for i, (label, count) in enumerate(self.items):
            bh = max((h - top - bottom) * count / mx, 2)
            r = QRectF(left + i * bw + 1, h - bottom - bh, max(bw - 2, 1), bh)
            self._rects.append((r, label))
            p.fillRect(r, QColor(color("#1d4ed8")) if label == self.selected else QColor(color("#8fb0f5")))
        p.setPen(QColor(color("#475467")))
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


class ScrollCombo(QComboBox):
    """Use the list popup even on platforms that default to a full-height menu."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("QComboBox { combobox-popup: 0; }")
        self.setMaxVisibleItems(9)
        view = QListView()
        self.setView(view)
        view.setUniformItemSizes(True)
        view.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        view.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        view.setTextElideMode(Qt.ElideNone)
        self.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.setMinimumContentsLength(10)
        self.currentTextChanged.connect(self.update_tip)

    def update_tip(self, text):
        self.setToolTip(tip(text))
