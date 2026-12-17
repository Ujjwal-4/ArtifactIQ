from collections import Counter
from html import escape
import json
from .widgets import ScrollCombo, TableActions, tip
from PySide6.QtCore import Signal
from PySide6.QtWidgets import (QComboBox, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton,
                               QTableWidget, QTableWidgetItem, QTabWidget, QTextBrowser, QDialog, QVBoxLayout, QWidget)

from ..forensics.snapshot_diff import captures, compare
from ..forensics.process_evidence import supporting_events


class SnapshotPage(QWidget):
    inspect = Signal(int)

    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        title = QLabel("Live snapshot comparison")
        title.setObjectName("h1")
        lay.addWidget(title)
        form = QFormLayout()
        self.before, self.after = ScrollCombo(), ScrollCombo()
        form.addRow("Before (UTC)", self.before)
        form.addRow("After (UTC)", self.after)
        lay.addLayout(form)
        filters = QHBoxLayout()
        self.filter = ScrollCombo()
        self.filter.addItems(["All observations", "Appeared", "Disappeared", "Changed", "Uncertain"])
        self.search = QLineEdit(placeholderText="Search by name, identity or details")
        self.search.setClearButtonEnabled(True)
        filters.addWidget(self.filter)
        filters.addWidget(self.search)
        lay.addLayout(filters)
        self.status = QLabel()
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        self.table = QTableWidget(0, 3)
        TableActions(self.table)
        self.table.setColumnWidth(0, 124)
        self.table.setColumnWidth(2, 420)
        self.table.setHorizontalHeaderLabels(["Observation", "Identity", "Details"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.table)
        bar = QHBoxLayout()
        self.buttons = []
        for col, label in ((3,"Inspect before"), (4,"Inspect after")):
            button = QPushButton(label)
            button.clicked.connect(lambda checked=False, c=col: self.inspect.emit(self.rows[self.table.currentRow()][c]))
            bar.addWidget(button)
            self.buttons.append(button)
        bar.addStretch()
        self.support = QPushButton("Check supporting evidence")
        self.support.setEnabled(False)
        self.support.clicked.connect(self.show_support)
        bar.addWidget(self.support)
        lay.addLayout(bar)
        self.groups, self.rows, self.results = [], [], []
        self.filter.currentIndexChanged.connect(self.display)
        self.search.textChanged.connect(self.display)
        self.before.currentIndexChanged.connect(self.populate_after)
        self.after.currentIndexChanged.connect(self.refresh)
        self.table.currentCellChanged.connect(self.selection)

    def label(self, i):
        c = self.groups[i]
        return f"{c['scope']} · {c['host']} · {c['time'].isoformat()} · {c['source']}"

    def set_case(self, case):
        self.case = case
        self.groups = captures(case)
        self.before.blockSignals(True)
        self.before.clear()
        for i in range(len(self.groups)):
            self.before.addItem(self.label(i), i)
        self.before.blockSignals(False)
        self.populate_after()

    def populate_after(self):
        self.after.blockSignals(True)
        self.after.clear()
        i = self.before.currentData()
        if i is not None:
            a = self.groups[i]
            for j, b in enumerate(self.groups):
                if a["host"] == b["host"] and a["scope"] == b["scope"] and a["time"] < b["time"]:
                    self.after.addItem(self.label(j), j)
        self.after.blockSignals(False)
        self.refresh()

    def refresh(self):
        i, j = self.before.currentData(), self.after.currentData()
        self.results = compare(self.groups[i], self.groups[j]) if j is not None else []
        self.display()

    def display(self):
        term = self.search.text().strip().casefold()
        self.rows = [r for r in self.results if (not self.filter.currentIndex() or r[0] == self.filter.currentText())
                     and term in " ".join(r[:3]).casefold()]
        self.table.setCurrentCell(-1, -1)
        self.table.setRowCount(len(self.rows))
        for n, row in enumerate(self.rows):
            for k, value in enumerate(row[:3]):
                item = QTableWidgetItem(value)
                item.setToolTip(tip(value))
                self.table.setItem(n, k, item)
        self.table.setColumnWidth(1, 300)
        counts = Counter(r[0] for r in self.results)
        summary = " · ".join(f"{counts[k]} {k.lower()}" for k in ("Appeared", "Disappeared", "Changed", "Uncertain"))
        self.status.setText(f"{summary} · Showing {len(self.rows)} rows" if self.after.currentData() is not None
                            else "Choose an earlier capture, or acquire the same category twice on one host and run analysis.")
        self.selection()

    def selection(self, *args):
        n = self.table.currentRow()
        i = self.before.currentData()
        self.support.setEnabled(0 <= n < len(self.rows) and i is not None and self.groups[i]["scope"] == "Running processes")
        for k, button in enumerate(self.buttons, 3):
            button.setEnabled(0 <= n < len(self.rows) and self.rows[n][k] is not None)

    def show_support(self):
        row = self.rows[self.table.currentRow()]
        dialog = QDialog(self)
        dialog.setWindowTitle("Supporting evidence · " + row[1])
        dialog.resize(810, 460)
        tabs = QTabWidget()
        QVBoxLayout(dialog).addWidget(tabs)
        for label, ref in zip(("Before", "After"), row[3:]):
            if ref is None:
                continue
            snapshot = self.case.get_artifact(ref)
            record = json.loads(snapshot["details"])
            earlier = self.groups[self.before.currentData()]["time"] if row[0] == "Appeared" else None
            summary, matches = supporting_events(self.case, snapshot, earlier)
            view = QTextBrowser()
            view.setOpenLinks(False)
            view.anchorClicked.connect(lambda url: self.inspect.emit(int(url.path())))
            parts = [f"<h2>{escape(str(record.get('ProcessName') or 'Unknown process'))} · PID {escape(str(record.get('Id')))}</h2>",
                     f"<p><a href='{ref}'>Snapshot record #{ref}</a> · Start time: {escape(str(record.get('StartTimeUtc') or 'Unknown'))}</p>",
                     f"<p>{escape(summary)}</p>"]
            for status, event, source, stamp, reason in matches:
                parts.append(f"<p><b>{status}</b> · <a href='{event}'>{source} · record #{event}</a>"
                             f" · {escape(stamp)}<br>{escape(reason)}</p>")
            view.setHtml("".join(parts))
            tabs.addTab(view, label)
        dialog.exec()
