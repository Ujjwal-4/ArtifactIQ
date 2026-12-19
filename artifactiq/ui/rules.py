"""Local rule scan workspace."""
import hashlib
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QTime
from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton,
    QSplitter, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget, QAbstractItemView,
)

from .widgets import ScrollCombo
from ..forensics.rule_scan import load_scan, scan
from ..forensics.attribution import describe
from ..forensics.memory import images


class RulePage(QWidget):
    def __init__(self, window):
        super().__init__()
        self.owner = window
        self.report = None
        layout = QVBoxLayout(self)
        title = QLabel("Sigma & YARA")
        title.setStyleSheet("font-size: 22px; font-weight: 600")
        layout.addWidget(title)
        controls = QHBoxLayout()
        self.engine = ScrollCombo()
        self.engine.addItems(["Sigma", "YARA files", "YARA memory"])
        self.source = ScrollCombo()
        self.run = QPushButton("Choose rules and scan…")
        self.run.setObjectName("primary")
        self.run.clicked.connect(self.start)
        controls.addWidget(self.engine)
        controls.addWidget(self.source, 1)
        controls.addWidget(self.run)
        layout.addLayout(controls)
        self.hint = QLabel()
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.check_new)
        self.seen = set()
        schedule = QHBoxLayout()
        self.period = ScrollCombo()
        self.period.addItems(["Every hour", "Every 2 hours"])
        schedule.addWidget(self.period)
        self.watch = QPushButton("Watch new RAM dumps…")
        self.watch.clicked.connect(self.toggle_watch)
        schedule.addWidget(self.watch)
        self.watch_status = QLabel("Off · Checks newly indexed RAM sources while this case is open. No live capture.")
        self.watch_status.setTextFormat(Qt.PlainText)
        self.watch_status.setWordWrap(True)
        schedule.addWidget(self.watch_status, 1)
        layout.addLayout(schedule)
        self.engine.currentIndexChanged.connect(self.describe)
        self.describe()
        history = QHBoxLayout()
        history.addWidget(QLabel("Case history"))
        self.history = ScrollCombo()
        self.history.currentIndexChanged.connect(self.show_run)
        history.addWidget(self.history, 2)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter rule, path or technique…")
        self.search.textChanged.connect(self.filter_rows)
        history.addWidget(self.search, 1)
        layout.addLayout(history)
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.PlainText)
        layout.addWidget(self.summary)
        split = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Rule", "Evidence", "ATT&CK / tags", "Assessment", "Process / PID", "Path"])
        self.table.setColumnWidth(3, 170)
        self.table.setColumnWidth(4, 200)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 275)
        self.table.setColumnWidth(2, 160)
        self.table.currentCellChanged.connect(self.detail)
        split.addWidget(self.table)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        split.addWidget(self.details)
        split.setSizes([350, 150])
        layout.addWidget(split, 1)
        self.inspect = QPushButton("Inspect event")
        self.inspect.clicked.connect(self.open_event)
        layout.addWidget(self.inspect, 0, Qt.AlignRight)

    def describe(self):
        for widget in (self.period, self.watch, self.watch_status):
            widget.setVisible(self.engine.currentText() == "YARA memory" or self.timer.isActive())
        self.hint.setText([
            "Run Analysis first. Choose a trusted Windows Sigma YAML file. Unsupported syntax stops the scan.",
            "Scan indexed, non-deleted files up to 64 MiB each. RAM dump extensions are excluded.",
            "Flat Windows x64 .raw/.mem hits use the local symbols set in RAM dumps & Volatility. "
            "Run all offline first for network context. Other formats show file offsets only."
        ][self.engine.currentIndex()] + " Use only trusted rules. Matches require review and leave the triage score unchanged.")

    def stop_watch(self):
        self.timer.stop()
        self.seen.clear()
        self.period.setEnabled(True)
        self.watch.setText("Watch new RAM dumps…")
        self.watch_status.setText("Off · Checks newly indexed RAM sources while this case is open. No live capture.")
        self.describe()

    def toggle_watch(self):
        if self.timer.isActive():
            self.stop_watch()
            return
        name, _ = QFileDialog.getOpenFileName(self, "Choose trusted YARA rules for new dumps", "", "YARA (*.yar *.yara)")
        if not name:
            return
        try:
            self.watch_path = Path(name)
            with self.watch_path.open("rb") as stream:
                raw = stream.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Select rules up to 2 MiB.")
            self.watch_hash = hashlib.sha256(raw).hexdigest()
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Cannot start watch", str(exc))
            return
        self.seen = {r["digest"] for r in images(self.owner.case)}
        self.period.setEnabled(False)
        self.watch.setText("Stop RAM watch")
        self.timer.start((self.period.currentIndex() + 1) * 3600000)
        self.watch_status.setText(f"Watching new dumps · {self.watch_path.name} · Existing dumps excluded · No capture")

    def check_new(self):
        case = self.owner.case
        if not self.timer.isActive() or not case or self.owner._worker is not None:
            return
        pending = [r for r in images(case) if r["digest"] not in self.seen]
        if not pending:
            self.watch_status.setText(f"{QTime.currentTime().toString('HH:mm')} · No new dumps · {self.watch_path.name}")
            return
        source = pending[-1]["source_id"]
        symbols = self.owner.memory.symbols.text().strip()
        def done(run, error):
            if error:
                self.stop_watch()
                self.watch_status.setText(f"Watch stopped · {error}")
                return
            result = load_scan(case, run)
            if result["errors"] or not result["scanned"]:
                self.stop_watch()
                self.watch_status.setText(f"Watch stopped · Review incomplete scan #{run}")
            else:
                self.seen.update(r["digest"] for r in pending if r["source_id"] == source)
                self.watch_status.setText(f"Scan #{run} · {result['matches']} hits · {self.watch_path.name}")
            self.refresh()
        self.owner._start_job("Scheduled YARA memory",
                              lambda p, c: scan(case, source, "YARA memory", self.watch_path, p, c,
                                                symbols=symbols, expected_rule_hash=self.watch_hash), done)

    def refresh(self):
        case = self.owner.case
        previous = self.source.currentData()
        self.source.clear()
        for source in case.list_sources():
            if source["status"] == "ready":
                self.source.addItem(f"#{source['id']} · {source['name']}", source["id"])
        if self.source.findData(previous) >= 0:
            self.source.setCurrentIndex(self.source.findData(previous))
        self.run.setEnabled(bool(self.source.count()))
        self.history.blockSignals(True)
        self.history.clear()
        for row in case.rows("SELECT id,engine,source_id,created FROM rule_runs ORDER BY id DESC"):
            self.history.addItem(f"#{row['id']} · {row['engine']} · source {row['source_id']} · {row['created']}", row["id"])
        self.history.blockSignals(False)
        self.show_run()

    def start(self):
        engine = self.engine.currentText()
        source = self.source.currentData()
        mask = "Sigma (*.yml *.yaml)" if engine == "Sigma" else "YARA (*.yar *.yara)"
        path, _ = QFileDialog.getOpenFileName(self, "Choose trusted local rules", "", mask)
        if not path:
            return

        def done(_, error):
            if error and error != "cancelled":
                QMessageBox.warning(self, "Rule scan failed", error)
            elif not error:
                self.refresh()

        symbols = self.owner.memory.symbols.text().strip()
        self.owner._start_job(engine, lambda p, c: scan(self.owner.case, source, engine, path, p, c, symbols=symbols), done)

    def show_run(self):
        self.search.clear()
        self.report = None
        self.table.setRowCount(0)
        self.inspect.setEnabled(False)
        self.details.clear()
        run = self.history.currentData()
        if run is None:
            self.summary.setText("No saved scans. Add a source and choose a rule file to begin.")
            return
        try:
            self.report = r = load_scan(self.owner.case, run)
        except ValueError as exc:
            self.summary.setText(str(exc))
            return
        warning = "Incomplete scan · See errors below · " if r["errors"] else ""
        self.summary.setText(f"{warning}{r['rule_file']} · {r['source']} · {r['scanned']:,} scanned · "
                             f"{r['skipped']:,} skipped or out of scope · {r['matches']:,} hits · "
                             f"{len(r['hits']):,} saved" + (" · No coverage" if not r["scanned"] else ""))
        for col in (3, 4):
            self.table.setColumnHidden(col, r["engine"] != "YARA memory")
        self.table.setRowCount(len(r["hits"]))
        for i, h in enumerate(r["hits"]):
            ref = f"artifact-{h['artifact']}" if "artifact" in h else f"file-{h['file_id']}"
            a = h.get("attribution") or {}
            names = sorted({f"{p['name']} / {p['pid']}" for loc in a.get("locations", []) for p in loc["processes"]})
            for col, value in enumerate((h["rule"], ref, ", ".join(h.get("techniques", h.get("tags", []))),
                                         a.get("assessment", "Rescan for details"), ", ".join(names) or "—", h["path"])):
                self.table.setItem(i, col, QTableWidgetItem(value))
        if r["hits"]:
            self.table.setCurrentCell(0, 0)
        self.detail()

    def filter_rows(self, text):
        for row in range(self.table.rowCount()):
            self.table.setRowHidden(row, not any(text.casefold() in self.table.item(row, col).text().casefold()
                                                 for col in range(self.table.columnCount()) if not self.table.isColumnHidden(col)))
        self.detail()

    def selected(self):
        row = self.table.currentRow()
        if self.report and row >= 0 and not self.table.isRowHidden(row):
            return self.report["hits"][row]
        return {}

    def detail(self):
        h = self.selected()
        self.inspect.setEnabled("artifact" in h)
        if self.report:
            lines = [describe(h["attribution"]), ""] if h.get("attribution") else []
            lines.extend(f"{k} · {v}" for k, v in h.items() if k != "attribution")
            lines.extend([f"Rule file SHA-256 · {self.report['rule_sha256']}",
                          f"Result SHA-256 · {self.report['digest']}", *self.report["errors"]])
            self.details.setPlainText("\n".join(lines))

    def open_event(self):
        item = self.selected()
        if self.owner.case.get_artifact(item["artifact"]):
            self.owner.inspect_artifact(item["artifact"])
        else:
            QMessageBox.information(self, "Historical scan", "This event is no longer in the current analysis.")

