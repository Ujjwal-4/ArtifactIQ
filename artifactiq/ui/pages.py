from __future__ import annotations

import csv
from datetime import datetime, timezone

from .widgets import ScrollCombo, TableActions, tip
from PySide6.QtCore import QSignalBlocker, QSortFilterProxyModel, Qt, Signal
from PySide6.QtWidgets import QSizePolicy, QCheckBox, QInputDialog
from pathlib import Path
from ..core.custody import companion, compare, protect, read_checkpoint, snapshot, write_checkpoint
from PySide6.QtWidgets import (QApplication, QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox,
                               QPushButton, QStyle, QTableView, QTextBrowser, QVBoxLayout, QWidget)

from .widgets import Histogram, RowsModel, fmt_size, fmt_time, artifact_time, source_local_time
from ..core.reports import check_output


def _table(model, proxy=None):
    view = QTableView()
    TableActions(view)
    if proxy is None:
        proxy = QSortFilterProxyModel(view)
        proxy.setSourceModel(model)
    proxy.setSortRole(Qt.UserRole)
    proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
    proxy.setFilterKeyColumn(-1)
    view.setModel(proxy)
    view.setSortingEnabled(True)
    view.setSelectionBehavior(QTableView.SelectRows)
    view.setSelectionMode(QTableView.SingleSelection)
    view.setAlternatingRowColors(True)
    view.setShowGrid(False)
    view.verticalHeader().setVisible(False)
    view.verticalHeader().setDefaultSectionSize(26)
    view.horizontalHeader().setStretchLastSection(True)
    view.setEditTriggers(QTableView.NoEditTriggers)
    return view, proxy


def _col(header, getter):
    return (header, getter)


class ListingPage(QWidget):
    """Autopsy-style results table for a folder or a file view."""
    fileSelected = Signal(object)
    openDir = Signal(int, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        style = QApplication.style()
        self._dir_icon = style.standardIcon(QStyle.SP_DirIcon)
        self._file_icon = style.standardIcon(QStyle.SP_FileIcon)

        cols = [
            _col("Name", lambda r: (r["name"], r["name"].lower())),
            _col("Path", lambda r: (r["path"], r["path"].lower())),
            _col("Type", lambda r: (("Directory" if r["is_dir"] else (r["ext"] or "file")),) * 2),
            _col("Size", lambda r: ("" if r["is_dir"] else fmt_size(r["size"]), r["size"] or 0)),
            _col("Modified (UTC)", lambda r: (fmt_time(r["mtime"]), r["mtime"] or 0)),
            _col("Accessed (UTC)", lambda r: (fmt_time(r["atime"]), r["atime"] or 0)),
            _col("Changed (UTC)", lambda r: (fmt_time(r["ctime"]), r["ctime"] or 0)),
            _col("Created (UTC)", lambda r: (fmt_time(r["crtime"]), r["crtime"] or 0)),
            _col("Deleted", lambda r: ("Yes" if r["deleted"] else "", r["deleted"])),
        ]
        self.model = RowsModel(cols)
        self.model.icon_fn = lambda r: self._dir_icon if r["is_dir"] else self._file_icon
        self.model.alert_fn = lambda r: bool(r["deleted"])
        self.view, self.proxy = _table(self.model)

        self.title = QLabel("")
        self.title.setTextFormat(Qt.PlainText)
        self.title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.title.setWordWrap(True)
        self.title.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.title.setObjectName("title")
        self.count = QLabel("")
        self.count.setObjectName("muted")
        self.filter = QLineEdit(placeholderText="Filter results...")
        self.filter.setClearButtonEnabled(True)
        self.filter.setMaximumWidth(260)
        self.filter.textChanged.connect(self.proxy.setFilterFixedString)

        top = QHBoxLayout()
        top.addWidget(self.title, 1)
        top.addWidget(self.count)
        top.addWidget(self.filter)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 4)
        lay.addLayout(top)
        lay.addWidget(self.view)

        self.view.selectionModel().currentRowChanged.connect(self._on_row)
        self.view.doubleClicked.connect(self._on_double)

    def set_rows(self, title, rows, show_path=False, note=""):
        self.title.setText(title)
        self.title.setToolTip(tip(title))
        self.count.setText(f"{len(rows):,} items{note}")
        self.filter.clear()
        self.model.set_rows(rows)
        self.view.setColumnHidden(1, not show_path)
        self.view.sortByColumn(-1, Qt.AscendingOrder)
        for i, w in enumerate((260, 440, 90, 90, 150, 150, 150, 150, 70)):
            self.view.setColumnWidth(i, w)
        self.fileSelected.emit(None)

    def _row_for(self, index):
        return self.model.row_at(self.proxy.mapToSource(index).row())

    def _on_row(self, cur, _prev):
        self.fileSelected.emit(self._row_for(cur) if cur.isValid() else None)

    def _on_double(self, index):
        r = self._row_for(index)
        if r["is_dir"]:
            self.openDir.emit(r["source_id"], r["path"])


class TimelinePage(QWidget):
    itemSelected = Signal(object, object)  # (file_id, artifact_id)
    KINDS = ["All events", "Artifacts only", "Unknown time", "Login activity", "Registry activity", "USB Devices", "Modified", "Accessed", "Changed", "Created"]
    E = " UNION ALL ".join(
        f"SELECT id AS file_id, NULL AS artifact_id, {col} AS ts, '{kind}' AS kind, name, path, deleted, source_id, NULL AS category, NULL AS local_details "
        f"FROM files WHERE {col}>0" for col, kind in (("mtime","Modified"), ("atime","Accessed"), ("ctime","Changed"), ("crtime","Created"))
    ) + (" UNION ALL SELECT a.file_id, a.id, NULLIF(a.ts,0), a.type, COALESCE(a.title,''), COALESCE(f.path,''), "
         "0, a.source_id, a.category, CASE WHEN a.module='USB install log' THEN a.details END FROM artifacts a LEFT JOIN files f ON f.id=a.file_id")
    LIMIT = 1000

    def __init__(self, parent=None):
        super().__init__(parent)
        self.case = None
        self.month = None
        self.offset = 0
        cols = [
            _col("Time", lambda r: (artifact_time(r), r["ts"] or 0)),
            _col("Event", lambda r: (r["kind"], r["kind"])),
            _col("Name / summary", lambda r: (r["name"], r["name"].lower())),
            _col("Source path", lambda r: (r["path"], r["path"].lower())),
            _col("Deleted", lambda r: ("Yes" if r["deleted"] else "", r["deleted"])),
        ]
        self.model = RowsModel(cols)
        self.model.alert_fn = lambda r: bool(r["deleted"])
        self.view, self.proxy = _table(self.model)
        self.hist = Histogram()
        self.kind = ScrollCombo()
        self.kind.addItems(self.KINDS)
        self.count = QLabel("")
        self.count.setObjectName("muted")
        title = QLabel("Timeline")
        title.setObjectName("title")
        hint = self.hint = QLabel("Click a bar to filter by month.")
        hint.setObjectName("muted")
        top = QHBoxLayout()
        top.addWidget(title)
        top.addWidget(hint)
        top.addStretch()
        top.addWidget(self.count)
        top.addWidget(self.kind)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 4)
        lay.addLayout(top)
        filters = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Search event, name or path · press Enter")
        self.search.setClearButtonEnabled(True)
        self.source = ScrollCombo()
        self.source.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.source.setMinimumContentsLength(14)
        self.source.addItem("All sources", None)
        filters.addWidget(self.search, 1)
        filters.addWidget(self.source)
        reset = QPushButton("Reset filters")
        reset.clicked.connect(lambda: self.reset_filters())
        filters.addWidget(reset)
        self.export = QPushButton("Export CSV…")
        self.export.clicked.connect(self.export_csv)
        filters.addWidget(self.export)
        lay.addLayout(filters)
        lay.addWidget(self.hist)
        lay.addWidget(self.view)
        nav = QHBoxLayout()
        self.prev, self.next = QPushButton("Previous"), QPushButton("Next")
        nav.addStretch()
        nav.addWidget(self.prev)
        nav.addWidget(self.next)
        lay.addLayout(nav)
        self.prev.clicked.connect(lambda: self.page(-1))
        self.next.clicked.connect(lambda: self.page(1))
        self.search.editingFinished.connect(self.refresh)
        self.source.currentIndexChanged.connect(self.refresh)
        self.kind.currentIndexChanged.connect(lambda _: self.refresh())
        self.hist.monthSelected.connect(self._on_month)
        self.view.selectionModel().currentRowChanged.connect(self._on_row)

    def set_case(self, case):
        self.case = case
        self.search.clear()
        self.source.blockSignals(True)
        self.source.clear()
        self.source.addItem("All sources", None)
        for row in case.list_sources() if case else []:
            self.source.addItem(f"#{row['id']} · {row['name']}", row["id"])
        self.source.blockSignals(False)
        self.kind.setCurrentIndex(0)

    def reset_filters(self, kind="All events", *, refresh=True):
        with QSignalBlocker(self.source), QSignalBlocker(self.kind):
            self.search.clear()
            self.source.setCurrentIndex(0)
            self.kind.setCurrentText(kind)
        if refresh:
            self.refresh()

    def _on_month(self, month):
        self.month = month
        self.offset = 0
        self._load_events()

    def _kind_clauses(self):
        k = self.kind.currentText()
        clauses, params = [], []
        if k == "Artifacts only":
            clauses.append("artifact_id IS NOT NULL")
        elif k == "Login activity":
            clauses.append("""artifact_id IN (
                SELECT id FROM artifacts WHERE module IN ('Event logs','Structured events')
                AND CASE WHEN json_valid(details) THEN CAST(json_extract(details,'$.event_id') AS TEXT)
                    END IN ('4624','4625','4634','4647','4648'))""")
        elif k == "Registry activity":
            clauses.append("artifact_id IN (SELECT id FROM artifacts WHERE module IN ('Registry','Registry export'))")
        elif k == "USB Devices":
            clauses.append("category='USB Devices'")
        elif k == "Unknown time":
            clauses.append("ts IS NULL")
        elif k != "All events":
            clauses.extend(["artifact_id IS NULL", "kind=?"])
            params.append(k)
        if self.source.currentData() is not None:
            clauses.append("source_id=?")
            params.append(self.source.currentData())
        if self.search.text().strip():
            clauses.append("(kind LIKE ? OR name LIKE ? OR path LIKE ?)")
            params.extend(["%" + self.search.text().strip() + "%"] * 3)
        return clauses, params

    def refresh(self):
        if self.case is None:
            return
        self.month = None
        self.offset = 0
        clauses, params = self._kind_clauses()
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        data = self.case.rows(
            f"SELECT strftime('%Y-%m', ts, 'unixepoch') m, COUNT(*) c FROM ({self.E}) {where} GROUP BY m ORDER BY m", params)
        months = [(r["m"], r["c"]) for r in data if r["m"]]
        self.hist.set_data(months)
        self.hist.setVisible(bool(months))
        self.hint.setText("Click a bar to filter by UTC month." if months else
                          "UTC unavailable. Local times shown where recorded." if data else
                          "No matching events. Check the filters.")
        if self.kind.currentText() == "Login activity" and not data:
            self.hint.setText("No matching logins. Check filters or analyze a Security log.")
        if self.kind.currentText() == "Registry activity":
            self.hint.setText("Key last write times where available." if data else
                              "No matching entries. Check filters or analyze a registry snapshot.")
        self.totals = {r["m"]: r["c"] for r in data}
        self._load_events()

    def query(self):
        clauses, params = self._kind_clauses()
        if self.month:
            y, m = map(int, self.month.split("-"))
            start = int(datetime(y, m, 1, tzinfo=timezone.utc).timestamp())
            end = int(datetime(y + (m == 12), (m % 12) + 1, 1, tzinfo=timezone.utc).timestamp())
            clauses += ["ts>=?", "ts<?"]
            params += [start, end]
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return f"FROM ({self.E}) {where}", params

    def page(self, direction):
        self.offset += direction * self.LIMIT
        self._load_events()

    def _load_events(self):
        query, params = self.query()
        total = self.totals.get(self.month, 0) if self.month else sum(self.totals.values())
        rows = self.case.rows(f"SELECT * {query} ORDER BY ts DESC, source_id, file_id, artifact_id, kind LIMIT ? OFFSET ?",
                              [*params, self.LIMIT, self.offset])
        self.model.set_rows(rows)
        self.itemSelected.emit(None, None)
        self.count.setText(f"{self.offset+1:,}–{self.offset+len(rows):,} of {total:,}" if total else "0 events")
        self.prev.setEnabled(self.offset > 0)
        self.next.setEnabled(self.offset + len(rows) < total)
        self.view.sortByColumn(0, Qt.DescendingOrder)
        for i, w in enumerate((228, 170, 330, 440, 70)):
            self.view.setColumnWidth(i, w)

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export filtered timeline", "timeline.csv", "CSV (*.csv)")
        if not path:
            return
        query, params = self.query()
        try:
            check_output(self.case, path)
            with open(path, "w", newline="", encoding="utf-8-sig") as out:
                writer = csv.writer(out)
                writer.writerow(["UTC time", "Event", "Summary", "Path", "Source ID", "File ID", "Artifact ID", "Source local time (offset unknown)"])
                for r in self.case.conn().execute(f"SELECT * {query} ORDER BY ts DESC, source_id, file_id, artifact_id, kind", params):
                    writer.writerow([fmt_time(r["ts"]), r["kind"], r["name"], r["path"], r["source_id"], r["file_id"], r["artifact_id"], source_local_time(r["local_details"])])
            self.case.log("Timeline exported", path)
            companion(self.case, path)
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Timeline export", str(exc))

    def _on_row(self, cur, _prev):
        if cur.isValid():
            r = self.model.row_at(self.proxy.mapToSource(cur).row())
            self.itemSelected.emit(r["file_id"], r["artifact_id"])


class ArtifactsPage(QWidget):
    artifactSelected = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        cols = [
            _col("Time", lambda r: (artifact_time(r), r["ts"] or 0)),
            _col("Type", lambda r: (r["type"], r["type"])),
            _col("Summary", lambda r: (r["title"] or "", (r["title"] or "").lower())),
            _col("MITRE", lambda r: ((r["mitre_id"] or ""), (r["mitre_id"] or ""))),
            _col("Confidence", lambda r: ((r["confidence"] or ""), (r["confidence"] or ""))),
            _col("Source file", lambda r: (r["path"] or "", (r["path"] or "").lower())),
        ]
        self.model = RowsModel(cols)
        self.view, self.proxy = _table(self.model)
        self.title = QLabel("")
        self.title.setObjectName("title")
        self.count = QLabel("")
        self.count.setObjectName("muted")
        self.filter = QLineEdit(placeholderText="Filter results...")
        self.filter.setClearButtonEnabled(True)
        self.filter.setMaximumWidth(260)
        self.filter.textChanged.connect(self.proxy.setFilterFixedString)
        top = QHBoxLayout()
        top.addWidget(self.title)
        top.addWidget(self.count)
        top.addStretch()
        self.open_usb = QPushButton("View USB timeline")
        top.addWidget(self.open_usb)
        top.addWidget(self.filter)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 4)
        lay.addLayout(top)
        lay.addWidget(self.view)
        self.view.selectionModel().currentRowChanged.connect(self._on_row)

    def set_rows(self, title, rows):
        self.open_usb.setVisible(title == "USB Devices")
        self.title.setText(title)
        self.count.setText(f"{len(rows):,} items")
        self.filter.clear()
        self.model.set_rows(rows)
        self.view.sortByColumn(0, Qt.DescendingOrder)
        for i, w in enumerate((228, 190, 380, 90, 90, 440)):
            self.view.setColumnWidth(i, w)
        self.artifactSelected.emit(None)

    def _on_row(self, cur, _prev):
        if cur.isValid():
            self.artifactSelected.emit(self.model.row_at(self.proxy.mapToSource(cur).row()))
        else:
            self.artifactSelected.emit(None)


class MitrePage(QWidget):
    techniqueSelected = Signal(str)
    ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

    def __init__(self, parent=None):
        super().__init__(parent)
        cols = [
            _col("Technique", lambda r: (r["id"], r["id"])),
            _col("Name", lambda r: (r["name"], r["name"].lower())),
            _col("Tactic", lambda r: (r["tactic"], r["tactic"])),
            _col("Indicators", lambda r: (str(r["n"]), r["n"])),
            _col("Severity", lambda r: (r["confidence"], self.ORDER.get(r["confidence"], 0))),
            _col("First seen (UTC)", lambda r: (fmt_time(r["first"]), r["first"] or 0)),
            _col("Last seen (UTC)", lambda r: (fmt_time(r["last"]), r["last"] or 0)),
        ]
        self.model = RowsModel(cols)
        self.view, self.proxy = _table(self.model)
        title = QLabel("MITRE ATT&CK")
        title.setObjectName("title")
        hint = QLabel("Indicators, not proof: each tag is a lead for the examiner. Double-click a row to see its artifacts.")
        hint.setWordWrap(True)
        hint.setObjectName("muted")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 4)
        row = QHBoxLayout()
        row.addWidget(title)
        row.addWidget(hint)
        row.addStretch()
        lay.addLayout(row)
        lay.addWidget(self.view)
        self.view.doubleClicked.connect(lambda i: self.techniqueSelected.emit(
            self.model.row_at(self.proxy.mapToSource(i).row())["id"]))

    def refresh_result(self, result):
        agg = {}
        for event in result["timeline"]:
            for finding in event["attack_findings"]:
                tid, severity = finding["technique_id"], finding["severity"]
                a = agg.setdefault(tid, dict(id=tid, name=finding["technique"], tactic=finding["tactic"],
                                             n=0, confidence=severity, first=None, last=None))
                a["n"] += 1
                if self.ORDER.get(severity, 0) > self.ORDER.get(a["confidence"], 0):
                    a["confidence"] = severity
                if event["timestamp_epoch"] is not None:
                    if a["first"] is None:
                        a["first"] = event["timestamp_epoch"]
                    a["last"] = event["timestamp_epoch"]
        self.model.set_rows(sorted(agg.values(), key=lambda a: (-self.ORDER[a["confidence"]], -a["n"])))
        for i, w in enumerate((90, 380, 150, 80, 90, 150, 150)):
            self.view.setColumnWidth(i, w)


class CustodyPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.case = None
        cols = [
            _col("#", lambda r: (str(r["id"]), r["id"])),
            _col("Time (UTC)", lambda r: (fmt_time(r["ts"]), r["ts"])),
            _col("Examiner", lambda r: (r["actor"], r["actor"])),
            _col("Action", lambda r: (r["action"], r["action"])),
            _col("Details", lambda r: (r["details"] or "", r["details"] or "")),
            _col("Entry hash", lambda r: (r["entry_hash"], r["entry_hash"])),
        ]
        self.model = RowsModel(cols)
        self.view, self.proxy = _table(self.model)
        title = QLabel("Chain of custody")
        title.setObjectName("title")
        hint = QLabel("Internal checks cannot detect a rewritten chain or a deleted tail. Compare with your latest independently stored checkpoint.")
        hint.setWordWrap(True)
        hint.setObjectName("muted")
        self.btn = QPushButton("Check internal links")
        self.btn.clicked.connect(self.verify)
        self.keyed = QCheckBox("Require HMAC passphrase")
        self.keyed.setToolTip("Use the same setting for export and comparison. Keep the passphrase outside the case.")
        self.export_anchor = QPushButton("Export checkpoint…")
        self.export_anchor.clicked.connect(self.export_checkpoint)
        self.check_anchor = QPushButton("Compare checkpoint…")
        self.check_anchor.setObjectName("primary")
        self.check_anchor.clicked.connect(self.compare_checkpoint)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.PlainText)
        top = QHBoxLayout()
        top.addWidget(self.btn)
        top.addWidget(self.keyed)
        top.addStretch()
        top.addWidget(self.export_anchor)
        top.addWidget(self.check_anchor)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 4)
        lay.addWidget(title)
        lay.addWidget(hint)
        lay.addLayout(top)
        lay.addWidget(self.status)
        lay.addWidget(self.view)

    def set_case(self, case):
        self.case = case

    def refresh(self):
        if self.case is None:
            return
        self.model.set_rows(self.case.rows("SELECT * FROM custody ORDER BY id"))
        self.status.setText("")
        for i, w in enumerate((50, 150, 110, 210, 420, 140)):
            self.view.setColumnWidth(i, w)
        self.view.sortByColumn(0, Qt.DescendingOrder)

    def verify(self):
        ok, bad, n = self.case.verify_custody()
        if ok:
            self.status.setText(f"{n} entries internally consistent. No external checkpoint checked.")
        else:
            self.status.setText(f"Chain broken at entry #{bad}.")

    def password(self, creating=False):
        if not self.keyed.isChecked():
            return None
        secret, ok = QInputDialog.getText(self, "Examiner-held passphrase",
            "Enter your checkpoint passphrase (at least 14 characters). It is never saved.", QLineEdit.Password)
        if not ok:
            raise ValueError("Cancelled.")
        if creating:
            confirmation, ok = QInputDialog.getText(self, "Confirm passphrase", "Repeat passphrase", QLineEdit.Password)
            if not ok or confirmation != secret:
                raise ValueError("Passphrases did not match. No checkpoint saved.")
        return secret

    def export_checkpoint(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save a new checkpoint outside the case",
                                               "ledger.custody.json", "JSON (*.json)")
        if not path:
            return
        try:
            check_output(self.case, path)
            if self.case.folder.resolve() in Path(path).resolve().parents:
                raise ValueError("Choose storage outside this case folder.")
            password = self.password(creating=True)
            cp = snapshot(self.case)
            if password is not None:
                cp = protect(cp, password)
            write_checkpoint(path, cp)
            mode = "HMAC-protected" if password is not None else "Unsigned"
            self.status.setText(f"{mode} checkpoint saved for {cp['entry_count']} entries. Keep it independently protected.")
        except FileExistsError:
            self.status.setText("Choose a new filename. Previous checkpoints are preserved.")
        except (ValueError, OSError) as exc:
            self.status.setText(str(exc))

    def compare_checkpoint(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select your latest independently stored checkpoint",
                                               "", "JSON (*.json)")
        if not path:
            return
        try:
            cp = read_checkpoint(path)
            password = self.password()
            additional = compare(self.case, cp, password)
            mode = "HMAC authenticated" if password is not None else "Unsigned checkpoint"
            self.status.setText(f"{mode} · First {cp['entry_count']} entries match. "
                                f"{additional} newer entries are outside this checkpoint.")
        except (ValueError, OSError) as exc:
            self.status.setText(f"Checkpoint comparison failed. {exc}")


class InfoPage(QTextBrowser):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFrameShape(QTextBrowser.NoFrame)

    def set_html(self, html: str):
        self.setHtml(f"<div style='margin:14px'>{html}</div>")
