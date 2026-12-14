from __future__ import annotations

import html
import os
import sqlite3
from pathlib import Path

from PySide6.QtCore import QSettings, Qt, QThread, Signal
from PySide6.QtGui import QAction, QBrush, QColor, QFont
from PySide6.QtWidgets import (QApplication, QDialog, QFileDialog, QHBoxLayout, QLabel, QListWidget,
                               QInputDialog, QMainWindow, QMessageBox, QProgressDialog, QPushButton, QSplitter, QStackedWidget,
                               QStyle, QToolBar, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from ..core.case import Case, CaseError
from ..forensics.fsimage import Cancelled, EvidenceReader
from ..forensics.ingest import ingest_source
from ..forensics.modules import run_modules
from ..core.reports import reviewed_branches
from ..forensics.acquisition import CAPABILITIES, acquire, verify_evidence
from ..forensics.volatile import RAM_CAPTURE, RAM_IMPORT
from ..forensics.investigation import analyze_case
from .investigation import BranchPage, GraphPage, PredictionPage, ReportPage
from .snapshot_diff import SnapshotPage
from .detail_panel import DetailPanel
from .dialogs import AddSourceDialog, NewCaseDialog
from .pages import ArtifactsPage, CustodyPage, InfoPage, ListingPage, MitrePage, TimelinePage
from .widgets import fmt_size, fmt_time

LIST_LIMIT = 50000
VIEWS = {  # key -> (label, SQL condition, params)
    "deleted": ("Deleted Files", "deleted=1 AND is_dir=0", ()),
    "documents": ("Documents", "is_dir=0 AND ext IN ('doc','docx','pdf','txt','rtf','odt','xls','xlsx','ppt','pptx','csv')", ()),
    "images": ("Images", "is_dir=0 AND ext IN ('jpg','jpeg','png','gif','bmp','tif','tiff','webp')", ()),
    "executables": ("Executables & Scripts", "is_dir=0 AND ext IN ('exe','dll','sys','msi','bat','cmd','ps1','vbs','js','scr')", ()),
    "archives": ("Archives", "is_dir=0 AND ext IN ('zip','rar','7z','gz','tar','iso')", ()),
}


class CaseWorker(QThread):
    progress = Signal(str)

    def __init__(self, job, parent):
        super().__init__(parent)
        self.job = job
        self.case = parent.case
        self.result = None
        self.error = None

    def run(self):
        try:
            self.result = self.job(self.progress.emit, self.isInterruptionRequested)
        except Cancelled:
            self.error = "cancelled"
        except Exception as exc:
            self.error = str(exc)
        finally:
            self.case.close_connection()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("ArtifactIQ")
        self.resize(1320, 820)
        self.case = None
        self.reader = EvidenceReader()
        self.settings = QSettings("ArtifactIQ", "ArtifactIQ")
        self.dir_items = {}
        self._worker = None
        self._progress = None
        self.result = None

        self._build_actions()
        self._build_menus()
        self._build_toolbar()
        self._build_central()
        self.status_label = QLabel("No case open")
        self.statusBar().addWidget(self.status_label)
        self._set_case_ui(False)

    # ---- construction ---------------------------------------------
    def _icon(self, name):
        return QApplication.style().standardIcon(getattr(QStyle, name))

    def _build_actions(self):
        def act(text, icon, slot, shortcut=None):
            a = QAction(self._icon(icon), text, self)
            a.triggered.connect(slot)
            if shortcut:
                a.setShortcut(shortcut)
            return a
        self.a_new = act("New Case", "SP_FileIcon", self.new_case, "Ctrl+N")
        self.a_open = act("Open Case", "SP_DirOpenIcon", self.open_case_dialog, "Ctrl+O")
        self.a_close = act("Close Case", "SP_DialogCloseButton", self.close_case)
        self.a_exit = act("Exit", "SP_DialogCloseButton", self.close, "Ctrl+Q")
        self.a_add = act("Add Data Source", "SP_DriveHDIcon", self.add_source, "Ctrl+Shift+A")
        self.a_analyze = act("Run Analysis", "SP_MediaPlay", self.run_analysis, "Ctrl+R")
        self.a_timeline = act("Timeline", "SP_FileDialogDetailedView", lambda: self.select_node("timeline"))
        self.a_custody = act("Chain of Custody", "SP_FileDialogInfoView", lambda: self.select_node("custody"))
        self.a_live = act("Acquire Windows evidence…", "SP_ComputerIcon", self.acquire_live)
        self.a_verify = act("Verify evidence hashes", "SP_DialogApplyButton", self.verify_hashes)
        self.a_note = act("Record custody entry…", "SP_FileDialogNewFolder", self.custody_note)
        self.a_graph = act("Event graph", "SP_FileDialogListView", lambda: self.select_node("graph"))
        self.a_branches = act("Predictive branches", "SP_ArrowRight", lambda: self.select_node("branches"))
        self.a_report = act("Triage & reports", "SP_FileIcon", lambda: self.select_node("report"))
        self.a_about = act("About ArtifactIQ", "SP_MessageBoxInformation", self.about)

    def _build_menus(self):
        mb = self.menuBar()
        m = mb.addMenu("&Case")
        m.addActions([self.a_new, self.a_open, self.a_close])
        m.addSeparator()
        m.addAction(self.a_exit)
        m = mb.addMenu("&Data Source")
        m.addActions([self.a_add, self.a_live, self.a_analyze, self.a_verify, self.a_note])
        m = mb.addMenu("&View")
        m.addActions([self.a_timeline, self.a_graph, self.a_branches, self.a_report, self.a_custody])
        m = mb.addMenu("&Help")
        m.addAction(self.a_about)

    def _build_toolbar(self):
        tb = QToolBar("Main")
        tb.setMovable(False)
        tb.setToolButtonStyle(Qt.ToolButtonTextUnderIcon)
        self.addToolBar(tb)
        tb.addActions([self.a_new, self.a_open])
        tb.addSeparator()
        tb.addActions([self.a_add, self.a_analyze])
        tb.addSeparator()
        tb.addActions([self.a_timeline, self.a_custody])

    def _build_central(self):
        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)
        self.stack.addWidget(self._welcome_page())

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setMinimumWidth(240)
        self.tree.currentItemChanged.connect(self._on_tree_select)

        self.info = InfoPage()
        self.info.setOpenLinks(False)
        self.info.anchorClicked.connect(lambda url: self.select_node(url.path()))
        self.listing = ListingPage()
        self.timeline = TimelinePage()
        self.custody = CustodyPage()
        self.artifacts = ArtifactsPage()
        self.mitre = MitrePage()
        self.graph, self.branches, self.report = GraphPage(), BranchPage(), ReportPage()
        self.predictions = PredictionPage()
        self.snapshot_diff = SnapshotPage()
        self.snapshot_diff.inspect.connect(self.inspect_artifact)
        self.predictions.inspect.connect(self.inspect_artifact)
        self.graph.inspect.connect(self.inspect_artifact)
        self.branches.inspect.connect(self.inspect_artifact)
        self.pages = QStackedWidget()
        self.pages.addWidget(self.snapshot_diff)
        for w in (self.info, self.listing, self.timeline, self.custody, self.artifacts, self.mitre, self.graph, self.predictions, self.branches, self.report):
            self.pages.addWidget(w)
        self.detail = DetailPanel()
        self.listing.fileSelected.connect(self.detail.show_file)
        self.listing.openDir.connect(self.navigate_to_dir)
        self.timeline.itemSelected.connect(self._on_timeline_item)
        self.artifacts.artifactSelected.connect(self._on_artifact)
        self.mitre.techniqueSelected.connect(self.show_technique)

        right = QSplitter(Qt.Vertical)
        right.addWidget(self.pages)
        right.addWidget(self.detail)
        right.setSizes([480, 300])
        right.setChildrenCollapsible(False)
        main = QSplitter(Qt.Horizontal)
        main.addWidget(self.tree)
        main.addWidget(right)
        main.setSizes([300, 1020])
        main.setChildrenCollapsible(False)
        self.stack.addWidget(main)

    def _welcome_page(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setAlignment(Qt.AlignCenter)
        title = QLabel("ArtifactIQ")
        title.setObjectName("h1")
        title.setAlignment(Qt.AlignCenter)
        sub = QLabel("Digital forensics workbench")
        sub.setObjectName("muted")
        sub.setAlignment(Qt.AlignCenter)
        b_new, b_open = QPushButton("New Case"), QPushButton("Open Case")
        b_new.setObjectName("primary")
        b_new.setMinimumWidth(150)
        b_open.setMinimumWidth(150)
        b_new.clicked.connect(self.new_case)
        b_open.clicked.connect(self.open_case_dialog)
        row = QHBoxLayout()
        row.setAlignment(Qt.AlignCenter)
        row.addWidget(b_new)
        row.addWidget(b_open)
        recent_label = QLabel("Recent cases")
        recent_label.setObjectName("muted")
        recent_label.setAlignment(Qt.AlignCenter)
        self.recent = QListWidget()
        self.recent.setFixedSize(440, 120)
        self.recent.itemDoubleClicked.connect(lambda it: self.open_case(it.text()))
        self._fill_recent()
        for wdg in (title, sub):
            lay.addWidget(wdg)
        lay.addSpacing(18)
        lay.addLayout(row)
        lay.addSpacing(26)
        lay.addWidget(recent_label)
        lay.addWidget(self.recent, alignment=Qt.AlignCenter)
        return w

    def _fill_recent(self):
        self.recent.clear()
        for p in self.settings.value("recent", []) or []:
            if (Path(p) / "case.db").exists():
                self.recent.addItem(p)

    def _set_case_ui(self, on: bool):
        for a in (self.a_close, self.a_add, self.a_analyze, self.a_timeline, self.a_custody, self.a_live, self.a_verify,
                  self.a_note, self.a_graph, self.a_branches, self.a_report):
            a.setEnabled(on)

    # ---- case lifecycle -------------------------------------------
    def new_case(self):
        default = self.settings.value("last_dir", str(Path.home() / "ArtifactIQ Cases"))
        dlg = NewCaseDialog(self, default)
        if dlg.exec() != QDialog.Accepted:
            return
        base, name, examiner, notes = dlg.values
        try:
            case = Case.create(base, name, examiner, notes)
        except (CaseError, OSError) as exc:
            QMessageBox.warning(self, "New case", str(exc))
            return
        self.settings.setValue("last_dir", base)
        self.load_case(case)

    def open_case_dialog(self):
        d = QFileDialog.getExistingDirectory(self, "Open case folder", self.settings.value("last_dir", str(Path.home())))
        if d:
            self.open_case(d)

    def open_case(self, folder):
        try:
            self.load_case(Case.open(folder))
        except (CaseError, OSError, sqlite3.Error) as exc:
            QMessageBox.warning(self, "Open case", str(exc))

    def load_case(self, case: Case):
        self.close_case(silent=True)
        self.case = case
        self.reader = EvidenceReader()
        self.timeline.set_case(case)
        self.custody.set_case(case)
        self.detail.set_context(case, self.reader)
        recents = [p for p in (self.settings.value("recent", []) or []) if p != str(case.folder)]
        self.settings.setValue("recent", [str(case.folder)] + recents[:7])
        self._fill_recent()
        self._set_case_ui(True)
        self.setWindowTitle(f"ArtifactIQ - {case.name}")
        self.stack.setCurrentIndex(1)
        self.refresh_tree()
        self.select_node("section_case")

    def close_case(self, silent=False):
        if self.case is None:
            return
        self.case.log("Case closed", "")
        self.case.close_connection()
        self.case = None
        self.result = None
        self.timeline.set_case(None)
        self.custody.set_case(None)
        self.tree.clear()
        self.dir_items = {}
        self.detail.set_context(None, None)
        self._set_case_ui(False)
        self.setWindowTitle("ArtifactIQ")
        self.status_label.setText("No case open")
        if not silent:
            self.stack.setCurrentIndex(0)

    def closeEvent(self, e):
        if self._worker is not None:
            self._worker.requestInterruption()
            self.statusBar().showMessage("Stopping the running operation before closing…")
            self._close_after_work = True
            e.ignore()
            return
        self.close_case(silent=True)
        super().closeEvent(e)

    # ---- data sources ---------------------------------------------
    def add_source(self):
        if not self.case:
            return
        dlg = AddSourceDialog(self)
        if dlg.exec() != QDialog.Accepted:
            return
        kind, path, name, do_hash = dlg.values
        size = os.path.getsize(path) if kind != "folder" else 0
        sid = self.case.add_source(kind, name, path, size)
        self.case.log("Data source added", f"{kind}: {path}")
        self.start_ingest(sid, do_hash and kind != "folder")

    def start_ingest(self, sid, do_hash):
        self._start_job("Adding data source",
                        lambda progress, cancel: ingest_source(self.case, sid, do_hash, progress, cancel),
                        lambda _, error: self._ingest_finished(sid, error))

    def _start_job(self, title, job, callback):
        if self._worker is not None:
            return
        self._close_after_work = False
        self._callback = callback
        self._worker = CaseWorker(job, self)
        self._progress = QProgressDialog("Starting…", "Cancel", 0, 0, self)
        self._progress.setWindowTitle(title)
        self._progress.setWindowModality(Qt.WindowModal)
        self._progress.setMinimumDuration(0)
        self._progress.setAutoClose(False)
        self._worker.progress.connect(self._progress.setLabelText)
        self._progress.canceled.connect(self._worker.requestInterruption)
        self._worker.finished.connect(self._job_finished)
        self._set_case_ui(False)
        self.a_new.setEnabled(False)
        self.a_open.setEnabled(False)
        self._progress.show()
        self._worker.start()

    def _job_finished(self):
        worker, dialog = self._worker, self._progress
        self._worker = self._progress = None
        dialog.close()
        dialog.deleteLater()
        worker.deleteLater()
        self._set_case_ui(True)
        self.a_new.setEnabled(True)
        self.a_open.setEnabled(True)
        self.result = None
        if self._close_after_work:
            self.close()
        else:
            self._callback(worker.result, worker.error)

    def acquire_live(self):
        scope, ok = QInputDialog.getItem(self, "Acquire Windows evidence", "Copy into this case and record SHA-256 hashes for",
                                         [*CAPABILITIES, "All snapshots and artifact sources", RAM_CAPTURE, RAM_IMPORT], 0, False)
        if not ok:
            return
        selected = None
        if scope == RAM_CAPTURE:
            selected, _ = QFileDialog.getOpenFileName(self, "Select your WinPmem Mini executable to capture physical RAM",
                                                      "", "WinPmem Mini (winpmem_mini*.exe)")
        elif scope == RAM_IMPORT:
            selected, _ = QFileDialog.getOpenFileName(self, "Select a memory image to preserve", "",
                                                      "Memory images (*.raw *.mem *.dmp);;All files (*)")
        if selected == "":
            return
        if scope == "All snapshots and artifact sources":
            scope = "All supported sources"
        self._start_job("Acquiring Windows evidence", lambda p, c: acquire(self.case, scope, p, c, selected),
                        self._ingest_finished)

    def verify_hashes(self):
        def finished(summary, error):
            self.select_node("custody")
            QMessageBox.information(self, "Evidence integrity", error or summary)
        self._start_job("Verifying evidence hashes", lambda p, c: verify_evidence(self.case, p, c), finished)

    def custody_note(self):
        note, ok = QInputDialog.getMultiLineText(self, "Record custody entry", "Handling, transfer or review details")
        if ok and note.strip():
            self.case.log("Examiner custody entry", note.strip())
            self.select_node("custody")

    def _ingest_finished(self, sid, error):
        self.timeline.set_case(self.case)
        self.refresh_tree()
        if error == "cancelled":
            QMessageBox.information(self, "Add data source", "Operation cancelled. See the custody ledger for the session record.")
        elif error:
            QMessageBox.warning(self, "Add data source", f"Could not index this data source:\n\n{error}")
        else:
            self.select_node("source", source_id=sid)

    def run_analysis(self):
        if not self.case:
            return
        ids = [s["id"] for s in self.case.list_sources() if s["status"] == "ready"]
        if not ids:
            QMessageBox.information(self, "Run analysis", "Add a data source first.")
            return
        def analyze(progress, cancel):
            reader = EvidenceReader()
            for sid in ids:
                run_modules(self.case, reader, sid, progress, cancel)
            progress("Correlating events and ranking branches…")
            return analyze_case(self.case)
        self._start_job("Running analysis", analyze, self._analysis_finished)

    def _analysis_finished(self, result, error):
        self.timeline.set_case(self.case)
        self.refresh_tree()
        self.result = result
        if error == "cancelled":
            QMessageBox.information(self, "Run analysis", "Analysis was cancelled.")
        elif error:
            QMessageBox.warning(self, "Run analysis", f"Analysis failed:\n\n{error}")
        else:
            self.select_node("report")

    def investigation(self):
        if self.result is None:
            self.result = analyze_case(self.case)
        reviewed_branches(self.case, self.result)
        return self.result

    def inspect_artifact(self, artifact_id):
        row = self.case.get_artifact(artifact_id)
        if row is None:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Evidence record · artifact-{artifact_id}")
        dlg.resize(720, 450)
        pane = DetailPanel(dlg)
        pane.set_context(self.case, self.reader)
        pane.show_artifact(row)
        QVBoxLayout(dlg).addWidget(pane)
        dlg.exec()

    def _on_artifact(self, row):
        self.detail.show_artifact(self.case.get_artifact(row["id"]) if row is not None else None)

    def _on_timeline_item(self, file_id, artifact_id):
        if self.case is None:
            return
        if artifact_id:
            self.detail.show_artifact(self.case.get_artifact(artifact_id))
        else:
            self.detail.show_file(self.case.get_file(file_id) if file_id else None)

    def show_technique(self, tid):
        events = self.investigation()["timeline"]
        rows = []
        name = ""
        for e in events:
            for f in e["attack_findings"]:
                if f["technique_id"] == tid:
                    name = f["technique"]
                    rows.append(dict(id=e["artifact_id"], ts=e["timestamp_epoch"], type=e["type"], title=e["detail"],
                                     path=e["evidence_path"], mitre_id=tid, confidence=f["severity"]))
                    break
        self.detail.show()
        self.artifacts.set_rows(f"{tid}  {name}", rows)
        self.pages.setCurrentWidget(self.artifacts)

    # ---- tree ------------------------------------------------------
    def refresh_tree(self):
        case = self.case
        self.result = None
        self.tree.blockSignals(True)
        self.tree.clear()
        self.dir_items = {}
        style = QApplication.style()
        dir_icon, drive_icon = style.standardIcon(QStyle.SP_DirIcon), style.standardIcon(QStyle.SP_DriveHDIcon)
        bold = QFont()
        bold.setBold(True)

        def mk(parent, text, data, icon=None, header=False, red=False):
            it = QTreeWidgetItem(parent if parent is not None else self.tree, [text])
            it.setData(0, Qt.UserRole, data)
            if icon:
                it.setIcon(0, icon)
            if header:
                it.setFont(0, bold)
            if red:
                it.setForeground(0, QBrush(QColor("#b42318")))
            return it

        ds = mk(None, "Data Sources", {"kind": "section_ds"}, header=True)
        for s in case.list_sources():
            label = s["name"] + ("" if s["status"] == "ready" else f"  ({s['status']})")
            s_item = mk(ds, label, {"kind": "source", "source_id": s["id"]}, drive_icon)
            parents = {"/": s_item}
            for d in case.rows("SELECT name, path, parent, deleted FROM files WHERE source_id=? AND is_dir=1 ORDER BY path", (s["id"],)):
                it = mk(parents.get(d["parent"], s_item), d["name"],
                        {"kind": "dir", "source_id": s["id"], "path": d["path"]}, dir_icon, red=bool(d["deleted"]))
                parents[d["path"]] = it
                self.dir_items[(s["id"], d["path"])] = it
        art = mk(None, "Data Artifacts", {"kind": "section_art"}, header=True)
        cats = case.rows("SELECT category, COUNT(*) n FROM artifacts GROUP BY category ORDER BY category")
        for c in cats:
            mk(art, f"{c['category']} ({c['n']:,})", {"kind": "artifacts", "category": c["category"]})
        if not cats:
            mk(art, "Run Analysis to populate", {"kind": "section_art"})
        fv = mk(None, "File Views", {"kind": "section_fv"}, header=True)
        for key, (label, cond, params) in VIEWS.items():
            n = case.scalar(f"SELECT COUNT(*) FROM files WHERE {cond}", params) or 0
            mk(fv, f"{label} ({n:,})", {"kind": "view", "view": key}, red=(key == "deleted" and n > 0))
        an = mk(None, "Analysis", {"kind": "section_an"}, header=True)
        mk(an, "Timeline", {"kind": "timeline"})
        mk(an, "Compare live snapshots", {"kind": "snapshot_diff"})
        mk(an, "MITRE ATT&CK", {"kind": "mitre"})
        for key, label in (("graph", "Event graph"), ("predictions", "Activity predictions"), ("branches", "Predictive branches"), ("report", "Triage & reports")):
            mk(an, label, {"kind": key})
        cs = mk(None, "Case", {"kind": "section_case"}, header=True)
        mk(cs, "Investigation dashboard", {"kind": "dashboard"})
        mk(cs, "Chain of Custody", {"kind": "custody"})
        for it in (ds, art, fv, an, cs):
            it.setExpanded(True)
        self.tree.blockSignals(False)
        n = case.scalar("SELECT COUNT(*) FROM files") or 0
        self.status_label.setText(f"Case: {case.name}    |    Examiner: {case.examiner}    |    {n:,} items indexed")

    def _iter_items(self):
        stack = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        while stack:
            it = stack.pop()
            yield it
            stack.extend(it.child(i) for i in range(it.childCount()))

    def _reveal(self, item):
        p = item.parent()
        while p:
            p.setExpanded(True)
            p = p.parent()
        self.tree.setCurrentItem(item)
        self.tree.scrollToItem(item)

    def select_node(self, kind, **match):
        if not self.case:
            return None
        for it in self._iter_items():
            d = it.data(0, Qt.UserRole) or {}
            if d.get("kind") == kind and all(d.get(k) == v for k, v in match.items()):
                if self.tree.currentItem() is it:
                    self._on_tree_select(it, None)
                else:
                    self._reveal(it)
                return it

    def navigate_to_dir(self, source_id, path):
        it = self.dir_items.get((source_id, path))
        if it:
            self._reveal(it)

    def _on_tree_select(self, cur, _prev):
        if cur is None or self.case is None:
            return
        d = cur.data(0, Qt.UserRole) or {}
        kind = d.get("kind")
        self.detail.setVisible(kind in ("source", "dir", "view", "timeline", "artifacts"))
        if kind in ("dashboard", "section_case", "section_ds", "section_fv", "section_an", "section_art"):
            self._show_summary()
        elif kind in ("source", "dir"):
            sid, path = d["source_id"], d.get("path", "/")
            rows = self.case.rows(
                "SELECT * FROM files WHERE source_id=? AND parent=? ORDER BY is_dir DESC, name COLLATE NOCASE LIMIT ?",
                (sid, path, LIST_LIMIT))
            if kind == "source":
                s = self.case.get_source(sid)
                title = f"{s['name']}  -  {s['kind']}" + (f"  -  SHA-256 {s['sha256'][:16]}..." if s["sha256"] else "")
            else:
                title = path
            self.listing.set_rows(title, rows)
            self.pages.setCurrentWidget(self.listing)
        elif kind == "view":
            label, cond, params = VIEWS[d["view"]]
            rows = self.case.rows(f"SELECT * FROM files WHERE {cond} ORDER BY name COLLATE NOCASE LIMIT ?", (*params, LIST_LIMIT))
            self.listing.set_rows(label, rows, show_path=True)
            self.pages.setCurrentWidget(self.listing)
        elif kind == "artifacts":
            rows = self.case.rows(
                "SELECT a.*, f.path AS path FROM artifacts a LEFT JOIN files f ON f.id=a.file_id WHERE a.category=? "
                "ORDER BY a.ts DESC LIMIT ?", (d["category"], LIST_LIMIT))
            self.artifacts.set_rows(d["category"], rows)
            self.pages.setCurrentWidget(self.artifacts)
        elif kind == "snapshot_diff":
            self.snapshot_diff.set_case(self.case)
            self.pages.setCurrentWidget(self.snapshot_diff)
        elif kind in ("graph", "branches", "predictions", "report"):
            page = getattr(self, kind)
            self.pages.setCurrentWidget(page)
            if kind == "graph":
                page.set_result(self.investigation())
            else:
                page.set_result(self.case, self.investigation())
        elif kind == "mitre":
            self.mitre.refresh_result(self.investigation())
            self.pages.setCurrentWidget(self.mitre)
        elif kind == "timeline":
            self.timeline.refresh()
            self.pages.setCurrentWidget(self.timeline)
        elif kind == "custody":
            self.custody.refresh()
            self.pages.setCurrentWidget(self.custody)

    def _show_summary(self):
        c = self.case
        esc = html.escape
        rows = "".join(
            f"<tr><td style='padding:2px 16px 2px 0'>{esc(s['name'])}</td><td style='padding-right:16px'>{esc(s['kind'])}</td>"
            f"<td style='padding-right:16px'>{fmt_size(s['size']) if s['size'] else ''}</td><td>{esc(s['status'])}</td></tr>"
            for s in c.list_sources()) or "<tr><td colspan=4 style='color:#667085'>No data sources yet. Use <b>Add Data Source</b>.</td></tr>"
        files = c.scalar("SELECT COUNT(*) FROM files WHERE is_dir=0") or 0
        deleted = c.scalar("SELECT COUNT(*) FROM files WHERE deleted=1 AND is_dir=0") or 0
        result = self.investigation()
        risk = f"{result['risk']['score']} / 100 · {result['risk']['label']}" if result["event_count"] else "Awaiting parsed evidence"
        metrics = [
            ("timeline", "Timeline", f"{result['dated_event_count']:,} dated artifacts · {result['undated_event_count']:,} with unknown time"),
            ("graph", "Event graph", f"{result['graph']['node_count']:,} nodes · {result['graph']['edge_count']:,} connections"),
            ("mitre", "ATT&CK findings", f"{len(result['findings']):,} indicators"),
            ("predictions", "Activity predictions", f"{len(result['predictions'])} scenarios"),
            ("branches", "Predictive branches", f"{len(result['next_steps'])} leads"),
            ("report", "Risk triage", risk),
            ("custody", "Chain of custody", f"{c.scalar('SELECT COUNT(*) FROM custody'):,} entries"),
        ]
        stages = "".join(f"<tr><td style='padding:4px 24px 4px 0'><a href='{key}'>{esc(label)}</a></td>"
                         f"<td>{esc(value)}</td></tr>" for key, label, value in metrics)
        self.info.set_html(
            f"<h2 style='margin:0 0 4px 0'>{esc(c.name)}</h2>"
            f"<p style='color:#667085;margin:0 0 14px 0'>Examiner: {esc(c.examiner)} &nbsp;|&nbsp; "
            f"Created: {fmt_time(int(c.get_meta('created_at', '0') or 0))} UTC &nbsp;|&nbsp; {esc(str(c.folder))}</p>"
            f"<p><b>{files:,}</b> files indexed &nbsp;&nbsp; <b style='color:#b42318'>{deleted:,}</b> deleted files found "
            f"&nbsp;&nbsp; <b>{(c.scalar('SELECT COUNT(*) FROM artifacts') or 0):,}</b> artifacts extracted</p>"
            f"<h3>Investigation dashboard</h3><table>{stages}</table><h3>Data sources</h3><table>{rows}</table>"
            + (f"<h3>Notes</h3><p>{esc(c.get_meta('notes'))}</p>" if c.get_meta("notes") else ""))
        self.pages.setCurrentWidget(self.info)

    def about(self):
        QMessageBox.about(self, "About ArtifactIQ",
                          "<b>ArtifactIQ Desktop</b><br><br>Case management, evidence graphs, predictive branches, triage reports, "
                          "deleted file detection, timeline and a hash-chained chain of custody.<br><br>"
                          "Evidence is always opened read-only.")
