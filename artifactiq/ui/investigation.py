"""Native case investigation views for the desktop workbench."""
from collections import defaultdict
import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (QComboBox, QFileDialog, QGraphicsScene,
                               QGraphicsView, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                               QMessageBox, QPlainTextEdit, QPushButton, QSizePolicy, QSplitter, QTextBrowser,
                               QVBoxLayout, QWidget)

from ..core.reports import esc, export_report, report_html, save_review
from ..forensics.explanation import explain_case


def heading(layout, title, description):
    label = QLabel(title)
    label.setObjectName("h1")
    label.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
    layout.addWidget(label)
    hint = QLabel(description)
    hint.setObjectName("muted")
    hint.setWordWrap(True)
    hint.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
    layout.addWidget(hint)


class GraphCanvas(QGraphicsView):
    activated = Signal(str)

    def mouseDoubleClickEvent(self, event):
        item = self.itemAt(event.position().toPoint())
        if item and item.data(0):
            self.activated.emit(item.data(0))
        else:
            super().mouseDoubleClickEvent(event)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.scene() and self.scene().items():
            self.fitInView(self.sceneRect(), Qt.KeepAspectRatio)


class GraphPage(QWidget):
    inspect = Signal(int)
    PAGE = 8

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        heading(layout, "Event graph", "Choose an entity or event to see its direct connections. Double-click a node to follow it.")
        row = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Find a user, host, device, path or event…")
        self.pick = QComboBox()
        self.pick.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.pick.setMinimumContentsLength(14)
        row.addWidget(self.search, 1)
        row.addWidget(self.pick, 2)
        layout.addLayout(row)
        self.canvas = GraphCanvas()
        self.canvas.setRenderHint(QPainter.Antialiasing)
        self.scene = QGraphicsScene(self)
        self.canvas.setScene(self.scene)
        layout.addWidget(self.canvas, 1)
        nav = QHBoxLayout()
        self.count = QLabel()
        self.prev = QPushButton("Previous")
        self.next = QPushButton("Next")
        self.open = QPushButton("Inspect event")
        nav.addWidget(self.count)
        nav.addStretch()
        for w in (self.prev, self.next, self.open):
            nav.addWidget(w)
        layout.addLayout(nav)
        self.nodes, self.links = {}, defaultdict(list)
        self.offset = 0
        self.search.textChanged.connect(self.filter)
        self.pick.currentIndexChanged.connect(self.focus_changed)
        self.canvas.activated.connect(self.focus_node)
        self.prev.clicked.connect(lambda: self.turn(-1))
        self.next.clicked.connect(lambda: self.turn(1))
        self.open.clicked.connect(lambda: self.inspect.emit(int(self.pick.currentData().rsplit("-", 1)[1])))

    def set_result(self, result):
        graph = result["graph"]
        self.nodes = {n["id"]: n for n in graph["nodes"]}
        self.links = defaultdict(list)
        for edge in graph["edges"]:
            a, b = edge["source"], edge["target"]
            relation = edge["relation"]
            self.links[a].append((b, "Recorded in" if relation == "observed_in" else "Later event"))
            self.links[b].append((a, "Mentions" if relation == "observed_in" else "Earlier event"))
        self.search.clear()
        self.filter()

    def filter(self):
        term = self.search.text().casefold()
        self.pick.blockSignals(True)
        self.pick.clear()
        for node in self.nodes.values():
            if term and term not in (node["id"] + node["label"]).casefold():
                continue
            if self.pick.count() >= 500:
                break
            self.pick.addItem(f"{node['kind'].title()} · {node['label']}  ({len(self.links[node['id']])})", node["id"])
        self.pick.blockSignals(False)
        self.focus_changed()

    def focus_node(self, key):
        index = self.pick.findData(key)
        if index < 0:
            node = self.nodes[key]
            self.pick.addItem(f"{node['kind'].title()} · {node['label']}", key)
            index = self.pick.count() - 1
        self.pick.setCurrentIndex(index)

    def focus_changed(self):
        self.offset = 0
        self.draw()

    def turn(self, step):
        self.offset += step * self.PAGE
        self.draw()

    def card(self, key, x, y, focused=False):
        node = self.nodes[key]
        color = QColor("#194d67" if focused else "#e5f1ee")
        rect = self.scene.addRect(x, y, 228, 46, QPen(QColor("#95b4b7")), color)
        label = self.scene.addSimpleText("")
        metrics = self.canvas.fontMetrics()
        label.setText(metrics.elidedText(f"{node['kind'].upper()}  ·  {node['label']}", Qt.ElideRight, 211))
        label.setBrush(QColor("white" if focused else "#193c49"))
        label.setPos(x + 7, y + 12)
        for item in (rect, label):
            item.setToolTip(f"{node['id']}\n{node.get('timestamp') or ''}")
            item.setData(0, key)

    def draw(self):
        self.scene.clear()
        key = self.pick.currentData()
        neighbors = self.links.get(key, [])
        chunk = neighbors[self.offset:self.offset + self.PAGE]
        self.prev.setEnabled(self.offset > 0)
        self.next.setEnabled(self.offset + len(chunk) < len(neighbors))
        self.open.setEnabled(bool(key and key.startswith("event:artifact-")))
        if not key:
            self.count.setText("No matching nodes" if self.nodes else "Run analysis on a data source to build its graph.")
            self.scene.setSceneRect(0, 0, 620, 150)
            return
        height = max(120, len(chunk) * 57 + 14)
        mid = height / 2
        for i, (other, relation) in enumerate(chunk):
            y = 8 + i * 57
            self.scene.addLine(238, mid, 360, y + 23, QPen(QColor("#94a9af")))
            self.card(other, 360, y)
            self.scene.addSimpleText(relation).setPos(600, y + 11)
        self.card(key, 10, mid - 23, True)
        self.scene.setSceneRect(0, 0, 720, height)
        self.canvas.fitInView(self.scene.sceneRect(), Qt.KeepAspectRatio)
        self.count.setText(f"Connections {self.offset + 1}–{self.offset + len(chunk)} of {len(neighbors)}" if chunk else "No connections")


class BranchPage(QWidget):
    inspect = Signal(int)

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        heading(layout, "Predictive branches", "Rule-based priorities rank the next evidence checks. Select a lead to review its supporting records.")
        split = QSplitter()
        self.list = QListWidget()
        self.list.setMinimumWidth(175)
        split.addWidget(self.list)
        pane = QWidget()
        right = QVBoxLayout(pane)
        self.description = QTextBrowser()
        right.addWidget(self.description, 2)
        self.refs = QComboBox()
        self.refs.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.inspect_button = QPushButton("Inspect")
        row = QHBoxLayout()
        row.addWidget(self.refs, 1)
        row.addWidget(self.inspect_button)
        right.addLayout(row)
        self.notes = QPlainTextEdit(placeholderText="Examiner notes")
        right.addWidget(self.notes, 1)
        self.state = QComboBox()
        self.state.addItems(["Open", "Confirmed", "Dismissed", "Inconclusive"])
        self.save = QPushButton("Save review")
        self.save.setObjectName("primary")
        row = QHBoxLayout()
        row.addWidget(self.state)
        row.addStretch()
        row.addWidget(self.save)
        right.addLayout(row)
        split.addWidget(pane)
        split.setSizes([245, 600])
        layout.addWidget(split, 1)
        self.list.currentRowChanged.connect(self.select)
        self.save.clicked.connect(self.store)
        self.inspect_button.clicked.connect(lambda: self.inspect.emit(self.refs.currentData()))
        self.branches = []
        self.events = {}

    def set_result(self, case, result):
        self.case = case
        self.branches = result["next_steps"]
        self.events = {e["phase4_id"]: e for e in result["timeline"]}
        self.list.clear()
        for b in self.branches:
            self.list.addItem(f"{b['priority_score']}   {b['title']}")
        self.list.setCurrentRow(0)
        self.select(self.list.currentRow())

    def select(self, index):
        b = self.branches[index] if 0 <= index < len(self.branches) else None
        for w in (self.notes, self.state, self.save, self.inspect_button, self.refs):
            w.setEnabled(bool(b))
        self.refs.clear()
        self.notes.setPlainText(b["notes"] if b else "")
        if not b:
            self.description.setPlainText("No rule-supported branches. Add evidence and run analysis.")
            return
        self.state.setCurrentText(b["status"])
        self.description.setHtml(f"<h2>{esc(b['title'])}</h2><p>{esc(b['next_step'])}</p>"
                                 f"<p><b>{esc(b['technique_id'])}</b> · Priority {b['priority_score']}/95 · "
                                 f"{len(b['event_refs'])} supporting events</p>"
                                 "<p>Priority starts at 30, adds 15 per matching finding and 10 for a matching event ID, capped at 95.</p>"
                                 + ("<p>Supporting evidence changed. Review the previous notes.</p>" if b["needs_review"] else ""))
        for ref in b["event_refs"]:
            e = self.events[ref]
            self.refs.addItem(f"{ref} · {e['detail']}", e["artifact_id"])

    def store(self):
        b = self.branches[self.list.currentRow()]
        save_review(self.case, b, self.state.currentText(), self.notes.toPlainText())
        self.select(self.list.currentRow())
        self.window().statusBar().showMessage("Branch review saved", 4000)


class PredictionPage(QWidget):
    inspect = Signal(int)

    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        heading(lay, "Activity predictions", "Explore possible follow-up activity and check it against later case evidence.")
        self.pick = QComboBox()
        self.pick.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        lay.addWidget(self.pick)
        self.detail = QTextBrowser()
        lay.addWidget(self.detail)
        row = QHBoxLayout()
        self.trigger, self.match = QPushButton("Inspect trigger"), QPushButton("Inspect later record")
        self.trigger.clicked.connect(lambda: self.inspect.emit(self.current()["trigger_id"]))
        self.match.clicked.connect(lambda: self.inspect.emit(self.current()["match_id"]))
        row.addWidget(self.trigger)
        row.addWidget(self.match)
        row.addStretch()
        lay.addLayout(row)
        self.pick.currentIndexChanged.connect(self.show_scenario)
        self.records = {}

    def current(self):
        return self.pick.currentData() or {}

    def set_result(self, case, result):
        self.records = {e["artifact_id"]: e for e in result["timeline"]}
        self.pick.blockSignals(True)
        self.pick.clear()
        for p in result["predictions"]:
            self.pick.addItem(f"{p['title']} · {p['context']}", p)
        self.pick.blockSignals(False)
        self.show_scenario()

    def show_scenario(self):
        p = self.current()
        self.trigger.setEnabled(bool(p))
        self.match.setEnabled(bool(p.get("match_id")))
        if not p:
            self.detail.setPlainText("No prediction rule matched the parsed events.")
            return
        def record(key):
            e = self.records[p[key]]
            return (f"<p>artifact-{e['artifact_id']} · {esc(e['timestamp_utc'] or 'Unknown time')} · "
                    f"{esc(e['source'])}<br>{esc(e['detail'])}</p>")
        self.detail.setHtml(f"<h2>{esc(p['title'])}</h2><h3>Observed trigger</h3>" + record("trigger_id")
                            + f"<p>{p['count']} triggering record(s) in this group.</p><h3>Possible next activity</h3>"
                            + f"<p>{esc(p['advice'])}</p><p>The rule looks one hour ahead, within the same host "
                              "or evidence source when the host is unknown.</p>"
                            + ("<h3>Candidate follow-up in evidence</h3>" + record("match_id") if p["match_id"]
                               else "<h3>Unverified hypothesis</h3><p>No matching later record in the search window.</p>"))


class ReportPage(QWidget):
    FORMATS = [("HTML report", "html"), ("PDF report", "pdf"), ("Full analysis JSON", "json"),
               ("Findings CSV", "csv"), ("Evidence manifest JSON", "manifest"), ("Custody JSON", "custody")]

    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        heading(lay, "Triage & reports", "Review the case findings, risk calculation and investigator decisions.")
        self.text = QTextBrowser()
        lay.addWidget(self.text)
        row = QHBoxLayout()
        self.remote = QPushButton("Explain with configured AI…")
        self.remote.clicked.connect(self.explain)
        row.addWidget(self.remote)
        row.addStretch()
        self.formats = QComboBox()
        for label, kind in self.FORMATS:
            self.formats.addItem(label, kind)
        self.export = QPushButton("Export…")
        self.export.setObjectName("primary")
        self.export.clicked.connect(self.save)
        row.addWidget(self.formats)
        row.addWidget(self.export)
        lay.addLayout(row)

    def set_result(self, case, result):
        self.case, self.result = case, result
        self.text.setHtml(report_html(case, result))
        configured = all(os.getenv(k) for k in ("ARTIFACTIQ_AI_BASE_URL", "ARTIFACTIQ_AI_API_KEY", "ARTIFACTIQ_AI_MODEL"))
        self.remote.setEnabled(bool(configured and result["event_count"]))
        self.remote.setToolTip("Set ARTIFACTIQ_AI_BASE_URL, ARTIFACTIQ_AI_API_KEY and ARTIFACTIQ_AI_MODEL to use this option.")

    def explain(self):
        if QMessageBox.question(self, "Remote explanation", "Send the case name, derived findings and suggested checks to the configured AI provider?") != QMessageBox.Yes:
            return
        def finished(answer, error):
            if error:
                QMessageBox.warning(self, "Remote explanation", error)
                return
            self.text.append("<h2>Provider explanation</h2><p>" + esc(answer["remote_explanation"]) + "</p>")
            self.case.log("Requested remote explanation", answer["remote_provider_model"])
        self.window()._start_job("Requesting explanation", lambda p, c: explain_case(self.case.name, self.result, use_remote=True), finished)

    def save(self):
        kind = self.formats.currentData()
        ext = "json" if kind in ("custody", "manifest") else kind
        path, _ = QFileDialog.getSaveFileName(self, "Export case report", f"{kind}.{ext}", f"{ext.upper()} (*.{ext})")
        if path:
            try:
                export_report(self.case, self.result, path, kind)
                self.window().statusBar().showMessage(f"Saved {path}", 6000)
            except (ValueError, OSError) as exc:
                QMessageBox.warning(self, "Export failed", str(exc))
