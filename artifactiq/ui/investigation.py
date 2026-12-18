"""Native case investigation views for the desktop workbench."""
from collections import Counter, defaultdict
import os

from .theme import screen_html
from .widgets import ScrollCombo, tip
from PySide6.QtCore import QAbstractListModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (QComboBox, QFileDialog, QGraphicsScene,
                               QGraphicsView, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                               QMessageBox, QPlainTextEdit, QPushButton, QSizePolicy, QSplitter, QTextBrowser,
                               QVBoxLayout, QWidget)

from ..core.reports import esc, export_report, report_html, save_review
from ..forensics.explanation import explain_case, provider_url
from ..forensics.branch_evidence import group_records, facts, guidance
from ..forensics.activity import POINTS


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


class NodeList(QAbstractListModel):
    """Keep the entire filtered index accessible and format only visible rows."""
    def __init__(self, page):
        super().__init__(page)
        self.page = page
        self.keys = []

    def reset_keys(self, keys):
        self.beginResetModel()
        self.keys = keys
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.keys)

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or index.row() >= len(self.keys):
            return None
        key = self.keys[index.row()]
        if role == Qt.UserRole:
            return key
        if role in (Qt.DisplayRole, Qt.ToolTipRole, Qt.EditRole):
            node = self.page.nodes[key]
            if role == Qt.ToolTipRole:
                return tip(f"{node['label']}\n{key} · {node.get('timestamp') or ''}")
            suffix = ""
            if node["kind"] == "event":
                suffix = f" · {key.split(':')[-1]} · {node.get('timestamp') or 'Time unknown'}"
            elif node["kind"] in ("source", "path"):
                suffix = " · Source #" + key.split(":")[1]
            return f"{node['kind'].title()} · {node['label']}{suffix} ({len(self.page.links[key])})"


class GraphPage(QWidget):
    inspect = Signal(int)
    PAGE = 8

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        heading(layout, "Event graph", "Choose an entity or event to see its direct connections. Double-click a node to follow it.")
        row = QHBoxLayout()
        self.search = QLineEdit(placeholderText="Find a user, host, device, path or event…")
        self.pick = ScrollCombo()
        self.pick.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.pick.setMinimumContentsLength(14)
        self.search.setClearButtonEnabled(True)
        self.category = ScrollCombo()
        self.category.setMinimumContentsLength(16)
        self.node_model = NodeList(self)
        self.pick.setModel(self.node_model)
        self.category.currentIndexChanged.connect(self.filter)
        row.addWidget(self.category)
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
        self.category.blockSignals(True)
        self.category.clear()
        self.category.addItem(f"All nodes ({len(self.nodes):,})", "")
        for kind, count in sorted(Counter(n["kind"] for n in self.nodes.values()).items()):
            self.category.addItem(f"{kind.title()} ({count:,})", kind)
        self.category.blockSignals(False)
        self.search.clear()
        self.filter()

    def filter(self):
        term = self.search.text().strip().casefold()
        kind = self.category.currentData()
        keys = [k for k, n in self.nodes.items() if (not kind or n["kind"] == kind)
                and (not term or term in k.casefold() or term in n["label"].casefold())]
        self.pick.blockSignals(True)
        self.node_model.reset_keys(keys)
        self.pick.setCurrentIndex(0 if keys else -1)
        self.pick.blockSignals(False)
        self.focus_changed()

    def focus_node(self, key):
        if key not in self.node_model.keys:
            self.category.setCurrentIndex(0)
            self.search.clear()
        self.pick.setCurrentIndex(self.node_model.keys.index(key))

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
            item.setToolTip(tip(f"{node['label']}\n{node['id']}\n{node.get('timestamp') or ''}"))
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
            edge_label = self.scene.addSimpleText(relation)
            edge_label.setBrush(self.canvas.palette().text())
            edge_label.setPos(600, y + 11)
        self.card(key, 10, mid - 23, True)
        self.scene.setSceneRect(0, 0, 720, height)
        self.canvas.fitInView(self.scene.sceneRect(), Qt.KeepAspectRatio)
        self.count.setText(f"Connections {self.offset + 1}–{self.offset + len(chunk)} of {len(neighbors)}" if chunk else "No connections")


class BranchPage(QWidget):
    inspect = Signal(int)

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        heading(layout, "Predictive branches", "Choose a branch, subject and observation. Notes and review status apply to the whole branch.")
        split = QSplitter()
        self.list = QListWidget()
        self.list.setMinimumWidth(175)
        split.addWidget(self.list)
        pane = QWidget()
        right = QVBoxLayout(pane)
        self.search = QLineEdit(placeholderText="Filter by subject or host…")
        self.search.setClearButtonEnabled(True)
        self.subject = ScrollCombo()
        controls = QHBoxLayout()
        controls.addWidget(self.search, 1)
        controls.addWidget(self.subject, 2)
        right.addLayout(controls)
        self.description = QTextBrowser()
        self.description.setOpenLinks(False)
        self.description.anchorClicked.connect(self.inspect_link)
        self.refs = ScrollCombo()
        self.refs.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.inspect_button = QPushButton("Inspect")
        row = QHBoxLayout()
        row.addWidget(self.refs, 1)
        row.addWidget(self.inspect_button)
        right.addLayout(row)
        right.addWidget(self.description, 4)
        self.search.textChanged.connect(self.filter_subjects)
        self.subject.currentIndexChanged.connect(self.select_subject)
        self.refs.currentIndexChanged.connect(self.render_record)
        self.notes = QPlainTextEdit(placeholderText="Examiner notes for this branch")
        right.addWidget(self.notes, 1)
        self.state = ScrollCombo()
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
        self.groups = []
        self.events = {}

    def set_result(self, case, result):
        self.case = case
        self.branches = result["next_steps"]
        self.events = {e["phase4_id"]: e for e in result["timeline"]}
        self.links = defaultdict(list)
        for prediction in result.get("predictions", []):
            for link in prediction["links"]:
                self.links[link["trigger_id"]].append((prediction, link))
        self.list.blockSignals(True)
        self.list.clear()
        for b in self.branches:
            self.list.addItem(f"{b['priority_score']}   {b['title']}")
        self.list.setCurrentRow(0)
        self.list.blockSignals(False)
        self.select(self.list.currentRow())

    def select(self, index):
        b = self.branches[index] if 0 <= index < len(self.branches) else None
        self.branch = b
        for w in (self.notes, self.state, self.save, self.subject, self.search):
            w.setEnabled(bool(b))
        self.notes.setPlainText(b["notes"] if b else "")
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.groups = group_records(b, self.events) if b else []
        self.total = sum(len(g["rows"]) for g in self.groups)
        if b:
            self.state.setCurrentText(b["status"])
            self.strongest = max((self.events[r] for r in b["event_refs"]), key=lambda e: e["activity_level"])
        self.filter_subjects()

    def filter_subjects(self):
        term = self.search.text().casefold().strip()
        self.subject.blockSignals(True)
        self.subject.clear()
        for i, g in enumerate(self.groups):
            label = f"{g['subject']} · {g['host']} · {len(g['rows'])} observations"
            if not term or term in label.casefold():
                self.subject.addItem(label, i)
        self.subject.blockSignals(False)
        self.select_subject()

    def select_subject(self):
        index = self.subject.currentData()
        self.rows = self.groups[index]["rows"] if index is not None else []
        self.refs.blockSignals(True)
        self.refs.clear()
        for copies in self.rows:
            e = copies[0]
            stamp = e["timestamp_utc"] or "Unknown time"
            count = f" · {len(copies)} copies" if len(copies) > 1 else ""
            self.refs.addItem(f"{stamp} · {e['type']} · {e['phase4_id']}{count}", e["artifact_id"])
        self.refs.blockSignals(False)
        self.refs.setEnabled(bool(self.rows))
        self.inspect_button.setEnabled(bool(self.rows))
        self.render_record()

    def inspect_link(self, url):
        ref = url.toString().removeprefix("record:")
        if ref in self.events:
            self.inspect.emit(self.events[ref]["artifact_id"])

    def render_record(self):
        b = self.branch
        i = self.refs.currentIndex()
        if i < 0:
            self.description.setPlainText("No matching subjects." if b else "No rule-supported branches. Add evidence and run analysis.")
            return
        copies = self.rows[i]
        e = copies[0]
        g = self.groups[self.subject.currentData()]
        tid = b["technique_id"]
        fields = facts(tid, e)

        def anchor(row):
            ref = esc(row["phase4_id"])
            return f'<a href="record:{ref}">{ref}</a>'

        def show(text):
            return esc(text).replace("\\", "\\&#8203;").replace("/", "/&#8203;")

        content = [f"<h2>{show(g['subject'][:180])}</h2>",
                   f"<p>{esc(g['host'])} · {esc(e['timestamp_utc'] or 'Time unknown')} · {esc(e['type'])}</p>",
                   f"<p><b>{esc(e['activity'])}</b> · {esc(e['activity_reason'])}</p>"]
        if b["needs_review"]:
            content.append("<p>Supporting evidence changed. Review the previous notes.</p>")
        details = "".join(f"<tr><td><b>{esc(k)}</b></td><td>{show(v[:650])}"
                          + ("… (Inspect for full text)" if len(v)>650 else "") + "</td></tr>"
                          for k,v in fields.items() if v)
        if details:
            content.append(f"<table cellpadding='3'>{details}</table>")
        else:
            content.append(f"<p>{show(e['detail'][:650])}</p>")
        changes = []
        prior = next((row[0] for row in self.rows[i+1:] if row[0]["timestamp_epoch"] is not None
                      and e["timestamp_epoch"] is not None and row[0]["timestamp_epoch"] < e["timestamp_epoch"]), None)
        if prior:
            old = facts(tid, prior)
            changes = [k for k,v in fields.items() if v and old[k] and old[k] != v]
            comparison = "; ".join(f"{esc(k)} was {show(old[k][:160])}" for k in changes)
            content.append(f"<p><b>Previous observation</b> · {anchor(prior)} · {esc(prior['timestamp_utc'])}<br>"
                           + (comparison or "No differences in the fields recorded on both observations.") + "</p>")
        later_row = next((self.rows[j][0] for j in range(i-1,-1,-1)
                          if e["timestamp_epoch"] is not None and self.rows[j][0]["timestamp_epoch"] > e["timestamp_epoch"]), None)
        if later_row:
            content.append(f"<p><b>Next recorded observation for this subject</b> · {anchor(later_row)} · "
                           f"{esc(later_row['timestamp_utc'])}<br>{show(later_row['detail'][:220])}</p>")
        content.append(f"<h3>Next check</h3><p>{show(guidance(b,e,fields,changes))}</p>")
        for prediction, link in self.links[e["artifact_id"]]:
            content.append(f"<p><b>{esc(prediction['category'])} · {esc(link['status'])}</b> · "
                           f"{prediction['minutes']} min<br>{esc(link['reason'])}</p>")
            for check in link.get("checks") or [link]:
                if check["match_id"] is not None:
                    later = self.events[f"artifact-{check['match_id']}"]
                    content.append(f"<p>{esc(check.get('title',later['type']))} · +{check['elapsed']:g}s · "
                                   f"{anchor(later)} · {show(later['detail'][:180])}</p>")
        content.append("<h3>Evidence sources</h3>" + "<br>".join(
            f"{anchor(row)} · Source #{esc(row.get('source_id'))} · {esc(row['source'])} · "
            f"{show(row.get('evidence_path') or row.get('channel') or '')}" for row in copies))
        top = self.strongest
        content.append(f"<h3>{esc(tid)} · Branch priority {b['priority_score']}</h3>"
                       f"<p>Highest activity tier · {esc(top['activity'])} ({anchor(top)}). "
                       f"Repeated records add no points. This selection scores {POINTS[e['activity_level']]}.</p>"
                       f"<p>{len(self.groups):,} subjects · {self.total:,} distinct observations · "
                       f"{len(b['event_refs']):,} original records</p>")
        self.description.setHtml("".join(content))
        self.description.verticalScrollBar().setValue(0)

    def store(self):
        save_review(self.case, self.branch, self.state.currentText(), self.notes.toPlainText())
        self.render_record()
        self.window().statusBar().showMessage("Branch review saved", 4000)



class PredictionPage(QWidget):
    inspect = Signal(int)

    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        heading(lay, "Activity predictions", "Flagged executions appear first. Routine downloads and script launches are excluded. A linked action does not establish intent.")
        filters = QHBoxLayout()
        self.category, self.status = ScrollCombo(), ScrollCombo()
        self.status.setMinimumContentsLength(15)
        self.category.setMinimumContentsLength(19)
        self.status.addItems(["All outcomes", "Candidate", "Unverified", "Insufficient data"])
        self.search = QLineEdit(placeholderText="Search account, file, host or source…")
        self.search.setClearButtonEnabled(True)
        filters.addWidget(self.category)
        filters.addWidget(self.status)
        filters.addWidget(self.search, 1)
        lay.addLayout(filters)
        self.summary = QLabel()
        self.summary.setObjectName("muted")
        lay.addWidget(self.summary)
        split = QSplitter()
        self.groups = QListWidget()
        self.groups.setUniformItemSizes(True)
        self.groups.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOn)
        self.groups.setTextElideMode(Qt.ElideMiddle)
        self.groups.setAlternatingRowColors(True)
        self.groups.setStyleSheet("QListWidget::item { padding: 8px 5px; }")
        split.addWidget(self.groups)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(self.inspect_check)
        split.addWidget(self.detail)
        split.setSizes([370, 530])
        split.setChildrenCollapsible(False)
        lay.addWidget(split, 1)
        row = QHBoxLayout()
        self.observation = ScrollCombo()
        row.addWidget(self.observation, 1)
        self.trigger, self.match = QPushButton("Inspect trigger"), QPushButton("Inspect later record")
        self.trigger.clicked.connect(lambda: self.inspect.emit(self.observation.currentData()["trigger_id"]))
        self.match.clicked.connect(lambda: self.inspect.emit(self.observation.currentData()["match_id"]))
        row.addWidget(self.trigger)
        row.addWidget(self.match)
        lay.addLayout(row)
        self.records, self.scenarios, self.visible = {}, [], []
        self.category.currentIndexChanged.connect(self.filter)
        self.status.currentIndexChanged.connect(self.filter)
        self.search.textChanged.connect(self.filter)
        self.groups.currentRowChanged.connect(self.select)
        self.observation.currentIndexChanged.connect(self.show_scenario)

    def set_result(self, case, result):
        self.records = {e["artifact_id"]: e for e in result["timeline"]}
        self.scenarios = result["predictions"]
        for widget in (self.category, self.status, self.search):
            widget.blockSignals(True)
        self.category.clear()
        self.category.addItem("All categories", "")
        for kind, count in sorted(Counter(p["category"] for p in self.scenarios).items()):
            self.category.addItem(f"{kind} ({count:,})", kind)
        self.status.setCurrentIndex(0)
        self.search.clear()
        for widget in (self.category, self.status, self.search):
            widget.blockSignals(False)
        self.filter()

    def filter(self):
        category = self.category.currentData()
        status = self.status.currentText() if self.status.currentIndex() else ""
        term = self.search.text().strip().casefold()
        self.groups.blockSignals(True)
        self.groups.clear()
        self.visible = []
        total = 0
        for p in self.scenarios:
            if category and p["category"] != category:
                continue
            common = term in (p["category"] + " " + p["title"] + " " + p["subject"]).casefold()
            links = [link for link in p["links"] if (not status or link["status"] == status)
                     and (common or term in link["context"].casefold() or term in link["reason"].casefold() or
                          any(term in check["title"].casefold() for check in link.get("checks", [])) or
                          term in self.records[link["trigger_id"]]["source"].casefold())]
            if not links:
                continue
            self.visible.append((p, links))
            total += len(links)
            subject = p["subject"]
            label = {"remote_failed": "attempt", "remote_start": "session"}.get(p["rule"], "")
            self.groups.addItem(f"{p['category']} {label} · {subject}  ({len(links):,})\n"
                                f"{links[0]['status']} · {p['context']}")
            self.groups.item(len(self.visible)-1).setToolTip(tip(p["subject"]))
        self.summary.setText(f"{len(self.visible):,} groups · {total:,} trigger records · Repeated observations are grouped")
        self.groups.blockSignals(False)
        if self.visible:
            self.groups.setCurrentRow(0)
        else:
            self.select(-1)

    def select(self, index):
        self.observation.blockSignals(True)
        self.observation.clear()
        if index >= 0:
            p, links = self.visible[index]
            for link in links:
                e = self.records[link["trigger_id"]]
                self.observation.addItem(f"{link['status']} · artifact-{link['trigger_id']} · "
                                         f"{e['timestamp_utc'] or 'Unknown time'} · {link['context']}", link)
        self.observation.blockSignals(False)
        self.show_scenario()

    def inspect_check(self, url):
        link = self.observation.currentData()
        if url.toString() == "session:next" and link and link["match_id"] is not None:
            aid = link["match_id"]
            self.category.setCurrentIndex(0)
            self.status.setCurrentIndex(0)
            self.search.clear()
            for i, (group, links) in enumerate(self.visible):
                if group["rule"] == "remote_start":
                    for j, item in enumerate(links):
                        if item["trigger_id"] == aid:
                            self.groups.setCurrentRow(i)
                            self.observation.setCurrentIndex(j)
                            return
        for check in (link or {}).get("checks", []):
            aid = check["match_id"]
            if aid is not None and url.toString() == f"artifact:{aid}":
                self.inspect.emit(aid)
                break

    def followups(self, link):
        if not link.get("checks"):
            return ""
        from ..forensics.remote_predictions import MIN_HISTORY
        n = link.get("history", 0)
        ranked = n >= MIN_HISTORY
        intro = (f"Ranked by first recorded action in {n} earlier sessions on this host of the same type. "
                 "Ties and sessions without matches stay in the denominator. These counts depend on log coverage."
                 if ranked else f"Only {n} earlier sessions with elapsed review windows. "
                 f"Checks are unranked until {MIN_HISTORY} are available.")
        if "history" not in link:
            intro = "Check these possible actions against process telemetry. The list is unranked."
        html = f"<h3>Possible next activities</h3><p>{intro}</p>"
        for check in link["checks"]:
            title = esc(check["title"])
            if ranked:
                title += f" · first in {check['first']}/{n}"
            aid = check["match_id"]
            outcome = "Insufficient data" if link["status"] == "Insufficient data" else "Unverified"
            if aid is not None:
                outcome = f'<a href="artifact:{aid}">Inspect artifact-{aid}</a> · +{check["elapsed"]:g} s'
                if check.get("method"):
                    outcome += " · " + esc(check["method"])
            html += f"<p><b>{title}</b> · {outcome}<br>{esc(check['advice'])}</p>"
        return html

    def show_scenario(self):
        link = self.observation.currentData()
        self.trigger.setEnabled(bool(link))
        self.match.setEnabled(bool(link and link["match_id"] is not None))
        if not link:
            self.detail.setPlainText("No groups match these filters." if self.scenarios else
                                     "No qualifying triggers found. Routine downloads and script launches are excluded. Check log coverage.")
            return
        p, _ = self.visible[self.groups.currentRow()]
        def record(key):
            e = self.records[link[key]]
            return (f"<p>artifact-{e['artifact_id']} · {esc(e['timestamp_utc'] or 'Unknown time')} · "
                    f"{esc(e['source'])}<br>{esc(e['detail'])}</p>")
        follow = ("<p>No qualifying later event was found in the available records. Coverage may be incomplete.</p>"
                  if link["status"] == "Unverified" else "<p>The available fields cannot establish a link.</p>")
        if link["match_id"] is not None:
            follow = f"<h3>Candidate · {link['elapsed']:g} seconds later</h3>" + record("match_id")
            if p["rule"] == "remote_failed":
                follow += '<p><a href="session:next">Review what followed this SSH login →</a></p>'
        self.detail.setHtml(f"<h2>{esc(p['title'])}</h2><p>{esc(p['subject'])}</p>"
                            f"<p><b>{esc(link['status'])}</b> · {p['minutes']} minute window<br>"
                            f"{esc(link['reason'])}</p><h3>Observed trigger</h3>" + record("trigger_id") + follow
                            + self.followups(link) + f"<h3>What to check</h3><p>{esc(p['advice'])}</p>"
                            f"<p>Group total · {p['count']:,} triggers · {p['matched']:,} distinct later records</p>")


class ReportPage(QWidget):
    inspect = Signal(int)
    FORMATS = [("HTML report", "html"), ("PDF report", "pdf"), ("Full analysis JSON", "json"),
               ("Findings CSV", "csv"), ("Evidence manifest JSON", "manifest"), ("Custody JSON", "custody")]

    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        heading(lay, "Triage & reports", "Review the case findings, risk calculation and investigator decisions.")
        controls = QHBoxLayout()
        self.level = ScrollCombo()
        self.level.setMinimumContentsLength(29)
        self.level.currentIndexChanged.connect(self.filter_activity)
        self.previous = QPushButton("Previous")
        self.following = QPushButton("Next")
        self.previous.clicked.connect(lambda: self.show_activity(self.index - 1))
        self.following.clicked.connect(lambda: self.show_activity(self.index + 1))
        self.position = QLabel()
        self.evidence = ScrollCombo()
        self.open_record = QPushButton("Inspect record")
        self.open_record.clicked.connect(lambda: self.inspect.emit(self.evidence.currentData()))
        for widget in (self.level, self.previous, self.position, self.following, self.evidence, self.open_record):
            controls.addWidget(widget)
        controls.addStretch()
        lay.addLayout(controls)
        self.reason = QLabel()
        self.reason.setWordWrap(True)
        self.reason.setTextFormat(Qt.PlainText)
        lay.addWidget(self.reason)
        self.text = QTextBrowser()
        lay.addWidget(self.text)
        row = QHBoxLayout()
        self.remote = QPushButton("Explain with configured AI…")
        self.remote.clicked.connect(self.explain)
        row.addWidget(self.remote)
        from .brief import start
        self.assessment = QPushButton("AI report PDF…")
        self.assessment.clicked.connect(lambda: start(self))
        row.addWidget(self.assessment)
        row.addStretch()
        self.formats = ScrollCombo()
        self.formats.setMinimumContentsLength(20)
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
        self.level.blockSignals(True)
        self.level.clear()
        for level, count in reversed(result["risk"]["counts"].items()):
            self.level.addItem(f"{level} ({count:,})", level)
        self.level.setCurrentIndex(max(0, self.level.findData(result["risk"]["label"])))
        self.level.blockSignals(False)
        self.filter_activity()
        self.report_content = report_html(case, result)
        self.refresh_colors()
        configured = all(os.getenv(k) for k in ("ARTIFACTIQ_AI_BASE_URL", "ARTIFACTIQ_AI_API_KEY", "ARTIFACTIQ_AI_MODEL"))
        self.remote.setEnabled(bool(configured and result["event_count"]))
        self.remote.setToolTip("Set ARTIFACTIQ_AI_BASE_URL, ARTIFACTIQ_AI_API_KEY and ARTIFACTIQ_AI_MODEL to use this option.")

    def filter_activity(self):
        level = self.level.currentData()
        self.matches = [e for e in self.result["timeline"] if e["activity"] == level]
        self.show_activity(0)

    def show_activity(self, index):
        self.index = index
        self.previous.setEnabled(index > 0)
        self.following.setEnabled(index + 1 < len(self.matches))
        self.evidence.clear()
        self.open_record.setEnabled(bool(self.matches))
        self.position.setText(f"{index + 1:,} of {len(self.matches):,}" if self.matches else "0 records")
        if not self.matches:
            self.reason.setText("No records in this category.")
            return
        event = self.matches[index]
        self.reason.setText(f"{event['timestamp_utc'] or 'Unknown UTC time'} · {event['activity_rule']} · "
                            f"{event['activity_reason']}")
        for ref in (event["phase4_id"], *event["supporting_refs"]):
            self.evidence.addItem(ref, int(ref.split("-")[1]))

    def refresh_colors(self):
        if hasattr(self, "report_content"):
            bar = self.text.verticalScrollBar()
            pos = bar.value()
            self.text.setHtml(screen_html(self.report_content))
            bar.setValue(pos)

    def explain(self):
        try:
            destination = provider_url()
        except ValueError as exc:
            QMessageBox.warning(self, "Remote explanation", str(exc))
            return
        prompt = (f"Send counts, the triage score and ATT&CK IDs to {destination}?\n\n"
                  "Case names, evidence text, hosts, paths and notes stay local. "
                  "Review the provider's retention policy before sending.")
        if QMessageBox.question(self, "Remote explanation", prompt,
                                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        def finished(answer, error):
            if error:
                QMessageBox.warning(self, "Remote explanation", error)
                return
            addition = "<h2>Provider explanation</h2><p>" + esc(answer["remote_explanation"]) + "</p>"
            self.report_content = self.report_content.replace("</body>", addition + "</body>")
            self.refresh_colors()
            self.case.log("Requested remote explanation", answer["remote_provider_model"])
        self.window()._start_job("Requesting explanation", lambda p, c: explain_case(self.case.name, self.result, use_remote=True), finished)

    def save(self):
        kind = self.formats.currentData()
        ext = "json" if kind in ("custody", "manifest") else kind
        path, _ = QFileDialog.getSaveFileName(self, "Export case report", f"{kind}.{ext}", f"{ext.upper()} (*.{ext})")
        if path:
            try:
                checkpoint = export_report(self.case, self.result, path, kind)
                self.window().statusBar().showMessage(f"Saved export and {checkpoint.name}. Keep the checkpoint separately.", 10000)
            except (ValueError, OSError) as exc:
                QMessageBox.warning(self, "Export failed", str(exc))
