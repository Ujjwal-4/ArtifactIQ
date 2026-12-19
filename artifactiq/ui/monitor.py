"""Case-scoped local event monitoring. Background reads never write the case."""
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from threading import Event

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Qt, QTimer, Signal, Slot
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QDialog, QHBoxLayout, QLabel, QPlainTextEdit,
                               QPushButton, QSpinBox, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from ..forensics.live_monitor import ACTION, CHANNELS, SYSMON, history, poll, reason
from ..forensics.volatile import RAM_CAPTURE
from ..forensics.schedule import PRESETS
from .schedules import Schedules
from .widgets import ScrollCombo


class Completed(QObject):
    ready = Signal(object, object, str)


class ReadChannels(QRunnable):
    def __init__(self, token, cursors, since):
        super().__init__()
        self.token, self.cursors, self.since = token, dict(cursors), since
        self.signal = Completed()

    def run(self):
        try:
            result = poll(self.cursors, self.since, self.token.is_set)
        except Exception as exc:
            self.signal.ready.emit(self.token, None, str(exc))
        else:
            self.signal.ready.emit(self.token, result, "")


class MonitorPage(QWidget):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.setTimerType(Qt.PreciseTimer)
        self.timer.timeout.connect(self.check)
        self.token = None
        self.job = None
        self.rows = []
        self.unread = 0
        self.popup = None
        self.badge = QPushButton()
        self.badge.clicked.connect(lambda: owner.select_node("monitor"))
        self.badge.hide()
        layout = QVBoxLayout(self)
        title = QLabel("Live event monitor")
        title.setStyleSheet("font-size: 22px; font-weight: 600")
        layout.addWidget(title)
        intro = QLabel("Checks this computer while the case is open. The first check includes one interval of recent "
                       "events. Recommendations are saved to custody. RAM capture always requires confirmation.")
        intro.setWordWrap(True)
        layout.addWidget(intro)
        bar = QHBoxLayout()
        self.preset = ScrollCombo()
        for name, minutes in PRESETS.items():
            self.preset.addItem(name, minutes)
        self.preset.addItem("Custom", 0)
        self.preset.setMinimumWidth(max(self.preset.fontMetrics().horizontalAdvance(name)
                                        for name in PRESETS) + 54)
        bar.addWidget(self.preset)
        bar.addWidget(QLabel("Events every"))
        self.interval = QSpinBox()
        self.interval.setRange(1, 120)
        self.interval.setSuffix(" min")
        self.interval.setValue(int(owner.settings.value("monitorMinutes", 5, type=int)))
        self.interval.valueChanged.connect(self.adjust_interval)
        self.sync_preset()
        self.preset.activated.connect(self.apply_preset)
        bar.addWidget(self.interval)
        self.toggle = QPushButton("Start monitoring")
        self.toggle.setObjectName("primary")
        self.toggle.clicked.connect(self.switch)
        self.now = QPushButton("Check events now")
        self.now.clicked.connect(self.check)
        self.now.setEnabled(False)
        bar.addWidget(self.toggle)
        bar.addWidget(self.now)
        bar.addStretch()
        self.capture = QPushButton("Acquire RAM…")
        self.capture.clicked.connect(self.review)
        self.capture.setEnabled(False)
        layout.addLayout(bar)
        self.schedules = Schedules(self)
        layout.addWidget(self.schedules)
        self.state = QLabel("Monitoring off")
        self.coverage = QLabel("Channels have not been checked.")
        for label in (self.state, self.coverage):
            label.setTextFormat(Qt.PlainText)
            label.setWordWrap(True)
            layout.addWidget(label)
        ram = QHBoxLayout()
        ram.addWidget(QLabel("RAM recommendations"))
        ram.addStretch()
        self.test_alert = QPushButton("Test alert")
        self.test_alert.setToolTip("Preview a simulated alert without collecting RAM or changing the case.")
        self.test_alert.clicked.connect(self.preview)
        ram.addWidget(self.test_alert)
        watch = QPushButton("RAM scan settings…")
        watch.clicked.connect(self.open_memory_watch)
        ram.addWidget(watch)
        ram.addWidget(self.capture)
        layout.addLayout(ram)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Time (UTC)", "Channel", "Event ID", "Reason"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 220)
        self.table.setColumnWidth(1, 145)
        self.table.currentCellChanged.connect(self.detail)
        layout.addWidget(self.table, 2)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("No recommendation selected. Try Test alert to simulate a detection. "
                                        "Acquire RAM opens the real capture confirmation.")
        layout.addWidget(self.details, 1)

    def set_case(self, case):
        self.stop()
        self.schedules.reset()
        self.coverage.setText("Channels have not been checked.")
        self.rows = history(case) if case else []
        self.seen = {str(a["sha256"]) for a in self.rows}
        self.display()

    def switch(self):
        if self.token:
            self.stop()
            return
        if not self.schedules.start():
            return
        self.cursors = {}
        self.since = (datetime.now(timezone.utc) - timedelta(minutes=self.interval.value())).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z")
        self.token = Event()
        self.toggle.setText("Stop monitoring")
        self.badge.setText("Monitoring · checking")
        self.badge.show()
        self.check()

    def stop(self):
        self.timer.stop()
        if self.popup:
            self.popup.close()
        self.schedules.stop()
        self.unread = 0
        if self.token:
            self.token.set()
        self.token = self.job = None
        self.toggle.setText("Start monitoring")
        self.now.setEnabled(False)
        self.state.setText("Monitoring off")
        self.badge.hide()

    def sync_preset(self):
        index = self.preset.findData(self.interval.value())
        self.preset.setCurrentIndex(index if index >= 0 else self.preset.count() - 1)

    def apply_preset(self, index):
        if self.preset.itemData(index):
            self.interval.setValue(self.preset.itemData(index))
        else:
            self.interval.setFocus()
            self.interval.selectAll()

    def adjust_interval(self, minutes):
        self.sync_preset()
        self.owner.settings.setValue("monitorMinutes", minutes)
        if self.token and self.job is None:
            self.timer.start(minutes * 60000)

    def check(self):
        if not self.token or self.job is not None:
            return
        if self.owner._worker is not None:
            self.state.setText("Waiting for the current case operation to finish…")
            self.timer.start(5000)
            return
        self.timer.stop()
        self.now.setEnabled(False)
        self.state.setText("Checking local Windows channels…")
        self.job = ReadChannels(self.token, self.cursors, self.since)
        self.job.signal.ready.connect(self.complete, Qt.QueuedConnection)
        QThreadPool.globalInstance().start(self.job)

    @Slot(object, object, str)
    def complete(self, token, result, error):
        if self.token is not token or token.is_set():
            return
        self.job = None
        self.now.setEnabled(True)
        if error or self.owner._worker is not None:
            self.state.setText(error or "Case busy. Retrying this interval.")
            self.badge.setText("Monitor · retry pending")
            self.timer.start(self.interval.value() * 60000 if error else 5000)
            return
        cursors, alerts, status, more = result
        try:
            new = self.recommend(alerts)
        except sqlite3.Error as exc:
            self.stop()
            self.state.setText(f"Monitoring stopped. Could not record recommendation · {exc}")
            self.badge.setText("Monitor · save failed")
            self.badge.show()
            return
        self.cursors = cursors
        self.coverage.setText("\n".join(f"{k} · {v}" for k, v in status.items()))
        available = sum(v.split()[0].isdigit() for v in status.values())
        stamp = datetime.now().strftime("%H:%M:%S")
        self.state.setText(f"Last check {stamp} · {available}/{len(CHANNELS)} channels readable · "
                           f"{len(new)} new RAM recommendations" + (" · catching up" if more else ""))
        if not self.unread:
            self.badge.setText(f"Monitor · {available}/{len(CHANNELS)} channels")
        self.timer.start(1000 if more else self.interval.value() * 60000)

    def recommend(self, alerts):
        new = []
        for alert in alerts:
            if alert["sha256"] in self.seen:
                continue
            self.owner.case.log(ACTION, json.dumps(alert, sort_keys=True), actor="ArtifactIQ monitor")
            self.seen.add(alert["sha256"])
            new.append(alert)
        if new:
            self.rows = (new[::-1] + self.rows)[:500]
            self.display()
            self.unread += len(new)
            self.badge.setText(f"RAM capture recommended · {self.unread} new · Review")
            self.show_alert(new[-1])
            QApplication.alert(self.owner)
        return new

    def preview(self):
        if self.popup:
            self.popup.raise_()
            return
        simulated = dict(channel=SYSMON, provider="Microsoft-Windows-Sysmon", eid="25",
                         data={"Image": "demo.exe"})
        self.show_alert(dict(channel=SYSMON, host="Training PC", event="25", subject="demo.exe",
                             reason=reason(simulated)), demo=True)

    def show_alert(self, alert, demo=False):
        if self.popup:
            self.popup.close()
        box = self.popup = QDialog(self.owner)
        box.setAttribute(Qt.WA_DeleteOnClose)
        box.setWindowTitle("ArtifactIQ · Test alert" if demo else "ArtifactIQ · Live event alert")
        box.setMinimumWidth(440)
        layout = QVBoxLayout(box)
        heading = QLabel("TEST · RAM capture recommended" if demo else "RAM capture recommended")
        heading.setStyleSheet("font-size: 18px; font-weight: 600")
        layout.addWidget(heading)
        message = QLabel()
        message.setTextFormat(Qt.PlainText)
        message.setWordWrap(True)
        message.setMaximumWidth(520)
        message.setText(f"{alert['host']} · {alert['channel']} · Event {alert['event']}\n"
                        f"{alert['subject'][:120]}\n\n{alert['reason'][:400]}\n\n" +
                        ("Simulation only. No RAM will be captured or case records saved." if demo else
                         f"{self.unread} new recommendations. Confirm the activity before collecting memory."))
        layout.addWidget(message)
        controls = QHBoxLayout()
        layout.addLayout(controls)
        dismiss = QPushButton("Close" if demo else "Later")
        dismiss.setDefault(True)
        dismiss.clicked.connect(box.reject)
        controls.addWidget(dismiss)
        controls.addStretch()
        if not demo:
            view = QPushButton("Review events")
            view.clicked.connect(box.accept)
            view.clicked.connect(lambda: self.owner.select_node("monitor"))
            controls.addWidget(view)
        action = QPushButton("Simulate RAM capture" if demo else "Acquire RAM…")
        action.setObjectName("primary")
        action.setAutoDefault(False)
        controls.addWidget(action)
        if demo:
            def simulate():
                heading.setText("Test complete")
                message.setText("The alert reached the capture step. A real alert asks for confirmation "
                                "before you select WinPmem Mini. No RAM was captured.")
                action.hide()
            action.clicked.connect(simulate)
        else:
            action.clicked.connect(box.accept)
            action.clicked.connect(self.review)
        box.finished.connect(lambda _: self.clear_popup(box))
        box.show()

    def clear_popup(self, box):
        if self.popup is box:
            self.popup = None

    def acknowledge(self):
        if self.unread:
            self.unread = 0
            self.badge.setText("Monitoring · View coverage")

    def display(self):
        self.table.clearContents()
        self.table.setRowCount(len(self.rows))
        for index, a in enumerate(self.rows):
            channel = str(a["channel"]).removeprefix("Microsoft-Windows-").removesuffix("/Operational")
            for col, value in enumerate((a["utc"], channel, a["event"], a["reason"])):
                self.table.setItem(index, col, QTableWidgetItem(str(value)))
        if self.rows:
            self.table.setCurrentCell(0, 0)
        self.detail()

    def detail(self):
        row = self.table.currentRow()
        self.capture.setEnabled(self.owner.case is not None)
        self.details.clear()
        if 0 <= row < len(self.rows):
            a = self.rows[row]
            self.details.setPlainText(
                f"{a['reason']}\n{a['host']} · {a['channel']} · event {a['event']} · record {a['record']}\n"
                f"{a['utc']} · {a['subject'] or 'No image reported'}\nRendered XML SHA-256 · {a['sha256']}\n\n"
                "Verify the source event and approved changes. Preserve the relevant logs. Consider capturing "
                "RAM promptly if the activity may still be running. This lead alone does not establish compromise.")

    def review(self):
        if self.popup:
            self.popup.close()
        if self.owner.case and self.owner._worker is None and self.capture.isEnabled():
            self.owner.acquire_selected(RAM_CAPTURE)

    def open_memory_watch(self):
        self.owner.select_node("rules")
        self.owner.rules.engine.setCurrentText("YARA memory")
