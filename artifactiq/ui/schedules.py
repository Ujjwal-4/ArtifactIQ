"""Case-scoped schedules for process comparison and opt-in rule scans."""
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import sqlite3
from time import monotonic

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Qt, QTimer, Signal, Slot
from PySide6.QtWidgets import (QCheckBox, QDialog, QFileDialog, QGridLayout, QLabel, QMessageBox,
                               QPlainTextEdit, QPushButton, QSpinBox, QVBoxLayout, QWidget)

from ..forensics.schedule import file_sources, live_sigma, processes, scan_new, trusted_rule
from ..forensics.sigma_rules import compile_sigma


class Finished(QObject):
    ready = Signal(object, str, object, object)


class Task(QRunnable):
    def __init__(self, token, name, fn, args):
        super().__init__()
        self.signal = Finished()
        self.token, self.name, self.fn, self.args = token, name, fn, args

    def run(self):
        try:
            result = self.fn(*self.args, self.token.is_set)
        except Exception as exc:
            self.signal.ready.emit(self.token, self.name, None, str(exc))
        else:
            self.signal.ready.emit(self.token, self.name, result, "")


class Schedules(QWidget):
    def __init__(self, monitor):
        super().__init__()
        self.monitor = monitor
        self.owner = monitor.owner
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.options, self.minutes, self.labels, self.buttons = {}, {}, {}, {}
        self.rules = {}
        self.logs = []
        self.job = None
        self.due = {}
        layout = QGridLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        for row, (name, default) in enumerate((("Processes", 15), ("Sigma", 15), ("YARA files", 60))):
            option = self.options[name] = QCheckBox(name)
            option.setChecked(row == 0)
            layout.addWidget(option, row, 0)
            period = self.minutes[name] = QSpinBox()
            period.setRange(1, 120)
            period.setValue(self.owner.settings.value("schedule/" + name, default, type=int))
            period.setSuffix(" min")
            layout.addWidget(period, row, 1)
            label = self.labels[name] = QLabel("Compare snapshots" if not row else "Off · choose trusted rules")
            label.setTextFormat(Qt.PlainText)
            label.setWordWrap(True)
            layout.addWidget(label, row, 3)
            if row:
                button = self.buttons[name] = QPushButton("Choose rules…")
                button.clicked.connect(lambda _, n=name: self.choose(n))
                layout.addWidget(button, row, 2)
            else:
                view = QPushButton("Activity log…")
                view.clicked.connect(self.show_log)
                layout.addWidget(view, row, 2)
        layout.setColumnStretch(3, 1)

    def choose(self, name):
        mask = "Sigma (*.yml *.yaml)" if name == "Sigma" else "YARA (*.yar *.yara)"
        path, _ = QFileDialog.getOpenFileName(self, "Select trusted local rules", "", mask)
        if not path:
            return
        try:
            text, digest = trusted_rule(path)
            if name == "Sigma":
                compile_sigma(text)
            else:
                import yara
                yara.compile(source=text, includes=False, error_on_warning=True)
        except Exception as exc:
            QMessageBox.warning(self, "Cannot load rules", str(exc))
            return
        self.rules[name] = (path, digest)
        self.options[name].setChecked(True)
        self.labels[name].setText(Path(path).name)
        self.buttons[name].setToolTip(path)

    def show_log(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Scheduled activity · current case session")
        dialog.resize(800, 500)
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setPlainText("\n\n".join(self.logs) or "No scheduled checks completed yet.")
        QVBoxLayout(dialog).addWidget(view)
        dialog.exec()

    def reset(self):
        self.stop()
        self.logs.clear()
        self.rules.clear()
        for name, button in self.buttons.items():
            self.options[name].setChecked(False)
            self.labels[name].setText("Off · choose trusted rules")
            button.setToolTip("")
        self.labels["Processes"].setText("Compare snapshots")

    def controls(self, enabled):
        for group in (self.buttons, self.minutes, self.options):
            for widget in group.values():
                widget.setEnabled(enabled)

    def start(self):
        for name in self.buttons:
            if self.options[name].isChecked() and name not in self.rules:
                QMessageBox.warning(self, "Monitoring", f"Choose trusted {name} rules or uncheck {name}.")
                return False
        self.controls(False)
        self.previous = None
        self.positions = {}
        self.since = (datetime.now(timezone.utc) - timedelta(minutes=self.minutes["Sigma"].value())).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z")
        for name, option in self.options.items():
            period = self.minutes[name].value()
            self.owner.settings.setValue("schedule/" + name, period)
            if not option.isChecked():
                self.labels[name].setText("Off")
                continue
            self.due[name] = monotonic()
            if name == "YARA files":
                self.baseline = file_sources(self.owner.case)
                self.due[name] += period * 60
                self.labels[name].setText("Watching newly indexed sources")
            else:
                self.labels[name].setText("Pending first check")
        if self.due:
            self.timer.start(1000)
        return True

    def stop(self):
        self.timer.stop()
        self.due.clear()
        self.job = self.previous = None
        self.controls(True)

    def tick(self):
        token = self.monitor.token
        if (not token or not self.due or self.job or self.owner._worker is not None
                or self.monitor.job is not None):
            return
        name = min(self.due, key=self.due.get)
        if self.due[name] > monotonic():
            return
        self.labels[name].setText("Checking…")
        if name == "YARA files":
            case = self.owner.case
            pending = file_sources(case) - self.baseline
            if not pending:
                self.record(name, "No new sources")
                return
            rule = self.rules[name]
            self.job = name
            self.more_files = len(pending) > 1
            self.owner._start_job("Scheduled YARA files",
                                  lambda p, c: scan_new(case, [min(pending)], rule, p, c),
                                  lambda result, error: self.done(token, name, result, error))
            return
        if name == "Processes":
            job = Task(token, name, processes, (self.previous,))
        else:
            job = Task(token, name, live_sigma, (self.rules[name], self.positions, self.since))
        self.job = job
        job.signal.ready.connect(self.done, Qt.QueuedConnection)
        QThreadPool.globalInstance().start(job)

    def record(self, name, summary, details=(), more=False):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.labels[name].setText(f"{stamp} · {summary}")
        self.logs.insert(0, "\n".join([f"{stamp} · {name} · {summary}", *details]))
        del self.logs[50:]
        self.due[name] = monotonic() + (1 if more else self.minutes[name].value() * 60)

    @Slot(object, str, object, object)
    def done(self, token, name, result, error):
        if token is not self.monitor.token or token.is_set():
            return
        self.job = None
        if error:
            self.record(name, str(error)[:200])
            return
        if self.owner._worker is not None:
            self.due[name] = monotonic() + 5
            return
        try:
            if name == "Processes":
                self.previous, summary, lines = result
                self.record(name, summary, lines)
            elif name == "Sigma":
                positions, hits, status, more, elevated, digest = result
                summary = f"{len(hits)} matches · {len(elevated)} high/critical"
                if any(not s.split()[0].isdigit() for s in status.values()):
                    summary += " · limited coverage"
                details = [f"{channel} · {state}" for channel, state in status.items()]
                details.extend(f"{a['utc']} · {a['channel']} #{a['record']} · {a['reason']}" for a in hits[:100])
                if hits:
                    self.owner.case.log("Scheduled Sigma", json.dumps(dict(rule_sha256=digest, count=len(hits),
                                                                         examples=hits[:10])), actor="ArtifactIQ monitor")
                self.monitor.recommend(elevated)
                self.positions = positions
                self.record(name, summary, details, more)
            else:
                count = sum(item[2] for item in result)
                skipped = sum(item[3] for item in result)
                lines = []
                for sid, run, hits, _, errors in result:
                    self.baseline.add(sid)
                    lines.extend([f"Source #{sid} · saved scan #{run} · {hits} hits", *errors])
                status = "Incomplete" if any(item[4] for item in result) else "Saved"
                unit = "hit" if count == 1 else "hits"
                self.record(name, f"{status} · {count} {unit} · {skipped} skipped · see Sigma & YARA", lines,
                            more=self.more_files)
                if count and not self.monitor.unread:
                    self.monitor.badge.setText(f"YARA · {count} hits · Review activity log")
        except sqlite3.Error as exc:
            self.record(name, f"Case write failed · {exc}")
