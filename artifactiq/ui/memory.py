"""Case-local physical memory analysis."""
import hashlib
import json
from dataclasses import asdict
from pathlib import Path

from PySide6.QtCore import Qt, QSortFilterProxyModel
from PySide6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
                               QPlainTextEdit,
                               QDialog, QDialogButtonBox, QListWidget, QMenu,
                               QPushButton, QTableView, QVBoxLayout, QWidget)

from ..core.reports import check_output
from ..core.custody import companion
from ..forensics.discrepancy import LEVELS, analyze_saved
from ..forensics.memory import PLUGINS, images, load_result, run_all_memory, run_memory
from ..forensics.volatile import RAM_CAPTURE, RAM_IMPORT
from ..forensics.vol_plugins import Extension, discover, source_bytes
from .widgets import RowsModel, ScrollCombo, fmt_size, TableActions, PathField, tip


def flatten(rows, depth=0):
    for row in rows:
        item = {k: str(v) if v is not None else "" for k, v in row.items() if k != "__children"}
        if depth or row.get("__children"):
            item["Tree depth"] = str(depth)
        yield item
        yield from flatten(row.get("__children", []), depth + 1)


class MemoryPage(QWidget):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        self.case = None
        layout = QVBoxLayout(self)
        title = QLabel("RAM dumps & Volatility 3")
        title.setObjectName("h1")
        layout.addWidget(title)
        note = QLabel("Capture physical memory with WinPmem Mini or import a dump. RAM usage snapshots "
                      "contain statistics only. Dumps can contain private data. Keep the case secure.")
        note.setWordWrap(True)
        layout.addWidget(note)

        def line():
            row = QHBoxLayout()
            layout.addLayout(row)
            return row

        def button(row, text, callback):
            b = QPushButton(text)
            b.clicked.connect(callback)
            row.addWidget(b)
            return b

        row = line()
        self.image = ScrollCombo()
        row.addWidget(self.image, 1)
        button(row, "Capture RAM dump…", lambda: owner.acquire_selected(RAM_CAPTURE))
        button(row, "Import dump…", lambda: owner.acquire_selected(RAM_IMPORT))
        self.path = QLineEdit()
        self.path.setReadOnly(True)
        self.path.setPlaceholderText("Select a dump to see its location")
        layout.addWidget(self.path)
        row = line()
        self.tool = QLineEdit(owner.settings.value("volatilityExe", ""))
        self.tool.setReadOnly(True)
        self.tool.setPlaceholderText("Select a trusted Volatility 3 executable")
        row.addWidget(self.tool, 1)
        button(row, "Choose vol.exe…", self.choose_tool)
        self.symbols = QLineEdit(owner.settings.value("volatilitySymbols", ""))
        for field in (self.path, self.tool, self.symbols):
            PathField(field)
        self.symbols.setPlaceholderText("Optional local symbol folder")
        self.symbols.setClearButtonEnabled(True)
        row.addWidget(self.symbols, 1)
        button(row, "Symbols…", self.choose_symbols)
        row = line()
        self.plugin = ScrollCombo()
        for name, plugin in PLUGINS.items():
            self.plugin.addItem(name, plugin)
        self.extensions = {}
        try:
            entries = json.loads(owner.settings.value("memoryExtensions", "[]"))
            for entry in entries:
                self.register_plugin(Extension(**entry))
        except (ValueError, TypeError):
            self.plugin.setToolTip("Some saved plugin settings could not be loaded.")
        row.addWidget(self.plugin, 1)
        self.add_plugin = QPushButton("Add plugin…")
        menu = QMenu(self.add_plugin)
        menu.addAction("Choose installed Windows plugin…", lambda: self.discover_plugins(False))
        menu.addAction("Choose trusted Python file…", lambda: self.discover_plugins(True))
        menu.addSeparator()
        self.remove_action = menu.addAction("Remove selected plugin", self.remove_plugin)
        menu.aboutToShow.connect(lambda: self.remove_action.setEnabled(self.plugin.currentData() in self.extensions))
        self.add_plugin.setMenu(menu)
        row.addWidget(self.add_plugin)
        self.run = button(row, "Analyze offline", self.analyze)
        self.run.setObjectName("primary")
        self.run_all = button(row, "Run all offline", lambda: self.analyze(batch=True))
        self.run_all.setToolTip("Run the five built-in checks. Select Analyze offline to run an added plugin.")
        row = line()
        row.addWidget(QLabel("Saved runs"))
        self.history = ScrollCombo()
        row.addWidget(self.history, 1)
        self.export = button(row, "Export JSON…", self.save)
        self.compare = button(row, "Memory Discrepancy Analysis", self.show_comparison)
        self.status = QLabel()
        self.status.setTextFormat(Qt.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        row = line()
        self.compare.setToolTip("Compare the latest verified results for this dump without running Volatility again.")
        self.level = ScrollCombo()
        self.level.addItems(["All assessments", *LEVELS])
        row.addWidget(self.level)
        self.level.currentIndexChanged.connect(self.filter_comparison)
        self.comparison = None
        self.search = QLineEdit(placeholderText="Filter results across all columns")
        self.search.setClearButtonEnabled(True)
        row.addWidget(self.search, 1)
        self.table = QTableView()
        TableActions(self.table)
        self.table.verticalHeader().hide()
        self.table.setSelectionMode(QTableView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setSortingEnabled(True)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setFilterKeyColumn(-1)
        self.proxy.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.table.setModel(self.proxy)
        layout.addWidget(self.table, 1)
        self.preview = QWidget()
        preview_layout = QHBoxLayout(self.preview)
        preview_layout.setContentsMargins(0, 0, 0, 0)
        self.preview_title = QLabel()
        self.preview_title.setTextFormat(Qt.PlainText)
        self.preview_title.setFixedWidth(104)
        self.preview_title.setWordWrap(True)
        preview_layout.addWidget(self.preview_title)
        self.value = QPlainTextEdit()
        self.value.setReadOnly(True)
        self.value.setFixedHeight(self.fontMetrics().lineSpacing() * 3 + 16)
        preview_layout.addWidget(self.value, 1)
        self.copy_value = button(preview_layout, "Copy full value", self.copy_preview)
        self.preview.hide()
        layout.addWidget(self.preview)
        self.table.selectionModel().currentChanged.connect(self.preview_cell)
        self.detail = QLabel()
        self.detail.setTextFormat(Qt.PlainText)
        self.detail.setWordWrap(True)
        self.detail.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.detail)
        self.table.selectionModel().currentRowChanged.connect(self.explain)
        self.search.textChanged.connect(self.filter_text)
        self.image.currentIndexChanged.connect(lambda: self.load_runs())
        self.history.currentIndexChanged.connect(self.display)

    def register_plugin(self, entry):
        if entry.name in PLUGINS.values() or entry.name in self.extensions:
            return
        self.extensions[entry.name] = entry
        label = f"{Path(entry.path).name} · {entry.name.split('.')[-1]}" if entry.path else entry.name
        self.plugin.addItem(label, entry.name)
        self.plugin.setItemData(self.plugin.count() - 1, entry.path or entry.name, Qt.ToolTipRole)

    def save_plugins(self):
        self.owner.settings.setValue("memoryExtensions", json.dumps([asdict(e) for e in self.extensions.values()]))

    def remove_plugin(self):
        name = self.plugin.currentData()
        if name in self.extensions:
            del self.extensions[name]
            self.plugin.removeItem(self.plugin.currentIndex())
            self.save_plugins()
            self.status.setText("Removed from the selector. Saved results and source files are unchanged.")

    def discover_plugins(self, local):
        if not self.tool.text():
            self.choose_tool()
        tool = self.tool.text()
        if not tool:
            return
        path = digest = ""
        if local:
            path, _ = QFileDialog.getOpenFileName(self, "Select a trusted standalone Volatility 3 plugin",
                                                  "", "Python plugin (*.py)")
            if not path:
                return
            try:
                digest = hashlib.sha256(source_bytes(path)).hexdigest()
            except (ValueError, OSError) as exc:
                QMessageBox.warning(self, "Plugin file", str(exc))
                return
            if QMessageBox.question(self, "Trust this plugin?",
                    "Volatility imports the file during discovery. Its Python code can read files and "
                    "access the network with your permissions, even in offline mode. "
                    "Continue only if you trust this code.\n\n" + path + "\nSHA-256 " + digest,
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
                return

        def scan(progress, cancel):
            progress("Checking available plugins with Volatility…")
            return discover(tool, path, digest, cancel)

        self.owner._start_job("Discover plugins", scan, self.pick_plugin)

    def pick_plugin(self, entries, error):
        if error:
            if error != "cancelled":
                QMessageBox.warning(self, "Plugin discovery", error)
            return
        available = {e.name: e for e in entries if self.plugin.findData(e.name) < 0}
        if not available:
            self.status.setText("All discovered plugins are already in the selector.")
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Add Volatility plugin")
        dialog.resize(570, 420)
        layout = QVBoxLayout(dialog)
        note = QLabel("Choose a plugin that supports JSON output with default options. "
                      "Plugins requiring extra arguments or output files are unsupported.")
        note.setWordWrap(True)
        layout.addWidget(note)
        search = QLineEdit(placeholderText="Search plugin names…")
        layout.addWidget(search)
        choices = QListWidget()
        layout.addWidget(choices)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        add = buttons.button(QDialogButtonBox.Ok)
        add.setText("Add plugin")
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        choices.itemDoubleClicked.connect(dialog.accept)
        layout.addWidget(buttons)

        def filter_names(text):
            choices.clear()
            choices.addItems([name for name in available if text.casefold() in name.casefold()])
            choices.setCurrentRow(0)
            add.setEnabled(bool(choices.count()))

        search.textChanged.connect(filter_names)
        filter_names("")
        if dialog.exec() and choices.currentItem():
            entry = available[choices.currentItem().text()]
            self.register_plugin(entry)
            self.save_plugins()
            self.plugin.setCurrentIndex(self.plugin.findData(entry.name))
            self.status.setText("Plugin added. Select Analyze offline to run it on the selected dump.")

    def choose_tool(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select trusted Volatility 3 CLI", "", "Volatility (*.exe)")
        if path:
            self.tool.setText(path)
            self.owner.settings.setValue("volatilityExe", path)

    def choose_symbols(self):
        path = QFileDialog.getExistingDirectory(self, "Volatility symbol directory")
        if path:
            self.symbols.setText(path)

    def set_case(self, case):
        self.case = case
        self.image.blockSignals(True)
        self.image.clear()
        for item in images(case) if case else []:
            self.image.addItem(f"#{item['source_id']} · {item['name']} · {fmt_size(item['size'])} · "
                               f"{item['digest'][:12]}", dict(item))
        self.image.blockSignals(False)
        self.load_runs()

    def load_runs(self, auto_compare=True):
        item = self.image.currentData()
        self.run.setEnabled(bool(item))
        self.path.clear()
        self.path.setToolTip("")
        self.history.blockSignals(True)
        self.history.clear()
        available = set()
        if item:
            from ..forensics.fsimage import EvidenceReader
            try:
                self.path.setText(str(EvidenceReader.local_path(self.case.get_source(item["source_id"]), item)))
            except ValueError as exc:
                self.path.setText(str(exc))
                self.run.setEnabled(False)
            self.path.setToolTip(tip(self.path.text() + "\nSHA-256  " + item["digest"]))
            for r in self.case.rows("SELECT id,plugin,created FROM memory_runs WHERE file_id=? "
                                    "AND image_sha256=? ORDER BY id DESC", (item["id"], item["digest"])):
                available.add(r["plugin"])
                self.history.addItem(f"#{r['id']} · {r['plugin']} · {r['created']}", r["id"])
        self.history.blockSignals(False)
        self.run_all.setEnabled(self.run.isEnabled())
        self.compare.setEnabled(bool(item))
        if auto_compare and set(PLUGINS.values()) <= available:
            self.show_comparison()
        else:
            self.display()

    def analyze(self, batch=False):
        if not self.tool.text():
            self.choose_tool()
        if not self.tool.text():
            return
        runner = run_all_memory if batch else run_memory
        name = self.plugin.currentData()
        selected = () if batch else (self.extensions.get(name, name),)
        args = (self.case, self.image.currentData()["id"], *selected, self.tool.text(), self.symbols.text().strip())
        self.owner.settings.setValue("volatilitySymbols", args[-1])
        def finished(result, error):
            if error == "cancelled":
                self.status.setText("Analysis cancelled.")
            elif error:
                self.status.setText("Analysis failed. No new results saved.")
                QMessageBox.warning(self, "Memory analysis", error)
            else:
                self.load_runs(auto_compare=False)
                if batch:
                    saved, failures = result
                    summary = f"Saved {len(saved)} of {len(PLUGINS)} plugin results."
                    self.status.setText(summary + (" Choose a result in Saved runs." if saved else ""))
                    if not failures:
                        self.show_comparison(summary)
                    if failures:
                        box = QMessageBox(QMessageBox.Warning, "Offline analysis", summary, parent=self)
                        box.setTextFormat(Qt.PlainText)
                        box.setInformativeText("Failed plugins\n" + "\n".join(failures))
                        box.setDetailedText("\n\n".join(f"{k}\n{v}" for k, v in failures.items()))
                        box.exec()
        self.owner._start_job("Memory analysis", lambda p, c: runner(*args, p, c), finished)

    def reset_view(self):
        self.preview.hide()
        self.value.clear()
        self.comparison = None
        self.level.setCurrentIndex(0)
        self.level.hide()
        self.detail.clear()
        self.detail.hide()
        self.export.setEnabled(False)
        self.search.clear()
        self.proxy.setSourceModel(None)
        self.model = None

    def show_comparison(self, summary=""):
        self.history.blockSignals(True)
        self.history.setCurrentIndex(-1)
        self.history.blockSignals(False)
        self.reset_view()
        item = self.image.currentData()
        if not item:
            return
        try:
            report = analyze_saved(self.case, item["id"], item["digest"])
        except (ValueError, OSError) as exc:
            self.status.setText(f"{summary or ''} {exc}".strip())
            return
        self.comparison = report
        counts = "  ·  ".join(f"{label} {report['counts'].get(label, 0)}" for label in LEVELS)
        runs = ", ".join(f"#{r['id']}" for r in report["runs"].values())
        self.status.setText(f"{summary or ''} {counts}  ·  Unlinked endpoints {report['unlinked_endpoints']}\n"
                            f"Latest verified runs {runs}  ·  Capture {report['capture_utc']}  ·  Review flags are leads only.")
        self.level.show()
        self.detail.show()
        self.show_rows(report["processes"])
        self.table.setCurrentIndex(self.proxy.index(0, 0))

    def filter_text(self, text):
        self.detail.clear()
        self.proxy.setFilterFixedString(text)
        if self.proxy.rowCount():
            self.table.setCurrentIndex(self.proxy.index(0, 0))
            self.explain(self.table.currentIndex())
            self.preview_cell(self.table.currentIndex())
        else:
            self.preview.hide()

    def filter_comparison(self):
        if self.comparison:
            self.detail.clear()
            self.model.set_rows([r for r in self.comparison["processes"]
                                 if not self.level.currentIndex() or r["Assessment"] == self.level.currentText()])
            self.table.setCurrentIndex(self.proxy.index(0, 0))

    def explain(self, index):
        if self.comparison and index.isValid():
            row = self.model.row_at(self.proxy.mapToSource(index).row())
            self.detail.setText(f"{row['Process']} (PID {row['PID']}) · {row['Why']} "
                                f"Parent {row['Parent']} (PID {row['PPID']}) · {row['Sources']}")

    def display(self):
        self.reset_view()
        if not self.history.currentData():
            self.status.setText("Choose a plugin to analyze the selected dump." if self.image.count()
                                else "No hashed RAM dumps in this case. Capture or import a dump to begin.")
            return
        try:
            result = load_result(self.case, self.history.currentData())
            rows = list(flatten(json.loads(result["result_json"])))
        except ValueError as exc:
            self.status.setText(str(exc))
            return
        self.show_rows(rows)
        self.status.setText(f"{result['plugin']} · {len(rows):,} {'row' if len(rows) == 1 else 'rows'} · {result['created']} · Result hash verified")

    def show_rows(self, rows):
        keys = list(dict.fromkeys(key for r in rows for key in r))
        # Keep identifying fields together and give the long value the spare width.
        if not self.comparison:
            for field in ("Args", "CommandLine", "Cmd", "Path", "Value"):
                if field in keys:
                    keys.append(keys.pop(keys.index(field)))
                    break
        self.model = RowsModel([(key, lambda r, k=key: (r.get(k, ""), r.get(k, ""))) for key in keys])
        self.model.set_rows(rows)
        if self.comparison:
            self.model.alert_fn = lambda r: r["Assessment"] == "Suspicious"
        header = self.table.horizontalHeader()
        header.setStretchLastSection(False)
        self.proxy.setSourceModel(self.model)
        self.table.sortByColumn(-1, Qt.AscendingOrder)
        for i, key in enumerate(keys):
            width = {"pid": 82, "ppid": 82, "process": 192, "imagefilename": 192,
                     "args": 440, "commandline": 440, "cmd": 420, "why": 470,
                     "path": 400, "value": 360, "variable": 220, "threads": 96,
                     "createtime": 230, "exittime": 230}.get(key.casefold(), 160)
            self.table.setColumnWidth(i, width)
        header.setStretchLastSection(True)
        self.table.horizontalScrollBar().setValue(0)
        if self.proxy.rowCount():
            self.table.setCurrentIndex(self.proxy.index(0, 0))
            self.preview_cell(self.table.currentIndex())
        self.export.setEnabled(True)

    def preview_cell(self, index):
        if not index.isValid() or self.model is None:
            self.preview.hide()
            return
        row = self.model.row_at(self.proxy.mapToSource(index).row())
        key = self.model.columns[index.column()][0]
        if not self.comparison and key in ("PID", "Process", "ImageFileName", "Variable"):
            key = next((name for name in ("Args", "CommandLine", "Cmd", "Path", "Value")
                        if row.get(name)), key)
        text = row.get(key)
        if text is None or text == "" or (self.comparison and key != "Path"):
            self.preview.hide()
            return
        self.preview_title.setText("Command line" if key == "Args" else self.fontMetrics().elidedText(key, Qt.ElideMiddle, 100))
        self.preview_title.setToolTip(tip(key))
        self.preview_text = str(text)
        self.value.setPlainText(self.preview_text)
        self.preview.show()

    def copy_preview(self):
        QApplication.clipboard().setText(self.preview_text)

    def save(self):
        name = "memory-discrepancies.json" if self.comparison else "memory-results.json"
        path, _ = QFileDialog.getSaveFileName(self, "Export memory analysis", name, "JSON (*.json)")
        if not path:
            return
        try:
            check_output(self.case, path)
            if self.comparison:
                from ..core.custody import snapshot
                data = json.dumps(dict(self.comparison, custody_checkpoint=snapshot(self.case)), indent=2, ensure_ascii=False).encode()
                Path(path).write_bytes(data)
                self.case.log("Memory comparison exported", f"{path} / SHA-256 {hashlib.sha256(data).hexdigest()}")
                companion(self.case, path)
                return
            result = load_result(self.case, self.history.currentData())
            Path(path).write_bytes(result["result_json"].encode())
            self.case.log("Memory results exported", f"run-{result['id']} / {path} / SHA-256 {result['result_sha256']}")
            companion(self.case, path)
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Memory export", str(exc))
