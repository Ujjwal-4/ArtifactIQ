from __future__ import annotations

from pathlib import Path
from .widgets import PathField

from PySide6.QtWidgets import (QCheckBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout,
                               QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton, QRadioButton,
                               QVBoxLayout)


class NewCaseDialog(QDialog):
    def __init__(self, parent=None, default_dir=""):
        super().__init__(parent)
        self.setWindowTitle("New case")
        self.setMinimumWidth(480)
        self.name_edit = QLineEdit(placeholderText="e.g. Falcon-2026-001")
        self.examiner_edit = QLineEdit(placeholderText="Examiner name")
        self.dir_edit = QLineEdit(default_dir)
        PathField(self.dir_edit)
        browse = QPushButton("Browse...")
        browse.clicked.connect(self._browse)
        self.notes = QPlainTextEdit()
        self.notes.setFixedHeight(80)
        row = QHBoxLayout()
        row.addWidget(self.dir_edit)
        row.addWidget(browse)
        form = QFormLayout()
        form.addRow("Case name", self.name_edit)
        form.addRow("Examiner", self.examiner_edit)
        form.addRow("Save in", row)
        form.addRow("Notes", self.notes)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Create case")
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addLayout(form)
        lay.addWidget(buttons)

    def _browse(self):
        d = QFileDialog.getExistingDirectory(self, "Choose folder for the case", self.dir_edit.text())
        if d:
            self.dir_edit.setText(d)

    def _accept(self):
        bad = set('<>:"/\\|?*')
        if not self.name_edit.text().strip() or any(c in bad for c in self.name_edit.text()):
            QMessageBox.warning(self, "New case", "Enter a case name (no special characters like / \\ : * ? \" < > |).")
        elif not self.examiner_edit.text().strip():
            QMessageBox.warning(self, "New case", "Enter the examiner name.")
        elif not self.dir_edit.text().strip():
            QMessageBox.warning(self, "New case", "Choose where to save the case.")
        else:
            self.accept()

    @property
    def values(self):
        return (self.dir_edit.text().strip(), self.name_edit.text().strip(),
                self.examiner_edit.text().strip(), self.notes.toPlainText().strip())


class AddSourceDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add data source")
        self.setMinimumWidth(520)
        self.r_image = QRadioButton("Disk image  (.dd / .img / .raw)")
        self.r_folder = QRadioButton("Logical folder  (files from a folder on this computer)")
        self.r_file = QRadioButton("Evidence file  (EVTX, browser history, registry hive, JSON, JSONL or CSV)")
        self.r_image.setChecked(True)
        self.path_edit = QLineEdit()
        PathField(self.path_edit)
        self.name_edit = QLineEdit()
        browse = QPushButton("Browse...")
        browse.clicked.connect(self._browse)
        self.hash_box = QCheckBox("Record a SHA-256 baseline for this source")
        self.hash_box.setChecked(True)
        self.r_folder.toggled.connect(lambda on: self.hash_box.setEnabled(not on))
        note = QLabel("Evidence is opened read-only. It is never copied or modified.")
        note.setObjectName("muted")
        row = QHBoxLayout()
        row.addWidget(self.path_edit)
        row.addWidget(browse)
        form = QFormLayout()
        form.addRow("Location", row)
        form.addRow("Display name", self.name_edit)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Add and index")
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        for w in (self.r_image, self.r_folder, self.r_file):
            lay.addWidget(w)
        lay.addLayout(form)
        lay.addWidget(self.hash_box)
        lay.addWidget(note)
        lay.addWidget(buttons)

    def _browse(self):
        if self.r_image.isChecked():
            p, _ = QFileDialog.getOpenFileName(self, "Select disk image", "",
                                               "Disk images (*.dd *.img *.raw *.bin *.001);;All files (*)")
        elif self.r_file.isChecked():
            p, _ = QFileDialog.getOpenFileName(self, "Select evidence file")
        else:
            p = QFileDialog.getExistingDirectory(self, "Select folder")
        if p:
            self.path_edit.setText(p)
            if not self.name_edit.text():
                self.name_edit.setText(Path(p).name)

    def _accept(self):
        p = Path(self.path_edit.text().strip())
        if not self.path_edit.text().strip() or not p.exists():
            QMessageBox.warning(self, "Add data source", "Choose an existing image file or folder.")
        elif not self.r_folder.isChecked() and not p.is_file():
            QMessageBox.warning(self, "Add data source", "Select a file for this source type.")
        elif self.r_folder.isChecked() and not p.is_dir():
            QMessageBox.warning(self, "Add data source", "Choose a folder.")
        else:
            self.accept()

    @property
    def values(self):
        kind = "image" if self.r_image.isChecked() else "file" if self.r_file.isChecked() else "folder"
        path = self.path_edit.text().strip()
        return kind, path, (self.name_edit.text().strip() or Path(path).name), self.hash_box.isChecked()

class AcquisitionDialog(QDialog):
    def __init__(self, choices, parent=None):
        super().__init__(parent)
        from .widgets import ScrollCombo
        self.setWindowTitle("Acquire Windows evidence")
        self.setMinimumWidth(470)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Collect evidence in this case and record SHA-256 hashes"))
        self.scope = ScrollCombo()
        self.scope.addItems(choices)
        layout.addWidget(self.scope)
        self.hint = QLabel()
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.scope.currentTextChanged.connect(self.describe)
        self.describe(self.scope.currentText())

    def describe(self, scope):
        notes = {
            "RAM usage": "Records memory totals only. For a full dump, choose Physical RAM image or open RAM dumps & Volatility.",
            "Physical RAM image (WinPmem Mini)": "Saves a raw dump to the case. Requires a trusted external WinPmem Mini collector.",
            "Import existing RAM image": "Copies an existing memory image into the case and records its SHA-256.",
            "Login activity": "Exports logon and logoff events from Security. Windows may require additional "
                              "permissions. For previously analyzed records use Analysis → Login activity.",
            "Windows event logs": "Exports Application, System, Security and PowerShell. Select Sysmon logs separately.",
            "Sysmon logs": "Exports only Microsoft-Windows-Sysmon/Operational. Available events depend on Sysmon configuration. "
                           "You can also import an exported EVTX via Add Data Source.",
            "Registry": "Reads selected machine registry keys for Windows build, startup entries, installed programs and USB storage history. Use Add Data Source for full offline hives.",
        }
        self.hint.setText(notes.get(scope, "Only sources accessible to this Windows account can be collected."))
