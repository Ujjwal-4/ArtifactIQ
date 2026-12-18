from __future__ import annotations

import hashlib
import html
import json
import re

from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout, QMessageBox, QPlainTextEdit,
                               QPushButton, QTabWidget, QTextBrowser, QVBoxLayout, QWidget)
from PySide6.QtCore import Qt

from ..forensics.fsimage import hexdump
from ..forensics.authenticode import SUPPORTED, verify_signature
from ..core.case import CaseError
from ..core.reports import check_output
from .widgets import fmt_size, fmt_time, artifact_time, source_local_time

VIEW_LIMIT = 128 * 1024
HASH_LIMIT = 512 * 1024 * 1024


def _looks_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    bad = sum(1 for x in sample if x < 9 or 13 < x < 32)
    return bad / len(sample) < 0.05


class DetailPanel(QTabWidget):
    """Bottom pane: Metadata / Hex / Text for the selected file."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.case = None
        self.reader = None
        self.current = None
        self.source = None

        mono = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        meta_tab = QWidget()
        lay = QVBoxLayout(meta_tab)
        lay.setContentsMargins(8, 8, 8, 8)
        bar = QHBoxLayout()
        self.btn_hash = QPushButton("Compute hashes")
        self.btn_extract = QPushButton("Extract file...")
        self.btn_hash.clicked.connect(self.compute_hashes)
        self.btn_extract.clicked.connect(self.extract_file)
        bar.addWidget(self.btn_hash)
        bar.addWidget(self.btn_extract)
        self.btn_signature = QPushButton("Verify signature…")
        self.btn_signature.setToolTip("Check publisher and Windows trust on a temporary copy. Windows may consult certificate services.")
        self.btn_signature.clicked.connect(self.check_signature)
        bar.addWidget(self.btn_signature)
        bar.addStretch()
        self.meta_view = QTextBrowser()
        self.meta_view.setFrameShape(QTextBrowser.NoFrame)
        lay.addLayout(bar)
        lay.addWidget(self.meta_view)

        self.hex_view = QPlainTextEdit(readOnly=True)
        self.hex_view.setFont(mono)
        self.hex_view.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.text_view = QPlainTextEdit(readOnly=True)
        self.text_view.setFont(mono)

        self.addTab(meta_tab, "Metadata")
        self.addTab(self.hex_view, "Hex")
        self.addTab(self.text_view, "Text / Strings")
        self.show_file(None)

    def set_context(self, case, reader):
        self.case, self.reader = case, reader
        self.show_file(None)

    # ---- display ---------------------------------------------------
    def show_file(self, f):
        self.current = f
        usable = f is not None and not f["is_dir"] and self.case is not None
        self.btn_signature.setEnabled(usable and (f["ext"] or "").lower() in SUPPORTED)
        self.btn_hash.setEnabled(usable)
        self.btn_extract.setEnabled(usable)
        if f is None or self.case is None:
            self._message("Select a file to see its details.")
            return
        self.source = self.case.get_source(f["source_id"])
        self._render_meta()
        if f["is_dir"]:
            self.hex_view.setPlainText("")
            self.text_view.setPlainText("")
            return
        try:
            data = self.reader.read(self.source, f, 0, VIEW_LIMIT)
        except Exception as exc:  # unreadable/deleted-and-overwritten content
            self.hex_view.setPlainText(f"Could not read file content: {exc}")
            self.text_view.setPlainText("")
            return
        note = "" if (f["size"] or 0) <= VIEW_LIMIT else f"[showing first {VIEW_LIMIT // 1024} KB of {fmt_size(f['size'])}]\n"
        self.hex_view.setPlainText(note + (hexdump(data) if data else "(empty file)"))
        if _looks_text(data):
            self.text_view.setPlainText(note + data.decode("utf-8", "replace"))
        else:
            strings = re.findall(rb"[\x20-\x7e]{6,}", data)[:2000]
            body = "\n".join(s.decode("ascii") for s in strings) or "(no readable strings)"
            self.text_view.setPlainText("[binary file - extracted strings]\n" + body)

    def show_artifact(self, a):
        """Show a parsed artifact (event, download, USB record...) instead of a file."""
        self.current = None
        self.btn_signature.setEnabled(False)
        self.btn_hash.setEnabled(False)
        self.btn_extract.setEnabled(False)
        if a is None:
            self._message("Select an item to see its details.")
            return
        d = json.loads(a["details"] or "{}")

        def row(k, v):
            return (f"<tr><td style='padding:2px 18px 2px 0'>{html.escape(str(k))}</td>"
                    f"<td>{html.escape(str(v)) if v not in (None, '') else '&ndash;'}</td></tr>")

        local = source_local_time(a["details"]) if a["module"] == "USB install log" else ""
        when = artifact_time(a)
        if local and not a["ts"]:
            when = local + " local (UTC offset unknown)"
        rows = [("Type", a["type"]), ("Time", when), ("Summary", a["title"]),
                ("Found by", a["module"]), ("Source file", a["file_path"])]
        if a["category"] == "USB Devices":
            rows.append(("Interpretation", "Device history alone cannot establish a file transfer."))
        if a["mitre_id"]:
            rows.append(("MITRE ATT&CK", f"{a['mitre_id']}  {a['mitre_name']}  ({a['tactic']}, {a['confidence']} confidence)"))
        rows += [(f"  {k}", v) for k, v in d.items()]
        self.meta_view.setHtml("<table>" + "".join(row(k, v) for k, v in rows) + "</table>")
        self.hex_view.setPlainText("")
        self.text_view.setPlainText(json.dumps(d, indent=2))
        self.setCurrentIndex(0)

    def _message(self, msg):
        self.meta_view.setHtml(f"<p style='margin:12px'>{html.escape(msg)}</p>")
        self.hex_view.setPlainText("")
        self.text_view.setPlainText("")

    def _render_meta(self):
        f, s = self.current, self.source

        def row(k, v):
            return (f"<tr><td style='padding:2px 18px 2px 0'>{k}</td>"
                    f"<td>{html.escape(str(v)) if v not in (None, '') else '&ndash;'}</td></tr>")

        rows = [("Name", f["name"]), ("Path", f["path"]), ("Type", "Directory" if f["is_dir"] else (f["ext"] or "file")),
                ("Size", fmt_size(f["size"]) + f"  ({f['size']} bytes)" if not f["is_dir"] else ""),
                ("Data source", s["name"]), ("File system", f["fs_type"]),
                ("Inode / MFT entry", f["inode"]), ("Allocation", "DELETED (unallocated)" if f["deleted"] else "Allocated"),
                ("Modified (UTC)", fmt_time(f["mtime"])), ("Accessed (UTC)", fmt_time(f["atime"])),
                ("Changed (UTC)", fmt_time(f["ctime"])), ("Created (UTC)", fmt_time(f["crtime"])),
                ("MD5", f["md5"]), ("SHA-256", f["sha256"])]
        self.meta_view.setHtml("<table>" + "".join(row(k, v) for k, v in rows) + "</table>")

    # ---- actions ---------------------------------------------------
    def check_signature(self):
        f, source, reader, case = self.current, self.source, self.reader, self.case
        if not f:
            return

        def finish(result, error):
            if error:
                if error != "cancelled":
                    QMessageBox.warning(self, "Verification unavailable", error)
                return
            case.log("Authenticode checked", f"File #{f['id']} " + json.dumps(result, ensure_ascii=False))
            box = QMessageBox(self)
            box.setWindowTitle("Windows signature verification")
            box.setTextFormat(Qt.PlainText)
            box.setText(f"{f['name']}\n\n" + "\n".join(f"{k} · {v or 'Unavailable'}" for k, v in result.items())
                        + "\n\nWindows trust reflects this computer at verification time. A valid signature does not guarantee safety.")
            box.exec()

        self.window()._start_job("Verify signature", lambda progress, cancel:
                                 verify_signature(reader, source, f, progress, cancel), finish)

    def compute_hashes(self):
        f = self.current
        if f is None or f["is_dir"]:
            return
        if (f["size"] or 0) > HASH_LIMIT:
            QMessageBox.information(self, "File too large", "Hashing is limited to files up to 512 MB in this version.")
            return
        md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            for chunk in self.reader.iter_chunks(self.source, f):
                md5.update(chunk)
                sha.update(chunk)
        except Exception as exc:
            QApplication.restoreOverrideCursor()
            QMessageBox.warning(self, "Hashing failed", str(exc))
            return
        QApplication.restoreOverrideCursor()
        try:
            self.case.set_file_hashes(f["id"], md5.hexdigest(), sha.hexdigest())
        except CaseError as exc:
            self.case.log("File baseline mismatch", f["path"])
            QMessageBox.warning(self, "Integrity mismatch", str(exc))
            return
        self.case.log("File hashed", f"{f['path']} md5={md5.hexdigest()} sha256={sha.hexdigest()}")
        self.current = self.case.get_file(f["id"])
        self._render_meta()

    def extract_file(self):
        f = self.current
        if f is None or f["is_dir"]:
            return
        dest, _ = QFileDialog.getSaveFileName(self, "Extract file", f["name"])
        if not dest:
            return
        sha = hashlib.sha256()
        created = False
        try:
            check_output(self.case, dest)
            with open(dest, "xb") as out:
                created = True
                for chunk in self.reader.iter_chunks(self.source, f):
                    out.write(chunk)
                    sha.update(chunk)
        except Exception as exc:
            if created:
                from pathlib import Path
                Path(dest).unlink(missing_ok=True)
            QMessageBox.warning(self, "Extract failed", str(exc))
            return
        self.case.log("File extracted", f"{f['path']} -> {dest} sha256={sha.hexdigest()}")
        QMessageBox.information(self, "File extracted", f"Saved to:\n{dest}\n\nSHA-256: {sha.hexdigest()}")
