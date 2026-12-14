"""Headless milestone-2 test: index + analyze the Windows-like image, screenshot new views."""
import os, sys, tempfile
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from PySide6.QtWidgets import QApplication
from artifactiq.core.case import Case
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.modules import run_modules
from artifactiq.ui.main_window import MainWindow
from artifactiq.ui.theme import QSS

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/shots2"
os.makedirs(out, exist_ok=True)
app = QApplication([]); app.setStyle("Fusion"); app.setStyleSheet(QSS)
win = MainWindow(); win.resize(1320, 820); win.show()
def shot(n): app.processEvents(); win.grab().save(f"{out}/{n}.png"); print("saved", n)
case = Case.create(tempfile.mkdtemp(), "Falcon-2026-001", "Ujjwal", "Suspected data theft.")
win.load_case(case)
img = os.path.join(os.path.dirname(__file__), "images", "evidence_win.img")
sid = case.add_source("image", "Windows workstation image", img, os.path.getsize(img))
ingest_source(case, sid, True)
run_modules(case, win.reader, sid)
win.refresh_tree()
win.select_node("mitre"); shot("m2_mitre")
win.show_technique("T1105"); app.processEvents()
win.artifacts.view.selectRow(0); shot("m2_technique")
win.select_node("artifacts", category="USB Devices"); win.artifacts.view.selectRow(0); shot("m2_usb")
win.select_node("timeline")
win.timeline.kind.setCurrentText("Artifacts only"); app.processEvents()
win.timeline.hist._rects and win.timeline.hist.monthSelected.emit("2026-09"); app.processEvents()
win.timeline.view.selectRow(0); shot("m2_timeline")
print("artifacts:", case.scalar("SELECT COUNT(*) FROM artifacts"), "| custody:", case.verify_custody())
