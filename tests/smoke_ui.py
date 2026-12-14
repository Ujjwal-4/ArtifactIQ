"""Headless smoke test: builds a case, indexes sample images, screenshots every main view."""
import os, sys, tempfile
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt
from artifactiq.core.case import Case
from artifactiq.forensics.ingest import ingest_source
from artifactiq.ui.main_window import MainWindow
from artifactiq.ui.theme import QSS

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/shots"
os.makedirs(out, exist_ok=True)
app = QApplication([]); app.setStyle("Fusion"); app.setStyleSheet(QSS)
win = MainWindow(); win.resize(1320, 820); win.show()
def shot(name):
    app.processEvents(); win.grab().save(f"{out}/{name}.png"); print("saved", name)

shot("1_welcome")
case = Case.create(tempfile.mkdtemp(), "Falcon-2026-001", "Ujjwal", "Suspected data theft on a workstation.")
win.load_case(case)
img = os.path.join(os.path.dirname(__file__), "images")
for nm, fn in (("Suspect disk (MBR + FAT32)", "disk_mbr.img"), ("NTFS volume", "ntfs.img")):
    sid = case.add_source("image", nm, os.path.join(img, fn), os.path.getsize(os.path.join(img, fn)))
    case.log("Data source added", fn)
    ingest_source(case, sid, True)
win.refresh_tree()
win.select_node("section_case"); shot("2_summary")
win.navigate_to_dir(1, "/vol2/Users/suspect/Downloads")
app.processEvents()
lp = win.listing
for i in range(lp.proxy.rowCount()):
    if "ransom" in lp.proxy.index(i, 0).data():
        lp.view.selectRow(i); break
app.processEvents(); shot("3_listing_file")
win.select_node("view", view="deleted"); shot("4_deleted")
win.select_node("timeline"); shot("5_timeline")
win.select_node("custody"); win.custody.verify(); shot("6_custody")
print("files:", case.scalar("SELECT COUNT(*) FROM files"), "| custody ok:", case.verify_custody())
