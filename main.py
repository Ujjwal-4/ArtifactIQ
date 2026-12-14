import sys
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from artifactiq.ui.main_window import MainWindow
from artifactiq.ui.theme import apply_theme


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("ArtifactIQ")
    app.setWindowIcon(QIcon(str(Path(__file__).parent / "artifactiq/assets/artifactiq.png")))
    apply_theme(app)
    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
