from PySide6.QtGui import QColor, QPalette


def apply_theme(app):
    app.setStyle("Fusion")
    palette = app.style().standardPalette()
    for role, color in {
        QPalette.Window: "#f4f6f8", QPalette.WindowText: "#1d2939",
        QPalette.Base: "#ffffff", QPalette.AlternateBase: "#f9fafb",
        QPalette.Text: "#1d2939", QPalette.PlaceholderText: "#596779",
        QPalette.Button: "#ffffff", QPalette.ButtonText: "#1d2939",
        QPalette.Highlight: "#dbe7fb", QPalette.HighlightedText: "#101828",
        QPalette.ToolTipBase: "#ffffff", QPalette.ToolTipText: "#1d2939",
    }.items():
        palette.setColor(role, QColor(color))
    for role in (QPalette.WindowText, QPalette.ButtonText, QPalette.Text):
        palette.setColor(QPalette.Disabled, role, QColor("#596779"))
    app.setPalette(palette)
    app.setStyleSheet(QSS)


QSS = """
* { font-size: 13px; }
QMainWindow, QDialog, QStackedWidget, QSplitter { background: #f4f6f8; color: #1d2939; }
QLabel { color: #1d2939; }
QToolBar { background: #ffffff; border: none; border-bottom: 1px solid #d0d5dd; spacing: 4px; padding: 4px 8px; }
QToolButton { padding: 5px 12px; border-radius: 6px; color: #1d2939; }
QToolButton:hover { background: #eef2f7; }
QMenuBar { background: #ffffff; color: #1d2939; border-bottom: 1px solid #e4e7ec; }
QMenuBar::item:selected, QMenu::item:selected { background: #dbe7fb; color: #101828; }
QMenu { background: #ffffff; color: #1d2939; border: 1px solid #d0d5dd; }
QRadioButton, QCheckBox { color: #1d2939; }
QRadioButton:disabled, QCheckBox:disabled, QMenu::item:disabled { color: #596779; }
QComboBox QAbstractItemView { background-color: #ffffff; color: #1d2939;
    selection-background-color: #dbe7fb; selection-color: #101828; }
QGraphicsView { background-color: #ffffff; }
QTreeWidget, QTableView, QTextBrowser, QPlainTextEdit, QLineEdit, QListWidget, QComboBox {
    background: #ffffff; color: #1d2939; border: 1px solid #d0d5dd; selection-background-color: #dbe7fb; selection-color: #101828; }
QLineEdit, QComboBox { padding: 5px 8px; border-radius: 6px; }
QTreeWidget { padding: 4px; }
QTreeWidget::item { padding: 3px 2px; }
QTreeWidget::item:selected, QTableView::item:selected { background: #dbe7fb; color: #101828; }
QTableView { gridline-color: #eef0f4; alternate-background-color: #f9fafb; }
QHeaderView::section { background: #eef1f5; color: #344054; padding: 5px 8px; border: none;
    border-right: 1px solid #d0d5dd; border-bottom: 1px solid #d0d5dd; font-weight: 600; }
QTabWidget::pane { border: 1px solid #d0d5dd; background: #ffffff; top: -1px; }
QTabBar::tab { padding: 6px 16px; background: #eef1f5; border: 1px solid #d0d5dd; border-bottom: none; color: #475467; }
QTabBar::tab:selected { background: #ffffff; color: #101828; font-weight: 600; }
QPushButton { padding: 6px 14px; border: 1px solid #b8c0cc; border-radius: 6px; background: #ffffff; color: #1d2939; }
QPushButton:hover { background: #eef2f7; }
QPushButton:disabled { color: #596779; background: #f2f4f7; }
QPushButton#primary { background: #1d4ed8; color: #ffffff; border-color: #1d4ed8; }
QPushButton#primary:hover { background: #1e40af; }
QSplitter::handle { background: #e4e7ec; }
QStatusBar { background: #ffffff; border-top: 1px solid #d0d5dd; }
QLabel#h1 { font-size: 26px; font-weight: 600; color: #101828; }
QLabel#muted { color: #667085; }
QLabel#title { font-size: 15px; font-weight: 600; color: #101828; }
"""
