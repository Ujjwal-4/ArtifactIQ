import re

from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QColor, QPalette


DARK = {
    "#f4f6f8": "#101722", "#ffffff": "#182333", "#f9fafb": "#1e2c3e",
    "#1d2939": "#e1e9f4", "#101828": "#f8fafc", "#344054": "#e1e9f4",
    "#475467": "#ccd8e9", "#596779": "#a5b6cc", "#667085": "#adbed4",
    "#98a2b3": "#adbed4", "#eef2f7": "#293c55", "#eef1f5": "#233249",
    "#d0d5dd": "#40516a", "#e4e7ec": "#35455c", "#eef0f4": "#314158",
    "#b8c0cc": "#526580", "#f2f4f7": "#1d2939", "#dbe7fb": "#294e80",
    "#b42318": "#ff9797", "#067647": "#61d8ab", "#8fb0f5": "#689df2",
    "#24364b": "#dce7f6", "#153e59": "#e6f1ff", "#14645e": "#65dbc5",
}


def color(hex_code):
    return DARK.get(hex_code, hex_code) if QApplication.instance().property("darkMode") else hex_code


def screen_html(html):
    # Keep exported documents print-friendly. Only theme the stylesheet on screen.
    css, end, body = html.partition("</style>")
    return re.sub(r"#[0-9a-f]{6}", lambda m: color(m[0]), css) + end + body if end else html


def apply_theme(app, dark=False):
    app.setProperty("darkMode", dark)
    if app.style().objectName().lower() != "fusion":
        app.setStyle("Fusion")
    palette = app.style().standardPalette()
    for role, code in {
        QPalette.Window: "#f4f6f8", QPalette.WindowText: "#1d2939",
        QPalette.Base: "#ffffff", QPalette.AlternateBase: "#f9fafb",
        QPalette.Text: "#1d2939", QPalette.PlaceholderText: "#596779",
        QPalette.Button: "#ffffff", QPalette.ButtonText: "#1d2939",
        QPalette.Highlight: "#dbe7fb", QPalette.HighlightedText: "#101828",
        QPalette.ToolTipBase: "#ffffff", QPalette.ToolTipText: "#1d2939",
        QPalette.Link: "#8fc2ff" if dark else "#154ec4",
        QPalette.LinkVisited: "#c8b4ff" if dark else "#6941c6",
        QPalette.Light: "#eef1f5", QPalette.Mid: "#b8c0cc", QPalette.Dark: "#596779",
    }.items():
        palette.setColor(role, QColor(color(code)))
    for role in (QPalette.WindowText, QPalette.ButtonText, QPalette.Text):
        palette.setColor(QPalette.Disabled, role, QColor(color("#596779")))
    app.setPalette(palette)
    sheet = re.sub(r"#[0-9a-f]{6}", lambda m: color(m[0]), QSS)
    app.setStyleSheet(sheet)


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
QPushButton#primary { background: #1d4ed8; color: white; border-color: #1d4ed8; }
QPushButton#primary:hover { background: #1e40af; }
QSplitter::handle { background: #e4e7ec; }
QStatusBar { background: #ffffff; border-top: 1px solid #d0d5dd; }
QToolTip { background: #ffffff; color: #1d2939; border: 1px solid #b8c0cc; padding: 5px; }
QProgressBar { background: #ffffff; color: #101828; border: 1px solid #b8c0cc; text-align: center; }
QProgressBar::chunk { background: #dbe7fb; }
QLabel#h1 { font-size: 26px; font-weight: 600; color: #101828; }
QLabel#muted { color: #667085; }
QLabel#title { font-size: 15px; font-weight: 600; color: #101828; }
"""
