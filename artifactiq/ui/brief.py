"""Review the outbound summary and the resulting draft before PDF export."""
import hashlib
import json
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QLabel,
                               QLineEdit, QMessageBox, QPlainTextEdit, QScrollArea, QVBoxLayout, QWidget)
from ..core import brief
from ..core.brief_pdf import save_pdf


def message(layout, text):
    label = QLabel(text)
    label.setTextFormat(Qt.PlainText)
    label.setWordWrap(True)
    layout.addWidget(label)


def review(page, facts, draft, origin):
    dialog = QDialog(page)
    dialog.setWindowTitle("Review assessment before export")
    dialog.resize(780, 620)
    layout = QVBoxLayout(dialog)
    message(layout, f"{facts['name']}  /  {origin}\nCheck these editable sections against the evidence. "
            "The PDF also includes the original local findings, source names and custody status.")
    area = QScrollArea()
    area.setWidgetResizable(True)
    content = QWidget()
    form = QVBoxLayout(content)
    fields = {}
    for key, title in brief.SECTIONS.items():
        message(form, title)
        edit = QPlainTextEdit()
        edit.setPlainText(draft[key])
        edit.setMinimumHeight(104)
        fields[key] = edit
        form.addWidget(edit)
    area.setWidget(content)
    layout.addWidget(area)
    buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
    save = buttons.addButton("Save PDF…", QDialogButtonBox.ActionRole)
    save.setObjectName("primary")
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)

    def export():
        sections = {k: edit.toPlainText().strip() for k, edit in fields.items()}
        if not all(sections.values()):
            QMessageBox.warning(dialog, "Incomplete assessment", "Complete each section before saving.")
            return
        path, _ = QFileDialog.getSaveFileName(dialog, "Save assessment", "Forensic-assessment.pdf", "PDF (*.pdf)")
        if not path:
            return
        try:
            save_pdf(page.case, facts, sections, origin, path)
        except Exception as exc:
            QMessageBox.warning(dialog, "PDF export failed", str(exc))
            return
        dialog.accept()
        page.window().statusBar().showMessage(f"Assessment saved to {path}", 10000)
    save.clicked.connect(export)
    dialog.exec()
    dialog.deleteLater()


def start(page):
    def prepared(facts, error):
        if error:
            if error != "cancelled":
                QMessageBox.warning(page, "Assessment", error)
            return
        request_draft(page, facts)
    page.window()._start_job("Preparing local evidence summary",
                             lambda progress, cancel: brief.prepare(page.case, page.result), prepared)


def request_draft(page, facts, models=(), tested_key=""):
    dialog = QDialog(page)
    dialog.setWindowTitle("Professional PDF assessment")
    dialog.resize(720, 570)
    layout = QVBoxLayout(dialog)
    message(layout, "The selected provider receives the summary below with report instructions. "
            "Review it for sensitive information. Send only with authorization. API charges may apply. "
            "Choose Local draft to keep all data on this computer.")
    preview = QPlainTextEdit()
    preview.setReadOnly(True)
    preview.setPlainText(json.dumps(facts["aggregate"], indent=2, ensure_ascii=False))
    layout.addWidget(preview)
    form = QFormLayout()
    provider = QComboBox()
    provider.addItems(["Gemini", "OpenAI"])
    model = QComboBox()
    model.setEditable(True)
    model.setMaxVisibleItems(9)
    key = QLineEdit()
    key.setEchoMode(QLineEdit.Password)
    key.setPlaceholderText("Used only in this dialog. The key is not saved.")
    form.addRow("Provider", provider)
    form.addRow("Model", model)
    form.addRow("API key", key)
    layout.addLayout(form)
    destination = QLabel()
    destination.setWordWrap(True)
    layout.addWidget(destination)
    buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
    local = buttons.addButton("Local draft", QDialogButtonBox.ActionRole)
    test = buttons.addButton("Test Gemini key", QDialogButtonBox.ActionRole)
    test.setToolTip("Ask Google for model names using this key. No evidence summary is sent.")
    test.setEnabled(False)
    test.clicked.connect(lambda: dialog.done(3))
    key.textChanged.connect(lambda value: test.setEnabled(bool(value.strip())))
    send = buttons.addButton("Send", QDialogButtonBox.ActionRole)
    send.setEnabled(False)
    key.textChanged.connect(lambda value: send.setEnabled(bool(value.strip())))
    def switch(name):
        key.clear()
        test.setVisible(name == "Gemini")
        model.clear()
        model.addItems(list(models or [brief.GEMINI_MODEL]) if name == "Gemini" else [brief.MODEL])
        if name == "Gemini" and models:
            preferred = next((m for m in models if m == brief.GEMINI_MODEL),
                             next((m for m in reversed(models) if m.endswith("-flash")), models[0]))
            model.setCurrentText(preferred)
        send.setText("Send to " + name)
        destination.setText("Google Gemini API  /  generativelanguage.googleapis.com  /  Check your project's data terms before sending."
                            if name == "Gemini" else "OpenAI  /  api.openai.com  /  store=false")
    provider.currentTextChanged.connect(switch)
    switch(provider.currentText())
    if models:
        key.setText(tested_key)
        destination.setText("Google accepted the key. Choose a text model that supports structured output. "
                            "No case data was sent during the test.")
    for button in buttons.buttons():
        button.setAutoDefault(False)
    local.clicked.connect(lambda: dialog.done(2))
    send.clicked.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    choice = dialog.exec()
    name = provider.currentText()
    secret = key.text().strip() if choice in (QDialog.Accepted, 3) else ""
    key.clear()
    model_id = model.currentText().strip()
    dialog.deleteLater()
    if choice == 3:
        def checked(available, error):
            nonlocal secret
            try:
                if error == "cancelled":
                    return
                if error:
                    QMessageBox.warning(page, "Gemini key test failed", error)
                request_draft(page, facts, available or (), "" if error else secret)
            finally:
                secret = ""
        page.window()._start_job("Checking Gemini access", lambda p, c: brief.gemini_models(secret), checked)
    elif choice == 2:
        review(page, facts, brief.local_sections(facts), "Local template")
    elif choice == QDialog.Accepted:
        try:
            request = brief.payload(facts["aggregate"], model_id)
        except ValueError as exc:
            QMessageBox.warning(page, "Model", str(exc))
            return
        def finished(draft, error):
            if error:
                if error != "cancelled":
                    choice = QMessageBox.question(page, "Draft unavailable",
                        error + "\n\nOpen an editable local report now? Choose No to change provider or model.",
                        QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel)
                    if choice == QMessageBox.Yes:
                        review(page, facts, brief.local_sections(facts), "Local template")
                    elif choice == QMessageBox.No:
                        request_draft(page, facts)
                return
            review(page, facts, draft, f"{name}-assisted draft ({model_id})")

        def job(progress, cancel):
            nonlocal secret
            try:
                if cancel():
                    raise RuntimeError("cancelled")
                progress(f"Waiting for {name}. Cancelling discards the response after the request finishes.")
                checksum = hashlib.sha256(request["input"].encode()).hexdigest()
                page.case.log(f"{name} assessment requested", f"{model_id} / summary SHA-256 {checksum}")
                answer = brief.generate(request, secret, name, progress, cancel)
                if cancel():
                    raise RuntimeError("cancelled")
                return answer
            finally:
                secret = ""
        page.window()._start_job("Drafting assessment", job, finished)
