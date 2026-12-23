"""Help that works offline: the few things people ask first, and an honest way to report a problem."""

from __future__ import annotations

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import QDialog, QHBoxLayout, QMessageBox, QVBoxLayout, QWidget

from app.core.about import RELEASES, version_details
from app.ui.components.widgets import button, label, open_size, scroll_page

ISSUES = RELEASES.removesuffix("/releases") + "/issues"

ANSWERS = (
    ("Where do I start?",
     "Open Overview and choose Check for new activity. Marked reads what Windows has already recorded. Then choose "
     "While I was away, or open Investigate and set the time you want to look at."),
    ("Why are there no sign-ins?",
     "Windows shows its sign-in records only to an administrator. Open Settings, find Evidence sources and choose "
     "Check sign-in history. Windows then asks for permission, once for each check."),
    ("Why is something missing?",
     "Windows records some things and not others, and it removes old records when a log is full. An empty list means "
     "that nothing was recorded. It does not mean that nothing happened. Settings shows what Marked can read here."),
    ("Does a finding mean that somebody used my computer?",
     "No. A finding points to records that deserve a look. It does not prove who was there. Open the records under it "
     "and read what they can and cannot tell you."),
    ("Does Marked keep watching?",
     "Only if you turn that on. Closing the window can leave Marked beside the clock. To end it completely, "
     "right-click that icon and choose Quit Marked. In Settings, Marked can also open when you sign in."),
    ("Can somebody else close Marked to hide what they did?",
     "Most records come from Windows, which keeps them whether Marked is open or not. Marked reads them later. Only the "
     "record of locks and unlocks needs Marked to be open. Turn on Viewing lock in Settings, and Quit asks for your "
     "Windows PIN. Marked writes down each attempt and shows you when it was closed. Task Manager can still end it, so "
     "the best protection is to lock Windows when you walk away. Press the Windows key and L."),
    ("Where is my history, and who can see it?",
     "It stays on this computer, in your own Windows profile, and nothing is sent anywhere. Marked does not encrypt "
     "it, so anybody who can open your Windows account can read it. You can delete it in Settings."),
    ("How do I remove Marked?",
     "Quit Marked, then uninstall it in Windows Settings under Apps. The uninstaller asks whether to delete your "
     "saved history too, and keeps it unless you say yes. A portable copy is a folder that you can delete."),
)


class HelpDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Help")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 20, 24, 18)
        lay.setSpacing(12)
        lay.addWidget(label("Help", "title"))
        body = QWidget()
        column = QVBoxLayout(body)
        column.setContentsMargins(0, 0, 14, 0)
        column.setSpacing(4)
        for question, text in ANSWERS:
            heading = label(question, "subsection", wrap=True)
            column.addWidget(heading)
            column.addWidget(label(text, "secondary", wrap=True))
            column.addSpacing(12)
        column.addStretch(1)
        lay.addWidget(scroll_page(body), 1)
        row = QHBoxLayout()
        report = button("Report a problem…")
        report.clicked.connect(lambda: report_a_problem(self))
        close = button("Close", primary=True)
        close.clicked.connect(self.accept)
        close.setDefault(True)
        row.addWidget(report)
        row.addStretch(1)
        row.addWidget(close)
        lay.addLayout(row)
        open_size(self, 620, 640)


def report_a_problem(parent: QWidget | None) -> None:
    """Marked itself stays offline. The person's own browser opens the page, and only after a yes."""
    box = QMessageBox(parent)
    box.setWindowTitle("Report a problem")
    box.setText("Open the public page where problems are reported?")
    box.setInformativeText(
        f"{ISSUES}\n\nYour browser will open this address, and writing there needs a GitHub account. Everybody can read "
        "it. Say what you did and what happened. Do not attach reports, pictures or records from your computer.\n\n"
        "The copied details hold the version of Marked and Windows, with no names and no folders.")
    go = box.addButton("Copy details and open", QMessageBox.ButtonRole.AcceptRole)
    box.addButton(QMessageBox.StandardButton.Cancel)
    box.setDefaultButton(go)
    box.exec()
    if box.clickedButton() is go:
        QGuiApplication.clipboard().setText(version_details())
        QDesktopServices.openUrl(QUrl(ISSUES))


def show_problem(parent: QWidget | None, details: str) -> None:
    box = QMessageBox(QMessageBox.Icon.NoIcon, "Something went wrong", "Marked could not finish that step.",
                      QMessageBox.StandardButton.NoButton, parent)
    box.setInformativeText(
        "What was already saved is still there. If Marked behaves strangely, quit it and open it again.\n\n"
        "To report this, copy the details. They hold the version and the place in the program, with no names, folders "
        "or records. Help has the address.")
    copy = box.addButton("Copy details", QMessageBox.ButtonRole.ActionRole)
    close = box.addButton(QMessageBox.StandardButton.Close)
    box.setDefaultButton(close)
    box.exec()
    if box.clickedButton() is copy:
        QGuiApplication.clipboard().setText(details)
