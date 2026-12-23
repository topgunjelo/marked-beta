"""Which Marked is this, and is there a newer one? Asked by the person, answered by their browser."""

from __future__ import annotations

import sys

import pytest
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QMessageBox

from app import __version__
from app.core import about
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


@pytest.fixture
def opened(monkeypatch):
    urls = []
    monkeypatch.setattr("app.ui.screens.settings.QDesktopServices.openUrl", lambda url: (urls.append(url.toString()), True)[1])
    return urls


def answer(monkeypatch, words: str):
    """Press the button with these words, and keep the text of the question."""
    asked = []

    def run(box):
        asked.append(f"{box.text()}\n{box.informativeText()}")
        next(b for b in box.buttons() if b.text() == words).click()
        return 0

    monkeypatch.setattr(QMessageBox, "exec", run)
    return asked


def test_running_version_visible(window, monkeypatch):  # noqa: F811
    window.go("settings")
    settings = window.screens["settings"]
    assert __version__ in settings.version_label.text() and "source" in settings.version_label.text()
    settings.copy_version_btn.click()
    copied = QGuiApplication.clipboard().text()
    assert __version__ in copied and "Windows" in copied
    assert "\\" not in copied and "/" not in copied  # no folder, so no account name


@pytest.mark.parametrize("uninstaller, expected", [(True, "Installed copy"), (False, "Portable copy")])
def test_installed_and_portable_copies_are_told_apart(tmp_path, monkeypatch, uninstaller, expected):
    if uninstaller:
        (tmp_path / "unins000.exe").touch()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "marked.exe"))
    assert about.copy_kind() == expected


def test_update_check_only_on_request(window, monkeypatch, opened):  # noqa: F811
    settings = window.screens["settings"]
    window.go("settings")
    assert opened == []
    asked = answer(monkeypatch, "Cancel")
    settings.newer_btn.click()
    assert opened == [] and about.RELEASES in asked[0] and __version__ in asked[0] and "browser" in asked[0]
    answer(monkeypatch, "Open in browser")
    settings.newer_btn.click()
    assert opened == [about.RELEASES]


def test_no_browser_names_the_address(window, monkeypatch, opened):  # noqa: F811
    monkeypatch.setattr("app.ui.screens.settings.QDesktopServices.openUrl", lambda _url: False)
    said = []
    window.ctx.status_message.connect(said.append)
    answer(monkeypatch, "Open in browser")
    window.screens["settings"].newer_btn.click()
    assert about.RELEASES in said[-1]
