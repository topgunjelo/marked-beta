"""TEST FIXTURES ONLY. The copy kept from before an update is visible and can be removed."""

import pytest
from PySide6.QtWidgets import QPushButton

from app.storage.upgrade_copy import copy_path
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401


@pytest.fixture(autouse=True)
def synthetic_only(monkeypatch):
    monkeypatch.setattr("app.ui.screens.overview.recognised_usb_storage", lambda: ([], ""))
    monkeypatch.setattr("app.ui.main_window.session_observer.register", lambda *_: False)


def test_settings_shows_the_copy_and_deletes_it(window, db_path, monkeypatch):  # noqa: F811
    settings = window.screens["settings"]
    settings.refresh_disk_status()
    assert settings.update_copy.isHidden()
    copy_path(db_path).write_bytes(b"FIXTURE")
    settings.refresh_disk_status()
    assert not settings.update_copy.isHidden() and "until" in settings.update_copy_label.text()
    remove = settings.update_copy.findChild(QPushButton)
    monkeypatch.setattr("app.ui.screens.settings.drop_copy", lambda _: False)
    remove.click()
    assert "in use" in settings.data_status.text() and not settings.update_copy.isHidden()
    monkeypatch.undo()
    remove.click()
    assert not copy_path(db_path).exists() and settings.update_copy.isHidden()
