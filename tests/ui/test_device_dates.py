"""The dates Windows keeps for a USB drive are shown with their meaning, and never invented."""

import sys
from datetime import UTC, datetime, timedelta

import pytest
from PySide6.QtWidgets import QLabel

from app.core.timeutil import format_local
from app.forensics.collectors import usb_registry
from app.forensics.collectors.usb_registry import RecognisedDevice, from_filetime
from app.ui.components.inspector import LONG_VALUE
from app.ui.screens.overview import device_dates
from tests.fixtures.protection import script
from tests.ui.test_review_fixes_ui import fake_collection, window  # noqa: F401

FIRST = datetime(2026, 1, 5, 9, 30, tzinfo=UTC)
ARRIVED, LEFT = FIRST + timedelta(days=60), FIRST + timedelta(days=60, hours=2)


def drive(connected: bool = False, *dates: datetime | None) -> RecognisedDevice:
    return RecognisedDevice(r"USBSTOR\Disk&Ven_Fixture\1", "Fixture Drive", connected, *dates)


def words_of(device: RecognisedDevice, simple: bool) -> str:
    text = device_dates(device, simple)
    assert text.count(" ") == text.count("·"), "a line may break only after a separator, never inside a date"
    return " ".join(text.replace("\u00a0", " ").replace("  ·  ", " · ").split("  "))


def test_device_dates_state_their_meaning():
    first, arrived, left = (format_local(t, seconds=False).replace("  ", " ") for t in (FIRST, ARRIVED, LEFT))
    gone = drive(False, FIRST, ARRIVED, LEFT)
    assert words_of(gone, True) == f"Last plugged in {arrived} · last removed {left} · first set up {first}"
    assert words_of(gone, False) == f"Last arrival {arrived} · last removal {left} · first set up {first}"
    # Plugged in now: the last removal belongs to an earlier visit and would read as the present state.
    assert "removed" not in words_of(drive(True, FIRST, ARRIVED, LEFT), True)
    assert words_of(drive(False, None, ARRIVED), True) == f"Last plugged in {arrived}"
    assert device_dates(drive(), True) == ""


def test_windows_file_times():
    assert from_filetime(116444736000000000) == datetime(1970, 1, 1, tzinfo=UTC)
    assert from_filetime(0) is None and from_filetime(2**64 - 1) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows device API")
def test_an_unknown_device_gives_no_dates():
    assert usb_registry._dates(r"USBSTOR\Disk&Ven_Nobody&Prod_Fixture\0") == (None, None, None)


def test_overview_explains_what_the_dates_are(window, repo, qtbot, monkeypatch):  # noqa: F811
    from app.ui.screens import overview

    monkeypatch.setattr(overview, "recognised_usb_storage", lambda: ([drive(False, FIRST, ARRIVED, LEFT)], ""))
    repo.insert_events([script(0)])  # Overview stays on its welcome text until something is saved
    screen = window.screens["overview"]
    screen.refresh()

    def words() -> str:
        return " ".join(w.text() for w in screen.devices.findChildren(QLabel)).replace("\u00a0", " ")

    qtbot.waitUntil(lambda: "Fixture Drive" in words(), timeout=5000)
    assert "Last plugged in" in words() and "Starting the computer with a drive plugged in counts too" in words()


def test_a_long_script_does_not_bury_the_inspector(window, repo):  # noqa: F811
    text = "Write-Output 'fixture'\n" * 700
    event = script(0, path=r"C:\Users\alex\long.ps1", text=text)
    repo.insert_events([event])
    inspector = window.screens["timeline"].inspector
    inspector.show_event(repo.get_event(event.event_uid))
    shown = [w.text() for w in inspector.findChildren(QLabel) if "Write-Output" in w.text()]
    assert shown and all(len(t) < LONG_VALUE + 200 for t in shown) and "more characters" in shown[0]
    assert inspector.raw.toPlainText().count("Write-Output") == 700
