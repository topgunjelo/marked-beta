"""The app cannot answer while its main window is built, so that must stay short. TEST FIXTURES ONLY."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PySide6.QtWidgets import QWidget

from app.storage.db import open_database
from app.ui.startup import Startup
from app.ui.theme import ThemeManager

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "startup_budget.py"
# Measured on one PC, quiet and with six at once: 0.27 to 0.38 now, 0.73 to 0.96 before the window was styled in one go.
BUDGET = 0.55


def share() -> float:
    run = subprocess.run([sys.executable, "-B", str(SCRIPT)], capture_output=True, text=True, timeout=90)
    assert run.returncode == 0, run.stderr[-2000:]
    build, yardstick = map(float, run.stdout.split()[-2:])
    assert build > 0 and yardstick > 0
    return build / yardstick


def test_building_the_window_stays_within_its_budget():
    """Processor time against a yardstick from the same process, so a slow or busy computer changes both."""
    best = share()
    if best > BUDGET:  # once more: the shorter of two is the cost, the rest is the computer's other work
        best = min(best, share())
    assert best <= BUDGET


def test_the_window_is_built_unstyled_and_shown_styled(qapp, qtbot, db_path, monkeypatch):
    """The reason it is quick, checked without a clock."""
    open_database(db_path).close()
    ThemeManager(qapp, "light").apply()
    seen = {}

    class Window(QWidget):
        def __init__(self, ctx):
            super().__init__()
            seen["building"] = qapp.styleSheet()

        def showEvent(self, event):
            seen["showing"] = qapp.styleSheet()
            super().showEvent(event)

    monkeypatch.setattr("app.ui.main_window.MainWindow", Window)
    launch = Startup(qapp, db_path, prepare=lambda _p: None, reduced=True)
    launch.start()
    qtbot.waitUntil(lambda: launch.window is not None and launch.window.isVisible(), timeout=10_000)
    assert seen["building"] == "" and len(seen["showing"]) > 1000
    launch.window.close()
