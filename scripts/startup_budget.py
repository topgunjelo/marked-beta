"""How long building the main window blocks the app, in milliseconds of processor time.

The second number is a yardstick from the same process: styling the finished window five times. It makes a
slow or busy computer comparable with a fast one. Run it in a fresh process, because the first build is the
one people wait for. It uses its own empty profile.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
PROFILE = tempfile.TemporaryDirectory(prefix="marked-budget-", ignore_cleanup_errors=True)
os.environ["MARKED_DATA_DIR"] = PROFILE.name
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QEventLoop, QThreadPool, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402


def measure() -> tuple[float, float]:
    """(building the window, the yardstick)"""
    from app.forensics.collectors import session_observer
    from app.ui import startup

    session_observer.register = lambda *_: False
    app = QApplication([])
    launch = startup.Startup(app, Path(PROFILE.name) / "budget.db", reduced=True)
    build, cost = launch._build_window, []

    def timed() -> None:
        started = time.thread_time()
        build()
        cost.append((time.thread_time() - started) * 1000)

    launch._build_window = timed
    loop = QEventLoop()
    launch.ready.connect(lambda _w: loop.quit())
    QTimer.singleShot(30_000, loop.quit)
    launch.start()
    loop.exec()
    if launch.window is None or not cost:
        raise SystemExit("The main window was not built")
    launch.window._shutdown()
    QThreadPool.globalInstance().waitForDone(10_000)
    sheet, started = app.styleSheet(), time.thread_time()
    for _ in range(5):
        app.setStyleSheet("")
        app.setStyleSheet(sheet)
    yardstick = (time.thread_time() - started) * 1000
    launch.window.hide()
    return cost[0], yardstick


if __name__ == "__main__":
    print("{:.0f} {:.0f}".format(*measure()))
