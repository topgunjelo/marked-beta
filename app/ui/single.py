"""One Marked per person. A second start wakes the first, and says so when the first does not answer."""

from __future__ import annotations

import ctypes
import logging
import os
from collections.abc import Callable

from PySide6.QtNetwork import QLocalServer, QLocalSocket

from app import __version__

log = logging.getLogger(__name__)

ANSWER_MS = 4000


def mark_open() -> None:
    """The uninstaller looks for this name, so it never removes a program that is still running."""
    if os.name == "nt":
        ctypes.windll.kernel32.CreateMutexW(None, False, "Marked-is-open")  # Windows lets go of it when Marked ends


def running_copy(name: str, *, show: bool = True) -> str | None:
    """The version of the copy that is already open, "" if it does not answer, None if there is none."""
    probe = QLocalSocket()
    probe.connectToServer(name)
    if not probe.waitForConnected(300):
        return None
    probe.write(b"show" if show else b"ping")
    probe.waitForBytesWritten(300)
    if not probe.bytesAvailable():
        probe.waitForReadyRead(ANSWER_MS)
    return bytes(probe.readAll()).decode("ascii", "replace").strip()


def explain(version: str) -> str | None:
    """What to tell the person, or None when the open window is answer enough."""
    if version == __version__:
        return None
    how = "To do that, right-click its icon beside the clock and choose Quit Marked."
    if version:
        return (f"Marked {version} is already open. This copy is {__version__}. "
                f"To use this one, quit the open one first.\n\n{how}")
    return ("Marked is already open but does not answer. If its window did not appear, quit it and start Marked again."
            f"\n\n{how} If that does not work, press Ctrl+Shift+Esc, select Marked and choose End task.")


def listen(name: str, wake: Callable[[], None]) -> QLocalServer:
    QLocalServer.removeServer(name)
    server = QLocalServer()
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)  # nobody else may answer or call

    def called() -> None:
        while (caller := server.nextPendingConnection()) is not None:
            caller.disconnected.connect(caller.deleteLater)
            caller.readyRead.connect(lambda c=caller: answer(c))
            if caller.bytesAvailable():
                answer(caller)

    def answer(caller: QLocalSocket) -> None:
        if caller.bytesAvailable() < 4:
            return
        if bytes(caller.read(4)) == b"show":
            wake()
        caller.write(__version__.encode("ascii"))
        caller.flush()
        caller.disconnectFromServer()

    server.newConnection.connect(called)
    if not server.listen(name):
        log.warning("Another start cannot find this copy: %s", server.errorString())
    return server
