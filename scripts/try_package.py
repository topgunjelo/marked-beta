"""Start the built portable ZIP the way a stranger would, and check what it does.

    python -B -m scripts.try_package <marked-x.y.z-portable-win64.zip>

It runs with real Windows windows on a separate desktop that is never shown, in a folder with spaces and letters of
other scripts, with a disposable history and another user name. An installed or open Marked is not touched.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import subprocess
import tempfile
import threading
import time
import zipfile
from contextlib import closing
from pathlib import Path

import pywintypes
import win32api
import win32con
import win32event
import win32gui
import win32process
import win32service

from app.core.timeutil import utc_now
from app.forensics.collectors import session_observer as own
from app.forensics.sources import OBSERVER
from app.services import sign_in_start
from app.storage.db import connect, open_database
from app.storage.repository import EventFilter, Repository

DESKTOP = f"marked-package-{os.getpid()}"
CLOSE_APP = 1  # ENDSESSION_CLOSEAPP: what an installer sends


class Copy:
    """One running copy of the packaged program."""

    def __init__(self, desk, exe: Path, data: Path, *args: str):
        self.desk, self.data = desk, data
        self.log = data / "logs" / "marked.log"
        self.log_start = self.log.stat().st_size if self.log.exists() else 0
        info = win32process.STARTUPINFO()
        info.lpDesktop = f"winsta0\\{DESKTOP}"
        env = dict(os.environ, MARKED_DATA_DIR=str(data), USERNAME=DESKTOP)
        env.pop("QT_QPA_PLATFORM", None)
        self.handle, _thread, self.pid, _tid = win32process.CreateProcess(
            None, subprocess.list2cmdline([str(exe), *args]), None, None, False, 0, env, str(exe.parent), info)

    def text(self) -> str:
        return self.log.read_bytes()[self.log_start:].decode("utf-8", "replace") if self.log.exists() else ""

    def ended(self, seconds: float = 0) -> bool:
        return win32event.WaitForSingleObject(self.handle, int(seconds * 1000)) == win32event.WAIT_OBJECT_0

    def ready(self) -> float:
        start = time.monotonic()
        while "Main window ready" not in self.text():
            assert not self.ended(), f"It ended during the start:\n{self.text()}"
            assert time.monotonic() - start < 90, f"No window after 90 s:\n{self.text()}"
            time.sleep(0.1)
        self.seconds = time.monotonic() - start
        time.sleep(1.5)
        return self.seconds

    def windows(self, messages=()) -> list[str]:
        """Titles of the visible windows. Also sends the given messages to each window of this copy."""
        titles = []

        def visit(window, _):
            if win32process.GetWindowThreadProcessId(window)[1] == self.pid:
                if win32gui.IsWindowVisible(window) and win32gui.GetWindowText(window):
                    titles.append(win32gui.GetWindowText(window))
                for message, w, param in messages:
                    with contextlib.suppress(pywintypes.error):
                        win32gui.SendMessageTimeout(window, message, w, param, win32con.SMTO_ABORTIFHUNG, 4000)
            return True

        def on_desktop():
            self.desk.SetThreadDesktop()
            with contextlib.suppress(pywintypes.error):
                win32gui.EnumWindows(visit, None)

        thread = threading.Thread(target=on_desktop)
        thread.start()
        thread.join()
        return titles

    def end_session(self) -> None:
        self.windows([(win32con.WM_QUERYENDSESSION, 0, CLOSE_APP)])
        self.windows([(win32con.WM_ENDSESSION, 1, CLOSE_APP)])

    def modules(self) -> list[Path]:
        process = win32api.OpenProcess(win32con.PROCESS_QUERY_INFORMATION | win32con.PROCESS_VM_READ, False, self.pid)
        return [Path(win32process.GetModuleFileNameEx(process, m)) for m in win32process.EnumProcessModulesEx(process, 3)]

    def kill(self) -> None:
        if not self.ended():
            win32api.TerminateProcess(self.handle, 9)
            self.ended(10)


def own_records(data: Path) -> list[int]:
    with closing(connect(data / "marked.db")) as conn:
        rows = Repository(conn).load_events(EventFilter(channels={OBSERVER}), limit=99)
    return [e.event_id for e in sorted(rows, key=lambda e: e.timestamp) if e.event_id > 100]


def clean(text: str) -> None:
    lines = [line for line in text.splitlines() if any(word in line for word in ("ERROR", "CRITICAL", "WARNING", "Traceback"))]
    assert not lines, "The log holds:\n" + "\n".join(lines)


def check(archive: Path, root: Path) -> None:
    folder, data = root / "Zoë 李 ñ downloads", root / "Zoë 李 history"
    with zipfile.ZipFile(archive) as package:
        if any(Path(name).name.casefold() == "direct_url.json" for name in package.namelist()):
            raise ValueError("Local installation metadata in archive")
        package.extractall(folder)
    exe = folder / "marked" / "marked.exe"
    assert (folder / "marked" / "READ ME FIRST.txt").exists()
    desk = win32service.CreateDesktop(DESKTOP, 0, win32con.GENERIC_ALL, None)
    copies = []

    def start(*args: str) -> Copy:
        copies.append(Copy(desk, exe, data, *args))
        return copies[-1]

    try:
        first = start()
        seconds = first.ready()
        titles = first.windows()
        assert titles, "No visible window"
        print(f"PASS first start in {seconds:.1f} s, windows: {titles}", flush=True)
        windows = Path(os.environ["SystemRoot"])
        strangers = [m for m in first.modules() if not m.is_relative_to(folder) and not m.is_relative_to(windows)]
        assert not [m for m in strangers if m.suffix.lower() in (".pyd", ".exe") or "python" in m.name.lower()
                    or "qt" in m.name.lower() or "vcruntime" in m.name.lower()], strangers
        print(f"PASS it uses its own files and Windows' ({len(strangers)} added by other software: "
              f"{sorted(m.name for m in strangers)})", flush=True)
        second = start()
        assert second.ended(20) and win32process.GetExitCodeProcess(second.handle) == 0 and not first.ended()
        print("PASS a second start wakes the first and leaves", flush=True)
        first.end_session()
        assert first.ended(15), "It stayed open when an installer asked it to close"
        clean(first.text())
        print("PASS an installer can close it, and the log is clean", flush=True)

        with closing(open_database(data / "marked.db")) as conn:  # someone who has used Marked before
            repo = Repository(conn)
            repo.set_setting("onboarded", True)
            repo.set_collector_state("system", 1, utc_now(), "")
        hidden = start("--tray")
        hidden.ready()
        assert not hidden.windows(), hidden.windows()
        print("PASS a start at sign-in shows no window", flush=True)
        duplicate = start("--tray")
        assert duplicate.ended(20) and win32process.GetExitCodeProcess(duplicate.handle) == 0
        assert not hidden.ended() and not hidden.windows(), "A second sign-in start revealed the window"
        print("PASS a second tray start leaves the window hidden", flush=True)
        hidden.kill()  # what Task Manager does
        after = start()
        after.ready()
        assert own_records(data) == [own.OPENED, own.STOPPED, own.OPENED], own_records(data)
        print("Later starts: " + ", ".join(f"{c.seconds:.1f} s" for c in (hidden, after)), flush=True)
        after.end_session()
        assert after.ended(15) and own_records(data)[-1] == own.ENDED_BY_WINDOWS, own_records(data)
        clean(after.text())
        print("PASS being cut off and being closed by Windows are both written down", flush=True)
    finally:
        for copy in copies:
            copy.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("archive", type=Path)
    archive = parser.parse_args().archive.resolve()
    if sign_in_start._read(sign_in_start.RUN) is not None:
        raise SystemExit("Marked opens at sign-in for this account. The trial would change that entry, so it stops here.")
    with tempfile.TemporaryDirectory(prefix="marked-package-", ignore_cleanup_errors=True) as root:
        check(archive, Path(root))
