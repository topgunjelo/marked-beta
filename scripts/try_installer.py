"""Install, update and remove a trial copy of the installer, without touching Windows or an installed Marked.

    python -B -m scripts.try_installer <folder of the built program>

The trial is compiled from the same script and the same files. It has another identity, no shortcuts and no entry
in Windows' list of apps, and it works only in a temporary folder with made-up history.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

import win32con
import win32file

ROOT = Path(__file__).resolve().parents[1]
QUIET = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]


def compiler() -> Path:
    for base in (os.environ["LOCALAPPDATA"] + r"\Programs", os.environ["ProgramFiles(x86)"], os.environ["ProgramFiles"]):
        if (path := Path(base, "Inno Setup 6", "ISCC.exe")).exists():
            return path
    raise SystemExit("Inno Setup 6 was not found.")


def tree(folder: Path) -> dict[str, str]:
    return {p.relative_to(folder).as_posix(): hashlib.file_digest(p.open("rb"), "sha256").hexdigest()
            for p in folder.rglob("*") if p.is_file() and not p.name.startswith("unins")}


def run(*command) -> None:
    subprocess.run([str(c) for c in command], check=True, timeout=240, creationflags=0x08000000)


def made_up_history(data: Path) -> None:
    for name in ("marked.db", "marked.db-wal", "marked.db.identity", "marked.before-update.db",
                 "marked.damaged-2026-01-01-000000.db", "logs/marked.log", "logs/marked.log.1", "logs/crash.log",
                 "ui-cache/check-dark.svg", "security-copy-x/security.evtx", "my own notes.txt"):
        (data / name).parent.mkdir(parents=True, exist_ok=True)
        (data / name).write_text("FIXTURE")


def trial(program: Path, answer: str, root: Path) -> None:
    app, data = root / "Zoë 李 apps" / "marked", root / "Zoë 李 history"
    run(compiler(), "/Q", "/DTrial", f"/DSilentAnswer={answer}", "/DAppVersion=9.9.9", f"/DDistDir={program}",
        f"/DOutDir={root}", f"/DDataDir={data}", ROOT / "packaging" / "marked.iss")
    made_up_history(data)
    before = tree(data)
    setup = root / "marked-9.9.9-setup.exe"
    run(setup, *QUIET, f"/DIR={app}")
    wanted = tree(program)
    assert tree(app) == wanted, "The installed files differ from the built ones"
    parts = app / "_internal"
    old = parts / "PySide6" / "Qt6Pdf.dll"
    assert not old.exists(), "Refresh the retired file list for this Qt version"
    old.write_text("old")
    for version in ("0.1.6", "0.2.0"):
        legacy = parts / f"marked-{version}.dist-info"
        legacy.mkdir()
        (legacy / "direct_url.json").write_text("fixture")
    unrelated = parts / "my file.txt"
    unrelated.write_text("keep")
    original = tree(app)
    handle = win32file.CreateFile(str(app / "marked.exe"), win32con.GENERIC_READ, win32con.FILE_SHARE_READ,
                                    None, win32con.OPEN_EXISTING, 0, None)
    try:
        blocked = subprocess.run([str(setup), *QUIET, f"/DIR={app}"], timeout=240, creationflags=0x08000000)
        assert blocked.returncode != 0, "An update replaced an open program"
        assert tree(app) == original and tree(data) == before, "A blocked update changed files"
    finally:
        handle.Close()
    run(setup, *QUIET, f"/DIR={app}")
    assert unrelated.read_text() == "keep"
    unrelated.unlink()
    assert tree(app) == wanted, "An update left something behind"
    assert tree(data) == before, "Installing changed the history"
    kernel = ctypes.windll.kernel32
    still_open = kernel.CreateMutexW(None, False, "Marked-trial-is-open")
    subprocess.run([str(app / "unins000.exe"), *QUIET], timeout=240, creationflags=0x08000000)
    assert tree(app) == wanted, "A program that is still open was removed"
    kernel.CloseHandle(ctypes.c_void_p(still_open))
    run(app / "unins000.exe", *QUIET)
    for _ in range(100):  # the uninstaller finishes from a copy of itself
        if not (app / "marked.exe").exists() and not (answer == "IDYES" and (data / "marked.db").exists()):
            break
        subprocess.run(["ping", "-n", "2", "127.0.0.1"], capture_output=True, creationflags=0x08000000)
    assert not app.exists() or not tree(app), "Removing left program files"
    assert set(tree(data)) == ({"my own notes.txt"} if answer == "IDYES" else set(before)), f"{answer}: {sorted(tree(data))}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", type=Path)
    parser.add_argument("--answer", choices=("no", "yes"), help="only this answer to the question about history")
    args = parser.parse_args()
    program = args.program.resolve()
    for answer in (f"ID{args.answer.upper()}",) if args.answer else ("IDNO", "IDYES"):
        with tempfile.TemporaryDirectory(prefix="marked-trial-") as folder:
            trial(program, answer, Path(folder))
            print(f"PASS install, update and removal, answer {answer[2:]}", flush=True)
