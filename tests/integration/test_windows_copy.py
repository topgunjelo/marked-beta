"""Sign-in records for an ordinary home computer: Windows' own tool copies them once, after its permission window."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from app.forensics.collectors import eventlog
from app.models.source import SourceState
from app.services import elevation
from tests.fixtures import failed

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows only")


@pytest.fixture
def denied(monkeypatch, tmp_path):
    monkeypatch.setenv("MARKED_DATA_DIR", str(tmp_path / "Zoë 李 data"))

    def no_reader():
        raise FileNotFoundError

    def current(_days):
        raise eventlog.EventLogUnavailable(SourceState.ACCESS_DENIED, "denied", 5)

    monkeypatch.setattr(elevation, "_trusted_reader", no_reader)
    monkeypatch.setattr(elevation, "_read_current", current)
    monkeypatch.setattr(eventlog, "probe_channel", lambda _c: (SourceState.ACCESS_DENIED, "denied", None))
    return tmp_path


@pytest.fixture
def asked(monkeypatch):
    """Stand in for the permission window. What would have run is kept, and the records are a fixture."""
    from win32com.shell import shell

    calls = []

    def run(**kwargs):
        calls.append(kwargs)
        return {"hProcess": None}

    monkeypatch.setattr(shell, "ShellExecuteEx", run)
    return calls


def leftovers() -> list[Path]:
    from app.core.paths import data_dir

    return list(data_dir().glob("security-copy-*"))


def test_without_the_extra_reader_windows_itself_is_asked(repo, denied):
    assert elevation.check_import_access(repo) == ("windows", "")


def test_nothing_of_marked_gets_more_rights(repo, denied, asked, monkeypatch):
    monkeypatch.setattr(elevation, "_wait", lambda _p, _s: 0)
    monkeypatch.setattr(eventlog, "read_entries", lambda *a, **k: iter([failed(1).raw_event]))
    ok, message = elevation.run_elevated_collection(repo, way="windows")
    assert ok, message
    call = asked[0]
    system = Path(os.environ["SystemRoot"], "System32")
    assert call["lpVerb"] == "runas" and Path(call["lpFile"]) == system / "wevtutil.exe"
    words = call["lpParameters"]
    assert words.startswith("epl Security ") and "4625" in words and "marked.exe" not in words and "python" not in words
    assert repo.get_setting("last_admin_import")["new_signins"] == 1
    assert leftovers() == []


def test_nothing_is_asked_without_a_yes(repo, denied, asked):
    ok, _ = elevation.run_elevated_collection(repo)
    assert not ok and not asked


@pytest.mark.parametrize("code", [1223, 5])
def test_saying_no_changes_nothing(repo, denied, monkeypatch, code):
    import pywintypes
    from win32com.shell import shell

    def refuse(**_k):
        raise pywintypes.error(code, "ShellExecuteEx", "refused")

    monkeypatch.setattr(shell, "ShellExecuteEx", refuse)
    ok, message = elevation.run_elevated_collection(repo, way="windows")
    assert not ok and "permission" in message.lower() and leftovers() == []


def test_a_failed_copy_is_not_called_an_empty_one(repo, denied, asked, monkeypatch):
    monkeypatch.setattr(elevation, "_wait", lambda _p, _s: 87)
    ok, message = elevation.run_elevated_collection(repo, way="windows")
    assert not ok and "87" in message and leftovers() == []
    assert repo.get_setting("last_admin_import")["partial"]


def test_a_full_copy_says_which_part_was_kept(repo, denied, asked, monkeypatch):
    monkeypatch.setattr(elevation, "_wait", lambda _p, _s: 0)
    monkeypatch.setattr(elevation, "MAX_COPIED", 2)
    monkeypatch.setattr(eventlog, "read_entries", lambda *a, **k: iter([failed(n).raw_event for n in range(3)]))
    ok, message = elevation.run_elevated_collection(repo, way="windows")
    assert not ok and "newest 2" in message
    assert repo.get_setting("last_admin_import")["new_signins"] == 2


def test_a_copy_left_by_a_crash_is_removed_and_nothing_else(denied):
    from app.core.paths import data_dir

    old = data_dir() / "security-copy-abc"
    old.mkdir()
    (old / "security.evtx").write_bytes(b"old")
    mine = data_dir() / "security-copy-notes"
    mine.mkdir()
    (mine / "mine.txt").write_text("not Marked's")
    elevation.remove_copies()
    assert not old.exists() and (mine / "mine.txt").exists()


@pytest.mark.windows
def test_windows_accepts_the_question_and_gives_back_the_same_records(tmp_path):
    """The same steps against the System log, which needs no permission. Compared in memory only."""
    target = tmp_path / "Zoë 李.evtx"
    tool = elevation._windows_tool()
    done = subprocess.run([str(tool), "epl", "System", str(target), f"/q:{elevation._wanted(3)}"], creationflags=0x08000000)
    assert done.returncode == 0  # the wanted IDs are Security ones, so this proves the wording of the question
    target.unlink()
    query = "*[System[(EventID=12 or EventID=13 or EventID=7001)]]"
    assert subprocess.run([str(tool), "epl", "System", str(target), f"/q:{query}"], creationflags=0x08000000).returncode == 0
    live = list(eventlog.read_entries("System", query, 200, True))
    copied = list(eventlog.read_entries(str(target), "*", 200, True, file=True))
    assert live and live == copied
