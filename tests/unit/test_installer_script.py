"""The installer removes parts of earlier versions, and nothing else. History goes only after a yes."""

import re
from pathlib import Path

from app import __version__

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = (ROOT / "packaging" / "marked.iss").read_text(encoding="utf-8")


def section(name: str) -> list[str]:
    body = re.search(rf"^\[{name}\]\n(.*?)(?=^\[|\Z)", SCRIPT, re.M | re.S)
    return [line for line in body[1].splitlines() if line.strip() and not line.startswith(";")] if body else []


def test_update_retires_only_known_files_after_success():
    assert not section("InstallDelete")
    code = "\n".join(section("Code"))
    assert "function PrepareToInstall" in code and "fmShareExclusive" in code
    gate = code.index("if CurStep <> ssPostInstall then Exit")
    cleanup = code[gate:code.index("procedure DeleteHistory")]
    assert "DelTree(" not in cleanup and "*" not in cleanup
    assert "direct_url.json" in code
    for version in ("0.1.6", "0.2.0"):
        assert f"marked-{version}.dist-info" in cleanup


def test_the_installer_never_removes_saved_history():
    assert not section("UninstallDelete")
    assert not [line for line in section("InstallDelete") if "localappdata" in line.lower() or "*" in line]


def test_the_uninstaller_deletes_history_only_after_a_yes():
    code = "\n".join(section("Code"))
    assert code.count("DeleteHistory(Folder);") == 1
    assert re.search(r"MB_YESNO or MB_DEFBUTTON2, \{#SilentAnswer\}\) = IDYES then\s+DeleteHistory\(Folder\);", code)
    assert '#define SilentAnswer "IDNO"' in SCRIPT  # nobody is asked during a silent removal, so nothing is deleted
    assert "DelTree(Folder, " not in code and "DelTree(Folder + '\\*" not in code


def test_every_file_marked_keeps_is_known_to_the_uninstaller():
    code = "\n".join(section("Code"))
    for name in ("marked.db", "marked.db-wal", "marked.db-shm", "marked.db.identity", "marked.before-update.*", "marked.damaged-*", "security-copy-*", "ui-cache",
                 "marked.log*", "crash.log"):
        assert f"\\{name}'" in code


def test_the_uninstaller_waits_for_an_open_marked():
    assert '#define OpenMark "Marked-is-open"' in SCRIPT and "CheckForMutexes('{#OpenMark}')" in SCRIPT
    assert '"Marked-is-open"' in (ROOT / "app" / "ui" / "single.py").read_text(encoding="utf-8")


def test_the_version_is_the_same_everywhere():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in project
    assert f"## {__version__}" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"marked-{__version__}-setup.exe" in readme
