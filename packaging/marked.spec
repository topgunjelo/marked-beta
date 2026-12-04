# PyInstaller spec for marked (one-folder build).
#   pyinstaller packaging/marked.spec --noconfirm
# Output: dist/marked/marked.exe

from importlib.metadata import version
from pathlib import Path

from PyInstaller.utils.hooks import copy_metadata
from PyInstaller.utils.win32 import versioninfo as vi

ROOT = Path(SPECPATH).parent  # noqa: F821 - provided by PyInstaller
import tomllib
release = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
if release != version("marked"):
    raise ValueError("Install the current project in the selected build environment first.")
parts = (*map(int, release.split(".")), 0)
fields = {"ProductName": "Marked", "FileDescription": "Marked", "OriginalFilename": "marked.exe",
          "ProductVersion": release, "FileVersion": release}
resource = vi.VSVersionInfo(
    vi.FixedFileInfo(filevers=parts, prodvers=parts),
    [vi.StringFileInfo([vi.StringTable("040904B0", [vi.StringStruct(k, v) for k, v in fields.items()])]),
     vi.VarFileInfo([vi.VarStruct("Translation", [1033, 1200])])],
)

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "launcher.py")],
    pathex=[str(ROOT)],
    datas=[(str(ROOT / "app" / "ui" / "assets"), "app/ui/assets"), *copy_metadata("marked")],
    hiddenimports=["win32timezone", "win32com.shell.shell", "win32com.shell.shellcon"],
    excludes=["tkinter", "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQml",
              "PySide6.QtQuick", "PySide6.Qt3DCore", "PySide6.QtMultimedia", "PySide6.QtPdf"],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="marked",
    icon=str(ROOT / "packaging" / "marked.ico"),
    console=False,
    upx=False,
    version=resource,
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="marked")  # noqa: F821
