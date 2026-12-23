"""Load bundled fonts. Falls back to system fonts (Segoe UI / Cascadia Mono) if a file is missing."""

from __future__ import annotations

import ctypes
import logging
import os

from PySide6.QtGui import QFont, QFontDatabase, QFontMetricsF

from app.core.paths import resource_dir
from app.ui.theme import MONO, SANS

log = logging.getLogger(__name__)

_FIRST_USE = "?ascent@QFontMetricsF@@QEBANXZ"  # double QFontMetricsF::ascent() const, in Qt6Gui.dll

FONT_FILES = (
    "InstrumentSans-Regular.ttf",
    "InstrumentSans-Medium.ttf",
    "InstrumentSans-SemiBold.ttf",
    "IBMPlexMono-Regular.ttf",
    "IBMPlexMono-Medium.ttf",
)


def load_fonts() -> set[str]:
    families: set[str] = set()
    folder = resource_dir() / "fonts"
    for name in FONT_FILES:
        fid = QFontDatabase.addApplicationFont(str(folder / name))
        if fid < 0:
            log.warning("Could not load bundled font %s; using a system fallback", name)
            continue
        families.update(QFontDatabase.applicationFontFamilies(fid))
    return families


def ui_font(size: float = 10, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    f = QFont(SANS)
    f.setFamilies([SANS, "Segoe UI Variable Text", "Segoe UI"])
    f.setPointSizeF(size)
    f.setWeight(weight)
    f.setHintingPreference(QFont.HintingPreference.PreferVerticalHinting)
    return f


def warm_up() -> bool:
    """Measure text once. The first use of any font makes Qt read every installed font, which can
    take longer than building the main window. The launch does it on a background thread, and only once
    the opening canvas is up: the canvas shows no text, but creating it waits for the same lock.

    The binding holds the interpreter during the call, so the logo would stop in the middle of a stroke, for
    seconds on a busy computer. The same function called directly does not. False if this Qt has no such entry."""
    metrics = QFontMetricsF(ui_font())
    direct = False
    try:
        if os.name == "nt":
            from shiboken6 import getCppPointer

            find = ctypes.windll.kernel32.GetModuleHandleW
            find.restype, find.argtypes = ctypes.c_void_p, [ctypes.c_wchar_p]
            if handle := find("Qt6Gui.dll"):  # the one that is loaded, never a file found by name
                ascent = getattr(ctypes.CDLL("Qt6Gui.dll", handle=handle), _FIRST_USE)
                ascent.restype, ascent.argtypes = ctypes.c_double, [ctypes.c_void_p]
                direct = ascent(getCppPointer(metrics)[0]) > 0
    except (AttributeError, OSError):
        log.info("Reading the fonts the slower way")
    metrics.horizontalAdvance("Marked")
    return direct


def mono_font(size: float = 9) -> QFont:
    f = QFont(MONO)
    f.setFamilies([MONO, "Cascadia Mono", "Consolas"])
    f.setPointSizeF(size)
    f.setStyleHint(QFont.StyleHint.Monospace)
    return f


def wordmark_font(px: int = 24) -> QFont:
    """The marked wordmark: Instrument Sans Medium, slightly tightened as it grows."""
    f = QFont(SANS)
    f.setFamilies([SANS, "Segoe UI Variable Display", "Segoe UI"])
    f.setPixelSize(px)
    f.setWeight(QFont.Weight.Medium)
    f.setLetterSpacing(QFont.SpacingType.PercentageSpacing, 97.5)
    f.setKerning(True)
    return f
