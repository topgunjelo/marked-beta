"""Load bundled fonts. Falls back to system fonts (Segoe UI / Cascadia Mono) if a file is missing."""

from __future__ import annotations

import logging

from PySide6.QtGui import QFont, QFontDatabase

from app.core.paths import resource_dir
from app.ui.theme import MONO, SANS

log = logging.getLogger(__name__)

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
