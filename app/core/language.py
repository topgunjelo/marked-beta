"""Marked is written in English, so its dates and numbers are too, whatever language Windows uses.
Otherwise an Arabic or Persian Windows shows other digits in the date fields than in the lists."""

from __future__ import annotations

from PySide6.QtCore import QLocale


def use_english() -> None:
    QLocale.setDefault(QLocale(QLocale.Language.English, QLocale.Country.UnitedStates))
