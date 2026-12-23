"""Shared by every screen test."""

from __future__ import annotations

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QWidget


def hold(modifier: Qt.KeyboardModifier) -> None:
    """Leave a key held down, or let go of all of them with NoModifier. Qt remembers it until the next key event."""
    keys = QWidget()
    QTest.keyClick(keys, Qt.Key.Key_F24, modifier)
    assert QGuiApplication.keyboardModifiers() == modifier


@pytest.fixture(autouse=True)
def let_go_of_the_keys():
    """A shortcut pressed in one test must not still be held in the next one."""
    yield
    if QGuiApplication.instance() and QGuiApplication.keyboardModifiers() != Qt.KeyboardModifier.NoModifier:
        hold(Qt.KeyboardModifier.NoModifier)
