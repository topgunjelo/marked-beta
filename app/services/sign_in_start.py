"""Open Marked, out of sight, when its owner signs in to Windows. Off until the owner turns it on."""

from __future__ import annotations

import os
import sys

RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"  # Windows' own switch for it
NAME = "Marked"


def available() -> bool:
    return os.name == "nt" and bool(getattr(sys, "frozen", False))


def command() -> str:
    return f'"{sys.executable}" --tray'


def _read(key: str):
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
            return winreg.QueryValueEx(handle, NAME)[0]
    except OSError:
        return None


def enabled() -> bool:
    return available() and _read(RUN) == command()


def other_copy() -> bool:
    """Opening a second installation must never redirect the owner's startup choice."""
    return available() and _read(RUN) not in (None, command())


def blocked() -> bool:
    """The owner turned it off in Windows Settings or Task Manager. Marked says so and leaves that alone."""
    state = _read(APPROVED) if enabled() else None
    return isinstance(state, bytes) and bool(state[:1]) and bool(state[0] & 1)


def set_enabled(on: bool) -> None:
    import winreg

    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as handle:
        if on:
            winreg.SetValueEx(handle, NAME, 0, winreg.REG_SZ, command())
            return
        if not enabled():
            return
        try:
            winreg.DeleteValue(handle, NAME)
        except FileNotFoundError:
            pass
