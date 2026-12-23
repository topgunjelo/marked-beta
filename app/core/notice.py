"""One plain Windows message, for the moments when Marked has no window of its own yet."""

from __future__ import annotations

import ctypes
import os
import sys


def tell(title: str, text: str) -> None:
    if os.name == "nt":
        ctypes.windll.user32.MessageBoxW(None, text, title, 0x40 | 0x10000)  # information, in front
    elif sys.stderr is not None:
        print(f"{title}\n{text}", file=sys.stderr)
