"""Text from evidence can hold characters nobody can see. They are shown as codes and never dropped.

A file called "invoice[U+202E]fdp.exe" is drawn as "invoiceexe.pdf" by anything that obeys the hidden mark.
"""

from __future__ import annotations

import re
import unicodedata

RTL = "[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]"
_HIDDEN = ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")


_HALF = re.compile("[\ud800-\udfff]")


def storable(text: str) -> str:
    """Windows file names may hold half a character. No file, database or checksum can, so it is spelled out."""
    return _HALF.sub(lambda m: f"[U+{ord(m[0]):04X}]", text)


def _spelled(char: str, keep: str) -> str:
    return f"[U+{ord(char):04X}]" if char not in keep and unicodedata.category(char) in _HIDDEN else char


def visible(text: str, keep: str = "\n\r\t") -> str:
    """Spell out what a reader could not see. A joiner between Arabic letters only affects their shape."""
    if text.isprintable():
        return text
    parts = re.split(f"(?<={RTL})\u200c(?={RTL})", text)
    return "\u200c".join("".join(_spelled(c, keep) for c in part) for part in parts)
