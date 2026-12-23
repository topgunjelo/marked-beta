"""Text for the PDF: every character is printed, in a font that has it, or shown as its code.

The bundled fonts cover Latin text. Names in other scripts use the fonts that come with Windows, embedded
only when their licence flags allow it. Invisible and direction-changing characters are always spelled out:
a file called "invoice[U+202E]fdp.exe" must not be able to pass for "invoiceexe.pdf" on paper.
"""

from __future__ import annotations

import logging
import os
import re
import struct
import unicodedata
from functools import cache, lru_cache
from html import escape
from itertools import groupby
from pathlib import Path

from reportlab.pdfbase import pdfmetrics, ttfonts
from reportlab.pdfbase.ttfonts import TTFError, TTFont

from app.core.text import RTL as _RTL
from app.core.text import visible

log = logging.getLogger(__name__)

# In order of preference. Together they cover the scripts Windows itself can display.
WINDOWS_FONTS = ("segoeui.ttf", "YuGothR.ttc", "msyh.ttc", "malgun.ttf", "LeelawUI.ttf", "Nirmala.ttc", "Nirmala.ttf",
                 "seguisym.ttf", "seguiemj.ttf", "msjh.ttc", "simsun.ttc", "ebrima.ttf", "gadugi.ttf")
_RESTRICTED, _NO_SUBSET = 0x0002, 0x0100  # OS/2 fsType
_RTL_CHUNK = 44  # characters per printed line of right-to-left text


@cache
def _windows_font(name: str) -> TTFont | None:
    path = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts" / name
    if not path.is_file():
        return None
    try:
        font = TTFont("Win-" + path.stem, str(path))
        licence = struct.unpack(">H", font.face.get_table("OS/2")[8:10])[0]
        if licence & (_RESTRICTED | _NO_SUBSET):
            return None
        pdfmetrics.registerFont(font)
        return font
    except (TTFError, OSError, KeyError, struct.error, IndexError):
        log.warning("The Windows font %s cannot be used in a PDF", name)
        return None


def _has(font_name: str, char: str) -> bool:
    try:
        glyphs = getattr(pdfmetrics.getFont(font_name).face, "charToGlyph", None)
    except KeyError:
        return False
    return ord(char) in glyphs if glyphs is not None else ord(char) < 127  # a built-in PDF font


@lru_cache(maxsize=20_000)
def _font_for(char: str, preferred: str, hint: str) -> str | None:
    if _has(preferred, char):
        return preferred
    order = sorted(WINDOWS_FONTS, key=lambda n: n != hint)
    return next((f.fontName for n in order if (f := _windows_font(n)) and ord(char) in f.face.charToGlyph), None)


def _hint(text: str) -> str:
    """Chinese, Japanese and Korean share characters. Letters used by only one of them choose the font."""
    if any("\u3040" <= c <= "\u30ff" for c in text):
        return "YuGothR.ttc"
    if any("\uac00" <= c <= "\ud7af" for c in text):
        return "malgun.ttf"
    return "msyh.ttc" if any("\u4e00" <= c <= "\u9fff" for c in text) else ""


_library_map = ttfonts.makeToUnicodeCMap


def _to_unicode(font_name: str, subset: list[int]) -> str:
    """What a reader copies or searches for. ReportLab writes emoji and rare characters as invalid codes,
    and a joined Arabic shape should be found by its ordinary letter."""
    text = _library_map(font_name, subset)
    for i, code in enumerate(subset):
        plain = unicodedata.normalize("NFKC", chr(code)) if 0xFB50 <= code <= 0xFEFC else chr(code)
        if code > 0xFFFF or plain != chr(code):
            text = text.replace(f"<{i:02X}> <{code:04X}>", f"<{i:02X}> <{plain.encode('utf-16-be').hex().upper()}>")
    return text


ttfonts.makeToUnicodeCMap = _to_unicode


# --- right-to-left text ----------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _arabic_forms() -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    """The joined shapes of each letter, read from Unicode's own compatibility data."""
    forms, ligatures = {}, {}
    for code in (*range(0xFB50, 0xFC00), *range(0xFE70, 0xFEFD)):
        parts = unicodedata.decomposition(chr(code)).split()
        if len(parts) == 2:
            forms.setdefault((chr(int(parts[1], 16)), parts[0].strip("<>")), chr(code))
        elif len(parts) == 3 and parts[1] == "0644":  # lam and alef are always written as one shape
            ligatures[parts[0].strip("<>") + chr(int(parts[2], 16))] = chr(code)
    return forms, ligatures


def _shape(text: str) -> str:
    forms, ligatures = _arabic_forms()
    letters = [c for c in text if not unicodedata.combining(c)]

    def joins_on(c: str) -> bool:
        return (c, "initial") in forms or c == "\u0640"

    def joins_back(c: str) -> bool:
        return (c, "final") in forms or c == "\u0640"

    out, i, at = [], 0, -1
    while i < len(text):
        c = text[i]
        if unicodedata.combining(c):
            out.append(c)
            i += 1
            continue
        at += 1
        before = at > 0 and joins_on(letters[at - 1]) and joins_back(c)
        following = letters[at + 1] if at + 1 < len(letters) else ""
        if c == "\u0644" and i + 1 < len(text) and "isolated" + text[i + 1] in ligatures:
            out.append(ligatures[("final" if before else "isolated") + text[i + 1]])
            i += 2
            at += 1
            continue
        after = bool(following) and joins_on(c) and joins_back(following)
        name = {(0, 0): "isolated", (0, 1): "initial", (1, 0): "final", (1, 1): "medial"}[before, after]
        out.append(forms.get((c, name), c))
        i += 1
    return "".join(out)


_RTL_RUN = re.compile(f"{_RTL}(?:[^A-Za-z\\[]*{_RTL})?")
_MIRROR = str.maketrans("()[]{}<>«»", ")(][}{><»«")


def _visual(match: re.Match) -> str:
    """Letters of a right-to-left run in the order they appear on paper. Numbers keep their own direction."""
    shaped = _shape(match.group(0)).replace("\u200c", "")
    units = re.findall(r"\d+(?:[.,:/-]\d+)*|.[\u0300-\u036f\u0591-\u05c7\u064b-\u065f\u0670]*", shaped, re.S)
    return "".join(u if u[0].isdigit() else u.translate(_MIRROR) for u in reversed(units))


def _lines(line: str) -> list[str]:
    if not re.search(_RTL, line):
        return [line]
    out, current = [], ""
    for word in line.split(" "):  # break before reordering, or the first words would land on the last line
        if current and len(current) + len(word) >= _RTL_CHUNK:
            out.append(current)
            current = word
        else:
            current = f"{current} {word}" if current else word
    return [_RTL_RUN.sub(_visual, part) for part in (*out, current)]


# --- markup ----------------------------------------------------------------------------------------

def markup(text: str, font: str) -> str:
    """ReportLab paragraph markup for any text, in `font` where possible."""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    if text.isascii() and text.replace("\n", " ").isprintable():
        return escape(text).replace("  ", "&nbsp; ").replace("\n", "<br/>")
    hint = _hint(text)
    lines = []
    for raw in text.split("\n"):
        for line in _lines(visible(raw, keep="")):
            out = []
            for name, group in groupby(line, key=lambda c: _font_for(c, font, hint) if c != " " else font):
                run = "".join(group)
                if name is None:
                    out.append(escape("".join(f"[U+{ord(c):04X}]" for c in run)))
                    continue
                run = escape(run).replace("  ", "&nbsp; ")
                out.append(run if name == font else f'<font name="{name}">{run}</font>')
            lines.append("".join(out))
    return "<br/>".join(lines)
