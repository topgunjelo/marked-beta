"""marked's outline icon set: 16-unit grid, 1.4 stroke, round caps and joins, coloured from theme tokens.

Drawn for this app (no third-party icon font). Every icon uses the same stroke so the set reads as one.
"""

from __future__ import annotations

from PySide6.QtCore import QByteArray, QRectF, QSize, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from app.ui.theme import Tokens

STROKE = 1.4
_ATTRS = 'fill="none" stroke="{c}" stroke-width="{w}" stroke-linecap="round" stroke-linejoin="round"'

_PATHS: dict[str, str] = {
    "overview": '<rect x="2.2" y="2.2" width="4.8" height="4.8" rx="1.1"/><rect x="9" y="2.2" width="4.8" height="4.8" rx="1.1"/>'
                '<rect x="2.2" y="9" width="4.8" height="4.8" rx="1.1"/><rect x="9" y="9" width="4.8" height="4.8" rx="1.1"/>',
    "timeline": '<path d="M4 2.5v11"/><circle cx="4" cy="4.5" r="1.3" fill="{bg}"/><circle cx="4" cy="11.5" r="1.3" fill="{bg}"/>'
                '<path d="M7.5 4.5h6M7.5 8h4M7.5 11.5h5.5"/>',
    "investigate": '<circle cx="7" cy="7" r="4.4"/><path d="M10.3 10.3l3.4 3.4"/>',
    "cases": '<path d="M2.2 4.6a1.2 1.2 0 0 1 1.2-1.2h2.8l1.4 1.5h4.9a1.2 1.2 0 0 1 1.2 1.2v6.1a1.2 1.2 0 0 1-1.2 1.2H3.4'
             'a1.2 1.2 0 0 1-1.2-1.2z"/>',
    "reports": '<path d="M4 2.2h5l3 3v8.6H4z"/><path d="M9 2.2v3h3"/><path d="M6.2 8.6h3.6M6.2 11h3.6"/>',
    "settings": '<path d="M2.2 5h11.6M2.2 11h11.6"/><circle cx="5.8" cy="5" r="1.6" fill="{bg}"/>'
                '<circle cx="10.2" cy="11" r="1.6" fill="{bg}"/>',
    "help": '<circle cx="8" cy="8" r="5.8"/><path d="M6.3 6.4a1.75 1.75 0 1 1 2.6 1.55c-.6.33-.9.7-.9 1.35"/>'
            '<path d="M8 11.3v.05"/>',
    "collapse": '<rect x="2.2" y="2.8" width="11.6" height="10.4" rx="1.6"/><path d="M6 2.8v10.4"/>'
                '<path d="M11 6.4 9.4 8l1.6 1.6"/>',
}


def svg(name: str, color: str, background: str) -> str:
    body = _PATHS[name].format(bg=background)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16">'
            f'<g {_ATTRS.format(c=color, w=STROKE)}>{body}</g></svg>')


def pixmap(name: str, color: str, background: str, size: int = 16, dpr: float = 2.0) -> QPixmap:
    renderer = QSvgRenderer(QByteArray(svg(name, color, background).encode()))
    pm = QPixmap(QSize(round(size * dpr), round(size * dpr)))
    pm.setDevicePixelRatio(dpr)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(p, QRectF(0, 0, size, size))
    p.end()
    return pm


def icon(name: str, t: Tokens, size: int = 16) -> QIcon:
    """Secondary colour normally; primary colour when checked (the active page)."""
    ic = QIcon()
    ic.addPixmap(pixmap(name, t.text2, t.bg, size), QIcon.Mode.Normal, QIcon.State.Off)
    ic.addPixmap(pixmap(name, t.text, t.selected, size), QIcon.Mode.Normal, QIcon.State.On)
    ic.addPixmap(pixmap(name, t.text, t.hover, size), QIcon.Mode.Active, QIcon.State.Off)
    ic.addPixmap(pixmap(name, t.text3, t.bg, size), QIcon.Mode.Disabled, QIcon.State.Off)
    return ic
