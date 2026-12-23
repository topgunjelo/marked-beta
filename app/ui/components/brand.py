"""Approved wordmark and standalone monogram artwork shared by the desktop surfaces."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QPoint, QRectF, QSize, QSizeF, Qt
from PySide6.QtGui import QColor, QImage, QPainter, QPen, qRgba
from PySide6.QtWidgets import QAbstractButton, QApplication, QWidget

from app.ui.theme import current

_ART = Path(__file__).resolve().parents[1] / "assets" / "branding"
MONOGRAM_IN_WORDMARK = QRectF(0, 142, 551, 356)  # the monogram is the m of the 2208 x 498 wordmark
PEN_EDGE = 10  # ink map steps over which the wet edge of the stroke turns solid


@lru_cache(maxsize=4)
def _artwork(name: str, dark: bool) -> QImage:
    filename = "monogram.png"
    if name == "wordmark":
        filename = "wordmark-white.png" if dark else "wordmark-black.png"
    image = QImage(str(_ART / filename))
    if image.isNull():
        raise RuntimeError(f"Could not load Marked artwork: {filename}")
    if name == "monogram" and dark:
        image.invertPixels(QImage.InvertMode.InvertRgb)
    return image


@lru_cache(maxsize=48)
def _scaled(name: str, dark: bool, width: int) -> QImage:
    return _artwork(name, dark).scaledToWidth(width, Qt.TransformationMode.SmoothTransformation)


def fitted(box: QRectF, name: str = "wordmark") -> QRectF:
    """The rectangle the artwork really covers when it is painted into box."""
    size = QSizeF(_artwork(name, False).size()).scaled(box.size(), Qt.AspectRatioMode.KeepAspectRatio)
    target = QRectF(0, 0, size.width(), size.height())
    target.moveCenter(box.center())
    return target


@lru_cache(maxsize=8)
def _ink_map(width: int, height: int) -> QImage:
    """When the pen reaches each pixel, 0 to 255 (see scripts/make_ink_map.py)."""
    path = _ART / "wordmark-ink.png"
    ink = QImage(str(path))
    if ink.isNull():
        raise RuntimeError(f"Could not load Marked artwork: {path.name}")
    ink = ink.convertToFormat(QImage.Format.Format_Grayscale8).scaled(
        width, height, Qt.AspectRatioMode.IgnoreAspectRatio, Qt.TransformationMode.SmoothTransformation)
    ink = ink.convertToFormat(QImage.Format.Format_Grayscale8)
    ink.reinterpretAsFormat(QImage.Format.Format_Indexed8)
    return ink


def written_wordmark(dark: bool, width: int, progress: float) -> QImage:
    """The wordmark as far as the pen has come. At 1.0 it is the approved artwork, untouched."""
    art = _scaled("wordmark", dark, width)
    if progress >= 1:
        return art
    reach = max(0.0, progress) * (255 + PEN_EDGE)
    mask = QImage(_ink_map(art.width(), art.height()))
    mask.setColorTable([qRgba(0, 0, 0, round(255 * min(1.0, max(0.0, (reach - at) / PEN_EDGE)))) for at in range(256)])
    frame = art.convertToFormat(QImage.Format.Format_ARGB32_Premultiplied)
    with QPainter(frame) as painter:
        painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_DestinationIn)
        painter.drawImage(0, 0, mask)
    return frame


def _paint_artwork(painter: QPainter, box: QRectF, name: str, dark: bool) -> None:
    target = fitted(box, name)
    physical_width = max(1, round(target.width() * painter.deviceTransform().m11()))
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    painter.drawImage(target, _scaled(name, dark, physical_width))


def paint_monogram(painter: QPainter, box: QRectF, dark: bool) -> None:
    _paint_artwork(painter, box, "monogram", dark)


def paint_icon_monogram(painter: QPainter, box: QRectF) -> None:
    paint_monogram(painter, box, True)


def _protect(widget: QWidget) -> None:
    widget.setContextMenuPolicy(Qt.ContextMenuPolicy.PreventContextMenu)
    widget.setAcceptDrops(False)
    widget.setAttribute(Qt.WidgetAttribute.WA_InputMethodEnabled, False)


class Wordmark(QWidget):
    """The full approved wordmark at the given ink height in logical pixels."""

    def __init__(self, px: int = 24, parent: QWidget | None = None):
        super().__init__(parent)
        size = _artwork("wordmark", False).size()
        self.setFixedSize(round(px * size.width() / size.height()), px)
        self.setAccessibleName("Marked")
        _protect(self)

    def sizeHint(self) -> QSize:  # noqa: N802
        return self.size()

    def paintEvent(self, _):  # noqa: N802
        with QPainter(self) as painter:
            _paint_artwork(painter, QRectF(self.rect()), "wordmark", current().name == "dark")


class MonogramButton(QAbstractButton):
    """Click or press Space/Enter to reopen the sidebar."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(42, 42)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName("Expand sidebar")
        self.setToolTip("Expand sidebar (Ctrl+\\)")
        self._keyboard_focus = False
        self._press_pos: QPoint | None = None
        self._dragged = False
        _protect(self)

    @property
    def focus_ring_visible(self) -> bool:
        return self.hasFocus() and self._keyboard_focus

    def focusInEvent(self, e):  # noqa: N802
        self._keyboard_focus = e.reason() in (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason,
                                              Qt.FocusReason.ShortcutFocusReason)
        super().focusInEvent(e)

    def mousePressEvent(self, e):  # noqa: N802
        self._keyboard_focus = False
        if e.button() == Qt.MouseButton.LeftButton:
            self._press_pos = e.position().toPoint()
            self._dragged = False
        super().mousePressEvent(e)

    def _past_drag_threshold(self, event) -> bool:
        return (self._press_pos is not None
                and (event.position().toPoint() - self._press_pos).manhattanLength() >= QApplication.startDragDistance())

    def mouseMoveEvent(self, e):  # noqa: N802
        self._dragged |= self._past_drag_threshold(e)
        super().mouseMoveEvent(e)

    def mouseReleaseEvent(self, e):  # noqa: N802
        if e.button() == Qt.MouseButton.LeftButton:
            if self._dragged or self._past_drag_threshold(e):
                self.setDown(False)
            self._press_pos = None
        super().mouseReleaseEvent(e)

    def keyPressEvent(self, e):  # noqa: N802
        if e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.click()
            return
        super().keyPressEvent(e)

    def paintEvent(self, _):  # noqa: N802
        with QPainter(self) as painter:
            rect = QRectF(self.rect())
            _paint_artwork(painter, rect.adjusted(4, 4, -4, -4), "monogram", current().name == "dark")
            if self.focus_ring_visible:
                painter.setRenderHint(QPainter.RenderHint.Antialiasing)
                painter.setPen(QPen(QColor(current().focus), 2))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawRoundedRect(rect.adjusted(1, 1, -1, -1), 8, 8)
