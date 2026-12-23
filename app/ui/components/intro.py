"""The launch intro: a pen writes the wordmark, then the wordmark takes its place in the workspace.

`WrittenWordmark` is the logo on the opening canvas. `Reveal` lies over the finished main window,
starts as an exact copy of that canvas, and moves the logo into the sidebar while the page appears.
It works on one picture of the window, so no page is laid out or repainted while it moves. Every
frame is a function of the time that passed: a slow computer drops frames, it never plays longer.
"""

from __future__ import annotations

from PySide6.QtCore import (
    QEasingCurve,
    QEvent,
    QPoint,
    QPointF,
    QRect,
    QRectF,
    Qt,
    QTimer,
    QVariantAnimation,
    Signal,
)
from PySide6.QtGui import QColor, QPainter, QPixmap
from PySide6.QtWidgets import QWidget

from app.ui.components.brand import MONOGRAM_IN_WORDMARK, Wordmark, fitted, paint_monogram, written_wordmark
from app.ui.theme import current

WRITE_MS = 720
REVEAL_MS = 520
# The reveal, in (start, duration) milliseconds. The page waits until the logo has left its area.
TRAVEL = (0, 420)
CLIMB = (0, 330)  # the logo gains height first, so its path curves over the page titles and menu, not across them
SIDEBAR = (190, 250)
PAGE = (260, 260)
ALONE = (80, 260)  # the lock screen, which the logo does not travel into
DEPART = (0, 160)  # what does not travel fades out
SETTLE = (420, 80)  # in the collapsed rail the joined m becomes the standalone monogram
LAYOUT_TURNS = 8  # event loop turns a freshly filled page needs to show, measure and wrap its rows
PAGE_RISE = 10  # logical pixels the page settles upwards while it fades in
M_ONLY = 0.54  # writing progress at which the cursive m stands alone
INPUT = (QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress, QEvent.Type.Wheel, QEvent.Type.TouchBegin)


def bezier(x1: float, y1: float, x2: float, y2: float) -> QEasingCurve:
    curve = QEasingCurve(QEasingCurve.Type.BezierSpline)
    curve.addCubicBezierSegment(QPointF(x1, y1), QPointF(x2, y2), QPointF(1.0, 1.0))
    return curve


EASE_OUT = bezier(0.23, 1, 0.32, 1)  # things that appear
EASE_IN_OUT = bezier(0.77, 0, 0.175, 1)  # things that travel
PEN = bezier(0.37, 0, 0.63, 1)  # a hand setting off and coming to rest


def eased(ms: float, span: tuple[float, float], curve: QEasingCurve) -> float:
    start, duration = span
    return curve.valueForProgress(min(1.0, max(0.0, (ms - start) / duration)))


class WrittenWordmark(Wordmark):
    """The approved wordmark, shown as far as the pen has come."""

    def __init__(self, px: int, parent: QWidget | None = None):
        super().__init__(px, parent)
        self.progress = 1.0

    def write(self, progress: float) -> None:
        self.progress = progress
        self.update()

    def paintEvent(self, event):  # noqa: N802
        if self.progress >= 1:
            super().paintEvent(event)
            return
        with QPainter(self) as painter:
            box = fitted(QRectF(self.rect()))
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            width = max(1, round(box.width() * painter.deviceTransform().m11()))
            painter.drawImage(box, written_wordmark(current().name == "dark", width, self.progress))


class Reveal(QWidget):
    """Hands the opening canvas over to the main window.

    The window underneath is live from the first moment. Any click, key or scroll ends the reveal and
    still reaches the control it was meant for.
    """

    finished = Signal()

    def __init__(self, window: QWidget, logo: QRect, note: QPixmap | None = None, note_at: QPoint | None = None):
        super().__init__(window)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent)
        self.note, self.note_at = note, note_at  # the slow-start message, if it was showing
        self.start_box = fitted(QRectF(logo))
        self.end_box: QRectF | None = None  # None: there is no sidebar to go to, the logo fades instead
        self.end_progress = 1.0
        self.monogram_box: QRectF | None = None  # set when the sidebar is collapsed
        self.layers: list[tuple[QPixmap, QPointF, tuple[float, float], float]] = []
        self.locked = False
        self.begun = self.done = False
        self.clock = QVariantAnimation(self)
        self.clock.setDuration(REVEAL_MS)
        self.clock.setStartValue(0.0)
        self.clock.setEndValue(float(REVEAL_MS))
        self.clock.valueChanged.connect(self._tick)
        self.clock.finished.connect(self.finish)
        self._layout = QTimer(self, interval=0)
        self._layout.timeout.connect(self._wait_for_layout)
        self._turns = LAYOUT_TURNS
        window.winId()  # creates the native window, whose handle sees input before any control does
        window.installEventFilter(self)
        window.windowHandle().installEventFilter(self)
        self.setGeometry(window.rect())
        self.raise_()
        self.show()

    @property
    def host(self) -> QWidget:
        """Looked up, never stored: the overlay must not be what keeps its own parent alive."""
        return self.parentWidget()

    # --- the one picture of the window ------------------------------------------------------------

    def _is_locked(self) -> bool:
        guard = getattr(self.host, "view_lock", None)
        return bool(guard and guard.locked)

    def begin(self) -> None:
        """The page has its content. Start as soon as it has laid it out."""
        if not self.begun and not self.done:
            self._layout.start()

    def _wait_for_layout(self) -> None:
        # Turns, not milliseconds: a busy computer needs more time for them. Sending the pending events
        # from here instead would also delete timers that are still running.
        self._turns -= 1
        if self._turns <= 0:
            self._layout.stop()
            self._take_picture()

    def _take_picture(self) -> None:
        self.begun = True
        self.locked = self._is_locked()
        content = getattr(self.host, "centralWidget", lambda: None)()
        if content is not None:
            ratio = self.devicePixelRatioF()
            shot = QPixmap(self.size() * ratio)
            shot.setDevicePixelRatio(ratio)
            shot.fill(QColor(current().bg))
            content.render(shot, content.pos())
            sidebar = getattr(self.host, "sidebar", None)
            if sidebar is not None and sidebar.isVisible():
                self._aim_at(sidebar, shot)
                edge = sidebar.mapTo(self.host, QPoint(sidebar.width(), 0)).x()
                split = round(edge * ratio)  # whole device pixels, or the picture lands half a pixel off
                self.layers = [(shot.copy(0, 0, split, shot.height()), QPointF(0, 0), SIDEBAR, 0),
                               (shot.copy(split, 0, shot.width() - split, shot.height()), QPointF(split / ratio, 0),
                                PAGE, PAGE_RISE)]
            else:  # the lock screen, or no sidebar
                self.layers = [(shot, QPointF(0, 0), ALONE, 0)]
        self.clock.start()

    def _aim_at(self, sidebar, shot: QPixmap) -> None:
        """Find where the logo lives in the sidebar and take it out of the picture, so it exists once."""
        mark = sidebar.monogram if sidebar.collapsed else sidebar.wordmark
        slot = QRectF(mark.mapTo(self.host, QPoint(0, 0)), mark.size())
        with QPainter(shot) as painter:
            painter.fillRect(slot, QColor(current().bg))
        if sidebar.collapsed:  # the letters are taken back and the m alone lands on the monogram
            m = self.monogram_box = fitted(slot.adjusted(4, 4, -4, -4), "monogram")
            scale = m.width() / MONOGRAM_IN_WORDMARK.width()
            self.end_box = QRectF(m.x() - MONOGRAM_IN_WORDMARK.x() * scale, m.y() - MONOGRAM_IN_WORDMARK.y() * scale,
                                  2208 * scale, 498 * scale)
            self.end_progress = M_ONLY
        else:
            self.end_box = fitted(slot)

    # --- frames -----------------------------------------------------------------------------------

    def _tick(self, _value) -> None:
        if self._is_locked() != self.locked:  # locked half way: the picture must not outlive the lock
            self.finish()
        else:
            self.update()

    def paintEvent(self, _):  # noqa: N802
        ms = float(self.clock.currentValue() or 0) if self.begun else 0.0
        with QPainter(self) as painter:
            painter.fillRect(self.rect(), QColor(current().bg))
            for picture, at, span, rise in self.layers:
                shown = eased(ms, span, EASE_OUT)
                if shown > 0:
                    painter.setOpacity(shown)
                    painter.drawPixmap(QPointF(at.x(), at.y() + rise * (1 - shown)), picture)
            if self.note is not None:
                painter.setOpacity(1 - eased(ms, DEPART, EASE_OUT))
                painter.drawPixmap(self.note_at, self.note)
            self._paint_logo(painter, ms)

    def _paint_logo(self, painter: QPainter, ms: float) -> None:
        box, progress = QRectF(self.start_box), 1.0
        ratio = painter.deviceTransform().m11()
        first = last = round(self.start_box.width() * ratio)
        painter.setOpacity(1.0)
        if self.end_box is None:
            painter.setOpacity(1 - eased(ms, DEPART, EASE_OUT))
        else:
            travelled = eased(ms, TRAVEL, EASE_IN_OUT)
            a, b = self.start_box, self.end_box
            climbed = eased(ms, CLIMB, EASE_IN_OUT)
            box = QRectF(a.x() + (b.x() - a.x()) * travelled, a.y() + (b.y() - a.y()) * climbed,
                         a.width() + (b.width() - a.width()) * travelled,
                         a.height() + (b.height() - a.height()) * travelled)
            progress = 1 - (1 - self.end_progress) * eased(ms, SIDEBAR, EASE_OUT)
            last = round(b.width() * ratio)
        settled = eased(ms, SETTLE, EASE_OUT) if self.monogram_box is not None else 0.0
        if settled > 0:
            painter.save()
            painter.setOpacity(settled)
            paint_monogram(painter, self.monogram_box, current().name == "dark")
            painter.restore()
            if settled >= 1:
                return
        # Shrinking one big picture this far would shimmer: step down through three sharp sizes instead.
        sizes = sorted({first, round((first * last) ** 0.5), last})
        needed = round(box.width() * ratio)
        width = next((size for size in sizes if size >= needed), sizes[-1])
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        painter.drawImage(box, written_wordmark(current().name == "dark", width, progress))

    # --- ending -----------------------------------------------------------------------------------

    def eventFilter(self, obj, event):  # noqa: N802
        # Hide is left alone on purpose: a window also sends it while it is being destroyed.
        kind = event.type()
        if kind in INPUT and not self.done:
            self.finish()
        elif kind == QEvent.Type.Resize and obj.isWidgetType() and not self.done:
            if self.begun:
                self.finish()
            else:
                self.setGeometry(obj.rect())
        return False

    def finish(self) -> None:
        if self.done:
            return
        self.done = True
        self.clock.stop()
        self._layout.stop()
        self.hide()
        self.finished.emit()
        self.deleteLater()
