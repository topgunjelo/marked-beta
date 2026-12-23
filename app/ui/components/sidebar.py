"""Collapsible sidebar: wordmark, icon + label navigation, monitoring status; collapses to an icon rail.

Collapsing is instant on purpose. It can be triggered from the keyboard (Ctrl+\\), and animating the
width would re-lay out every page on each frame; neither passes the motion gate.
"""

from __future__ import annotations

from PySide6.QtCore import QPoint, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QAbstractButton, QApplication, QHBoxLayout, QToolTip, QVBoxLayout, QWidget

from app.ui.components import icons
from app.ui.components.brand import MonogramButton, Wordmark
from app.ui.components.widgets import label, literal_auto_text
from app.ui.theme import SANS, current

KEYBOARD_REASONS = (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason, Qt.FocusReason.ShortcutFocusReason)


class _FocusRingMixin:
    """Show a focus ring only when focus arrived from the keyboard (like :focus-visible)."""

    _keyboard_focus = False

    def focusInEvent(self, e):  # noqa: N802 - Qt override
        self._keyboard_focus = e.reason() in KEYBOARD_REASONS
        super().focusInEvent(e)

    def focusOutEvent(self, e):  # noqa: N802 - Qt override
        self._keyboard_focus = False
        super().focusOutEvent(e)

    def mousePressEvent(self, e):  # noqa: N802 - Qt override
        self._keyboard_focus = False
        super().mousePressEvent(e)

    def keyPressEvent(self, e):  # noqa: N802 - Qt override
        if e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):  # Space is handled by Qt; Enter too
            self.click()
            return
        super().keyPressEvent(e)

    @property
    def focus_ring_visible(self) -> bool:
        return self.hasFocus() and self._keyboard_focus


class NavButton(_FocusRingMixin, QAbstractButton):
    """A navigation item: 16 px outline icon and label. The active page gets a quiet filled background."""

    HEIGHT = 34

    def __init__(self, key: str, text: str, icon_name: str, shortcut: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.key, self.icon_name = key, icon_name
        self.setText(text)
        self.setCheckable(True)
        self.setFixedHeight(self.HEIGHT)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.icon_only = False
        self.setAccessibleName(text)
        self.setToolTip(f"{text} ({shortcut})")
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self._font = QFont(SANS)
        self._font.setFamilies([SANS, "Segoe UI Variable Text", "Segoe UI"])
        self._font.setPixelSize(13)
        self._font.setWeight(QFont.Weight.Medium)

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt override
        return QSize(42 if self.icon_only else 180, self.HEIGHT)

    def paintEvent(self, _):  # noqa: N802 - Qt override
        t = current()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        active, hover = self.isChecked(), self.underMouse()
        if active or hover:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(t.selected if active else t.hover))
            p.drawRoundedRect(r, 7, 7)
        if self.focus_ring_visible:
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(QColor(t.focus), 2))
            p.drawRoundedRect(r.adjusted(1, 1, -1, -1), 6, 6)
        ink = t.text if (active or hover) else t.text2
        under = t.selected if active else (t.hover if hover else t.bg)
        if self.icon_name:
            pm = icons.pixmap(self.icon_name, ink, under, 16, self.devicePixelRatioF())
            x = (self.width() - 16) // 2 if self.icon_only else 10
            p.drawPixmap(x, (self.height() - 16) // 2, pm)
        if self.icon_only:
            p.end()
            return
        p.setFont(self._font)
        p.setPen(QColor(ink))
        area = r.adjusted(36 if self.icon_name else 10, 0, -6, 0)
        title = p.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideMiddle, int(area.width()))
        p.drawText(area, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, title)
        p.end()


class RecentCaseButton(NavButton):
    HEIGHT = 28

    def __init__(self):
        super().__init__("", "", "", "")
        self.case_id = ""
        self.setCheckable(False)

    def focusInEvent(self, event):  # noqa: N802
        super().focusInEvent(event)
        if self._keyboard_focus:
            QToolTip.showText(self.mapToGlobal(QPoint(self.width(), 0)), self.toolTip(), self)

    def focusOutEvent(self, event):  # noqa: N802
        super().focusOutEvent(event)
        QToolTip.hideText()


class IconButton(_FocusRingMixin, QAbstractButton):
    """Small icon-only button (the collapse control)."""

    def __init__(self, icon_name: str, accessible: str, tooltip: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.icon_name = icon_name
        self.setFixedSize(28, 28)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(accessible)
        self.setToolTip(tooltip)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover, True)

    def paintEvent(self, _):  # noqa: N802 - Qt override
        t = current()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        hover = self.underMouse()
        if hover or self.isDown():
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(t.pressed if self.isDown() else t.hover))
            p.drawRoundedRect(r, 6, 6)
        if self.focus_ring_visible:
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(QColor(t.focus), 1))
            p.drawRoundedRect(r.adjusted(0.5, 0.5, -0.5, -0.5), 6, 6)
        ink = t.text if hover else t.text2
        pm = icons.pixmap(self.icon_name, ink, t.hover if hover else t.bg, 16, self.devicePixelRatioF())
        p.drawPixmap(6, 6, pm)
        p.end()


class Sidebar(QWidget):
    navigate = Signal(str)
    open_recent = Signal(str)
    collapsed_changed = Signal(bool)

    EXPANDED_WIDTH = 208
    COLLAPSED_WIDTH = 58

    def __init__(self, pages: list[tuple[str, str, str, str]], footer_pages: list[tuple[str, str, str, str]],
                 status_block: QWidget, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)  # QSS background and right hairline
        self.collapsed = False
        self.nav: dict[str, NavButton] = {}
        self.layout_column = QVBoxLayout(self)
        lay = self.layout_column
        lay.setSpacing(2)
        self.header = QWidget()
        head = QHBoxLayout(self.header)
        head.setContentsMargins(10, 0, 0, 0)
        self.wordmark = Wordmark(25)
        head.addWidget(self.wordmark, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addStretch(1)
        self.collapse_btn = IconButton("collapse", "Collapse sidebar", "Collapse sidebar (Ctrl+\\)")
        self.collapse_btn.clicked.connect(lambda: self.set_collapsed(True, self._reason_for(self.collapse_btn)))
        head.addWidget(self.collapse_btn, 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addWidget(self.header)
        self.monogram = MonogramButton()
        self.monogram.clicked.connect(lambda: self.set_collapsed(False, self._reason_for(self.monogram)))
        lay.addWidget(self.monogram, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addSpacing(20)
        for key, text, icon_name, shortcut in pages:
            lay.addWidget(self._add_nav(key, text, icon_name, shortcut))
        self.recent = QWidget()
        recent_layout = QVBoxLayout(self.recent)
        recent_layout.setContentsMargins(0, 12, 0, 0)
        recent_layout.setSpacing(1)
        heading = label("Recent cases", "caption")
        heading.setContentsMargins(10, 0, 0, 3)
        recent_layout.addWidget(heading)
        self.recent_buttons = [RecentCaseButton() for _ in range(3)]
        for b in self.recent_buttons:
            b.clicked.connect(lambda _checked=False, button=b: self.open_recent.emit(button.case_id))
            recent_layout.addWidget(b)
        lay.addWidget(self.recent)
        lay.addStretch(1)
        self.status_block = status_block
        lay.addWidget(status_block)
        lay.addSpacing(6)
        for key, text, icon_name, shortcut in footer_pages:
            lay.addWidget(self._add_nav(key, text, icon_name, shortcut))
        self.help_btn = NavButton("help", "Help", "help", "F1")  # opens a window, so it is never the current page
        self.help_btn.setCheckable(False)
        lay.addWidget(self.help_btn)
        self._apply()

    def set_recent_cases(self, cases: list[tuple[str, str]]) -> None:
        titles = [title for _, title in cases]
        for i, b in enumerate(self.recent_buttons):
            cid, title = cases[i] if i < len(cases) else ("", "")
            b.case_id = cid
            b.setText(f"{title} · {cid}" if titles.count(title) > 1 else title)
            b.setAccessibleName(f"{title} ({cid})" if cid else "")
            b.setToolTip(literal_auto_text(b.accessibleName()))
            b.setVisible(bool(cid))
        self._fit_recent()

    def _fit_recent(self) -> None:
        """The shortcuts to cases give way on a low window. They must never be squeezed into the navigation."""
        wanted = bool(self.recent_buttons[0].case_id) and not self.collapsed
        needed = self.layout_column.minimumSize().height()
        if self.recent.isHidden():
            needed += self.recent.sizeHint().height() + self.layout_column.spacing()
        self.recent.setVisible(wanted and (not self.isVisible() or needed <= self.height()))

    def showEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().showEvent(e)
        self._fit_recent()

    def resizeEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(e)
        self._fit_recent()

    def _add_nav(self, key: str, text: str, icon_name: str, shortcut: str) -> NavButton:
        b = NavButton(key, text, icon_name, shortcut)
        b.clicked.connect(lambda: self.navigate.emit(key))
        self.nav[key] = b
        return b

    @staticmethod
    def _reason_for(button) -> Qt.FocusReason:
        """Keyboard activation keeps a visible focus ring on the next control; a mouse click does not."""
        keyboard = button.focus_ring_visible and not (QApplication.mouseButtons() & Qt.MouseButton.LeftButton)
        return Qt.FocusReason.ShortcutFocusReason if keyboard else Qt.FocusReason.MouseFocusReason

    def set_current(self, key: str) -> None:
        for k, b in self.nav.items():
            b.setChecked(k == key)

    def toggle(self, reason: Qt.FocusReason = Qt.FocusReason.ShortcutFocusReason) -> None:
        self.set_collapsed(not self.collapsed, reason)

    def set_collapsed(self, collapsed: bool, reason: Qt.FocusReason = Qt.FocusReason.MouseFocusReason) -> None:
        if collapsed == self.collapsed:
            return
        focus = QApplication.focusWidget()
        had_focus = focus is not None and (self.isAncestorOf(focus) or focus is self)
        self.collapsed = collapsed
        self._apply()
        # Hidden controls leave the tab order automatically (invisible widgets cannot take focus).
        if had_focus:
            if collapsed:
                self.monogram.setFocus(reason)
            else:
                target = next((b for b in self.nav.values() if b.isChecked()), self.collapse_btn)
                target.setFocus(reason)
                # Hiding the monogram can already have moved Tab focus here before setFocus.
                target._keyboard_focus = reason in KEYBOARD_REASONS
                target.update()
        self.collapsed_changed.emit(collapsed)

    def _apply(self) -> None:
        self.header.setVisible(not self.collapsed)
        self._fit_recent()
        self.monogram.setVisible(self.collapsed)
        self.status_block.setVisible(not self.collapsed)
        for button in (*self.nav.values(), self.help_btn):
            button.icon_only = self.collapsed
            button.updateGeometry()
            button.update()
        margin = 8 if self.collapsed else 14
        self.layout_column.setContentsMargins(margin, 14 if self.collapsed else 18, margin, 16)
        self.setFixedWidth(self.COLLAPSED_WIDTH if self.collapsed else self.EXPANDED_WIDTH)
