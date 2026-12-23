"""Small reusable building blocks. Styling comes from properties resolved in theme.stylesheet()."""

from __future__ import annotations

from datetime import UTC, datetime
from html import escape

from PySide6.QtCore import (
    QDateTime,
    QEvent,
    QItemSelectionModel,
    QLocale,
    QPoint,
    QPointF,
    QRect,
    QRectF,
    QSize,
    Qt,
    QTimer,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QGuiApplication,
    QIcon,
    QKeySequence,
    QLinearGradient,
    QPainter,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QComboBox,
    QDateTimeEdit,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QMenu,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStyle,
    QStyleOptionComboBox,
    QStylePainter,
    QVBoxLayout,
    QWidget,
)

from app.core.text import visible
from app.core.timeutil import utc_now
from app.ui.components.brand import paint_icon_monogram
from app.ui.theme import Tokens, current, repolish

ZWSP = "​"


def breakable(text: str, every: int = 32, longer_than: int = 44) -> str:
    """Insert display-only wrap opportunities into long tokens."""
    out = []
    for token in str(text).split(" "):
        if len(token) > longer_than and ZWSP not in token:
            token = ZWSP.join(token[i:i + every] for i in range(0, len(token), every))
        out.append(token)
    return " ".join(out)


class WrapLabel(QLabel):
    def __init__(self, text: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setWordWrap(True)
        self.setText(text)

    def setText(self, text: str) -> None:  # noqa: N802 - Qt override
        self._original = text
        super().setText(breakable(visible(text), every=16, longer_than=32))

    def heightForWidth(self, width: int) -> int:  # noqa: N802
        """A centred label with a fixed width is asked for its height at the width of the whole row."""
        return super().heightForWidth(min(width, self.maximumWidth()))

    def text(self) -> str:
        return self._original

    def clear(self) -> None:
        self.setText("")

    def _copy(self) -> None:
        if self.hasSelectedText():
            QGuiApplication.clipboard().setText(self._selected_original())

    def _selected_original(self) -> str:
        """The exact characters behind the selection: no break marks, and the real character for a code."""
        start = self.selectionStart()  # Qt selection positions count UTF-16 code units
        end = start + len(self.selectedText().encode("utf-16-le")) // 2
        shown, at, unit, picked = super().text(), 0, 0, []
        for char in self._original:
            first = None
            while shown[at] == ZWSP:
                at, unit = at + 1, unit + 1
            for expected in char if shown[at] == char else visible(char):
                while shown[at] == ZWSP != expected:
                    at, unit = at + 1, unit + 1
                first = unit if first is None else first
                at, unit = at + 1, unit + (2 if ord(shown[at]) > 0xFFFF else 1)
            if first < end and unit > start:
                picked.append(char)
        return "".join(picked)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.matches(QKeySequence.StandardKey.Copy) and self.hasSelectedText():
            self._copy()
            event.accept()
            return
        super().keyPressEvent(event)

    def contextMenuEvent(self, event) -> None:  # noqa: N802
        if not self.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse:
            return super().contextMenuEvent(event)
        menu = QMenu(self)
        copy = menu.addAction("Copy", self._copy)
        copy.setEnabled(self.hasSelectedText())
        length = len(super().text().encode("utf-16-le")) // 2
        menu.addAction("Select all", lambda: self.setSelection(0, length))
        menu.exec(event.globalPos())
        menu.deleteLater()


def label(text: str = "", role: str | None = None, wrap: bool = False, selectable: bool = False) -> QLabel:
    lbl = WrapLabel() if wrap else QLabel()
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setText(text if wrap else visible(text))
    if role:
        lbl.setProperty("role", role)
    lbl.setWordWrap(wrap)
    if selectable:
        lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        lbl.setCursor(Qt.CursorShape.IBeamCursor)
    return lbl


def literal_auto_text(text: str) -> str:
    """Keep literal evidence readable in Qt tooltips and prompts that auto-detect rich text."""
    text = visible(text)
    if "<" not in text:
        return text
    return "<p>" + escape(text).replace("\n", "<br/>") + "</p>"


class Button(QPushButton):
    """The app's push button. Enter works like Space, a menu shows its arrow, and a filled button that was
    reached with the keyboard gets a ring inside its edge, where the fill cannot hide it."""

    _menu: QMenu | None = None

    def setMenu(self, menu: QMenu) -> None:  # noqa: N802 - Qt override
        """Qt's own menu buttons ignore the padding from the style sheet, so this one opens the menu itself."""
        self._menu = menu
        self.setProperty("opens", True)
        self.setAccessibleDescription("Opens a menu")
        self.clicked.connect(self.showMenu)

    def menu(self) -> QMenu | None:
        return self._menu

    def showMenu(self) -> None:  # noqa: N802 - Qt override
        self._menu.popup(self.mapToGlobal(self.rect().bottomLeft()))

    def set_primary(self, on: bool) -> None:
        if bool(self.property("primary")) != on:
            self.setProperty("primary", on)
            repolish(self)

    def keyPressEvent(self, e) -> None:  # noqa: N802 - Qt override
        if e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not e.isAutoRepeat():
            self.click()
            return
        super().keyPressEvent(e)

    def paintEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().paintEvent(e)
        ring = self.property("primary") and self.property("keyboard")
        if not ring and not self.property("opens"):
            return
        t = current()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if ring:
            p.setPen(QPen(QColor(t.primary_text), 1.5))
            p.drawRoundedRect(QRectF(self.rect()).adjusted(3.25, 3.25, -3.25, -3.25), 4, 4)
        if self.property("opens"):
            ink = t.text3 if not self.isEnabled() else t.primary_text if self.property("primary") else t.text2
            pen = QPen(QColor(ink), 1.4)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            x, y = self.width() - (15.0 if self.property("compact") else 18.0), self.height() / 2
            p.drawPolyline([QPointF(x - 3, y - 1.5), QPointF(x, y + 1.5), QPointF(x + 3, y - 1.5)])
        p.end()


def button(text: str, primary: bool = False, danger: bool = False, compact: bool = False, shortcut_hint: str = "") -> Button:
    """A push button in one of the two styles from theme.py: primary (filled) or outlined secondary (default).

    There is deliberately no borderless variant: every clickable control shows its edge at rest.
    `compact` only tightens the padding for dense rows.
    """
    b = Button(text)
    if primary:
        b.setProperty("primary", True)
    if danger:
        b.setProperty("danger", True)
    if compact:
        b.setProperty("compact", True)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    b.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    if shortcut_hint:
        b.setToolTip(shortcut_hint)
    return b


TEXT_MARGIN = 8  # inner left/right space of number and date fields (QSS padding does not reach their edit field)
FIELD_PADDING = 12  # border, style sheet padding, the line edit's own margin and room for the caret
DROP_DOWN = 24  # the arrow beside a date (theme.py)


class NumberBox(QSpinBox):
    """A whole-number field that always fits its widest value. Units go in a separate label after it."""

    def __init__(self, minimum: int, maximum: int, value: int | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        self.setRange(minimum, maximum)
        if value is not None:
            self.setValue(value)
        self.lineEdit().setTextMargins(TEXT_MARGIN, 0, TEXT_MARGIN, 0)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt override
        base = super().sizeHint()
        fm = self.fontMetrics()
        widest = max(fm.horizontalAdvance(self.prefix() + self.textFromValue(v) + self.suffix())
                     for v in (self.minimum(), self.maximum()))
        # widest value + inner margins + borders, the line edit's own 2 px padding and one spare digit for the
        # caret, all measured from the font in use, so the field grows with Windows scaling and font size
        return QSize(widest + 2 * TEXT_MARGIN + 2 + 4 + fm.horizontalAdvance("0"), base.height())

    def minimumSizeHint(self) -> QSize:  # noqa: N802 - Qt override
        return self.sizeHint()


def choose_row(view: QAbstractItemView, row: int) -> None:
    """Select one row and nothing else. Qt's own calls also obey a Ctrl or Shift key that is still held down."""
    flags = QItemSelectionModel.SelectionFlag.ClearAndSelect | QItemSelectionModel.SelectionFlag.Rows
    view.selectionModel().setCurrentIndex(view.model().index(row, 0), flags)


class ChoiceBox(QComboBox):
    """A drop-down that ends a long choice with an ellipsis. Qt cuts it in the middle of a letter."""

    ROUND_TEXT = 46  # padding, outline and arrow around the words, as styled in theme.py

    def paintEvent(self, _e) -> None:  # noqa: N802 - Qt override
        painter = QStylePainter(self)
        option = QStyleOptionComboBox()
        self.initStyleOption(option)
        option.currentText = self.shown_text()
        painter.drawComplexControl(QStyle.ComplexControl.CC_ComboBox, option)
        painter.drawControl(QStyle.ControlElement.CE_ComboBoxLabel, option)

    def shown_text(self) -> str:
        return self.fontMetrics().elidedText(self.currentText(), Qt.TextElideMode.ElideRight, self.width() - self.ROUND_TEXT + 2)


class FilterCombo(ChoiceBox):
    """A filter drop-down as wide as its present choice, so four of them leave room for the search field.

    The open list always fits its longest option. A very narrow window squeezes the closed one to a few
    characters instead of pushing other controls out of view. Each option has a tooltip with its full text.
    """

    def __init__(self, min_chars: int = 7, parent: QWidget | None = None):
        super().__init__(parent)
        self.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.setMinimumContentsLength(min_chars)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt override
        return QSize(self.fontMetrics().horizontalAdvance(self.currentText()) + self.ROUND_TEXT, super().sizeHint().height())

    def showPopup(self) -> None:  # noqa: N802 - Qt override
        fm = self.fontMetrics()
        self.view().setMinimumWidth(40 + max((fm.horizontalAdvance(self.itemText(i)) for i in range(self.count())), default=0))
        super().showPopup()


def _available(widget: QWidget) -> QRect:
    screen = widget.screen() or QGuiApplication.primaryScreen()
    return screen.availableGeometry()


def open_size(dialog: QWidget, width: int, height: int) -> None:
    """The size a dialog likes, or what a small or strongly scaled screen has room for, with its title bar."""
    room = _available(dialog)
    dialog.resize(min(width, room.width() - 16), min(height, room.height() - 40))


class DateTimeBox(QDateTimeEdit):
    """A date-and-time field with the same inner margins as NumberBox, sized from its own text.

    What it shows is what is used: seconds appear when a set time has them, and never count when hidden.
    """

    def __init__(self, moment: datetime | None = None):
        super().__init__()
        self.lineEdit().setTextMargins(TEXT_MARGIN, 0, TEXT_MARGIN, 0)
        self.setCalendarPopup(True)
        self._exact: datetime | None = None
        self.dateTimeChanged.connect(self._edited)
        self.set_moment(moment or utc_now())

    def focusInEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().focusInEvent(e)
        # The words are English everywhere. Which day a week starts with is this person's own habit.
        self.calendarWidget().setFirstDayOfWeek(QLocale.system().firstDayOfWeek())

    def _edited(self) -> None:
        self._exact = None

    def set_moment(self, moment: datetime) -> None:
        seconds = moment.astimezone().second or moment.microsecond
        self.setDisplayFormat("dd MMM yyyy  HH:mm:ss" if seconds else "dd MMM yyyy  HH:mm")
        self.setDateTime(QDateTime.fromSecsSinceEpoch(int(moment.timestamp())))
        self._exact = moment
        self.updateGeometry()

    def _readings(self) -> list[datetime]:
        """When the clock goes back, one hour happens twice and the same text means two moments."""
        wall = self.dateTime().toPython()
        if "ss" not in self.displayFormat():
            wall = wall.replace(second=0, microsecond=0)
        return sorted({wall.replace(fold=fold).astimezone(UTC) for fold in (0, 1)})

    def moment(self, *, latest: bool = False) -> datetime:
        """The time as an exact moment. The start of a period reads a repeated hour as its first pass and
        the end as its second, so nothing between them is left out."""
        return self._exact or self._readings()[-1 if latest else 0].astimezone()

    def happened_twice(self) -> bool:
        texts = {t.astimezone().replace(tzinfo=None) for t in self._readings()}
        return self._exact is None and len(self._readings()) > 1 and len(texts) == 1

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt override
        # Qt keeps the width it first measured, so a time that gains seconds would be cut off.
        months = (self.locale().toString(QDateTime(2026, month, 28, 22, 58, 58), self.displayFormat()) for month in range(1, 13))
        text = max(self.fontMetrics().horizontalAdvance(sample) for sample in months)
        return QSize(text + 2 * (TEXT_MARGIN + FIELD_PADDING) + DROP_DOWN, super().sizeHint().height())

    def minimumSizeHint(self) -> QSize:  # noqa: N802 - Qt override
        return self.sizeHint()


class FlowLayout(QLayout):
    """Lays widgets out left to right and wraps to a new line when the row is full (height-for-width)."""

    def __init__(self, parent: QWidget | None = None, h_spacing: int = 6, v_spacing: int = 6):
        super().__init__(parent)
        self._items = []
        self._h, self._v = h_spacing, v_spacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item) -> None:  # noqa: N802 - Qt override
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, i):  # noqa: N802 - Qt override
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):  # noqa: N802 - Qt override
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):  # noqa: N802 - Qt override
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:  # noqa: N802 - Qt override
        return True

    def heightForWidth(self, width: int) -> int:  # noqa: N802 - Qt override
        return self._do_layout(QRect(0, 0, width, 0), apply=False)

    def setGeometry(self, rect) -> None:  # noqa: N802 - Qt override
        super().setGeometry(rect)
        self._do_layout(rect, apply=True)

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt override
        width = sum(i.sizeHint().width() for i in self._items) + self._h * max(0, len(self._items) - 1)
        height = max((i.sizeHint().height() for i in self._items), default=0)
        m = self.contentsMargins()
        return QSize(width + m.left() + m.right(), height + m.top() + m.bottom())

    def minimumSize(self) -> QSize:  # noqa: N802 - Qt override
        size = QSize()
        for i in self._items:
            size = size.expandedTo(i.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do_layout(self, rect, apply: bool) -> int:
        m = self.contentsMargins()
        area = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        x, y, line_h = area.x(), area.y(), 0
        rows: list[list] = [[]]
        for item in self._items:
            if item.widget() is not None and item.widget().isHidden():
                continue
            hint = item.sizeHint()
            if x > area.x() and x + hint.width() > area.right() + 1:
                x, y = area.x(), y + line_h + self._v
                line_h = 0
                rows.append([])
            rows[-1].append((item, QPoint(x, y), hint))
            x += hint.width() + self._h
            line_h = max(line_h, hint.height())
        if apply:
            for row in rows:  # centre every item vertically on its line
                h = max((hint.height() for _, _, hint in row), default=0)
                for item, pos, hint in row:
                    item.setGeometry(QRect(pos + QPoint(0, (h - hint.height()) // 2), hint))
        return y + line_h - rect.y() + m.bottom()


def panel(layout_cls=QVBoxLayout, margins=(16, 14, 16, 14), spacing: int = 8) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("panel", True)
    lay = layout_cls(frame)
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    return frame, lay


def clear_layout(layout) -> None:
    """Remove and delete everything in a layout, including nested layouts and their widgets."""
    while layout.count():
        item = layout.takeAt(0)
        if item.widget():
            item.widget().hide()  # gone from view now, even before the deferred delete runs
            item.widget().deleteLater()
        elif item.layout():
            clear_layout(item.layout())
            item.layout().deleteLater()


def divider(vertical: bool = False) -> QFrame:
    f = QFrame()
    f.setProperty("vdivider" if vertical else "divider", True)
    return f


class _MoreBelow(QWidget):
    """Softens the last line at the foot of a scrolling page, so a cut sentence reads as "there is more"."""

    HEIGHT = 24

    def __init__(self, page: QScrollArea):
        super().__init__(page)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAccessibleName("")
        self.page = page
        bar = page.verticalScrollBar()
        bar.valueChanged.connect(self.place)
        bar.rangeChanged.connect(self.place)
        self.hide()

    def place(self, *_args) -> None:
        bar, view = self.page.verticalScrollBar(), self.page.viewport().geometry()
        self.setVisible(bar.value() < bar.maximum())
        self.setGeometry(view.left(), view.bottom() + 1 - self.HEIGHT, view.width(), self.HEIGHT)
        self.raise_()

    def paintEvent(self, _) -> None:  # noqa: N802 - Qt override
        shade = QLinearGradient(0, 0, 0, self.height())
        solid = QColor(current().bg)
        clear = QColor(solid)
        clear.setAlpha(0)
        shade.setColorAt(0, clear)
        shade.setColorAt(1, solid)
        p = QPainter(self)
        p.fillRect(self.rect(), shade)
        p.end()


class ScrollPage(QScrollArea):
    """Vertical scroll container that sizes its content with height-for-width.

    QScrollArea's resizable mode can squeeze word-wrapped labels that were added after the first
    layout pass, so the content height is computed from the layout's totalHeightForWidth instead.
    """

    def __init__(self, inner: QWidget):
        super().__init__()
        self.setObjectName("Page")
        self.setWidgetResizable(False)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        inner.setObjectName("PageBody")
        self.setWidget(inner)
        self._fade = _MoreBelow(self)
        self._timer = QTimer(self, singleShot=True, interval=0)  # owned: never fires after deletion
        self._timer.timeout.connect(self.sync)
        inner.installEventFilter(self)

    def eventFilter(self, obj, event):  # noqa: N802 - Qt override
        if event.type() == QEvent.Type.LayoutRequest and obj is self.widget():
            self._timer.start()
        return super().eventFilter(obj, event)

    def resizeEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(e)
        self.sync()

    def sync(self) -> None:
        inner = self.widget()
        lay = inner.layout() if inner else None
        if lay is None:
            return
        width = self.viewport().width()
        lay.activate()
        height = lay.totalHeightForWidth(width) if lay.hasHeightForWidth() else lay.totalSizeHint().height()
        height = max(height, lay.totalMinimumSize().height(), self.viewport().height())
        if inner.size() != QSize(width, height):
            inner.resize(width, height)
        self._fade.place()


def scroll_page(inner: QWidget) -> QScrollArea:
    return ScrollPage(inner)


def column_page(max_width: int, margins=(28, 24, 28, 28), spacing: int = 16) -> tuple[QScrollArea, QVBoxLayout]:
    """A scrolling page whose content column stops growing at max_width (left aligned).

    The cap is applied through a horizontal layout so height-for-width is computed at the real width.
    """
    body = QWidget()
    row = QHBoxLayout(body)
    row.setContentsMargins(*margins)
    row.setSpacing(0)
    column = QWidget()
    column.setMaximumWidth(max_width)
    lay = QVBoxLayout(column)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(spacing)
    row.addWidget(column, 1)
    row.addStretch(0)
    return ScrollPage(body), lay


class StatusDot(QWidget):
    """A 7 px state mark: filled = active, ring = inactive, muted colour only for warnings/errors."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setFixedSize(10, 10)
        self._state = "off"
        self._tokens: Tokens | None = None

    def set_state(self, state: str, tokens: Tokens) -> None:
        self._state, self._tokens = state, tokens
        self.update()

    def paintEvent(self, _):
        if not self._tokens:
            return
        t = self._tokens
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(1.5, 1.5, 7, 7)
        color = {"running": t.text, "collecting": t.text, "paused": t.text2, "error": t.error, "warning": t.warning}.get(self._state, t.text3)
        if self._state in ("running", "collecting", "error", "warning"):
            p.setBrush(QColor(color))
            p.setPen(Qt.PenStyle.NoPen)
        else:
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(QColor(color), 1.4))
        p.drawEllipse(r)


class Segmented(QWidget):
    """Mutually exclusive choice rendered as joined buttons (e.g. System / Light / Dark)."""

    changed = Signal(str)

    def __init__(self, options: list[tuple[str, str]], parent: QWidget | None = None):
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.group = QButtonGroup(self)
        self.buttons: dict[str, QPushButton] = {}
        for i, (key, text) in enumerate(options):
            b = QPushButton(text)
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setProperty("segment", "first" if i == 0 else "last" if i == len(options) - 1 else "true")
            self.group.addButton(b)
            self.buttons[key] = b
            lay.addWidget(b)
            b.clicked.connect(lambda _=False, k=key: self.changed.emit(k))
        lay.addStretch(1)

    def set_value(self, key: str) -> None:
        if key in self.buttons:
            self.buttons[key].setChecked(True)


class EmptyState(QWidget):
    def __init__(self, title: str, body: str, actions: list[QPushButton] | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 48, 0, 48)
        lay.setSpacing(8)
        lay.addStretch(1)
        t = self.title = label(title, "section")
        t.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        self.body = label(body, "secondary", wrap=True)
        self.body.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        lay.addWidget(t, 0, Qt.AlignmentFlag.AlignHCenter)
        # Centre a width-capped column through a row, not an alignment flag: an aligned word-wrapped label
        # gets its preferred width and loses its last line in narrow panes.
        body_row = QHBoxLayout()
        body_row.addStretch(1)
        self.body.setMaximumWidth(460)
        body_row.addWidget(self.body, 100)
        body_row.addStretch(1)
        lay.addLayout(body_row)
        if actions:
            row = QHBoxLayout()
            row.setSpacing(8)
            row.addStretch(1)
            for a in actions:
                row.addWidget(a)
            row.addStretch(1)
            lay.addSpacing(10)
            lay.addLayout(row)
        lay.addStretch(2)


class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        text = QVBoxLayout()
        text.setSpacing(2)
        self.title = label(title, "title")
        text.addWidget(self.title)
        self.subtitle = label(subtitle, "secondary", wrap=True)
        text.addWidget(self.subtitle)
        lay.addLayout(text, 1)
        self.subtitle.setVisible(bool(subtitle))  # after it has a parent, or it opens as a window of its own
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        lay.addLayout(self.actions)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)

    def add_action(self, w: QWidget) -> None:
        self.actions.addWidget(w, 0, Qt.AlignmentFlag.AlignBottom)


def severity_icon(severity: str, t: Tokens, size: int = 12) -> QIcon:
    """Severity mark for tables. Info has no mark; colour is reserved for review/important."""
    pm = QPixmap(QSize(size, size) * 2)
    pm.setDevicePixelRatio(2)
    pm.fill(Qt.GlobalColor.transparent)
    if severity != "info":
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = {"high": t.error, "medium": t.warning, "low": t.text2}[severity]
        d = 6 if severity != "low" else 5
        rect = QRectF((size - d) / 2, (size - d) / 2, d, d)
        if severity == "low":
            p.setPen(QPen(QColor(color), 1.2))
            p.setBrush(Qt.BrushStyle.NoBrush)
        else:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(color))
        p.drawEllipse(rect)
        p.end()
    icon = QIcon(pm)
    icon.addPixmap(pm, QIcon.Mode.Selected)  # otherwise Qt washes it out on a selected row
    return icon


_ICON_CACHE: dict[tuple[int, ...], QIcon] = {}


def app_icon(sizes: tuple[int, ...] = (16, 20, 24, 32, 48, 64)) -> QIcon:
    """The standalone white monogram on a dark tile for Windows and the tray."""
    if sizes in _ICON_CACHE:
        return _ICON_CACHE[sizes]
    icon = QIcon()
    for s in sizes:
        pm = QPixmap(s, s)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setBrush(QColor("#1D1D1F"))
        p.setPen(Qt.PenStyle.NoPen)
        radius = s * 0.22
        tile = QRectF(0, 0, s, s)
        p.drawRoundedRect(tile, radius, radius)
        inset = s * 0.10
        paint_icon_monogram(p, tile.adjusted(inset, inset, -inset, -inset))
        p.end()
        icon.addPixmap(pm)
    _ICON_CACHE[sizes] = icon
    return icon
