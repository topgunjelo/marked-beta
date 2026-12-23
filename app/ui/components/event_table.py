"""Event tables: a lazily paged database model for the timeline, a list model for fixed sets."""

from __future__ import annotations

from dataclasses import replace

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRect, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QStyle, QStyledItemDelegate, QTableView

from app.core.text import visible
from app.core.timeutil import format_local
from app.forensics import plain_language as plain
from app.models.event import Event
from app.storage.repository import EventFilter, Repository
from app.ui.components.widgets import literal_auto_text, severity_icon
from app.ui.fonts import mono_font
from app.ui.theme import LIGHT, Tokens


def table_time(e: Event) -> str:
    return e.timestamp.astimezone().strftime("%d %b %Y %H:%M:%S")


COLUMNS = ("Time", "Category", "Description", "ID", "Source")
SIMPLE_COLUMNS = ("Time", "Type", "What happened", "ID", "Recorded by")
DESC = 2
ID_COL = 3
PAGE = 300


class EventListModel(QAbstractTableModel):
    """Holds a fixed list of events (investigations, cases)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.events: list[Event] = []
        self.tokens: Tokens = LIGHT
        self._icons: dict[str, object] = {}
        self._mono = mono_font(8.5)
        self.notes: dict[str, str] = {}
        self.simple = False  # Simple mode: plain wording; the stored evidence is unchanged
        self._plain: dict[str, str] = {}

    def set_simple(self, simple: bool) -> None:
        if simple == self.simple:
            return
        self.simple = simple
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, 0, len(COLUMNS) - 1)
        if self.events:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.events) - 1, len(COLUMNS) - 1))

    def description(self, e: Event) -> str:
        if not self.simple:
            return visible(e.description)
        text = self._plain.get(e.event_uid)
        if text is None:
            text = self._plain[e.event_uid] = visible(plain.describe(e))
        return text

    def set_tokens(self, t: Tokens) -> None:
        self.tokens = t
        self._icons = {}
        if self.events:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.events) - 1, len(COLUMNS) - 1))

    def set_events(self, events: list[Event]) -> None:
        self.beginResetModel()
        self.events = list(events)
        self._plain = {}
        self.endResetModel()

    def event_at(self, row: int) -> Event | None:
        return self.events[row] if 0 <= row < len(self.events) else None

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.events)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return (SIMPLE_COLUMNS if self.simple else COLUMNS)[section]
        return None

    def _icon(self, severity: str):
        if severity not in self._icons:
            self._icons[severity] = severity_icon(severity, self.tokens)
        return self._icons[severity]

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        e = self.event_at(index.row())
        if e is None:
            return None
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return table_time(e)
            if col == 1:
                return plain.category_label(e.category, self.simple)
            if col == DESC:
                note = self.notes.get(e.event_uid)
                return self.description(e) + (f"   — {visible(note)}" if note else "")
            if col == ID_COL:
                return str(e.event_id)
            return visible(plain.source_label(e, self.simple))
        if role == Qt.ItemDataRole.DecorationRole and col == DESC:
            return self._icon(e.severity.value)
        if role == Qt.ItemDataRole.FontRole and col in (0, 3):
            return self._mono
        if role == Qt.ItemDataRole.ForegroundRole and (col in (1, 3, 4) or e.background):
            return QColor(self.tokens.text2)
        if role == Qt.ItemDataRole.ToolTipRole and col == 1:
            return plain.category_label(e.category, self.simple)
        if role == Qt.ItemDataRole.ToolTipRole and col == 4:
            return literal_auto_text(plain.source_label(e, self.simple))
        if role == Qt.ItemDataRole.ToolTipRole and col == DESC:
            routine = " Routine Windows activity." if self.simple else " Routine background activity."
            return literal_auto_text(f"{self.description(e)}\n{plain.severity_label(e.severity, self.simple)}."
                                     f"{routine if e.background else ''}")
        if role == Qt.ItemDataRole.AccessibleTextRole:
            return (f"{format_local(e.timestamp)}, {plain.category_label(e.category, self.simple)}, {self.description(e)}, "
                    f"{'importance' if self.simple else 'severity'} {plain.severity_label(e.severity, self.simple)}")
        return None


class PagedEventModel(EventListModel):
    """Loads PAGE rows at a time from SQLite as the view scrolls, so large stores stay responsive."""

    total_changed = Signal(int)

    def __init__(self, repo: Repository, parent=None):
        super().__init__(parent)
        self.repo = repo
        self.filter = EventFilter()
        self.newest_first = True
        self.total = 0
        self._last_key: tuple[str, int] | None = None
        self._exhausted = False
        self._max_id = 0  # newest stored row id when the list was loaded

    def refresh(self, flt: EventFilter | None = None) -> None:
        if flt is not None:
            self.filter = flt
        self.beginResetModel()
        with self.repo.read_snapshot():  # total, page and snapshot id must agree
            self._max_id = self.repo.max_event_id()
            self.total = self.repo.count_events(self.filter)
            rows = self.repo.query_events(self.filter, limit=PAGE, newest_first=self.newest_first)
        self.events = [Event.from_row(r) for r in rows]
        self._plain = {}
        self._last_key = (rows[-1]["timestamp_utc"], rows[-1]["id"]) if rows else None
        self._exhausted = len(rows) < PAGE
        self.endResetModel()
        self.total_changed.emit(self.total)

    def changes(self) -> tuple[int, int]:
        """(records stored since the list was loaded, loaded-era records deleted since) for this filter."""
        with self.repo.read_snapshot():
            new = self.repo.count_events(replace(self.filter, min_id=self._max_id))  # id range: cheap
            now = self.repo.count_events(self.filter)  # indexed count; an `id <=` filter would scan the table
        return new, max(0, self.total - (now - new))

    def canFetchMore(self, parent=QModelIndex()) -> bool:
        return not parent.isValid() and not self._exhausted and self._last_key is not None

    def fetchMore(self, parent=QModelIndex()) -> None:
        if self._last_key is None:
            return
        rows = self.repo.query_events(self.filter, limit=PAGE, newest_first=self.newest_first, after=self._last_key)
        self._exhausted = len(rows) < PAGE
        if not rows:
            return
        self._last_key = (rows[-1]["timestamp_utc"], rows[-1]["id"])
        self.beginInsertRows(QModelIndex(), len(self.events), len(self.events) + len(rows) - 1)
        self.events.extend(Event.from_row(r) for r in rows)
        self.endInsertRows()

    def sort(self, column: int, order=Qt.SortOrder.AscendingOrder) -> None:
        if column != 0:
            return  # only time order is meaningful; the view puts the arrow back on Time
        newest = order == Qt.SortOrder.DescendingOrder
        if newest != self.newest_first:
            self.newest_first = newest
            self.refresh()


class _FirstColumn(QStyledItemDelegate):
    """A selected row also carries a bar at its start. The fill alone is too faint to tell on some screens."""

    def paint(self, p, option, index) -> None:
        super().paint(p, option, index)
        if option.state & QStyle.StateFlag.State_Selected:
            r = option.rect
            p.fillRect(QRect(r.left(), r.top(), 3, r.height() - 1), QColor(index.model().tokens.text))


class EventTable(QTableView):
    event_selected = Signal(object)  # Event | None

    def __init__(self, model: EventListModel, sortable: bool = False, compact: bool = False, parent=None):
        super().__init__(parent)
        self.setModel(model)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.TextElideMode.ElideRight)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(30)
        self.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        h = self.horizontalHeader()
        h.setHighlightSections(False)
        h.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for col in range(len(COLUMNS)):
            h.setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
        h.setSectionResizeMode(DESC, QHeaderView.ResizeMode.Stretch)
        h.setMinimumSectionSize(48)
        self._widths = {0: 158, 1: 112, ID_COL: 54, 4: 180}
        for col, width in self._widths.items():
            self.setColumnWidth(col, width)
        self.setItemDelegateForColumn(0, _FirstColumn(self))
        self.compact = compact
        if sortable:
            self.setSortingEnabled(True)
            h.setSortIndicator(0, Qt.SortOrder.DescendingOrder)
            h.setSortIndicatorShown(True)
            h.setSectionsClickable(True)
            h.sortIndicatorChanged.connect(self._keep_time_sort)
        if compact:  # narrow panes: the inspector shows category and source for the selected record
            self.setColumnHidden(1, True)
            self.setColumnHidden(4, True)
        self.selectionModel().currentRowChanged.connect(self._current_changed)
        self.setAccessibleName("Evidence records")

    # What happened comes first. Source, then Type, then the ID give way to it. The inspector shows all three.
    READABLE = 300
    READABLE_WITHOUT_ID = 170

    def resizeEvent(self, e) -> None:  # noqa: N802 - Qt override
        super().resizeEvent(e)
        self._fit_columns()

    def _fit_columns(self) -> None:
        room = self.viewport().width() - self._widths[0]
        with_id = not self.model().simple and room - self._widths[ID_COL] >= self.READABLE_WITHOUT_ID
        if self.isColumnHidden(ID_COL) == with_id:
            self.setColumnHidden(ID_COL, not with_id)
        if self.compact:
            return
        spare = room - self.READABLE - (self._widths[ID_COL] if with_id else 0)
        for col in (1, 4):
            shown = spare >= self._widths[col]
            if self.isColumnHidden(col) == shown:
                self.setColumnHidden(col, not shown)
            spare -= self._widths[col]

    def set_simple(self, simple: bool) -> None:
        """Simple mode hides the event ID column (search by ID still works) and uses plain wording."""
        self.model().set_simple(simple)
        self._widths[1] = 184 if simple else 112  # plain type names are longer
        self.setColumnWidth(1, self._widths[1])
        self._fit_columns()
        self.setAccessibleName("Activity" if simple else "Evidence records")

    def _keep_time_sort(self, column: int, order) -> None:
        """Only the Time column sorts; clicking another header must not move the arrow there."""
        if column != 0:
            model = self.model()
            newest = getattr(model, "newest_first", True)
            self.horizontalHeader().setSortIndicator(
                0, Qt.SortOrder.DescendingOrder if newest else Qt.SortOrder.AscendingOrder)

    def _current_changed(self, current: QModelIndex, _prev) -> None:
        model: EventListModel = self.model()  # type: ignore[assignment]
        self.event_selected.emit(model.event_at(current.row()) if current.isValid() else None)

    def selected_events(self) -> list[Event]:
        model: EventListModel = self.model()  # type: ignore[assignment]
        rows = sorted({i.row() for i in self.selectionModel().selectedRows()})
        return [e for e in (model.event_at(r) for r in rows) if e is not None]
