"""Times this computer was locked, asleep or off, in words a person recognises, and a way to choose one."""

from __future__ import annotations

from datetime import datetime, timedelta

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QHBoxLayout, QMenu, QWidget

from app.core.timeutil import utc_now
from app.services.investigation import AwayPeriod
from app.ui.components.widgets import button

STATE = {"locked": "Locked", "asleep": "Asleep", "off": "Turned off"}


def day(moment: datetime, now: datetime) -> str:
    then, today = moment.astimezone(), now.astimezone().date()
    if then.date() == today:
        return "today"
    if then.date() == today - timedelta(days=1):
        return "yesterday"
    return f"{then:%d %b}" if then.year == today.year else f"{then:%d %b %Y}"


def length(span: timedelta) -> str:
    minutes = max(1, round(span.total_seconds() / 60))
    days, rest = divmod(minutes, 24 * 60)
    hours, minutes = divmod(rest, 60)
    parts = [(days, "d"), (hours, "h"), (minutes if not days else 0, "min")]
    return " ".join(f"{n} {unit}" for n, unit in parts if n)


def when(period: AwayPeriod, now: datetime | None = None) -> str:
    """'today 14:14 to 16:32', or both days when it ran past midnight."""
    now = now or utc_now()
    first, last = day(period.start, now), day(period.end, now)
    end = f"{period.end.astimezone():%H:%M}"
    return f"{first} {period.start.astimezone():%H:%M} to {end if first == last else f'{last} {end}'}"


def line(period: AwayPeriod, now: datetime | None = None) -> str:
    text = when(period, now)
    return f"{STATE[period.kind]} {text}  ({length(period.end - period.start)})"


class AwayChoices(QWidget):
    """One button that lists the recent times nobody could have been using this computer."""

    chosen = Signal(object, object)  # start, end

    def __init__(self, text: str, compact: bool = False, parent=None):
        super().__init__(parent)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        self.open_btn = button(text, compact=compact)
        self.menu = QMenu(self)
        self.open_btn.setMenu(self.menu)
        lay.addWidget(self.open_btn)
        self.set_periods([])

    def set_periods(self, periods: list[AwayPeriod]) -> None:
        self.menu.clear()
        for period in periods:
            action = self.menu.addAction(line(period))
            action.setToolTip(f"Recorded by {period.source}")
            action.triggered.connect(lambda _=False, p=period: self.chosen.emit(p.start, p.end))
        self.menu.setToolTipsVisible(True)
        self.setVisible(bool(periods))

    def show_choices(self) -> None:
        self.open_btn.showMenu()
