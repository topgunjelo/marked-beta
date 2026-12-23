"""Signal the monitor when a supported event arrives. Only the incremental query stores records."""

from __future__ import annotations

import logging
import sys
from collections import defaultdict
from collections.abc import Collection
from contextlib import ExitStack
from xml.etree import ElementTree as ET

from PySide6.QtCore import QObject, Signal

from app.forensics.collectors.eventlog import ERROR_NO_MORE_ITEMS, build_xpath
from app.forensics.sources import SOURCE_SPECS

if sys.platform == "win32":
    import win32event
    import win32evtlog
    from PySide6.QtCore import QWinEventNotifier
    from shiboken6 import VoidPtr

log = logging.getLogger(__name__)


def _channel_queries() -> dict[str, str]:
    # One subscription per channel. Separate Select elements keep each XPath within Windows' limit.
    selectors = defaultdict(list)
    for spec in SOURCE_SPECS:
        selectors[spec.channel].append(build_xpath(spec))
    queries = {}
    for channel, paths in selectors.items():
        root = ET.Element("QueryList")
        query = ET.SubElement(root, "Query", Id="0", Path=channel)
        for path in paths:
            ET.SubElement(query, "Select", Path=channel).text = path
        queries[channel] = ET.tostring(root, encoding="unicode")
    return queries


class EventLogWakeups(QObject):
    """Worker-thread pull subscriptions. Failed channels can rejoin at the next periodic check."""

    changed = Signal()

    def __init__(self, parent: QObject):
        super().__init__(parent)
        self._queries = _channel_queries()
        self._active: dict[str, ExitStack] = {}

    def refresh(self, skip: Collection[str] = ()) -> None:
        """Listen to every channel except the ones the owner has not turned on."""
        if sys.platform != "win32":
            return
        for channel, query in self._queries.items():
            if channel in skip:
                if channel in self._active:
                    self._active.pop(channel).close()
            elif channel not in self._active:
                try:
                    self._subscribe(channel, query)
                except Exception as exc:  # optional accelerator, including missing API or denied channel
                    log.debug("Subscription unavailable for %s (%s)", channel, type(exc).__name__)

    def _subscribe(self, channel: str, query: str) -> None:
        with ExitStack() as resources:
            # Auto-reset when the Qt notifier waits successfully. No Python callback on WinEvt threads.
            signal = win32event.CreateEvent(None, False, False, None)
            resources.callback(signal.Close)
            handle = win32evtlog.EvtSubscribe(
                channel, win32evtlog.EvtSubscribeToFutureEvents | win32evtlog.EvtSubscribeStrict,
                SignalEvent=signal, Query=query,
            )
            resources.callback(handle.Close)
            notifier = QWinEventNotifier(VoidPtr(int(signal)), self)
            resources.callback(notifier.deleteLater)
            resources.callback(notifier.setEnabled, False)

            def ready():
                if self._active.get(channel) is not subscription:
                    return
                try:
                    # Drain one batch per activation so a busy channel cannot starve stop or reconfigure.
                    events = win32evtlog.EvtNext(handle, 64, 0, 0)
                    for event in events:
                        event.Close()
                    if events:
                        win32event.SetEvent(signal)  # continue until EvtNext reports an empty queue
                        self.changed.emit()
                except Exception as exc:
                    if getattr(exc, "winerror", None) in (ERROR_NO_MORE_ITEMS, 1460):  # ERROR_TIMEOUT
                        return
                    self._active.pop(channel).close()
                    self.changed.emit()  # prompt a cursor catch-up on a stale or broken subscription

            notifier.activated.connect(ready)
            subscription = resources.pop_all()
            self._active[channel] = subscription

    def close(self) -> None:
        while self._active:
            _, resources = self._active.popitem()
            resources.close()
