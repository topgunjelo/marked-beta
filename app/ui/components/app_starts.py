"""Group reviewed process records while keeping each original accessible in the inspector."""

from __future__ import annotations

from collections import defaultdict
from pathlib import PureWindowsPath

from PySide6.QtWidgets import QComboBox, QVBoxLayout, QWidget

from app.core.text import visible
from app.core.timeutil import format_local
from app.forensics.sources import SECURITY, SECURITY_AUDITING, SYSMON
from app.models.event import Event
from app.services.investigation import InvestigationResult
from app.ui.components.widgets import ChoiceBox, button, label


def is_start(event: Event) -> bool:
    return (event.channel, event.provider, event.event_id) in (
        (SECURITY, SECURITY_AUDITING, 4688), (SYSMON, "Microsoft-Windows-Sysmon", 1),
    )


def group_starts(events: list[Event]) -> dict[tuple[str, ...], list[Event]]:
    groups = defaultdict(list)
    for event in events:
        if not is_start(event):
            continue
        f = event.fields
        if event.channel == SECURITY:
            path = f.get("NewProcessName")
            logon = f.get("TargetLogonId")
            if logon in (None, "", "-", "0x0"):
                logon = f.get("SubjectLogonId")
        else:
            path, logon = f.get("Image"), f.get("LogonId")
        key = (path or event.process_name or "Unknown executable", event.account or "Unknown account",
               logon or "unknown", f.get("TerminalSessionId") or f.get("SessionId") or "unknown", event.computer)
        groups[key].append(event)
    return dict(groups)


class AppStarts(QWidget):
    def __init__(self, result: InvestigationResult, show_records):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        groups = group_starts(result.events)
        expand = button(f"App starts ({len(groups):,} groups)", compact=True)
        expand.setCheckable(True)
        layout.addWidget(expand)
        body = QWidget()
        details = QVBoxLayout(body)
        details.setContentsMargins(0, 0, 0, 0)
        details.addWidget(label("An app can start automatically. Using an open window may leave no new start. "
                                "Two sources can record the same start.", "secondary", wrap=True))
        for c in result.coverage:
            if c.source_key in ("security", "sysmon") and c.state.value != "available":
                details.addWidget(label(f"{c.name} · {c.state.label}. {c.note}", "secondary", wrap=True))
        if not groups:
            details.addWidget(label("No app-start records were reviewed. Security process auditing or Sysmon "
                                    "process logging may be unavailable.", "secondary", wrap=True))
        else:
            picker = ChoiceBox()
            picker.setAccessibleName("App start groups")
            picker.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            keys = list(groups)
            for path, account, logon, session, computer in keys:
                picker.addItem(visible(f"{PureWindowsPath(path).name} · {account} · {path} · {logon} / {session} · {computer}"))
            details.addWidget(picker)
            summary = label("", "body", wrap=True, selectable=True)
            details.addWidget(summary)
            show = button("Show source records", compact=True)

            def selected(index):
                path, account, logon, session, computer = keys[index]
                records = groups[keys[index]]
                summary.setText(f"{path}\n{account} · {computer} · Logon {logon} · Session {session}\n"
                                f"{len(records):,} source records · {format_local(records[0].timestamp)} "
                                f"to {format_local(records[-1].timestamp)}")

            picker.currentIndexChanged.connect(selected)
            selected(0)
            show.clicked.connect(lambda: show_records(groups[keys[picker.currentIndex()]]))
            details.addWidget(show)
        layout.addWidget(body)
        body.hide()
        expand.toggled.connect(body.setVisible)
