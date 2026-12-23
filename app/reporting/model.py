from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from app.forensics.chrome_history import CASE_KEY
from app.models.event import Event
from app.models.finding import Finding

LIMITATIONS = [
    "Marked reads records that Windows chose to keep. Missing records do not prove that nothing happened.",
    "Event logs have a maximum size; older records are overwritten and cannot be recovered by Marked.",
    "Several sources depend on audit policy, permissions or optional tools (Sysmon). Their absence is listed under evidence coverage.",
    "Findings come from documented rules and heuristics. They describe records worth reviewing, not conclusions about intent or identity.",
    "SHA-256 checksums show whether a retained record or exported file changed after Marked stored or wrote it. They are not a legal "
    "certification and do not establish a complete chain of custody.",
    "Timestamps come from the computer's clock. If the clock was wrong or changed, times will be wrong too.",
]

MAX_TIMELINE_ROWS = 1500


@dataclass(slots=True)
class ReportData:
    report_id: str
    title: str
    generated_at: datetime
    start: datetime | None
    end: datetime | None
    summary: list[str]
    coverage: list[dict]
    gaps: list[str]
    findings: list[Finding]
    events: list[Event]
    notes: str = ""
    case_id: str | None = None
    computer: str | None = None
    browser_visits: list[dict] = field(default_factory=list)
    event_notes: dict[str, str] = field(default_factory=dict)
    app_version: str = ""
    plain_summary: list[str] = field(default_factory=list)  # Simple mode only; printed at the top of the PDF
    scope_note: str = ""
    include_event_computers: bool = True  # Keep the preview choice even for direct CSV/JSON writers.
    computers_left_out: bool = False  # set by privacy.leave_out_computers, which replaces the names everywhere

    def __post_init__(self) -> None:
        # Case sources share storage with selected visits. Only the coverage
        # columns belong here. Visit details have their own opt-in field.
        columns = ("key", "name", "state", "note", "events")
        self.coverage = [
            {key: row[key] for key in columns if key in row}
            for row in self.coverage if row.get("key") != CASE_KEY
        ]

    def missing_references(self) -> list[str]:
        cited = {uid for finding in self.findings for uid in finding.event_uids}
        return sorted(cited.difference(event.event_uid for event in self.events))
