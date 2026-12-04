from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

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
