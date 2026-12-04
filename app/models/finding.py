from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from app.core.timeutil import from_utc_iso, to_utc_iso
from app.models.event import Severity


@dataclass(slots=True)
class Finding:
    """A rule observation. Always traceable to the events that produced it."""

    rule_id: str
    rule_name: str
    title: str
    explanation: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    event_uids: list[str] = field(default_factory=list)
    limitations: str = ""
    review: str = ""  # suggested manual review step

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "title": self.title,
            "explanation": self.explanation,
            "severity": self.severity.value,
            "first_seen": to_utc_iso(self.first_seen),
            "last_seen": to_utc_iso(self.last_seen),
            "event_uids": list(self.event_uids),
            "limitations": self.limitations,
            "review": self.review,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Finding:
        return cls(
            rule_id=d["rule_id"],
            rule_name=d["rule_name"],
            title=d["title"],
            explanation=d["explanation"],
            severity=Severity(d["severity"]),
            first_seen=from_utc_iso(d["first_seen"]),
            last_seen=from_utc_iso(d["last_seen"]),
            event_uids=list(d.get("event_uids", [])),
            limitations=d.get("limitations", ""),
            review=d.get("review", ""),
        )
