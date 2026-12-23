"""The normalized evidence record every collector produces."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from app.core.timeutil import from_utc_iso, to_local_iso, to_utc_iso


class Category(StrEnum):
    AUTHENTICATION = "authentication"
    SESSION = "session"  # logon/logoff/lock/unlock/connect/disconnect
    PROCESS = "process"
    DEVICE = "device"
    SYSTEM = "system"  # startup, shutdown, sleep, wake
    SERVICE = "service"
    AUDIT = "audit"  # log cleared
    NETWORK = "network"  # Sysmon 3, 22
    FILE = "file"  # Sysmon 11
    SOFTWARE = "software"  # programs and apps installed, updated or removed
    PROTECTION = "protection"  # Defender and the firewall
    SCRIPT = "script"  # PowerShell script text Windows recorded

    @property
    def label(self) -> str:
        return _CATEGORY_LABELS[self]


_CATEGORY_LABELS = {
    Category.AUTHENTICATION: "Authentication",
    Category.SESSION: "Sign-in & lock",
    Category.PROCESS: "Process",
    Category.DEVICE: "Device",
    Category.SYSTEM: "Power & startup",
    Category.SERVICE: "Service",
    Category.AUDIT: "Audit log",
    Category.NETWORK: "Network",
    Category.FILE: "File",
    Category.SOFTWARE: "Software",
    Category.PROTECTION: "Protection",
    Category.SCRIPT: "Script",
}


class Severity(StrEnum):
    """How much attention an event merits. Not a threat probability."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high"].index(self.value)

    @property
    def label(self) -> str:
        return {"info": "Info", "low": "Low", "medium": "Review", "high": "Important"}[self.value]


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class Event:
    source: str  # human source name, e.g. "Windows System log"
    channel: str  # Event Log channel, or a marked-internal channel name
    provider: str
    event_id: int
    record_id: int | None
    computer: str
    timestamp: datetime  # aware, UTC
    category: Category
    severity: Severity
    description: str
    raw_event: str
    account: str | None = None
    process_id: int | None = None
    process_name: str | None = None
    background: bool = False  # expected operating-system activity (service logons etc.)
    fields: dict[str, str] = field(default_factory=dict)  # parsed EventData/UserData
    collector_version: str = ""
    collected_at: datetime | None = None
    raw_event_hash: str = ""
    event_uid: str = ""

    def __post_init__(self) -> None:
        if not self.raw_event_hash:
            self.raw_event_hash = sha256_text(self.raw_event)
        if not self.event_uid:
            # Record IDs restart when a log is cleared, so the timestamp and provider are part of identity.
            key = f"{self.channel}|{self.provider}|{self.event_id}|{self.record_id}|{to_utc_iso(self.timestamp)}"
            if self.record_id is None:
                key += "|" + self.raw_event_hash
            self.event_uid = sha256_text(key)[:32]

    @property
    def timestamp_utc(self) -> str:
        return to_utc_iso(self.timestamp)

    @property
    def timestamp_local(self) -> str:
        return to_local_iso(self.timestamp)

    def to_row(self) -> dict:
        return {
            "event_uid": self.event_uid,
            "source": self.source,
            "channel": self.channel,
            "provider": self.provider,
            "event_id": self.event_id,
            "record_id": self.record_id,
            "computer": self.computer,
            "timestamp_utc": self.timestamp_utc,
            "timestamp_local": self.timestamp_local,
            "category": self.category.value,
            "severity": self.severity.value,
            "account": self.account,
            "process_id": self.process_id,
            "process_name": self.process_name,
            "description": self.description,
            "background": int(self.background),
            "fields_json": json.dumps(self.fields, ensure_ascii=False, sort_keys=True),
            "raw_event": self.raw_event,
            "raw_event_hash": self.raw_event_hash,
            "collected_at": to_utc_iso(self.collected_at) if self.collected_at else None,
            "collector_version": self.collector_version,
        }

    @classmethod
    def from_row(cls, row) -> Event:
        keys = row.keys()
        return cls(
            source=row["source"],
            channel=row["channel"],
            provider=row["provider"],
            event_id=row["event_id"],
            record_id=row["record_id"],
            computer=row["computer"],
            timestamp=from_utc_iso(row["timestamp_utc"]),
            category=Category(row["category"]),
            severity=Severity(row["severity"]),
            description=row["description"],
            raw_event=row["raw_event"] if "raw_event" in keys else "",
            account=row["account"],
            process_id=row["process_id"],
            process_name=row["process_name"],
            background=bool(row["background"]),
            fields=json.loads(row["fields_json"] or "{}"),
            collector_version=row["collector_version"] or "",
            collected_at=from_utc_iso(row["collected_at"]) if row["collected_at"] else None,
            raw_event_hash=row["raw_event_hash"],
            event_uid=row["event_uid"],
        )
