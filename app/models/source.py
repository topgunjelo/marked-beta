from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class SourceState(StrEnum):
    AVAILABLE = "available"
    EMPTY = "empty"  # readable, but holds no matching records
    ACCESS_DENIED = "access_denied"
    NOT_INSTALLED = "not_installed"  # channel does not exist (e.g. Sysmon)
    ERROR = "error"
    OFF = "off"  # read only when the owner asks for it
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return {
            "available": "Available",
            "empty": "No records",
            "access_denied": "Needs permission",
            "not_installed": "Not installed",
            "error": "Error",
            "off": "Turned off",
            "unknown": "Not checked",
        }[self.value]


@dataclass(slots=True)
class SourceStatus:
    key: str
    name: str
    channel: str
    state: SourceState
    detail: str = ""
    oldest_record: datetime | None = None  # earliest event the log still retains
    last_collected: datetime | None = None
    last_error: str = ""
    event_count: int = 0
