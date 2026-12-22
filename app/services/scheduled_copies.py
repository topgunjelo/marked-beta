"""Session-only, opt-in case copies. No key or destination is read from app settings."""
from __future__ import annotations

import stat
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from app.core.timeutil import to_utc_iso, utc_now
from app.services import recovery
from app.storage.repository import Repository


def _identity(folder: Path) -> tuple[int, int]:
    if not folder.is_absolute() or folder.drive.startswith("\\\\") or ".." in folder.parts:
        raise recovery.RecoveryError("Choose a local drive or attached removable storage.")
    try:
        for part in (folder, *folder.parents):
            info = part.lstat()
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
                raise recovery.RecoveryError("Choose an existing folder without links or redirects.")
        info = folder.stat()
    except OSError as exc:
        raise recovery.RecoveryError("The destination is unavailable. Reconnect it before resuming.") from exc
    if not info.st_ino:
        raise recovery.RecoveryError("Marked could not identify this folder. Choose another destination.")
    return info.st_dev, info.st_ino


@dataclass
class CopyPlan:
    case_id: str
    created: str
    destination: Path
    identity: tuple[int, int]
    key: str = field(repr=False)
    count: int = 0
    limit: int = 7

    @classmethod
    def prepare(cls, repo: Repository, source: Path, key: str, destination: Path) -> CopyPlan:
        saved = recovery.verify(source, key)
        cid = saved.manifest.get("case_id")
        case = repo.get_case(cid) if cid else None
        if not case or saved.manifest["created"] != to_utc_iso(case.created_at):
            raise recovery.RecoveryError("Choose a recovery copy made from an existing case in this profile.")
        return cls(cid, saved.manifest["created"], destination, _identity(destination), key)

    def write(self, repo: Repository) -> Path:
        if self.count >= self.limit:
            raise recovery.RecoveryError("The version limit was reached. Existing files are kept.")
        try:
            if _identity(self.destination) != self.identity:
                raise recovery.RecoveryError("The destination changed. Set up this schedule again.")
            saved = recovery.snapshot(repo, case_id=self.case_id)
            if saved.manifest["created"] != self.created:
                raise recovery.RecoveryError("The case changed identity. Choose it again.")
            stamp = utc_now().strftime("%Y%m%d-%H%M%SZ")
            path = self.destination / f"Marked-{stamp}-{uuid.uuid4().hex[:12]}{recovery.SUFFIX}"
            if _identity(self.destination) != self.identity:
                raise recovery.RecoveryError("The drive changed during preparation. Choose it again.")
        except (recovery.RecoveryError, OSError):
            recovery.record_copy_failure(repo, self.case_id)
            raise
        recovery.preserve(repo, saved, path, self.key)
        self.count += 1
        return path
