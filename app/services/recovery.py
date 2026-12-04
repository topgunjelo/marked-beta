"""Portable case recovery. Only authenticated, validated data enters a restore transaction."""

from __future__ import annotations

import base64
import binascii
import io
import json
import os
import re
import stat
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PureWindowsPath

from cryptography.fernet import Fernet, InvalidToken

from app import __version__
from app.core.timeutil import to_utc_iso, utc_now
from app.forensics.chrome_history import case_sources
from app.models.event import Category, Severity, sha256_text
from app.models.source import SourceState
from app.services.investigation import InvestigationResult
from app.storage.repository import Repository

SUFFIX = ".markedcopy"
LAST_BACKUP = "recovery_last_completed"
# Fernet authenticates an entire message in memory. Reject oversized inputs before decryption.
MAX_CLEAR = 64 * 1024 * 1024
MAX_TOKEN = 4 * ((MAX_CLEAR + 80) // 3 + 1)
MAX_LINE = 4 * 1024 * 1024
MAX_EVENTS = 100_000
EVENT_COLUMNS = (
    "event_uid", "source", "channel", "provider", "event_id", "record_id", "computer", "timestamp_utc",
    "timestamp_local", "category", "severity", "account", "process_id", "process_name", "description",
    "background", "fields_json", "raw_event", "raw_event_hash", "collected_at", "collector_version",
)
_EVENT_SQL = ", ".join(EVENT_COLUMNS)
_UID = re.compile(r"[0-9a-f]{32}")


class RecoveryError(ValueError):
    pass


def profile_continuity(repo: Repository, db_path: Path) -> str:
    """A separate local marker can warn of a replaced database. Its absence proves nothing."""
    marker = db_path.with_suffix(db_path.suffix + ".identity")
    identity = repo.get_setting("profile_identity")
    if not identity:
        identity = uuid.uuid4().hex
        repo.set_setting("profile_identity", identity)
    try:
        with marker.open("x", encoding="ascii") as stream:
            stream.write(identity)
        return ""
    except FileExistsError:
        try:
            with marker.open("rb") as stream:
                previous = stream.read(33)
        except OSError:
            previous = b""
        if previous == identity.encode("ascii"):
            return ""
        return ("A previous Marked profile marker differs from this database. The history may have been "
                "moved, reset or replaced. You can verify an independent copy and restore it as a case.")
    except OSError:
        return "Marked could not check the local profile marker. Continuity is unverified."


def backup_status(repo: Repository) -> str:
    completed = repo.get_setting(LAST_BACKUP)
    return (f"Last verified recovery copy: {completed} (UTC). Check that you still have the file and its key."
            if completed else "This profile has no recorded verified recovery copy.")


def new_key() -> str:
    return Fernet.generate_key().decode("ascii")


def _require(condition):
    if not condition:
        raise RecoveryError("The recovery copy has invalid or unsupported contents.")


def _object(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _load(data):
    return json.loads(data, object_pairs_hook=_object)


def _json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _text(value):
    _require(isinstance(value, str))
    value.encode("utf-8")  # SQLite and Qt require valid Unicode scalar values.


def _stamp(value, *, local=False):
    _text(value)
    stamp = datetime.fromisoformat(value)
    _require(stamp.tzinfo is not None and 1 < stamp.year < 9999)
    if not local:
        _require(to_utc_iso(stamp) == value)


def _keys(obj, names):
    _require(isinstance(obj, dict) and set(obj) == set(names))


def _strings(values):
    _require(isinstance(values, list))
    for value in values:
        _text(value)


def _validate_manifest(m):
    _keys(m, ("format", "version", "app_version", "captured", "case_id", "title", "start", "end",
              "created", "updated", "status", "notes", "summary", "findings", "sources", "gaps", "count"))
    _require(m["format"] == "Marked recovery" and type(m["version"]) is int and m["version"] == 1)
    _require(type(m["count"]) is int and 0 <= m["count"] <= MAX_EVENTS)
    _require(m["case_id"] is None or re.fullmatch(r"MK-[A-F0-9]{8}", m["case_id"]))
    _require(m["status"] in ("open", "closed"))
    for k in ("title", "notes", "summary", "app_version"):
        _text(m[k])
    for k in ("captured", "created", "updated"):
        _stamp(m[k])
    for k in ("start", "end"):
        if m[k] is not None:
            _stamp(m[k])
    _strings(m["gaps"])
    _require(isinstance(m["sources"], list) and isinstance(m["findings"], list))
    for source in m["sources"]:
        if source.get("key") == "approved_chrome_visits_v1":
            from app.forensics.chrome_history import SOURCE, _domain
            _keys(source, ("key", "visits"))
            _require(isinstance(source["visits"], list) and len(source["visits"]) <= 2000)
            for visit in source["visits"]:
                _keys(visit, ("timestamp_utc", "domain", "origin", "source"))
                _stamp(visit["timestamp_utc"])
                _require(visit["source"] == SOURCE and visit["origin"] in ("unknown", "synced", "local"))
                _text(visit["domain"])
                _require(_domain("https://" + visit["domain"]) == visit["domain"])
            continue
        _keys(source, ("key", "name", "state", "note", "events"))
        for k in ("key", "name", "note"):
            _text(source[k])
        SourceState(source["state"])
        _require(type(source["events"]) is int and source["events"] >= 0)
    for f in m["findings"]:
        _keys(f, ("rule_id", "rule_name", "title", "explanation", "severity", "first_seen", "last_seen",
                  "event_uids", "limitations", "review"))
        for k in ("rule_id", "rule_name", "title", "explanation", "limitations", "review"):
            _text(f[k])
        Severity(f["severity"])
        _stamp(f["first_seen"])
        _stamp(f["last_seen"])
        _strings(f["event_uids"])


def _validate_record(record):
    _keys(record, ("event", "link"))
    row = record["event"]
    _keys(row, EVENT_COLUMNS)
    for k in EVENT_COLUMNS:
        v = row[k]
        if k in ("record_id", "process_id", "account", "process_name", "collected_at") and v is None:
            continue
        if k in ("event_id", "record_id", "process_id", "background"):
            _require(type(v) is int and -(2**63) <= v < 2**63)
        else:
            _text(v)
    _require(_UID.fullmatch(row["event_uid"]) and row["background"] in (0, 1))
    _require(sha256_text(row["raw_event"]) == row["raw_event_hash"])
    Category(row["category"])
    Severity(row["severity"])
    _stamp(row["timestamp_utc"])
    _stamp(row["timestamp_local"], local=True)
    if row["collected_at"] is not None:
        _stamp(row["collected_at"])
    fields = _load(row["fields_json"])
    _require(isinstance(fields, dict))
    for name, value in fields.items():
        _text(name)
        _text(value)
    link = record["link"]
    if link is not None:
        _keys(link, ("note", "added_at"))
        _text(link["note"])
        _stamp(link["added_at"])


@dataclass
class Snapshot:
    manifest: dict
    records: dict[str, dict]


def snapshot(repo: Repository, *, case_id: str | None = None,
             investigation: InvestigationResult | None = None) -> Snapshot:
    """Freeze only the reviewed IDs, case metadata and evidence in one database read transaction."""
    now = to_utc_iso(utc_now())
    with repo.read_snapshot():
        if case_id is not None and investigation is None:
            case = repo.get_case(case_id)
            if case is None:
                raise RecoveryError("The selected case is unavailable.")
            if case.event_count > MAX_EVENTS:
                raise RecoveryError("Choose a smaller case to preserve.")
            links = {r["event_uid"]: {"added_at": r["added_at"], "note": r["note"]} for r in repo.conn.execute(
                "SELECT event_uid, added_at, note FROM case_events WHERE case_id=?", (case_id,))}
            start, end = case.investigation_start, case.investigation_end
            m = dict(title=case.title, notes=case.notes, status=case.status, summary=case.summary,
                     created=to_utc_iso(case.created_at), updated=to_utc_iso(case.updated_at),
                     sources=case.evidence_sources, gaps=case.coverage_gaps, findings=[f.to_dict() for f in case.findings])
        elif investigation is not None and case_id is None:
            r = investigation
            start, end = r.start, r.end
            links = {e.event_uid: {"added_at": now, "note": ""} for e in r.events}
            m = dict(title="Activity " + to_utc_iso(start), status="open", notes="", summary="\n".join(r.summary),
                     created=now, updated=now, sources=case_sources(r.evidence_sources(), r.browser_visits), gaps=[*r.gaps, *r.collection_notes],
                     findings=[f.to_dict() for f in r.findings])
        else:
            raise RecoveryError("Choose one case or reviewed investigation.")
        ids = set(links)
        for finding in m["findings"]:
            ids.update(finding["event_uids"])
        if len(ids) > MAX_EVENTS:
            raise RecoveryError("Choose a smaller case to preserve.")
        m.update(format="Marked recovery", version=1, app_version=__version__, captured=now, case_id=case_id,
                 start=to_utc_iso(start) if start else None, end=to_utc_iso(end) if end else None, count=len(ids))
        records = {}
        size = len(_line(m))
        for row in repo.conn.execute(f"SELECT {_EVENT_SQL} FROM events WHERE event_uid IN "
                                     "(SELECT value FROM json_each(?)) ORDER BY timestamp_utc, id", (_json(sorted(ids)),)):
            uid = row["event_uid"]
            record = {"event": dict(row), "link": links.get(uid)}
            size += len(_line(record))
            if size > MAX_CLEAR:
                raise RecoveryError("The recovery copy exceeds 64 MiB. Choose a smaller case or period.")
            records[uid] = record
        if len(records) != len(ids):
            raise RecoveryError("Some referenced records are missing from local history. A complete copy cannot be made.")
        if investigation is not None:
            for event in investigation.events:
                reviewed = event.to_row()
                stored = records[event.event_uid]["event"]
                if any(stored[k] != v for k, v in reviewed.items() if k not in ("raw_event", "timestamp_local")):
                    raise RecoveryError("A reviewed event has changed. Investigate the period again.")
        return Snapshot(m, records)


def _line(value):
    line = _json(value).encode("utf-8") + b"\n"
    if len(line) > MAX_LINE:
        raise RecoveryError("A record or its case metadata exceeds the 4 MiB recovery limit.")
    return line


def _decode(token, key):
    try:
        # Fernet accepts some noncanonical base64 spellings. Also reject trailing bytes and padding changes.
        _require(0 < len(token) <= MAX_TOKEN)
        if base64.urlsafe_b64encode(base64.b64decode(token, altchars=b"-_", validate=True)) != token:
            raise InvalidToken
        clear = Fernet(key).decrypt(token)
        _require(len(clear) <= MAX_CLEAR)
        records = {}
        stream = io.BytesIO(clear)

        def read_line():
            line = stream.readline(MAX_LINE + 1)
            _require(len(line) <= MAX_LINE and line.endswith(b"\n"))
            return _load(line.decode("utf-8"))

        m = read_line()
        _validate_manifest(m)
        for _ in range(m["count"]):
            record = read_line()
            _validate_record(record)
            uid = record["event"]["event_uid"]
            _require(uid not in records)
            records[uid] = record
        _require(not stream.read(1))
        for finding in m["findings"]:
            _require(all(uid in records for uid in finding["event_uids"]))
        return Snapshot(m, records)
    except (InvalidToken, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, binascii.Error):
        raise RecoveryError("Verification failed. Check the recovery key and the complete, supported package.") from None


def _path(path: Path, *, output=False):
    # Archive contents never supply a filesystem path. Reject Windows device names, ADS and redirects.
    win = PureWindowsPath(path)
    if (not path.is_absolute() or path.suffix.lower() != SUFFIX or ".." in path.parts
            or win.drive.startswith(("\\\\?", "\\\\.")) or any(
                part.endswith((".", " ")) or re.search(r'[<>:"|?*\x00-\x1f]', part)
                or re.fullmatch(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])(?: *\..*)?",
                                part, re.I) for part in win.parts if part != win.anchor)):
        raise RecoveryError("Choose a regular .markedcopy file at an absolute path.")
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise RecoveryError("Choose a folder without links or reparse points.")
    if output:
        if os.path.lexists(path):
            raise RecoveryError("Choose a new filename. A file already exists there.")
    else:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise RecoveryError("Choose a regular recovery file without links.")


def verify(path: Path, key: str) -> Snapshot:
    """Verify independently of any Marked database."""
    _path(path)
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_TOKEN)
        token = stream.read(info.st_size + 1)
        _require(len(token) == info.st_size)
    return _decode(token, key)


def preserve(repo: Repository, saved: Snapshot, path: Path, key: str) -> None:
    _path(path, output=True)
    clear = io.BytesIO(_line(saved.manifest))
    clear.seek(0, io.SEEK_END)
    for record in saved.records.values():
        clear.write(_line(record))
        if clear.tell() > MAX_CLEAR:
            raise RecoveryError("The recovery copy exceeds 64 MiB.")
    token = Fernet(key).encrypt(clear.getvalue())
    clear.close()
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".marked-", suffix=SUFFIX, delete=False) as f:
        temp = Path(f.name)
    try:
        with temp.open("r+b") as stream:
            stream.write(token)
            stream.flush()
            os.fsync(stream.fileno())
            stream.seek(0)
            if stream.read(len(token) + 1) != token:
                raise RecoveryError("The written copy could not be verified.")
        if verify(temp, key) != saved:
            raise RecoveryError("The written copy differs from the selected case.")
        if os.name == "nt":
            os.rename(temp, path)  # Windows rename fails if a destination already exists, including on FAT.
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)
    with repo._write_transaction():
        repo.set_setting(LAST_BACKUP, to_utc_iso(utc_now()))
        repo.record_action("preserve_copy", "verified")


def restore(repo: Repository, saved: Snapshot) -> str:
    """Use the same authenticated snapshot the owner previewed, even if the media changes."""
    m = saved.manifest
    case_id = "MK-" + uuid.uuid4().hex[:8].upper()
    conn = repo.conn
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("INSERT INTO cases (case_id,title,created_at,updated_at,investigation_start,investigation_end,"
                     "status,notes,summary,findings_json,evidence_sources_json,coverage_gaps_json) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                     (case_id, m["title"], m["created"], m["updated"], m["start"], m["end"], m["status"],
                      m["notes"], m["summary"], _json(m["findings"]), _json(m["sources"]), _json(m["gaps"])))
        for uid, record in saved.records.items():
            event = record["event"]
            current = conn.execute(f"SELECT {_EVENT_SQL} FROM events WHERE event_uid=?", (uid,)).fetchone()
            if current is None:
                conn.execute(f"INSERT INTO events ({_EVENT_SQL}) VALUES ({','.join(':'+k for k in EVENT_COLUMNS)})", event)
            elif dict(current) != event:
                raise RecoveryError("A local event with the same ID differs. Restore this copy in a clean profile.")
            link = record["link"]
            if link is not None:
                conn.execute("INSERT INTO case_events (case_id,event_uid,note,added_at) VALUES (?,?,?,?)",
                             (case_id, uid, link["note"], link["added_at"]))
        repo.record_action("restore_copy", "completed")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return case_id
