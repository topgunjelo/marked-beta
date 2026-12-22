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
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PureWindowsPath

from cryptography.fernet import Fernet, InvalidToken

from app import __version__
from app.core.timeutil import to_utc_iso, utc_now
from app.forensics.chrome_history import case_sources
from app.models.event import Category, Severity, sha256_text
from app.models.source import SourceState
from app.services.investigation import InvestigationResult
from app.storage.repository import ACQUISITION_FIELDS, Repository, same_evidence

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


def _case_metadata(case):
    return dict(title=case.title, notes=case.notes, status=case.status, summary=case.summary,
                created=to_utc_iso(case.created_at), updated=to_utc_iso(case.updated_at),
                start=to_utc_iso(case.investigation_start) if case.investigation_start else None,
                end=to_utc_iso(case.investigation_end) if case.investigation_end else None,
                sources=case.evidence_sources, gaps=case.coverage_gaps, findings=[f.to_dict() for f in case.findings])


def _case_links(repo, case_id):
    return {r["event_uid"]: {"added_at": r["added_at"], "note": r["note"]} for r in repo.conn.execute(
        "SELECT event_uid, added_at, note FROM case_events WHERE case_id=?", (case_id,))}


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
            links = _case_links(repo, case_id)
            m = _case_metadata(case)
        elif investigation is not None and case_id is None:
            r = investigation
            start, end = r.start, r.end
            links = {e.event_uid: {"added_at": now, "note": ""} for e in r.events}
            m = dict(title="Activity " + to_utc_iso(start), status="open", notes="", summary="\n".join(r.summary),
                     start=to_utc_iso(start) if start else None, end=to_utc_iso(end) if end else None,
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
                 count=len(ids))
        records = {}
        acquisitions = repo.case_acquisitions(case_id) if case_id else {}
        size = len(_line(m))
        for row in repo.conn.execute(f"SELECT {_EVENT_SQL} FROM events WHERE event_uid IN "
                                     "(SELECT value FROM json_each(?)) ORDER BY timestamp_utc, id", (_json(sorted(ids)),)):
            uid = row["event_uid"]
            record = {"event": {**row, **acquisitions.get(uid, {})}, "link": links.get(uid)}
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


def _write_copy(saved: Snapshot, path: Path, key: str) -> None:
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


@dataclass
class CopyHealth:
    verified: str | None = None
    failed: str | None = None
    path: Path | None = None
    changes: list[str] = field(default_factory=list)


_CASE_FIELDS = {"title": "title", "status": "status", "notes": "case notes", "summary": "summary",
                "sources": "sources", "gaps": "coverage gaps", "findings": "findings",
                "start": "period start", "end": "period end"}


def _fingerprints(metadata, links):
    # Compare actual contents, including edits that don't update cases.updated_at.
    result = {name: sha256_text(_json(metadata[k])) for k, name in _CASE_FIELDS.items()}
    ordered = sorted(links.items())
    result["linked records"] = sha256_text(_json([(uid, link["added_at"]) for uid, link in ordered]))
    result["record notes"] = sha256_text(_json([(uid, link["note"]) for uid, link in ordered if link["note"]]))
    return result


def copy_health(repo: Repository, case_id: str) -> CopyHealth:
    """Compare case edits locally. Only a separate verification checks the encrypted evidence."""
    with repo.read_snapshot():
        info = repo.get_setting(f"recovery_copy:{case_id}") or {}
        health = CopyHealth(failed=info.get("failed"))
        if not info.get("verified"):
            return health
        case = repo.get_case(case_id)
        if not case:
            raise RecoveryError("The selected case is unavailable.")
        health.verified = info["verified"]
        health.path = Path(info["path"])
        links = _case_links(repo, case_id)
        current = _fingerprints(_case_metadata(case), links)
        health.changes = [name for name, digest in current.items() if info["fingerprints"].get(name) != digest]
        ids = set(links)
        for finding in case.findings:
            ids.update(finding.event_uids)
        available = repo.conn.execute(
            "SELECT count(*) FROM events WHERE event_uid IN (SELECT value FROM json_each(?))",
            (_json(list(ids)),)).fetchone()[0]
        if available < len(ids):
            health.changes.append(f"{len(ids) - available:,} missing locally")
        return health


def destination_status(path: Path) -> str:
    """Explicit, metadata-only probe. Never trust a filename as proof of recoverability."""
    try:
        _path(path)
    except FileNotFoundError as exc:
        if exc.filename and Path(exc.filename) == path:
            return "Copy missing from the saved folder."
        return "Destination unavailable. Reconnect the drive or check the folder."
    except (OSError, RecoveryError):
        return "Destination unavailable. Check the folder and file permissions."
    return "File found. Use Verify or restore with your saved key to check its contents."


def record_copy_failure(repo: Repository, case_id: str | None) -> None:
    """Keep the last good destination and fingerprints even if a retry fails."""
    with repo._write_transaction():
        if case_id and repo.conn.execute("SELECT 1 FROM cases WHERE case_id=?", (case_id,)).fetchone():
            name = f"recovery_copy:{case_id}"
            info = repo.get_setting(name) or {}
            info["failed"] = to_utc_iso(utc_now())
            repo.set_setting(name, info)
        repo.record_action("preserve_copy", "failed")


def preserve(repo: Repository, saved: Snapshot, path: Path, key: str) -> None:
    case_id = saved.manifest["case_id"]
    try:
        _write_copy(saved, path, key)
    except Exception:
        record_copy_failure(repo, case_id)
        raise
    if case_id:
        links = {uid: r["link"] for uid, r in saved.records.items() if r["link"] is not None}
        fingerprints = _fingerprints(saved.manifest, links)
    with repo._write_transaction():
        now = to_utc_iso(utc_now())
        if case_id and repo.conn.execute("SELECT 1 FROM cases WHERE case_id=?", (case_id,)).fetchone():
            repo.set_setting(f"recovery_copy:{case_id}", dict(verified=now, path=str(path), fingerprints=fingerprints))
        repo.set_setting(LAST_BACKUP, now)
        repo.record_action("preserve_copy", "verified")


def report_receipts(repo: Repository, case_id: str) -> dict[str, tuple[str, Path]]:
    """Use the digest recorded at export and keep the receipt outside its report folder."""
    receipts = {}
    for row in repo.conn.execute("SELECT report_id, folder, files_json FROM reports "
                                 "WHERE case_id=? ORDER BY created_at DESC", (case_id,)):
        files = json.loads(row["files_json"])
        digest = next((f.get("sha256") for f in files if f.get("name") == "SHA256SUMS.txt"), None)
        if digest:
            receipts[row["report_id"]] = (digest, Path(row["folder"]))
    return receipts


@dataclass
class Comparison:
    exact: int
    recollected: list[str]
    conflicts: list[str]
    missing: list[str]
    additional: int
    details: list[str] = field(default_factory=list)
    note_changes: int = 0
    missing_links: int = 0
    case_unavailable: bool = False

    def detail(self, text):
        # Bound the native dialog even on a completely empty target profile.
        if len(self.details) < 300:
            self.details.append(text)
        elif len(self.details) == 300:
            self.details.append("Showing the first 300 details. Counts include all records.")


def _display(value):
    if isinstance(value, str) and len(value) > 160:
        value = value[:160] + "…"
    return _json(value)[:300]


def _difference(label, old, current):
    return f"{label} · copy {_display(old)} → here {_display(current)}"


def _record_differences(result, uid, event, row):
    if len(result.details) > 300:
        return
    result.detail(f"Different evidence · {uid} · {event['computer'][:80]}")
    if event["raw_event"] != row["raw_event"]:
        result.detail("Original source bytes differ (SHA-256) · "
                      f"copy {event['raw_event_hash']} → here {sha256_text(row['raw_event'])}")
    for key in EVENT_COLUMNS:
        if key in (*ACQUISITION_FIELDS, "raw_event", "fields_json") or event[key] == row[key]:
            continue
        result.detail(_difference(key, event[key], row[key]))
    if event["fields_json"] != row["fields_json"]:
        before = _load(event["fields_json"])
        try:
            after = _load(row["fields_json"])
            _require(isinstance(after, dict))
        except (ValueError, TypeError, RecursionError):
            result.detail("Local parsed fields are unreadable.")
            return
        if before == after:
            result.detail("Parsed values match but their stored JSON differs.")
        for name in sorted(before.keys() | after.keys()):
            if len(result.details) > 300:
                break
            if name not in before or name not in after or before[name] != after[name]:
                result.detail(_difference(f"Parsed field {_display(name)}", before.get(name), after.get(name)))


def _compare_case(repo, saved, result):
    m = saved.manifest
    case = repo.get_case(m["case_id"])
    if not case or to_utc_iso(case.created_at) != m["created"]:
        result.case_unavailable = True
        result.detail("No matching case here. Case notes and links cannot be compared.")
        return
    current = _case_metadata(case)
    for key, label in _CASE_FIELDS.items():
        if m[key] != current[key]:
            if key == "notes":
                result.note_changes += 1
            if key in ("sources", "findings", "gaps"):
                result.detail(f"{label.capitalize()} differ · copy {len(m[key])} → here {len(current[key])}")
            else:
                result.detail(_difference(label.capitalize(), m[key], current[key]))
    links = _case_links(repo, case.case_id)
    old_links = {uid for uid, record in saved.records.items() if record["link"] is not None}
    lost = old_links - links.keys()
    result.missing_links = len(lost)
    for uid in sorted(lost)[:301]:
        result.detail(f"Missing case link · {uid}")
    for uid in old_links & links.keys():
        old = saved.records[uid]["link"]["note"]
        if old != links[uid]["note"]:
            result.note_changes += 1
            result.detail(_difference(f"Record note · {uid}", old, links[uid]["note"]))
    cited = {uid for f in case.findings for uid in f.event_uids}
    original = {uid for f in m["findings"] for uid in f["event_uids"]}
    for uid in sorted(original - cited)[:301]:
        result.detail(f"Missing finding reference · {uid}")
    for uid in sorted((links.keys() - old_links) & saved.records.keys())[:301]:
        result.detail(f"New case link to a supporting record · {uid}")
    extra = (links.keys() | cited) - saved.records.keys()
    result.additional = len(extra)
    for uid in sorted(extra)[:301]:
        result.detail(f"Additional case reference · {uid}")


def compare(repo: Repository, saved: Snapshot) -> Comparison:
    """Compare against the current store without treating a new acquisition as a content change."""
    result = Comparison(0, [], [], [], 0)
    m = saved.manifest
    with repo.read_snapshot():
        if m["case_id"]:
            _compare_case(repo, saved, result)
        ids = _json(list(saved.records))
        absent = set(saved.records)
        for row in repo.conn.execute(f"SELECT {_EVENT_SQL} FROM events WHERE event_uid IN "
                                     "(SELECT value FROM json_each(?))", (ids,)):
            uid = row["event_uid"]
            absent.remove(uid)
            event = saved.records[uid]["event"]
            if not same_evidence(row, event):
                result.conflicts.append(uid)
                _record_differences(result, uid, event, row)
            elif any(row[k] != event[k] for k in ACQUISITION_FIELDS):
                result.recollected.append(uid)
                fields = ", ".join(k for k in ACQUISITION_FIELDS if row[k] != event[k])
                result.detail(f"Collection details differ · {uid} · {fields}")
            else:
                result.exact += 1
        result.missing = [uid for uid in saved.records if uid in absent]
        for uid in result.missing[:301]:
            result.detail(f"Missing from this profile · {uid} · {saved.records[uid]['event']['computer'][:80]}")
        if not m["case_id"] and m["start"] and m["end"]:
            scope = (" FROM events WHERE restored_only=0 AND timestamp_utc BETWEEN ? AND ? "
                     "AND event_uid NOT IN (SELECT value FROM json_each(?))")
            args = (m["start"], m["end"], ids)
            result.additional = repo.conn.execute("SELECT COUNT(*)" + scope, args).fetchone()[0]
            if result.additional:
                for row in repo.conn.execute("SELECT event_uid, computer" + scope + " LIMIT 301", args):
                    result.detail(f"Additional in this period · {row[0]} · {row[1][:80]}")
    return result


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
                conn.execute(f"INSERT INTO events ({_EVENT_SQL}, restored_only) "
                             f"VALUES ({','.join(':'+k for k in EVENT_COLUMNS)}, 1)", event)
            elif not same_evidence(current, event):
                raise RecoveryError("A local event with the same ID differs. Restore this copy in a clean profile.")
            conn.execute("INSERT INTO case_acquisitions(case_id,event_uid,collected_at,collector_version,timestamp_local) "
                         "VALUES (?,?,?,?,?)", (case_id, uid, event["collected_at"], event["collector_version"],
                                                event["timestamp_local"]))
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
