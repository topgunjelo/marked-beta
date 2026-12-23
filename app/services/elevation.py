"""Read the Security log once. Windows lets only an administrator do that, so one of these asks for permission:
Windows' own event log tool, which is on every computer, or the separately installed Marked Security Reader.
Marked's own code never runs with more rights."""
from __future__ import annotations

import ctypes
import os
import shutil
import struct
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

from app.core.paths import data_dir
from app.core.timeutil import to_utc_iso, utc_now, xpath_time
from app.forensics.collectors import eventlog
from app.forensics.normalization.normalizer import normalize
from app.forensics.parsers.event_xml import EventParseError, parse_event_xml
from app.forensics.sources import SECURITY, SOURCE_SPECS
from app.models.source import SourceState, SourceStatus
from app.services.preferences import Preferences
from app.storage.repository import EvidenceConflict, Repository

MAX_RECORD = 1024 * 1024
MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 5000
SPECS = tuple(s for s in SOURCE_SPECS if s.channel == SECURITY)
ALLOWED = {(s.provider, eid) for s in SPECS for eid in s.event_ids}
MAX_COPIED = 20_000  # newest first. A home computer writes a few hundred of these a day
WAIT_S = 300  # the permission window can stay open for a while
COPY_FOLDER, COPY_NAME = "security-copy-", "security.evtx"
NO_PERMISSION = "Windows did not get your permission, so nothing was read."


def _trusted_reader() -> Path:
    import win32security as sec
    from win32com.shell import shell, shellcon

    base = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_PROGRAM_FILES, None, 0))
    target = base / "Marked Security Reader" / "MarkedSecurityReader.exe"
    trusted = {"S-1-5-18", "S-1-5-32-544",
               "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
    # Reject user-controlled paths, inherited write access and ACL types we cannot evaluate.
    for p in (base, target.parent, target):
        if p.lstat().st_file_attributes & 0x400:
            raise PermissionError("The security reader path contains a link.")
        sd = sec.GetNamedSecurityInfo(str(p), sec.SE_FILE_OBJECT,
                                      sec.OWNER_SECURITY_INFORMATION | sec.DACL_SECURITY_INFORMATION)
        acl = sd.GetSecurityDescriptorDacl()
        if acl is None or sec.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) not in trusted:
            raise PermissionError("The security reader needs an administrator-owned installation.")
        for i in range(acl.GetAceCount()):
            (kind, flags), mask, *rest = acl.GetAce(i)
            if flags & 8 or kind == sec.ACCESS_DENIED_ACE_TYPE:  # inherit-only or deny
                continue
            if kind != sec.ACCESS_ALLOWED_ACE_TYPE:
                raise PermissionError("The security reader permissions could not be verified.")
            if mask & 0x500D0156 and sec.ConvertSidToStringSid(rest[-1]) not in trusted:
                raise PermissionError("The security reader location grants write access.")
    return target


def _frames(chunks: Iterator[bytes]) -> Iterator[str]:
    buf = bytearray()
    total = count = 0
    for chunk in chunks:
        total += len(chunk)
        if total > MAX_BYTES + 4 * MAX_RECORDS:
            raise ValueError("Security import exceeded its byte limit.")
        buf.extend(chunk)
        while len(buf) >= 4:
            n = struct.unpack_from("<I", buf)[0]
            if n < 2 or n % 2 or n > MAX_RECORD or count >= MAX_RECORDS:
                raise ValueError("Invalid Security record frame.")
            if len(buf) < n + 4:
                break
            yield buf[4:4+n].decode("utf-16le")
            del buf[:4+n]
            count += 1
    if buf:
        raise ValueError("The Security import was interrupted in a record.")


def _native_chunks(days: int) -> Iterator[bytes]:
    import pywintypes
    import win32api
    import win32con
    import win32event
    import win32file
    import win32pipe
    import win32process
    import win32security as sec
    from win32com.shell import shell, shellcon

    exe = _trusted_reader()
    nonce = uuid.uuid4().hex
    name = r"\\.\pipe\Marked-Security-" + nonce
    token = sec.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        sid = sec.ConvertSidToStringSid(sec.GetTokenInformation(token, sec.TokenUser)[0])
    finally:
        token.Close()
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sec.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f"D:P(A;;GA;;;{sid})(A;;GW;;;BA)", 1)
    pipe = win32pipe.CreateNamedPipe(name, win32pipe.PIPE_ACCESS_INBOUND | 0x80000,
                                     win32pipe.PIPE_NOWAIT | 8, 1, 0, 65536, 0, sa)
    proc = None
    try:
        result = shell.ShellExecuteEx(fMask=shellcon.SEE_MASK_NOCLOSEPROCESS, lpVerb="runas", lpFile=str(exe),
                                     lpParameters=f"{nonce} {os.getpid()} {days}", lpDirectory=str(exe.parent),
                                     nShow=win32con.SW_HIDE)
        proc = result["hProcess"]
        deadline = time.monotonic() + 120
        connected = False
        while time.monotonic() < deadline:
            if not connected:
                try:
                    win32pipe.ConnectNamedPipe(pipe, None)
                    connected = True
                except pywintypes.error as exc:
                    if exc.winerror == 535:
                        connected = True
                    elif exc.winerror != 536:
                        raise
                if connected:
                    client = ctypes.c_ulong()
                    ok = ctypes.windll.kernel32.GetNamedPipeClientProcessId(
                        ctypes.c_void_p(int(pipe)), ctypes.byref(client))
                    if not ok or client.value != win32process.GetProcessId(proc):
                        raise PermissionError("The Security reader connection could not be verified.")
            if connected:
                try:
                    _, data = win32file.ReadFile(pipe, 65536)
                    if data:
                        yield data
                        continue
                except pywintypes.error as exc:
                    if exc.winerror not in (109, 232, 233):
                        raise
            if win32event.WaitForSingleObject(proc, 0) == win32event.WAIT_OBJECT_0:
                # All remaining pipe bytes must be drained before reading the child's exit status.
                if connected:
                    try:
                        if win32pipe.PeekNamedPipe(pipe, 0)[1]:
                            continue
                    except pywintypes.error as exc:
                        if exc.winerror not in (109, 232, 233):
                            raise
                code = win32process.GetExitCodeProcess(proc)
                if code in (234, 299):
                    raise ValueError("The reader reached a limit or skipped an unreadable record.")
                if code or not connected:
                    raise OSError(f"Windows Security reader returned {code}.")
                return
            time.sleep(0.015)
        raise TimeoutError("Windows Security reader timed out.")
    finally:
        pipe.Close()
        if proc is not None:
            win32api.CloseHandle(proc)


def _windows_tool() -> Path:
    import win32api

    return Path(win32api.GetSystemDirectory(), "wevtutil.exe")  # from Windows itself, not from a variable


def _wanted(days: int) -> str:
    """The same records that Marked reads elsewhere, as one question."""
    from datetime import timedelta

    kinds = " or ".join(f"(Provider[@Name='{s.provider}'] and ({' or '.join(f'EventID={i}' for i in s.event_ids)}))"
                        for s in SPECS)
    return f"*[System[({kinds}) and TimeCreated[@SystemTime >= '{xpath_time(utc_now() - timedelta(days=days))}']]]"


def _wait(process, seconds: float) -> int | None:
    """The exit code, or None while it is still running."""
    import win32event
    import win32process

    if win32event.WaitForSingleObject(process, int(seconds * 1000)) != win32event.WAIT_OBJECT_0:
        return None
    return win32process.GetExitCodeProcess(process)


def remove_copies() -> None:
    """Only Marked's own temporary copies. One can stay behind when the computer turns off during a check."""
    for folder in data_dir().glob(COPY_FOLDER + "*"):
        if folder.is_dir() and not folder.is_symlink() and {p.name for p in folder.iterdir()} <= {COPY_NAME}:
            shutil.rmtree(folder, ignore_errors=True)


def _windows_copy(days: int) -> Iterator[str | eventlog.UnreadableRecord]:
    """Windows' own tool writes the wanted records to a file in Marked's folder. Its window asks the person first."""
    import pywintypes
    from win32com.shell import shell, shellcon

    remove_copies()
    folder = Path(tempfile.mkdtemp(prefix=COPY_FOLDER, dir=data_dir()))
    target, tool = folder / COPY_NAME, _windows_tool()
    try:
        try:
            process = shell.ShellExecuteEx(
                fMask=shellcon.SEE_MASK_NOCLOSEPROCESS | 0x100, lpVerb="runas", lpFile=str(tool),
                lpParameters=subprocess.list2cmdline(["epl", SECURITY, str(target), f"/q:{_wanted(days)}"]),
                lpDirectory=str(tool.parent), nShow=0)["hProcess"]
        except pywintypes.error as exc:
            raise PermissionError(NO_PERMISSION) from exc
        code = _wait(process, WAIT_S)
        if code is None:
            raise TimeoutError("Windows did not finish copying the sign-in records. Try again.")
        if code:
            raise OSError(f"Windows could not copy its sign-in records (code {code}).")
        for n, xml in enumerate(eventlog.read_entries(str(target), "*", MAX_COPIED + 1, True, file=True)):
            if n == MAX_COPIED:
                raise ValueError(f"Windows had more records than one check takes. The newest {MAX_COPIED:,} were saved.")
            yield xml
    finally:
        remove_copies()


def _read_current(days: int):
    from datetime import timedelta

    start = utc_now() - timedelta(days=days)
    for spec in SPECS:
        query = eventlog.build_xpath(spec, start=start)
        for idx, xml in enumerate(eventlog.read_entries(SECURITY, query, MAX_RECORDS + 1, True)):
            if idx == MAX_RECORDS:
                raise ValueError("The Security check reached its record limit.")
            yield xml


def check_import_access(repo: Repository) -> tuple[str, str]:
    """Who has to ask for permission: nobody (""), the installed "reader" or "windows". And a reason to stop first."""
    state, detail, oldest = eventlog.probe_channel(SECURITY)
    repo.save_source_status(SourceStatus("security", "Windows Security log", SECURITY, state, detail, oldest))
    if state in (SourceState.AVAILABLE, SourceState.EMPTY):
        return "", ""
    if state != SourceState.ACCESS_DENIED:
        return "", detail or "Windows sign-in history is unavailable. Check this source again later."
    try:
        _trusted_reader()
    except Exception:  # noqa: BLE001 - not installed, or not in a state to be trusted
        return "windows", ""
    return "reader", ""


def run_elevated_collection(repo: Repository, *, way: str = "") -> tuple[bool, str]:
    """Prefer current permissions. Ask for more only in the way the person agreed to. Record partial progress in
    the caller's database only."""
    days = max(1, min(365, int(Preferences(repo).get("lookback_days"))))
    batch = []
    total = signins = skipped = 0
    error = ""

    def flush():
        nonlocal total, signins, batch
        pending, batch = batch, []
        count = repo.insert_events(e for e in pending if e.event_id in (4624, 4625))
        signins += count
        total += count
        total += repo.insert_events(e for e in pending if e.event_id not in (4624, 4625))

    def consume(records):
        nonlocal skipped
        for xml in records:
            if isinstance(xml, eventlog.UnreadableRecord):
                skipped += 1
                continue
            try:
                p = parse_event_xml(xml)
                if p.channel != SECURITY or (p.provider, p.event_id) not in ALLOWED:
                    raise ValueError("Unexpected source in Security import.")
                e = normalize(p)
            except EventParseError:
                skipped += 1
                continue
            if e is not None:
                batch.append(e)
            if len(batch) >= 200:
                flush()

    try:
        try:
            consume(_read_current(days))
        except eventlog.EventLogUnavailable as exc:
            if exc.winerror != 5:
                raise
            if not way:
                raise PermissionError("Windows access changed. Check sign-in access again in Settings.") from exc
            consume(_windows_copy(days) if way == "windows" else _frames(_native_chunks(days)))
    except Exception as exc:
        error = "Windows verification was cancelled." if getattr(exc, "winerror", 0) == 1223 else str(exc)
    try:
        flush()
    except EvidenceConflict as exc:
        error = str(exc)
    repo.set_setting("last_admin_import", {
        "id": uuid.uuid4().hex, "finished_at": to_utc_iso(utc_now()), "new_signins": signins,
        "total": total, "security_error": error, "partial": bool(error or skipped),
    })
    return not error, error or f"Saved {signins:,} new sign-in records."
