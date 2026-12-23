"""Fresh current-user verification for a desktop HWND. Credentials stay in Windows.

Windows 10 maintenance design: a separately packaged, signed UWP broker can call
UserConsentVerifier.RequestVerificationAsync from its own foreground window. Bind
its reply to the calling user's SID, authenticated package identity, random nonce,
action digest and deadline. Consume the reply once in the ordinary Marked process.
Until that broker is shipped and tested, older desktops deny protected actions.
"""

from __future__ import annotations

import ctypes as ct
import sys
import time
import uuid
from contextlib import ExitStack
from enum import Enum


class Verification(Enum):
    VERIFIED = "verified"
    CANCELLED = "Windows verification was cancelled."
    TIMEOUT = "Windows verification timed out."
    UNSUPPORTED = "Desktop owner verification requires Windows build 22000 or later."
    NO_DEVICE = "Windows could not find a verification device. Check Windows sign-in options."
    NOT_ENROLLED = "Set up Windows Hello in Windows Settings → Accounts → Sign-in options and try again."
    DISABLED = "Windows policy has disabled owner verification."
    BUSY = "Windows verification is busy. Try again."
    EXHAUSTED = "Windows declined verification after too many attempts."
    FAILED = "Windows could not verify the owner."


_RESULTS = (Verification.VERIFIED, Verification.NO_DEVICE, Verification.NOT_ENROLLED,
            Verification.DISABLED, Verification.BUSY, Verification.EXHAUSTED, Verification.CANCELLED)


def verify(hwnd: int, message: str) -> Verification:
    if sys.platform != "win32" or sys.getwindowsversion().build < 22000:
        return Verification.UNSUPPORTED
    if not hwnd:
        return Verification.FAILED
    try:
        from app.core.problems import during_windows_hello

        with during_windows_hello():
            return _request(hwnd, message)
    except Exception:
        # Missing interop, failed HRESULTs and unexpected ABI results all deny.
        return Verification.FAILED


def _method(interface, slot, result_type, *argtypes):
    """Bind a Windows SDK COM vtable method including its implicit this pointer."""
    table = ct.cast(interface, ct.POINTER(ct.POINTER(ct.c_void_p))).contents
    prototype = ct.WINFUNCTYPE(result_type, ct.c_void_p, *argtypes)
    return prototype(table[slot])


def _check(hr):
    if hr < 0:
        raise OSError(f"Windows verification HRESULT 0x{hr & 0xffffffff:08x}")


def _request(hwnd: int, message: str) -> Verification:
    from PySide6.QtCore import QCoreApplication, QEventLoop

    ptr, out = ct.c_void_p, ct.byref
    runtime = ct.WinDLL("combase", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    # All pointers passed below are explicitly typed, including 64-bit HWNDs.
    deadline = time.monotonic() + 60
    with ExitStack() as cleanup:
        hr = runtime.RoInitialize(0)  # RO_INIT_SINGLETHREADED on Qt's UI thread
        if hr != -2147417850:  # RPC_E_CHANGED_MODE means COM already uses the other apartment model
            _check(hr)
            cleanup.callback(runtime.RoUninitialize)

        def string(value):
            handle = ptr()
            _check(runtime.WindowsCreateString(ct.c_wchar_p(value), len(value.encode("utf-16-le")) // 2,
                                               out(handle)))
            cleanup.callback(runtime.WindowsDeleteString, handle)
            return handle

        def iid(value):
            return ct.create_string_buffer(uuid.UUID(value).bytes_le, 16)

        def owned(interface):
            if not interface.value:
                raise OSError("Missing Windows interface")
            cleanup.callback(_method(interface, 2, ct.c_ulong), interface)  # IUnknown.Release
            return interface

        factory = ptr()
        _check(runtime.RoGetActivationFactory(string("Windows.Security.Credentials.UI.UserConsentVerifier"),
                                              iid("39e050c3-4e74-441a-8dc0-b81104df949c"), out(factory)))
        owned(factory)
        operation = ptr()
        request = _method(factory, 6, ct.c_long, ptr, ptr, ptr, ct.POINTER(ptr))
        _check(request(factory, ptr(hwnd), string(message), iid("fd596ffd-2318-558f-9dbe-d21df43764a5"),
                       out(operation)))
        owned(operation)
        info = ptr()
        query = _method(operation, 0, ct.c_long, ptr, ct.POINTER(ptr))
        _check(query(operation, iid("00000036-0000-0000-c000-000000000046"), out(info)))  # IAsyncInfo
        owned(info)
        status = ct.c_int()
        get_status = _method(info, 7, ct.c_long, ct.POINTER(ct.c_int))
        while time.monotonic() < deadline:
            _check(get_status(info, out(status)))
            if status.value == 1:  # AsyncStatus.Completed
                result = ct.c_int(-1)
                _check(_method(operation, 8, ct.c_long, ct.POINTER(ct.c_int))(operation, out(result)))
                if time.monotonic() >= deadline:
                    return Verification.TIMEOUT
                return _RESULTS[result.value] if 0 <= result.value < len(_RESULTS) else Verification.FAILED
            if status.value != 0:
                return Verification.CANCELLED if status.value == 2 else Verification.FAILED
            QCoreApplication.processEvents(QEventLoop.ProcessEventsFlag.ExcludeUserInputEvents, 25)
            time.sleep(0.025)
        _method(info, 9, ct.c_long)(info)  # IAsyncInfo.Cancel; a late completion grants nothing
        return Verification.TIMEOUT
