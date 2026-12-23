"""USB mass-storage devices Windows has recognised, from the USBSTOR registry key.

This is historical evidence that a device was recognised at some point. Windows keeps up to three dates
for each device and gives them to a normal account through its device property API: when it was first set
up, when it last arrived and when it last left. Each one is only the latest or the first of its kind, never
a list of every connection, and starting Windows with the drive plugged in counts as an arrival. A date that
Windows does not give stays empty.
"""

from __future__ import annotations

import ctypes
import logging
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.forensics.normalization.normalizer import describe_usb_id

log = logging.getLogger(__name__)

USBSTOR_KEY = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
CR_SUCCESS = 0
_LOCATE_PHANTOM = 1  # also finds devices that are not plugged in
_TYPE_FILETIME = 0x10
# DEVPKEY_Device_FirstInstallDate, LastArrivalDate and LastRemovalDate (devpkey.h)
_DATES = uuid.UUID("83da6326-97a6-4088-9453-a1923f573b29")
_FIRST_INSTALL, _LAST_ARRIVAL, _LAST_REMOVAL = 101, 102, 103


@dataclass(slots=True, frozen=True)
class RecognisedDevice:
    instance_id: str
    friendly_name: str
    connected_now: bool
    first_installed: datetime | None = None
    last_arrival: datetime | None = None
    last_removal: datetime | None = None


class _PropertyKey(ctypes.Structure):
    _fields_ = [("category", ctypes.c_ubyte * 16), ("pid", ctypes.c_uint32)]


def from_filetime(value: int) -> datetime | None:
    """Windows counts from 1601 in units of 100 ns. 0 means no date."""
    try:
        return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=value // 10) if value > 0 else None
    except OverflowError:
        return None


def _dates(instance_id: str) -> tuple[datetime | None, datetime | None, datetime | None]:
    """(first set up, last arrived, last left) as Windows gives them to this account."""
    try:
        cfgmgr = ctypes.windll.cfgmgr32
        devinst = ctypes.c_uint32()
        if cfgmgr.CM_Locate_DevNodeW(ctypes.byref(devinst), ctypes.c_wchar_p(instance_id), _LOCATE_PHANTOM) != CR_SUCCESS:
            return None, None, None
        found = []
        for pid in (_FIRST_INSTALL, _LAST_ARRIVAL, _LAST_REMOVAL):
            key = _PropertyKey((ctypes.c_ubyte * 16)(*_DATES.bytes_le), pid)
            kind, value, size = ctypes.c_uint32(), ctypes.c_uint64(), ctypes.c_uint32(8)
            answer = cfgmgr.CM_Get_DevNode_PropertyW(
                devinst, ctypes.byref(key), ctypes.byref(kind), ctypes.byref(value), ctypes.byref(size), 0)
            found.append(from_filetime(value.value) if answer == CR_SUCCESS and kind.value == _TYPE_FILETIME else None)
        return found[0], found[1], found[2]
    except (AttributeError, OSError):
        return None, None, None


def _is_present(instance_id: str) -> bool:
    """True when the device node exists right now (CM_LOCATE_DEVNODE_NORMAL excludes phantoms)."""
    try:
        cfgmgr = ctypes.windll.cfgmgr32
        devinst = ctypes.c_uint32()
        return cfgmgr.CM_Locate_DevNodeW(ctypes.byref(devinst), ctypes.c_wchar_p(instance_id), 0) == CR_SUCCESS
    except (AttributeError, OSError):
        return False


def recognised_usb_storage() -> tuple[list[RecognisedDevice], str]:
    """Return (devices, error message). An error message means the list may be incomplete."""
    if sys.platform != "win32":
        return [], "USB registry evidence is only available on Windows."
    import winreg

    devices: list[RecognisedDevice] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY)
    except FileNotFoundError:
        return [], ""  # no USB storage has ever been recognised
    except OSError as exc:
        return [], f"Marked could not read the USB storage registry key: {exc.strerror or exc}"
    with root:
        for i in range(winreg.QueryInfoKey(root)[0]):
            device_class = winreg.EnumKey(root, i)
            try:
                with winreg.OpenKey(root, device_class) as class_key:
                    for j in range(winreg.QueryInfoKey(class_key)[0]):
                        instance = winreg.EnumKey(class_key, j)
                        instance_id = f"USBSTOR\\{device_class}\\{instance}"
                        try:
                            with winreg.OpenKey(class_key, instance) as inst_key:
                                name = winreg.QueryValueEx(inst_key, "FriendlyName")[0]
                        except OSError:
                            name = describe_usb_id(instance_id)
                        devices.append(RecognisedDevice(instance_id, str(name), _is_present(instance_id),
                                                        *_dates(instance_id)))
            except OSError as exc:
                log.warning("Skipping USBSTOR entry %s: %s", device_class, exc)
    devices.sort(key=lambda d: (not d.connected_now, -(d.last_arrival.timestamp() if d.last_arrival else 0),
                                d.friendly_name.lower()))
    return devices, ""
