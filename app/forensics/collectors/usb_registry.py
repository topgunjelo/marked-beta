"""USB mass-storage devices Windows has recognised, from the USBSTOR registry key.

This is historical evidence that a device was recognised at some point. The key's subkeys do not
carry reliable per-connection timestamps readable without SYSTEM rights, so Marked shows no dates
for these entries rather than guessing.
"""

from __future__ import annotations

import ctypes
import logging
import sys
from dataclasses import dataclass

from app.forensics.normalization.normalizer import describe_usb_id

log = logging.getLogger(__name__)

USBSTOR_KEY = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
CR_SUCCESS = 0


@dataclass(slots=True, frozen=True)
class RecognisedDevice:
    instance_id: str
    friendly_name: str
    connected_now: bool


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
                        devices.append(RecognisedDevice(instance_id, str(name), _is_present(instance_id)))
            except OSError as exc:
                log.warning("Skipping USBSTOR entry %s: %s", device_class, exc)
    devices.sort(key=lambda d: (not d.connected_now, d.friendly_name.lower()))
    return devices, ""
