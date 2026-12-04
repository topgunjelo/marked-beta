import hashlib

from app.forensics.normalization.normalizer import describe_usb_id, normalize
from app.forensics.parsers.event_xml import parse_event_xml
from app.models.event import Category, Severity
from tests.fixtures import BASE, event_xml, failed, logon, make, process


def norm(provider, event_id, data=None, **kw):
    return normalize(parse_event_xml(event_xml(provider, event_id, 7, BASE, data, **kw)))


def test_interactive_logon_is_not_background():
    e = logon(0, logon_type=2)
    assert e.category == Category.AUTHENTICATION and not e.background
    assert "interactive" in e.description and "FIXTURE\\alex" in e.description
    assert e.process_id == 0x2BC  # hex ProcessId is converted


def test_service_logon_is_background_not_a_person():
    e = logon(0, user="SYSTEM", logon_type=5)
    assert e.background
    assert "service" in e.description


def test_unlock_logon_is_a_session_event():
    assert logon(0, logon_type=7).category == Category.SESSION


def test_failed_logon_reason_from_substatus():
    e = failed(0, substatus="0xC000006A")
    assert e.severity == Severity.LOW
    assert "wrong password" in e.description


def test_process_creation_fields():
    e = process(0, r"C:\Users\alex\Downloads\tool.exe")
    assert e.category == Category.PROCESS
    assert e.process_name == "tool.exe" and e.process_id == 0x1A4
    assert e.account == "FIXTURE\\alex"


def test_non_usb_pnp_devices_are_out_of_scope():
    assert norm("Microsoft-Windows-Kernel-PnP", 400, {"DeviceInstanceId": r"PCI\VEN_8086&DEV_9A0B\3&1"}) is None
    assert norm("Microsoft-Windows-Kernel-PnP", 410, {"DeviceInstanceId": r"USB\ROOT_HUB30\4&2c4e"}) is None
    e = norm("Microsoft-Windows-Kernel-PnP", 410, {"DeviceInstanceId": r"USB\VID_0781&PID_5581\4C53"})
    assert e.category == Category.DEVICE and "VID 0781 / PID 5581" in e.description


def test_internal_disks_are_skipped_but_usb_storage_is_kept():
    assert norm("Microsoft-Windows-Partition", 1006, {"BusType": "17", "Model": "NVMe", "Capacity": "512"}) is None
    e = norm("Microsoft-Windows-Partition", 1006, {"BusType": "7", "Manufacturer": "SanDisk", "Model": "Ultra",
                                                   "Capacity": "32000000000"})
    assert "USB storage reported: SanDisk Ultra, 32.0 GB" == e.description
    e = norm("Microsoft-Windows-Partition", 1006, {"BusType": "7", "Model": "Ultra", "Capacity": "0"})
    assert "no capacity reported" in e.description


def test_usbstor_friendly_name():
    assert describe_usb_id(r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C53") == "USB storage 'SanDisk Ultra'"


def test_unexpected_shutdown_strips_direction_marks():
    e = norm("EventLog", 6008, unnamed=["\u200e11:33:58 PM", "\u200e11/\u200e12/\u200e2026"])
    assert e.description == "The previous shutdown at 11:33:58 PM on 11/12/2026 was unexpected"


def test_unknown_event_is_ignored():
    assert norm("Some-Provider", 1) is None


def test_hash_is_sha256_of_original_xml_and_uid_is_stable():
    e = make("Microsoft-Windows-Kernel-General", 12, 0, {"StartTime": "x"}, record_id=55)
    assert e.raw_event_hash == hashlib.sha256(e.raw_event.encode()).hexdigest()
    again = make("Microsoft-Windows-Kernel-General", 12, 0, {"StartTime": "x"}, record_id=55)
    assert again.event_uid == e.event_uid
    # after a log clear the record number restarts; a different time keeps the identity distinct
    later = make("Microsoft-Windows-Kernel-General", 12, 60, {"StartTime": "x"}, record_id=55)
    assert later.event_uid != e.event_uid
