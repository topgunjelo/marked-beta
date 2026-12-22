from dataclasses import replace
from datetime import timedelta

from app.services.research import compare_periods, lineage
from app.storage.repository import EventFilter
from tests.fixtures import BASE, boot, failed, make, usb


def launch(minute, guid, parent, pid, ppid):
    return make("Microsoft-Windows-Sysmon", 1, minute, {
        "ProcessGuid": guid, "ParentProcessGuid": parent, "ProcessId": str(pid),
        "ParentProcessId": str(ppid), "Image": rf"C:\Demo\p{pid}.exe",
        "ParentImage": rf"C:\Demo\p{ppid}.exe", "User": r"FIXTURE\alex"})


def test_sysmon_links_need_boot_unique_guid_pid_host_and_chronology(repo):
    a = "{11111111-1111-1111-1111-111111111111}"
    b = "{22222222-2222-2222-2222-222222222222}"
    parent = launch(1, a, "", 45, 5)
    child = launch(2, b, a, 50, 45)
    repo.insert_events([parent, child])
    assert not lineage(repo, child, None).uids
    repo.insert_events([boot(0)])
    assert lineage(repo, child, None).uids == [parent.event_uid]
    assert lineage(repo, parent, None).uids == [child.event_uid]
    case = repo.create_case("Child only", event_uids=[child.event_uid])
    assert not lineage(repo, child, case).uids
    repo.insert_events([replace(launch(1.2, a, "", 45, 5), computer="OTHER"),
                        launch(1.5, b, a, 52, 55), launch(3, a, "", 45, 5)])
    assert not lineage(repo, child, None).uids


def test_period_comparison_honours_filters_and_identical_device_scope(repo):
    drive = usb(1)
    second = usb(61)
    repo.insert_events([drive, failed(2), second, usb(63, instance=r"USBSTOR\Other\999")])
    scope = EventFilter(device_id=drive.fields["DeviceInstanceId"], computer=drive.computer)
    ranges = [(BASE + timedelta(hours=i), BASE + timedelta(hours=i+1)) for i in range(2)]
    counts = compare_periods(repo, scope, ranges)
    assert [sum(c.values()) for c in counts] == [1, 1]
    cid = repo.create_case("One device", event_uids=[second.event_uid])
    scoped = compare_periods(repo, replace(scope, case_id=cid), ranges)
    assert [sum(c.values()) for c in scoped] == [0, 1]


def test_updated_link_cancels_delete_and_case_cleanup_removes_copy_path(repo):
    event = failed(0)
    repo.insert_events([event])
    cid = repo.create_case("Original", event_uids=[event.event_uid])
    scope = repo.case_versions()
    repo.set_case_event_note(cid, event.event_uid, "Updated")
    assert scope != repo.case_versions()
    repo.set_setting("recovery_copy:" + cid, {"path": "Private destination"})
    repo.delete_case(cid)
    assert repo.get_setting("recovery_copy:" + cid) is None
