from pathlib import Path

import pytest

from app.services import recovery
from app.services.scheduled_copies import CopyPlan
from tests.fixtures import failed


@pytest.fixture
def seed(repo, tmp_path):
    event = failed(1)
    repo.insert_events([event])
    cid = repo.create_case("Synthetic case", event_uids=[event.event_uid])
    path = tmp_path / "manual.markedcopy"
    key = recovery.new_key()
    recovery.preserve(repo, recovery.snapshot(repo, case_id=cid), path, key)
    return cid, path, key


def test_only_manual_case_key_works_and_versions_are_independent(repo, seed, tmp_path):
    cid, path, key = seed
    with pytest.raises(recovery.RecoveryError):
        CopyPlan.prepare(repo, path, recovery.new_key(), tmp_path)
    plan = CopyPlan.prepare(repo, path, key, tmp_path)
    assert plan.case_id == cid and key not in repr(plan)
    repo.update_case(cid, notes="First revision")
    first = plan.write(repo)
    repo.update_case(cid, notes="Second revision")
    second = plan.write(repo)
    assert first != second and first != path
    assert recovery.verify(first, key).manifest["notes"] == "First revision"
    assert recovery.verify(second, key).manifest["notes"] == "Second revision"
    assert recovery.verify(path, key).manifest["notes"] == ""
    assert all(key not in row[0] for row in repo.conn.execute("SELECT value FROM settings"))
    repo.delete_case(cid)
    with pytest.raises(recovery.RecoveryError):
        plan.write(repo)
    assert len(list(tmp_path.glob("*.markedcopy"))) == 3


def test_destination_disappears_or_is_replaced_and_full_disk(repo, seed, tmp_path, monkeypatch):
    _, path, key = seed
    target = tmp_path / "media"
    target.mkdir()
    plan = CopyPlan.prepare(repo, path, key, target)
    earlier = plan.write(repo)
    target.rename(tmp_path / "offline")
    with pytest.raises(recovery.RecoveryError):
        plan.write(repo)
    assert not target.exists()
    status = repo.get_setting(f"recovery_copy:{plan.case_id}")
    assert status["failed"] and status["path"] == str(earlier)
    target.mkdir()
    with pytest.raises(recovery.RecoveryError):
        plan.write(repo)
    assert not list(target.iterdir())
    target.rmdir()
    (tmp_path / "offline").rename(target)
    def full(*_args):
        raise OSError(28, "disk full")
    monkeypatch.setattr(recovery.os, "fsync", full)
    with pytest.raises(OSError):
        plan.write(repo)
    assert list(target.iterdir()) == [earlier]
    assert recovery.verify(earlier, key).manifest["title"] == "Synthetic case"


def test_version_limit_never_removes_files(repo, seed, tmp_path):
    _, path, key = seed
    plan = CopyPlan.prepare(repo, path, key, tmp_path)
    for _ in range(plan.limit):
        plan.write(repo)
    with pytest.raises(recovery.RecoveryError, match="limit"):
        plan.write(repo)
    assert len(list(Path(tmp_path).glob("*.markedcopy"))) == plan.limit + 1


def test_owner_approval_does_not_extend_to_new_notes(repo):
    first = repo.create_case("One")
    second = repo.create_case("Two")
    scope = repo.case_versions()
    repo.update_case(second, notes="New evidence")
    with pytest.raises(ValueError, match="changed"):
        repo.delete_cases([first, second], expected=scope)
    assert set(repo.case_ids()) == {first, second}
    repo.delete_cases([first], expected=scope)
    assert repo.case_ids() == [second]
