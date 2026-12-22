"""Local recovery checks with generated evidence and disposable profiles."""
import json
from contextlib import closing
from pathlib import Path

import pytest
from PySide6.QtWidgets import QInputDialog, QLineEdit, QMessageBox

from app.services import recovery
from app.storage.db import open_database
from app.storage.repository import Repository
from app.ui.dialogs import recovery as dialog
from tests.fixtures import failed


@pytest.fixture
def case(repo):
    events = [failed(i) for i in range(3)]
    repo.insert_events(events)
    a, b, c = [e.event_uid for e in events]
    cid = repo.create_case("Synthetic", event_uids=[a, b])
    repo.set_case_event_note(cid, a, "Original link note")
    return cid, a, b, c


def test_freshness_uses_frozen_case_and_links_even_if_timestamp_does_not_change(repo, case, tmp_path):
    cid, a, b, c = case
    saved = recovery.snapshot(repo, case_id=cid)
    key = recovery.new_key()
    repo.update_case(cid, notes="Edited during the write")
    recovery.preserve(repo, saved, tmp_path / "case.markedcopy", key)
    health = recovery.copy_health(repo, cid)
    assert health.verified == repo.get_setting(recovery.LAST_BACKUP)
    assert health.changes == ["case notes"]
    repo.update_case(cid, notes="")
    assert not recovery.copy_health(repo, cid).changes
    repo.set_case_event_note(cid, a, "New link note")
    assert recovery.copy_health(repo, cid).changes == ["record notes"]
    repo.remove_case_event(cid, b)
    repo.add_case_events(cid, [c])
    assert "linked records" in recovery.copy_health(repo, cid).changes
    assert not recovery.copy_health(repo, repo.create_case("Other")).verified
    settings = str([r[0] for r in repo.conn.execute("SELECT value FROM settings")])
    assert key not in settings and "Original link note" not in settings


def test_offline_missing_wrong_key_and_failed_write_leave_last_success(repo, case, tmp_path, monkeypatch):
    cid, *_ = case
    folder = tmp_path / "drive"
    folder.mkdir()
    path, key = folder / "first.markedcopy", recovery.new_key()
    saved = recovery.snapshot(repo, case_id=cid)
    recovery.preserve(repo, saved, path, key)
    verified = recovery.copy_health(repo, cid).verified
    with pytest.raises(recovery.RecoveryError):
        recovery.verify(path, recovery.new_key())
    with monkeypatch.context() as patch:
        def full(_):
            raise OSError("Disk full")
        patch.setattr(recovery.os, "fsync", full)
        with pytest.raises(OSError):
            recovery.preserve(repo, saved, folder / "next.markedcopy", key)
    health = recovery.copy_health(repo, cid)
    assert health.failed and health.verified == verified and health.path == path
    assert recovery.verify(path, key) == saved
    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", lambda *_: pytest.fail("Health check read the external copy"))
        assert "found" in recovery.destination_status(health.path).lower()
        path.rename(folder / "moved.markedcopy")
        assert "missing" in recovery.destination_status(path).lower()
        folder.rename(tmp_path / "offline")
        assert "unavailable" in recovery.destination_status(path).lower()
    recovery.preserve(repo, saved, tmp_path / "new.markedcopy", key)
    assert not recovery.copy_health(repo, cid).failed


def test_comparison_explains_conflicts_and_case_membership(repo, case):
    cid, a, b, c = case
    saved = recovery.snapshot(repo, case_id=cid)
    repo.update_case(cid, notes="Later notes")
    repo.set_case_event_note(cid, a, "Later note")
    repo.remove_case_event(cid, b)
    repo.add_case_events(cid, [c])
    repo.conn.execute("UPDATE events SET raw_event='different', fields_json=?, computer='OTHER' WHERE event_uid=?",
                      (json.dumps({"TargetUserName": "bob"}), a))
    comparison = recovery.compare(repo, saved)
    assert comparison.conflicts == [a]
    assert comparison.additional == 1 and not comparison.missing
    details = "\n".join(comparison.details)
    for term in (a, b, c, "source bytes", "TargetUserName", "alex", "bob", "OTHER", "FIXTURE-PC",
                 "Case notes", "Later notes", "Original link note", "Later note", "Missing case link"):
        assert term in details
    assert "<Event xmlns" not in details


def test_rehearse_with_fresh_profile_and_no_original_database(repo, case, tmp_path):
    cid, a, b, _ = case
    repo.update_case(cid, notes="Keep me", coverage_gaps=["No earlier coverage"])
    path, key = tmp_path / "only.markedcopy", recovery.new_key()
    saved = recovery.snapshot(repo, case_id=cid)
    recovery.preserve(repo, saved, path, key)
    with closing(open_database(tmp_path / "independent.db")) as conn:
        target = Repository(conn)
        verified = recovery.verify(path, key)
        result = recovery.compare(target, verified)
        assert set(result.missing) == {a, b} and not result.conflicts
        assert "no matching case" in "\n".join(result.details).lower()
        restored = recovery.restore(target, verified)
        current = recovery.snapshot(target, case_id=restored)
        assert current.records == saved.records
        assert current.manifest["notes"] == "Keep me"
        assert current.manifest["gaps"] == ["No earlier coverage"]


@pytest.mark.parametrize("answer", ["", "wrong", None, "correct"])
def test_confirmation_starts_empty_and_requires_saved_key(qapp, monkeypatch, answer):
    key = recovery.new_key()
    shown = []
    monkeypatch.setattr(QMessageBox, "exec", lambda box: shown.append(box.text()) or QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "information", lambda *_: None)

    def confirm(parent, title, prompt, mode, text=""):
        assert not text and mode == QLineEdit.EchoMode.Password
        assert key not in prompt and key in shown[0]
        return (key if answer == "correct" else answer or ""), answer is not None

    monkeypatch.setattr(QInputDialog, "getText", confirm)
    assert dialog.confirm_key(None, key) == (answer == "correct")


def test_report_receipt_uses_export_digest_and_excludes_private_paths(repo, case):
    cid, *_ = case
    digest = "ab" * 32
    repo.record_report("MR-123456ABCD", "Sensitive", "private-folder", [
        {"name": "events.csv"}, {"name": "SHA256SUMS.txt", "sha256": digest}], cid, None, None)
    receipts = recovery.report_receipts(repo, cid)
    assert receipts["MR-123456ABCD"][0] == digest
    assert not recovery.report_receipts(repo, repo.create_case("Other"))


def test_cases_refresh_and_explicit_destination_check(qtbot, qapp, repo, db_path, case, tmp_path, monkeypatch):
    from app.ui.context import AppContext
    from app.ui.screens.cases import CasesScreen
    from app.ui.theme import ThemeManager

    cid, *_ = case
    path = tmp_path / "saved.markedcopy"
    ctx = AppContext(repo, db_path, ThemeManager(qapp, "light"))
    screen = CasesScreen(ctx)
    qtbot.addWidget(screen)
    screen.select_case(cid)
    assert "No verified copy" in screen.copy_status.text()
    recovery.preserve(repo, recovery.snapshot(repo, case_id=cid), path, recovery.new_key())
    ctx.data_changed.emit()
    qtbot.waitUntil(lambda: "Destination not checked" in screen.copy_status.text())
    screen.notes.setPlainText("Updated notes")
    screen._save_text()
    qtbot.waitUntil(lambda: "case notes" in screen.copy_status.text())
    path.unlink()
    messages = []
    monkeypatch.setattr(QMessageBox, "information", lambda _, title, text: messages.append(text))
    screen.check_copy.click()
    qtbot.waitUntil(lambda: bool(messages))
    assert "missing" in messages[0] and str(path) in messages[0]
    assert "case notes" in screen.copy_status.text()


def test_save_report_receipt_never_replaces_file(qtbot, repo, case, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from PySide6.QtWidgets import QWidget

    cid, *_ = case
    report = "MR-123456ABCD"
    from hashlib import sha256

    from app.reporting.exports import verify_receipt

    folder = tmp_path / "report"
    folder.mkdir()
    (folder / "events.csv").write_bytes(b"synthetic")
    manifest = sha256(b"synthetic").hexdigest().encode() + b"  events.csv\n"
    (folder / "SHA256SUMS.txt").write_bytes(manifest)
    digest = sha256(manifest).hexdigest()
    repo.record_report(report, "Synthetic", str(folder), [
        {"name": "events.csv"}, {"name": "SHA256SUMS.txt", "sha256": digest}], cid, None, None)
    owner = QWidget()
    qtbot.addWidget(owner)
    owner.ctx = SimpleNamespace(repo=repo, db_path=tmp_path / "test.db")
    path = tmp_path / "receipt.txt"
    messages = []
    monkeypatch.setattr(QInputDialog, "getItem", lambda *_: (report, True))
    monkeypatch.setattr(dialog.QFileDialog, "getSaveFileName", lambda *_: (str(path), ""))
    monkeypatch.setattr(QMessageBox, "information", lambda *_: messages.append("saved"))
    monkeypatch.setattr(QMessageBox, "warning", lambda *_: messages.append("failed"))
    dialog.save_report_receipt(owner, cid)
    qtbot.waitUntil(lambda: bool(messages))
    assert verify_receipt(path, folder) == []
    assert "Synthetic" not in path.read_text(encoding="utf-8")
    (folder / "events.csv").write_bytes(b"changed")
    assert verify_receipt(path, folder) == ["events.csv"]
    path.write_text("existing", encoding="utf-8")
    dialog.save_report_receipt(owner, cid)
    qtbot.waitUntil(lambda: len(messages) == 2)
    assert messages == ["saved", "failed"] and path.read_text(encoding="utf-8") == "existing"
    path = folder / "forbidden.txt"
    dialog.save_report_receipt(owner, cid)
    qtbot.waitUntil(lambda: len(messages) == 3)
    assert messages[-1] == "failed" and not path.exists()
