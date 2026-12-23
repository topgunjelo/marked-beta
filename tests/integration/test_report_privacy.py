"""A name that was left out is nowhere in the files. TEST FIXTURES ONLY."""

from __future__ import annotations

import csv
import json
from dataclasses import replace
from datetime import timedelta

import pytest

from app.reporting.pdf_report import build_pdf
from app.reporting.privacy import leave_out_computers
from app.services.investigation import InvestigationService
from app.services.reports import data_from_case, data_from_investigation, write_report
from tests.fixtures import BASE, FIXTURE_COMPUTER, failed, make, usb
from tests.integration.test_pdf_report import read

SEC = "Microsoft-Windows-Security-Auditing"
OWN = "HOME-DESK-77"


@pytest.fixture(autouse=True)
def own_name(monkeypatch):
    monkeypatch.setattr("app.reporting.privacy.platform.node", lambda: OWN)
    monkeypatch.setattr("app.services.reports.platform.node", lambda: OWN)


def local_failure(minutes, name=FIXTURE_COMPUTER, user="alex"):
    return make(SEC, 4625, minutes, {"TargetUserName": user, "TargetDomainName": name, "LogonType": "2",
                                     "WorkstationName": name, "SubStatus": "0xC000006A"})


def review(repo, events, notes=""):
    repo.insert_events(events)
    result = InvestigationService(repo).investigate(BASE - timedelta(hours=1), BASE + timedelta(hours=2))
    return data_from_investigation(result, f"Night at {FIXTURE_COMPUTER.lower()}", False, notes)


def everything(folder):
    text = folder.name + "\n" + "\n".join(p.read_text(encoding="utf-8-sig") for p in folder.iterdir() if p.suffix != ".pdf")
    pages = "\n".join(read(folder / "report.pdf"))
    return "\n".join((text, pages, "".join(pages.split())))  # joined too: a name can wrap over two lines


def test_left_out_computer_name_is_nowhere_in_the_files(repo, tmp_path, qapp):
    data = review(repo, [*(local_failure(n * 0.1) for n in range(5)), usb(9)],
                  f"My laptop {FIXTURE_COMPUTER}.home.example and \\\\{FIXTURE_COMPUTER}\\share, backup {FIXTURE_COMPUTER}_old, {OWN}")
    data.event_notes[data.events[0].event_uid] = f"seen on {FIXTURE_COMPUTER.title()}"
    before = [e.to_row() for e in data.events]
    out = write_report(data, tmp_path, {"pdf", "csv", "json"}, False)
    text = everything(out.folder)
    assert FIXTURE_COMPUTER.casefold() not in text.casefold() and OWN.casefold() not in text.casefold()
    assert "alex" in text and r"[computer]\\alex" in text  # the account itself is still there
    assert "stands in its place" in text
    doc = json.loads((out.folder / "report.json").read_text(encoding="utf-8"))
    assert doc["computer"] is None and doc["computer_names_left_out"] is True
    assert [e["raw_event_hash"] for e in doc["events"]] == [e.raw_event_hash for e in data.events]
    assert [e.to_row() for e in data.events] == before  # the open review keeps the real names


def test_included_names_are_untouched(repo, tmp_path, qapp):
    data = replace(review(repo, [local_failure(0)]), include_event_computers=True, computer=OWN)
    out = write_report(data, tmp_path, {"pdf", "csv", "json"}, True)
    text = everything(out.folder)
    assert FIXTURE_COMPUTER in text and OWN in text and "[computer" not in text
    assert "computer_names_left_out" not in text


def test_a_saved_case_and_a_direct_pdf_follow_the_same_choice(repo, tmp_path, qapp):
    events = [local_failure(n * 0.1) for n in range(5)]
    data = review(repo, events)
    case = repo.create_case(f"{FIXTURE_COMPUTER} night", BASE, BASE + timedelta(hours=1), findings=data.findings,
                            event_uids=[e.event_uid for e in events])
    saved = data_from_case(repo, case, False)
    out = write_report(saved, tmp_path, {"pdf", "csv", "json"}, False)
    assert FIXTURE_COMPUTER.casefold() not in everything(out.folder).casefold()
    build_pdf(saved, tmp_path / "direct.pdf")
    assert FIXTURE_COMPUTER not in "\n".join(read(tmp_path / "direct.pdf"))


def named(event, computer):
    return replace(event, computer=computer, event_uid="", raw_event_hash="")


def test_two_computers_stay_apart_without_their_names(repo):
    first, second = named(local_failure(0, "NIGHT-PC"), "NIGHT-PC"), named(local_failure(1, "DAY-PC"), "day-pc.home.example")
    second.record_id += 1
    data = leave_out_computers(replace(review(repo, []), events=[first, second]))
    assert [e.computer for e in data.events][0] == "[computer 1]" and data.events[1].computer.startswith("[computer 2]")
    assert [e.account for e in data.events] == ["[computer 1]\\alex", "[computer 2]\\alex"]


def test_a_long_name_is_also_found_where_windows_cut_it(repo):
    event = named(local_failure(0, "ACCOUNTING-LAPT"), "ACCOUNTING-LAPTOP-0042")
    data = leave_out_computers(replace(review(repo, []), events=[event], notes="ACCOUNTING-LAPTOP-0042"))
    assert data.events[0].account == "[computer]\\alex" and data.notes == "[computer]"


@pytest.mark.parametrize(("name", "note", "expected"), [
    ("den", "The garden door, DEN and den\\alex", "The garden door, [computer] and [computer]\\alex"),
    ("PC7", "xPC7y", "x[computer]y"),
    ("PC.1", "PC and PC.1 but not PCs", "[computer] and [computer] but not PCs"),
])
def test_an_ordinary_word_is_only_replaced_when_it_stands_alone(repo, name, note, expected):
    data = leave_out_computers(replace(review(repo, []), events=[named(failed(0), name)], notes=note))
    assert data.notes == expected


def test_a_report_without_records_still_hides_its_own_computer(repo, tmp_path, qapp):
    data = review(repo, [], f"written on {OWN}")
    out = write_report(data, tmp_path, {"csv", "json", "pdf"}, False)
    assert OWN not in everything(out.folder)
    with (out.folder / "events.csv").open(encoding="utf-8-sig", newline="") as stream:
        assert list(csv.DictReader(stream)) == []
