"""The PDF as a reader gets it: written, opened again with another program's parser, and read back."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from PySide6.QtPdf import QPdfDocument

from app.core.timeutil import format_local, utc_offset
from app.reporting import pdf_text
from app.reporting.exports import check_pdf
from app.services.investigation import InvestigationService
from app.services.reports import ReportError, data_from_case, data_from_investigation, write_report
from tests.fixtures import BASE, SEC, failed, logon, make


def period(repo, title="Hotel stay", notes=""):
    return data_from_investigation(InvestigationService(repo).investigate(BASE - timedelta(hours=1), BASE + timedelta(hours=2)),
                                   title, True, notes)


def read(path) -> list[str]:
    doc = QPdfDocument()
    assert doc.load(str(path)) == QPdfDocument.Error.None_
    return [doc.getAllText(n).text() for n in range(doc.pageCount())]


def flat(pages) -> str:
    return re.sub(r"\s+", "", "".join(pages))


@pytest.mark.parametrize("length", (2_000, 4_000, 5_000, 40_000))
@pytest.mark.parametrize("unbroken", (False, True))
def test_any_length_of_note_makes_a_pdf(repo, tmp_path, qapp, length, unbroken):
    event = failed(5)
    repo.insert_events([logon(0), event])
    case = repo.create_case("Hotel stay")
    repo.add_case_events(case, [event.event_uid])
    note = "".join(f"{n:05d}" + ("-" if unbroken else " ") for n in range(length // 6))
    repo.set_case_event_note(case, event.event_uid, note)
    out = write_report(data_from_case(repo, case, True), tmp_path, {"pdf", "csv", "json"})
    pages = read(out.folder / "report.pdf")
    # The note's own lines hold only digits and separators. Together they are the whole note, in order.
    lines = [line for page in pages[1:] for line in re.split(r"[\r\n]+", page) if re.fullmatch(r"(Note: )?[\d -]{5,}", line.strip())]
    assert re.sub(r"[^\d]", "", "".join(lines)) == re.sub(r"[^\d]", "", note)


def test_long_text_everywhere_still_makes_a_pdf(repo, tmp_path, qapp):
    repo.insert_events([failed(n * 0.1) for n in range(12)])
    data = period(repo, "T" * 900, "word " * 9_000)
    data.findings[0].explanation = "reason " * 4_000
    data.findings[0].limitations = "x" * 9_000
    data.coverage[0]["note"] = "gap " * 6_000
    data.gaps.append("missing " * 5_000)
    out = write_report(data, tmp_path, {"pdf"})
    assert len(read(out.folder / "report.pdf")) > 15


def test_pdf_names_its_time_zone(repo, tmp_path, qapp):
    event = failed(5)
    repo.insert_events([event])
    data = period(repo)
    pages = read(write_report(data, tmp_path, {"pdf"}).folder / "report.pdf")
    first = " ".join(pages[0].split())
    assert f"{' '.join(format_local(data.generated_at).split())} {utc_offset(data.generated_at)}" in first
    assert "Times" in first and utc_offset(BASE) in first
    row = " ".join(" ".join(pages[1:]).split())
    assert f"{' '.join(format_local(event.timestamp).split())} {utc_offset(event.timestamp)}" in row


def test_every_page_says_how_many_there_are(repo, tmp_path, qapp):
    repo.insert_events([failed(n * 0.1) for n in range(200)])
    out = write_report(period(repo), tmp_path, {"pdf"})
    pages = read(out.folder / "report.pdf")
    assert len(pages) > 4 and check_pdf(out.folder / "report.pdf") == len(pages)
    for number, text in enumerate(pages, 1):
        assert f"Page {number} of {len(pages)}" in " ".join(text.split())


@pytest.mark.parametrize("gaps", range(0, 24, 3))
def test_no_heading_is_left_alone_at_the_foot_of_a_page(repo, tmp_path, qapp, gaps):
    repo.insert_events([failed(n * 0.1) for n in range(12)])
    data = period(repo)
    data.gaps = [f"Gap {n}." for n in range(gaps)]
    for page in read(write_report(data, tmp_path, {"pdf"}).folder / "report.pdf"):
        last = [line.strip() for line in re.split(r"[\r\n]+", page) if line.strip()][-2]  # above the footer
        assert last not in {"Findings", "Investigator notes", "Evidence coverage", "Summary", "Activity timeline",
                            "Technical evidence details", "Collection and interpretation limits"}


NAMES = ["Ñandú Muñoz", "Đặng Thị Ngọc", "Иван Петров", "Γιώργος", "王小明", "田中さくら", "김민수", "สมชาย", "राहुल", "Zoë ✓ → 😀"]


@pytest.mark.parametrize("name", NAMES)
def test_pdf_never_drops_a_character(repo, tmp_path, qapp, name):
    repo.insert_events([make(SEC, 4625, 5, {"TargetUserName": name, "TargetDomainName": "FIXTURE", "LogonType": 2})])
    text = flat(read(write_report(period(repo, name, name), tmp_path, {"pdf"}).folder / "report.pdf"))
    wanted = re.sub(r"\s+", "", name)
    assert text.count(wanted) >= 3, text[:400]  # title, notes and the record itself


def test_a_character_without_a_font_is_shown_as_its_code(monkeypatch):
    monkeypatch.setattr(pdf_text, "WINDOWS_FONTS", ())
    pdf_text._font_for.cache_clear()
    try:
        assert pdf_text.markup("a\u738b\u5c0fb", "Helvetica") == "a[U+738B][U+5C0F]b"
    finally:
        pdf_text._font_for.cache_clear()


def test_a_file_name_cannot_hide_behind_invisible_characters(repo, tmp_path, qapp):
    trick = "invoice\u202efdp.exe\u200b\x07"
    assert pdf_text.markup(trick, "Helvetica") == "invoice[U+202E]fdp.exe[U+200B][U+0007]"
    text = flat(read(write_report(period_with_note(repo, trick), tmp_path, {"pdf"}).folder / "report.pdf"))
    assert "invoice[U+202E]fdp.exe[U+200B][U+0007]" in text


def period_with_note(repo, note):
    repo.insert_events([failed(5)])
    return period(repo, "Names", note)


def test_right_to_left_names_are_joined_and_in_reading_order():
    # On paper the first letter stands at the right: the printed run is the reverse of the typed one.
    assert pdf_text._lines("\u05d3\u05d5\u05d3 1234") == ["\u05d3\u05d5\u05d3"[::-1] + " 1234"]
    meem_initial, hah_medial, meem_medial, dal_final = "\ufee3\ufea4\ufee4\ufeaa"
    assert pdf_text._lines("\u0645\u062d\u0645\u062f") == [dal_final + meem_medial + hah_medial + meem_initial]
    assert pdf_text._lines("user \u0644\u0627 x") == ["user \ufefb x"]  # lam with alef is one shape
    long = " ".join(["\u0645\u062d\u0645\u062f"] * 30)
    lines = pdf_text._lines(long)
    assert len(lines) > 1 and sum(line.count(" ") + 1 for line in lines) == 30


@pytest.mark.parametrize("broken", (b"%PDF-1.4 cut off", b"%PDF-1.4\n%%EOF", b"", b"MZ not a pdf"))
def test_cut_off_pdf_is_refused(repo, tmp_path, monkeypatch, broken):
    from app.reporting import pdf_report

    repo.insert_events([failed(5)])
    monkeypatch.setattr(pdf_report, "build_pdf", lambda _data, path, _sums=None: path.write_bytes(broken))
    with pytest.raises(ReportError):
        write_report(period(repo), tmp_path, {"pdf", "csv", "json"})
    assert list(tmp_path.glob("*")) == [] or not any(p.is_dir() for p in tmp_path.iterdir())


def test_a_real_pdf_missing_any_part_is_refused(repo, tmp_path, qapp):
    repo.insert_events([failed(n) for n in range(30)])
    path = write_report(period(repo), tmp_path / "ok", {"pdf"}).folder / "report.pdf"
    whole, copy = path.read_bytes(), tmp_path / "copy.pdf"
    middle = whole.index(b"stream", len(whole) // 3) + 40
    damaged = [whole[:-1 - n] for n in (10, 200, len(whole) // 2)]
    damaged += [whole[:middle] + whole[middle + 64 :], whole[:middle] + bytes(64) + whole[middle + 64 :]]
    for data in damaged:
        copy.write_bytes(data)
        with pytest.raises(ValueError):
            check_pdf(copy)
    copy.write_bytes(whole)
    assert check_pdf(copy) >= 2
