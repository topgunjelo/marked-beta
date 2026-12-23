"""Print-ready PDF report. Black, grey and white only, regardless of the app theme."""

from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    Image,
    KeepTogether,
    LongTable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.core.paths import resource_dir
from app.core.timeutil import format_local, utc_offset
from app.reporting.model import LIMITATIONS, MAX_TIMELINE_ROWS, ReportData
from app.reporting.pdf_text import markup
from app.reporting.privacy import leave_out_computers

INK = colors.HexColor("#1D1D1F")
MUTED = colors.HexColor("#6E6E73")
RULE = colors.HexColor("#D2D2D7")
TINT = colors.HexColor("#F5F5F7")

_fonts_ready = False


def _register_fonts() -> tuple[str, str, str, str]:
    global _fonts_ready
    if not _fonts_ready:
        fonts = resource_dir() / "fonts"
        try:
            pdfmetrics.registerFont(TTFont("Sans", str(fonts / "InstrumentSans-Regular.ttf")))
            pdfmetrics.registerFont(TTFont("Sans-Medium", str(fonts / "InstrumentSans-Medium.ttf")))
            pdfmetrics.registerFont(TTFont("Sans-SemiBold", str(fonts / "InstrumentSans-SemiBold.ttf")))
            pdfmetrics.registerFont(TTFont("Mono", str(fonts / "IBMPlexMono-Regular.ttf")))
            _fonts_ready = True
        except Exception:  # noqa: BLE001 - fall back to built-in PDF fonts rather than failing the export
            return "Helvetica", "Helvetica-Bold", "Helvetica-Bold", "Courier"
    return "Sans", "Sans-Medium", "Sans-SemiBold", "Mono"


def build_pdf(data: ReportData, path: Path, checksums: dict[str, str] | None = None) -> None:
    if not data.include_event_computers:
        data = leave_out_computers(data)
    sans, medium, semibold, mono = _register_fonts()
    s = {
        "title": ParagraphStyle("title", fontName=semibold, fontSize=17, leading=22, textColor=INK, spaceBefore=18),
        "meta": ParagraphStyle("meta", fontName=sans, fontSize=8.5, leading=12, textColor=MUTED),
        "h2": ParagraphStyle("h2", fontName=semibold, fontSize=11.5, leading=15, textColor=INK, spaceBefore=16, spaceAfter=6,
                             keepWithNext=1),
        "body": ParagraphStyle("body", fontName=sans, fontSize=9.5, leading=14, textColor=INK, alignment=TA_LEFT),
        "small": ParagraphStyle("small", fontName=sans, fontSize=8, leading=11, textColor=INK),
        "smallmuted": ParagraphStyle("smallmuted", fontName=sans, fontSize=8, leading=11, textColor=MUTED),
        "mono": ParagraphStyle("mono", fontName=mono, fontSize=7.5, leading=10, textColor=INK),
        "monomuted": ParagraphStyle("monomuted", fontName=mono, fontSize=7, leading=9.5, textColor=MUTED),
        "source": ParagraphStyle("source", fontName=sans, fontSize=7, leading=9.5, textColor=MUTED),
        "hash": ParagraphStyle("hash", fontName=mono, fontSize=6.4, leading=9, textColor=MUTED),
        "th": ParagraphStyle("th", fontName=medium, fontSize=7.5, leading=10, textColor=MUTED),
    }

    def p(text: str, style: str = "body") -> Paragraph:
        return Paragraph(markup(text, s[style].fontName), s[style])

    def when(dt) -> str:
        return f"{format_local(dt)} {utc_offset(dt)}" if dt else "not set"

    def span(first, last) -> str:
        if first == last:
            return when(first)
        start = format_local(first) if utc_offset(first) == utc_offset(last) else when(first)
        return f"{start} to {when(last)}"

    story: list = [
        # the approved artwork, never redrawn or recoloured
        Image(str(resource_dir() / "branding" / "wordmark-black.png"), width=34 * mm, height=34 * mm * 498 / 2208,
              mask="auto", hAlign="LEFT"),
        p(data.title, "title"),
        Spacer(1, 4),
    ]
    meta = [
        ("Report", data.report_id),
        ("Generated", when(data.generated_at)),
        ("Period", span(data.start, data.end) if data.start and data.end else "Case evidence (no fixed period)"),
    ]
    if data.case_id:
        meta.append(("Case", data.case_id))
    if data.computer:
        meta.append(("Computer", data.computer))
    elif data.computers_left_out:
        meta.append(("Computer", "Name left out. [computer] stands in its place."))
    meta.append(("Produced by", data.app_version))
    moments = [data.generated_at, data.start, data.end, *(e.timestamp for e in data.events)]
    offsets = sorted({utc_offset(t) for t in moments if t}, key=lambda o: float(o[3:].replace(":", ".")))
    meta.append(("Times", f"Local time of the computer that made this report, {' and '.join(offsets)}. "
                          "Clock changes are applied to each time. CSV and JSON exports also carry UTC."))
    meta_table = Table([[p(k, "smallmuted"), p(v, "mono")] for k, v in meta], colWidths=[28 * mm, None], hAlign="LEFT")
    meta_table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 2)]))
    story += [meta_table]

    if data.plain_summary:
        story.append(p("In plain words", "h2"))
        for line in data.plain_summary:
            story += [p(line), Spacer(1, 3)]
        story.append(p("The rest of this report keeps the full technical detail.", "smallmuted"))

    story.append(p("Summary", "h2"))
    for line in data.summary or ["No summary was recorded."]:
        story += [p(line), Spacer(1, 3)]

    if data.browser_visits:
        story.append(p("Selected browser visits", "h2"))
        for v in data.browser_visits:
            story.append(p(f"{v['timestamp_utc']}  {v['domain']}  {v['source']} ({v['origin']})"))
    story.append(p("Evidence coverage", "h2"))
    if data.coverage:
        rows = [[p("Source", "th"), p("Status", "th"), p("Records", "th"), p("Notes", "th")]]
        for c in data.coverage:
            rows.append([p(c.get("name", ""), "small"), p(_state_label(c.get("state", "")), "small"),
                         p(str(c.get("events", "")), "mono"), p(c.get("note", ""), "smallmuted")])
        story.append(_table(rows, [42 * mm, 26 * mm, 16 * mm, None]))
    for gap in data.gaps:
        story += [Spacer(1, 3), p("— " + gap, "smallmuted")]

    lead = [p("Findings", "h2")]  # printed together with the first finding, never alone at the foot of a page
    missing = set(data.missing_references())
    if missing:
        message = f"Missing supporting records: {len(missing):,}."
        if "report.json" in (checksums or {}):
            message += " See the JSON report for the list of missing IDs."
        lead.append(p(message, "smallmuted"))
    if not data.findings:
        story += [*lead, p("No rule produced a finding for this evidence. This is not proof that nothing happened.")]
    for f in data.findings:
        block = [
            *lead,
            p(f"{f.title}", "body"),
            p(f"{f.rule_id}  {f.rule_name}     {f.severity.label}     {span(f.first_seen, f.last_seen)}", "monomuted"),
            Spacer(1, 2), p(f.explanation, "small"),
        ]
        if f.limitations:
            block.append(p("Limits: " + f.limitations, "smallmuted"))
        if f.review:
            block.append(p("Suggested review: " + f.review, "smallmuted"))
        block.append(p("Supporting records: " + ", ".join(
            u[:12] + (" (unavailable)" if u in missing else "") for u in f.event_uids[:24])
                       + (f" and {len(f.event_uids) - 24} more" if len(f.event_uids) > 24 else ""), "monomuted"))
        block.append(Spacer(1, 8))
        story.append(KeepTogether(block))
        lead = []

    story.append(p("Investigator notes", "h2"))
    story.append(p(data.notes.strip() if data.notes.strip() else "No notes were written for this report."))
    story.append(p("Notes are the investigator's own words. They are kept separate from collected evidence.", "smallmuted"))

    story.append(PageBreak())
    story.append(p("Activity timeline", "h2"))
    shown = data.events[:MAX_TIMELINE_ROWS]
    if len(data.events) > len(shown):
        omitted = len(data.events) - len(shown)
        message = f"This PDF shows the first {len(shown):,} of {len(data.events):,} records and omits {omitted:,}."
        companions = [name for name in ("events.csv", "report.json") if name in (checksums or {})]
        if companions:
            message += " The complete list is in " + " and ".join(companions) + "."
        story.append(p(message, "smallmuted"))
    rows = [[p("Local time", "th"), p("Category", "th"), p("Description", "th"), p("Source / ID", "th")]]
    for e in shown:
        desc = e.description + (f"\nNote: {data.event_notes[e.event_uid]}" if data.event_notes.get(e.event_uid) else "")
        rows.append([p(f"{format_local(e.timestamp)}\n{utc_offset(e.timestamp)}", "mono"), p(e.category.label, "small"), p(desc, "small"),
                     [p(e.provider, "source"),
                      p(f"{e.event_id}  #{e.record_id if e.record_id is not None else '—'}", "monomuted")]])
    if len(rows) == 1:
        rows.append([p("—", "mono"), p("", "small"), p("No records in scope.", "small"), p("", "small")])
    story.append(_table(rows, [37 * mm, 23 * mm, None, 49 * mm], long=True))

    story.append(p("Technical evidence details", "h2"))
    story.append(p("Each retained record is identified by Marked's event UID and the SHA-256 of the original event data "
                   "as it was read from Windows.", "smallmuted"))
    rows = [[p("Event UID", "th"), p("Channel", "th"), p("SHA-256 of retained record", "th")]]
    for e in shown:
        rows.append([p(e.event_uid, "hash"), p(e.channel, "source"), p(e.raw_event_hash, "hash")])
    story.append(_table(rows, [47 * mm, None, 92 * mm], long=True))

    story.append(p("Collection and interpretation limits", "h2"))
    for item in LIMITATIONS:
        story += [p("— " + item, "small"), Spacer(1, 2)]

    if checksums:
        story.append(p("Export file checksums (SHA-256)", "h2"))
        rows = [[p(name, "small"), p(digest, "monomuted")] for name, digest in checksums.items()]
        story.append(_table(rows, [30 * mm, None]))
        story.append(p("This PDF's own checksum is in SHA256SUMS.txt next to it.", "smallmuted"))

    class Numbered(Canvas):
        """Every page says how many there are, so a missing page is noticed."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._pages: list[dict] = []

        def showPage(self) -> None:  # noqa: N802 - reportlab's name
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            for number, page in enumerate(self._pages, 1):
                self.__dict__.update(page)
                self.setFont(sans, 7.5)
                self.setFillColor(MUTED)
                self.drawString(18 * mm, 10 * mm, f"Marked    {data.report_id}")
                self.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {number} of {len(self._pages)}")
                super().showPage()
            super().save()

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
                            bottomMargin=18 * mm, title=f"Marked — {data.title}", author="Marked",
                            subject=f"Report {data.report_id}")
    doc.build(story, canvasmaker=Numbered)


def _state_label(state: str) -> str:
    return {"available": "Available", "empty": "No records", "access_denied": "Needs permission",
            "not_installed": "Not installed", "error": "Error", "unknown": "Not checked"}.get(state, state)


def _table(rows, widths, long: bool = False):
    cls = LongTable if long else Table
    # splitInRow: a note longer than a page continues on the next one instead of failing the whole export
    t = cls(rows, colWidths=widths, repeatRows=1, splitInRow=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, INK),
        ("LINEBELOW", (0, 1), (-1, -1), 0.25, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
    ]))
    return t
