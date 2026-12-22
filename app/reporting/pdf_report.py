"""Print-ready PDF report. Black, grey and white only, regardless of the app theme."""

from __future__ import annotations

from html import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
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
from app.core.timeutil import format_local
from app.reporting.model import LIMITATIONS, ReportData

INK = colors.HexColor("#1D1D1F")
MUTED = colors.HexColor("#6E6E73")
RULE = colors.HexColor("#D2D2D7")
TINT = colors.HexColor("#F5F5F7")

MAX_TIMELINE_ROWS = 1500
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
    sans, medium, semibold, mono = _register_fonts()
    s = {
        "wordmark": ParagraphStyle("wordmark", fontName=medium, fontSize=20, leading=22, textColor=INK),
        "title": ParagraphStyle("title", fontName=semibold, fontSize=17, leading=22, textColor=INK, spaceBefore=18),
        "meta": ParagraphStyle("meta", fontName=sans, fontSize=8.5, leading=12, textColor=MUTED),
        "h2": ParagraphStyle("h2", fontName=semibold, fontSize=11.5, leading=15, textColor=INK, spaceBefore=16, spaceAfter=6),
        "body": ParagraphStyle("body", fontName=sans, fontSize=9.5, leading=14, textColor=INK, alignment=TA_LEFT),
        "small": ParagraphStyle("small", fontName=sans, fontSize=8, leading=11, textColor=INK),
        "smallmuted": ParagraphStyle("smallmuted", fontName=sans, fontSize=8, leading=11, textColor=MUTED),
        "mono": ParagraphStyle("mono", fontName=mono, fontSize=7.5, leading=10, textColor=INK),
        "monomuted": ParagraphStyle("monomuted", fontName=mono, fontSize=7, leading=9.5, textColor=MUTED),
        "th": ParagraphStyle("th", fontName=medium, fontSize=7.5, leading=10, textColor=MUTED),
    }

    def p(text: str, style: str = "body") -> Paragraph:
        # keep deliberate runs of spaces (reportlab collapses whitespace like HTML)
        return Paragraph(escape(text or "").replace("  ", "&nbsp; ").replace("\n", "<br/>"), s[style])

    def when(dt) -> str:
        return format_local(dt) if dt else "not set"

    story: list = [
        p("marked", "wordmark"),
        p(data.title, "title"),
        Spacer(1, 4),
    ]
    meta = [
        ("Report", data.report_id),
        ("Generated", when(data.generated_at)),
        ("Period", f"{when(data.start)}  to  {when(data.end)}" if data.start else "Case evidence (no fixed period)"),
    ]
    if data.case_id:
        meta.append(("Case", data.case_id))
    if data.computer:
        meta.append(("Computer", data.computer))
    meta.append(("Produced by", data.app_version))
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

    story.append(p("Findings", "h2"))
    missing = set(data.missing_references())
    if missing:
        message = f"Missing supporting records: {len(missing):,}."
        if "report.json" in (checksums or {}):
            message += " See the JSON report for the list of missing IDs."
        story.append(p(message, "smallmuted"))
    if not data.findings:
        story.append(p("No rule produced a finding for this evidence. This is not proof that nothing happened."))
    for f in data.findings:
        block = [
            p(f"{f.title}", "body"),
            p(f"{f.rule_id}  {f.rule_name}     {f.severity.label}     {when(f.first_seen)} to {when(f.last_seen)}", "monomuted"),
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
        rows.append([p(format_local(e.timestamp), "mono"), p(e.category.label, "small"), p(desc, "small"),
                     p(f"{e.provider}\n{e.event_id}  #{e.record_id if e.record_id is not None else '—'}", "monomuted")])
    if len(rows) == 1:
        rows.append([p("—", "mono"), p("", "small"), p("No records in scope.", "small"), p("", "small")])
    story.append(_table(rows, [34 * mm, 24 * mm, None, 44 * mm], long=True))

    story.append(p("Technical evidence details", "h2"))
    story.append(p("Each retained record is identified by Marked's event UID and the SHA-256 of the original event data "
                   "as it was read from Windows.", "smallmuted"))
    rows = [[p("Event UID", "th"), p("Channel", "th"), p("SHA-256 of retained record", "th")]]
    for e in shown:
        rows.append([p(e.event_uid, "monomuted"), p(e.channel, "monomuted"), p(e.raw_event_hash, "monomuted")])
    story.append(_table(rows, [42 * mm, 44 * mm, None], long=True))

    story.append(p("Collection and interpretation limits", "h2"))
    for item in LIMITATIONS:
        story += [p("— " + item, "small"), Spacer(1, 2)]

    if checksums:
        story.append(p("Export file checksums (SHA-256)", "h2"))
        rows = [[p(name, "small"), p(digest, "monomuted")] for name, digest in checksums.items()]
        story.append(_table(rows, [30 * mm, None]))
        story.append(p("This PDF's own checksum is in SHA256SUMS.txt next to it.", "smallmuted"))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont(sans, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"Marked    {data.report_id}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm,
                            bottomMargin=18 * mm, title=f"Marked — {data.title}", author="Marked",
                            subject=f"Report {data.report_id}")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)


def _state_label(state: str) -> str:
    return {"available": "Available", "empty": "No records", "access_denied": "Needs permission",
            "not_installed": "Not installed", "error": "Error", "unknown": "Not checked"}.get(state, state)


def _table(rows, widths, long: bool = False):
    cls = LongTable if long else Table
    t = cls(rows, colWidths=widths, repeatRows=1, hAlign="LEFT")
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
