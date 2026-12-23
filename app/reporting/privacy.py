"""Leave computer names out of a report: not only in their own column, but in every sentence.

Windows writes a local account as PC-NAME\\user, so the name also sits in accounts, descriptions, sign-in
fields and anything quoted from them. The records Marked keeps are never changed. This works on a copy.
"""

from __future__ import annotations

import platform
import re
from dataclasses import replace

from app.reporting.model import ReportData

NETBIOS_LENGTH = 15  # older parts of Windows cut a longer name here


def _spellings(name: str) -> list[str]:
    short = name.split(".")[0]
    return [s.casefold() for s in (name, short, short[:NETBIOS_LENGTH]) if s.strip("-. ")]


def _pattern(spelling: str) -> str:
    text = re.escape(spelling)
    if len(spelling) >= 8 or re.search(r"[\d-]", spelling):
        return text  # clearly a computer name, so it goes wherever it appears
    return rf"(?<!\w){text}(?!\w)"  # it could be an everyday word, so only when it stands alone


def leave_out_computers(data: ReportData) -> ReportData:
    """A copy of the report with a neutral label in place of every computer name."""
    if data.computers_left_out:
        return data
    recorded = list(dict.fromkeys(e.computer.split(".")[0].casefold() for e in data.events if e.computer.strip("-. ")))
    several = len(recorded) > 1
    label = {short: f"[computer {i}]" if several else "[computer]" for i, short in enumerate(recorded, 1)}
    known: dict[str, str] = {}
    for name in [*(e.computer for e in data.events), platform.node()]:
        for spelling in _spellings(name):
            known.setdefault(spelling, label.get(name.split(".")[0].casefold(), "[computer]"))
    longest_first = "|".join(_pattern(s) for s in sorted(known, key=len, reverse=True))
    find = re.compile(longest_first or r"(?!)", re.IGNORECASE)

    def clean(value):
        if isinstance(value, str):
            return find.sub(lambda m: known.get(m[0].casefold(), "[computer]"), value)
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        return value

    return replace(
        data, computer=None, computers_left_out=True,
        **{name: clean(getattr(data, name)) for name in (
            "title", "summary", "coverage", "gaps", "notes", "plain_summary", "scope_note", "browser_visits", "event_notes")},
        findings=[replace(f, title=clean(f.title), explanation=clean(f.explanation), limitations=clean(f.limitations),
                          review=clean(f.review)) for f in data.findings],
        events=[replace(e, computer=clean(e.computer) if several else "", account=clean(e.account),
                        process_name=clean(e.process_name), description=clean(e.description), fields=clean(e.fields))
                for e in data.events])
