"""Every colour a person has to read, measured on every surface it is drawn on (WCAG 2.2, 1.4.3 and 1.4.11)."""

from __future__ import annotations

import pytest

from app.ui.theme import DARK, LIGHT

PAGES = ("bg", "surface", "input_bg")
EVERYWHERE = (*PAGES, "hover", "selected", "pressed")


def luminance(colour: str) -> float:
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(a: str, b: str) -> float:
    light, dark = sorted((luminance(a), luminance(b)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def weakest(tokens, ink: str, surfaces) -> tuple[float, str]:
    return min((round(ratio(getattr(tokens, ink), getattr(tokens, s)), 2), s) for s in surfaces)


def test_the_measure_is_right():
    assert ratio("#000000", "#FFFFFF") == pytest.approx(21) and ratio("#777777", "#FFFFFF") == pytest.approx(4.48, abs=0.01)


@pytest.mark.parametrize("tokens", [DARK, LIGHT], ids=lambda t: t.name)
def test_text_tokens_meet_contrast_on_every_surface(tokens):
    for ink in ("text", "text2", "warning", "error"):
        worst, surface = weakest(tokens, ink, EVERYWHERE)
        assert worst >= 4.5, f"{tokens.name} {ink} on {surface} is {worst}:1"
    assert ratio(tokens.primary_text, tokens.primary_bg) >= 4.5 and ratio(tokens.primary_text, tokens.primary_hover) >= 4.5


@pytest.mark.parametrize("tokens", [DARK, LIGHT], ids=lambda t: t.name)
def test_fields_marks_and_focus_can_be_seen(tokens):
    for ink in ("control", "text3"):  # text3: status rings and disabled words
        worst, surface = weakest(tokens, ink, PAGES)
        assert worst >= 3, f"{tokens.name} {ink} on {surface} is {worst}:1"
    assert weakest(tokens, "focus", EVERYWHERE)[0] >= 3
    assert ratio(tokens.focus, tokens.control) >= 3, "focus must differ from the outline it replaces"
    assert ratio(tokens.edge, tokens.surface) > ratio(tokens.border, tokens.surface) * 1.3, "a button is not a hairline"
