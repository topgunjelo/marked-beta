"""Semantic design tokens and the stylesheet generated from them. No component hardcodes a colour."""

from __future__ import annotations

import ctypes
import sys
from contextlib import contextmanager
from dataclasses import dataclass

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication, QPalette
from PySide6.QtWidgets import QAbstractButton, QApplication, QWidget
from shiboken6 import isValid


@dataclass(frozen=True, slots=True)
class Tokens:
    name: str
    bg: str  # primary background
    surface: str  # elevated surface
    border: str  # hairlines and panel edges: decoration, never the only sign of something
    edge: str  # a button's outline: plain to see, but its label says what it is
    control: str  # the outline of a field, list or box a person fills in: 3:1 on every page and panel
    border_hover: str  # either outline under the pointer: one step stronger
    selected: str
    hover: str
    pressed: str
    text: str
    text2: str  # secondary
    text3: str  # disabled controls and small marks, never words a person needs
    input_bg: str
    primary_bg: str  # monochrome primary button
    primary_text: str
    primary_hover: str
    focus: str
    warning: str  # muted, only for meaningful states
    error: str
    scrollbar: str
    scrollbar_hover: str
    shadow: str
    emboss_hi: str  # logo highlight (#AARRGGBB), kept faint so the mark stays crisp
    emboss_lo: str  # logo soft shadow (#AARRGGBB)


DARK = Tokens(
    name="dark",
    bg="#111215", surface="#1D1E22", border="#303137", edge="#4C4D55", control="#6C6D74", border_hover="#96979E", selected="#303137",
    hover="#26272C", pressed="#2B2C31",
    text="#F5F5F7", text2="#9FA0A6", text3="#6C6D74",
    input_bg="#17181B",
    primary_bg="#F5F5F7", primary_text="#111215", primary_hover="#FFFFFF",
    focus="#E1E1E6", warning="#C8A560", error="#DE8A81",
    scrollbar="#3A3B41", scrollbar_hover="#4A4B52", shadow="#000000",
    emboss_hi="#1FFFFFFF", emboss_lo="#99000000",
)

LIGHT = Tokens(
    name="light",
    bg="#F5F5F7", surface="#FFFFFF", border="#E5E5E7", edge="#C0C0C6", control="#8B8B91", border_hover="#5F5F65", selected="#E8E8ED",
    hover="#EDEDF0", pressed="#E3E3E8",
    text="#1D1D1F", text2="#626268", text3="#8B8B91",
    input_bg="#FFFFFF",
    primary_bg="#1D1D1F", primary_text="#FFFFFF", primary_hover="#3A3A3C",
    focus="#1D1D1F", warning="#7E5B12", error="#B03A2E",
    scrollbar="#CDCDD2", scrollbar_hover="#B4B4BA", shadow="#000000",
    emboss_hi="#E6FFFFFF", emboss_lo="#29000000",
)

SANS = "Instrument Sans"
MONO = "IBM Plex Mono"


def _icons(t: Tokens) -> dict[str, str]:
    """Small SVG glyphs coloured for the theme, written once to the per-user cache."""
    from app.core.paths import data_dir

    folder = data_dir() / "ui-cache"
    folder.mkdir(parents=True, exist_ok=True)
    svgs = {
        "chevron": f'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 10 10"><path d="M2 3.5 5 6.5 8 3.5" fill="none" stroke="{t.text2}" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
        "check": f'<svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 15 15"><path d="M4 7.6 6.4 10 11 5" fill="none" stroke="{t.bg}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>',
        "dot": f'<svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 15 15"><circle cx="7.5" cy="7.5" r="3.5" fill="{t.text}"/></svg>',
    }
    paths = {}
    for name, svg in svgs.items():
        path = folder / f"{name}-{t.name}.svg"
        if not path.exists() or path.read_text(encoding="utf-8") != svg:
            path.write_text(svg, encoding="utf-8")
        paths[name] = path.as_posix()
    return paths


def stylesheet(t: Tokens) -> str:
    icons = _icons(t)
    return f"""
* {{ outline: none; }}
QWidget {{ color: {t.text}; }}
QMainWindow, QDialog, QWidget#Root {{ background: {t.bg}; }}
QWidget#Content, QStackedWidget#Pages, QScrollArea#Page > QWidget > QWidget, QWidget#PageBody {{ background: {t.bg}; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}

QWidget#Sidebar {{ background: {t.bg}; border-right: 1px solid {t.border}; }}
QWidget#Splash {{ background: {t.bg}; }}

QLabel {{ background: transparent; }}
QLabel[role="title"] {{ font-size: 22px; font-weight: 600; }}
QLabel[role="section"] {{ font-size: 15px; font-weight: 600; }}
QLabel[role="subsection"] {{ font-size: 13px; font-weight: 600; }}
QLabel[role="secondary"] {{ color: {t.text2}; }}
QLabel[role="caption"] {{ color: {t.text2}; font-size: 12px; }}
QLabel[role="figure"] {{ font-size: 26px; font-weight: 500; }}
QLabel[role="mono"] {{ font-family: "{MONO}", "Cascadia Mono", Consolas, monospace; font-size: 12px; }}
QLabel[role="monomuted"] {{ font-family: "{MONO}", "Cascadia Mono", Consolas, monospace; font-size: 12px; color: {t.text2}; }}
QLabel[role="warning"] {{ color: {t.warning}; }}
QLabel[role="error"] {{ color: {t.error}; }}
QLabel[role="body"] {{ font-size: 13px; }}
QLabel a {{ color: {t.text}; }}

QFrame[panel="true"] {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 10px; }}
QFrame[divider="true"] {{ background: {t.border}; border: none; max-height: 1px; min-height: 1px; }}
QFrame[vdivider="true"] {{ background: {t.border}; border: none; max-width: 1px; min-width: 1px; }}

/* Buttons. Two kinds only: primary (filled, one per area) and outlined secondary (everything else).
   No borderless text buttons: every clickable control shows its edge before it is hovered. */
QPushButton {{
    background: {t.surface}; color: {t.text}; border: 1px solid {t.edge}; border-radius: 7px;
    padding: 6px 14px; font-weight: 500; min-height: 18px;
}}
QPushButton:hover {{ background: {t.hover}; border-color: {t.border_hover}; }}
QPushButton:pressed {{ background: {t.pressed}; border-color: {t.border_hover}; }}
QPushButton:disabled {{ color: {t.text3}; background: {t.bg}; border-color: {t.border}; }}
QPushButton:checked {{ background: {t.selected}; border-color: {t.border_hover}; }}
QPushButton[compact="true"] {{ padding: 4px 10px; }}
/* Qt style sheets have no :focus-visible. ThemeManager sets keyboard="true" on the control reached by key. */
QPushButton[keyboard="true"] {{ border: 2px solid {t.focus}; padding: 5px 13px; }}
QPushButton[compact="true"][keyboard="true"] {{ padding: 3px 9px; }}
QPushButton[primary="true"] {{ background: {t.primary_bg}; color: {t.primary_text}; border: 1px solid {t.primary_bg}; }}
QPushButton[primary="true"]:hover {{ background: {t.primary_hover}; border-color: {t.primary_hover}; }}
QPushButton[primary="true"]:pressed {{ background: {t.primary_hover}; border-color: {t.focus}; }}
QPushButton[primary="true"]:disabled {{ background: {t.selected}; color: {t.text3}; border-color: {t.selected}; }}
QPushButton[primary="true"][keyboard="true"] {{ border: 2px solid {t.primary_bg}; }}  /* Button paints the ring */
QPushButton[opens="true"] {{ padding-right: 29px; }}
QPushButton[opens="true"][compact="true"] {{ padding-right: 25px; }}
QPushButton[danger="true"] {{ color: {t.error}; }}
QPushButton[danger="true"]:disabled {{ color: {t.text3}; }}
QPushButton[segment="true"] {{ border-radius: 0px; padding: 5px 16px; }}
QPushButton[segment="first"] {{ border-top-right-radius: 0; border-bottom-right-radius: 0; padding: 5px 16px; }}
QPushButton[segment="last"] {{ border-top-left-radius: 0; border-bottom-left-radius: 0; padding: 5px 16px; }}
QPushButton[segment][keyboard="true"] {{ padding: 4px 15px; }}

QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDateTimeEdit, QComboBox {{
    background: {t.input_bg}; border: 1px solid {t.control}; border-radius: 7px; padding: 5px 8px;
    selection-background-color: {t.selected}; selection-color: {t.text}; placeholder-text-color: {t.text2};
}}
QLineEdit:hover, QPlainTextEdit:hover, QSpinBox:hover, QDateTimeEdit:hover, QComboBox:hover {{ border-color: {t.border_hover}; }}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QDateTimeEdit:focus, QComboBox:focus {{
    border: 1px solid {t.focus};
}}
QLineEdit[role="titleedit"] {{ font-size: 20px; font-weight: 600; border: 1px solid transparent; background: transparent; padding: 2px 4px; }}
QLineEdit[role="titleedit"]:hover {{ border: 1px solid {t.border}; }}
QLineEdit[role="titleedit"]:focus {{ border: 1px solid {t.focus}; background: {t.input_bg}; }}
QPlainTextEdit[role="code"], QTextEdit[role="code"] {{
    font-family: "{MONO}", "Cascadia Mono", Consolas, monospace; font-size: 12px; background: {t.bg};
}}
QComboBox::drop-down, QDateTimeEdit::drop-down {{ border: none; width: 24px; }}
QComboBox::down-arrow, QDateTimeEdit::down-arrow {{ image: url("{icons['chevron']}"); width: 10px; height: 10px; margin-right: 8px; }}
QComboBox QAbstractItemView {{ background: {t.surface}; border: 1px solid {t.border}; selection-background-color: {t.selected};
    selection-color: {t.text}; padding: 4px; outline: none; }}
QSpinBox::up-button, QSpinBox::down-button, QDateTimeEdit::up-button, QDateTimeEdit::down-button {{ width: 0; border: none; }}
QDateTimeEdit {{ font-family: "{MONO}", "Cascadia Mono", Consolas, monospace; font-size: 12px; }}

QCheckBox, QRadioButton {{ spacing: 8px; background: transparent; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 15px; height: 15px; border: 1px solid {t.control}; background: {t.input_bg}; }}
QCheckBox::indicator {{ border-radius: 4px; }}
QRadioButton::indicator {{ border-radius: 8px; }}
QCheckBox::indicator:checked {{ background: {t.text}; border-color: {t.text}; image: url("{icons['check']}"); }}
QRadioButton::indicator:checked {{ background: {t.input_bg}; border: 1px solid {t.text}; image: url("{icons['dot']}"); }}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {t.text2}; }}
QCheckBox[keyboard="true"]::indicator, QRadioButton[keyboard="true"]::indicator {{ border: 2px solid {t.focus}; width: 13px; height: 13px; }}
QCheckBox[keyboard="true"], QRadioButton[keyboard="true"] {{ text-decoration: underline; }}

QTableView, QListView, QTreeView, QListWidget {{
    background: {t.surface}; border: 1px solid {t.border}; border-radius: 10px; gridline-color: transparent;
    selection-background-color: {t.selected}; selection-color: {t.text}; alternate-background-color: {t.surface};
}}
QTableView::item {{ padding: 0 8px; border-bottom: 1px solid {t.border}; }}
QTableView::item:selected {{ background: {t.selected}; color: {t.text}; }}
QTableView::item:hover {{ background: {t.hover}; }}
QTableView::item:selected:hover {{ background: {t.selected}; }}
QTableView:focus, QListWidget:focus {{ border: 1px solid {t.focus}; }}
QListWidget::item {{ padding: 8px 10px; border-radius: 6px; margin: 1px 4px; }}
QListWidget::item:hover {{ background: {t.hover}; }}
QListWidget::item:selected {{ background: {t.selected}; color: {t.text}; }}
QHeaderView {{ background: transparent; border: none; }}
QHeaderView::section {{
    background: {t.surface}; color: {t.text2}; border: none; border-bottom: 1px solid {t.border};
    padding: 7px 8px; font-size: 12px; font-weight: 500;
}}
QHeaderView::section:first {{ border-top-left-radius: 10px; }}
QHeaderView::section:last {{ border-top-right-radius: 10px; }}
QTableCornerButton::section {{ background: {t.surface}; border: none; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {t.scrollbar}; border-radius: 3px; min-height: 30px; margin: 0 2px; }}
QScrollBar::handle:vertical:hover {{ background: {t.scrollbar_hover}; margin: 0 1px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {t.scrollbar}; border-radius: 3px; min-width: 30px; margin: 2px 0; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

QSplitter::handle {{ background: transparent; }}
QSplitter::handle:horizontal {{ width: 9px; }}
QSplitter::handle:vertical {{ height: 9px; }}

QMenu {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 8px; padding: 4px; }}
QMenu::item {{ padding: 6px 22px 6px 12px; border-radius: 5px; }}
QMenu::item:selected {{ background: {t.selected}; }}
QMenu::item:disabled {{ color: {t.text3}; }}
QMenu::separator {{ height: 1px; background: {t.border}; margin: 4px 6px; }}
QToolTip {{ background: {t.surface}; color: {t.text}; border: 1px solid {t.border}; padding: 5px 8px; border-radius: 6px; }}

QProgressBar {{ background: {t.border}; border: none; border-radius: 1px; max-height: 2px; min-height: 2px; }}
QProgressBar::chunk {{ background: {t.text}; border-radius: 1px; }}
QMessageBox QLabel {{ font-size: 13px; }}
"""


def _palette(t: Tokens) -> QPalette:
    p = QPalette()
    c = QColor
    for role, value in (
        (QPalette.Window, t.bg), (QPalette.WindowText, t.text), (QPalette.Base, t.surface),
        (QPalette.AlternateBase, t.surface), (QPalette.Text, t.text), (QPalette.Button, t.surface),
        (QPalette.ButtonText, t.text), (QPalette.Highlight, t.selected), (QPalette.HighlightedText, t.text),
        (QPalette.ToolTipBase, t.surface), (QPalette.ToolTipText, t.text), (QPalette.PlaceholderText, t.text2),
        (QPalette.Mid, t.border), (QPalette.Dark, t.border), (QPalette.Light, t.surface), (QPalette.Link, t.text),
    ):
        p.setColor(role, c(value))
    for role in (QPalette.Text, QPalette.WindowText, QPalette.ButtonText):
        p.setColor(QPalette.Disabled, role, c(t.text3))
    return p


def _set_dwm(widget: QWidget, attribute: int, value: int) -> None:
    if sys.platform != "win32":
        return
    try:
        data = ctypes.c_int(value)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(ctypes.c_void_p(int(widget.winId())), attribute, ctypes.byref(data), 4)
    except (OSError, AttributeError):
        pass


def set_title_bar_dark(widget: QWidget, dark: bool) -> None:
    """Match the native title bar to the theme. Windows 11 also takes the canvas colour; Windows 10 ignores it."""
    bg = QColor((DARK if dark else LIGHT).bg)
    _set_dwm(widget, 20, 1 if dark else 0)  # DWMWA_USE_IMMERSIVE_DARK_MODE
    _set_dwm(widget, 35, bg.red() | bg.green() << 8 | bg.blue() << 16)  # DWMWA_CAPTION_COLOR, 0x00BBGGRR


def set_window_transitions(widget: QWidget, enabled: bool) -> None:
    """Turn the Windows open and close animation of one window off or on (DWMWA_TRANSITIONS_FORCEDISABLED)."""
    _set_dwm(widget, 3, 0 if enabled else 1)


_current: Tokens = LIGHT


def current() -> Tokens:
    """Tokens of the theme applied right now (custom-painted widgets read this when they paint)."""
    return _current


class ThemeManager(QObject):
    changed = Signal(object)  # Tokens

    def __init__(self, app: QApplication, mode: str = "system"):
        super().__init__()
        self.app = app
        self.mode = mode
        self.tokens = LIGHT
        app.focusChanged.connect(self._mark_keyboard_focus)
        hints = QGuiApplication.styleHints()
        if hasattr(hints, "colorSchemeChanged"):
            hints.colorSchemeChanged.connect(lambda *_: self.mode == "system" and self.apply())

    @staticmethod
    def _mark_keyboard_focus(old: QWidget | None, new: QWidget | None) -> None:
        """Buttons and boxes show where the keyboard is, and stay quiet when they are clicked."""
        for widget, on in ((old, False), (new, new is not None and new.window().testAttribute(Qt.WidgetAttribute.WA_KeyboardFocusChange))):
            if isinstance(widget, QAbstractButton) and isValid(widget) and bool(widget.property("keyboard")) != on:
                widget.setProperty("keyboard", on)
                repolish(widget)
                widget.update()

    def system_is_dark(self) -> bool:
        hints = QGuiApplication.styleHints()
        return hasattr(hints, "colorScheme") and hints.colorScheme() == Qt.ColorScheme.Dark

    def set_mode(self, mode: str) -> None:
        self.mode = mode
        self.apply()

    @contextmanager
    def styled_once(self):
        """Build a large widget tree unstyled, then style it in one pass.

        With the stylesheet active, Qt restyles the whole branch every time a widget joins a parent.
        For the main window that is most of the build time.
        """
        self.app.setStyleSheet("")
        try:
            yield
        finally:
            self.app.setStyleSheet(stylesheet(self.tokens))

    def apply(self) -> None:
        dark = self.system_is_dark() if self.mode == "system" else self.mode == "dark"
        self.tokens = DARK if dark else LIGHT
        global _current
        _current = self.tokens
        self.app.setPalette(_palette(self.tokens))
        self.app.setStyleSheet(stylesheet(self.tokens))
        for w in self.app.topLevelWidgets():
            if w.isWindow():
                set_title_bar_dark(w, dark)
        self.changed.emit(self.tokens)


def reduced_motion() -> bool:
    """True when the user turned off animations in Windows (Settings > Accessibility > Visual effects).

    MARKED_REDUCED_MOTION=1/0 overrides the system setting (used by tests and for manual checks).
    """
    import os

    override = os.environ.get("MARKED_REDUCED_MOTION")
    if override is not None:
        return override.strip() not in ("", "0", "false", "no")
    if sys.platform != "win32":
        return False
    try:
        enabled = ctypes.c_bool(True)
        spi_getclientareaanimation = 0x1042
        ok = ctypes.windll.user32.SystemParametersInfoW(spi_getclientareaanimation, 0, ctypes.byref(enabled), 0)
        return bool(ok) and not enabled.value
    except (OSError, AttributeError):
        return False


def repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)
