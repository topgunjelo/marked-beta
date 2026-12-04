"""Collapsible sidebar, approved wordmark, protected rail monogram and startup splash (TEST FIXTURES, temporary databases)."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest
from PIL import Image
from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QSize, Qt, QThreadPool
from PySide6.QtGui import QColor, QContextMenuEvent, QDrag, QGuiApplication, QImage, QPainter
from PySide6.QtWidgets import QApplication, QWidget

from app.storage.db import open_database
from app.ui.components.brand import MonogramButton, Wordmark
from app.ui.components.widgets import app_icon
from app.ui.context import AppContext
from app.ui.fonts import load_fonts
from app.ui.startup import FADE_MS, SLOW_HINT_MS, Startup, saved_theme
from app.ui.theme import DARK, LIGHT, ThemeManager, reduced_motion
from tests.fixtures import logon


def close(w) -> None:
    w._shutdown()
    w.hide()
    w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    QThreadPool.globalInstance().waitForDone(10_000)


@pytest.fixture
def window(qtbot, qapp, repo, db_path):
    load_fonts()
    repo.set_setting("onboarded", True)
    theme = ThemeManager(qapp, "light")
    theme.apply()
    from app.ui.main_window import MainWindow

    w = MainWindow(AppContext(repo, db_path, theme))
    w.resize(1320, 840)
    w.show()
    w.activateWindow()
    qtbot.waitExposed(w)
    qtbot.waitUntil(w.isActiveWindow, timeout=3000)
    yield w
    close(w)


# --- sidebar --------------------------------------------------------------------------------------

def visible_controls(w) -> list[QWidget]:
    return [c for c in w.sidebar.findChildren(QWidget) if c.isVisible() and c.focusPolicy() != Qt.FocusPolicy.NoFocus]


def test_expanded_shows_branding_icons_labels_and_collapse(window):
    sb = window.sidebar
    assert sb.wordmark.isVisible() and sb.collapse_btn.isVisible()
    assert all(b.isVisible() and b.icon_name for b in sb.nav.values())
    assert sb.collapse_btn.accessibleName() == "Collapse sidebar"
    assert sb.width() == sb.EXPANDED_WIDTH


def test_collapsed_rail_keeps_navigation_and_content_reclaims_space(window, qtbot):
    pages_before = window.pages.width()
    qtbot.mouseClick(window.sidebar.collapse_btn, Qt.MouseButton.LeftButton)
    qtbot.wait(50)
    sb = window.sidebar
    assert sb.collapsed and sb.width() == sb.COLLAPSED_WIDTH
    assert set(visible_controls(window)) == {sb.monogram, *sb.nav.values()}
    assert not sb.wordmark.isVisible() and all(b.icon_only for b in sb.nav.values())
    assert sb.monogram.accessibleName() == "Expand sidebar"
    assert window.pages.width() >= pages_before + sb.EXPANDED_WIDTH - sb.COLLAPSED_WIDTH - 2


def test_toggling_keeps_page_scroll_selection_and_unsaved_text(window, qtbot):
    repo = window.ctx.repo
    repo.insert_events([logon(i) for i in range(200)])
    cid = repo.create_case("Draft")
    window.ctx.cases_changed.emit()
    window.go("cases")
    cases = window.screens["cases"]
    cases.select_case(cid)
    cases.notes.setFocus()
    qtbot.keyClicks(cases.notes, "typed but not saved yet")
    window.go("timeline")
    tl = window.screens["timeline"]
    tl.period.setCurrentIndex(0)
    tl.refresh()
    tl.table.selectRow(5)
    bar = tl.table.verticalScrollBar()
    bar.setValue(bar.maximum() // 2)
    scroll = bar.value()
    for _ in range(2):
        window.toggle_sidebar()
        qtbot.wait(30)
    window.toggle_sidebar()
    assert window.pages.currentWidget() is tl
    assert bar.value() == scroll
    assert tl.table.selectionModel().isRowSelected(5)
    assert cases.notes.toPlainText() == "typed but not saved yet"


def test_keyboard_collapse_and_reopen_with_the_monogram(window, qtbot):
    sb = window.sidebar
    sb.nav["timeline"].setFocus(Qt.FocusReason.TabFocusReason)
    qtbot.keyClick(window, Qt.Key.Key_Backslash, Qt.KeyboardModifier.ControlModifier)
    assert sb.collapsed
    assert sb.monogram.hasFocus() and sb.monogram.focus_ring_visible  # visible keyboard focus
    qtbot.keyClick(sb.monogram, Qt.Key.Key_Space)
    assert not sb.collapsed
    current = next(b for b in sb.nav.values() if b.isChecked())
    assert current.hasFocus() and current.focus_ring_visible
    qtbot.keyClick(window, Qt.Key.Key_Backslash, Qt.KeyboardModifier.ControlModifier)
    qtbot.keyClick(sb.monogram, Qt.Key.Key_Return)
    assert not sb.collapsed


def test_tab_order_reaches_every_rail_destination(window, qtbot):
    sb = window.sidebar
    sb.set_collapsed(True)
    sb.monogram.setFocus(Qt.FocusReason.TabFocusReason)
    for button in sb.nav.values():
        qtbot.keyClick(QApplication.focusWidget(), Qt.Key.Key_Tab)
        assert button.hasFocus() and button.focus_ring_visible
        qtbot.keyClick(button, Qt.Key.Key_Return)
        assert window.pages.currentWidget() is window.screens[button.key]


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_narrow_rail_destinations_have_names_and_indicate_current_page(window, qtbot, mode):
    window.ctx.theme.set_mode(mode)
    window.resize(window.minimumWidth(), window.minimumHeight())
    sb = window.sidebar
    qtbot.waitUntil(lambda: sb.collapsed)
    assert window.width() == 880
    assert list(sb.nav) == ["overview", "timeline", "investigate", "cases", "reports", "settings"]
    for key, button in sb.nav.items():
        assert button.icon_only and button.isVisible()
        assert button.accessibleName() == key.title() and key.title() in button.toolTip()
        assert sb.childAt(button.mapTo(sb, button.rect().center())) is button
        qtbot.mouseClick(button, Qt.MouseButton.LeftButton)
        assert sb.collapsed and window.pages.currentWidget() is window.screens[key]
        assert [k for k, btn in sb.nav.items() if btn.isChecked()] == [key]
    assert sb.nav["settings"].geometry().top() > sb.nav["reports"].geometry().bottom() + 34


def test_mouse_reopen_has_no_focus_ring(window, qtbot):
    window.sidebar.set_collapsed(True)
    qtbot.mouseClick(window.sidebar.monogram, Qt.MouseButton.LeftButton)
    assert not window.sidebar.collapsed
    assert not any(b.focus_ring_visible for b in window.sidebar.nav.values())


def test_choice_persists_but_narrow_auto_collapse_does_not(window, qtbot):
    prefs = window.ctx.prefs
    window.toggle_sidebar()
    assert prefs.get("sidebar_collapsed") is True
    window.toggle_sidebar()
    assert prefs.get("sidebar_collapsed") is False
    window.resize(900, 700)
    qtbot.waitUntil(lambda: window.sidebar.collapsed, timeout=2000)
    assert prefs.get("sidebar_collapsed") is False  # automatic, not remembered
    window.resize(1300, 800)
    qtbot.waitUntil(lambda: not window.sidebar.collapsed, timeout=2000)


def test_narrow_window_toolbar_does_not_overlap(window, qtbot):
    window.resize(900, 700)
    window.go("timeline")
    qtbot.wait(100)
    tl = window.screens["timeline"]

    def rect(w):  # 0.1.3: the filters live in their own row container, so compare window coordinates
        return w.geometry().translated(w.parentWidget().mapTo(window, w.parentWidget().rect().topLeft()))

    search = rect(tl.search)
    for combo in (tl.period, tl.category, tl.severity, tl.source):
        assert not search.intersects(rect(combo))


# --- logo protection and finish -------------------------------------------------------------------

@pytest.mark.parametrize("make", [lambda w: w.sidebar.wordmark, lambda w: (w.sidebar.set_collapsed(True), w.sidebar.monogram)[1]])
def test_logo_has_no_context_menu(window, qtbot, make):
    logo = make(window)
    assert logo.contextMenuPolicy() == Qt.ContextMenuPolicy.PreventContextMenu
    QApplication.sendEvent(logo, QContextMenuEvent(QContextMenuEvent.Reason.Mouse, QPoint(5, 5), logo.mapToGlobal(QPoint(5, 5))))
    qtbot.mouseClick(logo, Qt.MouseButton.RightButton)
    qtbot.wait(50)
    assert QApplication.activePopupWidget() is None


def test_logo_cannot_be_dragged(window, qtbot, monkeypatch):
    drags = []
    monkeypatch.setattr(QDrag, "exec", lambda self, *a, **k: drags.append(self))
    logo = window.sidebar.wordmark
    qtbot.mousePress(logo, Qt.MouseButton.LeftButton, pos=QPoint(4, 8))
    for x in range(6, 90, 6):
        qtbot.mouseMove(logo, QPoint(x, 10))
    qtbot.mouseRelease(logo, Qt.MouseButton.LeftButton, pos=QPoint(90, 10))
    assert drags == []
    assert not logo.acceptDrops()


def test_dragging_monogram_back_to_press_point_does_not_expand(window, qtbot):
    sb = window.sidebar
    sb.set_collapsed(True)
    mono = sb.monogram
    start = QPoint(6, 20)
    qtbot.mousePress(mono, Qt.MouseButton.LeftButton, pos=start)
    qtbot.mouseMove(mono, QPoint(36, 20))
    qtbot.mouseMove(mono, start)
    qtbot.mouseRelease(mono, Qt.MouseButton.LeftButton, pos=start)
    assert sb.collapsed
    qtbot.mouseClick(mono, Qt.MouseButton.LeftButton)
    assert not sb.collapsed


def test_logo_copy_does_nothing_but_copy_elsewhere_works(window, qtbot):
    cb = QGuiApplication.clipboard()
    cb.setText("sentinel")
    window.sidebar.set_collapsed(True)
    mono = window.sidebar.monogram
    mono.setFocus(Qt.FocusReason.TabFocusReason)
    qtbot.keyClick(mono, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    qtbot.keyClick(mono, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    assert cb.text() == "sentinel"
    window.sidebar.set_collapsed(False)
    window.go("timeline")
    search = window.screens["timeline"].search
    search.setText("copy me")
    search.setFocus()
    search.selectAll()
    qtbot.keyClick(search, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
    assert cb.text() == "copy me"


def render(widget: QWidget, dpr: float) -> QImage:
    img = QImage(int(widget.width() * dpr), int(widget.height() * dpr), QImage.Format.Format_ARGB32_Premultiplied)
    img.setDevicePixelRatio(dpr)
    img.fill(0)
    p = QPainter(img)
    widget.render(p, QPoint(), renderFlags=QWidget.RenderFlag.DrawChildren)
    p.end()
    return img


@pytest.mark.parametrize("tokens", [LIGHT, DARK], ids=["light", "dark"])
@pytest.mark.parametrize("dpr", [1.0, 2.0])
def test_monogram_uses_theme_ink_on_a_transparent_rail(qapp, qtbot, tokens, dpr):
    ThemeManager(qapp, tokens.name).apply()
    m = MonogramButton()
    qtbot.addWidget(m)
    img = render(m, dpr)
    colors = [img.pixelColor(x, y) for x in range(img.width()) for y in range(img.height())]
    ink = QColor("white" if tokens == DARK else "black")
    assert any(c == ink for c in colors)
    assert all(c.alpha() == 0 or c.lightness() == ink.lightness() for c in colors)
    assert all(img.pixelColor(x, int(8 * dpr)).alpha() == 0 for x in range(img.width()))


@pytest.mark.parametrize("tokens", [LIGHT, DARK], ids=["light", "dark"])
def test_wordmark_renders_the_approved_pixels(qapp, qtbot, tokens):
    ThemeManager(qapp, tokens.name).apply()
    w = Wordmark(44)
    qtbot.addWidget(w)
    img = Image.fromqimage(render(w, 1))
    root = Path(__file__).resolve().parents[2]
    color = "white" if tokens == DARK else "black"
    with Image.open(root / "app/ui/assets/branding" / f"wordmark-{color}.png") as asset:
        expected = asset.resize(img.size, Image.Resampling.LANCZOS)
    assert img.size == (195, 44)
    # Independent resampling can differ at antialiased edges.
    actual = img.getchannel("A").tobytes()
    target = expected.getchannel("A").tobytes()
    assert sum(abs(a - b) for a, b in zip(actual, target, strict=True)) / len(target) < 5
    solid = next(i for i, alpha in enumerate(target) if alpha == 255 and actual[i] == 255)
    point = solid % img.width, solid // img.width
    assert max(abs(a - b) for a, b in zip(img.getpixel(point), expected.getpixel(point), strict=True)) <= 1


def test_windows_icon_matches_runtime_at_native_sizes(qapp):
    sizes = (16, 20, 24, 32, 40, 48, 64, 128, 256)
    icon = app_icon(sizes)
    with Image.open(Path(__file__).resolve().parents[2] / "packaging/marked.ico") as packaged:
        assert packaged.ico.sizes() == {(s, s) for s in sizes}
        for size in sizes:
            frame = packaged.ico.getimage((size, size)).convert("RGBA")
            runtime = Image.fromqimage(icon.pixmap(QSize(size, size), 1.0).toImage()).convert("RGBA")
            assert runtime.tobytes() == frame.tobytes()
            assert frame.getpixel((0, 0))[3] < 128
            assert any(min(frame.getpixel((x, y))[:3]) > 220 for y in range(size) for x in range(size))


# --- startup splash -------------------------------------------------------------------------------

class FakeWindow(QWidget):
    def bring_to_front(self):
        self.show()


@pytest.fixture
def startup_env(qapp, db_path):
    load_fonts()
    open_database(db_path).close()
    yield
    for w in QApplication.topLevelWidgets():
        if isinstance(w, FakeWindow) or w.objectName() == "Splash":
            w.close()


def make_startup(qapp, db_path, prepare, reduced=False, factory=None):
    return Startup(qapp, db_path, window_factory=factory or (lambda ctx: FakeWindow()), prepare=prepare, reduced=reduced)


def test_fast_startup_goes_straight_to_the_window(qapp, qtbot, db_path, startup_env):
    s = make_startup(qapp, db_path, prepare=lambda p: None)
    t0 = time.perf_counter()
    s.start()
    assert s.splash.isVisible()
    qtbot.waitUntil(lambda: s.window is not None, timeout=3000)
    elapsed = (time.perf_counter() - t0) * 1000
    assert not s.splash.isVisible() and s.window.isVisible()
    assert elapsed < SLOW_HINT_MS  # no fixed wait for the animation
    assert not s.splash.status.isVisible()


def test_slow_startup_explains_the_wait_and_switches_when_ready(qapp, qtbot, db_path, startup_env):
    finished = {}

    def slow(_path):
        time.sleep((SLOW_HINT_MS + 500) / 1000)
        finished["at"] = time.perf_counter()

    s = make_startup(qapp, db_path, prepare=slow)
    s.start()
    qtbot.waitUntil(lambda: s.splash.status.isVisible(), timeout=SLOW_HINT_MS + 400)
    assert "Preparing" in s.splash.status.text()
    qtbot.waitUntil(lambda: s.window is not None, timeout=5000)
    assert (time.perf_counter() - finished["at"]) < 0.5  # switches as soon as preparation ends
    assert not s.splash.isVisible()


def test_failure_shows_error_and_retry_recovers(qapp, qtbot, db_path, startup_env):
    calls = []

    def flaky(_path):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database is locked")

    s = make_startup(qapp, db_path, prepare=flaky)
    s.start()
    qtbot.waitUntil(lambda: s.splash.actions.isVisible(), timeout=3000)
    assert "database is locked" in s.splash.error.text() and "has not been changed" in s.splash.error.text()
    assert s.window is None and s.splash.isVisible()
    qtbot.mouseClick(s.splash.retry_btn, Qt.MouseButton.LeftButton)
    qtbot.waitUntil(lambda: s.window is not None, timeout=3000)
    assert len(calls) == 2 and not s.splash.isVisible()


def test_window_build_failure_is_also_recoverable(qapp, qtbot, db_path, startup_env):
    built = []

    def factory(ctx):
        built.append(1)
        if len(built) == 1:
            raise ValueError("a screen failed to load")
        return FakeWindow()

    s = make_startup(qapp, db_path, prepare=lambda p: None, factory=factory)
    s.start()
    qtbot.waitUntil(lambda: s.splash.actions.isVisible(), timeout=3000)
    s.splash.retry_btn.click()
    qtbot.waitUntil(lambda: s.window is not None, timeout=3000)


def test_quit_from_the_error_screen(qapp, qtbot, db_path, startup_env, monkeypatch):
    quits = []
    monkeypatch.setattr(qapp, "quit", lambda: quits.append(1))
    s = make_startup(qapp, db_path, prepare=lambda p: (_ for _ in ()).throw(OSError("disk full")))
    s.start()
    qtbot.waitUntil(lambda: s.splash.actions.isVisible(), timeout=3000)
    s.splash.quit_btn.click()
    assert quits == [1] and not s.splash.isVisible()


def test_logo_fades_in_with_the_entrance_curve(qapp, qtbot, db_path, startup_env):
    s = make_startup(qapp, db_path, prepare=lambda p: time.sleep(0.6))
    s.start()
    assert s.splash.fade.duration() == FADE_MS and 200 <= FADE_MS <= 300
    assert s.splash.opacity.opacity() < 1.0
    qtbot.waitUntil(lambda: s.splash.opacity.opacity() == 1.0, timeout=2000)
    curve = s.splash.fade.easingCurve()
    assert curve.valueForProgress(0.25) > 0.6  # strong ease-out: most of the change happens early
    qtbot.waitUntil(lambda: s.window is not None, timeout=3000)


def test_reduced_motion_shows_the_logo_without_a_fade(qapp, qtbot, db_path, startup_env):
    s = make_startup(qapp, db_path, prepare=lambda p: time.sleep(0.3), reduced=True)
    s.start()
    assert s.splash.opacity.opacity() == 1.0
    assert s.splash.fade.state() != s.splash.fade.State.Running
    qtbot.waitUntil(lambda: s.window is not None, timeout=3000)


def test_reduced_motion_setting_can_be_overridden(monkeypatch):
    monkeypatch.setenv("MARKED_REDUCED_MOTION", "1")
    assert reduced_motion() is True
    monkeypatch.setenv("MARKED_REDUCED_MOTION", "0")
    assert reduced_motion() is False


def test_splash_uses_the_saved_theme(qapp, qtbot, db_path, startup_env):
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('theme', ?)", (json.dumps("dark"),))
    conn.commit()
    conn.close()
    assert saved_theme(db_path) == "dark"
    s = make_startup(qapp, db_path, prepare=lambda p: None)
    assert s.theme.tokens.name == "dark"


def test_saved_theme_falls_back_safely(tmp_path):
    assert saved_theme(tmp_path / "missing.db") == "system"
    broken = tmp_path / "broken.db"
    broken.write_bytes(b"not a database")
    assert saved_theme(broken) == "system"


def test_real_main_window_starts_through_the_splash(qapp, qtbot, db_path, startup_env):
    s = Startup(qapp, db_path, reduced=True)
    s.start()
    qtbot.waitUntil(lambda: s.window is not None, timeout=10_000)
    assert s.window.isVisible() and s.window.sidebar is not None
    close(s.window)
