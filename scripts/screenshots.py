"""Render every screen of the real application, in both themes and both detail levels, to PNG files.

Uses a separate data directory. With --demo it uses clearly labelled demo records (FIXTURE-PC) and never
reads this computer's logs; without it, it collects real evidence from this computer.

    python scripts/screenshots.py OUTPUT_DIR [--data-dir DIR] [--demo] [--detail simple|advanced|both] [--narrow]

File names: light-timeline.png is Simple mode (the default), advanced-light-timeline.png is Advanced,
and a -narrow suffix marks the narrowest supported window (880 x 640).
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")  # nothing appears on the screen of whoever runs this


def _use_demo_data(repo):
    """Seed labelled demo records and keep every screen away from this computer's real logs and registry."""
    import app.services.monitor
    import app.ui.dialogs.onboarding
    import app.ui.dialogs.report_dialog
    import app.ui.screens.investigate
    import app.ui.screens.overview
    import app.ui.screens.settings
    from app.forensics.collectors import session_observer
    from app.models.source import SourceState, SourceStatus
    from app.services.collection import CollectionResult
    from scripts.demo_data import DEMO_DEVICES, seed

    class DemoCollection:
        def __init__(self, repo, **_kw):
            self.repo = repo

        def collect(self, cancelled=lambda: False):
            return CollectionResult()

        def collect_range(self, start, end, cancelled=lambda: False):
            return CollectionResult()

        def probe_sources(self):
            return {k: SourceStatus(k, k, r["source_key"], SourceState(r["state"]), r["detail"])
                    for k, r in self.repo.source_statuses().items()}

    session_observer.register = lambda _hwnd: False
    # Labels in demo screenshots must not expose the reviewer's profile or temporary folder.
    demo_location = Path(r"C:\Users\Demo\AppData\Local\marked")
    app.ui.screens.settings.data_dir = app.ui.dialogs.onboarding.data_dir = lambda: demo_location
    for module in (app.services.monitor, app.ui.dialogs.onboarding, app.ui.dialogs.report_dialog,
                   app.ui.screens.investigate, app.ui.screens.settings):
        module.CollectionService = DemoCollection
    app.ui.screens.overview.recognised_usb_storage = lambda: (DEMO_DEVICES, "")
    return seed(repo)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    ap.add_argument("--data-dir", type=Path)
    ap.add_argument("--size", default="1320x840")
    ap.add_argument("--detail", choices=("simple", "advanced", "both"), default="both")
    ap.add_argument("--narrow", action="store_true", help="also render every screen at the narrowest window size")
    ap.add_argument("--demo", action="store_true",
                    help="use labelled demo records (FIXTURE-PC) instead of this computer's logs, for publishable images")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    data_dir = args.data_dir or (args.out / "data")
    if args.demo and (data_dir / "marked.db").exists():
        ap.error("Demo screenshots need a fresh data directory. Choose an unused --data-dir.")
    os.environ["MARKED_DATA_DIR"] = str(data_dir)

    from PySide6.QtCore import QThreadPool
    from PySide6.QtWidgets import QApplication

    from app.core.paths import default_db_path
    from app.core.timeutil import utc_now
    from app.services.collection import CollectionService
    from app.storage.db import open_database
    from app.storage.repository import Repository
    from app.ui.context import AppContext
    from app.ui.fonts import load_fonts, ui_font
    from app.ui.theme import ThemeManager

    app = QApplication([])
    app.setStyle("Fusion")
    fams = load_fonts()
    print("fonts:", sorted(fams))
    app.setFont(ui_font(10))
    db = default_db_path()
    repo = Repository(open_database(db))
    period = None
    if args.demo:
        period = _use_demo_data(repo)
        repo.set_setting("report_folder", r"C:\Users\Demo\Documents\Marked reports")
    else:
        result = CollectionService(repo).collect()
        print("collected", result.inserted, "unavailable", list(result.unavailable))
        repo.set_setting("report_folder", str(args.out / "reports"))
    repo.set_setting("onboarded", True)

    from app.ui.main_window import MainWindow

    theme = ThemeManager(app, "light")
    theme.apply()
    ctx = AppContext(repo, db, theme)
    w = MainWindow(ctx)
    width, height = (int(x) for x in args.size.split("x"))
    w.resize(width, height)
    w.show()

    def settle(seconds: float = 0.6) -> None:
        end = time.time() + seconds
        while time.time() < end:
            app.processEvents()
            QThreadPool.globalInstance().waitForDone(50)
        app.processEvents()

    settle(1.0)
    inv = w.screens["investigate"]
    start, end = period or (utc_now() - timedelta(days=1), utc_now())
    inv.investigate_range(start, end)
    settle(3.0)
    if inv.result is not None and inv.result.findings:
        case_id = repo.create_case("Laptop left at the library", inv.result.start, inv.result.end,
                                   "\n".join(inv.result.summary), inv.result.findings, inv.result.evidence_sources(),
                                   coverage_gaps=inv.result.gaps, event_uids=[e.event_uid for e in inv.result.events])
        for uid in inv.result.findings[0].event_uids[:6]:
            repo.set_case_event_note(case_id, uid, "Checked: matches my own use")
        repo.update_case(case_id, notes="Left the laptop at the library desk for two hours. Reviewing what Windows recorded.")
        ctx.cases_changed.emit()

    details = ("simple", "advanced") if args.detail == "both" else (args.detail,)
    sizes = [("", (width, height))] + ([("-narrow", (880, 640))] if args.narrow else [])
    for detail in details:
        ctx.set_detail_level(detail)
        prefix = "" if detail == "simple" else "advanced-"
        for suffix, (sw, sh) in sizes:
            w.resize(sw, sh)
            settle(0.4)
            for mode in ("light", "dark"):
                theme.set_mode(mode)
                settle(0.4)
                for page in ("overview", "timeline", "investigate", "cases", "reports", "settings"):
                    w.go(page)
                    settle(1.2)
                    if page == "timeline":
                        w.screens["timeline"].table.selectRow(0)
                        settle(0.4)
                    if page == "cases":
                        w.screens["cases"].list.setCurrentRow(0)
                        settle(0.4)
                        w.screens["cases"].table.selectRow(0)
                        settle(0.3)
                    path = args.out / f"{prefix}{mode}-{page}{suffix}.png"
                    w.grab().save(str(path))
                    print("saved", path.name)
                    if page == "settings":  # the Rules and Privacy sections sit further down the page
                        settings = w.screens["settings"]
                        for name, box in (("rules", settings.rules_box), ("privacy", settings.open_data.parentWidget())):
                            settings.page.ensureWidgetVisible(box, 0, 40)
                            settings.page.verticalScrollBar().setValue(box.mapTo(settings.page.widget(), box.rect().topLeft()).y() - 20)
                            settle(0.3)
                            w.grab().save(str(args.out / f"{prefix}{mode}-settings-{name}{suffix}.png"))
                        settings.page.verticalScrollBar().setValue(0)
    ctx.set_detail_level("simple")
    w.resize(width, height)
    for mode in ("light", "dark"):
        theme.set_mode(mode)
        w.go("timeline")
        w.sidebar.set_collapsed(True)
        settle(0.5)
        w.grab().save(str(args.out / f"{mode}-timeline-collapsed.png"))
        w.sidebar.set_collapsed(False)
        print("saved collapsed", mode)

    from PySide6.QtWidgets import QWidget

    from app.ui.startup import Startup

    for mode in ("light", "dark"):
        repo.set_setting("theme", mode)
        s = Startup(app, db, window_factory=lambda ctx: QWidget(), prepare=lambda p: time.sleep(0.8), reduced=True)
        s.start()
        settle(0.3)
        s.splash.grab().save(str(args.out / f"{mode}-splash.png"))
        settle(1.0)
        if s.window is not None:
            s.window.close()
        print("saved splash", mode)
    theme.set_mode("light")

    from app.ui.dialogs.onboarding import OnboardingDialog

    for mode in ("light", "dark"):
        theme.set_mode(mode)
        dlg = OnboardingDialog(ctx, w)
        dlg.show()
        settle(0.4)
        dlg.grab().save(str(args.out / f"{mode}-onboarding-1.png"))
        dlg.more.click()
        settle(1.5)
        dlg.grab().save(str(args.out / f"{mode}-onboarding-2.png"))
        dlg.close()
        print("saved onboarding", mode)
    w.quit()
    return 0


if __name__ == "__main__":
    sys.exit(main())
