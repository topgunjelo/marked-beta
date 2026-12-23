"""Entry point.

    marked                         start the desktop app
    marked --collect-once [--db P] run one collection pass with the caller's current permissions
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

from app import __version__
from app.core.notice import tell

log = logging.getLogger("marked")


def collect_once(db_path: Path, import_id: str | None = None) -> int:
    from app.core.timeutil import to_utc_iso, utc_now
    from app.services.collection import CollectionService
    from app.services.preferences import Preferences
    from app.storage.db import open_database
    from app.storage.repository import Repository

    repo = Repository(open_database(db_path))
    try:
        lookback = int(Preferences(repo).get("lookback_days"))
        result = CollectionService(repo, lookback_days=lookback, one_time_import=bool(import_id)).collect()
        log.info("collect-once: %d new records, unavailable=%s, errors=%s", result.inserted,
                 list(result.unavailable), result.errors)
        if import_id:
            repo.set_setting("last_admin_import", {
                "id": import_id, "finished_at": to_utc_iso(result.finished_at or utc_now()),
                "new_signins": result.new_signins, "total": result.inserted,
                "security_error": result.unavailable.get("security", ""),
                "partial": bool(result.errors or result.malformed),
            })
        if result.errors:
            return 1
        return 2 if "security" in result.unavailable else 0
    finally:
        repo.conn.close()


def cannot_use_folder(exc: OSError, quiet: bool) -> int:
    from app.core.paths import data_location

    if not quiet:
        tell("Marked cannot start", f"Marked cannot use the folder where it keeps its history.\n\n{data_location()}\n"
             f"{exc.strerror or type(exc).__name__}\n\nCheck that the disk is not full and that you can open this "
             "folder, then start Marked again. Nothing was changed.")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="marked")
    parser.add_argument("--collect-once", action="store_true", help="collect once and exit")
    parser.add_argument("--import-id", help=argparse.SUPPRESS)
    parser.add_argument("--db", type=Path, help="database path (default: %%LOCALAPPDATA%%\\marked\\marked.db)")
    parser.add_argument("--tray", action="store_true", help="open beside the clock, without a window")
    parser.add_argument("--version", action="version", version=f"Marked {__version__}")
    args = parser.parse_args(argv)

    from app.core.logging_setup import configure_logging
    from app.core.paths import default_db_path

    try:
        configure_logging()
        db_path = args.db or default_db_path()
    except OSError as exc:
        return cannot_use_folder(exc, quiet=args.collect_once)
    log.info("marked %s starting (db=%s)", __version__, db_path)

    if args.collect_once:
        try:
            return collect_once(db_path, args.import_id)
        except Exception:  # noqa: BLE001
            log.exception("collect-once failed")
            return 1

    os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")
    from PySide6.QtCore import QObject, Qt, Signal
    from PySide6.QtGui import QGuiApplication
    from PySide6.QtWidgets import QApplication

    from app.core import problems
    from app.core.language import use_english
    from app.ui import single

    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    if sys.platform == "win32":
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("marked.desktop")
    use_english()
    app = QApplication(sys.argv[:1])
    app.setApplicationName("marked")
    app.setApplicationDisplayName("Marked")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("marked")
    app.setStyle("Fusion")
    app.setQuitOnLastWindowClosed(False)

    # single instance: a second launch brings the running window forward
    server_name = f"marked-{os.environ.get('USERNAME', 'user')}"
    running = single.running_copy(server_name, show=not args.tray)
    if running is not None:
        if not args.tray and (text := single.explain(running)):
            tell("Marked is already open", text)
        return 0

    from app.ui.fonts import load_fonts, ui_font
    from app.ui.startup import Startup

    load_fonts()
    app.setFont(ui_font(10))

    # The canvas opens and the logo is written while the database is prepared, then the window takes over.
    startup = Startup(app, db_path, hidden=args.tray)
    server = single.listen(server_name, startup.bring_to_front)
    single.mark_open()

    class Problems(QObject):
        happened = Signal(str)  # an error can come from any thread, its message belongs to this one

    def on_problem(details: str) -> None:
        from app.ui.dialogs.help import show_problem

        show_problem(app.activeWindow(), details)

    bridge = Problems()
    bridge.happened.connect(on_problem, Qt.ConnectionType.QueuedConnection)
    problems.watch(bridge.happened.emit)
    problems.keep_crash_trace()

    def on_ready(window) -> None:
        ctx = window.ctx
        from app.services.recovery import profile_continuity

        warning = profile_continuity(ctx.repo, ctx.db_path)
        if warning:
            from PySide6.QtWidgets import QMessageBox

            from app.ui.dialogs.recovery import verify_copy

            box = QMessageBox(window)
            box.setWindowTitle("Review local history")
            box.setText(warning)
            restore = box.addButton("Verify or restore a copy…", QMessageBox.ButtonRole.ActionRole)
            box.addButton(QMessageBox.StandardButton.Close)
            box.exec()
            if box.clickedButton() is restore:
                verify_copy(window)
        if not ctx.prefs.get("onboarded"):
            from app.ui.dialogs.onboarding import OnboardingDialog

            OnboardingDialog(ctx, window).exec()
        elif ctx.prefs.get("monitor_on_launch") and ctx.monitor.state == "off":
            ctx.monitor.start()

    def on_waiting(window) -> None:
        window.keep_tray()
        if window.ctx.prefs.get("onboarded") and window.ctx.prefs.get("monitor_on_launch"):
            window.ctx.monitor.start()

    startup.ready.connect(on_ready)
    startup.waiting.connect(on_waiting)
    startup.start()

    code = app.exec()
    server.close()
    log.info("marked exiting (%s)", code)
    return code


if __name__ == "__main__":
    sys.exit(main())
