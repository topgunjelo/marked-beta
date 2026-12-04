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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="marked")
    parser.add_argument("--collect-once", action="store_true", help="collect once and exit")
    parser.add_argument("--import-id", help=argparse.SUPPRESS)
    parser.add_argument("--db", type=Path, help="database path (default: %%LOCALAPPDATA%%\\marked\\marked.db)")
    parser.add_argument("--version", action="version", version=f"Marked {__version__}")
    args = parser.parse_args(argv)

    from app.core.logging_setup import configure_logging
    from app.core.paths import default_db_path

    configure_logging()
    db_path = args.db or default_db_path()
    log.info("marked %s starting (db=%s)", __version__, db_path)

    if args.collect_once:
        try:
            return collect_once(db_path, args.import_id)
        except Exception:  # noqa: BLE001
            log.exception("collect-once failed")
            return 1

    os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication
    from PySide6.QtNetwork import QLocalServer, QLocalSocket
    from PySide6.QtWidgets import QApplication

    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    if sys.platform == "win32":
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("marked.desktop")
    app = QApplication(sys.argv[:1])
    app.setApplicationName("marked")
    app.setApplicationDisplayName("Marked")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("marked")
    app.setStyle("Fusion")
    app.setQuitOnLastWindowClosed(False)

    # single instance: a second launch brings the running window forward
    server_name = f"marked-{os.environ.get('USERNAME', 'user')}"
    probe = QLocalSocket()
    probe.connectToServer(server_name)
    if probe.waitForConnected(300):
        probe.write(b"show")
        probe.flush()
        probe.waitForBytesWritten(300)
        return 0
    QLocalServer.removeServer(server_name)
    server = QLocalServer()
    server.listen(server_name)

    from app.ui.fonts import load_fonts, ui_font
    from app.ui.startup import Startup

    load_fonts()
    app.setFont(ui_font(10))

    # Splash first (themed, logo fades in), database preparation in the background, then the window.
    startup = Startup(app, db_path)

    def on_second_launch() -> None:
        server.nextPendingConnection()
        if startup.window is not None:
            startup.window.bring_to_front()
        else:
            startup.splash.raise_()
            startup.splash.activateWindow()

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
        elif ctx.prefs.get("monitor_on_launch"):
            ctx.monitor.start()

    server.newConnection.connect(on_second_launch)
    startup.ready.connect(on_ready)
    startup.start()

    code = app.exec()
    log.info("marked exiting (%s)", code)
    return code


if __name__ == "__main__":
    sys.exit(main())
