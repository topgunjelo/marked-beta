"""Settings: appearance, detail level, monitoring, evidence sources, rules, privacy and data."""

from __future__ import annotations

import re
from datetime import timedelta

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

from app import __version__
from app.core.paths import data_dir, log_dir, reports_dir
from app.core.timeutil import format_local, from_utc_iso, utc_now
from app.forensics import plain_language as plain
from app.forensics.rules.engine import RULES
from app.forensics.sources import EVIDENCE_SOURCES, OBSERVER
from app.models.source import SourceState
from app.services.collection import CollectionService
from app.services.elevation import check_import_access, run_elevated_collection
from app.storage.repository import EventFilter
from app.ui.components.widgets import (
    FlowLayout,
    NumberBox,
    PageHeader,
    Segmented,
    button,
    clear_layout,
    column_page,
    divider,
    label,
    panel,
)
from app.ui.context import AppContext
from app.ui.dialogs.report_dialog import open_folder
from app.ui.tasks import run_task

RETENTION = [("Keep everything", 0), ("30 days", 30), ("90 days", 90), ("180 days", 180), ("1 year", 365)]
# Advanced mode: the unit shown after each rule's number field
PARAM_LABELS = {"threshold": "failures", "window_minutes": "minutes", "min_failures": "failures before",
                "startup_minutes": "minutes after startup"}
PARAM_NAMES = {"threshold": "Number of failed sign-ins", "window_minutes": "Minutes",
               "min_failures": "Number of failed tries", "startup_minutes": "Minutes after startup"}
PARAM_RANGE = (1, 1440)


class SettingsNumberBox(NumberBox):
    def wheelEvent(self, event) -> None:  # noqa: N802
        event.ignore()  # Let the surrounding scroll area handle the gesture, even when focused.


class SettingsComboBox(QComboBox):
    def wheelEvent(self, event) -> None:  # noqa: N802
        if self.view().isVisible():
            super().wheelEvent(event)
        else:
            event.ignore()

DETAIL_HELP = {
    "simple": "Simple explains each event and what the evidence can establish.",
    "advanced": "Advanced shows technical evidence and lets you compare two Timeline records field by field.",
}


def section(title: str, intro: str = "") -> tuple[QWidget, QVBoxLayout]:
    frame, lay = panel(margins=(20, 16, 20, 18), spacing=10)
    frame.title_label = label(title, "section")
    lay.addWidget(frame.title_label)
    frame.intro_label = label(intro, "secondary", wrap=True)
    frame.intro_label.setVisible(bool(intro))
    lay.addWidget(frame.intro_label)
    return frame, lay


def set_section_text(frame, title: str, intro: str) -> None:
    frame.title_label.setText(title)
    frame.intro_label.setText(intro)
    frame.intro_label.setVisible(bool(intro))


def number_with_unit(box: NumberBox, unit: str) -> QWidget:
    """A number field followed by its unit as a separate label, so the unit can never overflow the field."""
    w = QWidget()
    row = QHBoxLayout(w)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(6)
    row.addWidget(box)
    unit_label = label(unit, "body")
    row.addWidget(unit_label)
    w.unit_label = unit_label
    return w


class SettingsScreen(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._last_import_id = (ctx.repo.get_setting("last_admin_import") or {}).get("id")
        p = ctx.prefs
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        page, lay = column_page(880)
        self.page = page
        lay.addWidget(PageHeader("Settings"))

        # appearance
        box, bl = section("Appearance")
        self.theme = Segmented([("system", "System"), ("light", "Light"), ("dark", "Dark")])
        self.theme.set_value(p.get("theme"))
        self.theme.changed.connect(self._theme)
        bl.addWidget(self.theme)
        self.show_recent = QCheckBox("Show recent case titles in the sidebar")
        self.show_recent.setChecked(p.get("show_recent_cases"))
        self.show_recent.toggled.connect(lambda checked: p.set("show_recent_cases", checked))
        bl.addWidget(self.show_recent)
        lay.addWidget(box)

        # detail level
        box, bl = section("How much detail")
        self.detail = Segmented([("simple", "Simple"), ("advanced", "Advanced")])
        self.detail.set_value("simple" if ctx.simple else "advanced")
        self.detail.setAccessibleName("How much detail")
        self.detail.changed.connect(self._detail)
        bl.addWidget(self.detail)
        for key in ("simple", "advanced"):
            bl.addWidget(label(DETAIL_HELP[key], "secondary", wrap=True))
        lay.addWidget(box)

        # monitoring
        self.monitoring_box, bl = section("Monitoring")
        self.monitor_launch = QCheckBox("Start monitoring when Marked opens")
        self.monitor_launch.setChecked(bool(p.get("monitor_on_launch")))
        self.monitor_launch.toggled.connect(lambda v: p.set("monitor_on_launch", v))
        self.tray = QCheckBox("Keep Marked running in the system tray when the window is closed")
        self.tray.setChecked(bool(p.get("close_to_tray")))
        self.tray.toggled.connect(lambda v: p.set("close_to_tray", v))
        bl.addWidget(self.monitor_launch)
        self.track_sessions = QCheckBox("Record session changes while Marked is open")
        self.track_sessions.setToolTip("Includes lock, unlock and session connection changes even when scheduled imports are paused.")
        self.track_sessions.setChecked(bool(p.get("session_tracking")))
        self.track_sessions.toggled.connect(lambda enabled: p.set("session_tracking", enabled))
        bl.addWidget(self.track_sessions)
        bl.addWidget(self.tray)
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        self.interval = SettingsNumberBox(15, 3600, int(p.get("monitor_interval_seconds")))
        self.interval.setAccessibleName("Check interval in seconds")
        self.interval.valueChanged.connect(self._interval)
        self.lookback = SettingsNumberBox(1, 365, int(p.get("lookback_days")))
        self.lookback.setAccessibleName("First check looks back this many days")
        self.lookback.valueChanged.connect(self._lookback)
        self.interval_label = label("", "body")
        self.lookback_label = label("", "body")
        grid.addWidget(self.interval_label, 0, 0)
        grid.addWidget(number_with_unit(self.interval, "seconds"), 0, 1)
        grid.addWidget(self.lookback_label, 1, 0)
        grid.addWidget(number_with_unit(self.lookback, "days"), 1, 1)
        grid.setColumnStretch(2, 1)
        bl.addLayout(grid)
        lay.addWidget(self.monitoring_box)

        # evidence sources
        self.sources_box, bl = section("Evidence sources")
        self.expanded_sources: set[str] = set()
        self.sources_layout = QVBoxLayout()
        self.sources_layout.setSpacing(10)
        bl.addLayout(self.sources_layout)
        row = QHBoxLayout()
        self.check_btn = button("Check sources again")
        self.check_btn.clicked.connect(self._check_sources)
        self.admin_btn = button("Check sign-in history…")
        self.admin_btn.setToolTip("Check current access before a one-time import. Background permissions stay the same.")
        self.admin_btn.clicked.connect(self._admin_collect)
        row.addWidget(self.check_btn)
        row.addWidget(self.admin_btn)
        row.addStretch(1)
        bl.addLayout(row)
        self.sources_status = label("", "secondary", wrap=True)
        bl.addWidget(self.sources_status)
        self.signins_btn = button("View saved sign-ins")
        self.signins_btn.clicked.connect(ctx.view_signins.emit)
        bl.addWidget(self.signins_btn, 0, Qt.AlignmentFlag.AlignLeft)
        lay.addWidget(self.sources_box)

        # rules
        self.rules_box, bl = section("Rules")
        self.rules_layout = QVBoxLayout()
        self.rules_layout.setSpacing(12)
        bl.addLayout(self.rules_layout)
        lay.addWidget(self.rules_box)

        # privacy and data
        from app.ui.view_lock import settings_panel
        self.view_lock_panel = settings_panel(ctx)
        lay.addWidget(self.view_lock_panel)
        box, bl = section("Privacy and data", "Everything Marked collects stays in a database on this computer. "
                                              "Marked has no account, sends no telemetry and makes no network requests. "
                                              "It does not record keystrokes, screens, audio or video.")
        drow = QHBoxLayout()
        drow.setSpacing(10)
        self.data_path = label(str(data_dir()), "monomuted", wrap=True, selectable=True)
        drow.addWidget(self.data_path, 1)
        activity = button("Review recent security actions")
        def show_approvals():
            history = self.ctx.repo.get_setting("sensitive_action_history") or []
            text = "\n".join(f"{row['at']}  {row['action']}  {row['result']}" for row in reversed(history))
            QMessageBox.information(self, "Recent security actions",
                                    "This history stays on this PC. Someone with file access can change it.\n\n" +
                                    (text or "No actions recorded."))
        activity.clicked.connect(show_approvals)
        # Keep security decisions visible in the existing privacy section.
        self.open_data = button("Open data folder")
        self.open_data.setToolTip("Opens the folder that holds Marked's database in File Explorer")
        self.open_data.clicked.connect(lambda: self.ctx.status_message.emit(open_folder(data_dir()) or "Opened data folder."))
        drow.addWidget(self.open_data)
        bl.addLayout(drow)
        bl.addWidget(activity, 0, Qt.AlignmentFlag.AlignLeft)
        from app.services.recovery import backup_status
        self.backup_status = label(backup_status(self.ctx.repo), "secondary", wrap=True)
        self.ctx.data_changed.connect(lambda: self.backup_status.setText(backup_status(self.ctx.repo)))
        bl.addWidget(self.backup_status)
        from app.ui.components.copy_schedule import CopySchedule
        self.copy_schedule = CopySchedule(ctx)
        bl.addWidget(self.copy_schedule)
        bl.addWidget(label("The database is not encrypted by Marked. It is protected by your Windows account's folder "
                           "permissions; use BitLocker or Device Encryption to protect it at rest.", "secondary", wrap=True))
        rrow = QHBoxLayout()
        self.retention_label = label("", "body")
        rrow.addWidget(self.retention_label)
        self.retention = SettingsComboBox()
        for text, days in RETENTION:
            self.retention.addItem(text, days)
        self.retention.setCurrentIndex(max(0, self.retention.findData(int(p.get("retention_days")))))
        self.retention.currentIndexChanged.connect(self._retention)
        self.retention.setAccessibleName("Delete history older than")
        rrow.addWidget(self.retention)
        rrow.addStretch(1)
        bl.addLayout(rrow)
        self.kept_label = label("", "secondary", wrap=True)
        bl.addWidget(self.kept_label)
        self.include_computer = QCheckBox("Include this computer's name in reports by default")
        self.include_computer.setChecked(bool(p.get("report_include_computer")))
        self.include_computer.toggled.connect(lambda v: p.set("report_include_computer", v))
        bl.addWidget(self.include_computer)
        self.report_folder_label = label(str(p.get("report_folder") or reports_dir()), "secondary", wrap=True)
        folder_row = QHBoxLayout()
        folder_row.addWidget(self.report_folder_label, 1)
        folder_button = button("Change default report folder…")
        folder_button.clicked.connect(self._report_folder)
        folder_row.addWidget(folder_button)
        bl.addLayout(folder_row)
        bl.addWidget(divider())
        drow = QHBoxLayout()
        clear = button("Delete collected history…", danger=True)
        clear.clicked.connect(self._delete_history)
        clear_cases = button("Delete all cases…", danger=True)
        clear_cases.clicked.connect(self._delete_cases)
        drow.addWidget(clear)
        drow.addWidget(clear_cases)
        self._delete_buttons = (clear, clear_cases, self.retention)
        drow.addStretch(1)
        bl.addLayout(drow)
        self.data_status = label("", "secondary", wrap=True)
        bl.addWidget(self.data_status)
        self.cleanup_status = label("", "secondary", wrap=True)
        bl.addWidget(self.cleanup_status)
        self.disk_status = label("Disk cleanup is pending. Marked will retry automatically.", "secondary", wrap=True)
        bl.addWidget(self.disk_status)
        self.refresh_disk_status()
        ctx.cases_changed.connect(self.refresh_disk_status)
        lay.addWidget(box)

        # about
        box, bl = section("About")
        bl.addWidget(label(f"Marked {__version__}", "body"))
        bl.addWidget(label("Typefaces: Instrument Sans and IBM Plex Mono, both under the SIL Open Font License 1.1.",
                           "secondary", wrap=True))
        bl.addWidget(label("Marked is a personal investigation tool, not antivirus software. It cannot prove that a "
                           "computer has not been compromised.", "secondary", wrap=True))
        logs = button("Open log folder")
        logs.setToolTip("Opens the folder with Marked's own diagnostic logs in File Explorer")
        logs.clicked.connect(lambda: self.ctx.status_message.emit(open_folder(log_dir()) or "Opened log folder."))
        onboarding = button("Show the introduction again")
        onboarding.clicked.connect(self._onboarding)
        arow = QHBoxLayout()
        arow.addWidget(logs)
        arow.addWidget(onboarding)
        arow.addStretch(1)
        bl.addLayout(arow)
        lay.addWidget(box)
        lay.addStretch(1)
        outer.addWidget(page)
        self._apply_wording()
        ctx.data_changed.connect(self.render_sources)
        ctx.detail_changed.connect(self._detail_changed)
        ctx.preference_changed.connect(self._preference_changed)

    def _report_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Default report folder", self.report_folder_label.text())
        if folder:
            self.ctx.prefs.set("report_folder", folder)

    def _preference_changed(self, key: str) -> None:
        if key == "report_folder":
            self.report_folder_label.setText(str(self.ctx.prefs.get(key) or reports_dir()))

    def showEvent(self, e) -> None:
        super().showEvent(e)
        self.render_sources()

    # --- Simple / Advanced ----------------------------------------------------------------------

    def _detail(self, level: str) -> None:
        self.ctx.set_detail_level(level)

    def _detail_changed(self, simple: bool) -> None:
        bar = self.page.verticalScrollBar()
        pos = bar.value()
        self.detail.set_value("simple" if simple else "advanced")
        self._apply_wording()
        if self.isVisible():
            self.render_sources()
        self.page.sync()
        bar.setValue(pos)

    def _apply_wording(self) -> None:
        simple = self.ctx.simple
        set_section_text(
            self.monitoring_box, "Monitoring",
            "Marked can keep checking for new activity in the background. You always see it in the sidebar and the "
            "system tray, and you can pause or stop it at any time." if simple else
            "Monitoring reads new records from the Windows logs at a fixed interval. It is always visible in the "
            "sidebar and the system tray, and you can pause or stop it at any time.")
        self.interval_label.setText("Check for new activity every" if simple else "Check for new records every")
        self.lookback_label.setText("The first check looks back" if simple else "The first collection imports the last")
        set_section_text(
            self.sources_box, "What Marked can see" if simple else "Evidence sources",
            "Check which activity records are available on this PC." if simple else
            "Source availability, retained history and access requirements.")
        self.check_btn.setText("Check again" if simple else "Check sources again")
        self.admin_btn.setText("Check sign-in history…" if simple else "Import Security log once…")
        set_section_text(
            self.rules_box, "Rules",
            "These rules decide what Marked points out to you. Turning one off only hides what it would point out; "
            "it never deletes anything." if simple else
            "Findings come from these documented rules. Turning a rule off hides its findings in new investigations; "
            "it never removes evidence.")
        self.retention_label.setText("Delete activity older than" if simple else "Delete records older than")
        self.kept_label.setText("Automatic cleanup keeps bookmarks and events saved to cases." if simple
                                else "Retention excludes records that are bookmarked or attached to a case.")
        self.render_rules()

    # --- rules ----------------------------------------------------------------------------------

    def render_rules(self) -> None:
        """Simple: plain names and readable sentences with the numbers inline. Advanced: rule IDs and units."""
        clear_layout(self.rules_layout)
        p = self.ctx.prefs
        cfg = p.rule_config()
        simple = self.ctx.simple
        self.rule_checks: dict[str, QCheckBox] = {}
        self.rule_fields: dict[tuple[str, str], NumberBox] = {}
        for rule in RULES:
            rc = cfg.get(rule.rule_id, {})
            name = plain.RULES[rule.rule_id] if simple else f"{rule.rule_id}   {rule.name}"
            check = QCheckBox(name)
            check.setChecked(rc.get("enabled", True))
            check.toggled.connect(lambda v, rid=rule.rule_id: p.set_rule(rid, enabled=v))
            self.rule_checks[rule.rule_id] = check

            def field(key: str, default: int, rid: str = rule.rule_id, rname: str = name, conf: dict = rc) -> NumberBox:
                box = SettingsNumberBox(*PARAM_RANGE, int(conf.get(key, default)))
                box.setAccessibleName(f"{rname}: {PARAM_NAMES.get(key, key)}")
                box.valueChanged.connect(lambda v, k=key: p.set_rule(rid, **{k: v}))
                self.rule_fields[(rid, key)] = box
                return box

            block = QVBoxLayout()
            block.setSpacing(4)
            if simple:
                block.addWidget(check)
                text = plain.RULE_SENTENCES[rule.rule_id]
                if not rule.params:
                    sentence_label = label(text, "secondary", wrap=True)
                    sentence_label.setContentsMargins(25, 0, 0, 0)  # line up with the checkbox text
                    block.addWidget(sentence_label)
                else:
                    sentence = FlowLayout(h_spacing=5, v_spacing=4)
                    sentence.setContentsMargins(25, 0, 0, 0)
                    for i, part in enumerate(re.split(r"\{(\w+)\}", text)):
                        if i % 2:
                            sentence.addWidget(field(part, int(rule.params.get(part, 1))))
                        elif part.strip():
                            sentence.addWidget(label(part.strip(), "secondary"))
                    holder = QWidget()
                    holder.setLayout(sentence)
                    block.addWidget(holder)
            else:
                row = FlowLayout(h_spacing=10, v_spacing=6)
                row.addWidget(check)
                for key, default in rule.params.items():
                    row.addWidget(number_with_unit(field(key, int(default)), PARAM_LABELS.get(key, key)))
                holder = QWidget()
                holder.setLayout(row)
                block.addWidget(holder)
                summary = label(rule.summary, "secondary", wrap=True)
                summary.setContentsMargins(25, 0, 0, 0)
                block.addWidget(summary)
            self.rules_layout.addLayout(block)

    # --- sources --------------------------------------------------------------------------------

    def render_sources(self) -> None:
        lay = self.sources_layout
        clear_layout(lay)
        simple = self.ctx.simple
        statuses = self.ctx.repo.source_statuses()
        counts = self.ctx.repo.channel_counts()
        receipt = self.ctx.repo.get_setting("last_admin_import") or {}
        has_signins = bool(counts.get("Security") and self.ctx.repo.query_events(
            EventFilter(channels={"Security"}, event_ids=(4624, 4625)), limit=1))
        self.signins_btn.setVisible(has_signins)
        for index, src in enumerate(EVIDENCE_SOURCES):
            if index:
                lay.addWidget(divider())
            g = QVBoxLayout()
            g.setSpacing(6)
            top = FlowLayout(h_spacing=14, v_spacing=4)
            top.addWidget(label(plain.source_name(src.key, src.name, simple), "subsection"))
            row = statuses.get(src.key)
            since = ""
            if src.channel == OBSERVER:
                state_text = self.ctx.observer_status
                role = "warning" if not self.ctx.observer_active and self.track_sessions.isChecked() else "caption"
            else:
                state = SourceState(row["state"]) if row else SourceState.UNKNOWN
                state_text = plain.SOURCE_STATE[state.value] if simple else state.label
                role = "warning" if state in (SourceState.ACCESS_DENIED, SourceState.ERROR) else "caption"
                if row and row["oldest_record_utc"]:
                    since = format_local(from_utc_iso(row["oldest_record_utc"]), False)
            n = counts.get(src.channel, 0)
            count_text = f"{n:,} event{'s' if n != 1 else ''} kept" if simple else f"{n:,} stored"
            top.addWidget(label(state_text, role))
            holder = QWidget()
            holder.setLayout(top)
            g.addWidget(holder)
            g.addWidget(label(plain.SOURCE_COVERS[src.key] if simple else src.covers, "secondary", wrap=True))
            metadata = [count_text]
            if since:
                metadata.append(f"Earliest available: {since}")
            g.addWidget(label("   ·   ".join(metadata), "caption", wrap=True))
            if src.key == "security" and receipt:
                g.addWidget(label(self._import_summary(receipt), "secondary", wrap=True))
                g.addWidget(label("The access status above is for regular background checks.", "secondary", wrap=True))
            if src.channel != OBSERVER and row and row["state"] in ("access_denied", "not_installed", "error"):
                if simple:
                    help_text = plain.SOURCE_HELP.get(src.key) or "Marked will try again next time it checks."
                else:
                    help_text = src.requirement + "\n\n" + src.guidance
                details = label(help_text, "secondary", wrap=True, selectable=True)
                toggle = button("Access details")
                toggle.setCheckable(True)
                toggle.setAccessibleName(f"Access details for {src.name}")
                toggle.setChecked(src.key in self.expanded_sources)
                details.setVisible(toggle.isChecked())
                toggle.toggled.connect(details.setVisible)
                toggle.toggled.connect(lambda on, key=src.key: self._source_expanded(key, on))
                g.addWidget(toggle, 0, Qt.AlignmentFlag.AlignLeft)
                g.addWidget(details)
            lay.addLayout(g)

    def _source_expanded(self, key: str, expanded: bool) -> None:
        if expanded:
            self.expanded_sources.add(key)
        else:
            self.expanded_sources.discard(key)

    @staticmethod
    def _import_summary(receipt: dict) -> str:
        n = receipt["new_signins"]
        when = format_local(from_utc_iso(receipt["finished_at"]))
        text = f"One-time check on {when}: saved {n:,} new sign-in {'record' if n == 1 else 'records'}."
        if receipt.get("security_error"):
            text += " " + str(receipt["security_error"])
        elif receipt.get("partial"):
            text += " Some records could not be read."
        return text

    def sync_import(self) -> None:
        """Also picks up a child that finished after its Windows wait timed out."""
        receipt = self.ctx.repo.get_setting("last_admin_import")
        if receipt and receipt["id"] != self._last_import_id:
            self._last_import_id = receipt["id"]
            if self.ctx.repo.get_setting("first_check") is None:
                self.ctx.repo.set_setting("first_check", {
                    "count": receipt["total"], "finished": receipt["finished_at"],
                    "signins_unavailable": bool(receipt["security_error"]), "partial": receipt["partial"],
                })
            self.sources_status.setText(self._import_summary(receipt))
            self.ctx.data_changed.emit()
            self.ctx.import_finished.emit()

    def _check_sources(self) -> None:
        self.check_btn.setEnabled(False)
        self.admin_btn.setEnabled(False)
        run_task(self, self.ctx.db_path, lambda repo, _p: CollectionService(repo).probe_sources(),
                 lambda _r: (self.check_btn.setEnabled(True), self.admin_btn.setEnabled(True), self.render_sources(),
                             self.sources_status.setText("Checked." if self.ctx.simple else "Sources checked.")),
                 lambda m: (self.check_btn.setEnabled(True), self.admin_btn.setEnabled(True), self.sources_status.setText(m)))

    def _admin_collect(self) -> None:
        self.admin_btn.setEnabled(False)
        self.check_btn.setEnabled(False)
        self.sources_status.setText("Checking access to Windows sign-in history…")
        db = self.ctx.db_path

        def finish(message):
            self.admin_btn.setEnabled(True)
            self.check_btn.setEnabled(True)
            self.sources_status.setText(message)
            self.render_sources()

        def done(result):
            _, message = result
            self.sync_import()
            receipt = self.ctx.repo.get_setting("last_admin_import")
            finish(self._import_summary(receipt) if receipt else message)

        def ready(access):
            reader, error = access
            if error:
                finish(error)
                return
            prompt = ("Windows denied regular access. Allow the installed Marked Security Reader to request "
                      "administrator permission for a one-time import?" if reader else
                      "Use your current access for a one-time import?")
            days = max(1, min(365, int(self.ctx.prefs.get("lookback_days"))))
            prompt += (f" Marked will check the past {days} {'day' if days == 1 else 'days'} for sign-ins, "
                       "locks, program starts, clock changes and cleared logs. Background access stays the same.")
            answer = QMessageBox.question(self, "Check sign-in history", prompt,
                                          QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                                          QMessageBox.StandardButton.Cancel)
            if answer != QMessageBox.StandardButton.Yes:
                finish("One-time import cancelled.")
                return
            self.sources_status.setText("Checking Windows activity…")
            run_task(self, db, lambda repo, _p: run_elevated_collection(repo, allow_reader=reader), done, finish)

        run_task(self, db, lambda repo, _p: check_import_access(repo), ready, finish)

    # --- preferences ----------------------------------------------------------------------------

    def _theme(self, mode: str) -> None:
        self.ctx.prefs.set("theme", mode)
        self.ctx.theme.set_mode(mode)

    def _interval(self, v: int) -> None:
        self.ctx.prefs.set("monitor_interval_seconds", v)

    def _lookback(self, v: int) -> None:
        self.ctx.prefs.set("lookback_days", v)

    def _retention(self) -> None:
        days = int(self.retention.currentData())
        previous = int(self.ctx.prefs.get("retention_days"))
        if days and (not previous or days < previous):
            count = self.ctx.repo.cleanup_count(utc_now() - timedelta(days=days))
            answer = QMessageBox.question(
                self, "Shorten activity history?",
                f"About {count:,} events are currently eligible. Marked can immediately delete activity older than {days} days. "
                "Bookmarks and events saved to cases are kept. Apply this cleanup schedule?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel, QMessageBox.StandardButton.Cancel,
            )
            if (answer != QMessageBox.StandardButton.Yes or not self.ctx.approve(
                    self, "shorten_retention", f"Allow Marked to keep unprotected history for {days} days?")
                    or previous != int(self.ctx.prefs.get("retention_days"))):
                with QSignalBlocker(self.retention):
                    self.retention.setCurrentIndex(self.retention.findData(int(self.ctx.prefs.get("retention_days"))))
                return
        self.ctx.prefs.set("retention_days", days)

    def refresh_disk_status(self) -> None:
        self.disk_status.setVisible(self.ctx.repo.scrub_pending())

    def _delete_history(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle("Delete collected history")
        box.setText("Delete collected history outside saved cases?")
        approved_at = utc_now()
        protected = self.ctx.repo.case_versions()
        snapshot = self.ctx.repo.max_event_id()
        count = self.ctx.repo.cleanup_count()
        box.setInformativeText(f"About {count:,} events are outside cases. This also removes bookmarked events outside cases. Events saved to cases are kept. "
                               "Windows logs, exported reports and separate recovery copies remain. "
                               "Later checks may import activity that Windows still retains.")
        box.setStandardButtons(QMessageBox.StandardButton.Cancel | QMessageBox.StandardButton.Yes)
        box.setDefaultButton(QMessageBox.StandardButton.Cancel)
        box.button(QMessageBox.StandardButton.Yes).setText("Delete history")
        if box.exec() == QMessageBox.StandardButton.Yes and self.ctx.approve(
                self, "delete_history", "Delete the collected activity outside your saved cases?"):
            lookback = int(self.ctx.prefs.get("lookback_days"))
            self.data_status.setText("Deleting collected history…")

            def done(n: int) -> None:
                self.data_status.setText(f"Removed {n:,} {'record' if n == 1 else 'records'} from history. "
                                         f"The next collection checks readable Windows logs for the last {lookback} days.")
                self.ctx.data_changed.emit()

            self._run_delete(lambda repo, _p: repo.delete_all_events(snapshot, approved_at, protected=protected), done)

    def _delete_cases(self) -> None:
        versions = self.ctx.repo.case_versions()
        ids = list(versions)
        if not ids:
            self.data_status.setText("There are no cases.")
            return
        answer = QMessageBox.question(self, "Delete all cases",
                                      f"Delete {len(ids)} saved {'case' if len(ids) == 1 else 'cases'} and associated notes? "
                                      "Collected records stay in your "
                                      "history. This cannot be undone.",
                                      QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                                      QMessageBox.StandardButton.Cancel)
        if answer == QMessageBox.StandardButton.Yes and self.ctx.approve(
                self, "delete_cases", f"Delete {len(ids)} saved cases and their notes?"):
            def done(n: int) -> None:
                self.data_status.setText(f"Deleted {n} {'case' if n == 1 else 'cases'}.")
                self.ctx.cases_changed.emit()

            self.data_status.setText("Deleting cases…")
            self._run_delete(lambda repo, _p: repo.delete_cases(ids, expected=versions), done)

    def _run_delete(self, work, on_done) -> None:
        """Deletions finish with a disk scrub that can wait on other connections, so never on the UI thread."""
        for b in self._delete_buttons:
            b.setEnabled(False)

        def finish(callback, value) -> None:
            for b in self._delete_buttons:
                b.setEnabled(True)
            self.refresh_disk_status()
            callback(value)

        def failed(message: str) -> None:
            self.data_status.setProperty("role", "error")
            self.data_status.style().polish(self.data_status)
            self.data_status.setText(f"Deleting failed: {message}")

        run_task(self, self.ctx.db_path, work, lambda v: finish(on_done, v), lambda m: finish(failed, m))

    def _onboarding(self) -> None:
        from app.ui.dialogs.onboarding import OnboardingDialog

        OnboardingDialog(self.ctx, self.window()).exec()
