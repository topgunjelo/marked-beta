"""User preferences stored in the local database, with documented defaults."""

from __future__ import annotations

from collections.abc import Callable

from app.storage.repository import Repository

DEFAULTS: dict = {
    "theme": "system",  # system | light | dark
    "detail_level": "simple",  # simple (plain language) | advanced (full technical detail)
    "onboarded": False,
    "monitor_on_launch": False,
    "monitoring_asked": False,  # the offer to keep checking comes once, after the first review
    "session_tracking": True,
    "read_scripts": False,  # script text can hold passwords, so the owner turns this on
    "monitor_interval_seconds": 60,
    "lookback_days": 30,
    "close_to_tray": True,
    "view_lock_enabled": False,  # Require fresh Windows verification before showing the workspace.
    "tray_notice_shown": False,
    "retention_days": 0,  # 0 = keep everything
    "report_include_computer": True,
    "report_folder": "",
    "hide_background": True,
    "sidebar_collapsed": False,
    "show_recent_cases": True,
    "recent_case_ids": [],
    "rules": {},
}


class Preferences:
    def __init__(self, repo: Repository, on_change: Callable[[str], None] | None = None):
        self.repo = repo
        self.on_change = on_change

    def get(self, key: str):
        return self.repo.get_setting(key, DEFAULTS.get(key))

    def set(self, key: str, value) -> None:
        if key not in DEFAULTS:
            raise KeyError(f"unknown preference {key!r}")
        if self.get(key) == value:
            return
        self.repo.set_setting(key, value)
        if self.on_change is not None:
            self.on_change(key)

    def rule_config(self) -> dict:
        return self.get("rules") or {}

    def set_rule(self, rule_id: str, **values) -> None:
        rules = dict(self.rule_config())
        rules[rule_id] = {**rules.get(rule_id, {}), **values}
        self.set("rules", rules)
