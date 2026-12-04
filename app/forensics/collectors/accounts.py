"""Resolve Windows SIDs to account names (best effort, cached)."""

from __future__ import annotations

import functools
import sys


@functools.lru_cache(maxsize=512)
def resolve_sid(sid: str) -> str | None:
    if sys.platform != "win32" or not sid.startswith("S-1-"):
        return None
    try:
        import win32security

        name, domain, _ = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))
    except Exception:  # noqa: BLE001 - deleted or remote accounts cannot be resolved
        return None
    return f"{domain}\\{name}" if domain else name
