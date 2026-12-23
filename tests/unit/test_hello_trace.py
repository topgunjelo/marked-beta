"""A handled Windows Hello cancellation must not look like an application crash."""

import sys
from types import SimpleNamespace

import pytest

from app.core import problems
from app.services import windows_verification as hello


@pytest.mark.parametrize("outcome", [hello.Verification.CANCELLED, hello.Verification.VERIFIED, hello.Verification.FAILED])
def test_hello_restores_owned_trace_even_on_error(monkeypatch, outcome):
    events = []
    stream = object()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "getwindowsversion", lambda: SimpleNamespace(build=22000), raising=False)
    monkeypatch.setattr(problems, "_crash_file", stream)
    monkeypatch.setattr(problems, "faulthandler", SimpleNamespace(
        is_enabled=lambda: True, disable=lambda: events.append("disabled"),
        enable=lambda file, all_threads: events.append((file, all_threads))))

    def request(*_):
        events.append("hello")
        if outcome is hello.Verification.FAILED:
            raise OSError()
        return outcome

    monkeypatch.setattr(hello, "_request", request)
    assert hello.verify(1, "Check") is outcome
    assert events == ["disabled", "hello", (stream, False)]


def test_does_not_touch_a_test_runners_fault_handler(monkeypatch):
    monkeypatch.setattr(problems, "_crash_file", None)
    monkeypatch.setattr(problems, "faulthandler", None)
    with problems.during_windows_hello():
        pass
