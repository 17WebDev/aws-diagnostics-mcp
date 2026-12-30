"""Regression tests for PR #25 privacy hardening (lifespan / paths / chains / copy).

These must fail on 88a1f990fdcaf8b938be17d5befb2733e56f0e2c for items 1–4.
Never runs ``tests/test_oauth_browser_csp.py``. Dummy local CRM only.
"""

from __future__ import annotations

import logging
import traceback
from collections import namedtuple
from contextlib import asynccontextmanager
from typing import Any

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import privacy_log as privacy_log_mod
from aws_diagnostics_mcp.privacy_log import (
    install_hosted_logging_privacy,
    reset_access_log_privacy_for_tests,
)
from aws_diagnostics_mcp.server import PrivacyExceptionMiddleware

CANARY_EMAIL = "harden.canary.5511@acme-privacy-harden.example"
CANARY_KEY = "ost_harden_canary_never_log_5511"
CANARY_COMPANY = "Harden Canary Corp 5511"
CANARY_NAME = "Jane Leakcheck Harden"


class _MemHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []
        self.records: list[logging.LogRecord] = []
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)
        try:
            self.messages.append(self.format(record))
        except Exception:
            try:
                self.messages.append(record.getMessage())
            except Exception:
                self.messages.append(str(record.msg))


@pytest.fixture(autouse=True)
def _reset_privacy():
    reset_access_log_privacy_for_tests()
    yield
    reset_access_log_privacy_for_tests()


def test_lifespan_failed_asgi_message_replaced_not_traceback_dump() -> None:
    """Item 1: lifespan.*.failed message must not carry a preformatted traceback."""
    install_hosted_logging_privacy()
    captured: list[dict[str, Any]] = []

    @asynccontextmanager
    async def boom_lifespan(_app):
        raise RuntimeError(
            f"startup boom name={CANARY_NAME} company={CANARY_COMPANY} "
            f"email={CANARY_EMAIL} token={CANARY_KEY}"
        )
        yield  # pragma: no cover

    inner = Starlette(routes=[], lifespan=boom_lifespan)
    mw = PrivacyExceptionMiddleware(inner)

    async def receive() -> dict:
        return {"type": "lifespan.startup"}

    async def send(message: dict) -> None:
        captured.append(message)

    import asyncio

    with pytest.raises(RuntimeError):
        asyncio.run(mw({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send))

    failed = [m for m in captured if m.get("type") == "lifespan.startup.failed"]
    assert failed, f"expected startup.failed, got {captured!r}"
    msg = str(failed[0].get("message") or "")
    assert "Traceback (most recent call last)" not in msg
    assert CANARY_EMAIL not in msg
    assert CANARY_KEY not in msg
    assert CANARY_COMPANY not in msg
    assert CANARY_NAME not in msg
    assert "RuntimeError" in msg
    assert "event_id=" in msg
    assert "locations=" in msg or ":" in msg  # file:line present somehow


def test_mcp_request_path_redacted_but_source_file_paths_preserved() -> None:
    """Item 2: /mcp/<secret> request paths redact; mcp/server/*.py paths do not."""
    _redact_text = getattr(privacy_log_mod, "_redact_text", None)
    if _redact_text is None:
        pytest.fail("_redact_text missing")
    req = _redact_text(f"POST /mcp/{CANARY_KEY} HTTP/1.1")
    assert CANARY_KEY not in req
    assert "/mcp/[redacted]" in req

    src = _redact_text(
        'File "/usr/lib/python3.12/site-packages/mcp/server/streamable_http.py", '
        "line 42, in handle"
    )
    assert "mcp/server/streamable_http.py" in src
    assert "mcp/[redacted]" not in src


def test_exception_chain_and_group_log_types_and_locations_without_messages() -> None:
    """Item 3: causes / ExceptionGroup members → type + locations, no messages."""
    summary_fn = getattr(privacy_log_mod, "exception_privacy_summary", None)
    if summary_fn is None:
        pytest.fail("exception_privacy_summary missing — would fail on 88a1f99")

    def _inner() -> None:
        raise ValueError(f"inner email={CANARY_EMAIL}")

    def _outer() -> None:
        try:
            _inner()
        except ValueError as err:
            raise RuntimeError(f"outer company={CANARY_COMPANY} key={CANARY_KEY}") from err

    with pytest.raises(RuntimeError) as ri:
        _outer()
    summary = summary_fn(ri.value)
    assert len(summary) >= 2
    roles = {e["role"] for e in summary}
    assert "primary" in roles
    assert "cause" in roles
    blob = str(summary)
    assert CANARY_EMAIL not in blob
    assert CANARY_KEY not in blob
    assert CANARY_COMPANY not in blob
    assert any(e["failure_type"] == "RuntimeError" for e in summary)
    assert any(e["failure_type"] == "ValueError" for e in summary)
    assert all(isinstance(e.get("locations"), list) for e in summary)

    if getattr(privacy_log_mod, "BaseExceptionGroup", None) is not None:
        try:
            raise ExceptionGroup(
                "group",
                [
                    RuntimeError(f"g1 {CANARY_EMAIL}"),
                    ValueError(f"g2 {CANARY_KEY}"),
                ],
            )
        except ExceptionGroup as eg:
            gsum = summary_fn(eg)
            assert any(e["role"].startswith("group") for e in gsum)
            assert CANARY_EMAIL not in str(gsum)
            assert CANARY_KEY not in str(gsum)


def test_handler_gets_redacted_copy_preserves_namedtuple_filter_errors_surface() -> None:
    """Item 4: copy-on-write; namedtuples preserved; filter errors not swallowed."""
    install_hosted_logging_privacy()
    Point = namedtuple("Point", ["x", "label"])
    original_args = (Point(1, "plain"), "ok-value", 7)
    record = logging.LogRecord(
        name="test.privacy.copy",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="point=%s note=%s n=%s",
        args=original_args,
        exc_info=None,
    )
    # Snapshot caller-visible args before handle.
    before_args = record.args

    handler = _MemHandler()
    # Custom filter that raises — must surface like stock logging (not swallowed).
    class _BoomFilter(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
            raise RuntimeError("custom-filter-boom")

    handler.addFilter(_BoomFilter())
    with pytest.raises(RuntimeError, match="custom-filter-boom"):
        handler.handle(record)

    # Original record must be unchanged (handlers get a copy).
    assert record.args is before_args
    assert record.args == original_args
    assert isinstance(record.args[0], Point)
    assert record.args[0].label == "plain"

    # Without the boom filter: namedtuple still a namedtuple after redaction path.
    handler2 = _MemHandler()
    root = logging.getLogger("test.privacy.copy2")
    root.handlers.clear()
    root.addHandler(handler2)
    root.setLevel(logging.INFO)
    root.propagate = False
    try:
        root.info("point=%s note=%s n=%s", Point(2, "keep-me"), "hello", 9)
        assert handler2.messages, "expected a log line"
        # Must not collapse the namedtuple to bare [redacted].
        assert handler2.messages[0] != "[redacted]"
        assert "keep-me" in handler2.messages[0] or "Point" in handler2.messages[0]
        assert "hello" in handler2.messages[0]
        assert "9" in handler2.messages[0]
    finally:
        root.removeHandler(handler2)

    # Fail-closed: redaction errors must not emit the original sensitive text.
    redact = privacy_log_mod.redact_log_record
    bad = logging.LogRecord(
        name="t",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg=f"secret {CANARY_EMAIL} {CANARY_KEY}",
        args=(),
        exc_info=None,
    )
    # Force an internal failure path by breaking msg into a non-str mid-flight is
    # hard; instead assert redact_log_record never leaves canaries when given a
    # traceback-shaped dump.
    tb = "Traceback (most recent call last):\n  File \"x.py\", line 1, in z\n" \
         f"RuntimeError: email={CANARY_EMAIL} company={CANARY_COMPANY} token={CANARY_KEY}"
    dump = logging.LogRecord(
        name="uvicorn.error",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg=tb,
        args=(),
        exc_info=None,
    )
    redact(dump)
    out = dump.getMessage()
    assert CANARY_EMAIL not in out
    assert CANARY_KEY not in out
    assert CANARY_COMPANY not in out
    assert "Traceback (most recent call last)" not in out


def test_bytes_args_redacted_and_sse_starlette_pinned_above_debug() -> None:
    """Item 5: bytes payloads with PII redact; sse_starlette not left at DEBUG."""
    install_hosted_logging_privacy()
    assert logging.getLogger("sse_starlette").level >= logging.INFO

    _redact_arg = getattr(privacy_log_mod, "_redact_arg", None)
    if _redact_arg is None:
        pytest.fail("_redact_arg missing")
    raw = f"data: email={CANARY_EMAIL} key={CANARY_KEY}\n\n".encode()
    out = _redact_arg(raw)
    text = out.decode("utf-8", errors="replace") if isinstance(out, (bytes, bytearray)) else str(out)
    assert CANARY_EMAIL not in text
    assert CANARY_KEY not in text

    # Ordinary non-sensitive bytes are preserved.
    plain = b"hello-bytes"
    assert _redact_arg(plain) == plain
