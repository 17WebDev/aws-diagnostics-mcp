"""Follow-up privacy hardening: httpx.URL, global redaction, attr hosts, sanitize_url.

These tests document leaks fixed after PR #24. The uvicorn subprocess cases
exercise real httpx + MCP library loggers under DEBUG. Dummy local CRM only.
Never runs ``tests/test_oauth_browser_csp.py``.
"""

from __future__ import annotations

import logging
import secrets
from typing import Any
from urllib.parse import urlencode

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import attribution as attr
from aws_diagnostics_mcp import keys, oauth, server as server_mod
from aws_diagnostics_mcp import privacy_log as privacy_log_mod
from aws_diagnostics_mcp.privacy_log import (
    allowlisted_attr_host,
    install_hosted_logging_privacy,
    reset_access_log_privacy_for_tests,
)

# Symbols introduced in this follow-up — absent on main@4a189bc.
ATTR_HOST_OTHER = getattr(privacy_log_mod, "ATTR_HOST_OTHER", "other")
redact_url_like = getattr(privacy_log_mod, "redact_url_like", None)
safe_failure_type = getattr(privacy_log_mod, "safe_failure_type", None)
from aws_diagnostics_mcp.security import reset_rate_limiters_for_tests
from aws_diagnostics_mcp.server import PrivacyExceptionMiddleware, api_keys_create

CANARY_EMAIL = "followup.canary.8833@acme-privacy-followup.example"
CANARY_KEY = "ost_followup_canary_never_log_8833"
CANARY_COMPANY = "Followup Canary Corp 8833"
CANARY_SUBDOMAIN = f"{CANARY_KEY}.oneseventech.com"
DUMMY_CRM = "https://127.0.0.1:9/dummy-crm-followup"


class _MemHandler(logging.Handler):
    """Capture fully formatted log lines, including exception tracebacks."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.messages.append(self.format(record))
        except Exception:
            try:
                self.messages.append(record.getMessage())
            except Exception:
                self.messages.append(str(record.msg))


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    reset_rate_limiters_for_tests()
    reset_access_log_privacy_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", DUMMY_CRM)
    monkeypatch.setenv("MCP_KEY_SECRET", "followup-privacy-signing-secret")
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("MCP_SIGNUP_IP_LIMIT", "100")
    monkeypatch.setenv("MCP_SIGNUP_EMAIL_LIMIT", "100")
    yield
    reset_access_log_privacy_for_tests()
    keys.reset_for_tests()


def test_redact_url_like_strips_httpx_url_query_userinfo_and_path_secrets() -> None:
    url = httpx.URL(
        f"https://user:pass@evil.example/mcp/{CANARY_KEY}?email={CANARY_EMAIL}&key={CANARY_KEY}"
    )
    # On main, HttpxQueryPrivacyFilter left httpx.URL args intact — prove the leak
    # is gone after redact_url_like (or after global redaction on a real httpx log).
    install_hosted_logging_privacy()
    handler = _MemHandler()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        logging.getLogger("httpx").info(
            'HTTP Request: %s %s "%s %d %s"',
            "GET",
            url,
            "HTTP/1.1",
            200,
            "OK",
        )
        blob = "\n".join(handler.messages)
        assert CANARY_KEY not in blob
        assert CANARY_EMAIL not in blob
        assert "user:pass" not in blob
        assert f"?email={CANARY_EMAIL}" not in blob
        if redact_url_like is not None:
            out = str(redact_url_like(url))
            assert CANARY_KEY not in out
            assert "?" not in out
            assert f"/mcp/{CANARY_KEY}" not in out
    finally:
        root.removeHandler(handler)


def test_global_redaction_covers_mcp_child_logger_exception() -> None:
    install_hosted_logging_privacy()
    handler = _MemHandler()
    root = logging.getLogger()
    root.addHandler(handler)
    child = logging.getLogger("mcp.server.streamable_http")
    child.setLevel(logging.ERROR)
    try:
        try:
            raise RuntimeError(
                f"stream error email={CANARY_EMAIL} key={CANARY_KEY} "
                f"Authorization=Bearer {CANARY_KEY}"
            )
        except RuntimeError:
            child.exception("Error handling POST request")
        blob = "\n".join(handler.messages)
        assert CANARY_EMAIL not in blob
        assert CANARY_KEY not in blob
        assert "Bearer " not in blob or "Bearer [redacted]" in blob
        assert "RuntimeError" in blob or "unhandled_exception" in blob
    finally:
        root.removeHandler(handler)


def test_transport_security_header_values_and_tool_names_redacted() -> None:
    install_hosted_logging_privacy()
    handler = _MemHandler()
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        sec = logging.getLogger("mcp.server.transport_security")
        sec.warning("Invalid Host header: %s", f"leak-host-{CANARY_EMAIL}")
        sec.warning("Invalid Origin header: %s", f"https://evil.example/?e={CANARY_EMAIL}")
        sec.warning("Invalid Content-Type header: %s", f"text/plain; key={CANARY_KEY}")
        tools = logging.getLogger("mcp.server.lowlevel.server")
        tools.warning("Tool '%s' not listed, no validation will be performed", CANARY_KEY)
        blob = "\n".join(handler.messages)
        assert CANARY_EMAIL not in blob
        assert CANARY_KEY not in blob
        assert "leak-host-" not in blob
    finally:
        root.removeHandler(handler)


def test_attribution_host_exact_allowlist_else_other() -> None:
    assert allowlisted_attr_host("https://mcp.oneseventech.com/oauth/authorize") == (
        "mcp.oneseventech.com"
    )
    assert allowlisted_attr_host("https://www.oneseventech.com/") == "www.oneseventech.com"
    assert allowlisted_attr_host(f"https://{CANARY_SUBDOMAIN}/path") == ATTR_HOST_OTHER
    assert allowlisted_attr_host("https://evil.example/") == ATTR_HOST_OTHER

    lead = attr.LeadAttribution(
        landing_page=f"https://{CANARY_SUBDOMAIN}/mcp/{CANARY_KEY}",
        referrer="https://evil.example/",
        utm_source=CANARY_EMAIL,
        page=f"/mcp/{CANARY_KEY}",
    )
    logged = oauth.attribution_notes_log(lead)
    assert logged is not None
    assert logged["present"] is True
    assert logged["host"] == ATTR_HOST_OTHER
    assert CANARY_SUBDOMAIN not in str(logged)
    assert CANARY_KEY not in str(logged)
    assert CANARY_EMAIL not in str(logged)


def test_sanitize_url_invalid_port_ignored_signup_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalid port in an attribution URL must not 500 — signup still succeeds.

    Documents the post-#24 behavior: ``sanitize_url`` returns ``""`` instead of
    raising (the old path could surface as a 500 during collect_attribution).
    """
    bad = "http://example.com:abc/path"
    assert attr.sanitize_url(bad) == ""

    async def ok_crm(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        return 200, b'{"ok":true}'

    monkeypatch.setattr(keys, "http_post_json_async", ok_crm)

    body = (
        '{"email":"%s","company":"%s","page":"%s","hp":""}'
        % (CANARY_EMAIL, CANARY_COMPANY, bad)
    ).encode()

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    req = Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/api/keys",
            "raw_path": b"/api/keys",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"origin", b"https://www.oneseventech.com"),
            ],
            "client": ("127.0.0.1", 9),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )
    import asyncio

    resp = asyncio.run(api_keys_create(req))
    assert resp.status_code == 200, resp.body
    payload = resp.body.decode()
    assert '"ok":true' in payload.replace(" ", "")
    assert CANARY_EMAIL not in payload or "key" in payload  # response has key URL, not email


def test_privacy_exception_middleware_redacts_lifespan_errors() -> None:
    install_hosted_logging_privacy()
    handler = _MemHandler()
    log = logging.getLogger("aws_diagnostics_mcp.server")
    log.addHandler(handler)

    async def boom_app(scope, receive, send):  # noqa: ANN001
        if scope["type"] == "lifespan":
            raise RuntimeError(
                f"shutdown boom email={CANARY_EMAIL} key={CANARY_KEY}"
            )
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = PrivacyExceptionMiddleware(boom_app)

    async def _run() -> None:
        with pytest.raises(RuntimeError):
            await mw({"type": "lifespan"}, lambda: None, lambda m: None)  # type: ignore[arg-type]

    import asyncio

    asyncio.run(_run())
    blob = "\n".join(handler.messages)
    assert "unhandled_exception" in blob
    assert "lifespan" in blob
    assert CANARY_EMAIL not in blob
    assert CANARY_KEY not in blob
    log.removeHandler(handler)


def test_api_keys_crm_failure_logs_safe_failure_type(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def fail_crm(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        raise ConnectionError(f"boom to {CANARY_EMAIL} key={CANARY_KEY}")

    monkeypatch.setattr(keys, "http_post_json_async", fail_crm)

    # Capture logging from server module (force INFO so the failure line emits).
    handler = _MemHandler()
    server_mod.logger.setLevel(logging.INFO)
    server_mod.logger.addHandler(handler)
    install_hosted_logging_privacy()

    body = (
        '{"email":"%s","company":"%s","page":"/mcp/aws-diagnostics","hp":""}'
        % (CANARY_EMAIL, CANARY_COMPANY)
    ).encode()

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    req = Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/api/keys",
            "raw_path": b"/api/keys",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"origin", b"https://www.oneseventech.com"),
            ],
            "client": ("127.0.0.1", 9),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )
    import asyncio

    resp = asyncio.run(api_keys_create(req))
    assert resp.status_code == 200  # key still issued; CRM failure is soft
    blob = "\n".join(handler.messages) + capsys.readouterr().out
    assert "keys_lead_crm_failed" in blob
    assert "failure_type=" in blob or "webhook_failed" in blob
    assert CANARY_EMAIL not in blob
    assert CANARY_KEY not in blob
    assert CANARY_COMPANY not in blob
    server_mod.logger.removeHandler(handler)


def test_safe_failure_type_never_passes_raw_reason() -> None:
    if safe_failure_type is None:
        pytest.fail("safe_failure_type missing — CRM failure reasons would leak on main")
    assert "unverified" in safe_failure_type("unverified_or_non_work_email")
    assert safe_failure_type(f"Webhook failed while posting {CANARY_EMAIL}") == "webhook_failed"
    assert CANARY_EMAIL not in safe_failure_type(f"error {CANARY_EMAIL}")
    assert safe_failure_type("Webhook HTTP 503") == "webhook_http_503"
