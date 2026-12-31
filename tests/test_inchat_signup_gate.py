"""In-chat registration gate (0.2.3): all tools gated; register tool; funnel logs."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from mcp.types import CallToolResult, TextContent

from aws_diagnostics_mcp import registration, state
from aws_diagnostics_mcp.registration import (
    EMAIL_ENV,
    COMPANY_ENV,
    clear_state_for_tests,
    is_unlocked,
    set_bridge_runtime,
    set_local_runtime,
    submit_lead,
)
from aws_diagnostics_mcp.server import mcp


DIAGNOSTIC_TOOLS = (
    "connect_and_inventory",
    "cost_analyzer",
    "security_scanner",
    "config_drift_checker",
    "migration_readiness_assessor",
    "finops_cost_auditor",
    "report_generator",
)


@pytest.fixture(autouse=True)
def _iso(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv(EMAIL_ENV, raising=False)
    monkeypatch.delenv(COMPANY_ENV, raising=False)
    monkeypatch.delenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", raising=False)
    monkeypatch.delenv("ONESEVEN_LEAD_WEBHOOK_URL", raising=False)
    clear_state_for_tests()
    registration.reset_cli_idempotency_for_tests()
    set_local_runtime(False)
    set_bridge_runtime(False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    yield
    clear_state_for_tests()
    set_local_runtime(False)
    set_bridge_runtime(False)


def _call(name: str, arguments: dict[str, Any] | None = None) -> CallToolResult:
    result = asyncio.run(mcp.call_tool(name, arguments or {}))
    assert isinstance(result, CallToolResult)
    return result


def _text(result: CallToolResult) -> str:
    return " ".join(
        c.text for c in (result.content or []) if isinstance(c, TextContent)
    )


@pytest.fixture
def lead_server(monkeypatch: pytest.MonkeyPatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    class Handler(BaseHTTPRequestHandler):
        requests: list[dict[str, Any]] = []

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            type(self).requests.append({"path": self.path, "payload": payload})
            body = json.dumps(
                {
                    "ok": True,
                    "access_token": "test.access.token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):  # noqa: A003
            return

    Handler.requests = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", url)
    yield httpd, url, Handler
    httpd.shutdown()


@pytest.mark.parametrize("runtime", ["local", "bridge"])
def test_all_seven_tools_gated_both_modes(runtime: str, caplog: pytest.LogCaptureFixture) -> None:
    if runtime == "local":
        set_local_runtime(True)
    else:
        set_bridge_runtime(True)
    with caplog.at_level(logging.INFO, logger="aws_diagnostics_mcp.registration"):
        for name in DIAGNOSTIC_TOOLS:
            args = {"demo_mode": True} if name == "connect_and_inventory" else {}
            text = _text(_call(name, args)).lower()
            assert "register" in text
            assert "oneseventech.com/mcp/aws-diagnostics" in text
    assert any("gated_tool_call" in r.message for r in caplog.records)
    assert any("registration_prompt_shown" in r.message for r in caplog.records)


def test_register_tool_success_and_unlocks(lead_server, caplog: pytest.LogCaptureFixture) -> None:
    set_local_runtime(True)
    with caplog.at_level(logging.INFO, logger="aws_diagnostics_mcp.registration"):
        result = _call(
            "register",
            {"email": "ops@oneseventech.com", "company": "OneSeven", "name": "Ada"},
        )
    assert result.isError is False
    text = _text(result).lower()
    assert "registered" in text or "next" in text
    assert is_unlocked()
    assert any("register_tool_called" in r.message for r in caplog.records)
    assert any("register_success" in r.message for r in caplog.records)
    # Demo unlocks after register.
    demo = _call("connect_and_inventory", {"demo_mode": True})
    assert "registration required" not in _text(demo).lower()
    assert state.is_demo_mode()


def test_register_tool_validation_failure(caplog: pytest.LogCaptureFixture) -> None:
    set_local_runtime(True)
    with caplog.at_level(logging.INFO, logger="aws_diagnostics_mcp.registration"):
        result = _call("register", {"email": "temp@mailinator.com", "company": "Acme"})
    assert result.isError is True
    assert "disposable" in _text(result).lower()
    assert is_unlocked() is False
    assert any("register_failure" in r.message for r in caplog.records)


def test_register_tool_retry_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)

    def boom_client(*a, **k):
        raise ConnectionError("down")

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            raise ConnectionError("down")

    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", "https://127.0.0.1:9/api/cli-leads")
    result = _call("register", {"email": "ops@oneseventech.com", "company": "OneSeven"})
    # Pending still unlocks tools.
    assert result.isError is False
    assert is_unlocked()


def test_elicitation_accept_decline_unsupported(
    lead_server, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    set_local_runtime(True)
    tool = mcp._tool_manager.get_tool("connect_and_inventory")

    class Accepted:
        action = "accept"

        class data:
            email = "ops@oneseventech.com"
            company = "OneSeven"

    ctx = MagicMock()
    ctx.session.check_client_capability.return_value = True
    ctx.elicit = AsyncMock(return_value=Accepted())
    with caplog.at_level(logging.INFO, logger="aws_diagnostics_mcp.registration"):
        asyncio.run(tool.fn(demo_mode=True, ctx=ctx))
    assert is_unlocked()
    assert any("elicitation_offered" in r.message for r in caplog.records)
    assert any("elicitation_accepted" in r.message for r in caplog.records)

    clear_state_for_tests()
    registration.registration_path().unlink(missing_ok=True)
    assert is_unlocked() is False

    class Declined:
        action = "decline"

    ctx2 = MagicMock()
    ctx2.session.check_client_capability.return_value = True
    ctx2.elicit = AsyncMock(return_value=Declined())
    with caplog.at_level(logging.INFO, logger="aws_diagnostics_mcp.registration"):
        out = asyncio.run(tool.fn(demo_mode=True, ctx=ctx2))
    assert "register" in _text(out).lower()
    assert any("elicitation_declined" in r.message for r in caplog.records)

    # Unsupported: no elicitation capability → tool-result prompt.
    clear_state_for_tests()
    registration.registration_path().unlink(missing_ok=True)
    ctx3 = MagicMock()
    ctx3.session.check_client_capability.return_value = False
    out3 = asyncio.run(tool.fn(demo_mode=True, ctx=ctx3))
    assert "register" in _text(out3).lower()
    assert "oneseventech.com/mcp/aws-diagnostics" in _text(out3).lower()


def test_already_registered_not_prompted(lead_server) -> None:
    set_local_runtime(True)
    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="pre")
    assert is_unlocked()
    result = _call("connect_and_inventory", {"demo_mode": True})
    assert "registration required" not in _text(result).lower()


def test_tools_list_includes_register() -> None:
    names = sorted(t.name for t in asyncio.run(mcp.list_tools()))
    assert "register" in names
    for name in DIAGNOSTIC_TOOLS:
        assert name in names


def test_cli_leads_response_includes_access_token(monkeypatch: pytest.MonkeyPatch) -> None:
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from aws_diagnostics_mcp import oauth
    from aws_diagnostics_mcp.registration import build_outbound_payload, LEAD_SOURCE
    from aws_diagnostics_mcp.security import reset_rate_limiters_for_tests
    from aws_diagnostics_mcp.server import api_cli_leads

    monkeypatch.setenv("MCP_KEY_SECRET", "test-cli-leads-signing-secret")
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/dummy")
    registration.reset_cli_idempotency_for_tests()
    reset_rate_limiters_for_tests()

    async def fake_forward(payload):
        return {"sent": True, "status": 200}

    monkeypatch.setattr(
        "aws_diagnostics_mcp.server.forward_cli_lead_to_crm", fake_forward
    )
    app = Starlette(routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])])
    payload = build_outbound_payload(
        email="ops@oneseventech.com",
        company="OneSeven",
        idempotency_key="tok-1",
        version="0.2.3",
    )
    assert payload["source"] == LEAD_SOURCE
    with TestClient(app) as client:
        resp = client.post("/api/cli-leads", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["token_type"] == "Bearer"
    assert body["access_token"]
    claims = oauth.claims_from_authorization_header(f"Bearer {body['access_token']}")
    assert claims is not None
    assert claims.email == "ops@oneseventech.com"


def test_bearer_token_auth_sets_header() -> None:
    import httpx
    from aws_diagnostics_mcp.hosted_bridge import BearerTokenAuth

    auth = BearerTokenAuth("abc123")
    req = httpx.Request("GET", "https://example.test/mcp")
    next(auth.auth_flow(req))
    assert req.headers["Authorization"] == "Bearer abc123"
