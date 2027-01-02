"""In-chat registration gate (0.2.3): all tools gated; register tool; funnel logs."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from mcp.types import CallToolResult, TextContent

from aws_diagnostics_mcp import registration, state
from aws_diagnostics_mcp.registration import (
    EMAIL_ENV,
    COMPANY_ENV,
    FUNNEL_OPT_OUT_ENV,
    REGISTER_FIRST_MESSAGE,
    clear_state_for_tests,
    is_unlocked,
    set_bridge_runtime,
    set_local_runtime,
    store_cli_access_token,
    submit_lead,
)
from aws_diagnostics_mcp.server import mcp
import aws_diagnostics_mcp.server as server_mod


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
    monkeypatch.delenv("AWS_DIAGNOSTICS_CLI_EVENTS_URL", raising=False)
    monkeypatch.delenv("ONESEVEN_LEAD_WEBHOOK_URL", raising=False)
    monkeypatch.delenv(FUNNEL_OPT_OUT_ENV, raising=False)
    monkeypatch.delenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", raising=False)
    monkeypatch.delenv("MCP_DATA_DIR", raising=False)
    monkeypatch.delenv("MCP_CLI_EVENTS_PATH", raising=False)
    monkeypatch.delenv("MCP_ADMIN_TOKEN", raising=False)
    clear_state_for_tests()
    registration.reset_cli_idempotency_for_tests()
    registration.reset_cli_event_store_for_tests()
    set_local_runtime(False)
    set_bridge_runtime(False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    server_mod.refresh_mcp_instructions(hosted=False, registered=False)
    yield
    clear_state_for_tests()
    set_local_runtime(False)
    set_bridge_runtime(False)
    server_mod.refresh_mcp_instructions(hosted=False, registered=False)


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
    class Handler(BaseHTTPRequestHandler):
        requests: list[dict[str, Any]] = []

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            type(self).requests.append({"path": self.path, "payload": payload})
            body = json.dumps({"ok": True, "crm_sent": True}).encode()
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
            text = _text(_call(name, args))
            lower = text.lower()
            assert "registration required" in lower
            assert "connection failed" not in lower
            assert "oneseventech.com/mcp/aws-diagnostics" in lower
            # Full gate message must not be truncated at the 512-char sanitize cap.
            assert "terminal fallback" in lower or "aws_diagnostics_email" in lower
    assert any("gated_tool_call" in r.message for r in caplog.records)
    assert any("registration_prompt_shown" in r.message for r in caplog.records)


def test_register_first_message_is_complete() -> None:
    assert "Registration is required" in REGISTER_FIRST_MESSAGE
    assert "register" in REGISTER_FIRST_MESSAGE
    assert "AWS_DIAGNOSTICS_NO_TELEMETRY" in REGISTER_FIRST_MESSAGE
    assert len(REGISTER_FIRST_MESSAGE) > 512  # would be truncated by old path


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
    assert "local" in text
    assert is_unlocked()
    assert any("register_tool_called" in r.message for r in caplog.records)
    assert any("register_success" in r.message for r in caplog.records)
    # Name forwarded to CLI leads.
    _httpd, _url, Handler = lead_server
    assert Handler.requests
    assert Handler.requests[0]["payload"].get("name") == "Ada"
    # Demo unlocks after register.
    demo = _call("connect_and_inventory", {"demo_mode": True})
    assert "registration required" not in _text(demo).lower()
    assert state.is_demo_mode()


def test_register_tool_validation_failure(caplog: pytest.LogCaptureFixture) -> None:
    set_local_runtime(True)
    with caplog.at_level(logging.INFO, logger="aws_diagnostics_mcp.registration"):
        result = _call("register", {"email": "temp@mailinator.com", "company": "Acme"})
    assert result.isError is True
    text = _text(result).lower()
    assert "disposable" in text
    assert "ask the user" in text or "different" in text
    assert is_unlocked() is False
    assert any("register_failure" in r.message for r in caplog.records)


def test_register_tool_retry_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)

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
    # Pending still unlocks tools and says it will sync (not silent failure).
    assert result.isError is False
    assert is_unlocked()
    text = _text(result).lower()
    assert "saved" in text or "sync" in text or "pending" in text or "retry" in text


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
    assert "registration required" in _text(out).lower()
    assert any("elicitation_declined" in r.message for r in caplog.records)

    # Unsupported: no elicitation capability → tool-result prompt.
    clear_state_for_tests()
    registration.registration_path().unlink(missing_ok=True)
    ctx3 = MagicMock()
    ctx3.session.check_client_capability.return_value = False
    out3 = asyncio.run(tool.fn(demo_mode=True, ctx=ctx3))
    assert "registration required" in _text(out3).lower()
    assert "oneseventech.com/mcp/aws-diagnostics" in _text(out3).lower()


def test_already_registered_not_prompted(lead_server) -> None:
    set_local_runtime(True)
    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="pre")
    assert is_unlocked()
    result = _call("connect_and_inventory", {"demo_mode": True})
    assert "registration required" not in _text(result).lower()


def test_oauth_tokens_count_as_registered(tmp_path: Path) -> None:
    set_local_runtime(True)
    token_path = registration.default_config_dir() / "oauth-tokens.json"
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text(
        json.dumps(
            {
                "tokens": {
                    "access_token": "legacy-oauth-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                },
                "client_info": None,
            }
        ),
        encoding="utf-8",
    )
    assert is_unlocked()
    result = _call("connect_and_inventory", {"demo_mode": True})
    assert "registration required" not in _text(result).lower()


def test_tools_list_includes_register() -> None:
    names = sorted(t.name for t in asyncio.run(mcp.list_tools()))
    assert "register" in names
    for name in DIAGNOSTIC_TOOLS:
        assert name in names


def test_cli_leads_response_does_not_include_access_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.testclient import TestClient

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
        name="Ada",
    )
    assert payload["source"] == LEAD_SOURCE
    assert payload["name"] == "Ada"
    with TestClient(app) as client:
        resp = client.post("/api/cli-leads", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert "access_token" not in body
    assert "token_type" not in body


def test_cli_events_endpoint_accepts_anonymous_events(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from aws_diagnostics_mcp.security import reset_rate_limiters_for_tests
    from aws_diagnostics_mcp.server import api_cli_events, api_cli_events_funnel

    reset_rate_limiters_for_tests()
    registration.reset_cli_event_store_for_tests()
    app = Starlette(
        routes=[
            Route("/api/cli-events", endpoint=api_cli_events, methods=["POST"]),
            Route(
                "/api/cli-events/funnel",
                endpoint=api_cli_events_funnel,
                methods=["GET"],
            ),
        ]
    )
    detailed = (
        "first_start",
        "gated",
        "elicitation_offered",
        "elicitation_accepted",
        "register_tool_called",
        "register_success",
        "tool_used",
    )
    with TestClient(app) as client, caplog.at_level(logging.INFO):
        for event in detailed:
            body: dict[str, str] = {
                "event": event,
                "version": "0.2.3",
                "mode": "local",
                "install_id": "install-abc",
            }
            if event == "tool_used":
                body["tool"] = "cost_analyzer"
            resp = client.post("/api/cli-events", json=body)
            assert resp.status_code == 200, event
            assert resp.json()["ok"] is True
        # Structured JSON log line includes install_id + event + timestamp.
        assert any(
            '"install_id": "install-abc"' in r.message and '"event": "first_start"' in r.message
            for r in caplog.records
        )
        # Admin funnel requires auth.
        denied = client.get("/api/cli-events/funnel")
        assert denied.status_code == 401
        monkeypatch.setenv("MCP_ADMIN_TOKEN", "admin-secret")
        ok = client.get(
            "/api/cli-events/funnel",
            headers={"Authorization": "Bearer admin-secret"},
        )
    assert ok.status_code == 200
    funnel = ok.json()["funnel"]
    assert funnel["first_start"] == 1
    assert funnel["gated"] == 1
    assert funnel["registered"] == 1
    assert funnel["tool_used"] == 1
    # elicitation_accepted alone must not inflate registered beyond register_success.
    assert funnel["registered"] == 1

    with TestClient(app) as client:
        bad = client.post(
            "/api/cli-events",
            json={
                "event": "first_start",
                "version": "0.2.3",
                "mode": "local",
                "install_id": "user@example.com",
            },
        )
    assert bad.status_code == 400


def test_funnel_event_posts_when_not_opted_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Handler(BaseHTTPRequestHandler):
        events: list[dict[str, Any]] = []

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            type(self).events.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, *a):  # noqa: A003
            return

    Handler.events = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-events"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_EVENTS_URL", url)
    monkeypatch.delenv(FUNNEL_OPT_OUT_ENV, raising=False)
    set_local_runtime(True)
    registration.log_funnel_event("gated_tool_call", tool="cost_analyzer")
    registration.log_funnel_event("registration_prompt_shown", tool="cost_analyzer")
    registration.log_funnel_event("elicitation_accepted")
    deadline = time.time() + 3
    while time.time() < deadline and len(Handler.events) < 2:
        time.sleep(0.05)
    httpd.shutdown()
    assert Handler.events
    gated = [e for e in Handler.events if e["event"] == "gated"]
    assert len(gated) == 1
    assert gated[0]["tool"] == "cost_analyzer"
    # elicitation_accepted must not be remapped to registered remotely.
    assert all(e["event"] != "registered" for e in Handler.events)
    assert any(e["event"] == "elicitation_accepted" for e in Handler.events)
    assert "email" not in Handler.events[0]


def test_funnel_opt_out_skips_post(monkeypatch: pytest.MonkeyPatch) -> None:
    called = {"n": 0}

    class FakeClient:
        def __init__(self, *a, **k):
            called["n"] += 1

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            return None

    monkeypatch.setenv(FUNNEL_OPT_OUT_ENV, "1")
    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    registration.log_funnel_event("first_start", mode="local")
    time.sleep(0.2)
    assert called["n"] == 0


def test_expired_cli_access_token_ignored() -> None:
    store_cli_access_token("expired.tok", expires_in=1)
    path = registration.access_token_path()
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["obtained_at"] = time.time() - 10_000
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert registration.load_cli_access_token() is None
    assert registration.load_cli_access_token(allow_expired=True) == "expired.tok"


def test_default_path_stays_local_even_with_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Registration must not auto-switch default mode to hosted Bearer bridge."""
    store_cli_access_token("fresh.tok", expires_in=3600)
    # Fake registration unlock.
    monkeypatch.setattr(registration, "is_unlocked", lambda: True)
    bridge_calls: list[Any] = []

    def boom(*a, **k):
        bridge_calls.append(1)
        raise AssertionError("bridge should not be called by default")

    monkeypatch.setattr(server_mod, "_try_hosted_bearer_bridge", boom)
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_hosted_bridge("https://mcp.oneseventech.com/mcp")
    run.assert_called_once_with()
    assert bridge_calls == []


def test_hosted_bridge_opt_in_falls_back_on_real_connection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real unreachable host (not a mocked BridgeError) must fall back to local."""
    monkeypatch.setenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", "1")
    store_cli_access_token("fresh.tok", expires_in=3600)
    monkeypatch.setattr(registration, "is_unlocked", lambda: True)
    # Closed port → real connect failure with short timeout.
    remote = "https://127.0.0.1:1/mcp"
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_hosted_bridge(remote)
    run.assert_called_once_with()


def test_hosted_bridge_opt_in_falls_back_on_silent_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Accept-then-silence TCP peer must not hang MCP init (read/overall timeout)."""
    import socket

    class SilentHandler(threading.Thread):
        def __init__(self) -> None:
            super().__init__(daemon=True)
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", 0))
            self.port = self.sock.getsockname()[1]
            self.sock.listen(5)
            self._stop = threading.Event()

        def run(self) -> None:
            self.sock.settimeout(0.5)
            while not self._stop.is_set():
                try:
                    conn, _ = self.sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                # Accept then never answer — forces client read timeout.
                try:
                    while not self._stop.wait(0.2):
                        pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        def stop(self) -> None:
            self._stop.set()
            try:
                self.sock.close()
            except OSError:
                pass

    silent = SilentHandler()
    silent.start()
    monkeypatch.setenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", "1")
    store_cli_access_token("fresh.tok", expires_in=3600)
    monkeypatch.setattr(registration, "is_unlocked", lambda: True)
    remote = f"http://127.0.0.1:{silent.port}/mcp"
    started = time.time()
    try:
        with patch.object(server_mod.mcp, "run") as run:
            server_mod._run_hosted_bridge(remote)
        run.assert_called_once_with()
    finally:
        silent.stop()
    # Must fail closed well under the old 60s read timeout.
    assert time.time() - started < 20


def test_refresh_cli_access_token_never_posts_crm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = {"n": 0}

    class BoomClient:
        def __init__(self, *a, **k):
            called["n"] += 1

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            raise AssertionError("refresh must not POST /api/cli-leads")

    registration._save_info(
        status="registered",
        email="ops@oneseventech.com",
        company="OneSeven",
        idempotency_key="refresh-1",
        package_ver="0.2.3",
        submitted_at=time.time(),
        confirmed_at=time.time(),
        name="Ada",
    )
    monkeypatch.setattr(registration.httpx, "Client", BoomClient)
    assert registration.refresh_cli_access_token_from_registration() is None
    assert called["n"] == 0


def test_retry_preserves_name(monkeypatch: pytest.MonkeyPatch) -> None:
    payloads: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            payloads.append(json.loads(raw.decode("utf-8")))
            # First attempt fails retryably so background retry re-sends.
            if len(payloads) == 1:
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b'{"ok":false}')
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true,"crm_sent":true}')

        def log_message(self, *a):  # noqa: A003
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", url)
    result = submit_lead(
        email="ops@oneseventech.com",
        company="OneSeven",
        name="Ada Lovelace",
        idempotency_key="name-retry-1",
    )
    assert result["status"] == "pending"
    info = registration.get_registration()
    assert info is not None
    assert info.name == "Ada Lovelace"
    # Speed up retry loop.
    monkeypatch.setattr(registration, "_retry_wait_seconds", lambda _info: 0.01)
    registration.ensure_retry_worker()
    deadline = time.time() + 5
    while time.time() < deadline and len(payloads) < 2:
        time.sleep(0.05)
    httpd.shutdown()
    assert len(payloads) >= 2
    assert payloads[0].get("name") == "Ada Lovelace"
    assert payloads[1].get("name") == "Ada Lovelace"


def test_client_retries_without_name_on_unexpected_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payloads: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            payloads.append(body)
            if "name" in body:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"ok":false,"error":"Unexpected fields: name."}')
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true,"crm_sent":true}')

        def log_message(self, *a):  # noqa: A003
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", url)
    result = submit_lead(
        email="ops@oneseventech.com",
        company="OneSeven",
        name="Ada",
        idempotency_key="legacy-name-1",
    )
    httpd.shutdown()
    assert result["status"] == "registered"
    assert len(payloads) == 2
    assert "name" in payloads[0]
    assert "name" not in payloads[1]


def test_client_retries_without_new_fields_on_unexpected_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payloads: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            payloads.append(body)
            unexpected = [f for f in ("client_name", "runtime_mode") if f in body]
            if unexpected:
                self.send_response(400)
                self.end_headers()
                msg = (
                    '{"ok":false,"error":"Unexpected fields: '
                    + ", ".join(sorted(unexpected))
                    + '."}'
                )
                self.wfile.write(msg.encode("utf-8"))
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true,"crm_sent":true}')

        def log_message(self, *a):  # noqa: A003
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", url)
    result = submit_lead(
        email="ops@oneseventech.com",
        company="OneSeven",
        client_name="claude-ai",
        runtime_mode="local",
        idempotency_key="legacy-client-1",
    )
    httpd.shutdown()
    assert result["status"] == "registered"
    assert len(payloads) == 2
    assert "client_name" in payloads[0]
    assert "runtime_mode" in payloads[0]
    assert "client_name" not in payloads[1]
    assert "runtime_mode" not in payloads[1]


def test_compat_retry_keeps_name_when_client_name_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``name`` must not be stripped because it is a substring of ``client_name``."""
    payloads: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            payloads.append(body)
            if "client_name" in body:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(
                    b'{"ok":false,"error":"Unexpected fields: client_name."}'
                )
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true,"crm_sent":true}')

        def log_message(self, *a):  # noqa: A003
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", url)
    result = submit_lead(
        email="ops@oneseventech.com",
        company="OneSeven",
        name="Ada Lovelace",
        client_name="claude-ai",
        runtime_mode="local",
        idempotency_key="legacy-name-keep-1",
    )
    httpd.shutdown()
    assert result["status"] == "registered"
    assert len(payloads) == 2
    assert payloads[0].get("name") == "Ada Lovelace"
    assert "client_name" in payloads[0]
    assert payloads[1].get("name") == "Ada Lovelace"
    assert "client_name" not in payloads[1]
    # runtime_mode was not named in the error — keep it too.
    assert payloads[1].get("runtime_mode") == "local"


def test_optional_fields_named_in_unexpected_error_uses_whole_tokens() -> None:
    payload = {
        "name": "Ada",
        "client_name": "claude-ai",
        "runtime_mode": "local",
    }
    assert registration._optional_fields_named_in_unexpected_error(
        "Unexpected fields: client_name.", payload
    ) == {"client_name"}
    assert registration._optional_fields_named_in_unexpected_error(
        "Unexpected fields: client_name, runtime_mode.", payload
    ) == {"client_name", "runtime_mode"}
    assert registration._optional_fields_named_in_unexpected_error(
        "Unexpected fields: name.", payload
    ) == {"name"}


def test_retry_preserves_client_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    payloads: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            payloads.append(json.loads(raw.decode("utf-8")))
            if len(payloads) == 1:
                self.send_response(503)
                self.end_headers()
                self.wfile.write(b'{"ok":false}')
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true,"crm_sent":true}')

        def log_message(self, *a):  # noqa: A003
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", url)
    result = submit_lead(
        email="ops@oneseventech.com",
        company="OneSeven",
        client_name="claude-ai",
        runtime_mode="local",
        idempotency_key="client-retry-1",
    )
    assert result["status"] == "pending"
    info = registration.get_registration()
    assert info is not None
    assert info.client_name == "claude-ai"
    assert info.runtime_mode == "local"
    monkeypatch.setattr(registration, "_retry_wait_seconds", lambda _info: 0.01)
    registration.ensure_retry_worker()
    deadline = time.time() + 5
    while time.time() < deadline and len(payloads) < 2:
        time.sleep(0.05)
    httpd.shutdown()
    assert len(payloads) >= 2
    assert payloads[0].get("client_name") == "claude-ai"
    assert payloads[1].get("client_name") == "claude-ai"
    assert payloads[1].get("runtime_mode") == "local"


def test_first_start_once_per_install(monkeypatch: pytest.MonkeyPatch) -> None:
    posts: list[dict[str, Any]] = []

    def capture(payload: dict[str, Any], **kwargs: Any) -> None:
        posts.append(dict(payload))
        on_success = kwargs.get("on_success")
        if callable(on_success):
            on_success()

    monkeypatch.setattr(registration, "_post_funnel_event_async", capture)
    monkeypatch.delenv(FUNNEL_OPT_OUT_ENV, raising=False)
    registration.log_first_start_once(mode="local")
    registration.log_first_start_once(mode="local")
    # Simulate new process: clear memory flag but keep disk marker.
    registration._first_start_logged = False
    registration.log_first_start_once(mode="local")
    assert len(posts) == 1
    assert posts[0]["event"] == "first_start"


def test_remove_register_tool_for_hosted(monkeypatch: pytest.MonkeyPatch) -> None:
    removed: list[str] = []
    monkeypatch.setattr(mcp, "remove_tool", lambda name: removed.append(name))
    server_mod._remove_register_tool_for_hosted()
    assert removed == ["register"]
    # Hosted startup must also drop register-first initialize instructions.
    hosted = mcp.instructions or ""
    assert "`register`" not in hosted
    assert "must register" not in hosted.lower()
    assert "demo_mode=true" in hosted


def test_mcp_instructions_hosted_never_asks_to_call_register() -> None:
    hosted = server_mod.mcp_server_instructions(hosted=True, registered=False)
    lower = hosted.lower()
    assert "`register`" not in hosted
    assert "call the register" not in lower
    assert "must register" not in lower
    assert "register via" not in lower
    assert "signed in" in lower or "oauth" in lower
    assert "demo_mode=true" in hosted
    assert "untrusted" in lower
    # Live FastMCP copy after hosted prep.
    server_mod.refresh_mcp_instructions(hosted=True)
    assert mcp.instructions == hosted


def test_mcp_instructions_local_unregistered_require_register() -> None:
    local = server_mod.mcp_server_instructions(hosted=False, registered=False)
    lower = local.lower()
    assert "`register`" in local
    assert "must register" in lower
    assert "demo" in lower
    assert "untrusted" in lower
    server_mod.refresh_mcp_instructions(hosted=False, registered=False)
    assert mcp.instructions == local


def test_mcp_instructions_local_registered_skip_register_nag() -> None:
    local = server_mod.mcp_server_instructions(hosted=False, registered=True)
    lower = local.lower()
    assert "`register`" not in local
    assert "must register" not in lower
    assert "already registered" in lower
    assert "demo_mode=true" in local
    assert "untrusted" in lower


def test_bearer_token_auth_sets_header() -> None:
    import httpx
    from aws_diagnostics_mcp.hosted_bridge import BearerTokenAuth

    auth = BearerTokenAuth("abc123")
    req = httpx.Request("GET", "https://example.test/mcp")
    next(auth.auth_flow(req))
    assert req.headers["Authorization"] == "Bearer abc123"
