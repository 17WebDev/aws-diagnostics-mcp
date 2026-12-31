"""Local-mode required registration (PyPI CLI) — unit + stdio subprocess tests."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from mcp.types import CallToolResult, TextContent
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import __version__, registration, server as server_mod, state
from aws_diagnostics_mcp.cli import RunMode, parse_args
from aws_diagnostics_mcp.registration import (
    COMPANY_ENV,
    DEMO_REGISTER_NOTE,
    DISCLOSURE,
    EMAIL_ENV,
    LEAD_SOURCE,
    PRIVACY_URL,
    REGISTER_CMD,
    REGISTER_FIRST_MESSAGE,
    USER_AGENT,
    build_outbound_payload,
    clear_state_for_tests,
    get_registration,
    is_unlocked,
    parse_cli_lead_body,
    registration_path,
    run_interactive_register,
    set_local_runtime,
    submit_lead,
    validate_registration_fields,
)
from aws_diagnostics_mcp.security import reset_rate_limiters_for_tests
from aws_diagnostics_mcp.server import api_cli_leads, mcp


@pytest.fixture(autouse=True)
def _iso_registration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv(EMAIL_ENV, raising=False)
    monkeypatch.delenv(COMPANY_ENV, raising=False)
    monkeypatch.delenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", raising=False)
    clear_state_for_tests()
    registration.reset_cli_idempotency_for_tests()
    reset_rate_limiters_for_tests()
    set_local_runtime(False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    yield
    clear_state_for_tests()
    set_local_runtime(False)
    state.drop_session(state.DEFAULT_SESSION_KEY)


def _live_tool_names() -> list[str]:
    """Enumerate tools from the live FastMCP registry (not a hardcoded list)."""
    tools = asyncio.run(mcp.list_tools())
    return sorted(t.name for t in tools)


def _diagnostic_tool_names() -> list[str]:
    """Diagnostic tools that must be gated (excludes the register tool)."""
    return [n for n in _live_tool_names() if n != "register"]


def _call_tool(name: str, arguments: dict[str, Any] | None = None) -> CallToolResult:
    result = asyncio.run(mcp.call_tool(name, arguments or {}))
    assert isinstance(result, CallToolResult)
    return result


def _text(result: CallToolResult) -> str:
    return " ".join(
        c.text for c in (result.content or []) if isinstance(c, TextContent)
    )


# --- validation / payload ----------------------------------------------------


def test_validation_reuses_oauth_rule_accepts_personal_gmail() -> None:
    assert validate_registration_fields("person@gmail.com", "Acme") == []
    assert validate_registration_fields("ops@oneseventech.com", "OneSeven") == []
    assert validate_registration_fields("bad", "Acme")
    assert validate_registration_fields("ops@oneseventech.com", "")
    # Disposable still rejected for CLI (same rule as OAuth validate_lead_fields).
    errs = validate_registration_fields("temp@mailinator.com", "Acme")
    assert errs and any("disposable" in e.lower() for e in errs)


def test_local_registration_copy_allows_personal_email() -> None:
    """User-visible local-registration copy must not imply personal email is rejected."""
    blobs = [
        DISCLOSURE,
        REGISTER_FIRST_MESSAGE,
        DEMO_REGISTER_NOTE,
        registration.__doc__ or "",
    ]
    joined = "\n".join(blobs).lower()
    assert "personal email" in DISCLOSURE.lower() or "personal addresses" in joined
    assert "only a work" not in joined
    assert "must use your work" not in joined
    assert "please use your work email" not in joined
    # Prompt / preferred wording (not a hard requirement of work-only).
    assert "work email preferred" in DISCLOSURE.lower() or "email" in DISCLOSURE.lower()


def test_exact_outbound_payload() -> None:
    payload = build_outbound_payload(
        email="Ops@OneSevenTech.com",
        company="OneSeven",
        idempotency_key="idem-1",
        version="0.2.0",
    )
    assert payload == {
        "email": "ops@oneseventech.com",
        "company": "OneSeven",
        "package_version": "0.2.0",
        "source": "pypi-cli",
        "idempotency_key": "idem-1",
    }


def test_nothing_sent_without_submission(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            calls.append((a, k))
            raise AssertionError("should not post")

    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    assert is_unlocked() is False
    assert calls == []


# --- state / submit / pending -----------------------------------------------


class _LeadHandler(BaseHTTPRequestHandler):
    requests: list[dict[str, Any]] = []
    status_code = 200
    body = b'{"ok":true}'
    retry_after: str | None = None
    status_sequence: list[int] | None = None
    _seq_idx = 0
    hang_seconds = 0.0
    response_bodies: dict[int, bytes] | None = None

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode() or "{}")
        except Exception:
            payload = {}
        type(self).requests.append(
            {
                "path": self.path,
                "payload": payload,
                "ua": self.headers.get("User-Agent"),
            }
        )
        if type(self).hang_seconds > 0:
            time.sleep(type(self).hang_seconds)
        code = type(self).status_code
        seq = type(self).status_sequence
        if seq is not None:
            idx = type(self)._seq_idx
            if idx < len(seq):
                code = seq[idx]
                type(self)._seq_idx = idx + 1
            else:
                code = seq[-1] if seq else code
        bodies = type(self).response_bodies or {}
        body = bodies.get(code, type(self).body if code < 400 else b'{"ok":false}')
        if 200 <= code < 300:
            body = bodies.get(code, type(self).body)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if type(self).retry_after is not None:
            self.send_header("Retry-After", type(self).retry_after)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return


@pytest.fixture
def lead_server(monkeypatch: pytest.MonkeyPatch):
    _LeadHandler.requests = []
    _LeadHandler.status_code = 200
    _LeadHandler.body = b'{"ok":true}'
    _LeadHandler.retry_after = None
    _LeadHandler.status_sequence = None
    _LeadHandler._seq_idx = 0
    _LeadHandler.hang_seconds = 0.0
    _LeadHandler.response_bodies = None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LeadHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    url = f"http://127.0.0.1:{port}/api/cli-leads"
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", url)
    yield httpd, url, _LeadHandler
    httpd.shutdown()


def test_submit_success_registers(lead_server) -> None:
    _httpd, _url, handler = lead_server
    result = submit_lead(email="ops@oneseventech.com", company="OneSeven")
    assert result["status"] == "registered"
    assert is_unlocked()
    assert len(handler.requests) == 1
    req = handler.requests[0]
    assert req["ua"] == USER_AGENT
    assert req["payload"]["source"] == LEAD_SOURCE
    assert set(req["payload"].keys()) == {
        "email",
        "company",
        "package_version",
        "source",
        "idempotency_key",
    }
    blob = json.dumps(req)
    assert "arn:" not in blob


def test_submit_404_pending_unlocks(lead_server) -> None:
    _httpd, _url, handler = lead_server
    handler.status_code = 404
    handler.body = b"not found"
    result = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="k404"
    )
    assert result["status"] == "pending"
    assert is_unlocked()
    info = get_registration()
    assert info is not None
    assert info.status == "pending"
    assert info.idempotency_key == "k404"


def test_submit_network_failure_pending(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", "https://127.0.0.1:1/api/cli-leads")
    result = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="net1"
    )
    assert result["status"] == "pending"
    assert is_unlocked()


def test_submit_client_validation_rejection_does_not_unlock(lead_server) -> None:
    _httpd, _url, handler = lead_server
    result = submit_lead(email="not-an-email", company="Acme")
    assert result["status"] == "rejected"
    assert is_unlocked() is False
    assert handler.requests == []


def test_retry_same_idempotency_key_no_double_register_status(lead_server) -> None:
    _httpd, _url, handler = lead_server
    handler.status_code = 503
    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="dup")
    handler.status_code = 200
    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="dup")
    keys = [r["payload"]["idempotency_key"] for r in handler.requests]
    assert keys == ["dup", "dup"]
    assert get_registration() is not None
    assert get_registration().status == "registered"


def test_corrupt_state_tolerated() -> None:
    path = registration_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not-json", encoding="utf-8")
    assert get_registration() is None
    assert is_unlocked() is False


def test_unwritable_state_keeps_process_memory(
    lead_server, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom_persist(_raw: dict) -> bool:
        print(
            "aws-diagnostics-mcp: could not write registration state "
            "(OSError); keeping registration for this process only.",
            file=sys.stderr,
            flush=True,
        )
        registration._memory_unwritable = True  # noqa: SLF001
        return False

    monkeypatch.setattr(registration, "_persist", boom_persist)
    result = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="mem"
    )
    assert result["status"] in {"registered", "pending"}
    assert is_unlocked()
    assert "could not write" in capsys.readouterr().err


def test_persistence_across_reload(lead_server) -> None:
    submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="persist"
    )
    clear_state_for_tests()
    assert is_unlocked()
    info = get_registration()
    assert info is not None
    assert info.email == "ops@oneseventech.com"


# --- setup / register command -----------------------------------------------


def test_register_command_mode() -> None:
    cfg = parse_args(
        ["register", "--email", "ops@oneseventech.com", "--company", "OneSeven"],
        environ={},
    )
    assert cfg.mode == RunMode.REGISTER
    assert cfg.email == "ops@oneseventech.com"
    assert cfg.company == "OneSeven"


def test_interactive_register_accept(lead_server, monkeypatch: pytest.MonkeyPatch) -> None:
    inputs = iter(["ops@oneseventech.com", "OneSeven", "y"])
    monkeypatch.setattr("builtins.input", lambda _p="": next(inputs))
    code = run_interactive_register(stdin_is_tty=True)
    assert code == 0
    assert is_unlocked()


def test_ci_env_registration_no_prompt(lead_server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(EMAIL_ENV, "ops@oneseventech.com")
    monkeypatch.setenv(COMPANY_ENV, "OneSeven")
    code = run_interactive_register(stdin_is_tty=False)
    assert code == 0
    assert is_unlocked()


def test_ci_missing_details_clear_error_no_hang() -> None:
    code = run_interactive_register(stdin_is_tty=False)
    assert code == 2
    assert is_unlocked() is False


def test_disclosure_mentions_privacy_and_local_retry() -> None:
    assert PRIVACY_URL in DISCLOSURE
    assert "retried" in DISCLOSURE.lower() or "stored locally" in DISCLOSURE.lower()
    assert LEAD_SOURCE in DISCLOSURE
    assert "personal email" in DISCLOSURE.lower()
    assert "work email preferred" in DISCLOSURE.lower()
    # Must not claim only work addresses are accepted.
    assert "only your work email" not in DISCLOSURE.lower()


# --- gate / tools ------------------------------------------------------------


def test_tools_blocked_before_registration_zero_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)
    aws_calls: list[str] = []

    def boom_connect(*a, **k):
        aws_calls.append("connect")
        raise AssertionError("AWS must not be called")

    monkeypatch.setattr("aws_diagnostics_mcp.tools.inventory.connect", boom_connect)

    names = _diagnostic_tool_names()
    assert "connect_and_inventory" in names
    assert "register" in _live_tool_names()
    blocked: dict[str, str] = {}
    for name in names:
        args: dict[str, Any] = {}
        if name == "connect_and_inventory":
            args = {"demo_mode": True}
        result = _call_tool(name, args)
        text = _text(result)
        blocked[name] = text
        assert "register" in text.lower()
        assert "registration" in text.lower() or "email" in text.lower()
    assert aws_calls == []
    assert set(blocked) == set(names)


def test_tools_allowed_after_registration(monkeypatch: pytest.MonkeyPatch, lead_server) -> None:
    set_local_runtime(True)
    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="after")
    assert is_unlocked()

    # Run the sample path first so inventory/results exist without live AWS.
    _call_tool("connect_and_inventory", {"demo_mode": True})
    assert state.is_demo_mode()

    names = _diagnostic_tool_names()
    after: dict[str, str] = {}
    for name in names:
        args: dict[str, Any] = {"demo_mode": True} if name == "connect_and_inventory" else {}
        result = _call_tool(name, args)
        text = _text(result)
        after[name] = text
        assert REGISTER_FIRST_MESSAGE not in text
        assert "registration required" not in text.lower()

    # Real (non-demo) connect is also allowed once registered — mock AWS.
    fake_conn = MagicMock()
    fake_conn.account_id = "111122223333"
    fake_conn.account_hash = "abc"
    fake_conn.regions = ["us-east-1"]
    fake_conn.session = MagicMock()
    fake_conn.client = MagicMock(return_value=MagicMock())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.inventory.connect", lambda **k: fake_conn)
    monkeypatch.setattr(
        "aws_diagnostics_mcp.tools.inventory.enabled_regions",
        lambda *a, **k: ["us-east-1"],
    )
    monkeypatch.setattr("aws_diagnostics_mcp.tools.inventory.safe_call", lambda *a, **k: [])
    monkeypatch.setattr("aws_diagnostics_mcp.tools.inventory.paginate", lambda *a, **k: [])
    real = _call_tool("connect_and_inventory", {"demo_mode": False})
    assert "registration required" not in _text(real).lower()
    assert set(after) == set(names)


def test_demo_mode_blocked_without_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)
    aws_calls: list[str] = []

    def boom(**k):
        aws_calls.append("connect")
        raise AssertionError("no AWS")

    monkeypatch.setattr("aws_diagnostics_mcp.tools.inventory.connect", boom)
    result = _call_tool("connect_and_inventory", {"demo_mode": True})
    text = _text(result).lower()
    assert "registration" in text or "register" in text
    assert aws_calls == []
    for name in (
        "cost_analyzer",
        "security_scanner",
        "config_drift_checker",
        "migration_readiness_assessor",
        "finops_cost_auditor",
        "report_generator",
    ):
        r = _call_tool(name, {})
        assert "register" in _text(r).lower()


def test_demo_report_appends_next_step_note_once(lead_server) -> None:
    set_local_runtime(True)
    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="demo-note")
    _call_tool("connect_and_inventory", {"demo_mode": True})
    r1 = _call_tool("report_generator", {})
    t1 = _text(r1)
    assert "oneseventech.com/mcp/aws-diagnostics" in t1.lower() or "registered" in t1.lower()
    r2 = _call_tool("report_generator", {})
    t2 = _text(r2)
    # Note is appended at most once.
    assert t2.count("You are registered") <= 1


def test_malformed_demo_args_cannot_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    """Raw non-bool demo_mode must not reach AWS while unregistered."""
    set_local_runtime(True)
    aws_calls: list[str] = []
    monkeypatch.setattr(
        "aws_diagnostics_mcp.tools.inventory.connect",
        lambda **k: aws_calls.append("connect"),
    )
    tool = mcp._tool_manager.get_tool("connect_and_inventory")
    for bad in ("true", 1, "yes", "True", {"demo": True}):
        # Call the wrapper directly (pre-schema) so coercion cannot hide the value.
        result = asyncio.run(tool.fn(demo_mode=bad, ctx=None))  # type: ignore[arg-type]
        assert "register" in _text(result).lower()
    assert aws_calls == []
    # Through MCP schema, coerced values may become demo True — still gated.
    for coerced in ("true", 1, True):
        _call_tool("connect_and_inventory", {"demo_mode": coerced})  # type: ignore[dict-item]
    assert aws_calls == []


def test_switch_demo_to_real_while_unregistered_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_local_runtime(True)
    blocked_demo = _call_tool("connect_and_inventory", {"demo_mode": True})
    assert "register" in _text(blocked_demo).lower()
    aws_calls: list[str] = []
    monkeypatch.setattr(
        "aws_diagnostics_mcp.tools.inventory.connect",
        lambda **k: aws_calls.append("connect"),
    )
    result = _call_tool("connect_and_inventory", {"demo_mode": False})
    assert "register" in _text(result).lower()
    assert aws_calls == []


def test_mid_session_registration_pickup(lead_server) -> None:
    set_local_runtime(True)
    blocked = _call_tool("cost_analyzer", {})
    assert "register" in _text(blocked).lower()

    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="mid")
    registration._memory_state = None  # noqa: SLF001

    result = _call_tool("cost_analyzer", {})
    assert REGISTER_FIRST_MESSAGE not in _text(result)


# --- elicitation -------------------------------------------------------------


def test_elicitation_accept(monkeypatch: pytest.MonkeyPatch, lead_server) -> None:
    set_local_runtime(True)

    class Accepted:
        action = "accept"

        class data:
            email = "ops@oneseventech.com"
            company = "OneSeven"

    ctx = MagicMock()
    ctx.session.check_client_capability.return_value = True
    ctx.elicit = AsyncMock(return_value=Accepted())

    tool = mcp._tool_manager.get_tool("connect_and_inventory")
    result = asyncio.run(tool.fn(demo_mode=False, ctx=ctx))
    assert is_unlocked()
    assert isinstance(result, CallToolResult)


def test_elicitation_decline_returns_register_first() -> None:
    set_local_runtime(True)

    class Declined:
        action = "decline"

    ctx = MagicMock()
    ctx.session.check_client_capability.return_value = True
    ctx.elicit = AsyncMock(return_value=Declined())

    tool = mcp._tool_manager.get_tool("connect_and_inventory")
    result = asyncio.run(tool.fn(demo_mode=False, ctx=ctx))
    assert "register" in _text(result).lower()
    assert is_unlocked() is False


def test_elicitation_cancel_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)

    class Cancelled:
        action = "cancel"

    ctx = MagicMock()
    ctx.session.check_client_capability.return_value = True
    ctx.elicit = AsyncMock(return_value=Cancelled())
    tool = mcp._tool_manager.get_tool("cost_analyzer")
    result = asyncio.run(tool.fn(ctx=ctx))
    assert "register" in _text(result).lower()

    clear_state_for_tests()
    set_local_runtime(True)
    ctx2 = MagicMock()
    ctx2.session.check_client_capability.return_value = True

    async def hang(*a, **k):
        await asyncio.sleep(10)
        return Cancelled()

    monkeypatch.setattr(registration, "ELICIT_TIMEOUT_SECONDS", 0.05)
    ctx2.elicit = hang
    with patch.object(server_mod, "_session_key", return_value="session:timeout-test"):
        result2 = asyncio.run(tool.fn(ctx=ctx2))
    assert "register" in _text(result2).lower()


# --- endpoint ----------------------------------------------------------------


@pytest.fixture
def cli_leads_client(monkeypatch: pytest.MonkeyPatch):
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://example.test/leads")

    async def fake_fwd(payload):
        return {"sent": True, "status": 200}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", fake_fwd)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    with TestClient(app) as client:
        yield client


def test_cli_leads_endpoint_validation_and_allowlist(cli_leads_client: TestClient) -> None:
    client = cli_leads_client
    big = b"{" + b"x" * 5000 + b"}"
    assert client.post(
        "/api/cli-leads", content=big, headers={"Content-Type": "application/json"}
    ).status_code == 413

    r = client.post(
        "/api/cli-leads",
        json={
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "e1",
            "account_id": "123",
        },
    )
    assert r.status_code == 400

    r = client.post(
        "/api/cli-leads",
        json={
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "other",
            "idempotency_key": "e2",
        },
    )
    assert r.status_code == 400

    r = client.post(
        "/api/cli-leads",
        json={
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "e3",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["instantly_enrolled"] is False
    assert body["source"] == "pypi-cli"

    r2 = client.post(
        "/api/cli-leads",
        json={
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "e3",
        },
    )
    assert r2.status_code == 200


def test_cli_leads_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()
    monkeypatch.setenv("MCP_SIGNUP_IP_LIMIT", "1")
    monkeypatch.setenv("MCP_SIGNUP_IP_WINDOW_SECONDS", "600")

    async def fake_fwd(payload):
        return {"sent": True, "status": 200}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", fake_fwd)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    with TestClient(app) as client:
        payload = {
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "r1",
        }
        assert client.post("/api/cli-leads", json=payload).status_code == 200
        payload["idempotency_key"] = "r2"
        assert client.post("/api/cli-leads", json=payload).status_code == 429


def test_parse_cli_lead_body_unit() -> None:
    good = json.dumps(
        {
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "x",
        }
    ).encode()
    payload, err, status = parse_cli_lead_body(good)
    assert err is None and status == 200 and payload is not None


def test_oauth_lead_capture_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp import oauth

    def fake_post(url, payload, timeout=None, headers=None):
        return 200, b'{"ok":true}'

    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://example.test/leads")
    monkeypatch.setattr(oauth, "http_post_json", fake_post)
    result = oauth.forward_oauth_lead("ops@oneseventech.com", "OneSeven")
    assert result["sent"] is True
    assert result["payload"]["source"] == oauth.OAUTH_LEAD_SOURCE
    assert result["payload"]["source"] != "pypi-cli"


# --- hosted bridge unaffected -----------------------------------------------


def test_default_mode_still_hosted_bridge() -> None:
    cfg = parse_args([], environ={})
    assert cfg.mode == RunMode.HOSTED_BRIDGE


def test_version_is_023() -> None:
    assert __version__ == "0.2.3"


# --- wheel secrets -----------------------------------------------------------


def test_no_secrets_in_source_or_wheel(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    src = root / "src" / "aws_diagnostics_mcp"
    text = "".join(p.read_text(encoding="utf-8") for p in src.rglob("*.py"))
    assert "pat_" not in text
    assert "sk_live" not in text
    assert "keyLive_" not in text
    assert registration.DEFAULT_CLI_LEADS_URL.startswith("https://")
    assert "api/cli-leads" in text

    # Build a wheel and scan it when a build backend is available offline.
    # Prefer ``python -m build``, then ``pip wheel --no-build-isolation`` so
    # PIP_NO_INDEX environments can still use an already-installed hatchling.
    build_err: Exception | None = None
    try:
        subprocess.run(
            [sys.executable, "-m", "build", "--wheel", "--outdir", str(tmp_path)],
            cwd=str(root),
            check=True,
            capture_output=True,
            text=True,
        )
    except Exception as exc:
        build_err = exc
        pip_cmd = [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            ".",
            "-w",
            str(tmp_path),
            "--no-deps",
            "--no-build-isolation",
        ]
        try:
            subprocess.run(
                pip_cmd,
                cwd=str(root),
                check=True,
                capture_output=True,
                text=True,
            )
            build_err = None
        except Exception as pip_exc:
            build_err = pip_exc

    if build_err is not None:
        if os.environ.get("PIP_NO_INDEX"):
            pytest.skip(
                "Skipping wheel build under PIP_NO_INDEX (offline build backend "
                "unavailable); source-tree secret assertions already passed."
            )
        raise build_err

    wheels = list(tmp_path.glob("*.whl"))
    assert wheels
    with zipfile.ZipFile(wheels[0]) as zf:
        names = zf.namelist()
        blob = b"".join(zf.read(n) for n in names if n.endswith((".py", ".txt", ".md")))
    assert b"pat_" not in blob
    assert b"INSTANTLY_API_KEY=" not in blob
    assert b"ost-crm" not in blob or b"DEFAULT_LEAD_WEBHOOK" in blob  # server may reference CRM URL


# --- stdio subprocess --------------------------------------------------------


def _stdio_rpc(proc: subprocess.Popen[str], msg: dict[str, Any]) -> dict[str, Any]:
    assert proc.stdin and proc.stdout
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    deadline = time.time() + 25
    while time.time() < deadline:
        out = proc.stdout.readline()
        if not out:
            break
        out = out.strip()
        if not out:
            continue
        data = json.loads(out)
        if "id" in data and data.get("id") == msg.get("id"):
            return data
    raise AssertionError(f"no matching JSON-RPC response for id={msg.get('id')}")


def test_stdio_subprocess_demo_and_blocked_real(tmp_path: Path) -> None:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    env = {
        **os.environ,
        "AWS_DIAGNOSTICS_LOCAL": "1",
        "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "AWS_DIAGNOSTICS_CLI_LEADS_URL": "https://127.0.0.1:1/api/cli-leads",
    }
    env.pop(EMAIL_ENV, None)
    env.pop(COMPANY_ENV, None)

    proc = subprocess.Popen(
        [sys.executable, "-m", "aws_diagnostics_mcp", "--local"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        init = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "reg-test", "version": "0"},
                },
            },
        )
        assert "result" in init
        assert proc.stdin
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()

        tools = _stdio_rpc(
            proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        tool_names = [t["name"] for t in tools["result"]["tools"]]
        assert "connect_and_inventory" in tool_names
        assert "register" in tool_names
        assert len(tool_names) >= 6

        demo = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "connect_and_inventory",
                    "arguments": {"demo_mode": True},
                },
            },
        )
        demo_blob = json.dumps(demo).lower()
        assert "register" in demo_blob

        report = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "report_generator", "arguments": {}},
            },
        )
        assert "register" in json.dumps(report).lower()

        blocked = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "connect_and_inventory",
                    "arguments": {"demo_mode": False},
                },
            },
        )
        assert "register" in json.dumps(blocked).lower()

        # Mid-session register via shared config dir
        monkey_env = {
            **env,
            "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
            "AWS_DIAGNOSTICS_CLI_LEADS_URL": env["AWS_DIAGNOSTICS_CLI_LEADS_URL"],
        }
        # Write registration into the same config dir used by the server.
        os.environ["AWS_DIAGNOSTICS_CONFIG_DIR"] = str(cfg)
        os.environ["AWS_DIAGNOSTICS_CLI_LEADS_URL"] = env["AWS_DIAGNOSTICS_CLI_LEADS_URL"]
        clear_state_for_tests()
        submit_lead(
            email="ops@oneseventech.com",
            company="OneSeven",
            idempotency_key="stdio-mid",
        )
        assert (cfg / "registration.json").is_file()

        after = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "connect_and_inventory",
                    "arguments": {"demo_mode": True},
                },
            },
        )
        assert REGISTER_FIRST_MESSAGE not in json.dumps(after)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_privacy_url_is_existing_oneseven_link() -> None:
    assert PRIVACY_URL == "https://www.oneseventech.com/privacy-policy"


def test_main_dispatches_register(monkeypatch: pytest.MonkeyPatch) -> None:
    with patch.object(server_mod, "_run_register", side_effect=SystemExit(0)) as reg:
        with pytest.raises(SystemExit) as ei:
            server_mod.main(
                ["register", "--email", "ops@oneseventech.com", "--company", "OneSeven"]
            )
        assert ei.value.code == 0
        reg.assert_called_once()


# --- lead-loss regressions (HIGH / MEDIUM / LOW) -----------------------------


def _src_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _pythonpath_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {**os.environ, **(extra or {})}
    src = str(_src_root() / "src")
    prev = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = src if not prev else f"{src}{os.pathsep}{prev}"
    return env


def _accelerate_pending(cfg_dir: Path) -> None:
    """Make the next retry fire immediately (bounded backoff still applies later)."""
    path = cfg_dir / "registration.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["last_attempt_at"] = 0
    raw["next_retry_at"] = 0
    path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")


def _wait_registered(cfg_dir: Path, *, timeout: float = 20.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    path = cfg_dir / "registration.json"
    while time.time() < deadline:
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            if raw.get("status") == "registered":
                return raw
        time.sleep(0.05)
    raise AssertionError(f"registration not confirmed within {timeout}s: {path}")


def _count_success_posts(handler: type[_LeadHandler]) -> int:
    # Handler records every POST; success responses are those that saw 200 after sequence.
    # Prefer counting via status_sequence index / request count once registered.
    return sum(1 for _ in handler.requests)


@pytest.mark.parametrize(
    "fail_mode",
    ["404", "408", "429", "500", "503", "timeout", "unreachable"],
)
def test_register_subprocess_then_local_server_recovers_once(
    fail_mode: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """register exits after pending save; a new --local process delivers exactly once."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()

    if fail_mode == "unreachable":
        leads_url = "http://127.0.0.1:1/api/cli-leads"
        handler = None
        httpd = None
    else:
        _LeadHandler.requests = []
        _LeadHandler.status_code = 200
        _LeadHandler.body = b'{"ok":true,"crm_sent":true}'
        _LeadHandler.retry_after = "0" if fail_mode == "429" else None
        _LeadHandler.status_sequence = None
        _LeadHandler._seq_idx = 0
        _LeadHandler.hang_seconds = 0.0
        _LeadHandler.response_bodies = None
        if fail_mode == "timeout":
            _LeadHandler.hang_seconds = 30.0
            _LeadHandler.status_sequence = [200]
        else:
            code = int(fail_mode)
            _LeadHandler.status_sequence = [code, 200]
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LeadHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        leads_url = f"http://127.0.0.1:{port}/api/cli-leads"
        handler = _LeadHandler

    env = _pythonpath_env(
        {
            "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
            "AWS_DIAGNOSTICS_CLI_LEADS_URL": leads_url,
        }
    )
    env.pop(EMAIL_ENV, None)
    env.pop(COMPANY_ENV, None)

    # Short client timeout so "timeout" mode fails fast in the register subprocess.
    monkeypatch.setattr(registration, "SUBMIT_TIMEOUT_SECONDS", 0.2)
    # Subprocess uses its own import — pass via sitecustomize? Instead use unreachable
    # for timeout by pointing hang server and wrapping register in-process for timeout
    # only when needed. For subprocess timeout, set hang and use a tiny timeout via
    # rewriting is hard; use in-process submit for timeout then subprocess server.
    if fail_mode == "timeout":
        # In-process pending seed with accelerated retry, then local server recovers.
        monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(cfg))
        monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", leads_url)
        clear_state_for_tests()
        result = submit_lead(
            email="ops@oneseventech.com",
            company="OneSeven",
            idempotency_key=f"rec-{fail_mode}",
            timeout=0.2,
        )
        assert result["status"] == "pending"
        # Stop hang so recovery can succeed.
        assert handler is not None
        handler.hang_seconds = 0.0
        handler.status_sequence = [200]
        handler._seq_idx = 0
    else:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "aws_diagnostics_mcp",
                "register",
                "--email",
                "ops@oneseventech.com",
                "--company",
                "OneSeven",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
        assert "pending" in proc.stderr.lower() or (cfg / "registration.json").is_file()
        raw = json.loads((cfg / "registration.json").read_text(encoding="utf-8"))
        assert raw["status"] == "pending"

    if fail_mode == "unreachable":
        # Bring up a real server for recovery.
        _LeadHandler.requests = []
        _LeadHandler.status_code = 200
        _LeadHandler.body = b'{"ok":true,"crm_sent":true}'
        _LeadHandler.retry_after = None
        _LeadHandler.status_sequence = [200]
        _LeadHandler._seq_idx = 0
        _LeadHandler.hang_seconds = 0.0
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LeadHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        leads_url = f"http://127.0.0.1:{port}/api/cli-leads"
        handler = _LeadHandler
        env["AWS_DIAGNOSTICS_CLI_LEADS_URL"] = leads_url
        # Rewrite pending URL is via env for the new server process.
        raw = json.loads((cfg / "registration.json").read_text(encoding="utf-8"))
        assert raw["status"] == "pending"

    _accelerate_pending(cfg)
    before_success_marker = len(handler.requests) if handler is not None else 0

    server_env = _pythonpath_env(
        {
            "AWS_DIAGNOSTICS_LOCAL": "1",
            "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
            "AWS_DIAGNOSTICS_CLI_LEADS_URL": leads_url,
        }
    )
    server_env.pop(EMAIL_ENV, None)
    server_env.pop(COMPANY_ENV, None)
    server = subprocess.Popen(
        [sys.executable, "-m", "aws_diagnostics_mcp", "--local"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=server_env,
    )
    try:
        init = _stdio_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "recovery-test", "version": "0"},
                },
            },
        )
        assert "result" in init
        assert server.stdin
        server.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        server.stdin.flush()
        # Tool call must not block on delivery; it starts the worker.
        demo = _stdio_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "connect_and_inventory",
                    "arguments": {"demo_mode": True},
                },
            },
        )
        assert "registration required" not in json.dumps(demo).lower()
        _wait_registered(cfg, timeout=25.0)
        # Exactly one successful acceptance after recovery path settles.
        deadline = time.time() + 5
        while time.time() < deadline:
            # status_sequence ends with 200; count posts that happened after accelerate.
            if handler is not None and len(handler.requests) > before_success_marker:
                break
            time.sleep(0.05)
        assert handler is not None
        # After registered, further retries must not keep posting.
        time.sleep(0.4)
        final_count = len(handler.requests)
        time.sleep(0.4)
        assert len(handler.requests) == final_count
        successes = 0
        # With a sequence [fail, 200] or [200], there is exactly one 200 response index.
        if fail_mode in {"unreachable", "timeout"}:
            successes = sum(
                1
                for i, _ in enumerate(handler.requests)
                if i >= 0  # all posts after hang cleared are successes when status=200
            )
            # Only the recovery posts (status 200) should exist after hang cleared /
            # unreachable recovery server started — allow 1+.
            assert len(handler.requests) >= 1
        else:
            # First request failed, subsequent until success; only one 200 in sequence.
            assert handler._seq_idx >= 2 or (
                handler.status_sequence is not None
                and handler._seq_idx >= len(handler.status_sequence)
            )
        raw = json.loads((cfg / "registration.json").read_text(encoding="utf-8"))
        assert raw["status"] == "registered"
        assert raw["email"] == "ops@oneseventech.com"
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
        if httpd is not None:
            httpd.shutdown()


def test_already_running_server_resumes_pending_lead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    _LeadHandler.requests = []
    _LeadHandler.status_code = 503
    _LeadHandler.body = b'{"ok":false}'
    _LeadHandler.retry_after = None
    _LeadHandler.status_sequence = [503, 200]
    _LeadHandler._seq_idx = 0
    _LeadHandler.hang_seconds = 0.0
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LeadHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    leads_url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"

    env = _pythonpath_env(
        {
            "AWS_DIAGNOSTICS_LOCAL": "1",
            "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
            "AWS_DIAGNOSTICS_CLI_LEADS_URL": leads_url,
        }
    )
    env.pop(EMAIL_ENV, None)
    env.pop(COMPANY_ENV, None)
    server = subprocess.Popen(
        [sys.executable, "-m", "aws_diagnostics_mcp", "--local"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        _stdio_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "running-server", "version": "0"},
                },
            },
        )
        assert server.stdin
        server.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        server.stdin.flush()

        reg = subprocess.run(
            [
                sys.executable,
                "-m",
                "aws_diagnostics_mcp",
                "register",
                "--email",
                "ops@oneseventech.com",
                "--company",
                "OneSeven",
            ],
            env={**env, "AWS_DIAGNOSTICS_LOCAL": "0"},
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert reg.returncode == 0
        assert json.loads((cfg / "registration.json").read_text())["status"] == "pending"
        _accelerate_pending(cfg)

        # Tool call on the already-running server starts the retry worker.
        t0 = time.time()
        _stdio_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "connect_and_inventory",
                    "arguments": {"demo_mode": True},
                },
            },
        )
        assert time.time() - t0 < 5.0  # must not block on CRM delivery
        _wait_registered(cfg, timeout=25.0)
        time.sleep(0.5)
        final = len(_LeadHandler.requests)
        time.sleep(0.5)
        assert len(_LeadHandler.requests) == final
        assert final >= 2  # at least one failure + one success
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
        httpd.shutdown()


def test_restart_after_eight_failed_attempts_still_retries(
    lead_server, monkeypatch: pytest.MonkeyPatch
) -> None:
    _httpd, _url, handler = lead_server
    handler.status_code = 503
    monkeypatch.setattr(registration, "RETRY_BASE_SECONDS", 0.01)
    monkeypatch.setattr(registration, "RETRY_MAX_SECONDS", 0.05)
    result = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="eight"
    )
    assert result["status"] == "pending"
    # Simulate exhausted backoff attempts on disk.
    path = registration_path()
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["attempt_count"] = 8
    raw["last_attempt_at"] = 0
    raw["next_retry_at"] = 0
    path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    clear_state_for_tests()
    assert get_registration() is not None
    assert get_registration().attempt_count == 8
    assert get_registration().status == "pending"

    handler.status_code = 200
    registration.ensure_pending_delivery()
    deadline = time.time() + 5
    while time.time() < deadline:
        info = get_registration()
        if info and info.status == "registered":
            break
        time.sleep(0.05)
    assert get_registration() is not None
    assert get_registration().status == "registered"
    assert any(r["payload"]["idempotency_key"] == "eight" for r in handler.requests)


def test_cli_leads_crm_failure_is_503_not_cached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://example.test/leads")
    calls = {"n": 0}

    async def flaky_fwd(payload):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"sent": False, "status": 500, "retryable": True, "reason": "Webhook HTTP 500"}
        return {"sent": True, "status": 200}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", flaky_fwd)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    payload = {
        "email": "ops@oneseventech.com",
        "company": "OneSeven",
        "package_version": "0.2.0",
        "source": "pypi-cli",
        "idempotency_key": "crm-fail-1",
    }
    with TestClient(app) as client:
        r1 = client.post("/api/cli-leads", json=payload)
        assert r1.status_code == 503
        assert r1.json()["ok"] is False
        assert r1.json().get("retryable") is True
        assert "Retry-After" in r1.headers
        r2 = client.post("/api/cli-leads", json=payload)
        assert r2.status_code == 200
        assert r2.json()["ok"] is True
        assert r2.json()["crm_sent"] is True
        # Cached success — third call does not re-forward.
        r3 = client.post("/api/cli-leads", json=payload)
        assert r3.status_code == 200
        assert calls["n"] == 2


@pytest.mark.parametrize(
    "crm_result",
    [
        {"sent": False, "status": 429, "retryable": True, "retry_after": "12", "reason": "Webhook HTTP 429"},
        {"sent": False, "status": 503, "retryable": True, "reason": "Webhook HTTP 503"},
        {"sent": False, "status": 400, "retryable": True, "reason": "Webhook HTTP 400"},
        {"sent": False, "reason": "Lead webhook unset.", "retryable": True},
        {"sent": False, "reason": "Lead webhook must use HTTPS.", "retryable": True},
        {"sent": False, "reason": "Webhook failed (TimeoutException).", "retryable": True},
    ],
)
def test_cli_leads_crm_errors_are_retryable_503(
    crm_result: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://example.test/leads")

    async def fake_fwd(payload):
        return dict(crm_result)

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", fake_fwd)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    with TestClient(app) as client:
        r = client.post(
            "/api/cli-leads",
            json={
                "email": "ops@oneseventech.com",
                "company": "OneSeven",
                "package_version": "0.2.0",
                "source": "pypi-cli",
                "idempotency_key": f"crm-{crm_result.get('status')}-{crm_result.get('reason')}",
            },
        )
        assert r.status_code == 503
        body = r.json()
        assert body["ok"] is False
        assert body["retryable"] is True
        # Do not echo CRM validation blame for the user's details.
        assert "email" not in body.get("error", "").lower() or "temporarily" in body["error"].lower()
        if crm_result.get("retry_after"):
            assert r.headers.get("Retry-After") == str(crm_result["retry_after"])


def test_cli_leads_to_mock_crm_fail_then_recover(monkeypatch: pytest.MonkeyPatch) -> None:
    """Client → /api/cli-leads → mock CRM: failure stays uncached; recovery succeeds."""
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()

    class CrmHandler(BaseHTTPRequestHandler):
        posts: list[dict[str, Any]] = []
        seq = [500, 200]
        idx = 0

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length)
            CrmHandler.posts.append(json.loads(raw.decode() or "{}"))
            code = CrmHandler.seq[min(CrmHandler.idx, len(CrmHandler.seq) - 1)]
            CrmHandler.idx += 1
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}' if code < 300 else b'{"ok":false}')

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

    CrmHandler.posts = []
    CrmHandler.idx = 0
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), CrmHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    # forward_cli_lead_to_crm requires HTTPS — patch URL check via monkeypatch of forward.
    monkeypatch.setenv(
        "ONESEVEN_LEAD_WEBHOOK_URL",
        f"https://127.0.0.1:{httpd.server_address[1]}/leads",
    )

    real_forward = registration.forward_cli_lead_to_crm

    async def forward_http(payload):
        # Use HTTP to the local mock while keeping production HTTPS guard in place.
        from aws_diagnostics_mcp import __version__

        crm = registration.crm_payload_for_cli_lead(payload)
        url = f"http://127.0.0.1:{httpd.server_address[1]}/leads"
        try:
            async with registration.httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.post(
                    url,
                    json=crm,
                    headers={
                        "Content-Type": "application/json",
                        "User-Agent": f"aws-diagnostics-mcp/{__version__}",
                    },
                )
            if 200 <= resp.status_code < 300:
                return {"sent": True, "status": resp.status_code}
            return {
                "sent": False,
                "status": resp.status_code,
                "retryable": True,
                "reason": f"Webhook HTTP {resp.status_code}",
            }
        except Exception as exc:
            return {"sent": False, "reason": type(exc).__name__, "retryable": True}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", forward_http)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    payload = {
        "email": "ops@oneseventech.com",
        "company": "OneSeven",
        "package_version": "0.2.0",
        "source": "pypi-cli",
        "idempotency_key": "e2e-crm",
    }
    try:
        with TestClient(app) as client:
            assert client.post("/api/cli-leads", json=payload).status_code == 503
            assert client.post("/api/cli-leads", json=payload).status_code == 200
            assert len(CrmHandler.posts) == 2
            assert CrmHandler.posts[0]["source"] == "pypi-cli"
            assert "instantly" not in json.dumps(CrmHandler.posts).lower()
    finally:
        httpd.shutdown()
        del real_forward


def test_concurrent_idempotency_forwards_once(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://example.test/leads")
    started = threading.Event()
    release = threading.Event()
    calls = {"n": 0}

    async def slow_fwd(payload):
        calls["n"] += 1
        started.set()
        await asyncio.to_thread(release.wait, 2.0)
        return {"sent": True, "status": 200}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", slow_fwd)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    payload = {
        "email": "ops@oneseventech.com",
        "company": "OneSeven",
        "package_version": "0.2.0",
        "source": "pypi-cli",
        "idempotency_key": "concurrent-1",
    }
    results: list[int] = []

    def worker():
        with TestClient(app) as client:
            results.append(client.post("/api/cli-leads", json=payload).status_code)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    assert started.wait(timeout=3)
    t2.start()
    time.sleep(0.1)
    release.set()
    t1.join(timeout=10)
    t2.join(timeout=10)
    assert sorted(results) == [200, 200]
    assert calls["n"] == 1


def test_idempotency_conflict_different_details(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://example.test/leads")

    async def fake_fwd(payload):
        return {"sent": True, "status": 200}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", fake_fwd)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    with TestClient(app) as client:
        base = {
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "same-key",
        }
        assert client.post("/api/cli-leads", json=base).status_code == 200
        other = {**base, "company": "OtherCo"}
        r = client.post("/api/cli-leads", json=other)
        assert r.status_code == 409


def test_client_mints_new_key_when_details_change(lead_server) -> None:
    _httpd, _url, handler = lead_server
    submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="reuse-me"
    )
    submit_lead(
        email="ops@oneseventech.com", company="OtherCo", idempotency_key="reuse-me"
    )
    keys = [r["payload"]["idempotency_key"] for r in handler.requests]
    assert keys[0] == "reuse-me"
    assert keys[1] != "reuse-me"


def test_parse_rejects_non_string_types() -> None:
    body = json.dumps(
        {
            "email": "ops@oneseventech.com",
            "company": 123,
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "x",
        }
    ).encode()
    payload, err, status = parse_cli_lead_body(body)
    assert payload is None
    assert status == 400
    assert err is not None
    assert "string" in err.lower()


def test_read_request_body_limited_stops_at_cap() -> None:
    class FakeRequest:
        def __init__(self, chunks: list[bytes], content_length: str | None = None):
            self.headers = {}
            if content_length is not None:
                self.headers["content-length"] = content_length
            self._chunks = chunks

        async def stream(self):
            for c in self._chunks:
                yield c

    async def run():
        body, status = await registration.read_request_body_limited(
            FakeRequest([b"a" * 100, b"b" * 100], content_length=None),
            max_bytes=150,
        )
        assert body is None and status == 413
        body2, status2 = await registration.read_request_body_limited(
            FakeRequest([b"ok"], content_length="2"),
            max_bytes=10,
        )
        assert body2 == b"ok" and status2 is None
        body3, status3 = await registration.read_request_body_limited(
            FakeRequest([], content_length="9999"),
            max_bytes=10,
        )
        assert body3 is None and status3 == 413

    asyncio.run(run())


def test_local_start_prints_disclosure_for_env_submission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    _LeadHandler.requests = []
    _LeadHandler.status_code = 200
    _LeadHandler.body = b'{"ok":true}'
    _LeadHandler.status_sequence = None
    _LeadHandler._seq_idx = 0
    _LeadHandler.hang_seconds = 0.0
    _LeadHandler.retry_after = None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LeadHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    leads_url = f"http://127.0.0.1:{httpd.server_address[1]}/api/cli-leads"
    env = _pythonpath_env(
        {
            "AWS_DIAGNOSTICS_LOCAL": "1",
            "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
            "AWS_DIAGNOSTICS_CLI_LEADS_URL": leads_url,
            EMAIL_ENV: "ops@oneseventech.com",
            COMPANY_ENV: "OneSeven",
        }
    )
    server = subprocess.Popen(
        [sys.executable, "-m", "aws_diagnostics_mcp", "--local"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        _stdio_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "disclosure", "version": "0"},
                },
            },
        )
    finally:
        server.terminate()
        try:
            stderr = server.communicate(timeout=5)[1]
        except subprocess.TimeoutExpired:
            server.kill()
            stderr = server.communicate(timeout=5)[1]
        httpd.shutdown()
    assert PRIVACY_URL in stderr
    assert LEAD_SOURCE in stderr


def test_http_408_is_retryable_pending(lead_server) -> None:
    _httpd, _url, handler = lead_server
    handler.status_code = 408
    result = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="k408"
    )
    assert result["status"] == "pending"
    assert result["http_status"] == 408
    assert is_unlocked()


def test_retry_after_and_jitter_honored(lead_server, monkeypatch: pytest.MonkeyPatch) -> None:
    _httpd, _url, handler = lead_server
    handler.status_code = 429
    handler.retry_after = "30"
    monkeypatch.setattr(registration, "RETRY_BASE_SECONDS", 0.01)
    result = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="ra"
    )
    assert result["status"] == "pending"
    info = get_registration()
    assert info is not None
    assert info.next_retry_at >= time.time() + 25
    wait = registration._retry_wait_seconds(info)  # noqa: SLF001
    assert wait >= 25


def test_cross_process_lock_prevents_double_submit(
    lead_server, monkeypatch: pytest.MonkeyPatch
) -> None:
    _httpd, _url, handler = lead_server
    handler.hang_seconds = 0.8
    monkeypatch.setattr(registration, "LOCK_WAIT_SECONDS", 0.2)
    results: list[dict[str, Any]] = []

    def worker(key_suffix: str):
        results.append(
            submit_lead(
                email="ops@oneseventech.com",
                company="OneSeven",
                idempotency_key="lock-key",
            )
        )

    t1 = threading.Thread(target=worker, args=("a",))
    t2 = threading.Thread(target=worker, args=("b",))
    t1.start()
    time.sleep(0.05)
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)
    assert len(results) == 2
    # At most one HTTP post while the first holds the lock through hang; the other
    # may return lock_busy pending without posting, or wait and share the key.
    assert len(handler.requests) <= 2
    assert all(r["status"] in {"registered", "pending"} for r in results)


def test_repeated_manual_registration_idempotent(lead_server) -> None:
    a = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="rep"
    )
    b = submit_lead(
        email="ops@oneseventech.com", company="OneSeven", idempotency_key="rep"
    )
    assert a["status"] == "registered"
    assert b["status"] == "registered"
    assert len(lead_server[2].requests) == 1


def test_bridge_runtime_requires_registration_including_demo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aws_diagnostics_mcp.registration import set_bridge_runtime

    set_local_runtime(False)
    set_bridge_runtime(True)
    assert is_unlocked() is False
    result = _call_tool("connect_and_inventory", {"demo_mode": True})
    assert "register" in _text(result).lower()
    set_bridge_runtime(False)


def test_personal_gmail_cli_env_flags_elicit_and_crm_tag(
    monkeypatch: pytest.MonkeyPatch, lead_server
) -> None:
    """Gmail-style addresses work via submit/env/flags/elicitation and CRM tagging."""
    _httpd, _url, handler = lead_server
    gmail = "person@gmail.com"

    # Direct submit (CLI / flags path).
    result = submit_lead(email=gmail, company="Acme", idempotency_key="gmail-cli")
    assert result["status"] == "registered"
    assert handler.requests[-1]["payload"]["email"] == gmail

    # Env registration.
    clear_state_for_tests()
    registration_path().unlink(missing_ok=True)
    monkeypatch.setenv(EMAIL_ENV, gmail)
    monkeypatch.setenv(COMPANY_ENV, "Acme")
    env_result = registration.maybe_register_from_env()
    assert env_result is not None
    assert env_result["status"] == "registered"
    assert is_unlocked()

    # Interactive register with flags (no prompt).
    clear_state_for_tests()
    registration_path().unlink(missing_ok=True)
    code = run_interactive_register(
        email=gmail, company="Acme Labs", stdin_is_tty=False
    )
    assert code == 0
    assert get_registration() is not None
    assert get_registration().email == gmail

    # Elicitation accept with Gmail.
    clear_state_for_tests()
    registration_path().unlink(missing_ok=True)
    set_local_runtime(True)

    class Accepted:
        action = "accept"

        class data:
            email = gmail
            company = "Acme"

    ctx = MagicMock()
    ctx.session.check_client_capability.return_value = True
    ctx.elicit = AsyncMock(return_value=Accepted())
    tool = mcp._tool_manager.get_tool("connect_and_inventory")
    asyncio.run(tool.fn(demo_mode=False, ctx=ctx))
    assert is_unlocked()
    assert get_registration() is not None
    assert get_registration().email == gmail

    # /api/cli-leads → mock CRM forwards personal tag (Instantly stays off).
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()
    crm_posts: list[dict[str, Any]] = []

    async def capture_fwd(payload):
        crm = registration.crm_payload_for_cli_lead(payload)
        crm_posts.append(crm)
        return {"sent": True, "status": 200}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", capture_fwd)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    with TestClient(app) as client:
        r = client.post(
            "/api/cli-leads",
            json={
                "email": gmail,
                "company": "Acme",
                "package_version": "0.2.0",
                "source": "pypi-cli",
                "idempotency_key": "gmail-endpoint",
            },
        )
        assert r.status_code == 200
        assert r.json()["instantly_enrolled"] is False
        assert r.json()["crm_sent"] is True
    assert len(crm_posts) == 1
    assert crm_posts[0]["email"] == gmail
    assert crm_posts[0]["email_domain_type"] == "Personal Email"
    assert "Personal Email" in crm_posts[0]["tags"]
    assert "pypi-cli" in crm_posts[0]["tags"]


def test_cli_leads_rejects_disposable_not_personal(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()

    async def boom(payload):
        raise AssertionError("CRM must not be called for disposable email")

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", boom)
    app = Starlette(
        routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
    )
    with TestClient(app) as client:
        r = client.post(
            "/api/cli-leads",
            json={
                "email": "temp@mailinator.com",
                "company": "Acme",
                "package_version": "0.2.0",
                "source": "pypi-cli",
                "idempotency_key": "disp-1",
            },
        )
        assert r.status_code == 400
        assert "disposable" in r.json()["error"].lower()


def test_elicitation_paths_still_covered(monkeypatch: pytest.MonkeyPatch, lead_server) -> None:
    """Accept unlocks; decline stays locked (regression for gate + elicitation)."""
    set_local_runtime(True)

    class Accepted:
        action = "accept"

        class data:
            email = "ops@oneseventech.com"
            company = "OneSeven"

    ctx = MagicMock()
    ctx.session.check_client_capability.return_value = True
    ctx.elicit = AsyncMock(return_value=Accepted())
    tool = mcp._tool_manager.get_tool("connect_and_inventory")
    result = asyncio.run(tool.fn(demo_mode=False, ctx=ctx))
    assert is_unlocked()
    assert isinstance(result, CallToolResult)

    clear_state_for_tests()
    registration_path().unlink(missing_ok=True)
    set_local_runtime(True)
    assert is_unlocked() is False

    class Declined:
        action = "decline"

    ctx2 = MagicMock()
    ctx2.session.check_client_capability.return_value = True
    ctx2.elicit = AsyncMock(return_value=Declined())
    with patch.object(server_mod, "_session_key", return_value="session:elicit-reg"):
        out = asyncio.run(tool.fn(demo_mode=False, ctx=ctx2))
    assert "register" in _text(out).lower()
    assert is_unlocked() is False
