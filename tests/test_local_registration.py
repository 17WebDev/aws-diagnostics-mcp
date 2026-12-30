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
        self.send_response(self.status_code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return


@pytest.fixture
def lead_server(monkeypatch: pytest.MonkeyPatch):
    _LeadHandler.requests = []
    _LeadHandler.status_code = 200
    _LeadHandler.body = b'{"ok":true}'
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


# --- gate / tools ------------------------------------------------------------


def test_tools_blocked_before_registration_zero_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)
    aws_calls: list[str] = []

    def boom_connect(*a, **k):
        aws_calls.append("connect")
        raise AssertionError("AWS must not be called")

    monkeypatch.setattr("aws_diagnostics_mcp.tools.inventory.connect", boom_connect)

    names = _live_tool_names()
    assert "connect_and_inventory" in names
    blocked: dict[str, str] = {}
    for name in names:
        args: dict[str, Any] = {}
        if name == "connect_and_inventory":
            args = {"demo_mode": False}
        result = _call_tool(name, args)
        text = _text(result)
        blocked[name] = text
        assert "register" in text.lower()
    assert aws_calls == []
    assert set(blocked) == set(names)


def test_tools_allowed_after_registration(monkeypatch: pytest.MonkeyPatch, lead_server) -> None:
    set_local_runtime(True)
    submit_lead(email="ops@oneseventech.com", company="OneSeven", idempotency_key="after")
    assert is_unlocked()

    # Run the sample path first so inventory/results exist without live AWS.
    _call_tool("connect_and_inventory", {"demo_mode": True})
    assert state.is_demo_mode()

    names = _live_tool_names()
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


def test_demo_mode_open_without_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    set_local_runtime(True)
    aws_calls: list[str] = []

    def boom(**k):
        aws_calls.append("connect")
        raise AssertionError("no AWS")

    monkeypatch.setattr("aws_diagnostics_mcp.tools.inventory.connect", boom)
    result = _call_tool("connect_and_inventory", {"demo_mode": True})
    assert "registration required" not in _text(result).lower()
    assert aws_calls == []
    for name in ("cost_analyzer", "security_scanner", "config_drift_checker"):
        r = _call_tool(name, {})
        assert "registration required" not in _text(r).lower()


def test_demo_report_appends_register_line_once() -> None:
    set_local_runtime(True)
    _call_tool("connect_and_inventory", {"demo_mode": True})
    r1 = _call_tool("report_generator", {})
    t1 = _text(r1)
    assert "uvx aws-diagnostics-mcp register" in t1
    r2 = _call_tool("report_generator", {})
    t2 = _text(r2)
    assert t2.count("uvx aws-diagnostics-mcp register") == 0


def test_malformed_demo_args_cannot_bypass(monkeypatch: pytest.MonkeyPatch) -> None:
    """Raw non-bool demo_mode must not reach AWS; only boolean True is demo."""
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
    # Through MCP schema, coerced values may become demo True — still zero AWS.
    for coerced in ("true", 1, True):
        _call_tool("connect_and_inventory", {"demo_mode": coerced})  # type: ignore[dict-item]
    assert aws_calls == []


def test_switch_demo_to_real_while_unregistered_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_local_runtime(True)
    _call_tool("connect_and_inventory", {"demo_mode": True})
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


def test_version_is_020() -> None:
    assert __version__ == "0.2.0"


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

    # Build a wheel and scan it when build backend is available.
    try:
        subprocess.run(
            [sys.executable, "-m", "build", "--wheel", "--outdir", str(tmp_path)],
            cwd=str(root),
            check=True,
            capture_output=True,
            text=True,
        )
    except Exception:
        # Fallback: hatchling via pip wheel
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "wheel",
                ".",
                "-w",
                str(tmp_path),
                "--no-deps",
            ],
            cwd=str(root),
            check=True,
            capture_output=True,
            text=True,
        )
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
        assert len(tool_names) >= 5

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
        assert "registration required" not in json.dumps(demo).lower()

        report = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "report_generator", "arguments": {}},
            },
        )
        assert "uvx aws-diagnostics-mcp register" in json.dumps(report)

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
                    "arguments": {"demo_mode": False},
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
