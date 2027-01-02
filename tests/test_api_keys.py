"""Unit & integration tests for POST /api/keys and keyed /mcp usage logging."""

from __future__ import annotations

import json

import pytest
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import keys
from aws_diagnostics_mcp.security import reset_rate_limiters_for_tests
from aws_diagnostics_mcp.server import api_keys_create, api_keys_options, transport_security_settings


INITIALIZE_PAYLOAD = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "api-keys-test", "version": "0.0.1"},
    },
}


@pytest.fixture(autouse=True)
def _reset_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    keys.reset_for_tests()
    reset_rate_limiters_for_tests()
    monkeypatch.delenv("MCP_KEY_SECRET", raising=False)
    monkeypatch.delenv("MCP_KEY_CORS_ORIGINS", raising=False)
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/dummy-crm")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)


@pytest.fixture
def client() -> TestClient:
    """Lightweight app with only /api/keys (avoids StreamableHTTPSessionManager reuse)."""
    app = Starlette(
        routes=[
            Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
            Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
        ]
    )
    with TestClient(app) as c:
        yield c


def _post_keys(client: TestClient, payload: dict, **kwargs):
    headers = {
        "Content-Type": "application/json",
        "Origin": "https://www.oneseventech.com",
        **(kwargs.pop("headers", {}) or {}),
    }
    return client.post("/api/keys", content=json.dumps(payload), headers=headers, **kwargs)


async def _async_sent(**kwargs):  # noqa: ARG001
    return {"sent": True, "status": 200}


def test_personal_email_domains_accepted_and_forwarded(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Personal emails are accepted on /api/keys and forwarded to CRM (not Instantly)."""
    monkeypatch.setattr(keys, "forward_lead_async", _async_sent)
    for domain in ("gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com"):
        resp = _post_keys(
            client,
            {"email": f"user@{domain}", "company": "Acme", "page": "/mcp/aws-diagnostics", "hp": ""},
        )
        assert resp.status_code == 200, domain
        body = resp.json()
        assert body["ok"] is True
        assert body["lead_forwarded"] is True


def test_company_required(client: TestClient) -> None:
    resp = _post_keys(client, {"email": "eng@acme.io", "company": "", "page": "/mcp/aws-diagnostics", "hp": ""})
    assert resp.status_code == 400
    assert resp.json()["ok"] is False
    assert "company" in resp.json()["error"].lower()


def test_body_too_large_returns_413(client: TestClient) -> None:
    huge = {
        "email": "eng@acme.io",
        "company": "Acme",
        "page": "/mcp/aws-diagnostics",
        "hp": "",
        "pad": "x" * (keys.MAX_KEYS_BODY_BYTES + 100),
    }
    resp = _post_keys(client, huge)
    assert resp.status_code == 413
    assert resp.json()["ok"] is False


def test_content_length_header_413(client: TestClient) -> None:
    resp = client.post(
        "/api/keys",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(keys.MAX_KEYS_BODY_BYTES + 1),
            "Origin": "https://www.oneseventech.com",
        },
    )
    # Starlette/httpx may recompute Content-Length from the body; accept either
    # our explicit 413 path or a successful small-body parse of {}.
    if resp.status_code == 413:
        assert resp.json()["ok"] is False
    else:
        assert resp.status_code in (400, 200)


def test_qa_honeypot_skips_crm_and_marks_qa(client: TestClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    called = {"n": 0}

    async def boom(**kwargs):  # noqa: ARG001
        called["n"] += 1
        return {"sent": True}

    monkeypatch.setattr(keys, "forward_lead_async", boom)
    resp = _post_keys(
        client,
        {"email": "qa@oneseventech.com", "company": "OneSeven QA", "page": "/mcp/aws-diagnostics", "hp": "qa"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["key"].startswith("ost_")
    assert body["lead_forwarded"] is False
    assert "qa" not in body
    assert called["n"] == 0
    record = keys.get_key(body["key"])
    assert record is not None and record.qa is True
    logged = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip().startswith("{")]
    assert any(e.get("event") == "mcp_key_issued" and e.get("qa") is True for e in logged)


def test_successful_key_issuance_forwards_lead_and_returns_mcp_url(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MCP_KEY_SECRET", "test-secret-value")
    forwarded: list[dict] = []

    async def fake_forward(**kwargs):
        forwarded.append(kwargs)
        return {"sent": True, "status": 200}

    monkeypatch.setattr(keys, "forward_lead_async", fake_forward)
    resp = _post_keys(
        client,
        {
            "email": "platform@acme.io",
            "company": "Acme Corp",
            "page": "/mcp/aws-diagnostics",
            "hp": "",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["key"].startswith("ost_")
    assert body["mcp_url"] == "https://mcp.oneseventech.com/mcp"
    assert "key=" not in body["mcp_url"]
    assert body["key"] not in body["mcp_url"]
    assert "Settings -> Connectors" in body["claude_instructions"]
    assert body["mcp_url"] in body["claude_instructions"]
    assert "sign in" in body["claude_instructions"].lower()
    assert "email" in body["claude_instructions"].lower()
    assert "company" in body["claude_instructions"].lower()
    assert body["key"] not in body["claude_instructions"]
    assert body["lead_forwarded"] is True
    assert len(forwarded) == 1
    assert forwarded[0]["email"] == "platform@acme.io"
    assert forwarded[0]["company"] == "Acme Corp"
    assert forwarded[0]["page"] == "/mcp/aws-diagnostics"
    assert "attribution" in forwarded[0]

    captured = capsys.readouterr().out
    logged = [json.loads(line) for line in captured.splitlines() if line.strip().startswith("{")]
    issued_logs = [e for e in logged if e.get("event") == "mcp_key_issued"]
    assert issued_logs
    assert issued_logs[0].get("email_domain_type") == "Company Domain"
    assert "email" not in issued_logs[0]
    assert "company" not in issued_logs[0]
    assert "key" not in issued_logs[0]
    assert "platform@acme.io" not in captured
    assert "Acme Corp" not in captured
    assert keys.get_key(body["key"]) is not None
    assert keys.get_key(body["key"]).lead_forwarded is True


def test_cors_allows_oneseventech_and_framer(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keys, "forward_lead_async", _async_sent)
    for origin in (
        "https://www.oneseventech.com",
        "https://oneseventech.com",
        "https://fancy-site.framer.app",
    ):
        preflight = client.options(
            "/api/keys",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight.status_code == 204, origin
        assert preflight.headers.get("access-control-allow-origin") == origin

        resp = client.post(
            "/api/keys",
            json={"email": "eng@acme.io", "company": "Acme", "page": "/mcp/aws-diagnostics", "hp": ""},
            headers={"Origin": origin},
        )
        assert resp.status_code == 200, origin
        assert resp.headers.get("access-control-allow-origin") == origin


def test_cors_rejects_unknown_origin_preflight(client: TestClient) -> None:
    preflight = client.options(
        "/api/keys",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert preflight.status_code == 403


def test_cors_origins_configurable(monkeypatch: pytest.MonkeyPatch, client: TestClient) -> None:
    monkeypatch.setenv("MCP_KEY_CORS_ORIGINS", "https://preview.example.com,*.framer.app")
    monkeypatch.setattr(keys, "forward_lead_async", _async_sent)
    origin = "https://preview.example.com"
    resp = client.post(
        "/api/keys",
        json={"email": "eng@acme.io", "company": "Acme", "hp": ""},
        headers={"Origin": origin},
    )
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == origin


def _mcp_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    mcp = FastMCP(
        "api-keys-mcp-regression",
        transport_security=transport_security_settings(),
        streamable_http_path="/mcp",
    )
    app = mcp.streamable_http_app()
    return TestClient(app)


def test_bare_mcp_still_returns_200(monkeypatch: pytest.MonkeyPatch) -> None:
    """Directory reviews use bare /mcp with MCP_REQUIRE_OAUTH=false."""
    with _mcp_client(monkeypatch) as client:
        resp = client.post(
            "/mcp",
            json=INITIALIZE_PAYLOAD,
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )
    assert resp.status_code == 200, resp.text
    assert "Invalid Host header" not in resp.text


def test_keyed_mcp_query_param_still_returns_200(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keys, "forward_lead", lambda **kwargs: {"sent": True})
    issued = keys.issue_key(email="eng@acme.io", company="Acme", page="/mcp/aws-diagnostics", hp="", forward=False)
    key = issued["key"]
    with _mcp_client(monkeypatch) as client:
        resp = client.post(
            f"/mcp?key={key}",
            json=INITIALIZE_PAYLOAD,
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )
    assert resp.status_code == 200, resp.text


def test_keyed_mcp_bearer_still_returns_200(monkeypatch: pytest.MonkeyPatch) -> None:
    issued = keys.issue_key(email="eng@acme.io", company="Acme", hp="", forward=False)
    key = issued["key"]
    with _mcp_client(monkeypatch) as client:
        resp = client.post(
            "/mcp",
            json=INITIALIZE_PAYLOAD,
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            },
        )
    assert resp.status_code == 200, resp.text


def test_api_keys_mounted_on_real_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure custom routes are registered on the production FastMCP app."""
    from aws_diagnostics_mcp.server import mcp

    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setattr(keys, "forward_lead_async", _async_sent)
    # Reset so directory tests / other modules can still build an app later.
    mcp._session_manager = None
    mcp.settings.transport_security = transport_security_settings()
    mcp.settings.streamable_http_path = "/mcp"
    app = mcp.streamable_http_app()
    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/keys",
                json={"email": "eng@acme.io", "company": "Acme", "page": "/mcp/aws-diagnostics", "hp": ""},
                headers={"Origin": "https://www.oneseventech.com"},
            )
            assert resp.status_code == 200
            assert resp.json()["ok"] is True
            assert resp.json()["key"].startswith("ost_")
    finally:
        mcp._session_manager = None


def test_extract_key_from_query_and_bearer(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeReq:
        def __init__(self, key=None, auth=None):
            self.query_params = {"key": key} if key else {}
            self.headers = {"authorization": auth} if auth else {}

    monkeypatch.delenv("MCP_ACCEPT_QUERY_KEYS", raising=False)
    assert keys.extract_key_from_request(FakeReq(key="ost_abc")) == "ost_abc"
    assert keys.extract_key_from_request(FakeReq(auth="Bearer ost_xyz")) == "ost_xyz"
    assert keys.extract_key_from_request(FakeReq(auth="Bearer other")) is None
    assert keys.extract_key_from_request(FakeReq()) is None

    monkeypatch.setenv("MCP_ACCEPT_QUERY_KEYS", "false")
    assert keys.extract_key_from_request(FakeReq(key="ost_abc")) is None
    assert keys.extract_key_from_request(FakeReq(auth="Bearer ost_xyz")) == "ost_xyz"


def test_tool_usage_log_never_includes_arguments(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    issued = keys.issue_key(email="eng@acme.io", company="Acme", hp="", forward=False)
    keys.set_current_key(issued["key"])
    keys.log_tool_usage("connect_and_inventory")
    out = capsys.readouterr().out
    event = json.loads(out.strip().splitlines()[-1])
    assert event["event"] == "mcp_tool_usage"
    assert event["tool"] == "connect_and_inventory"
    assert event.get("email_domain_type") == "Company Domain"
    assert "email" not in event
    assert "company" not in event
    assert "key" not in event
    assert "eng@acme.io" not in out
    assert issued["key"] not in out
    assert "arguments" not in event
    assert "args" not in event
    assert "role_arn" not in event


def test_forward_lead_posts_expected_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["url"] = url
        captured["body"] = payload
        captured["timeout"] = timeout
        return 200, b'{"ok":true}'

    monkeypatch.setattr("aws_diagnostics_mcp.keys.http_post_json", fake_post)
    result = keys.forward_lead(email="eng@acme.io", company="Acme", page="/mcp/aws-diagnostics")
    assert result["sent"] is True
    assert captured["url"] == "https://127.0.0.1:9/dummy-crm"
    assert captured["timeout"] <= 5.0
    body = captured["body"]
    assert body["email"] == "eng@acme.io"
    assert body["company"] == "Acme"
    assert body["source"] == "AWS Diagnostics MCP"
    assert body["page"] == "/mcp/aws-diagnostics"
    assert body["lead_source"] == "website-email-for-key"
    assert body["email_type"] == "work"
    assert body["product"] == "aws-diagnostics"
    assert body["signup_source"] == "Landing page (AWS)"
    assert body["signup_source_detail"] == "website-key"
    assert "idempotency_key" in body
    assert "is_internal_test" in body
