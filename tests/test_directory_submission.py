"""Directory submission checks: tool titles and OpenAI Apps challenge route."""

from __future__ import annotations

import asyncio
import json

import pytest
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.testclient import TestClient

from aws_diagnostics_mcp.server import TOOL_TITLES, mcp, openai_apps_challenge

EXPECTED_TITLES = {
    "register": "Register Email & Company",
    "connect_and_inventory": "Connect & Inventory AWS Account",
    "cost_analyzer": "Analyze AWS Costs & Waste",
    "security_scanner": "Scan AWS Security Posture",
    "config_drift_checker": "Check AWS Config Drift",
    "migration_readiness_assessor": "Assess Cloud Migration Readiness",
    "finops_cost_auditor": "Audit Cloud Cost & FinOps",
    "report_generator": "Generate AWS Diagnostics Report",
}
# Hosted HTTP hides the local-CLI ``register`` tool (OAuth captures leads).
EXPECTED_HOSTED_TITLES = {
    name: title for name, title in EXPECTED_TITLES.items() if name != "register"
}


def test_tool_title_constants_match_expected() -> None:
    assert TOOL_TITLES == EXPECTED_TITLES


def test_tools_list_includes_non_empty_titles() -> None:
    """tools/list must expose a non-empty title (tool.title and annotations.title)."""
    tools = asyncio.run(mcp.list_tools())
    by_name = {t.name: t for t in tools}

    assert set(by_name) == set(EXPECTED_TITLES)

    for name, expected_title in EXPECTED_TITLES.items():
        tool = by_name[name]
        dumped = tool.model_dump(mode="json", exclude_none=False)
        assert dumped.get("title") == expected_title, f"{name}: tool.title missing/wrong"
        assert isinstance(dumped.get("title"), str) and dumped["title"].strip()
        annotations = dumped.get("annotations") or {}
        assert annotations.get("title") == expected_title, f"{name}: annotations.title missing/wrong"
        if name in {"report_generator", "register"}:
            assert annotations.get("readOnlyHint") is False, f"{name}: readOnlyHint must be False"
        else:
            assert annotations.get("readOnlyHint") is True, f"{name}: readOnlyHint must stay True"


def test_every_tool_declares_all_four_annotation_hints() -> None:
    """OpenAI Apps submission: every registered tool must set all four hints."""
    # register: lead POST (not read-only / idempotent / open-world).
    # report_generator: file writes + optional OneSeven lead webhook (not read-only /
    # not idempotent / open-world). The other six stay read-only AWS diagnostics.
    expected_hints = {
        "register": (False, False, True, True),
        "connect_and_inventory": (True, False, True, True),
        "cost_analyzer": (True, False, True, True),
        "security_scanner": (True, False, True, True),
        "config_drift_checker": (True, False, True, True),
        "migration_readiness_assessor": (True, False, True, True),
        "finops_cost_auditor": (True, False, True, True),
        "report_generator": (False, False, False, True),
    }
    tools = asyncio.run(mcp.list_tools())
    by_name = {t.name: t for t in tools}
    assert set(by_name) == set(expected_hints)

    for name, (read_only, destructive, idempotent, open_world) in expected_hints.items():
        annotations = by_name[name].model_dump(mode="json", exclude_none=False).get("annotations") or {}
        for key in ("readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint"):
            assert key in annotations, f"{name}: missing annotation {key}"
            assert annotations[key] is not None, f"{name}: {key} must be explicitly set"
        assert annotations["readOnlyHint"] is read_only, name
        assert annotations["destructiveHint"] is destructive, name
        assert annotations["idempotentHint"] is idempotent, name
        assert annotations["openWorldHint"] is open_world, name


def _challenge_request() -> Request:
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/.well-known/openai-apps-challenge",
            "raw_path": b"/.well-known/openai-apps-challenge",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 123),
            "server": ("testserver", 80),
        }
    )


def test_openai_apps_challenge_returns_token_when_set(monkeypatch: pytest.MonkeyPatch) -> None:
    token = "openai-challenge-token-abc123"
    monkeypatch.setenv("OPENAI_APPS_CHALLENGE_TOKEN", token)

    response = asyncio.run(openai_apps_challenge(_challenge_request()))

    assert response.status_code == 200
    assert response.body.decode() == token
    assert response.media_type == "text/plain"


def test_openai_apps_challenge_returns_404_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_APPS_CHALLENGE_TOKEN", raising=False)

    response = asyncio.run(openai_apps_challenge(_challenge_request()))

    assert response.status_code == 404


def test_openai_apps_challenge_returns_404_when_blank(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_APPS_CHALLENGE_TOKEN", "   ")

    response = asyncio.run(openai_apps_challenge(_challenge_request()))

    assert response.status_code == 404


def test_openai_apps_challenge_http_route(monkeypatch: pytest.MonkeyPatch) -> None:
    """One Streamable HTTP TestClient covers mounted route + exact text/plain body."""
    from aws_diagnostics_mcp.server import _remove_register_tool_for_hosted

    token = "http-route-token-xyz"
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("OPENAI_APPS_CHALLENGE_TOKEN", token)
    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=False,
    )
    # Session manager can only .run() once per instance; reset between TestClients.
    mcp._session_manager = None
    # Match production hosted HTTP: register is local-CLI only.
    _remove_register_tool_for_hosted()
    app = mcp.streamable_http_app()

    with TestClient(app) as client:
        ok = client.get("/.well-known/openai-apps-challenge")
        assert ok.status_code == 200
        assert ok.text == token
        assert ok.headers["content-type"].startswith("text/plain")

        monkeypatch.delenv("OPENAI_APPS_CHALLENGE_TOKEN", raising=False)
        missing = client.get("/.well-known/openai-apps-challenge")
        assert missing.status_code == 404

        # Also verify tools/list JSON includes titles (directory portal check).
        init_resp = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "directory-submission", "version": "0.0.1"},
                },
            },
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )
        assert init_resp.status_code == 200, init_resp.text
        session_id = init_resp.headers.get("mcp-session-id")
        assert session_id

        client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "mcp-session-id": session_id,
            },
        )

        list_resp = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "mcp-session-id": session_id,
            },
        )
        assert list_resp.status_code == 200, list_resp.text
        payload = _parse_mcp_response(list_resp)
        tools = payload["result"]["tools"]
        by_name = {t["name"]: t for t in tools}
        assert set(by_name) == set(EXPECTED_HOSTED_TITLES)
        assert "register" not in by_name
        for name, expected_title in EXPECTED_HOSTED_TITLES.items():
            tool = by_name[name]
            assert tool.get("title") == expected_title
            assert (tool.get("annotations") or {}).get("title") == expected_title


def _parse_mcp_response(response) -> dict:
    """Parse JSON or SSE-wrapped JSON-RPC from Streamable HTTP."""
    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type and "text/event-stream" not in content_type:
        return response.json()

    parsed = None
    for line in response.text.splitlines():
        if not line.startswith("data:"):
            continue
        chunk = line[5:].lstrip()
        if not chunk:
            continue
        obj = json.loads(chunk)
        if "result" in obj or "error" in obj:
            parsed = obj
    assert parsed is not None, response.text[:1000]
    return parsed
