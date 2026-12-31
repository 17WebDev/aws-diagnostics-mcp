"""Authorize-page CSP omits form-action; redirect_uri validation stays strict.

Chrome enforces ``form-action`` across the entire post-POST redirect chain
(ChatGPT connector → OpenAI platform relay → …). Listing every hop is not
practical, so /oauth/authorize drops ``form-action`` and relies on DCR
``redirect_uri`` matching (unregistered URIs still get 400).
"""

from __future__ import annotations

import asyncio
from urllib.parse import quote

import pytest
from starlette.requests import Request

from aws_diagnostics_mcp import oauth
from aws_diagnostics_mcp.server import oauth_authorize

CHATGPT_REDIRECT = "https://chatgpt.com/connector/oauth/bG3ADDDC5zfm"
CLAUDE_REDIRECT = "https://claude.ai/api/mcp/auth_callback"
LOOPBACK_REDIRECT = "http://127.0.0.1:8765/callback"
LOCALHOST_REDIRECT = "http://localhost:9876/oauth/callback"
UNREGISTERED_REDIRECT = "https://evil.example/steal"


@pytest.fixture(autouse=True)
def _oauth_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    oauth.reset_oauth_state_for_tests()
    yield
    oauth.reset_oauth_state_for_tests()


def _request(path: str, *, query: str = "") -> Request:
    async def receive() -> dict:
        return {"type": "http.request", "body": b"", "more_body": False}

    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": query.encode("ascii"),
            "headers": [],
            "client": ("127.0.0.1", 123),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )


def _authorize_get(client_id: str, redirect_uri: str):
    query = (
        f"client_id={client_id}"
        f"&redirect_uri={quote(redirect_uri, safe='')}"
        f"&response_type=code&code_challenge=abc&code_challenge_method=S256"
    )
    return asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))


def _assert_authorize_csp(csp: str) -> None:
    assert csp == oauth.AUTHORIZE_CONTENT_SECURITY_POLICY
    assert csp == oauth.AUTHORIZE_SECURITY_HEADERS["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "style-src 'unsafe-inline'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "form-action" not in csp


@pytest.mark.parametrize(
    "redirect_uri",
    [CHATGPT_REDIRECT, CLAUDE_REDIRECT, LOOPBACK_REDIRECT, LOCALHOST_REDIRECT],
)
def test_authorize_csp_omits_form_action_for_validated_redirect(
    redirect_uri: str,
) -> None:
    client = oauth.register_client(redirect_uris=[redirect_uri])
    resp = _authorize_get(client["client_id"], redirect_uri)
    assert resp.status_code == 200
    csp = resp.headers.get("content-security-policy", "")
    _assert_authorize_csp(csp)
    # Redirect host must not be injected into CSP (no per-origin form-action).
    assert "chatgpt.com" not in csp
    assert "claude.ai" not in csp
    assert "127.0.0.1" not in csp
    assert "localhost" not in csp


def test_unregistered_redirect_uri_still_rejected_with_400() -> None:
    client = oauth.register_client(redirect_uris=[CHATGPT_REDIRECT])
    resp = _authorize_get(client["client_id"], UNREGISTERED_REDIRECT)
    assert resp.status_code == 400
    assert "redirect_uri is not registered" in resp.body.decode()
    csp = resp.headers.get("content-security-policy", "")
    _assert_authorize_csp(csp)
    assert "evil.example" not in csp
    assert UNREGISTERED_REDIRECT not in csp


def test_unknown_client_keeps_authorize_csp_without_form_action() -> None:
    resp = _authorize_get("not-a-registered-client", CHATGPT_REDIRECT)
    assert resp.status_code == 400
    csp = resp.headers.get("content-security-policy", "")
    _assert_authorize_csp(csp)
    assert "chatgpt.com" not in csp


def test_marketplace_fulfillment_keeps_form_action_self() -> None:
    from aws_diagnostics_mcp import aws_marketplace

    csp = aws_marketplace.FULFILLMENT_SECURITY_HEADERS["Content-Security-Policy"]
    assert "form-action 'self'" in csp
    assert "default-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'none'" in csp
