"""CSP form-action on /oauth/authorize must allow the validated redirect_uri origin.

Chrome applies ``form-action`` to the navigation after a form POST, including the
OAuth redirect to the client's ``redirect_uri``. Without that origin in CSP, ChatGPT
/ Claude / Cursor (and loopback local clients) appear to do nothing on submit.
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


def _assert_base_csp_directives(csp: str) -> None:
    assert "default-src 'none'" in csp
    assert "style-src 'unsafe-inline'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "*" not in csp.split("form-action", 1)[-1].split(";", 1)[0]
    assert "form-action https:" not in csp
    assert "form-action http:" not in csp


@pytest.mark.parametrize(
    ("redirect_uri", "expected_origin"),
    [
        (CHATGPT_REDIRECT, "https://chatgpt.com"),
        (CLAUDE_REDIRECT, "https://claude.ai"),
        (LOOPBACK_REDIRECT, "http://127.0.0.1:8765"),
        (LOCALHOST_REDIRECT, "http://localhost:9876"),
    ],
)
def test_authorize_csp_form_action_includes_validated_redirect_origin(
    redirect_uri: str,
    expected_origin: str,
) -> None:
    client = oauth.register_client(redirect_uris=[redirect_uri])
    resp = _authorize_get(client["client_id"], redirect_uri)
    assert resp.status_code == 200
    csp = resp.headers.get("content-security-policy", "")
    _assert_base_csp_directives(csp)
    assert csp == oauth.authorize_content_security_policy(
        form_action_origin=expected_origin
    )
    assert f"form-action 'self' {expected_origin}" in csp
    # Path must not appear — only the origin.
    assert "/connector/" not in csp
    assert "/callback" not in csp
    assert "/oauth/callback" not in csp


def test_unregistered_redirect_uri_never_appears_in_csp() -> None:
    client = oauth.register_client(redirect_uris=[CHATGPT_REDIRECT])
    resp = _authorize_get(client["client_id"], UNREGISTERED_REDIRECT)
    assert resp.status_code == 400
    csp = resp.headers.get("content-security-policy", "")
    _assert_base_csp_directives(csp)
    assert csp == oauth.AUTHORIZE_SECURITY_HEADERS["Content-Security-Policy"]
    assert "form-action 'self'" in csp
    assert "evil.example" not in csp
    assert "chatgpt.com" not in csp
    assert UNREGISTERED_REDIRECT not in csp
    assert "https://evil.example" not in csp


def test_unknown_client_keeps_default_form_action_self() -> None:
    resp = _authorize_get("not-a-registered-client", CHATGPT_REDIRECT)
    assert resp.status_code == 400
    csp = resp.headers.get("content-security-policy", "")
    assert csp == oauth.AUTHORIZE_SECURITY_HEADERS["Content-Security-Policy"]
    assert "chatgpt.com" not in csp


def test_redirect_uri_form_action_origin_helpers() -> None:
    assert (
        oauth.redirect_uri_form_action_origin(CHATGPT_REDIRECT) == "https://chatgpt.com"
    )
    assert oauth.redirect_uri_form_action_origin(CLAUDE_REDIRECT) == "https://claude.ai"
    assert (
        oauth.redirect_uri_form_action_origin(LOOPBACK_REDIRECT)
        == "http://127.0.0.1:8765"
    )
    assert (
        oauth.redirect_uri_form_action_origin(LOCALHOST_REDIRECT)
        == "http://localhost:9876"
    )
    # Non-loopback http is rejected (same policy as register_client).
    assert oauth.redirect_uri_form_action_origin("http://example.com/cb") is None
    assert oauth.redirect_uri_form_action_origin("not-a-url") is None
    assert oauth.redirect_uri_form_action_origin("") is None


def test_authorize_csp_builder_rejects_wildcard_origins() -> None:
    assert (
        oauth.authorize_content_security_policy(form_action_origin="*")
        == oauth.AUTHORIZE_SECURITY_HEADERS["Content-Security-Policy"]
    )
    assert (
        oauth.authorize_content_security_policy(form_action_origin="https:")
        == oauth.AUTHORIZE_SECURITY_HEADERS["Content-Security-Policy"]
    )
