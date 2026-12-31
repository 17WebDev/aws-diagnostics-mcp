"""Critical security tests: reflected OAuth XSS + AssumeRole host-account hardening."""

from __future__ import annotations

import asyncio
import html
import json
import re
from typing import Any
from unittest.mock import MagicMock, patch
from urllib.parse import quote

import pytest
from starlette.requests import Request

from aws_diagnostics_mcp import oauth
from aws_diagnostics_mcp.aws_client import (
    ASSUME_ROLE_DURATION_SECONDS,
    READONLY_SESSION_POLICY,
    READONLY_SESSION_POLICY_DOCUMENT,
    RemoteAuthError,
    assert_role_arn_allowed,
    blocked_aws_account_ids,
    connect,
    parse_role_account_id,
    reset_host_account_cache_for_tests,
    resolve_host_account_id,
)
from aws_diagnostics_mcp.server import oauth_authorize

HOST_ACCOUNT = "111122223333"
CUSTOMER_ACCOUNT = "444455556666"
BLOCKED_ACCOUNT = "777788889999"
CUSTOMER_ROLE = f"arn:aws:iam::{CUSTOMER_ACCOUNT}:role/OneSevenAWSDiagnosticsReadOnly"
HOST_ROLE = f"arn:aws:iam::{HOST_ACCOUNT}:role/OneSevenAWSDiagnosticsReadOnly"
BLOCKED_ROLE = f"arn:aws:iam::{BLOCKED_ACCOUNT}:role/OneSevenAWSDiagnosticsReadOnly"
STRONG_EXTERNAL_ID = "customer-secret-id-16+"

XSS_PAYLOADS = [
    '"><script>alert(1)</script>',
    "' onmouseover='alert(1)",
    '"><img src=x onerror=alert(1)>',
    "javascript:alert(1)",
    "</script><script>alert(1)</script>",
    '" autofocus onfocus="alert(1)',
]


@pytest.fixture(autouse=True)
def _security_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_BLOCKED_AWS_ACCOUNT_IDS", raising=False)
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    oauth.reset_oauth_state_for_tests()
    reset_host_account_cache_for_tests()
    yield
    oauth.reset_oauth_state_for_tests()
    reset_host_account_cache_for_tests()


def _request(
    path: str,
    *,
    method: str = "GET",
    query: str = "",
    body: bytes = b"",
    content_type: str | None = None,
) -> Request:
    hdrs: list[tuple[bytes, bytes]] = []
    if content_type:
        hdrs.append((b"content-type", content_type.encode("latin-1")))
    if body:
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": query.encode("ascii"),
            "headers": hdrs,
            "client": ("127.0.0.1", 123),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )


def _assert_authorize_security_headers(
    resp,
    *,
    form_action_origin: str | None = None,
) -> None:
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("x-content-type-options") == "nosniff"
    csp = resp.headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp
    assert "style-src 'unsafe-inline'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'none'" in csp
    if form_action_origin:
        assert (
            csp
            == oauth.authorize_content_security_policy(
                form_action_origin=form_action_origin
            )
        )
        assert f"form-action 'self' {form_action_origin}" in csp
    else:
        assert csp == oauth.AUTHORIZE_SECURITY_HEADERS["Content-Security-Policy"]
        assert "form-action 'self'" in csp
        assert "form-action 'self' http" not in csp
        assert "form-action 'self' https" not in csp


def _assert_no_attribute_breakout(body: str, raw_payload: str) -> None:
    """Payload must never break out of HTML text or attribute contexts."""
    escaped = html.escape(raw_payload, quote=True)
    needs_escape = any(ch in raw_payload for ch in ('"', "'", "<", ">", "&"))
    if needs_escape:
        # Dangerous characters must be entity-encoded when reflected.
        assert raw_payload not in body
        assert escaped in body or raw_payload not in body
    if '"' in raw_payload:
        assert "&quot;" in escaped
        assert f'value="{raw_payload}"' not in body
        assert f"value='{raw_payload}'" not in body
        # Attribute must not be closed early by a raw quote.
        assert 'value="' + raw_payload.split('"')[0] + '"' not in body or escaped in body
    if "'" in raw_payload:
        assert "&#x27;" in escaped or "&#39;" in escaped
    if "<" in raw_payload or ">" in raw_payload:
        assert "<script>" not in body.lower()
        assert "&lt;" in body or raw_payload not in body
    # No event-handler attribute injection patterns from unescaped quotes.
    assert re.search(r"""value=["'][^"']*["']\s+on\w+\s*=""", body, re.I) is None


# --- (a) Reflected XSS on /oauth/authorize ------------------------------------


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_render_authorize_page_escapes_all_reflected_params(payload: str) -> None:
    page = oauth.render_authorize_page(
        client_id=payload,
        redirect_uri=payload,
        response_type=payload,
        code_challenge=payload,
        code_challenge_method=payload,
        state=payload,
        scope=payload,
        resource=payload,
        email=payload,
        company=payload,
        errors=[payload],
    )
    _assert_no_attribute_breakout(page, payload)
    # Hidden inputs must use quote-escaped values
    for match in re.finditer(r'<input type="hidden"[^>]*value="([^"]*)"', page):
        value = match.group(1)
        assert "<" not in value
        assert ">" not in value
        # Raw quote breakout must not survive inside the attribute
        assert '" ' not in match.group(0).split('value="', 1)[-1]


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_authorize_get_escapes_xss_in_query_params(payload: str) -> None:
    client = oauth.register_client(redirect_uris=["http://127.0.0.1:8765/callback"])
    # Valid client + redirect so we render the form (params reflected into HTML).
    query = (
        f"client_id={client['client_id']}"
        f"&redirect_uri={quote('http://127.0.0.1:8765/callback', safe='')}"
        f"&response_type=code"
        f"&code_challenge={quote(payload, safe='')}"
        f"&code_challenge_method=S256"
        f"&state={quote(payload, safe='')}"
        f"&scope={quote(payload, safe='')}"
        f"&resource={quote(payload, safe='')}"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200
    body = resp.body.decode()
    _assert_authorize_security_headers(resp, form_action_origin="http://127.0.0.1:8765")
    _assert_no_attribute_breakout(body, payload)
    assert html.escape(payload, quote=True) in body


def test_authorize_html_responses_include_security_headers() -> None:
    client = oauth.register_client(redirect_uris=["http://127.0.0.1:8765/callback"])
    query = (
        f"client_id={client['client_id']}"
        f"&redirect_uri={quote('http://127.0.0.1:8765/callback', safe='')}"
        f"&response_type=code&code_challenge=abc&code_challenge_method=S256"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200
    _assert_authorize_security_headers(resp, form_action_origin="http://127.0.0.1:8765")


@pytest.mark.parametrize("payload", XSS_PAYLOADS[:3])
def test_invalid_client_id_error_does_not_echo_params(payload: str) -> None:
    query = (
        f"client_id={quote(payload, safe='')}"
        f"&redirect_uri={quote(payload, safe='')}"
        f"&response_type=code&code_challenge={quote(payload, safe='')}"
        f"&code_challenge_method=S256&state={quote(payload, safe='')}"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 400
    body = resp.body.decode()
    _assert_authorize_security_headers(resp)
    assert payload not in body
    assert html.escape(payload, quote=True) not in body
    assert "Unknown or unregistered OAuth client" in body
    # No hidden form fields reflecting attacker input
    assert 'name="client_id"' not in body
    assert 'name="redirect_uri"' not in body
    assert 'name="state"' not in body


@pytest.mark.parametrize("payload", XSS_PAYLOADS[:3])
def test_invalid_redirect_uri_error_does_not_echo_params(payload: str) -> None:
    client = oauth.register_client(redirect_uris=["http://127.0.0.1:8765/callback"])
    query = (
        f"client_id={client['client_id']}"
        f"&redirect_uri={quote(payload, safe='')}"
        f"&response_type=code&code_challenge=abc&code_challenge_method=S256"
        f"&state={quote(payload, safe='')}"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 400
    body = resp.body.decode()
    _assert_authorize_security_headers(resp)
    assert payload not in body
    assert html.escape(payload, quote=True) not in body
    assert "redirect_uri is not registered" in body
    assert 'name="redirect_uri"' not in body
    assert 'name="client_id"' not in body


def test_html_escape_helper_uses_quote_true() -> None:
    assert oauth.html_escape('"><script>') == html.escape('"><script>', quote=True)
    assert "&quot;" in oauth.html_escape('"')
    assert "&#x27;" in oauth.html_escape("'")


# --- (b)/(c) Host-account rejection + session Policy / DurationSeconds --------


def test_session_policy_is_readonly_and_under_sts_limit() -> None:
    assert len(READONLY_SESSION_POLICY) <= 2048
    doc = READONLY_SESSION_POLICY_DOCUMENT
    assert doc["Version"] == "2012-10-17"
    allows = [s for s in doc["Statement"] if s["Effect"] == "Allow"]
    denies = [s for s in doc["Statement"] if s["Effect"] == "Deny"]
    assert allows and denies
    actions = set(allows[0]["Action"])
    assert "sts:GetCallerIdentity" in actions
    assert "ec2:DescribeInstances" in actions
    assert "iam:CreateUser" not in actions
    assert "s3:DeleteBucket" not in actions
    # Deny covers everything outside diagnostic reads
    assert set(denies[0]["NotAction"]) == actions


def test_parse_role_account_id() -> None:
    assert parse_role_account_id(CUSTOMER_ROLE) == CUSTOMER_ACCOUNT
    assert parse_role_account_id("not-an-arn") is None
    assert parse_role_account_id("arn:aws:iam::123:role/x") is None


def test_blocked_aws_account_ids_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_BLOCKED_AWS_ACCOUNT_IDS", f" {BLOCKED_ACCOUNT}, bad, {HOST_ACCOUNT} ")
    assert blocked_aws_account_ids() == frozenset({BLOCKED_ACCOUNT, HOST_ACCOUNT})


def test_resolve_host_account_id_cached() -> None:
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": HOST_ACCOUNT}
    assert resolve_host_account_id(sts) == HOST_ACCOUNT
    assert resolve_host_account_id(sts) == HOST_ACCOUNT
    assert sts.get_caller_identity.call_count == 1


def _mock_sessions_for_assume(
    *,
    host_account: str,
    assumed_account: str,
    assumed_role_name: str,
    assume_kwargs_out: dict[str, Any],
):
    fake_creds = {
        "AccessKeyId": "ASIATEST",
        "SecretAccessKey": "secret",
        "SessionToken": "token",
    }
    identity_calls = {"n": 0}

    def fake_assume_role(**kwargs):
        assume_kwargs_out.clear()
        assume_kwargs_out.update(kwargs)
        return {"Credentials": fake_creds}

    def fake_get_caller_identity():
        identity_calls["n"] += 1
        if identity_calls["n"] == 1:
            return {
                "Account": host_account,
                "Arn": f"arn:aws:iam::{host_account}:role/HostScanner",
                "UserId": "AIDHOST",
            }
        return {
            "Account": assumed_account,
            "Arn": (
                f"arn:aws:sts::{assumed_account}:assumed-role/"
                f"{assumed_role_name}/oneseven-aws-diagnostics"
            ),
            "UserId": "AIDATEST",
        }

    sts = MagicMock()
    sts.assume_role.side_effect = fake_assume_role
    sts.get_caller_identity.side_effect = fake_get_caller_identity

    base_session = MagicMock()
    base_session.region_name = "us-east-1"
    base_session.client.return_value = sts

    assumed_session = MagicMock()
    assumed_session.region_name = "us-east-1"
    assumed_session.client.return_value = sts

    return base_session, assumed_session, sts


def test_connect_rejects_host_account_role_before_assume_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    assume_kwargs: dict[str, Any] = {}
    base_session, assumed_session, sts = _mock_sessions_for_assume(
        host_account=HOST_ACCOUNT,
        assumed_account=HOST_ACCOUNT,
        assumed_role_name="OneSevenAWSDiagnosticsReadOnly",
        assume_kwargs_out=assume_kwargs,
    )
    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        session_cls.side_effect = [base_session, assumed_session]
        with pytest.raises(RemoteAuthError, match="host AWS account"):
            connect(role_arn=HOST_ROLE, external_id=STRONG_EXTERNAL_ID, require_role=True)
    sts.assume_role.assert_not_called()
    assert assume_kwargs == {}


def test_connect_rejects_blocked_account_role_before_assume_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("MCP_BLOCKED_AWS_ACCOUNT_IDS", BLOCKED_ACCOUNT)
    assume_kwargs: dict[str, Any] = {}
    base_session, assumed_session, sts = _mock_sessions_for_assume(
        host_account=HOST_ACCOUNT,
        assumed_account=BLOCKED_ACCOUNT,
        assumed_role_name="OneSevenAWSDiagnosticsReadOnly",
        assume_kwargs_out=assume_kwargs,
    )
    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        session_cls.side_effect = [base_session, assumed_session]
        with pytest.raises(RemoteAuthError, match="blocked internal"):
            connect(role_arn=BLOCKED_ROLE, external_id=STRONG_EXTERNAL_ID, require_role=True)
    sts.assume_role.assert_not_called()


def test_connect_fail_closed_when_host_account_unknown_in_remote(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    sts = MagicMock()
    sts.get_caller_identity.side_effect = Exception("no credentials")
    base_session = MagicMock()
    base_session.region_name = "us-east-1"
    base_session.client.return_value = sts

    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        session_cls.return_value = base_session
        with pytest.raises(RemoteAuthError, match="host AWS account ID"):
            connect(role_arn=CUSTOMER_ROLE, external_id=STRONG_EXTERNAL_ID, require_role=True)
    sts.assume_role.assert_not_called()


def test_connect_assume_role_always_passes_readonly_policy_and_duration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    assume_kwargs: dict[str, Any] = {}
    base_session, assumed_session, sts = _mock_sessions_for_assume(
        host_account=HOST_ACCOUNT,
        assumed_account=CUSTOMER_ACCOUNT,
        assumed_role_name="OneSevenAWSDiagnosticsReadOnly",
        assume_kwargs_out=assume_kwargs,
    )
    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        session_cls.side_effect = [base_session, assumed_session]
        conn = connect(role_arn=CUSTOMER_ROLE, external_id=STRONG_EXTERNAL_ID, require_role=True)

    assert conn.account_id == CUSTOMER_ACCOUNT
    assert assume_kwargs["RoleArn"] == CUSTOMER_ROLE
    assert assume_kwargs["ExternalId"] == STRONG_EXTERNAL_ID
    assert assume_kwargs["DurationSeconds"] == ASSUME_ROLE_DURATION_SECONDS == 900
    assert assume_kwargs["Policy"] == READONLY_SESSION_POLICY
    policy = json.loads(assume_kwargs["Policy"])
    assert any(s.get("Effect") == "Deny" for s in policy["Statement"])
    sts.assume_role.assert_called_once()


def test_assert_role_arn_allowed_rejects_host_and_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_BLOCKED_AWS_ACCOUNT_IDS", BLOCKED_ACCOUNT)
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": HOST_ACCOUNT}
    with pytest.raises(RemoteAuthError, match="host AWS account"):
        assert_role_arn_allowed(HOST_ROLE, require_role=True, sts_client=sts)
    reset_host_account_cache_for_tests()
    sts.get_caller_identity.return_value = {"Account": HOST_ACCOUNT}
    with pytest.raises(RemoteAuthError, match="blocked"):
        assert_role_arn_allowed(BLOCKED_ROLE, require_role=True, sts_client=sts)
    reset_host_account_cache_for_tests()
    sts.get_caller_identity.return_value = {"Account": HOST_ACCOUNT}
    assert assert_role_arn_allowed(CUSTOMER_ROLE, require_role=True, sts_client=sts) == CUSTOMER_ACCOUNT


def test_local_assume_role_also_gets_policy_and_rejects_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even outside remote mode, AssumeRole must downscope and reject host ARNs."""
    assume_kwargs: dict[str, Any] = {}
    base_session, assumed_session, sts = _mock_sessions_for_assume(
        host_account=HOST_ACCOUNT,
        assumed_account=HOST_ACCOUNT,
        assumed_role_name="OneSevenAWSDiagnosticsReadOnly",
        assume_kwargs_out=assume_kwargs,
    )
    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        session_cls.side_effect = [base_session, assumed_session]
        with pytest.raises(RemoteAuthError, match="host AWS account"):
            connect(role_arn=HOST_ROLE, external_id=None, require_role=False)
    sts.assume_role.assert_not_called()

    reset_host_account_cache_for_tests()
    assume_kwargs.clear()
    base_session, assumed_session, sts = _mock_sessions_for_assume(
        host_account=HOST_ACCOUNT,
        assumed_account=CUSTOMER_ACCOUNT,
        assumed_role_name="OneSevenAWSDiagnosticsReadOnly",
        assume_kwargs_out=assume_kwargs,
    )
    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        session_cls.side_effect = [base_session, assumed_session]
        connect(role_arn=CUSTOMER_ROLE, external_id=None, require_role=False)
    assert assume_kwargs["DurationSeconds"] == 900
    assert assume_kwargs["Policy"] == READONLY_SESSION_POLICY
    assert "ExternalId" not in assume_kwargs
