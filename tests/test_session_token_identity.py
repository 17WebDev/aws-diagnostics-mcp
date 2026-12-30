"""Regression: session takeover by typing the victim's email must fail.

A separate email sign-in that only types the same address issues a different
token subject and cannot read or use another sign-in's MCP session.
"""

from __future__ import annotations

import asyncio
import time

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import keys, oauth, state
from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
from aws_diagnostics_mcp.server import McpOAuthGate, _bind_session


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()
    keys.reset_for_tests()
    yield
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()
    keys.reset_for_tests()


def _token(email: str, company: str = "Acme") -> tuple[str, oauth.AccessTokenClaims]:
    return oauth.issue_access_token(email=email, company=company, client_id="test-client")


def _gated_ok_app():
    async def ok(request):
        return PlainTextResponse("ok")

    return McpOAuthGate(Starlette(routes=[Route("/mcp", endpoint=ok, methods=["GET", "POST"])]))


def test_access_token_sub_is_unique_per_signin_not_email() -> None:
    t1, c1 = _token("victim@example.com")
    t2, c2 = _token("victim@example.com")
    assert c1.email == c2.email == "victim@example.com"
    assert c1.sub.startswith("tok_")
    assert c2.sub.startswith("tok_")
    assert c1.sub != c2.sub
    assert c1.sub != c1.email
    assert oauth.verify_access_token(t1).sub == c1.sub
    assert oauth.verify_access_token(t2).sub == c2.sub


def test_same_email_separate_token_cannot_reuse_session() -> None:
    """Attack: leak mcp-session-id, sign in typing victim's email, reuse session."""
    sid = "mcp-sid-victim"
    key = f"http:{sid}"
    victim_token, victim_claims = _token("victim@example.com")
    attacker_token, attacker_claims = _token("victim@example.com")  # same email, new sign-in
    assert victim_claims.sub != attacker_claims.sub

    state.bind_or_verify_oauth(
        key,
        sub=victim_claims.sub,
        email=victim_claims.email,
        token_fp=victim_claims.token_fp,
    )
    state.set_current_session(key)
    state.INVENTORY["secret_bucket"] = "victim-private-bucket"
    result = ToolResult(tool="security_scanner")
    result.findings.append(
        Finding(
            id="S1",
            tool="security_scanner",
            severity=Severity.HIGH,
            category="security",
            title="Victim finding",
            resource="arn:aws:s3:::victim-private-bucket",
        )
    )
    state.save_result(result)

    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sub=attacker_claims.sub, email=attacker_claims.email)

    with TestClient(_gated_ok_app()) as client:
        # Original victim token still works
        ok = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {victim_token}", "mcp-session-id": sid},
        )
        assert ok.status_code == 200

        # Separate same-email token is forbidden
        denied = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {attacker_token}", "mcp-session-id": sid},
        )
        assert denied.status_code == 403
        assert denied.json()["error"] == "forbidden"

        # Different email forbidden
        other, _ = _token("other@example.com", company="Other")
        other_denied = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {other}", "mcp-session-id": sid},
        )
        assert other_denied.status_code == 403

        # No token → 401
        anon = client.post("/mcp", content=b"{}", headers={"mcp-session-id": sid})
        assert anon.status_code == 401

    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == victim_claims.token_fp
    assert sess.inventory.get("secret_bucket") == "victim-private-bucket"


def test_original_client_keeps_working_across_requests() -> None:
    sid = "mcp-sid-stable"
    token, claims = _token("user@example.com")
    with TestClient(_gated_ok_app()) as client:
        for _ in range(3):
            resp = client.post(
                "/mcp",
                content=b"{}",
                headers={"Authorization": f"Bearer {token}", "mcp-session-id": sid},
            )
            assert resp.status_code == 200
    sess = state.peek_session(f"http:{sid}")
    assert sess is not None
    assert sess.oauth_sub == claims.token_fp


def test_api_key_binds_to_key_not_email_and_existing_key_keeps_working() -> None:
    """Personalized ost_ URLs bind by key id; a second key for the same email cannot take over."""
    sid = "mcp-sid-apikey"
    key = f"http:{sid}"

    issued_a = keys.issue_key(email="ops@example.com", company="Acme", forward=False)
    issued_b = keys.issue_key(email="ops@example.com", company="Acme", forward=False)
    assert issued_a["ok"] and issued_b["ok"]
    key_a = issued_a["key"]
    key_b = issued_b["key"]
    assert key_a != key_b

    # First key binds the session
    with TestClient(_gated_ok_app()) as client:
        ok = client.post(
            f"/mcp?key={key_a}",
            content=b"{}",
            headers={"mcp-session-id": sid},
        )
        assert ok.status_code == 200

    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == f"apikey:{key_a}"
    assert sess.oauth_email == "ops@example.com"

    with TestClient(_gated_ok_app()) as client:
        # Same key continues to work
        again = client.post(
            f"/mcp?key={key_a}",
            content=b"{}",
            headers={"mcp-session-id": sid},
        )
        assert again.status_code == 200

        # Different key, same email → 403
        takeover = client.post(
            f"/mcp?key={key_b}",
            content=b"{}",
            headers={"mcp-session-id": sid},
        )
        assert takeover.status_code == 403

        # OAuth token that only typed the same email → 403
        oauth_tok, _ = _token("ops@example.com")
        oauth_takeover = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {oauth_tok}", "mcp-session-id": sid},
        )
        assert oauth_takeover.status_code == 403

        # No credential → 401
        anon = client.post("/mcp", content=b"{}", headers={"mcp-session-id": sid})
        assert anon.status_code == 401


def test_tool_wrapper_rejects_same_email_different_token() -> None:
    from aws_diagnostics_mcp.server import _bind_session

    key = "http:wrap-same-email"
    victim_token, victim_claims = _token("victim@example.com")
    attacker_token, _ = _token("victim@example.com")
    state.bind_or_verify_oauth(
        key,
        sub=victim_claims.sub,
        email=victim_claims.email,
        token_fp=victim_claims.token_fp,
    )

    called = {"n": 0}

    def fake_tool() -> dict:
        called["n"] += 1
        return {"ok": True}

    fake_tool.__name__ = "connect_and_inventory"
    wrapped = _bind_session(fake_tool)

    class FakeHeaders(dict):
        def get(self, name, default=None):
            return super().get(name.lower(), default)

    class FakeRequest:
        headers = FakeHeaders(
            {
                "authorization": f"Bearer {attacker_token}",
                "mcp-session-id": "wrap-same-email",
            }
        )
        query_params = {}

    class FakeRequestContext:
        request = FakeRequest()

    class FakeCtx:
        request_context = FakeRequestContext()
        session = object()

    out = asyncio.run(wrapped(ctx=FakeCtx()))
    assert called["n"] == 0
    assert out.get("isError") is True
    assert out["structuredContent"]["status"] == 403

    # Victim token still allowed
    FakeRequest.headers = FakeHeaders(
        {
            "authorization": f"Bearer {victim_token}",
            "mcp-session-id": "wrap-same-email",
        }
    )
    out_ok = asyncio.run(wrapped(ctx=FakeCtx()))
    assert called["n"] == 1
    assert not (isinstance(out_ok, dict) and out_ok.get("isError"))


def test_oauth_identity_key_ignores_email_alone() -> None:
    assert state.oauth_identity_key(sub=None, email="victim@example.com") is None
    assert state.oauth_identity_key(sub="victim@example.com", email="victim@example.com") is None
    assert state.oauth_identity_key(sub="tok_abc", email="victim@example.com") == "tok_abc"
    assert (
        state.oauth_identity_key(
            sub="victim@example.com",
            email="victim@example.com",
            token_fp="atp_deadbeef",
        )
        == "atp_deadbeef"
    )
    assert state.api_key_identity("ost_abc") == "apikey:ost_abc"
    assert state.api_key_identity(None) is None


def test_two_legacy_email_sub_tokens_cannot_share_session() -> None:
    """Pre-fix tokens (sub=email) remain valid but must not share sessions."""
    sid = "mcp-sid-legacy"
    key = f"http:{sid}"
    # Distinct iat so payloads (and signatures) differ while sub stays the email.
    # Keep both within the access-token TTL so verify_access_token accepts them.
    now = int(time.time())
    t1, c1 = oauth.issue_legacy_email_sub_token_for_tests(
        email="victim@example.com",
        company="Acme",
        client_id="test-client",
        iat=now - 60,
    )
    t2, c2 = oauth.issue_legacy_email_sub_token_for_tests(
        email="victim@example.com",
        company="Acme",
        client_id="test-client",
        iat=now - 30,
    )
    assert c1.sub == c2.sub == "victim@example.com"
    assert c1.token_fp != c2.token_fp
    assert oauth.verify_access_token(t1).token_fp == c1.token_fp

    with TestClient(_gated_ok_app()) as client:
        ok = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {t1}", "mcp-session-id": sid},
        )
        assert ok.status_code == 200

        # Same legacy token keeps working for its owner
        again = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {t1}", "mcp-session-id": sid},
        )
        assert again.status_code == 200

        # Different legacy token, same email → 403
        other = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {t2}", "mcp-session-id": sid},
        )
        assert other.status_code == 403

        # New-format token for same email also cannot join
        new_tok, _ = _token("victim@example.com")
        mixed = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {new_tok}", "mcp-session-id": sid},
        )
        assert mixed.status_code == 403

    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == c1.token_fp
    assert sess.oauth_sub.startswith("atp_")
