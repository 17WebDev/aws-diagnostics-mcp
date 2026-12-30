"""Plain /mcp signup links: no keys/emails in generated URLs; legacy keys still work."""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlencode, urlparse

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import aws_marketplace, keys, oauth, state
from aws_diagnostics_mcp.security import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    reset_rate_limiters_for_tests,
)
from aws_diagnostics_mcp.server import (
    api_keys_create,
    api_keys_options,
    aws_marketplace_fulfillment,
    oauth_authorize,
    oauth_register,
)
from aws_diagnostics_mcp.tools import report as report_mod


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-plain-mcp-signing-secret")
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_ACCEPT_QUERY_KEYS", raising=False)
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    aws_marketplace.reset_for_tests()
    state.reset_sessions_for_tests()
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    reset_rate_limiters_for_tests()
    yield
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    aws_marketplace.reset_for_tests()
    state.reset_sessions_for_tests()
    reset_rate_limiters_for_tests()


def _keys_client() -> TestClient:
    app = Starlette(
        routes=[
            Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
            Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
        ]
    )
    return TestClient(app)


def _request(
    path: str,
    *,
    method: str = "GET",
    query: str = "",
    body: bytes = b"",
    content_type: str | None = None,
    headers: list[tuple[bytes, bytes]] | None = None,
) -> Request:
    hdrs: list[tuple[bytes, bytes]] = list(headers or [])
    if content_type:
        hdrs.append((b"content-type", content_type.encode("latin-1")))
    if body and not any(k.lower() == b"content-length" for k, _ in hdrs):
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


def _register_client() -> dict[str, Any]:
    body = json.dumps(
        {
            "redirect_uris": ["http://127.0.0.1:8765/callback"],
            "client_name": "plain-mcp-test",
            "token_endpoint_auth_method": "none",
        }
    ).encode()
    resp = asyncio.run(
        oauth_register(
            _request(
                "/oauth/register",
                method="POST",
                body=body,
                content_type="application/json",
            )
        )
    )
    assert resp.status_code == 201
    return json.loads(resp.body.decode())


def _assert_no_secret_in_url(url: str, *, key: str | None = None, email: str | None = None) -> None:
    assert "ost_" not in url
    assert "key=" not in parse_qs(urlparse(url).query)
    if key:
        assert key not in url
    if email:
        assert email not in url
        assert "email" not in parse_qs(urlparse(url).query)


def test_issue_key_returns_plain_mcp_url_and_signin_instructions() -> None:
    result = keys.issue_key(
        email="eng@acme.io",
        company="Acme",
        page="/mcp/aws-diagnostics",
        forward=False,
    )
    assert result["ok"] is True
    assert result["key"].startswith("ost_")
    assert result["mcp_url"] == "https://mcp.oneseventech.com/mcp"
    _assert_no_secret_in_url(result["mcp_url"], key=result["key"], email="eng@acme.io")
    assert result["key"] not in result["claude_instructions"]
    assert result["mcp_url"] in result["claude_instructions"]
    lower = result["claude_instructions"].lower()
    assert "sign in" in lower
    assert "email" in lower
    assert "company" in lower
    # CLI / website contract: same field names and types as before.
    assert isinstance(result["key"], str)
    assert isinstance(result["mcp_url"], str)
    assert isinstance(result["claude_instructions"], str)
    assert isinstance(result["lead_forwarded"], bool)


def test_website_signup_response_uses_plain_mcp_url(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_forward(**kwargs):
        return {"sent": True, "status": 200}

    monkeypatch.setattr(keys, "forward_lead_async", fake_forward)
    with _keys_client() as client:
        resp = client.post(
            "/api/keys",
            json={
                "email": "platform@acme.io",
                "company": "Acme Corp",
                "page": "/mcp/aws-diagnostics",
                "hp": "",
            },
            headers={"Origin": "https://www.oneseventech.com"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert set(body) >= {"ok", "key", "mcp_url", "claude_instructions", "lead_forwarded"}
    assert body["mcp_url"] == "https://mcp.oneseventech.com/mcp"
    _assert_no_secret_in_url(body["mcp_url"], key=body["key"], email="platform@acme.io")
    assert body["key"] not in body["claude_instructions"]
    assert "sign in" in body["claude_instructions"].lower()


def test_marketplace_success_page_uses_plain_mcp_url(monkeypatch: pytest.MonkeyPatch) -> None:
    def ok_resolve(token: str) -> aws_marketplace.MarketplaceCustomer:
        return aws_marketplace.MarketplaceCustomer(
            customer_identifier="cust-plain",
            customer_aws_account_id="111122223333",
            product_code="prod-plain",
        )

    monkeypatch.setattr(aws_marketplace, "resolve_customer", ok_resolve)

    async def fake_lead(**kwargs):
        return {"sent": True, "status": 200}

    async def fake_instantly(**kwargs):
        return {"sent": False, "skipped": True, "reason": "outreach_opt_in_false"}

    monkeypatch.setattr(aws_marketplace, "forward_marketplace_lead_async", fake_lead)
    monkeypatch.setattr(aws_marketplace, "forward_marketplace_instantly_async", fake_instantly)

    resolve = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                "/aws-marketplace/fulfillment",
                method="POST",
                body=urlencode({aws_marketplace.MARKETPLACE_TOKEN_FIELD: "tok"}).encode(),
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resolve.status_code == 200
    html = resolve.body.decode()
    marker = f'name="{aws_marketplace.MARKETPLACE_CONTEXT_FIELD}" value="'
    start = html.index(marker) + len(marker)
    end = html.index('"', start)
    context = html[start:end]
    csrf = secrets.token_urlsafe(32)
    onboard = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                "/aws-marketplace/fulfillment",
                method="POST",
                body=urlencode(
                    {
                        aws_marketplace.MARKETPLACE_CONTEXT_FIELD: context,
                        "email": "buyer@acme.example",
                        "company": "Acme Example",
                        CSRF_FORM_FIELD: csrf,
                    }
                ).encode(),
                content_type="application/x-www-form-urlencoded",
                headers=[(b"cookie", f"{CSRF_COOKIE_NAME}={csrf}".encode("ascii"))],
            )
        )
    )
    assert onboard.status_code == 200
    page = onboard.body.decode()
    assert "https://mcp.oneseventech.com/mcp" in page
    assert "mcp?key=" not in page
    assert "ost_" not in page
    assert "buyer@acme.example" not in page
    assert "sign in" in page.lower()
    assert "email" in page.lower() and "company" in page.lower()


def test_legacy_query_key_still_binds_for_attribution(monkeypatch: pytest.MonkeyPatch) -> None:
    issued = keys.issue_key(email="eng@acme.io", company="Acme", forward=False)
    key = issued["key"]

    class FakeReq:
        def __init__(self):
            self.query_params = {"key": key}
            self.headers = {}

    assert keys.extract_key_from_request(FakeReq()) == key
    keys.bind_request_key(FakeReq(), session_id="sess-legacy")
    assert keys.current_key() == key
    assert keys.get_key(key) is not None
    assert keys.get_key(key).email == "eng@acme.io"


def test_query_key_cutoff_flag_off_by_default_ignores_query_when_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    issued = keys.issue_key(email="eng@acme.io", company="Acme", forward=False)
    key = issued["key"]

    class FakeReq:
        def __init__(self, *, query=True):
            self.query_params = {"key": key} if query else {}
            self.headers = {"authorization": f"Bearer {key}"}

    assert keys.accept_query_keys() is True
    assert keys.extract_key_from_request(FakeReq()) == key

    monkeypatch.setenv("MCP_ACCEPT_QUERY_KEYS", "false")
    assert keys.accept_query_keys() is False
    # Query ignored; Bearer header still works.
    class QueryOnly:
        query_params = {"key": key}
        headers = {}

    assert keys.extract_key_from_request(QueryOnly()) is None
    assert keys.extract_key_from_request(FakeReq()) == key


def test_authorize_get_does_not_prefill_email_from_query() -> None:
    reg = _register_client()
    challenge = oauth.pkce_challenge_s256(secrets.token_urlsafe(64))
    query = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email={quote_plus('ops@acme.io')}&company={quote_plus('Acme')}"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200
    html = resp.body.decode()
    assert 'id="email"' in html
    assert 'value="ops@acme.io"' not in html
    assert "ops@acme.io" not in html
    # Company may still appear if present in query; email must not.


def test_authorize_post_still_delivers_lead(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    async def fake_lead(email: str, company: str, webhook_url: str | None = None, *, attribution=None):
        captured.append(
            {"email": email, "company": company, "attribution": attribution}
        )
        return {"sent": True, "status": 200}

    async def fake_instantly(*a, **k):
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", fake_lead)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", fake_instantly)

    reg = _register_client()
    challenge = oauth.pkce_challenge_s256(secrets.token_urlsafe(64))
    csrf = secrets.token_urlsafe(32)
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=s1"
        f"&email={quote_plus('ops@acme.io')}&company={quote_plus('Acme Corp')}"
        f"&{CSRF_FORM_FIELD}={csrf}"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=[(b"cookie", f"{CSRF_COOKIE_NAME}={csrf}".encode("ascii"))],
            )
        )
    )
    assert resp.status_code == 302
    assert len(captured) == 1
    assert captured[0]["email"] == "ops@acme.io"
    assert captured[0]["company"] == "Acme Corp"


def test_booking_link_omits_email_and_company() -> None:
    link = report_mod.book_a_fix_link(company="Acme Corp", email="ops@acme.io")
    parsed = urlparse(link)
    assert parsed.scheme == "https"
    assert parsed.netloc.endswith("oneseventech.com")
    qs = parse_qs(parsed.query)
    assert "email" not in qs
    assert "company" not in qs
    assert "ops@acme.io" not in link
    assert "Acme Corp" not in link
    assert "utm_source" in qs


def test_report_generator_cta_has_no_email_or_company(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp.tools.inventory import connect_and_inventory
    from aws_diagnostics_mcp.tools.report import report_generator

    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    connect_and_inventory(demo_mode=True)
    out_dir = tmp_path / "reports"
    out = report_generator(
        output_dir=str(out_dir),
        formats=["json", "markdown"],
        company="Secret Co",
        email="secret@acme.io",
    )
    url = out["cta"]["url"]
    assert "secret@acme.io" not in url
    assert "Secret Co" not in url
    assert "email=" not in url
    assert "company=" not in url
    assert "email=" not in out.get("markdown_preview", "")
    saved_path = next(out_dir.glob("*.report.json"))
    saved = json.loads(saved_path.read_text())
    assert "email=" not in saved["book_a_fix_url"]
    assert "company=" not in saved["book_a_fix_url"]
