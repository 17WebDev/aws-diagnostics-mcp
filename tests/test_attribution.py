"""Lead source attribution: capture, sanitize, CRM payload, email-for-key + OAuth flows."""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any
from urllib.parse import quote_plus

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import attribution as attr
from aws_diagnostics_mcp import keys, oauth
from aws_diagnostics_mcp.security import CSRF_COOKIE_NAME, CSRF_FORM_FIELD, reset_rate_limiters_for_tests
from aws_diagnostics_mcp.server import api_keys_create, api_keys_options, oauth_authorize, oauth_register


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    reset_rate_limiters_for_tests()
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("MCP_KEY_SECRET", raising=False)
    monkeypatch.delenv("MCP_KEY_CORS_ORIGINS", raising=False)
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    yield
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    reset_rate_limiters_for_tests()


@pytest.fixture
def keys_client() -> TestClient:
    app = Starlette(
        routes=[
            Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
            Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
        ]
    )
    with TestClient(app) as c:
        yield c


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


def _csrf_bits() -> tuple[list[tuple[bytes, bytes]], str]:
    token = secrets.token_urlsafe(32)
    return [(b"cookie", f"{CSRF_COOKIE_NAME}={token}".encode("ascii"))], f"&{CSRF_FORM_FIELD}={token}"


def _pkce_challenge() -> str:
    return oauth.pkce_challenge_s256(secrets.token_urlsafe(64))


def _register_client(client_name: str = "Pytest MCP Client") -> dict:
    body = json.dumps(
        {
            "client_name": client_name,
            "redirect_uris": ["http://127.0.0.1:8765/callback"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
    ).encode()
    resp = asyncio.run(
        oauth_register(_request("/oauth/register", method="POST", body=body, content_type="application/json"))
    )
    assert resp.status_code == 201
    return json.loads(resp.body.decode())


# --- Unit helpers -----------------------------------------------------------


def test_sanitize_url_strips_secrets_and_rejects_bad_schemes() -> None:
    cleaned = attr.sanitize_url(
        "https://www.oneseventech.com/mcp/aws-diagnostics"
        "?utm_source=blog&token=sekrit&code=abc&utm_campaign=spring#frag"
    )
    assert cleaned.startswith("https://www.oneseventech.com/mcp/aws-diagnostics")
    assert "utm_source=blog" in cleaned
    assert "utm_campaign=spring" in cleaned
    assert "token=" not in cleaned
    assert "code=" not in cleaned
    assert "#frag" not in cleaned
    assert attr.sanitize_url("javascript:alert(1)") == ""
    assert attr.sanitize_url("data:text/html,hi") == ""
    assert attr.sanitize_url("https://user:pass@evil.example/x") == "https://evil.example/x"


def test_sanitize_relative_page_and_length_cap() -> None:
    assert attr.sanitize_url("/mcp/aws-diagnostics?utm_source=x&key=ost_secret") == (
        "/mcp/aws-diagnostics?utm_source=x"
    )
    huge = "https://example.com/" + ("a" * 2000)
    capped = attr.sanitize_url(huge)
    assert len(capped) <= attr.MAX_URL_LEN
    ua = attr.sanitize_text("<script>x</script>" + ("Z" * 1000), max_len=attr.MAX_UA_LEN)
    assert "<script>" in ua  # text sanitize does not HTML-escape (form renderer does)
    assert len(ua) <= attr.MAX_UA_LEN
    assert "\x00" not in attr.sanitize_text("a\x00b\x1fc")


def test_collect_attribution_from_headers_and_utms() -> None:
    got = attr.collect_attribution(
        headers={
            "Referer": "https://www.oneseventech.com/blog/aws?utm_medium=social",
            "User-Agent": "Mozilla/5.0 TestBrowser",
        },
        query={
            "utm_source": "linkedin",
            "utm_campaign": "q1",
            "utm_content": "hero",
            "utm_term": "aws mcp",
        },
        body={"page": "/mcp/aws-diagnostics"},
        landing_url="https://www.oneseventech.com/mcp/aws-diagnostics",
    )
    assert got.referrer.startswith("https://www.oneseventech.com/blog/aws")
    assert got.utm_source == "linkedin"
    assert got.utm_medium == "social" or got.utm_medium == ""  # medium only in referrer query, not extracted from URL
    assert got.utm_campaign == "q1"
    assert got.utm_content == "hero"
    assert got.utm_term == "aws mcp"
    assert got.page == "/mcp/aws-diagnostics"
    assert got.landing_page == "https://www.oneseventech.com/mcp/aws-diagnostics"
    assert got.user_agent == "Mozilla/5.0 TestBrowser"


def test_prefer_form_preserves_get_attribution_over_post_referer() -> None:
    got = attr.collect_attribution(
        headers={
            "Referer": "https://mcp.oneseventech.com/oauth/authorize",  # POST self-referer
            "User-Agent": "Cursor/1.0",
        },
        form={
            attr.FORM_REFERRER: "https://claude.ai/settings",
            attr.FORM_LANDING: "https://mcp.oneseventech.com/oauth/authorize?utm_source=claude",
            attr.FORM_UA: "claude-cli/0.9",
            attr.FORM_CLIENT_ID: "cid-1",
            attr.FORM_CLIENT_NAME: "Claude",
            "utm_source": "claude",
            "utm_medium": "mcp",
        },
        prefer_form=True,
        client_id="ignored-when-form-set",
    )
    assert got.referrer == "https://claude.ai/settings"
    assert "utm_source=claude" in got.landing_page
    assert got.user_agent == "claude-cli/0.9"
    assert got.client_id == "cid-1"
    assert got.client_name == "Claude"
    assert got.utm_source == "claude"
    assert got.utm_medium == "mcp"


def test_attribution_notes_and_source_page() -> None:
    lead = attr.LeadAttribution(
        referrer="https://ref.example/",
        landing_page="https://land.example/path",
        user_agent="UA/1",
        client_id="abc",
        client_name="Cursor",
        utm_source="twitter",
        page="/mcp/aws-diagnostics",
    )
    assert attr.attribution_source_page(lead) == "/mcp/aws-diagnostics"
    notes = attr.merge_notes("[Company Domain] MCP OAuth 2.1 sign-in (Email + Company).", lead)
    assert notes.startswith("[Company Domain]")
    assert "client=Cursor (abc)" in notes
    assert "referrer=https://ref.example/" in notes
    assert "landing=https://land.example/path" in notes
    assert "utm_source=twitter" in notes
    assert "ua=UA/1" in notes


def test_xss_injection_escaped_in_authorize_form() -> None:
    evil = attr.LeadAttribution(
        referrer='https://evil.example/"onclick="alert(1)',
        landing_page="https://land.example/<script>alert(1)</script>",
        user_agent='"><img src=x onerror=alert(1)>',
        client_name='"><script>alert(1)</script>',
        utm_source='"><svg/onload=alert(1)>',
    )
    html = oauth.render_authorize_page(
        client_id="cid",
        redirect_uri="http://127.0.0.1:8765/callback",
        response_type="code",
        code_challenge="challenge",
        code_challenge_method="S256",
        attribution=evil,
    )
    # Values must be attribute-escaped so injected markup cannot execute.
    assert "<script>" not in html
    assert '"><img' not in html
    assert '"><svg' not in html
    assert "&lt;script&gt;" in html or "&lt;svg" in html
    assert "&quot;" in html or "&#34;" in html
    assert "attr_referrer" in html
    assert "attr_ua" in html


def test_missing_headers_and_utms_yield_empty_attribution() -> None:
    got = attr.collect_attribution(headers={}, query={}, body={})
    assert got.has_any() is False
    assert attr.attribution_source_page(got) == ""
    assert attr.attribution_notes_suffix(got) == ""
    assert attr.attribution_form_fields(got) == {}


# --- Email-for-key flow -----------------------------------------------------


def test_email_for_key_forwards_referer_utms_and_user_agent(
    keys_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["url"] = url
        captured["body"] = payload
        return 200, b'{"ok":true}'

    monkeypatch.setattr("aws_diagnostics_mcp.keys.http_post_json_async", fake_post)
    resp = keys_client.post(
        "/api/keys",
        content=json.dumps(
            {
                "email": "platform@acme.io",
                "company": "Acme Corp",
                "page": "/mcp/aws-diagnostics",
                "utm_source": "newsletter",
                "utm_medium": "email",
                "utm_campaign": "march",
                "utm_content": "cta1",
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
            "Referer": "https://www.oneseventech.com/blog/aws-mcp?token=should-strip",
            "User-Agent": "Mozilla/5.0 (Macintosh) ProductPage/1.0",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True
    assert resp.json()["lead_forwarded"] is True
    body = captured["body"]
    assert body["email"] == "platform@acme.io"
    assert body["company"] == "Acme Corp"
    assert body["source"] == "AWS Diagnostics MCP"
    assert body["page"] == "/mcp/aws-diagnostics"
    assert "notes" in body
    assert "referrer=https://www.oneseventech.com/blog/aws-mcp" in body["notes"]
    assert "token=" not in body["notes"]
    assert "utm_source=newsletter" in body["notes"]
    assert "utm_medium=email" in body["notes"]
    assert "utm_campaign=march" in body["notes"]
    assert "utm_content=cta1" in body["notes"]
    assert "ua=Mozilla/5.0 (Macintosh) ProductPage/1.0" in body["notes"]


def test_email_for_key_personal_email_forwards_with_attribution(
    keys_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return 200, b'{"ok":true}'

    monkeypatch.setattr("aws_diagnostics_mcp.keys.http_post_json_async", fake_post)
    resp = keys_client.post(
        "/api/keys",
        content=json.dumps(
            {
                "email": "person@gmail.com",
                "company": "Acme",
                "page": "/mcp/aws-diagnostics",
                "utm_source": "ads",
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
            "Referer": "https://www.oneseventech.com/",
            "User-Agent": "Test/1",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["lead_forwarded"] is True
    body = captured["body"]
    assert body["email"] == "person@gmail.com"
    assert body["lead_source"] == attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY
    assert body["email_type"] == "personal"
    assert "utm_source=ads" in body.get("notes", "")


def test_email_key_lead_payload_exact_shape_with_attribution() -> None:
    lead = attr.LeadAttribution(
        referrer="https://www.oneseventech.com/pricing",
        landing_page="https://www.oneseventech.com/mcp/aws-diagnostics",
        user_agent="ProductForm/2",
        utm_source="google",
        utm_medium="cpc",
        page="/mcp/aws-diagnostics",
    )
    payload = keys.email_key_lead_payload(
        email="eng@acme.io",
        company="Acme",
        page="/mcp/aws-diagnostics",
        attribution=lead,
    )
    assert payload["email"] == "eng@acme.io"
    assert payload["company"] == "Acme"
    assert payload["source"] == "AWS Diagnostics MCP"
    assert payload["page"] == "/mcp/aws-diagnostics"
    assert payload["notes"].startswith("Attribution:")
    assert "utm_source=google" in payload["notes"]
    assert payload["email"] == "eng@acme.io"
    assert payload["lead_source"] == attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY
    assert payload["email_type"] == "work"
    assert payload["product"] == attr.CRM_PRODUCT
    assert payload["signup_source"] == attr.SIGNUP_SOURCE_LANDING_AWS
    assert payload["signup_source_detail"] == "website-key"
    assert "idempotency_key" in payload
    assert "is_internal_test" in payload
    for required in (
        "email",
        "company",
        "source",
        "page",
        "notes",
        "product",
        "signup_source",
        "signup_source_detail",
    ):
        assert required in payload


def test_email_key_directory_referrer_keeps_directory_signup_source() -> None:
    lead = attr.LeadAttribution(
        referrer="https://glama.ai/mcp/servers/aws-diagnostics",
        landing_page="https://www.oneseventech.com/mcp/aws-diagnostics",
        page="/mcp/aws-diagnostics",
    )
    payload = keys.email_key_lead_payload(
        email="eng@acme.io",
        company="Acme",
        page="/mcp/aws-diagnostics",
        attribution=lead,
    )
    assert payload["signup_source"] == attr.SIGNUP_SOURCE_GLAMA
    assert payload["signup_source_detail"] == "website-key"
    assert payload["referrer"] == "https://glama.ai/mcp/servers/aws-diagnostics"


def test_email_key_forward_lead_posts_exact_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["url"] = url
        captured["body"] = payload
        return 200, b'{"ok":true}'

    monkeypatch.setattr("aws_diagnostics_mcp.keys.http_post_json", fake_post)
    lead = attr.LeadAttribution(
        referrer="https://ref.example/path",
        user_agent="UA-Test",
        utm_source="partner",
        page="/mcp/aws-diagnostics",
    )
    result = keys.forward_lead(
        email="eng@acme.io",
        company="Acme",
        page="/mcp/aws-diagnostics",
        attribution=lead,
    )
    assert result["sent"] is True
    assert captured["body"] == result["payload"]
    body = captured["body"]
    assert body["email"] == "eng@acme.io"
    assert body["company"] == "Acme"
    assert body["source"] == "AWS Diagnostics MCP"
    assert body["page"] == "/mcp/aws-diagnostics"
    assert body["notes"] == (
        "Attribution: referrer=https://ref.example/path; "
        "utm_source=partner; ua=UA-Test; page=/mcp/aws-diagnostics"
    )
    assert body["lead_source"] == attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY
    assert body["email_type"] == "work"


# --- OAuth 2.1 flow ---------------------------------------------------------


def test_oauth_get_embeds_attribution_hidden_fields() -> None:
    reg = _register_client(client_name="Claude Desktop")
    challenge = _pkce_challenge()
    query = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=xyz"
        f"&utm_source=claude&utm_medium=mcp&utm_campaign=connect"
    )
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                query=query,
                headers=[
                    (b"referer", b"https://claude.ai/settings/connectors"),
                    (b"user-agent", b"Claude-User/1.0"),
                    (b"host", b"mcp.oneseventech.com"),
                ],
            )
        )
    )
    assert resp.status_code == 200
    html = resp.body.decode()
    assert f'name="{attr.FORM_REFERRER}"' in html
    assert "https://claude.ai/settings/connectors" in html
    assert f'name="{attr.FORM_UA}"' in html
    assert "Claude-User/1.0" in html
    assert f'name="{attr.FORM_CLIENT_NAME}"' in html
    assert "Claude Desktop" in html
    assert f'name="{attr.FORM_CLIENT_ID}"' in html
    assert reg["client_id"] in html
    assert 'name="utm_source"' in html
    assert 'value="claude"' in html
    assert 'name="utm_medium"' in html
    assert 'name="utm_campaign"' in html
    assert f'name="{attr.FORM_LANDING}"' in html
    assert "utm_source=claude" in html


def test_oauth_post_preserves_attribution_in_crm_payload(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["url"] = url
        captured["body"] = payload
        return 200, b'{"ok":true,"lead_id":"L-ATTR"}'

    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json_async", fake_post)

    reg = _register_client(client_name="Cursor IDE")
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256&state=s1"
        f"&email={quote_plus('ops@oneseventech.com')}&company={quote_plus('OneSeven Tech')}"
        f"&{attr.FORM_REFERRER}={quote_plus('https://cursor.com/docs/mcp')}"
        f"&{attr.FORM_LANDING}={quote_plus('https://mcp.oneseventech.com/oauth/authorize?utm_source=cursor')}"
        f"&{attr.FORM_UA}={quote_plus('Cursor/0.50.0')}"
        f"&{attr.FORM_CLIENT_ID}={quote_plus(reg['client_id'])}"
        f"&{attr.FORM_CLIENT_NAME}={quote_plus('Cursor IDE')}"
        f"&utm_source=cursor&utm_medium=ide&utm_campaign=mcp-connect&utm_term=aws"
        f"{csrf_field}"
    ).encode()
    # POST Referer is the authorize page itself — form values must win.
    headers = list(csrf_headers) + [
        (b"referer", b"https://mcp.oneseventech.com/oauth/authorize"),
        (b"user-agent", b"Browser-Post-UA/ignored"),
        (b"host", b"mcp.oneseventech.com"),
    ]
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=headers,
            )
        )
    )
    assert resp.status_code == 302, resp.body
    body = captured["body"]
    assert body["email"] == "ops@oneseventech.com"
    assert body["company"] == "OneSeven Tech"
    assert body["source"] == "AWS Diagnostics MCP"
    assert body["email_domain_type"] == "Company Domain"
    assert body["tags"] == ["AWS Diagnostics MCP", "Company Domain"]
    assert body["page"] == "https://mcp.oneseventech.com/oauth/authorize?utm_source=cursor"
    assert "[Company Domain] MCP OAuth 2.1 sign-in" in body["notes"]
    assert "client=Cursor IDE" in body["notes"]
    assert reg["client_id"] in body["notes"]
    assert "referrer=https://cursor.com/docs/mcp" in body["notes"]
    assert "utm_source=cursor" in body["notes"]
    assert "utm_medium=ide" in body["notes"]
    assert "utm_campaign=mcp-connect" in body["notes"]
    assert "utm_term=aws" in body["notes"]
    assert "ua=Cursor/0.50.0" in body["notes"]
    assert "Browser-Post-UA" not in body["notes"]

    captured_out = capsys.readouterr().out
    logged = [json.loads(line) for line in captured_out.splitlines() if line.strip()]
    forward_logs = [row for row in logged if row.get("event") == "oauth_lead_forward"]
    assert forward_logs
    attr_log = forward_logs[0].get("attribution") or {}
    assert attr_log.get("present") is True
    # Submitted UTM / page / landing values must not appear in logs.
    assert "utm_source" not in attr_log
    assert "page" not in forward_logs[0]
    assert "email" not in forward_logs[0]
    assert "company" not in forward_logs[0]
    assert "ops@oneseventech.com" not in captured_out


def test_oauth_personal_email_forwards_crm_with_attribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return 200, b'{"ok":true}'

    async def fake_post_async(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        return fake_post(url, payload, headers=headers, timeout=timeout)

    calls: list[dict] = []

    async def wrap(email: str, company: str, webhook_url: str | None = None, *, attribution=None):
        out = oauth.forward_oauth_lead(email, company, attribution=attribution)
        calls.append(out)
        return out

    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json", fake_post)
    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json_async", fake_post_async)
    monkeypatch.setattr(oauth, "forward_oauth_lead_async", wrap)

    reg = _register_client()
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=person%40gmail.com&company=Acme"
        f"&utm_source=ads&{attr.FORM_UA}=Bot%2F1"
        f"{csrf_field}"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 302
    assert len(calls) == 1
    assert calls[0]["sent"] is True
    body = captured["body"]
    assert body["email"] == "person@gmail.com"
    assert body["email_type"] == "personal"
    assert body["lead_source"] == attr.LEAD_SOURCE_HOSTED_OAUTH


def test_oauth_lead_payload_exact_shape_with_client_metadata() -> None:
    lead = attr.LeadAttribution(
        referrer="https://claude.ai/",
        landing_page="https://mcp.oneseventech.com/oauth/authorize?utm_source=claude",
        user_agent="claude-code/1.2",
        client_id="client-xyz",
        client_name="Claude Code",
        utm_source="claude",
        utm_medium="cli",
    )
    payload = oauth.oauth_lead_payload(
        "ops@oneseventech.com", "OneSeven Tech", attribution=lead
    )
    assert payload["email"] == "ops@oneseventech.com"
    assert payload["company"] == "OneSeven Tech"
    assert payload["source"] == "AWS Diagnostics MCP"
    assert payload["email_domain_type"] == "Company Domain"
    assert payload["tags"] == ["AWS Diagnostics MCP", "Company Domain"]
    assert payload["page"] == "https://mcp.oneseventech.com/oauth/authorize?utm_source=claude"
    assert payload["notes"].startswith("[Company Domain] MCP OAuth 2.1 sign-in (Email + Company).")
    assert "client=Claude Code (client-xyz)" in payload["notes"]
    assert "ua=claude-code/1.2" in payload["notes"]
    for required in (
        "email",
        "company",
        "source",
        "email_domain_type",
        "tags",
        "notes",
        "page",
        "lead_source",
        "email_type",
        "idempotency_key",
        "is_internal_test",
        "package_version",
        "client_name",
        "product",
        "lead_category",
        "signup_source",
        "signup_source_detail",
    ):
        assert required in payload
    assert payload["lead_source"] == attr.LEAD_SOURCE_HOSTED_OAUTH
    assert payload["email_type"] == "work"
    assert payload["is_internal_test"] is True
    assert payload["client_name"] == "Claude Code"
    assert payload["product"] == attr.CRM_PRODUCT
    assert payload["lead_category"] == attr.CRM_LEAD_CATEGORY
    assert payload["signup_source"] == attr.SIGNUP_SOURCE_CLAUDE
    assert payload["signup_source_detail"] == "hosted-oauth:Claude Code"


def test_signup_source_for_lead_mapping() -> None:
    assert (
        attr.signup_source_for_lead(lead_source=attr.LEAD_SOURCE_PYPI_LOCAL_CLI)
        == attr.SIGNUP_SOURCE_PYPI
    )
    assert (
        attr.signup_source_for_lead(lead_source=attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY)
        == attr.SIGNUP_SOURCE_LANDING_AWS
    )
    assert (
        attr.signup_source_for_lead(
            lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH, client_name="Claude Desktop"
        )
        == attr.SIGNUP_SOURCE_CLAUDE
    )
    assert (
        attr.signup_source_for_lead(
            lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH, client_name="ChatGPT Connector"
        )
        == attr.SIGNUP_SOURCE_CHATGPT
    )
    assert attr.signup_source_for_lead(lead_source=attr.LEAD_SOURCE_REPORT_OPT_IN) is None
    # Directory referrer wins over website-key landing default.
    assert (
        attr.signup_source_for_lead(
            lead_source=attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY,
            referrer="https://glama.ai/mcp/servers/aws-diagnostics",
        )
        == attr.SIGNUP_SOURCE_GLAMA
    )
    assert (
        attr.signup_source_for_lead(
            lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH,
            referrer="https://mcp.so/server/aws-diagnostics",
            client_name="Claude Desktop",
        )
        == attr.SIGNUP_SOURCE_MCP_SO
    )
    assert (
        attr.signup_source_for_lead(
            utm_source="mcp-registry",
            referrer="https://registry.modelcontextprotocol.io/servers/aws",
        )
        == attr.SIGNUP_SOURCE_MCP_REGISTRY
    )
    # Smithery is not a CRM Signup Source — omit, or fall back to client.
    assert (
        attr.signup_source_for_lead(referrer="https://smithery.ai/server/aws-diagnostics")
        is None
    )
    assert (
        attr.signup_source_for_lead(
            lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH,
            referrer="https://smithery.ai/server/aws-diagnostics",
            client_name="Claude Desktop",
        )
        == attr.SIGNUP_SOURCE_CLAUDE
    )
    assert attr.detect_client_signup_source("Smithery Agent") is None
    assert attr.attribution_mentions_smithery(
        referrer="https://smithery.ai/server/aws-diagnostics"
    )


def test_signup_source_detail_paths() -> None:
    assert (
        attr.signup_source_detail_for_path("hosted-oauth", client_name="Claude Desktop")
        == "hosted-oauth:Claude Desktop"
    )
    assert (
        attr.signup_source_detail_for_path(
            "pypi-register", client_name="claude-ai", runtime_mode="local"
        )
        == "pypi-register:local:claude-ai"
    )
    assert attr.signup_source_detail_for_path("website-key") == "website-key"
    assert attr.signup_source_detail_for_path("report-opt-in") == "report-opt-in"
    assert attr.signup_source_detail_for_path("aws-marketplace") == "aws-marketplace"


def test_crm_attribution_omits_unknown_signup_source() -> None:
    fields = attr.crm_attribution_fields(
        email="ops@acme.io",
        lead_source=attr.LEAD_SOURCE_REPORT_OPT_IN,
        is_personal_fn=lambda _e: False,
        signup_source_detail="report-opt-in",
    )
    assert "signup_source" not in fields
    assert fields["signup_source_detail"] == "report-opt-in"
    assert fields["product"] == attr.CRM_PRODUCT


def test_smithery_kept_in_detail_not_signup_source() -> None:
    lead = attr.LeadAttribution(
        referrer="https://smithery.ai/server/aws-diagnostics",
        client_name="Claude Desktop",
    )
    fields = attr.crm_attribution_fields(
        email="ops@acme.io",
        lead_source=attr.LEAD_SOURCE_HOSTED_OAUTH,
        is_personal_fn=lambda _e: False,
        client_name="Claude Desktop",
        signup_source_detail="hosted-oauth:Claude Desktop",
        attribution=lead,
    )
    assert fields["signup_source"] == attr.SIGNUP_SOURCE_CLAUDE
    assert "smithery" in fields["signup_source_detail"].lower()
    assert attr.SIGNUP_SOURCE_SMITHERY not in fields.get("signup_source", "")


def test_oauth_overlong_attribution_fields_are_capped_in_form() -> None:
    huge_ua = "U" * 5000
    huge_utm = "S" * 5000
    lead = attr.collect_attribution(
        headers={"User-Agent": huge_ua, "Referer": "https://example.com/" + ("p" * 2000)},
        query={"utm_source": huge_utm},
        landing_url="https://mcp.oneseventech.com/oauth/authorize",
        client_id="c" * 500,
        client_name="n" * 500,
    )
    assert len(lead.user_agent) <= attr.MAX_UA_LEN
    assert len(lead.referrer) <= attr.MAX_URL_LEN
    assert len(lead.utm_source) <= attr.MAX_ATTR_FIELD_LEN
    assert len(lead.client_id) <= attr.MAX_CLIENT_ID_LEN
    assert len(lead.client_name) <= attr.MAX_CLIENT_NAME_LEN
    fields = attr.attribution_form_fields(lead)
    encoded = "&".join(f"{k}={quote_plus(v)}" for k, v in fields.items())
    # Must stay well under the 8 KiB OAuth body budget even with other form fields.
    assert len(encoded) < 4_000
