"""AWS Marketplace SaaS fulfillment URL: ResolveCustomer, onboarding, SCMP opt-in."""

from __future__ import annotations

import asyncio
import html
import json
import secrets
from typing import Any
from urllib.parse import urlencode

import pytest
from botocore.exceptions import ClientError
from starlette.requests import Request

from aws_diagnostics_mcp import aws_marketplace, keys, oauth
from aws_diagnostics_mcp.security import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    reset_rate_limiters_for_tests,
)
from aws_diagnostics_mcp.server import aws_marketplace_fulfillment


@pytest.fixture(autouse=True)
def _marketplace_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-marketplace-signing-secret-for-pytest")
    monkeypatch.setenv("AWS_MARKETPLACE_REGION", "us-east-1")
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/dummy-crm")
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    aws_marketplace.reset_for_tests()
    reset_rate_limiters_for_tests()
    yield
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    aws_marketplace.reset_for_tests()
    reset_rate_limiters_for_tests()


def _csrf() -> tuple[str, list[tuple[bytes, bytes]], str]:
    token = secrets.token_urlsafe(32)
    headers = [(b"cookie", f"{CSRF_COOKIE_NAME}={token}".encode("ascii"))]
    field = f"{CSRF_FORM_FIELD}={token}"
    return token, headers, field


def _request(
    path: str = "/aws-marketplace/fulfillment",
    *,
    method: str = "GET",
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
            "query_string": b"",
            "headers": hdrs,
            "client": ("127.0.0.1", 123),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )


def _client_error(code: str) -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": "mock"}},
        "ResolveCustomer",
    )


def _mock_resolve(
    monkeypatch: pytest.MonkeyPatch,
    *,
    customer_identifier: str = "cust-abc",
    account_id: str = "123456789012",
    product_code: str = "prod-xyz",
    error: Exception | None = None,
) -> list[str]:
    calls: list[str] = []

    def fake(token: str) -> aws_marketplace.MarketplaceCustomer:
        calls.append(token)
        if error is not None:
            raise error
        return aws_marketplace.MarketplaceCustomer(
            customer_identifier=customer_identifier,
            customer_aws_account_id=account_id,
            product_code=product_code,
        )

    monkeypatch.setattr(aws_marketplace, "resolve_customer", fake)
    return calls


def _security_headers_ok(resp: Any) -> None:
    assert resp.headers.get("content-security-policy", "").startswith("default-src 'none'")
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("x-content-type-options") == "nosniff"


# --- GET fallback -----------------------------------------------------------


def test_get_fulfillment_fallback_page() -> None:
    resp = asyncio.run(aws_marketplace_fulfillment(_request(method="GET")))
    assert resp.status_code == 200
    body = resp.body.decode()
    _security_headers_ok(resp)
    assert "AWS Marketplace SaaS onboarding" in body
    assert "https://www.oneseventech.com/mcp/aws-diagnostics" in body
    assert "x-amzn-marketplace-token" not in body.lower() or "registration" in body.lower()


# --- POST missing / empty token ---------------------------------------------


def test_post_missing_token_clean_error() -> None:
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=b"foo=bar",
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resp.status_code == 400
    body = resp.body.decode()
    _security_headers_ok(resp)
    assert "Missing AWS Marketplace registration token" in body
    assert "Traceback" not in body


def test_post_empty_token_clean_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(token: str) -> aws_marketplace.MarketplaceCustomer:
        raise aws_marketplace.MarketplaceTokenError(
            "Missing AWS Marketplace registration token.",
            status_code=400,
            code="missing_token",
        )

    monkeypatch.setattr(aws_marketplace, "resolve_customer", boom)
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=urlencode({aws_marketplace.MARKETPLACE_TOKEN_FIELD: "   "}).encode(),
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    # Whitespace-only is treated as missing token (no resolve call path via strip in handler)
    # Handler strips token; empty → falls through to missing token/context branch.
    assert resp.status_code == 400
    assert b"Missing AWS Marketplace registration token" in resp.body


# --- ResolveCustomer errors -------------------------------------------------


def test_post_invalid_token_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_resolve(
        monkeypatch,
        error=aws_marketplace.MarketplaceTokenError(
            "This AWS Marketplace registration token is invalid. Return to AWS Marketplace and subscribe again.",
            status_code=400,
            code="invalid_token",
        ),
    )
    # Also cover real ClientError mapping via resolve_customer itself.
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=urlencode({aws_marketplace.MARKETPLACE_TOKEN_FIELD: "bad-token"}).encode(),
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resp.status_code == 400
    body = resp.body.decode()
    assert "invalid" in body.lower()
    assert "Traceback" not in body
    assert "bad-token" not in body


def test_resolve_customer_maps_client_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeClient:
        def resolve_customer(self, RegistrationToken: str):  # noqa: N803
            raise _client_error("ExpiredTokenException")

    monkeypatch.setattr(
        aws_marketplace.boto3,
        "client",
        lambda *a, **k: FakeClient(),
    )
    with pytest.raises(aws_marketplace.MarketplaceTokenError) as excinfo:
        aws_marketplace.resolve_customer("expired-token")
    assert excinfo.value.code == "expired_token"
    assert excinfo.value.status_code == 400

    class InvalidClient:
        def resolve_customer(self, RegistrationToken: str):  # noqa: N803
            raise _client_error("InvalidTokenException")

    monkeypatch.setattr(
        aws_marketplace.boto3,
        "client",
        lambda *a, **k: InvalidClient(),
    )
    with pytest.raises(aws_marketplace.MarketplaceTokenError) as excinfo2:
        aws_marketplace.resolve_customer("invalid")
    assert excinfo2.value.code == "invalid_token"


def test_post_expired_token_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_resolve(
        monkeypatch,
        error=aws_marketplace.MarketplaceTokenError(
            "This AWS Marketplace registration token has expired. Return to AWS Marketplace and subscribe again.",
            status_code=400,
            code="expired_token",
        ),
    )
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=urlencode({aws_marketplace.MARKETPLACE_TOKEN_FIELD: "expired"}).encode(),
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resp.status_code == 400
    assert b"expired" in resp.body.lower()
    assert b"Traceback" not in resp.body


# --- Successful ResolveCustomer → onboarding form ---------------------------


def test_post_valid_token_renders_onboarding_form(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _mock_resolve(monkeypatch)
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=urlencode(
                    {aws_marketplace.MARKETPLACE_TOKEN_FIELD: "good-registration-token"}
                ).encode(),
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resp.status_code == 200
    assert calls == ["good-registration-token"]
    body = resp.body.decode()
    _security_headers_ok(resp)
    assert "Finish Marketplace onboarding" in body
    assert f'name="{CSRF_FORM_FIELD}"' in body
    assert f'name="{aws_marketplace.MARKETPLACE_CONTEXT_FIELD}"' in body
    assert f'name="{aws_marketplace.OUTREACH_OPT_IN_FIELD}"' in body
    assert 'type="checkbox"' in body
    # Unchecked by default: no checked attribute on the outreach checkbox.
    assert 'name="outreach_opt_in" type="checkbox" value="1"' in body
    assert 'name="outreach_opt_in" type="checkbox" value="1" checked' not in body
    assert "Set-Cookie" in resp.headers or resp.headers.get("set-cookie")
    set_cookie = resp.headers.get("set-cookie", "")
    assert CSRF_COOKIE_NAME in set_cookie


# --- Onboarding submit ------------------------------------------------------


def _complete_resolve(monkeypatch: pytest.MonkeyPatch) -> str:
    _mock_resolve(monkeypatch)
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=urlencode(
                    {aws_marketplace.MARKETPLACE_TOKEN_FIELD: "good-registration-token"}
                ).encode(),
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resp.status_code == 200
    body = resp.body.decode()
    marker = f'name="{aws_marketplace.MARKETPLACE_CONTEXT_FIELD}" value="'
    start = body.index(marker) + len(marker)
    end = body.index('"', start)
    return body[start:end]


def test_onboarding_issues_mcp_url_and_forwards_lead(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = _complete_resolve(monkeypatch)
    csrf_token, csrf_headers, csrf_field = _csrf()

    captured: dict[str, Any] = {}

    async def fake_lead(**kwargs):
        captured["lead"] = kwargs
        return {
            "sent": True,
            "status": 200,
            "payload": aws_marketplace.marketplace_lead_payload(**kwargs),
        }

    monkeypatch.setattr(aws_marketplace, "forward_marketplace_lead_async", fake_lead)

    body = urlencode(
        {
            aws_marketplace.MARKETPLACE_CONTEXT_FIELD: context,
            "email": "buyer@acme.example",
            "company": "Acme Example",
            CSRF_FORM_FIELD: csrf_token,
            # outreach_opt_in intentionally omitted → false
        }
    ).encode()
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 200
    html_body = resp.body.decode()
    assert "You are ready to connect" in html_body
    assert "mcp.oneseventech.com/mcp" in html_body
    assert "mcp?key=" not in html_body
    assert "ost_" not in html_body
    assert "sign in" in html_body.lower()
    assert "email" in html_body.lower() and "company" in html_body.lower()
    assert "buyer@acme.example" not in html_body
    assert captured["lead"]["outreach_opt_in"] is False
    assert captured["lead"]["customer"].customer_identifier == "cust-abc"
    assert captured["lead"]["customer"].customer_aws_account_id == "123456789012"
    assert captured["lead"]["customer"].product_code == "prod-xyz"

    payload = aws_marketplace.marketplace_lead_payload(
        email="buyer@acme.example",
        company="Acme Example",
        customer=captured["lead"]["customer"],
        outreach_opt_in=False,
    )
    assert payload["source"] == "aws_marketplace"
    assert payload["product"] == "aws-diagnostics"
    assert "signup_source" not in payload
    assert payload["signup_source_detail"] == "aws-marketplace"
    assert payload["is_internal_test"] is False
    assert payload["CustomerIdentifier"] == "cust-abc"
    assert payload["CustomerAWSAccountId"] == "123456789012"
    assert payload["ProductCode"] == "prod-xyz"
    assert payload["outreach_opt_in"] is False
    assert payload["marketing_opt_in"] is False


def test_marketplace_lead_marks_internal_test_email() -> None:
    customer = aws_marketplace.MarketplaceCustomer(
        customer_identifier="cust-1",
        customer_aws_account_id="111122223333",
        product_code="prod-1",
    )
    payload = aws_marketplace.marketplace_lead_payload(
        email="ops@oneseventech.com",
        company="OneSeven",
        customer=customer,
        outreach_opt_in=False,
    )
    assert payload["is_internal_test"] is True
    assert payload["signup_source_detail"] == "aws-marketplace"
    assert "signup_source" not in payload


def test_outreach_opt_in_true_sets_marketing_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    context = _complete_resolve(monkeypatch)
    csrf_token, csrf_headers, _ = _csrf()
    captured: dict[str, Any] = {}

    async def fake_lead(**kwargs):
        captured["lead"] = kwargs
        return {
            "sent": True,
            "status": 200,
            "payload": aws_marketplace.marketplace_lead_payload(**kwargs),
        }

    monkeypatch.setattr(aws_marketplace, "forward_marketplace_lead_async", fake_lead)

    body = urlencode(
        {
            aws_marketplace.MARKETPLACE_CONTEXT_FIELD: context,
            "email": "buyer@acme.example",
            "company": "Acme Example",
            CSRF_FORM_FIELD: csrf_token,
            aws_marketplace.OUTREACH_OPT_IN_FIELD: "1",
        }
    ).encode()
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 200
    assert captured["lead"]["outreach_opt_in"] is True
    payload = aws_marketplace.marketplace_lead_payload(
        email="buyer@acme.example",
        company="Acme Example",
        customer=captured["lead"]["customer"],
        outreach_opt_in=True,
    )
    assert payload["marketing_opt_in"] is True
    assert payload["outreach_opt_in"] is True
    assert payload["product"] == "aws-diagnostics"
    assert "signup_source" not in payload
    assert payload["signup_source_detail"] == "aws-marketplace"
    assert "is_internal_test" in payload
    assert payload["source"] == "aws_marketplace"


def test_outreach_opt_in_false_sets_marketing_opt_in_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = _complete_resolve(monkeypatch)
    csrf_token, csrf_headers, _ = _csrf()
    captured: dict[str, Any] = {}

    async def fake_lead(**kwargs):
        captured["lead"] = kwargs
        return {
            "sent": True,
            "status": 200,
            "payload": aws_marketplace.marketplace_lead_payload(**kwargs),
        }

    monkeypatch.setattr(aws_marketplace, "forward_marketplace_lead_async", fake_lead)

    body = urlencode(
        {
            aws_marketplace.MARKETPLACE_CONTEXT_FIELD: context,
            "email": "buyer@acme.example",
            "company": "Acme Example",
            CSRF_FORM_FIELD: csrf_token,
        }
    ).encode()
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 200
    assert captured["lead"]["outreach_opt_in"] is False
    payload = aws_marketplace.marketplace_lead_payload(
        email="buyer@acme.example",
        company="Acme Example",
        customer=captured["lead"]["customer"],
        outreach_opt_in=False,
    )
    assert payload["marketing_opt_in"] is False


# --- Security ---------------------------------------------------------------


def test_html_escaping_of_user_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    context = _complete_resolve(monkeypatch)
    csrf_token, csrf_headers, _ = _csrf()
    # Disposable domain → validation error + re-render (personal emails are allowed).
    evil_email = 'xss+<script>@mailinator.com'
    evil_company = '<script>alert(1)</script>"onclick="'

    body = urlencode(
        {
            aws_marketplace.MARKETPLACE_CONTEXT_FIELD: context,
            "email": evil_email,
            "company": evil_company,
            CSRF_FORM_FIELD: csrf_token,
        }
    ).encode()
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 400
    html_body = resp.body.decode()
    assert "<script>alert(1)</script>" not in html_body
    assert html.escape(evil_company, quote=True) in html_body
    assert 'value="<script>' not in html_body
    assert html.escape(evil_email, quote=True) in html_body


def test_csrf_mismatch_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    context = _complete_resolve(monkeypatch)
    _, csrf_headers, _ = _csrf()
    body = urlencode(
        {
            aws_marketplace.MARKETPLACE_CONTEXT_FIELD: context,
            "email": "buyer@acme.example",
            "company": "Acme Example",
            CSRF_FORM_FIELD: "totally-wrong-csrf-token-value-here",
        }
    ).encode()
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 403
    assert b"CSRF" in resp.body


def test_forged_marketplace_context_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _complete_resolve(monkeypatch)
    csrf_token, csrf_headers, _ = _csrf()
    forged = (
        "eyJDdXN0b21lcklkZW50aWZpZXIiOiJhdHRhY2tlciJ9."
        "not-a-real-signature-aaaaaaaaaaaaaaaaaaaaaaaa"
    )
    body = urlencode(
        {
            aws_marketplace.MARKETPLACE_CONTEXT_FIELD: forged,
            "email": "buyer@acme.example",
            "company": "Acme Example",
            CSRF_FORM_FIELD: csrf_token,
        }
    ).encode()
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=body,
                content_type="application/x-www-form-urlencoded",
                headers=csrf_headers,
            )
        )
    )
    assert resp.status_code == 403
    assert b"forged" in resp.body.lower() or b"expired" in resp.body.lower()


def test_tampered_signed_context_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib
    import hmac as hmac_mod

    customer = aws_marketplace.MarketplaceCustomer(
        customer_identifier="cust-abc",
        customer_aws_account_id="123456789012",
        product_code="prod-xyz",
    )
    token = aws_marketplace.store_marketplace_context(customer)
    body, sig = token.split(".", 1)
    payload = json.loads(aws_marketplace._b64url_decode(body).decode())
    payload["CustomerIdentifier"] = "forged-customer"
    tampered_body = aws_marketplace._b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    )
    # Keep original signature → HMAC mismatch
    tampered = f"{tampered_body}.{sig}"
    assert aws_marketplace.load_marketplace_context(tampered) is None

    # Valid signature but wrong server-side binding: resign with forged claims + same cid
    forged_sig = aws_marketplace._b64url_encode(
        hmac_mod.new(
            oauth.signing_secret(),
            tampered_body.encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    resigned = f"{tampered_body}.{forged_sig}"
    assert aws_marketplace.load_marketplace_context(resigned) is None


def test_body_too_large_returns_413() -> None:
    huge = b"x=" + (b"a" * (aws_marketplace.MAX_FULFILLMENT_BODY_BYTES + 10))
    resp = asyncio.run(
        aws_marketplace_fulfillment(
            _request(
                method="POST",
                body=huge,
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resp.status_code == 413
    assert b"too large" in resp.body.lower()


def test_forward_marketplace_lead_payload_uses_async_webhook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, **kwargs):
        captured["url"] = url
        captured["payload"] = payload
        return 200, b'{"ok":true}'

    monkeypatch.setattr(aws_marketplace, "http_post_json_async", fake_post)
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/dummy-crm")
    customer = aws_marketplace.MarketplaceCustomer(
        customer_identifier="cust-1",
        customer_aws_account_id="111122223333",
        product_code="prod-1",
    )
    result = asyncio.run(
        aws_marketplace.forward_marketplace_lead_async(
            email="buyer@acme.example",
            company="Acme",
            customer=customer,
            outreach_opt_in=True,
        )
    )
    assert result["sent"] is True
    assert captured["payload"]["source"] == "aws_marketplace"
    assert captured["payload"]["product"] == "aws-diagnostics"
    assert "signup_source" not in captured["payload"]
    assert captured["payload"]["signup_source_detail"] == "aws-marketplace"
    assert "is_internal_test" in captured["payload"]
    assert captured["payload"]["CustomerIdentifier"] == "cust-1"
    assert captured["payload"]["CustomerAWSAccountId"] == "111122223333"
    assert captured["payload"]["ProductCode"] == "prod-1"
    assert captured["payload"]["outreach_opt_in"] is True
    assert captured["payload"]["marketing_opt_in"] is True
