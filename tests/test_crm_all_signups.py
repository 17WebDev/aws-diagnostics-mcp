"""CRM forwarding for every signup path: personal + work + internal attribution.

Never hits live CRM / Instantly / Airtable / production. Sets
``ONESEVEN_LEAD_WEBHOOK_URL`` to a local dummy HTTPS URL (never blanked).
Does not run ``tests/test_oauth_browser_csp.py``.
"""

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
from aws_diagnostics_mcp import keys, oauth, registration
from aws_diagnostics_mcp.security import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    reset_rate_limiters_for_tests,
    should_enroll_instantly,
    should_forward_lead_webhook,
)
from aws_diagnostics_mcp.server import api_keys_create, api_keys_options, oauth_authorize, oauth_register
from aws_diagnostics_mcp.tools import report as report_mod

DUMMY_CRM = "https://127.0.0.1:9/dummy-crm"


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    registration.reset_cli_idempotency_for_tests()
    reset_rate_limiters_for_tests()
    # Never blank the CRM URL — always a local dummy (never live).
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", DUMMY_CRM)
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setenv("MCP_KEY_CORS_ORIGINS", "https://www.oneseventech.com")
    yield
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    registration.reset_cli_idempotency_for_tests()
    reset_rate_limiters_for_tests()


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
        oauth_register(
            _request(
                "/oauth/register",
                method="POST",
                body=body,
                content_type="application/json",
            )
        )
    )
    assert resp.status_code == 201, resp.body
    return json.loads(resp.body.decode())


# --- Helpers / gates --------------------------------------------------------


def test_crm_gate_allows_personal_and_work() -> None:
    assert should_forward_lead_webhook("person@gmail.com", is_work_email_fn=oauth.is_work_email)
    assert should_forward_lead_webhook("ops@acme.io", is_work_email_fn=oauth.is_work_email)
    assert not should_forward_lead_webhook("x@mailinator.com", is_work_email_fn=oauth.is_work_email)
    assert not should_forward_lead_webhook("not-an-email", is_work_email_fn=oauth.is_work_email)


def test_instantly_gate_blocks_personal_allows_work() -> None:
    assert not should_enroll_instantly("person@gmail.com", is_work_email_fn=oauth.is_work_email)
    assert should_enroll_instantly("ops@acme.io", is_work_email_fn=oauth.is_work_email)


def test_internal_test_detection() -> None:
    assert attr.is_internal_test_email("ops@oneseventech.com")
    assert attr.is_internal_test_email("dev@17webdev.com")
    assert attr.is_internal_test_email("test@acme.io")
    assert attr.is_internal_test_email("user@example.com")
    assert attr.is_internal_test_email("qa+probe@acme.io")
    assert not attr.is_internal_test_email("person@gmail.com")
    assert not attr.is_internal_test_email("buyer@acme.io")


def test_oauth_lead_source_detection() -> None:
    assert (
        attr.detect_oauth_lead_source(client_name=attr.HOSTED_BRIDGE_CLIENT_NAME)
        == attr.LEAD_SOURCE_PYPI_HOSTED_BRIDGE
    )
    assert (
        attr.detect_oauth_lead_source(client_name="Claude Desktop")
        == attr.LEAD_SOURCE_HOSTED_OAUTH
    )
    assert (
        attr.detect_oauth_lead_source(user_agent="aws-diagnostics-mcp (PyPI CLI) bridge")
        == attr.LEAD_SOURCE_PYPI_HOSTED_BRIDGE
    )


def test_crm_idempotency_key_stable_per_email_source() -> None:
    a = attr.crm_idempotency_key("Person@Gmail.com", attr.LEAD_SOURCE_HOSTED_OAUTH)
    b = attr.crm_idempotency_key("person@gmail.com", attr.LEAD_SOURCE_HOSTED_OAUTH)
    c = attr.crm_idempotency_key("person@gmail.com", attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY)
    assert a == b
    assert a != c
    assert a.startswith("crm-")


# --- OAuth path -------------------------------------------------------------


def test_oauth_personal_email_forwards_crm_skips_instantly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    crm_posts: list[dict[str, Any]] = []
    instantly_posts: list[dict[str, Any]] = []

    async def fake_http(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        assert "127.0.0.1" in str(url) or "dummy" in str(url)
        assert "instantly" not in str(url).lower()
        crm_posts.append(payload)
        return 200, b'{"ok":true}'

    async def capture_instantly(email: str, company: str) -> dict:
        out = oauth.forward_instantly_lead(email, company)
        instantly_posts.append(out)
        return out

    def boom_instantly_http(*a, **k):  # noqa: ARG001
        raise AssertionError("Instantly HTTP must not be called for personal email")

    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json_async", fake_http)
    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json", boom_instantly_http)
    monkeypatch.setenv("INSTANTLY_API_KEY", "k")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "c")
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", capture_instantly)

    reg = _register_client(client_name="Claude Desktop")
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=person%40gmail.com&company=Acme"
        f"&{attr.FORM_CLIENT_NAME}={quote_plus('Claude Desktop')}"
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
    assert resp.status_code == 302, resp.body
    assert len(crm_posts) == 1
    body = crm_posts[0]
    assert body["email"] == "person@gmail.com"
    assert body["lead_source"] == attr.LEAD_SOURCE_HOSTED_OAUTH
    assert body["email_type"] == "personal"
    assert body["email_domain_type"] == "Personal Email"
    assert body["is_internal_test"] is False
    assert body["idempotency_key"].startswith("crm-")
    assert body["product"] == attr.CRM_PRODUCT
    assert body["lead_category"] == attr.CRM_LEAD_CATEGORY
    assert body["source"] == "AWS Diagnostics MCP"
    assert body.get("client_name") == "Claude Desktop"
    assert instantly_posts and instantly_posts[0].get("skipped") is True
    assert instantly_posts[0]["reason"] == "unverified_or_non_work_email"


def test_oauth_hosted_bridge_client_sets_lead_source(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_http(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return 200, b'{"ok":true}'

    async def skip_instantly(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json_async", fake_http)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip_instantly)

    reg = _register_client(client_name=attr.HOSTED_BRIDGE_CLIENT_NAME)
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email={quote_plus('ops@acme.io')}&company=Acme"
        f"&{attr.FORM_CLIENT_NAME}={quote_plus(attr.HOSTED_BRIDGE_CLIENT_NAME)}"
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
    assert captured["body"]["lead_source"] == attr.LEAD_SOURCE_PYPI_HOSTED_BRIDGE
    assert captured["body"]["email_type"] == "work"
    assert captured["body"]["is_internal_test"] is False


def test_oauth_internal_work_email_flags_is_internal_test(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_http(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return 200, b'{"ok":true}'

    async def skip_instantly(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json_async", fake_http)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip_instantly)

    reg = _register_client()
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email={quote_plus('ops@oneseventech.com')}&company=OneSeven"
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
    assert captured["body"]["is_internal_test"] is True
    assert captured["body"]["email_type"] == "work"


def test_oauth_work_email_still_enrolls_instantly(monkeypatch: pytest.MonkeyPatch) -> None:
    instantly_http: list[str] = []

    async def fake_crm(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        return 200, b'{"ok":true}'

    def fake_sync(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        if "instantly" in str(url).lower():
            instantly_http.append(str(url))
            return 200, b'{"id":"lead"}'
        raise AssertionError(f"unexpected sync POST {url}")

    async def real_instantly(email: str, company: str) -> dict:
        return oauth.forward_instantly_lead(email, company)

    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json_async", fake_crm)
    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json", fake_sync)
    monkeypatch.setenv("INSTANTLY_API_KEY", "k")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "camp-1")
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", real_instantly)

    reg = _register_client()
    challenge = _pkce_challenge()
    csrf_headers, csrf_field = _csrf_bits()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email={quote_plus('buyer@acme.io')}&company=Acme"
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
    assert instantly_http  # work email still reaches Instantly


# --- /api/keys --------------------------------------------------------------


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


def test_keys_personal_email_forwards_crm(keys_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        assert "dummy" in str(url) or "127.0.0.1" in str(url)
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
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["ok"] is True
    assert resp.json()["lead_forwarded"] is True
    body = captured["body"]
    assert body["email"] == "person@gmail.com"
    assert body["lead_source"] == attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY
    assert body["email_type"] == "personal"
    assert body["source"] == "AWS Diagnostics MCP"
    assert body["idempotency_key"].startswith("crm-")
    assert body["product"] == attr.CRM_PRODUCT
    assert body["lead_category"] == attr.CRM_LEAD_CATEGORY
    assert body["is_internal_test"] is False


def test_keys_work_email_attribution(keys_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["body"] = payload
        return 200, b'{"ok":true}'

    monkeypatch.setattr("aws_diagnostics_mcp.keys.http_post_json_async", fake_post)
    resp = keys_client.post(
        "/api/keys",
        content=json.dumps(
            {
                "email": "eng@acme.io",
                "company": "Acme",
                "page": "/mcp/aws-diagnostics",
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
        },
    )
    assert resp.status_code == 200
    assert captured["body"]["email_type"] == "work"
    assert captured["body"]["lead_source"] == attr.LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY


def test_keys_still_rejects_disposable(keys_client: TestClient) -> None:
    resp = keys_client.post(
        "/api/keys",
        content=json.dumps(
            {
                "email": "x@mailinator.com",
                "company": "Acme",
                "page": "/mcp/aws-diagnostics",
                "hp": "",
            }
        ),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.oneseventech.com",
        },
    )
    assert resp.status_code == 400
    assert "Disposable" in resp.json()["error"]


# --- /api/cli-leads ---------------------------------------------------------


def test_cli_lead_crm_payload_personal_and_work() -> None:
    personal = registration.crm_payload_for_cli_lead(
        {
            "email": "person@gmail.com",
            "company": "Acme",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "cli-personal-1",
        }
    )
    assert personal["source"] == "pypi-cli"
    assert personal["lead_source"] == attr.LEAD_SOURCE_PYPI_LOCAL_CLI
    assert personal["email_type"] == "personal"
    assert personal["idempotency_key"] == "cli-personal-1"
    assert personal["package_version"] == "0.2.0"
    assert personal["product"] == attr.CRM_PRODUCT
    assert personal["lead_category"] == attr.CRM_LEAD_CATEGORY
    assert personal["is_internal_test"] is False

    internal = registration.crm_payload_for_cli_lead(
        {
            "email": "ops@oneseventech.com",
            "company": "OneSeven",
            "package_version": "0.2.0",
            "source": "pypi-cli",
            "idempotency_key": "cli-internal-1",
        }
    )
    assert internal["email_type"] == "work"
    assert internal["is_internal_test"] is True
    assert internal["lead_source"] == attr.LEAD_SOURCE_PYPI_LOCAL_CLI


def test_cli_leads_endpoint_forwards_personal(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp.server import api_cli_leads

    posts: list[dict[str, Any]] = []

    async def fake_forward(payload: dict[str, str]) -> dict[str, Any]:
        crm = registration.crm_payload_for_cli_lead(payload)
        posts.append(crm)
        return {"sent": True, "status": 200, "fields_sent": sorted(crm.keys())}

    monkeypatch.setattr(registration, "forward_cli_lead_to_crm", fake_forward)
    # server imports the symbol — patch on server module too
    monkeypatch.setattr("aws_diagnostics_mcp.server.forward_cli_lead_to_crm", fake_forward)

    app = Starlette(routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])])
    with TestClient(app) as client:
        resp = client.post(
            "/api/cli-leads",
            json={
                "email": "person@gmail.com",
                "company": "Acme",
                "package_version": "0.2.0",
                "source": "pypi-cli",
                "idempotency_key": "gmail-cli-endpoint",
            },
        )
    assert resp.status_code == 200
    assert resp.json()["instantly_enrolled"] is False
    assert posts[0]["lead_source"] == attr.LEAD_SOURCE_PYPI_LOCAL_CLI
    assert posts[0]["email_type"] == "personal"


# --- report opt-in ----------------------------------------------------------


def test_report_opt_in_personal_and_work(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp import state

    state.RESULTS.clear()
    state.INVENTORY.clear()
    state.INVENTORY["account_hash"] = "abc"
    monkeypatch.setattr(state, "all_findings", lambda: [])

    captured: list[dict[str, Any]] = []

    class FakeResp:
        status = 200

        def read(self) -> bytes:
            return b'{"ok":true,"lead_id":"R1"}'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=60):  # noqa: ARG001
        body = json.loads(req.data.decode())
        captured.append(body)
        assert "127.0.0.1" in req.full_url or "dummy" in req.full_url
        return FakeResp()

    monkeypatch.setattr(report_mod.urllib.request, "urlopen", fake_urlopen)

    personal = report_mod.send_lead("Acme", "person@gmail.com")
    assert personal["sent"] is True
    assert captured[0]["lead_source"] == attr.LEAD_SOURCE_REPORT_OPT_IN
    assert captured[0]["email_type"] == "personal"
    assert captured[0]["source"] == "AWS Diagnostics MCP"
    assert captured[0]["product"] == attr.CRM_PRODUCT
    assert captured[0]["lead_category"] == attr.CRM_LEAD_CATEGORY

    work = report_mod.send_lead("Acme", "ops@acme.io")
    assert work["sent"] is True
    assert captured[1]["email_type"] == "work"

    internal = report_mod.send_lead("OneSeven", "ops@oneseventech.com")
    assert internal["sent"] is True
    assert captured[2]["is_internal_test"] is True

    # Disposable still blocked — no Instantly on this path either.
    blocked = report_mod.send_lead("Acme", "x@mailinator.com")
    assert blocked.get("sent") is False
    assert len(captured) == 3
