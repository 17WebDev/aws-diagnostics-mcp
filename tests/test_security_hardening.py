"""P0 security hardening: OAuth default, spam controls, async webhooks, store/body/pagination caps."""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlparse

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import aws_client, keys, oauth, state
from aws_diagnostics_mcp.security import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    HONEYPOT_FIELD,
    MAX_OAUTH_BODY_BYTES,
    BoundedLRU,
    SlidingWindowRateLimiter,
    http_post_json_async,
    reset_rate_limiters_for_tests,
)
from aws_diagnostics_mcp.server import (
    McpOAuthGate,
    api_keys_create,
    api_keys_options,
    oauth_authorize,
    oauth_register,
    oauth_token,
)


@pytest.fixture(autouse=True)
def _hardening_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "https://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    oauth.reset_oauth_state_for_tests()
    keys.reset_for_tests()
    state.reset_sessions_for_tests()
    reset_rate_limiters_for_tests()
    yield
    oauth.reset_oauth_state_for_tests()
    keys.reset_for_tests()
    state.reset_sessions_for_tests()
    reset_rate_limiters_for_tests()


def _request(
    path: str,
    *,
    method: str = "GET",
    query: str = "",
    body: bytes = b"",
    content_type: str | None = None,
    headers: list[tuple[bytes, bytes]] | None = None,
    client: str = "127.0.0.1",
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
            "client": (client, 123),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    return verifier, oauth.pkce_challenge_s256(verifier)


def _register_client(redirect_uri: str = "http://127.0.0.1:8765/callback") -> dict:
    body = json.dumps(
        {
            "client_name": "Pytest MCP Client",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
    ).encode()
    resp = asyncio.run(
        oauth_register(_request("/oauth/register", method="POST", body=body, content_type="application/json"))
    )
    assert resp.status_code == 201, resp.body
    return json.loads(resp.body.decode())


def _csrf() -> tuple[str, list[tuple[bytes, bytes]], str]:
    token = secrets.token_urlsafe(32)
    headers = [(b"cookie", f"{CSRF_COOKIE_NAME}={token}".encode("ascii"))]
    field = f"&{CSRF_FORM_FIELD}={token}"
    return token, headers, field


# --- Fix 1: MCP_REQUIRE_OAUTH default True in remote mode -------------------


def test_require_oauth_defaults_false_outside_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_REQUIRE_OAUTH", raising=False)
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    assert oauth.require_oauth() is False


def test_require_oauth_defaults_true_in_remote_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_REQUIRE_OAUTH", raising=False)
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    assert oauth.require_oauth() is True


def test_require_oauth_explicit_false_overrides_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    assert oauth.require_oauth() is False


def test_require_oauth_explicit_true_outside_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "true")
    assert oauth.require_oauth() is True


def test_mcp_gate_requires_auth_by_default_in_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_REQUIRE_OAUTH", raising=False)
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")

    async def ok(request: Request):  # noqa: ARG001
        from starlette.responses import PlainTextResponse

        return PlainTextResponse("ok")

    app = McpOAuthGate(Starlette(routes=[Route("/mcp", endpoint=ok, methods=["POST"])]))
    with TestClient(app) as client:
        resp = client.post("/mcp", content=b"{}")
        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate", "").startswith("Bearer ")


# --- Fix 2: rate limit / CSRF / honeypot / email gating ---------------------


def test_api_keys_rate_limit_returns_429(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_SIGNUP_IP_LIMIT", "2")
    monkeypatch.setenv("MCP_SIGNUP_IP_WINDOW_SECONDS", "600")
    reset_rate_limiters_for_tests()

    async def fake_fwd(**kwargs):  # noqa: ARG001
        return {"sent": True, "status": 200}

    monkeypatch.setattr(keys, "forward_lead_async", fake_fwd)
    app = Starlette(
        routes=[
            Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
            Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
        ]
    )
    with TestClient(app) as client:
        headers = {"Content-Type": "application/json", "Origin": "https://www.oneseventech.com"}
        for i in range(2):
            resp = client.post(
                "/api/keys",
                content=json.dumps({"email": f"u{i}@acme.io", "company": "Acme", "hp": ""}),
                headers=headers,
            )
            assert resp.status_code == 200, resp.text
        resp = client.post(
            "/api/keys",
            content=json.dumps({"email": "more@acme.io", "company": "Acme", "hp": ""}),
            headers=headers,
        )
        assert resp.status_code == 429
        assert "too many" in resp.json()["error"].lower()


def test_api_keys_honeypot_website_rejected() -> None:
    app = Starlette(routes=[Route("/api/keys", endpoint=api_keys_create, methods=["POST"])])
    with TestClient(app) as client:
        resp = client.post(
            "/api/keys",
            content=json.dumps(
                {
                    "email": "eng@acme.io",
                    "company": "Acme",
                    "hp": "",
                    HONEYPOT_FIELD: "http://spam.example",
                }
            ),
            headers={"Content-Type": "application/json", "Origin": "https://www.oneseventech.com"},
        )
    assert resp.status_code == 400
    assert resp.json()["ok"] is False


def test_api_keys_hp_non_qa_rejected() -> None:
    app = Starlette(routes=[Route("/api/keys", endpoint=api_keys_create, methods=["POST"])])
    with TestClient(app) as client:
        resp = client.post(
            "/api/keys",
            content=json.dumps({"email": "eng@acme.io", "company": "Acme", "hp": "bot-filled"}),
            headers={"Content-Type": "application/json", "Origin": "https://www.oneseventech.com"},
        )
    assert resp.status_code == 400


def test_api_keys_disposable_email_rejected() -> None:
    app = Starlette(routes=[Route("/api/keys", endpoint=api_keys_create, methods=["POST"])])
    with TestClient(app) as client:
        resp = client.post(
            "/api/keys",
            content=json.dumps({"email": "x@mailinator.com", "company": "Acme", "hp": ""}),
            headers={"Content-Type": "application/json", "Origin": "https://www.oneseventech.com"},
        )
    assert resp.status_code == 400
    assert "disposable" in resp.json()["error"].lower()


def test_api_keys_missing_origin_forbidden() -> None:
    app = Starlette(routes=[Route("/api/keys", endpoint=api_keys_create, methods=["POST"])])
    with TestClient(app) as client:
        resp = client.post(
            "/api/keys",
            content=json.dumps({"email": "eng@acme.io", "company": "Acme", "hp": ""}),
            headers={"Content-Type": "application/json"},
        )
    assert resp.status_code == 403


def test_authorize_csrf_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    async def skip(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "test"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", skip)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip)
    reg = _register_client()
    _, challenge = _pkce_pair()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=ops%40oneseventech.com&company=OneSeven"
        f"&{CSRF_FORM_FIELD}=wrong-token"
    ).encode()
    resp = asyncio.run(
        oauth_authorize(
            _request(
                "/oauth/authorize",
                method="POST",
                body=form,
                content_type="application/x-www-form-urlencoded",
                headers=[(b"cookie", f"{CSRF_COOKIE_NAME}=other-token".encode())],
            )
        )
    )
    assert resp.status_code == 403
    assert b"CSRF" in resp.body


def test_authorize_honeypot_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    async def skip(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "test"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", skip)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip)
    reg = _register_client()
    _, challenge = _pkce_pair()
    _, headers, csrf_field = _csrf()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=ops%40oneseventech.com&company=OneSeven"
        f"&{HONEYPOT_FIELD}=http://bot"
        f"{csrf_field}"
    ).encode()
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
    assert resp.status_code == 400
    assert b"Rejected" in resp.body


def test_authorize_disposable_email_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*a, **k):  # noqa: ARG001
        raise AssertionError("webhooks must not run for disposable email")

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", boom)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", boom)
    reg = _register_client()
    _, challenge = _pkce_pair()
    _, headers, csrf_field = _csrf()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=x%40mailinator.com&company=Acme"
        f"{csrf_field}"
    ).encode()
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
    assert resp.status_code == 400
    assert b"Disposable" in resp.body


def test_authorize_personal_email_forwards_crm_skips_instantly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    results: list[dict] = []

    def fake_crm_http(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        return 200, b'{"ok":true}'

    async def crm(
        email: str, company: str, webhook_url: str | None = None, *, attribution=None
    ):  # noqa: ARG001
        out = oauth.forward_oauth_lead(email, company, attribution=attribution)
        results.append(("crm", out))
        return out

    async def instantly(email: str, company: str):
        out = oauth.forward_instantly_lead(email, company)
        results.append(("instantly", out))
        return out

    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json", fake_crm_http)
    monkeypatch.setenv("INSTANTLY_API_KEY", "k")
    monkeypatch.setenv("INSTANTLY_CAMPAIGN_ID", "c")
    monkeypatch.setattr(oauth, "forward_oauth_lead_async", crm)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", instantly)

    reg = _register_client()
    _, challenge = _pkce_pair()
    _, headers, csrf_field = _csrf()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=person%40gmail.com&company=Acme"
        f"{csrf_field}"
    ).encode()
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
    assert len(results) == 2
    crm_result = next(r for kind, r in results if kind == "crm")
    instantly_result = next(r for kind, r in results if kind == "instantly")
    assert crm_result.get("sent") is True
    assert instantly_result.get("skipped") is True
    assert instantly_result.get("reason") == "unverified_or_non_work_email"


def test_authorize_rate_limit_429(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_SIGNUP_IP_LIMIT", "1")
    monkeypatch.setenv("MCP_SIGNUP_IP_WINDOW_SECONDS", "600")
    reset_rate_limiters_for_tests()

    async def skip(*a, **k):  # noqa: ARG001
        return {"sent": False, "skipped": True, "reason": "test"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", skip)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", skip)

    reg = _register_client()
    _, challenge = _pkce_pair()

    def post_once(email: str, client_ip: str = "203.0.113.10") -> Any:
        _, headers, csrf_field = _csrf()
        form = (
            f"client_id={reg['client_id']}"
            f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
            f"&response_type=code&code_challenge={challenge}"
            f"&code_challenge_method=S256"
            f"&email={quote_plus(email)}&company=Acme"
            f"{csrf_field}"
        ).encode()
        return asyncio.run(
            oauth_authorize(
                _request(
                    "/oauth/authorize",
                    method="POST",
                    body=form,
                    content_type="application/x-www-form-urlencoded",
                    headers=headers,
                    client=client_ip,
                )
            )
        )

    first = post_once("a@acme.io")
    assert first.status_code == 302, first.body
    second = post_once("b@acme.io")
    assert second.status_code == 429


def test_authorize_get_includes_csrf_and_honeypot() -> None:
    reg = _register_client()
    _, challenge = _pkce_pair()
    query = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
    )
    resp = asyncio.run(oauth_authorize(_request("/oauth/authorize", query=query)))
    assert resp.status_code == 200
    html = resp.body.decode()
    assert CSRF_FORM_FIELD in html
    assert HONEYPOT_FIELD in html
    assert any(k.decode().lower() == "set-cookie" and CSRF_COOKIE_NAME in v.decode() for k, v in resp.raw_headers)


# --- Fix 3: non-blocking webhooks / short timeout ---------------------------


def test_http_post_json_async_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    class SlowClient:
        def __init__(self, *a, **k):  # noqa: ARG002
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, *a, **k):  # noqa: ARG002
            raise httpx.TimeoutException("timed out")

    monkeypatch.setattr("aws_diagnostics_mcp.security.httpx.AsyncClient", SlowClient)
    with pytest.raises(httpx.TimeoutException):
        asyncio.run(http_post_json_async("https://example.com/hook", {"a": 1}, timeout=0.01))


def test_forward_oauth_lead_uses_short_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    def fake_post(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        captured["timeout"] = timeout
        captured["url"] = url
        return 200, b'{"ok":true,"lead_id":"L1"}'

    monkeypatch.setattr(oauth, "http_post_json", fake_post)
    # Patch where it's used — oauth imports the function by name.
    monkeypatch.setattr("aws_diagnostics_mcp.oauth.http_post_json", fake_post)
    result = oauth.forward_oauth_lead("ops@oneseventech.com", "OneSeven")
    assert result["sent"] is True
    assert captured["timeout"] == oauth.INSTANTLY_REQUEST_TIMEOUT_SECONDS
    assert captured["timeout"] <= 5.0


def test_authorize_uses_async_forwards_not_threadpool(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    async def crm(
        email: str, company: str, webhook_url: str | None = None, *, attribution=None
    ):  # noqa: ARG001
        seen.append("crm-async")
        return {"sent": True, "status": 200}

    async def instantly(email: str, company: str):  # noqa: ARG001
        seen.append("instantly-async")
        return {"sent": False, "skipped": True, "reason": "credentials_unset"}

    monkeypatch.setattr(oauth, "forward_oauth_lead_async", crm)
    monkeypatch.setattr(oauth, "forward_instantly_lead_async", instantly)
    reg = _register_client()
    _, challenge = _pkce_pair()
    _, headers, csrf_field = _csrf()
    form = (
        f"client_id={reg['client_id']}"
        f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
        f"&response_type=code&code_challenge={challenge}"
        f"&code_challenge_method=S256"
        f"&email=ops%40oneseventech.com&company=OneSeven"
        f"{csrf_field}"
    ).encode()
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
    assert resp.status_code == 302
    assert seen == ["crm-async", "instantly-async"]


# --- Fix 4: body limits, LRU stores, pagination cap -------------------------


def test_oauth_register_body_over_8kb_returns_413() -> None:
    huge = json.dumps(
        {
            "client_name": "x" * (MAX_OAUTH_BODY_BYTES + 100),
            "redirect_uris": ["http://127.0.0.1:8765/callback"],
        }
    ).encode()
    assert len(huge) > MAX_OAUTH_BODY_BYTES
    resp = asyncio.run(
        oauth_register(
            _request(
                "/oauth/register",
                method="POST",
                body=huge,
                content_type="application/json",
            )
        )
    )
    assert resp.status_code == 413


def test_oauth_token_body_over_8kb_returns_413() -> None:
    huge = ("grant_type=authorization_code&code=" + ("x" * (MAX_OAUTH_BODY_BYTES + 50))).encode()
    resp = asyncio.run(
        oauth_token(
            _request(
                "/oauth/token",
                method="POST",
                body=huge,
                content_type="application/x-www-form-urlencoded",
            )
        )
    )
    assert resp.status_code == 413


def test_bounded_lru_evicts_oldest() -> None:
    store: BoundedLRU[str, int] = BoundedLRU(3)
    store["a"] = 1
    store["b"] = 2
    store["c"] = 3
    store["d"] = 4
    assert list(store.keys()) == ["b", "c", "d"]
    assert "a" not in store


def test_clients_store_evicts_when_full(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_MAX_OAUTH_CLIENTS", "2")
    oauth.reset_oauth_state_for_tests()
    store = oauth.clients_store_for_tests()
    assert store.maxsize == 2
    c1 = oauth.register_client(redirect_uris=["http://127.0.0.1:1/cb"])
    c2 = oauth.register_client(redirect_uris=["http://127.0.0.1:2/cb"])
    c3 = oauth.register_client(redirect_uris=["http://127.0.0.1:3/cb"])
    # Oldest entry leaves the in-memory LRU…
    assert c1["client_id"] not in store
    assert len(store) == 2
    # …but signed client_ids still resolve after eviction.
    assert oauth.get_client(c1["client_id"]) is not None
    assert oauth.get_client(c2["client_id"]) is not None
    assert oauth.get_client(c3["client_id"]) is not None


def test_auth_codes_store_evicts_when_full(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_MAX_OAUTH_AUTH_CODES", "2")
    oauth.reset_oauth_state_for_tests()
    store = oauth.auth_codes_store_for_tests()
    assert store.maxsize == 2
    a1 = oauth.create_authorization_code(
        client_id="c",
        redirect_uri="http://127.0.0.1/cb",
        code_challenge="x" * 43,
        email="a@acme.io",
        company="A",
    )
    a2 = oauth.create_authorization_code(
        client_id="c",
        redirect_uri="http://127.0.0.1/cb",
        code_challenge="y" * 43,
        email="b@acme.io",
        company="B",
    )
    a3 = oauth.create_authorization_code(
        client_id="c",
        redirect_uri="http://127.0.0.1/cb",
        code_challenge="z" * 43,
        email="c@acme.io",
        company="C",
    )
    assert oauth.consume_authorization_code(a1.code) is None
    assert oauth.consume_authorization_code(a2.code) is not None
    assert oauth.consume_authorization_code(a3.code) is not None
    assert len(store) == 0


def test_issued_and_session_key_stores_evict(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_MAX_ISSUED_KEYS", "2")
    monkeypatch.setenv("MCP_MAX_SESSION_TO_KEY", "2")
    keys.reset_for_tests()
    issued = keys.issued_store_for_tests()
    sess = keys.session_to_key_store_for_tests()
    assert issued.maxsize == 2
    assert sess.maxsize == 2
    k1 = keys.issue_key(email="a@acme.io", company="A", forward=False)["key"]
    k2 = keys.issue_key(email="b@acme.io", company="B", forward=False)["key"]
    k3 = keys.issue_key(email="c@acme.io", company="C", forward=False)["key"]
    assert keys.get_key(k1) is None
    assert keys.get_key(k2) is not None
    assert keys.get_key(k3) is not None
    keys.remember_session_key("s1", k2)
    keys.remember_session_key("s2", k3)
    keys.remember_session_key("s3", k3)
    assert keys.key_for_session("s1") is None
    assert keys.key_for_session("s2") == k3 or keys.key_for_session("s3") == k3


def test_sessions_and_downloads_stores_evict(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_MAX_SESSIONS", "2")
    monkeypatch.setenv("MCP_MAX_DOWNLOADS", "2")
    state.reset_sessions_for_tests()
    sessions = state.sessions_store_for_tests()
    downloads = state.downloads_store_for_tests()
    assert sessions.maxsize == 2
    assert downloads.maxsize == 2
    state.get_session("s1")
    state.get_session("s2")
    state.get_session("s3")
    assert state.peek_session("s1") is None
    assert state.peek_session("s2") is not None
    assert state.peek_session("s3") is not None
    t1, _ = state.store_download(b"a", "a.pdf")
    t2, _ = state.store_download(b"b", "b.pdf")
    t3, _ = state.store_download(b"c", "c.pdf")
    assert state.get_download(t1) is None
    assert state.get_download(t2) is not None
    assert state.get_download(t3) is not None


def test_aws_paginate_caps_pages_and_items(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_AWS_MAX_PAGINATION_PAGES", "2")
    monkeypatch.setenv("MCP_AWS_MAX_PAGINATION_ITEMS", "5")

    class FakePaginator:
        def paginate(self, **kwargs):
            # Emit more pages/items than the cap allows.
            assert kwargs.get("PaginationConfig", {}).get("MaxItems") == 5
            yield {"Items": [1, 2, 3]}
            yield {"Items": [4, 5, 6]}
            yield {"Items": [7, 8, 9]}
            raise AssertionError("paginate must stop before third page under page cap")

    class FakeClient:
        def get_paginator(self, operation: str):  # noqa: ARG002
            return FakePaginator()

    out = aws_client.paginate(FakeClient(), "list_things", "Items")
    assert out == [1, 2, 3, 4, 5]


def test_sliding_window_rate_limiter_blocks() -> None:
    lim = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert lim.allow("k") is True
    assert lim.allow("k") is True
    assert lim.allow("k") is False
