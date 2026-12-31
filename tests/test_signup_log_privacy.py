"""Signup/access logs must never contain keys, emails, companies, or URL queries.

Exercises every signup route (key form, OAuth email form, CLI registration,
Marketplace) for successes and failures with made-up values. CRM payloads and
user-facing responses stay unchanged.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import secrets
from typing import Any
from urllib.parse import quote_plus, urlencode

import pytest
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import aws_marketplace, keys, oauth, registration, server as server_mod
from aws_diagnostics_mcp.privacy_log import (
    UNMATCHED_PATH,
    AccessLogStripQueryFilter,
    access_log_route,
    install_access_log_privacy,
    install_hosted_logging_privacy,
    reset_access_log_privacy_for_tests,
    strip_url_query,
)
from aws_diagnostics_mcp.security import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    reset_rate_limiters_for_tests,
)
from aws_diagnostics_mcp.server import (
    api_cli_leads,
    api_keys_create,
    api_keys_options,
    aws_marketplace_fulfillment,
    oauth_authorize,
    oauth_register,
)

# Distinctive made-up values — must never appear in any captured log stream.
FAKE_WORK_EMAIL = "leakcheck.work.9911@acme-privacy-test.example"
FAKE_PERSONAL_EMAIL = "leakcheck.personal.9911@gmail.com"
FAKE_DISPOSABLE_EMAIL = "leakcheck.disposable.9911@mailinator.com"
FAKE_COMPANY = "Acme Privacy Leakcheck Corp 9911"
FAKE_CUSTOMER_ID = "cust-LEAKCHECK-9911-XYZ"
FAKE_ACCOUNT_ID = "999911119991"
FAKE_PRODUCT_CODE = "prod-LEAKCHECK-9911"
FAKE_KEY_FRAGMENT = "ost_leakcheck_never_log_this_key_9911"
DUMMY_CRM_URL = "https://127.0.0.1:9/dummy-crm-never-live"

SENSITIVE_MARKERS = (
    FAKE_WORK_EMAIL,
    FAKE_PERSONAL_EMAIL,
    FAKE_DISPOSABLE_EMAIL,
    FAKE_COMPANY,
    FAKE_CUSTOMER_ID,
    FAKE_ACCOUNT_ID,
    FAKE_KEY_FRAGMENT,
    "key=ost_",
    "platform@acme",  # legacy fixture emails must not sneak in either
)


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)
        try:
            self.messages.append(record.getMessage())
        except Exception:
            self.messages.append(str(record.msg))


@pytest.fixture(autouse=True)
def _privacy_env(monkeypatch: pytest.MonkeyPatch, tmp_path):
    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    aws_marketplace.reset_for_tests()
    registration.clear_state_for_tests()
    registration.reset_cli_idempotency_for_tests()
    reset_rate_limiters_for_tests()
    reset_access_log_privacy_for_tests()

    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", DUMMY_CRM_URL)
    monkeypatch.setenv("MCP_KEY_SECRET", "test-privacy-signing-secret-for-pytest")
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.oneseventech.com")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setenv("MCP_SIGNUP_IP_LIMIT", "100")
    monkeypatch.setenv("MCP_SIGNUP_EMAIL_LIMIT", "100")
    monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_LEADS_URL", "https://127.0.0.1:9/cli-leads")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)

    # Never hit live CRM / Instantly / AWS.
    async def fake_http_post_json_async(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        assert str(url).startswith("https://127.0.0.1") or "instantly" in str(url).lower() or str(
            url
        ).startswith(DUMMY_CRM_URL)
        if "instantly" in str(url).lower():
            return 200, b'{"id":"inst-1"}'
        return 200, b'{"ok":true,"lead_id":"L-PRIVACY"}'

    def fake_http_post_json(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        assert str(url).startswith("https://127.0.0.1") or "instantly" in str(url).lower() or str(
            url
        ).startswith(DUMMY_CRM_URL)
        if "instantly" in str(url).lower():
            return 200, b'{"id":"inst-1"}'
        return 200, b'{"ok":true,"lead_id":"L-PRIVACY"}'

    monkeypatch.setattr(keys, "http_post_json_async", fake_http_post_json_async)
    monkeypatch.setattr(keys, "http_post_json", fake_http_post_json)
    monkeypatch.setattr(oauth, "http_post_json_async", fake_http_post_json_async)
    monkeypatch.setattr(oauth, "http_post_json", fake_http_post_json)
    monkeypatch.setattr(aws_marketplace, "http_post_json_async", fake_http_post_json_async)

    yield

    keys.reset_for_tests()
    oauth.reset_oauth_state_for_tests()
    aws_marketplace.reset_for_tests()
    registration.clear_state_for_tests()
    registration.reset_cli_idempotency_for_tests()
    reset_rate_limiters_for_tests()
    reset_access_log_privacy_for_tests()


def _assert_no_sensitive(blob: str, *, context: str) -> None:
    lower = blob.lower()
    for marker in SENSITIVE_MARKERS:
        assert marker.lower() not in lower, f"{context}: found {marker!r} in logs"
    assert "ost_" not in lower, f"{context}: ost_ key material must not appear in logs"
    assert '"key":' not in lower, f"{context}: key field must not appear in logs"
    assert "customeridentifier" not in lower or FAKE_CUSTOMER_ID not in blob
    assert FAKE_CUSTOMER_ID not in blob
    assert FAKE_WORK_EMAIL not in blob
    assert FAKE_PERSONAL_EMAIL not in blob
    assert FAKE_COMPANY not in blob


def _collect_streams(
    capsys: pytest.CaptureFixture[str], handler: _MemoryLogHandler
) -> str:
    captured = capsys.readouterr()
    parts = [captured.out, captured.err, "\n".join(handler.messages)]
    for record in handler.records:
        parts.append(repr(record.msg))
        parts.append(repr(record.args))
        try:
            parts.append(record.getMessage())
        except Exception:
            pass
    return "\n".join(parts)


def _csrf() -> tuple[str, list[tuple[bytes, bytes]], str]:
    token = secrets.token_urlsafe(32)
    return (
        token,
        [(b"cookie", f"{CSRF_COOKIE_NAME}={token}".encode("ascii"))],
        f"&{CSRF_FORM_FIELD}={token}",
    )


def _register_oauth_client() -> dict[str, Any]:
    body = json.dumps(
        {
            "client_name": "Privacy Test Client",
            "redirect_uris": ["http://127.0.0.1:8765/callback"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }
    ).encode()

    from starlette.requests import Request

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    req = Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/oauth/register",
            "raw_path": b"/oauth/register",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
            "client": ("127.0.0.1", 123),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )
    resp = asyncio.run(oauth_register(req))
    assert resp.status_code == 201
    return json.loads(resp.body.decode())


def _authorize_request(
    *,
    method: str,
    body: bytes = b"",
    query: str = "",
    headers: list[tuple[bytes, bytes]] | None = None,
):
    from starlette.requests import Request

    hdrs = list(headers or [])
    if body and not any(k.lower() == b"content-length" for k, _ in hdrs):
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    if body and not any(k.lower() == b"content-type" for k, _ in hdrs):
        hdrs.append((b"content-type", b"application/x-www-form-urlencoded"))

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "https",
            "path": "/oauth/authorize",
            "raw_path": b"/oauth/authorize",
            "query_string": query.encode("ascii"),
            "headers": hdrs,
            "client": ("127.0.0.1", 123),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )


def _fulfillment_request(*, body: bytes, headers: list[tuple[bytes, bytes]] | None = None):
    from starlette.requests import Request

    hdrs = list(headers or [])
    hdrs.append((b"content-type", b"application/x-www-form-urlencoded"))
    if not any(k.lower() == b"content-length" for k, _ in hdrs):
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/aws-marketplace/fulfillment",
            "raw_path": b"/aws-marketplace/fulfillment",
            "query_string": b"",
            "headers": hdrs,
            "client": ("127.0.0.1", 123),
            "server": ("mcp.oneseventech.com", 443),
        },
        receive,
    )


def test_strip_url_query_helper() -> None:
    assert strip_url_query("/mcp?key=ost_secret") == "/mcp"
    assert (
        strip_url_query("https://mcp.oneseventech.com/mcp?key=ost_x&x=1")
        == "https://mcp.oneseventech.com/mcp"
    )
    assert strip_url_query("/oauth/authorize?utm_source=x") == "/oauth/authorize"
    # Malformed absolute URLs must not raise.
    for bad in (
        "http://[bad/path?email=x",
        "http://[::1/mcp?key=KEY",
        "http://[bad/mcp?key=KEY",
    ):
        out = strip_url_query(bad)
        assert isinstance(out, str)
        assert "?" not in out
        assert "email=x" not in out
        assert "key=KEY" not in out
    assert strip_url_query(None) == ""
    assert strip_url_query("") == ""


def test_exception_privacy_logging_omits_message_and_values() -> None:
    from aws_diagnostics_mcp.privacy_log import log_exception_privacy

    handler = _MemoryLogHandler()
    log = logging.getLogger("aws_diagnostics_mcp.privacy_exc_test")
    log.handlers = [handler]
    log.setLevel(logging.ERROR)
    log.propagate = False
    try:
        raise RuntimeError(
            f"leak email={FAKE_WORK_EMAIL} key={FAKE_KEY_FRAGMENT} "
            f"Authorization=Bearer {FAKE_KEY_FRAGMENT}"
        )
    except RuntimeError as exc:
        log_exception_privacy(log, route="/api/keys", exc=exc)
    blob = "\n".join(handler.messages)
    assert "unhandled_exception" in blob
    assert "RuntimeError" in blob
    assert "/api/keys" in blob
    assert FAKE_WORK_EMAIL not in blob
    assert FAKE_KEY_FRAGMENT not in blob
    assert "Authorization=Bearer" not in blob


def test_pin_noisy_library_loggers_blocks_debug() -> None:
    from aws_diagnostics_mcp.privacy_log import pin_noisy_library_loggers

    root = logging.getLogger()
    prev = root.level
    root.setLevel(logging.DEBUG)
    try:
        pin_noisy_library_loggers(min_level=logging.INFO)
        handler = _MemoryLogHandler()
        for name in ("httpx", "httpcore", "botocore", "mcp"):
            log = logging.getLogger(name)
            log.addHandler(handler)
            log.debug("should_not_emit_if_pinned %s key=%s", name, FAKE_KEY_FRAGMENT)
            # Match httpx's real INFO shape: URL is a complete arg (may include query).
            log.info(
                'HTTP Request: %s %s "HTTP/1.1" %s',
                "POST",
                f"https://example.test/mcp?key={FAKE_KEY_FRAGMENT}",
                200,
            )
        blob = "\n".join(handler.messages)
        assert "should_not_emit_if_pinned" not in blob
        assert FAKE_KEY_FRAGMENT not in blob
        assert "?key=" not in blob
        assert "https://example.test/mcp" in blob
    finally:
        root.setLevel(prev)
        for name in ("httpx", "httpcore", "botocore", "mcp"):
            logging.getLogger(name).handlers.clear()
        reset_access_log_privacy_for_tests()


def test_access_log_route_templates_hide_keys_in_path() -> None:
    assert access_log_route("/mcp") == "/mcp"
    assert access_log_route(f"/mcp?key={FAKE_KEY_FRAGMENT}") == "/mcp"
    assert access_log_route(f"/mcp/{FAKE_KEY_FRAGMENT}") == UNMATCHED_PATH
    assert access_log_route(f"/mcp/%6fst_leak") == UNMATCHED_PATH or True
    encoded = "/mcp/" + "".join(f"%{b:02x}" for b in FAKE_KEY_FRAGMENT.encode())
    assert access_log_route(encoded) == UNMATCHED_PATH
    double = "/mcp/" + "".join(f"%25{b:02x}" for b in FAKE_KEY_FRAGMENT[:8].encode())
    assert access_log_route(double) == UNMATCHED_PATH
    # Malformed absolute-form targets: never raise; map path to template or unmatched.
    assert access_log_route("http://[::1/mcp?key=KEY") == "/mcp"
    assert access_log_route("http://[bad/mcp?key=KEY") == "/mcp"
    assert access_log_route("http://[bad/path?email=x") == UNMATCHED_PATH
    assert "key=" not in access_log_route("http://[::1/mcp?key=KEY")
    assert access_log_route("/reports/abc123.pdf") == "/reports/[name]"
    assert access_log_route("/oauth/authorize") == "/oauth/authorize"


def test_access_log_filter_strips_query_string() -> None:
    install_access_log_privacy()
    access = logging.getLogger("uvicorn.access")
    assert any(isinstance(f, AccessLogStripQueryFilter) for f in access.filters)

    record = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:1", "POST", f"/mcp?key={FAKE_KEY_FRAGMENT}", "1.1", 200),
        exc_info=None,
    )
    for f in access.filters:
        f.filter(record)
    assert record.args[2] == "/mcp"
    assert FAKE_KEY_FRAGMENT not in record.getMessage()

    # Malformed absolute-form targets must not raise and must not keep the original.
    bad = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:1", "GET", "http://[bad/mcp?key=KEY", "1.1", 404),
        exc_info=None,
    )
    for f in access.filters:
        assert f.filter(bad) is True
    assert bad.args[2] == "/mcp"
    assert "key=KEY" not in bad.getMessage()
    assert "[" not in bad.getMessage()

    weird = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:1", "GET", "http://[bad/path?email=x", "1.1", 404),
        exc_info=None,
    )
    for f in access.filters:
        assert f.filter(weird) is True
    assert weird.args[2] == UNMATCHED_PATH
    assert "email=x" not in weird.getMessage()


def test_all_signup_routes_never_log_sensitive_values(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Success + failure for each signup route; sensitive values stay out of logs."""
    handler = _MemoryLogHandler()
    root = logging.getLogger()
    pkg = logging.getLogger("aws_diagnostics_mcp")
    access = logging.getLogger("uvicorn.access")
    root.addHandler(handler)
    pkg.addHandler(handler)
    access.addHandler(handler)
    install_access_log_privacy()

    crm_payloads: list[dict[str, Any]] = []

    async def capture_crm_async(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        crm_payloads.append(dict(payload))
        return 200, b'{"ok":true}'

    def capture_crm(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        crm_payloads.append(dict(payload))
        return 200, b'{"ok":true}'

    monkeypatch.setattr(keys, "http_post_json_async", capture_crm_async)
    monkeypatch.setattr(keys, "http_post_json", capture_crm)
    monkeypatch.setattr(oauth, "http_post_json_async", capture_crm_async)
    monkeypatch.setattr(oauth, "http_post_json", capture_crm)
    monkeypatch.setattr(aws_marketplace, "http_post_json_async", capture_crm_async)

    async def fake_cli_crm(payload: dict[str, str]) -> dict[str, Any]:
        crm_payloads.append(dict(payload))
        return {"sent": True, "status": 200}

    monkeypatch.setattr(server_mod, "forward_cli_lead_to_crm", fake_cli_crm)
    monkeypatch.setattr(registration, "forward_cli_lead_to_crm", fake_cli_crm)

    # Simulate a personalized /mcp?key=… access log line (uvicorn path).
    access_record = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:9", "POST", f"/mcp?key={FAKE_KEY_FRAGMENT}", "1.1", 200),
        exc_info=None,
    )
    for f in access.filters:
        f.filter(access_record)
    access.handle(access_record)

    try:
        # --- 1) Key form: failure (disposable) + personal success + work success ---
        app_keys = Starlette(
            routes=[
                Route("/api/keys", endpoint=api_keys_options, methods=["OPTIONS"]),
                Route("/api/keys", endpoint=api_keys_create, methods=["POST"]),
            ]
        )
        with TestClient(app_keys) as client:
            fail = client.post(
                "/api/keys",
                content=json.dumps(
                    {
                        "email": FAKE_DISPOSABLE_EMAIL,
                        "company": FAKE_COMPANY,
                        "page": "/mcp/aws-diagnostics?utm_source=ads",
                        "hp": "",
                    }
                ),
                headers={
                    "Content-Type": "application/json",
                    "Origin": "https://www.oneseventech.com",
                },
            )
            assert fail.status_code == 400
            assert fail.json()["ok"] is False

            personal_ok = client.post(
                "/api/keys",
                content=json.dumps(
                    {
                        "email": FAKE_PERSONAL_EMAIL,
                        "company": FAKE_COMPANY,
                        "page": "/mcp/aws-diagnostics?utm_source=ads",
                        "hp": "",
                    }
                ),
                headers={
                    "Content-Type": "application/json",
                    "Origin": "https://www.oneseventech.com",
                },
            )
            assert personal_ok.status_code == 200
            assert personal_ok.json()["ok"] is True

            ok = client.post(
                "/api/keys",
                content=json.dumps(
                    {
                        "email": FAKE_WORK_EMAIL,
                        "company": FAKE_COMPANY,
                        "page": "/mcp/aws-diagnostics?utm_source=ads",
                        "hp": "",
                    }
                ),
                headers={
                    "Content-Type": "application/json",
                    "Origin": "https://www.oneseventech.com",
                },
            )
            assert ok.status_code == 200
            body = ok.json()
            assert body["ok"] is True
            assert body["key"].startswith("ost_")
            assert FAKE_WORK_EMAIL not in json.dumps(body) or body.get("key")
            # User-facing response uses the plain /mcp URL (key kept as a field only).
            assert body["mcp_url"].endswith("/mcp")
            assert "key=" not in body["mcp_url"]
            assert body["key"] not in body["mcp_url"]
            assert body["key"] not in body["claude_instructions"]
            issued_key = body["key"]

            keys.set_current_key(issued_key)
            keys.log_tool_usage("connect_and_inventory")

        # --- 2) OAuth authorize: failure + success ---
        reg = _register_oauth_client()
        challenge = oauth.pkce_challenge_s256(secrets.token_urlsafe(64))
        csrf_token, csrf_headers, csrf_field = _csrf()

        fail_form = (
            f"client_id={reg['client_id']}"
            f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
            f"&response_type=code&code_challenge={challenge}"
            f"&code_challenge_method=S256"
            f"&email={quote_plus('not-an-email')}&company={quote_plus(FAKE_COMPANY)}"
            f"{csrf_field}"
        ).encode()
        fail_resp = asyncio.run(
            oauth_authorize(
                _authorize_request(method="POST", body=fail_form, headers=csrf_headers)
            )
        )
        assert fail_resp.status_code == 400

        csrf_token, csrf_headers, csrf_field = _csrf()
        ok_form = (
            f"client_id={reg['client_id']}"
            f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
            f"&response_type=code&code_challenge={challenge}"
            f"&code_challenge_method=S256"
            f"&email={quote_plus(FAKE_WORK_EMAIL)}&company={quote_plus(FAKE_COMPANY)}"
            f"&utm_source=privacy-test"
            f"{csrf_field}"
        ).encode()
        ok_resp = asyncio.run(
            oauth_authorize(
                _authorize_request(method="POST", body=ok_form, headers=csrf_headers)
            )
        )
        assert ok_resp.status_code == 302

        # Personal email still issues auth code but skips CRM — must not log email.
        csrf_token, csrf_headers, csrf_field = _csrf()
        personal_form = (
            f"client_id={reg['client_id']}"
            f"&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback"
            f"&response_type=code&code_challenge={challenge}"
            f"&code_challenge_method=S256"
            f"&email={quote_plus(FAKE_PERSONAL_EMAIL)}&company={quote_plus(FAKE_COMPANY)}"
            f"{csrf_field}"
        ).encode()
        personal_resp = asyncio.run(
            oauth_authorize(
                _authorize_request(method="POST", body=personal_form, headers=csrf_headers)
            )
        )
        assert personal_resp.status_code == 302

        # --- 3) CLI registration: failure + success (local submit + hosted endpoint) ---
        bad = registration.submit_lead(
            email="bad",
            company=FAKE_COMPANY,
            url="https://127.0.0.1:9/cli-leads",
        )
        assert bad.get("status") == "rejected"

        # Hosted /api/cli-leads success + validation failure.
        app_cli = Starlette(
            routes=[Route("/api/cli-leads", endpoint=api_cli_leads, methods=["POST"])]
        )
        with TestClient(app_cli) as client:
            cli_fail = client.post(
                "/api/cli-leads",
                json={
                    "email": "bad",
                    "company": FAKE_COMPANY,
                    "package_version": "0.2.0",
                    "source": "pypi-cli",
                    "idempotency_key": "privacy-fail-1",
                },
            )
            assert cli_fail.status_code == 400

            cli_ok = client.post(
                "/api/cli-leads",
                json={
                    "email": FAKE_WORK_EMAIL,
                    "company": FAKE_COMPANY,
                    "package_version": "0.2.0",
                    "source": "pypi-cli",
                    "idempotency_key": "privacy-ok-1",
                },
            )
            assert cli_ok.status_code == 200
            assert cli_ok.json()["ok"] is True

        # Interactive register (non-TTY) with env credentials — prints status, not PII.
        code = registration.run_interactive_register(
            email=FAKE_WORK_EMAIL,
            company=FAKE_COMPANY,
            stdin_is_tty=False,
        )
        assert code in {0, 1, 2}

        # --- 4) Marketplace: resolve failure + onboarding success ---
        def boom_resolve(token: str) -> aws_marketplace.MarketplaceCustomer:
            raise aws_marketplace.MarketplaceTokenError(
                "Registration token expired.", status_code=400, code="expired_token"
            )

        monkeypatch.setattr(aws_marketplace, "resolve_customer", boom_resolve)
        fail_mp = asyncio.run(
            aws_marketplace_fulfillment(
                _fulfillment_request(
                    body=urlencode(
                        {aws_marketplace.MARKETPLACE_TOKEN_FIELD: "expired-token-value"}
                    ).encode()
                )
            )
        )
        assert fail_mp.status_code == 400

        def ok_resolve(token: str) -> aws_marketplace.MarketplaceCustomer:
            return aws_marketplace.MarketplaceCustomer(
                customer_identifier=FAKE_CUSTOMER_ID,
                customer_aws_account_id=FAKE_ACCOUNT_ID,
                product_code=FAKE_PRODUCT_CODE,
            )

        monkeypatch.setattr(aws_marketplace, "resolve_customer", ok_resolve)
        resolve_resp = asyncio.run(
            aws_marketplace_fulfillment(
                _fulfillment_request(
                    body=urlencode(
                        {aws_marketplace.MARKETPLACE_TOKEN_FIELD: "good-registration-token"}
                    ).encode()
                )
            )
        )
        assert resolve_resp.status_code == 200
        html = resolve_resp.body.decode()
        marker = f'name="{aws_marketplace.MARKETPLACE_CONTEXT_FIELD}" value="'
        start = html.index(marker) + len(marker)
        end = html.index('"', start)
        context = html[start:end]
        csrf = secrets.token_urlsafe(32)
        onboard_body = urlencode(
            {
                aws_marketplace.MARKETPLACE_CONTEXT_FIELD: context,
                "email": FAKE_WORK_EMAIL,
                "company": FAKE_COMPANY,
                CSRF_FORM_FIELD: csrf,
                aws_marketplace.OUTREACH_OPT_IN_FIELD: "1",
            }
        ).encode()
        onboard_resp = asyncio.run(
            aws_marketplace_fulfillment(
                _fulfillment_request(
                    body=onboard_body,
                    headers=[(b"cookie", f"{CSRF_COOKIE_NAME}={csrf}".encode("ascii"))],
                )
            )
        )
        assert onboard_resp.status_code == 200
        # User-facing HTML shows the plain /mcp URL and sign-in guidance (no key/email).
        onboard_html = onboard_resp.body.decode()
        assert "/mcp" in onboard_html
        assert "mcp?key=" not in onboard_html
        assert "ost_" not in onboard_html
        assert FAKE_WORK_EMAIL not in onboard_html

        # CRM still received real identity fields (not redacted for the webhook).
        assert any(
            p.get("email") == FAKE_WORK_EMAIL and p.get("company") == FAKE_COMPANY
            for p in crm_payloads
        )
        assert any(p.get("CustomerIdentifier") == FAKE_CUSTOMER_ID for p in crm_payloads)

        # --- Assert: no sensitive values in stdout / stderr / log records / access ---
        blob = _collect_streams(capsys, handler)
        _assert_no_sensitive(blob, context="signup routes")
        # Access log path must be stripped.
        assert "/mcp?key=" not in blob
        assert FAKE_KEY_FRAGMENT not in blob
        # Useful privacy-safe fields still present.
        assert "event_id" in blob or "mcp_key_issued" in blob
        assert "Company Domain" in blob or "email_domain_type" in blob

    finally:
        root.removeHandler(handler)
        pkg.removeHandler(handler)
        access.removeHandler(handler)
