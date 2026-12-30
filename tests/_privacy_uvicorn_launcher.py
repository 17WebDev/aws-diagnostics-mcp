"""Subprocess entry: hosted MCP HTTP server with CRM/AWS/Instantly mocked.

Used only by ``test_signup_log_privacy_uvicorn.py``. Never talks to live CRM.
"""

from __future__ import annotations

import os
import sys


def main() -> None:
    # Hosted mode + open /mcp for access-log probes.
    os.environ.setdefault("MCP_REMOTE_MODE", "1")
    os.environ.setdefault("MCP_REQUIRE_OAUTH", "false")
    os.environ.setdefault("MCP_SIGNUP_IP_LIMIT", "100000")
    os.environ.setdefault("MCP_SIGNUP_EMAIL_LIMIT", "100000")
    # Enable DNS-rebinding checks so rejected Host/Origin values hit MCP logs.
    os.environ.setdefault(
        "MCP_ALLOWED_HOSTS",
        "127.0.0.1:PORT_PLACEHOLDER,localhost,mcp.oneseventech.com",
    )
    # Intentionally DEBUG so library loggers would leak if not pinned.
    os.environ.setdefault("FASTMCP_LOG_LEVEL", "DEBUG")

    webhook = (os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL") or "").strip()
    if not webhook:
        print("ONESEVEN_LEAD_WEBHOOK_URL must be set to a local dummy URL", file=sys.stderr)
        raise SystemExit(2)
    # Accept https://127.0.0.1 (TLS to parent mock) or http://127.0.0.1 (CLI loopback).
    if "127.0.0.1" not in webhook and "localhost" not in webhook:
        print("ONESEVEN_LEAD_WEBHOOK_URL must be a local dummy URL", file=sys.stderr)
        raise SystemExit(2)

    host = os.environ.get("PRIVACY_TEST_HOST", "127.0.0.1")
    port = int(os.environ.get("PRIVACY_TEST_PORT", "0"))
    # Finalize allowlist with the real listen port (Host header includes port).
    allowed = os.environ.get("MCP_ALLOWED_HOSTS") or ""
    if "PORT_PLACEHOLDER" in allowed:
        os.environ["MCP_ALLOWED_HOSTS"] = allowed.replace("PORT_PLACEHOLDER", str(port))
    # Also allow bare 127.0.0.1 without port for clients that omit it.
    hosts = [h.strip() for h in os.environ["MCP_ALLOWED_HOSTS"].split(",") if h.strip()]
    for extra in ("127.0.0.1", f"127.0.0.1:{port}", "localhost", f"localhost:{port}"):
        if extra not in hosts:
            hosts.append(extra)
    os.environ["MCP_ALLOWED_HOSTS"] = ",".join(hosts)

    import asyncio
    import logging

    import uvicorn

    from aws_diagnostics_mcp import aws_marketplace, keys, oauth
    from aws_diagnostics_mcp.privacy_log import install_hosted_logging_privacy
    from aws_diagnostics_mcp.server import mcp, streamable_http_app, transport_security_settings
    from aws_diagnostics_mcp.security import WEBHOOK_TIMEOUT_SECONDS

    # --- Mocks: never hit live AWS / Instantly; CRM goes to parent mock URL ---
    def fake_resolve(token: str) -> aws_marketplace.MarketplaceCustomer:
        if (token or "").strip() in {"", "expired", "bad"}:
            raise aws_marketplace.MarketplaceTokenError(
                "Registration token expired.", status_code=400, code="expired_token"
            )
        return aws_marketplace.MarketplaceCustomer(
            customer_identifier=os.environ.get(
                "PRIVACY_TEST_CUSTOMER_ID", "cust-LAUNCHER"
            ),
            customer_aws_account_id=os.environ.get(
                "PRIVACY_TEST_ACCOUNT_ID", "111122223333"
            ),
            product_code=os.environ.get("PRIVACY_TEST_PRODUCT_CODE", "prod-LAUNCHER"),
        )

    async def fake_http_post_json_async(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        import httpx

        # Allow Instantly short-circuit without network.
        if "instantly.ai" in str(url):
            return 200, b'{"id":"inst-mock"}'
        # Parent CRM may be HTTPS with a self-signed cert.
        async with httpx.AsyncClient(
            timeout=timeout or WEBHOOK_TIMEOUT_SECONDS, verify=False
        ) as client:
            resp = await client.post(url, json=payload, headers=headers or {})
            return resp.status_code, resp.content

    def fake_http_post_json(url, payload, headers=None, timeout=5.0):  # noqa: ARG001
        import httpx

        if "instantly.ai" in str(url):
            return 200, b'{"id":"inst-mock"}'
        with httpx.Client(
            timeout=timeout or WEBHOOK_TIMEOUT_SECONDS, verify=False
        ) as client:
            resp = client.post(url, json=payload, headers=headers or {})
            return resp.status_code, resp.content

    aws_marketplace.resolve_customer = fake_resolve  # type: ignore[assignment]
    keys.http_post_json_async = fake_http_post_json_async  # type: ignore[assignment]
    keys.http_post_json = fake_http_post_json  # type: ignore[assignment]
    oauth.http_post_json_async = fake_http_post_json_async  # type: ignore[assignment]
    oauth.http_post_json = fake_http_post_json  # type: ignore[assignment]
    aws_marketplace.http_post_json_async = fake_http_post_json_async  # type: ignore[assignment]

    # CLI lead forward uses httpx directly — disable TLS verify for the local mock.
    from aws_diagnostics_mcp import registration
    import httpx as _httpx

    _OrigAsyncClient = _httpx.AsyncClient

    class _InsecureAsyncClient(_OrigAsyncClient):
        def __init__(self, *args, **kwargs):
            kwargs.setdefault("verify", False)
            super().__init__(*args, **kwargs)

    _httpx.AsyncClient = _InsecureAsyncClient  # type: ignore[misc, assignment]
    # Keep a reference so registration's "import httpx" inside the function sees patch
    # when it binds at call time via the module.
    registration.httpx = _httpx  # type: ignore[attr-defined]

    # Test-only boom route: raises with PII in the message when header is set.
    boom_email = os.environ.get("PRIVACY_TEST_BOOM_EMAIL", "boom@example.test")
    boom_key = os.environ.get("PRIVACY_TEST_BOOM_KEY", "ost_boom_key")
    boom_company = os.environ.get("PRIVACY_TEST_BOOM_COMPANY", "BoomCo")

    from starlette.requests import Request
    from starlette.responses import PlainTextResponse

    @mcp.custom_route("/__privacy_test_boom", methods=["GET", "POST"])
    async def _privacy_test_boom(request: Request) -> PlainTextResponse:
        if request.headers.get("x-privacy-test-boom") == "1":
            raise RuntimeError(
                f"simulated failure email={boom_email} company={boom_company} "
                f"key={boom_key} Authorization=Bearer {boom_key}"
            )
        return PlainTextResponse("ok")

    canary_url = os.environ.get(
        "PRIVACY_TEST_HTTPX_CANARY_URL",
        f"https://example.test/mcp/{boom_key}?email={boom_email}&key={boom_key}",
    )

    @mcp.custom_route("/__privacy_test_httpx", methods=["GET"])
    async def _privacy_test_httpx(request: Request) -> PlainTextResponse:
        """Trigger a real httpx INFO log line with a canary URL (query + path secret)."""
        import httpx as _hx

        # Force INFO so the request line is emitted even if root level differs.
        logging.getLogger("httpx").setLevel(logging.INFO)
        transport = _hx.MockTransport(lambda _req: _hx.Response(200, content=b"ok"))
        async with _hx.AsyncClient(transport=transport) as client:
            await client.get(canary_url)
        return PlainTextResponse("httpx-ok")

    @mcp.custom_route("/__privacy_test_mcp_exc", methods=["GET"])
    async def _privacy_test_mcp_exc(request: Request) -> PlainTextResponse:
        """Make an MCP child logger call logger.exception with PII in the message."""
        mcp_log = logging.getLogger("mcp.server.streamable_http")
        try:
            raise RuntimeError(
                f"mcp-lib failure email={boom_email} key={boom_key} "
                f"Authorization=Bearer {boom_key}"
            )
        except RuntimeError:
            mcp_log.exception("Error handling POST request")
        return PlainTextResponse("mcp-exc-logged")

    mcp._session_manager = None
    mcp.settings.transport_security = transport_security_settings()
    mcp.settings.streamable_http_path = "/mcp"
    mcp.settings.log_level = "DEBUG"
    # Force root logging DEBUG so pin_noisy_library_loggers is meaningful.
    logging.basicConfig(level=logging.DEBUG, force=True)
    install_hosted_logging_privacy()

    # Confirm noisy loggers are INFO+ even when root is DEBUG.
    for name in ("botocore", "httpx", "httpcore", "mcp", "urllib3", "boto3", "sse_starlette"):
        logging.getLogger(name).debug("should_not_emit_if_pinned %s", name)

    lifespan_boom = (os.environ.get("PRIVACY_TEST_LIFESPAN_BOOM") or "").strip().lower()
    boom_name = os.environ.get("PRIVACY_TEST_BOOM_NAME", "Jane Leakcheck")
    boom_kind = (os.environ.get("PRIVACY_TEST_LIFESPAN_BOOM_KIND") or "simple").strip().lower()
    if lifespan_boom in {"startup", "shutdown"}:
        # Minimal Starlette app whose lifespan raises with PII — exercises
        # PrivacyExceptionMiddleware's lifespan.*.failed message rewrite under
        # a real uvicorn process (startup and shutdown separately).
        from contextlib import asynccontextmanager

        from starlette.applications import Starlette
        from starlette.responses import PlainTextResponse
        from starlette.routing import Route

        from aws_diagnostics_mcp.server import PrivacyExceptionMiddleware

        pii = (
            f"name={boom_name} company={boom_company} email={boom_email} "
            f"token={boom_key}"
        )

        def _boom_error() -> BaseException:
            if boom_kind == "multiline":
                # Multi-line message whose last line is only a secret token.
                return RuntimeError(
                    f"lifespan boom line1 {pii}\n"
                    f"details for {boom_company}\n"
                    f"{boom_key}"
                )
            if boom_kind == "token_last":
                return RuntimeError(
                    f"lifespan boom preface email={boom_email}\n{boom_key}"
                )
            if boom_kind == "fake_frame":
                # Imitation traceback frame inside the exception message.
                return RuntimeError(
                    f'File "/tmp/leak/{boom_company}.py", line 9, in {boom_name}\n'
                    f"    raise boom email={boom_email} token={boom_key}"
                )
            if boom_kind == "exception_group":
                return ExceptionGroup(
                    "lifespan-group",
                    [
                        RuntimeError(f"g0 {pii}"),
                        ValueError(f"g1 email={boom_email} key={boom_key}"),
                    ],
                )
            return RuntimeError(f"lifespan {lifespan_boom} boom {pii}")

        @asynccontextmanager
        async def _boom_lifespan(_app):
            if lifespan_boom == "startup":
                raise _boom_error()
            yield
            if lifespan_boom == "shutdown":
                raise _boom_error()

        async def _health(_request):
            return PlainTextResponse("ok")

        app = PrivacyExceptionMiddleware(
            Starlette(
                routes=[Route("/health", _health, methods=["GET"])],
                lifespan=_boom_lifespan,
            )
        )
    else:
        app = streamable_http_app()
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_level="debug",
        access_log=True,
    )
    server = uvicorn.Server(config)

    async def _serve() -> None:
        await server.serve()

    asyncio.run(_serve())


if __name__ == "__main__":
    main()
