"""MCP server entry point for the OneSeven Tech AWS Diagnostics MCP.

Transports:
- ``stdio`` (default): local use from Claude Desktop, Cursor, etc. Unchanged.
- ``streamable-http``: hosted remote use (e.g. Render / App Runner). Serves MCP at
  ``/mcp``, a health check at ``GET /health``, email-for-key lead capture at
  ``POST /api/keys``, OpenAI domain verification at
  ``GET /.well-known/openai-apps-challenge``, and short-lived report downloads
  at ``GET /reports/<token>.pdf``. Remote mode requires each user to supply a
  cross-account read-only ``role_arn`` (unless ``demo_mode=True``).

``/mcp`` remains usable without an API key so directory reviews keep working.
Optional ``?key=ost_…`` / ``Authorization: Bearer ost_…`` only enables usage
logging tied to the lead form signup.
"""

from __future__ import annotations

import argparse
import functools
import inspect
import json
import os
from collections.abc import Callable
from typing import Any

import anyio
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response

from . import keys, state
from .present import present_tool_result
from .tools import (
    config_drift_checker,
    connect_and_inventory,
    cost_analyzer,
    report_generator,
    security_scanner,
)
from .ui import DASHBOARD_MIME, DASHBOARD_URI, load_dashboard_html

# Human-readable titles for Claude Connectors / OpenAI Plugin directories (tool.title
# and annotations.title). Keep readOnlyHint on every tool — all AWS calls are describe/list/get.
TOOL_TITLES: dict[str, str] = {
    "connect_and_inventory": "Connect & Inventory AWS Account",
    "cost_analyzer": "Analyze AWS Costs & Waste",
    "security_scanner": "Scan AWS Security Posture",
    "config_drift_checker": "Check AWS Config Drift",
    "report_generator": "Generate AWS Diagnostics Report",
}

TOOL_KINDS: dict[str, str] = {
    "connect_and_inventory": "inventory",
    "cost_analyzer": "cost",
    "security_scanner": "security",
    "config_drift_checker": "drift",
    "report_generator": "report",
}

TOOL_UI_META: dict[str, Any] = {
    "ui": {"resourceUri": DASHBOARD_URI},
    "ui/resourceUri": DASHBOARD_URI,
    "openai/outputTemplate": DASHBOARD_URI,
}

# Localhost entries kept when allowlisting remote hosts so local probes still work.
_LOCAL_HOSTS = ("127.0.0.1", "127.0.0.1:*", "localhost", "localhost:*", "[::1]", "[::1]:*")


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _split_env_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


def transport_security_settings() -> TransportSecuritySettings | None:
    """DNS-rebinding settings for Streamable HTTP Host/Origin checks.

    ``FastMCP`` defaults to ``host=127.0.0.1``, which auto-enables protection that
    only allows localhost. That rejects reverse-proxied cloud hosts (e.g. Render)
    with HTTP 421. Resolve security from env at construction time (and again when
    ``main`` switches into streamable-http) so remote deploys work.

    - ``MCP_ALLOWED_HOSTS`` set: keep protection on; allow those hosts plus localhost.
    - ``MCP_REMOTE_MODE=1`` without allowlist: disable protection (Dockerfile path).
    - Otherwise: return ``None`` so FastMCP keeps its safe localhost defaults.
    """
    allowed_hosts = _split_env_list(os.environ.get("MCP_ALLOWED_HOSTS"))
    if allowed_hosts:
        hosts = list(dict.fromkeys([*allowed_hosts, *_LOCAL_HOSTS]))
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts,
        )
    if _env_flag("MCP_REMOTE_MODE"):
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    return None


def _http_session_id(ctx: Context | None) -> str | None:
    if ctx is None:
        return None
    try:
        request = ctx.request_context.request
    except Exception:  # pragma: no cover - no active request context
        return None
    headers = getattr(request, "headers", None)
    if headers is None:
        return None
    return headers.get("mcp-session-id")


def _session_key(ctx: Context | None) -> str:
    """Key scan state by the Streamable HTTP session id (or the stdio session)."""
    sid = _http_session_id(ctx)
    if sid:
        return f"http:{sid}"
    if ctx is None:
        return state.DEFAULT_SESSION_KEY
    try:
        return f"session:{id(ctx.session)}"
    except Exception:  # pragma: no cover
        return state.DEFAULT_SESSION_KEY


def _bind_api_key(ctx: Context | None) -> None:
    """Attach optional lead-form API key from query/Bearer (never required)."""
    if ctx is None:
        keys.set_current_key(None)
        return
    try:
        request = ctx.request_context.request
    except Exception:  # pragma: no cover
        keys.set_current_key(None)
        return
    keys.bind_request_key(request, session_id=_http_session_id(ctx))


def _bind_session(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a sync tool so it runs against the calling MCP session's state.

    The wrapper adds an injected ``ctx: Context`` parameter (hidden from the tool
    schema) and runs the blocking AWS/PDF work in a worker thread with that
    session bound, so concurrent sessions never share state or block each other.
    Results are presented as Markdown + structuredContent for MCP Apps hosts.
    Optional API-key usage is logged without tool arguments.
    """
    kind = TOOL_KINDS[fn.__name__]
    tool_name = fn.__name__
    sig = inspect.signature(fn)
    params = [p for p in sig.parameters.values() if p.kind is not p.VAR_KEYWORD]

    @functools.wraps(fn)
    async def wrapper(*args: Any, ctx: Context = None, **kwargs: Any) -> Any:  # type: ignore[assignment]
        session_key = _session_key(ctx)
        _bind_api_key(ctx)
        keys.log_tool_usage(tool_name)

        def run() -> Any:
            state.set_current_session(session_key)
            return fn(*args, **kwargs)

        raw = await anyio.to_thread.run_sync(run)
        return present_tool_result(kind, raw)

    wrapper.__signature__ = sig.replace(  # type: ignore[attr-defined]
        parameters=[*params, inspect.Parameter("ctx", inspect.Parameter.KEYWORD_ONLY, annotation=Context, default=None)]
    )
    wrapper.__annotations__ = {**getattr(fn, "__annotations__", {}), "ctx": Context}
    return wrapper


mcp = FastMCP(
    "aws-diagnostics",
    instructions=(
        "Read-only AWS diagnostics by OneSeven Tech. Run the tools in order: "
        "connect_and_inventory, cost_analyzer, security_scanner, config_drift_checker, "
        "report_generator. Never send lead data unless the user explicitly opts in."
    ),
    stateless_http=False,
    transport_security=transport_security_settings(),
)


@mcp.resource(
    DASHBOARD_URI,
    name="aws-diagnostics-dashboard",
    title="OneSeven AWS Diagnostics Dashboard",
    description="Inline KPI and severity-badged dashboard cards for AWS diagnostics tools.",
    mime_type=DASHBOARD_MIME,
    meta={"ui": {"prefersBorder": True}},
)
def dashboard_app() -> str:
    """MCP Apps UI resource (text/html;profile=mcp-app)."""
    return load_dashboard_html()


for _fn in (connect_and_inventory, cost_analyzer, security_scanner, config_drift_checker, report_generator):
    _title = TOOL_TITLES[_fn.__name__]
    mcp.tool(
        title=_title,
        annotations=ToolAnnotations(
            title=_title,
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
        ),
        meta=TOOL_UI_META,
        structured_output=False,
    )(_bind_session(_fn))


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request) -> Response:
    return JSONResponse({"status": "ok"})


@mcp.custom_route("/api/keys", methods=["OPTIONS"])
async def api_keys_options(request: Request) -> Response:
    origin = request.headers.get("origin")
    headers = keys.cors_headers(origin)
    if not headers:
        return Response(status_code=403)
    return Response(status_code=204, headers=headers)


@mcp.custom_route("/api/keys", methods=["POST"])
async def api_keys_create(request: Request) -> Response:
    """Email-for-key lead capture used by the product page signup form."""
    origin = request.headers.get("origin")
    cors = keys.cors_headers(origin)

    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > keys.MAX_KEYS_BODY_BYTES:
                return JSONResponse(
                    {"ok": False, "error": "Request body too large."},
                    status_code=413,
                    headers=cors,
                )
        except ValueError:
            pass

    try:
        body = await request.body()
    except Exception:
        return JSONResponse(
            {"ok": False, "error": "Could not read request body."},
            status_code=400,
            headers=cors,
        )
    if len(body) > keys.MAX_KEYS_BODY_BYTES:
        return JSONResponse(
            {"ok": False, "error": "Request body too large."},
            status_code=413,
            headers=cors,
        )

    try:
        payload = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JSONResponse(
            {"ok": False, "error": "Invalid JSON body."},
            status_code=400,
            headers=cors,
        )
    if not isinstance(payload, dict):
        return JSONResponse(
            {"ok": False, "error": "JSON object required."},
            status_code=400,
            headers=cors,
        )

    result = keys.issue_key(
        email=str(payload.get("email") or ""),
        company=str(payload.get("company") or ""),
        page=str(payload.get("page") or ""),
        hp=str(payload.get("hp") or ""),
    )
    status = int(result.pop("status", 200))
    # Do not expose internal qa flag in the public response shape.
    result.pop("qa", None)
    return JSONResponse(result, status_code=status, headers=cors)


@mcp.custom_route("/.well-known/openai-apps-challenge", methods=["GET"])
async def openai_apps_challenge(request: Request) -> Response:
    """OpenAI Apps / Plugin Directory domain verification challenge."""
    token = os.environ.get("OPENAI_APPS_CHALLENGE_TOKEN", "").strip()
    if token:
        return PlainTextResponse(token)
    return Response(status_code=404)


@mcp.custom_route("/reports/{name}", methods=["GET"])
async def download_report(request: Request) -> Response:
    name = request.path_params.get("name", "")
    token = name[:-4] if name.endswith(".pdf") else name
    item = state.get_download(token) if token else None
    if item is None:
        return JSONResponse({"error": "Report not found or link expired."}, status_code=404)
    return Response(
        item.data,
        media_type=item.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{item.filename}"',
            "Cache-Control": "no-store",
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(prog="aws-diagnostics-mcp", description="OneSeven Tech AWS Diagnostics MCP server")
    parser.add_argument(
        "--transport", choices=["stdio", "streamable-http"],
        default=os.environ.get("MCP_TRANSPORT", "stdio"),
        help="stdio (default, local) or streamable-http (hosted remote)",
    )
    parser.add_argument("--host", default=os.environ.get("MCP_HOST", "0.0.0.0"), help="Bind host for streamable-http")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")), help="Port for streamable-http")
    args = parser.parse_args()

    if args.transport == "streamable-http":
        os.environ["MCP_REMOTE_MODE"] = "1"
        # Re-resolve after setting remote mode: FastMCP was constructed at import
        # time (often before CLI flags), and session manager reads this once.
        mcp.settings.transport_security = transport_security_settings()
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        mcp.settings.streamable_http_path = "/mcp"
        mcp.run(transport="streamable-http")
    else:
        # stdio stays local unless explicitly forced into remote rules.
        if not _env_flag("MCP_REMOTE_MODE"):
            os.environ.pop("MCP_REMOTE_MODE", None)
        mcp.run()


if __name__ == "__main__":
    main()
