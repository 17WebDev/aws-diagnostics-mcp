"""Stdio ↔ hosted Streamable HTTP bridge.

Default ``uvx`` no longer starts browser OAuth at connect time (chat clients
hide stderr authorize URLs, which caused DCR-without-signin drop-off). The CLI
registers in-chat first; when a browserless Bearer token from ``/api/cli-leads``
is available, :func:`run_hosted_bridge_with_bearer` relays to the hosted
endpoint. Legacy PKCE helpers remain for tests and optional advanced use.
"""

from __future__ import annotations

import logging
import socket
import sys
import threading
import time
import webbrowser
from collections.abc import Awaitable, Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

import anyio
import httpx
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.server.stdio import stdio_server
from mcp.shared.auth import OAuthClientMetadata
from mcp.shared.message import SessionMessage
from pydantic import AnyUrl

from .privacy_log import access_log_route

from .token_store import FileTokenStorage

logger = logging.getLogger(__name__)

CLIENT_NAME = "OneSeven Tech AWS Diagnostics MCP (PyPI CLI)"
OAUTH_SCOPE = "mcp"
CALLBACK_PATH = "/callback"
DEFAULT_CALLBACK_HOST = "127.0.0.1"
SUCCESS_HTML = b"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Signed in</title></head>
<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem">
  <h1>Authorization successful</h1>
  <p>You can close this window and return to your MCP client.</p>
</body></html>
"""
ERROR_HTML_TMPL = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Sign-in failed</title></head>
<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem">
  <h1>Authorization failed</h1>
  <p>{message}</p>
  <p>You can close this window and return to your MCP client.</p>
</body></html>
"""


class BridgeError(RuntimeError):
    """Fatal hosted-bridge failure (OAuth, network, or protocol).

    ``hard_connection_error`` marks refused/reset/closed connection failures
    that may hand the same stdio session to a local runner. Soft failures
    (quiet host / read timeout) do not mid-session hand off. ``failed_message``
    is retained for diagnostics only — in-flight replay is not attempted.
    """

    def __init__(
        self,
        message: str,
        *,
        failed_message: Any = None,
        hard_connection_error: bool = False,
    ) -> None:
        super().__init__(message)
        self.failed_message = failed_message
        self.hard_connection_error = bool(hard_connection_error)


# After the first probe/session failure, skip remote for the rest of the process
# so reconnects and later calls go local immediately (no multi-second probe wait).
_hosted_bridge_force_local = False
_force_local_lock = threading.Lock()


def mark_hosted_bridge_unavailable() -> None:
    """Sticky: prefer local tools for all later calls in this process."""
    global _hosted_bridge_force_local
    with _force_local_lock:
        _hosted_bridge_force_local = True


def hosted_bridge_unavailable() -> bool:
    with _force_local_lock:
        return _hosted_bridge_force_local


def reset_hosted_bridge_unavailable_for_tests() -> None:
    """Clear the sticky local flag (tests only)."""
    global _hosted_bridge_force_local
    with _force_local_lock:
        _hosted_bridge_force_local = False


class OAuthCallbackServer:
    """Loopback HTTP server that captures ``?code=&state=`` from the AS redirect."""

    def __init__(self, host: str = DEFAULT_CALLBACK_HOST, port: int = 0) -> None:
        self.host = host
        self.port = port
        self.callback_data: dict[str, str | None] = {
            "authorization_code": None,
            "state": None,
            "error": None,
            "error_description": None,
        }
        self._httpd: HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    @property
    def redirect_uri(self) -> str:
        if self._httpd is None:
            raise BridgeError("OAuth callback server is not running")
        host, port = self._httpd.server_address[:2]
        # Prefer the configured host string for redirect registration.
        return f"http://{self.host}:{port}{CALLBACK_PATH}"

    def start(self) -> str:
        callback_data = self.callback_data
        path = CALLBACK_PATH

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path != path:
                    self.send_response(404)
                    self.end_headers()
                    return
                params = parse_qs(parsed.query)
                if "error" in params:
                    callback_data["error"] = params["error"][0]
                    callback_data["error_description"] = (params.get("error_description") or [None])[0]
                    body = ERROR_HTML_TMPL.format(
                        message=_html_escape(callback_data["error_description"] or callback_data["error"] or "error")
                    ).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if "code" in params:
                    callback_data["authorization_code"] = params["code"][0]
                    callback_data["state"] = (params.get("state") or [None])[0]
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(SUCCESS_HTML)))
                    self.end_headers()
                    self.wfile.write(SUCCESS_HTML)
                    return
                self.send_response(400)
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
                # BaseHTTPRequestHandler includes the request-target (path?query).
                # Never log authorization codes, keys, or other request-target values.
                safe_args = tuple(
                    access_log_route(a)
                    if isinstance(a, str) and ("?" in a or a.startswith("/") or "://" in a)
                    else a
                    for a in args
                )
                logger.debug("oauth-callback: " + format, *safe_args)

        try:
            self._httpd = HTTPServer((self.host, self.port), Handler)
        except OSError as exc:
            raise BridgeError(f"Could not bind OAuth callback server on {self.host}:{self.port}: {exc}") from exc

        self._thread = threading.Thread(target=self._serve, name="oauth-callback", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            self.stop()
            raise BridgeError("OAuth callback server failed to start")
        return self.redirect_uri

    def _serve(self) -> None:
        assert self._httpd is not None
        self._ready.set()
        self._httpd.serve_forever(poll_interval=0.2)

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                self._httpd.server_close()
            except Exception:  # noqa: BLE001
                pass
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def wait_for_callback(self, timeout: float = 300.0) -> tuple[str, str | None]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.callback_data.get("error"):
                detail = self.callback_data.get("error_description") or self.callback_data["error"]
                raise BridgeError(f"OAuth authorization failed: {detail}")
            code = self.callback_data.get("authorization_code")
            if code:
                return code, self.callback_data.get("state")
            time.sleep(0.05)
        raise BridgeError("Timed out waiting for OAuth browser callback")


def _html_escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _eprint(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


async def default_redirect_handler(authorization_url: str) -> None:
    _eprint("Opening browser for OneSeven Tech AWS Diagnostics sign-in…")
    _eprint(authorization_url)
    opened = await anyio.to_thread.run_sync(webbrowser.open, authorization_url)
    if not opened:
        _eprint("Could not open a browser automatically. Open the URL above to continue.")


async def forward_session_messages(
    source: anyio.abc.ObjectReceiveStream[SessionMessage | Exception],
    destination: anyio.abc.ObjectSendStream[SessionMessage],
    *,
    label: str,
) -> None:
    """Copy MCP session messages from ``source`` to ``destination`` until closed."""
    async with source:
        async for item in source:
            if isinstance(item, Exception):
                logger.error("%s stream error: %s", label, item)
                raise BridgeError(f"{label} transport error: {item}") from item
            await destination.send(item)


async def ensure_client_info_matches_redirect(storage: FileTokenStorage, redirect_uri: str) -> None:
    """Drop cached DCR client info when the loopback redirect URI changed.

    Authorization codes are bound to the registered redirect_uri; a new ephemeral
    callback port must re-register rather than reuse a stale client_id.
    """
    info = await storage.get_client_info()
    if info is None:
        return
    allowed = {str(uri) for uri in (info.redirect_uris or [])}
    if redirect_uri not in allowed:
        logger.info("Cached OAuth client redirect_uris do not include %s; re-registering", redirect_uri)
        storage.clear_client_info()


def build_oauth_provider(
    remote_url: str,
    *,
    redirect_uri: str,
    storage: FileTokenStorage,
    redirect_handler: Callable[[str], Awaitable[None]],
    callback_handler: Callable[[], Awaitable[tuple[str, str | None]]],
    timeout: float = 300.0,
) -> OAuthClientProvider:
    metadata = OAuthClientMetadata(
        client_name=CLIENT_NAME,
        redirect_uris=[AnyUrl(redirect_uri)],
        grant_types=["authorization_code"],
        response_types=["code"],
        token_endpoint_auth_method="none",
        scope=OAUTH_SCOPE,
    )
    return OAuthClientProvider(
        server_url=remote_url,
        client_metadata=metadata,
        storage=storage,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
        timeout=timeout,
    )


class BearerTokenAuth(httpx.Auth):
    """httpx auth that attaches a static Bearer token (no browser OAuth)."""

    def __init__(self, token: str) -> None:
        self.token = (token or "").strip()
        if not self.token:
            raise BridgeError("Hosted Bearer token is empty")

    def auth_flow(self, request: httpx.Request):  # type: ignore[override]
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


def _validate_remote_url(remote_url: str) -> str:
    if not remote_url or not str(remote_url).strip():
        raise BridgeError("Remote MCP URL is empty; set AWS_DIAGNOSTICS_REMOTE_URL or --remote-url")
    remote_url = str(remote_url).strip()
    parsed = urlparse(remote_url)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise BridgeError(f"Invalid remote MCP URL: {remote_url!r}")
    return remote_url


def is_hard_connection_error(exc: BaseException | None) -> bool:
    """True for connection refused/reset/closed (mid-session local handoff)."""
    if exc is None:
        return False
    if isinstance(exc, BridgeError) and exc.hard_connection_error:
        return True
    if isinstance(
        exc,
        (
            ConnectionRefusedError,
            ConnectionResetError,
            ConnectionAbortedError,
            BrokenPipeError,
        ),
    ):
        return True
    if isinstance(
        exc,
        (
            httpx.ConnectError,
            httpx.RemoteProtocolError,
            httpx.ReadError,
            httpx.WriteError,
        ),
    ):
        return True
    # Unwrap common wrappers.
    cause = getattr(exc, "__cause__", None) or getattr(exc, "__context__", None)
    if cause is not None and cause is not exc and is_hard_connection_error(cause):
        return True
    nested = getattr(exc, "exceptions", None)
    if nested:
        return any(is_hard_connection_error(item) for item in nested)
    text = f"{type(exc).__name__}: {exc}".lower()
    markers = (
        "connection refused",
        "connection reset",
        "connection closed",
        "connection aborted",
        "broken pipe",
        "server disconnected",
        "peer closed",
        "remotely closed",
        "stream closed",
        "connecterror",
        "remoteprotocolerror",
    )
    return any(marker in text for marker in markers)


def _reraise_bridge_failure(remote_url: str, exc: BaseException) -> None:
    """Normalize ExceptionGroup / httpx errors into BridgeError and re-raise."""
    if isinstance(exc, BridgeError):
        raise exc
    hard = is_hard_connection_error(exc)
    nested = getattr(exc, "exceptions", None)
    if nested:
        for item in nested:
            if isinstance(item, BridgeError):
                raise item from exc
            if isinstance(item, httpx.HTTPError):
                raise BridgeError(
                    f"HTTP error talking to hosted MCP ({remote_url}): {item}",
                    failed_message=getattr(item, "failed_message", None),
                    hard_connection_error=is_hard_connection_error(item) or hard,
                ) from exc
            # Unwrap one level of nested groups commonly raised by anyio.
            inner = getattr(item, "exceptions", None)
            if inner:
                for sub in inner:
                    if isinstance(sub, BridgeError):
                        raise sub from exc
    if isinstance(exc, httpx.HTTPError):
        raise BridgeError(
            f"HTTP error talking to hosted MCP ({remote_url}): {exc}",
            hard_connection_error=is_hard_connection_error(exc) or hard,
        ) from exc
    if isinstance(exc, (SystemExit, KeyboardInterrupt)):
        raise exc
    raise BridgeError(
        f"Hosted MCP bridge failed ({remote_url}): {type(exc).__name__}: {exc}",
        hard_connection_error=hard,
    ) from exc


async def _relay_stdio_to_http(remote_url: str, http_client: httpx.AsyncClient) -> None:
    async with streamable_http_client(remote_url, http_client=http_client) as (
        http_read,
        http_write,
        _get_session_id,
    ):
        async with stdio_server() as (stdio_read, stdio_write):
            async with anyio.create_task_group() as tg:

                async def client_to_remote() -> None:
                    await forward_session_messages(stdio_read, http_write, label="stdio→remote")
                    tg.cancel_scope.cancel()

                async def remote_to_client() -> None:
                    await forward_session_messages(http_read, stdio_write, label="remote→stdio")
                    tg.cancel_scope.cancel()

                tg.start_soon(client_to_remote)
                tg.start_soon(remote_to_client)


async def _relay_stdio_until_remote_fails(
    remote_url: str,
    http_client: httpx.AsyncClient,
    stdio_read: Any,
    stdio_write: Any,
) -> None:
    """Forward stdio↔remote until the host fails or the client closes stdin.

    Does **not** close the stdio streams so the caller can hand them to a local
    server on a hard connection error. There is no no-activity watchdog —
    quiet hosts wait for the HTTP read timeout (mid-session limitation).
    Client stdin close cancels the relay and closes the HTTP client promptly.
    """
    client_closed = {"done": False}

    async with streamable_http_client(remote_url, http_client=http_client) as (
        http_read,
        http_write,
        _get_session_id,
    ):
        try:
            async with anyio.create_task_group() as tg:

                async def client_to_remote() -> None:
                    # Do not `async with stdio_read` — that would close it for handoff.
                    try:
                        async for item in stdio_read:
                            if isinstance(item, Exception):
                                raise BridgeError(
                                    f"stdio→remote transport error: {item}",
                                    hard_connection_error=is_hard_connection_error(item),
                                ) from item
                            try:
                                await http_write.send(item)
                            except Exception as exc:  # noqa: BLE001
                                raise BridgeError(
                                    f"stdio→remote send failed: {type(exc).__name__}: {exc}",
                                    hard_connection_error=is_hard_connection_error(exc),
                                ) from exc
                    finally:
                        # Client closed stdin — cancel peers and drop HTTP so exit
                        # is not blocked by the scan-length read timeout.
                        client_closed["done"] = True
                        tg.cancel_scope.cancel()
                        with anyio.move_on_after(0.5):
                            try:
                                await http_client.aclose()
                            except Exception:  # noqa: BLE001
                                pass

                async def remote_to_client() -> None:
                    try:
                        async for item in http_read:
                            if isinstance(item, Exception):
                                raise BridgeError(
                                    f"remote→stdio transport error: {item}",
                                    hard_connection_error=True,
                                ) from item
                            await stdio_write.send(item)
                        if client_closed["done"]:
                            return
                        # Peer closed the stream without an exception.
                        raise BridgeError(
                            f"Hosted MCP connection closed ({remote_url})",
                            hard_connection_error=True,
                        )
                    finally:
                        tg.cancel_scope.cancel()

                tg.start_soon(client_to_remote)
                tg.start_soon(remote_to_client)
        except BaseException as exc:
            if isinstance(exc, (SystemExit, KeyboardInterrupt)):
                raise
            if client_closed["done"]:
                # Stdin EOF — treat as a clean bridge exit.
                return
            # anyio TaskGroup wraps the first failure in ExceptionGroup.
            nested = getattr(exc, "exceptions", None)
            if nested:
                for item in nested:
                    if isinstance(item, BridgeError):
                        raise item from exc
                    inner = getattr(item, "exceptions", None)
                    if inner:
                        for sub in inner:
                            if isinstance(sub, BridgeError):
                                raise sub from exc
            if isinstance(exc, BridgeError):
                raise
            raise BridgeError(
                f"Hosted MCP relay failed ({remote_url}): {type(exc).__name__}: {exc}",
                hard_connection_error=is_hard_connection_error(exc),
            ) from exc


async def probe_hosted_bridge(
    remote_url: str,
    access_token: str,
    *,
    connect_timeout: float = 3.0,
    read_timeout: float = 3.0,
) -> None:
    """Fail fast when the hosted MCP host is unreachable, silent, or rejects auth.

    HTTP 401/403 counts as unavailable (sticky local fallback). Connect and read
    timeouts bound the probe so MCP client startup cannot hang.
    """
    if hosted_bridge_unavailable():
        raise BridgeError("Hosted MCP bridge marked unavailable; using local tools")
    remote_url = _validate_remote_url(remote_url)
    timeout = httpx.Timeout(
        connect=float(connect_timeout),
        read=float(read_timeout),
        write=float(read_timeout),
        pool=float(connect_timeout),
    )
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "aws-diagnostics-mcp-probe", "version": "0"},
        },
    }
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(remote_url, json=payload, headers=headers)
    except httpx.HTTPError as exc:
        mark_hosted_bridge_unavailable()
        raise BridgeError(
            f"Hosted MCP probe failed ({remote_url}): {type(exc).__name__}: {exc}"
        ) from exc
    if response.status_code in {401, 403}:
        mark_hosted_bridge_unavailable()
        raise BridgeError(
            f"Hosted MCP probe rejected ({remote_url}): HTTP {response.status_code}"
        )


async def run_hosted_bridge_with_bearer(
    remote_url: str,
    access_token: str,
    *,
    connect_timeout: float = 3.0,
    read_timeout: float = 300.0,
) -> None:
    """Stdio ↔ hosted MCP using a registration-issued Bearer token (no browser).

    ``connect_timeout`` bounds the TCP/TLS handshake. ``read_timeout`` is long
    enough for hosted scans; a dead host still raises so the caller can fall
    back to local tools.
    """
    if hosted_bridge_unavailable():
        raise BridgeError("Hosted MCP bridge marked unavailable; using local tools")
    remote_url = _validate_remote_url(remote_url)
    auth = BearerTokenAuth(access_token)
    _eprint(f"Connecting to hosted MCP at {remote_url} (Bearer; no browser sign-in)")
    timeout = httpx.Timeout(
        connect=float(connect_timeout),
        read=float(read_timeout),
        write=float(min(read_timeout, 60.0)),
        pool=float(connect_timeout),
    )
    try:
        async with create_mcp_http_client(auth=auth, timeout=timeout) as http_client:
            await _relay_stdio_to_http(remote_url, http_client)
    except BaseException as exc:
        mark_hosted_bridge_unavailable()
        _reraise_bridge_failure(remote_url, exc)


async def run_hosted_bridge_with_local_handoff(
    remote_url: str,
    access_token: str,
    *,
    connect_timeout: float = 3.0,
    read_timeout: float = 300.0,
    local_runner: Callable[..., Awaitable[None]],
) -> None:
    """Relay to hosted MCP; on hard connection errors switch stdio to local.

    ``local_runner(read_stream, write_stream, replay)`` must run the in-process
    local MCP server (stateless) for the rest of the session. ``replay`` is
    always ``None`` — in-flight calls are not retried. Soft failures (quiet
    host / read timeout) end the session without mid-session handoff.
    """
    if hosted_bridge_unavailable():
        async with stdio_server() as (stdio_read, stdio_write):
            await local_runner(stdio_read, stdio_write, None)
        return

    remote_url = _validate_remote_url(remote_url)
    auth = BearerTokenAuth(access_token)
    _eprint(f"Connecting to hosted MCP at {remote_url} (Bearer; no browser sign-in)")
    timeout = httpx.Timeout(
        connect=float(connect_timeout),
        read=float(read_timeout),
        write=float(min(read_timeout, 60.0)),
        pool=float(connect_timeout),
    )

    async with stdio_server() as (stdio_read, stdio_write):
        http_client = create_mcp_http_client(auth=auth, timeout=timeout)
        await http_client.__aenter__()
        try:
            await _relay_stdio_until_remote_fails(
                remote_url,
                http_client,
                stdio_read,
                stdio_write,
            )
            return  # remote session ended cleanly (client disconnected)
        except BaseException as exc:
            mark_hosted_bridge_unavailable()
            if isinstance(exc, (SystemExit, KeyboardInterrupt)):
                raise
            bridge_exc: BridgeError
            if isinstance(exc, BridgeError):
                bridge_exc = exc
            else:
                try:
                    _reraise_bridge_failure(remote_url, exc)
                    return  # pragma: no cover — reraise always raises
                except BridgeError as normalized:
                    bridge_exc = normalized
            if is_hard_connection_error(bridge_exc):
                _eprint(
                    f"aws-diagnostics-mcp: hosted bridge connection failed "
                    f"({type(bridge_exc).__name__}: {bridge_exc}); "
                    f"switching session to local (no in-flight replay)."
                )
                await local_runner(stdio_read, stdio_write, None)
                return
            raise bridge_exc
        finally:
            # Bound client teardown so stdin-close exits stay under ~2s.
            with anyio.move_on_after(1.5):
                try:
                    await http_client.aclose()
                except Exception:  # noqa: BLE001
                    pass


async def run_hosted_bridge(
    remote_url: str,
    *,
    storage: FileTokenStorage | None = None,
    redirect_handler: Callable[[str], Awaitable[None]] | None = None,
    callback_host: str = DEFAULT_CALLBACK_HOST,
    callback_port: int = 0,
    oauth_timeout: float = 300.0,
) -> None:
    """Legacy stdio ↔ remote MCP bridge with browser OAuth (tests / advanced use)."""
    remote_url = _validate_remote_url(remote_url)

    token_storage = storage if storage is not None else FileTokenStorage()
    callback = OAuthCallbackServer(host=callback_host, port=callback_port)
    redirect_uri = callback.start()
    await ensure_client_info_matches_redirect(token_storage, redirect_uri)
    _eprint(f"Connecting to hosted MCP at {remote_url}")
    _eprint(f"OAuth callback listening on {redirect_uri}")

    async def callback_handler() -> tuple[str, str | None]:
        _eprint("Waiting for browser authorization…")
        return await anyio.to_thread.run_sync(callback.wait_for_callback, oauth_timeout)

    oauth = build_oauth_provider(
        remote_url,
        redirect_uri=redirect_uri,
        storage=token_storage,
        redirect_handler=redirect_handler or default_redirect_handler,
        callback_handler=callback_handler,
        timeout=oauth_timeout,
    )

    try:
        async with create_mcp_http_client(auth=oauth) as http_client:
            await _relay_stdio_to_http(remote_url, http_client)
    except BridgeError:
        raise
    except httpx.HTTPError as exc:
        raise BridgeError(f"HTTP error talking to hosted MCP ({remote_url}): {exc}") from exc
    except BaseException as exc:
        # anyio task groups may wrap the first failure in ExceptionGroup (3.11+).
        nested = getattr(exc, "exceptions", None)
        if nested:
            for item in nested:
                if isinstance(item, BridgeError):
                    raise item from exc
        raise
    finally:
        callback.stop()


def pick_free_port(host: str = DEFAULT_CALLBACK_HOST) -> int:
    """Return an unused TCP port on ``host`` (helper for tests)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])
