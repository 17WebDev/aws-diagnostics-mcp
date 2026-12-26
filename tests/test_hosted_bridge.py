"""Hosted stdio↔HTTP OAuth bridge helpers and error handling."""

from __future__ import annotations

import asyncio
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import urlencode
from urllib.request import urlopen

import anyio
import httpx
import pytest
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.shared.message import SessionMessage
from mcp.types import JSONRPCMessage, JSONRPCNotification, JSONRPCRequest
from pydantic import AnyUrl

from aws_diagnostics_mcp.hosted_bridge import (
    BridgeError,
    OAuthCallbackServer,
    build_oauth_provider,
    ensure_client_info_matches_redirect,
    forward_session_messages,
    pick_free_port,
    run_hosted_bridge,
)
from aws_diagnostics_mcp.token_store import FileTokenStorage


def test_pick_free_port():
    port = pick_free_port()
    assert isinstance(port, int)
    assert 0 < port < 65536


def test_callback_server_captures_code_and_state():
    server = OAuthCallbackServer(port=0)
    redirect = server.start()
    assert redirect.startswith("http://127.0.0.1:")
    assert redirect.endswith("/callback")

    code = "auth-code-xyz"
    state = "state-abc"
    url = f"{redirect}?{urlencode({'code': code, 'state': state})}"

    def _hit() -> None:
        with urlopen(url, timeout=5) as resp:  # noqa: S310 - loopback only
            body = resp.read()
            assert b"successful" in body.lower() or b"Authorization successful" in body

    threading.Thread(target=_hit, daemon=True).start()
    got_code, got_state = server.wait_for_callback(timeout=5)
    assert got_code == code
    assert got_state == state
    server.stop()


def test_callback_server_surfaces_oauth_error():
    server = OAuthCallbackServer(port=0)
    redirect = server.start()
    url = f"{redirect}?{urlencode({'error': 'access_denied', 'error_description': 'nope'})}"

    def _hit() -> None:
        try:
            urlopen(url, timeout=5)  # noqa: S310
        except Exception:
            pass

    threading.Thread(target=_hit, daemon=True).start()
    with pytest.raises(BridgeError, match="access_denied|nope"):
        server.wait_for_callback(timeout=5)
    server.stop()


def test_callback_server_timeout():
    server = OAuthCallbackServer(port=0)
    server.start()
    with pytest.raises(BridgeError, match="Timed out"):
        server.wait_for_callback(timeout=0.2)
    server.stop()


def test_forward_session_messages_copies_and_raises_on_exception():
    async def _ok() -> None:
        send_a, recv_a = anyio.create_memory_object_stream[SessionMessage | Exception](8)
        send_b, recv_b = anyio.create_memory_object_stream[SessionMessage](8)
        msg = SessionMessage(
            JSONRPCMessage(JSONRPCNotification(jsonrpc="2.0", method="notifications/initialized"))
        )
        await send_a.send(msg)
        await send_a.aclose()
        await forward_session_messages(recv_a, send_b, label="test")
        out = await recv_b.receive()
        assert out.message.root.method == "notifications/initialized"  # type: ignore[union-attr]
        await send_b.aclose()
        await recv_b.aclose()

    asyncio.run(_ok())

    async def _err() -> None:
        send_a, recv_a = anyio.create_memory_object_stream[SessionMessage | Exception](8)
        send_b, recv_b = anyio.create_memory_object_stream[SessionMessage](8)
        await send_a.send(RuntimeError("boom"))
        await send_a.aclose()
        with pytest.raises(BridgeError, match="transport error"):
            await forward_session_messages(recv_a, send_b, label="bad")
        await send_b.aclose()
        await recv_b.aclose()

    asyncio.run(_err())


def test_ensure_client_info_matches_redirect(tmp_path: Path):
    async def _run() -> None:
        store = FileTokenStorage(tmp_path / "tokens.json")
        await store.set_client_info(
            OAuthClientInformationFull(
                client_id="cid",
                redirect_uris=[AnyUrl("http://127.0.0.1:1111/callback")],
                grant_types=["authorization_code"],
                response_types=["code"],
                token_endpoint_auth_method="none",
            )
        )
        await store.set_tokens(OAuthToken(access_token="t", token_type="Bearer"))
        await ensure_client_info_matches_redirect(store, "http://127.0.0.1:2222/callback")
        assert await store.get_client_info() is None
        assert (await store.get_tokens()).access_token == "t"  # type: ignore[union-attr]

        # Matching URI keeps client info.
        await store.set_client_info(
            OAuthClientInformationFull(
                client_id="cid2",
                redirect_uris=[AnyUrl("http://127.0.0.1:2222/callback")],
                grant_types=["authorization_code"],
                response_types=["code"],
                token_endpoint_auth_method="none",
            )
        )
        await ensure_client_info_matches_redirect(store, "http://127.0.0.1:2222/callback")
        info = await store.get_client_info()
        assert info is not None and info.client_id == "cid2"

    asyncio.run(_run())


def test_build_oauth_provider_metadata():
    store = FileTokenStorage(Path("/tmp/unused-aws-diag-tokens.json"))  # noqa: S108 - not written in this test

    async def _redirect(_url: str) -> None:
        return None

    async def _callback() -> tuple[str, str | None]:
        return "code", "state"

    provider = build_oauth_provider(
        "https://mcp.oneseventech.com/mcp",
        redirect_uri="http://127.0.0.1:8765/callback",
        storage=store,
        redirect_handler=_redirect,
        callback_handler=_callback,
    )
    assert provider.context.server_url == "https://mcp.oneseventech.com/mcp"
    assert str(provider.context.client_metadata.redirect_uris[0]) == "http://127.0.0.1:8765/callback"
    assert provider.context.client_metadata.token_endpoint_auth_method == "none"
    assert provider.context.client_metadata.scope == "mcp"


@pytest.mark.parametrize(
    "url",
    ["", "not-a-url", "ftp://example.com/mcp", "https://"],
)
def test_run_hosted_bridge_rejects_bad_urls(url: str):
    async def _run() -> None:
        with pytest.raises(BridgeError):
            await run_hosted_bridge(url)

    asyncio.run(_run())


def test_run_hosted_bridge_wires_stdio_and_http(tmp_path: Path):
    """Smoke-test that the bridge opens stdio + HTTP clients and forwards one message."""

    async def _run() -> None:
        store = FileTokenStorage(tmp_path / "tok.json")
        await store.set_tokens(OAuthToken(access_token="cached", token_type="Bearer", expires_in=99999))

        stdio_send, stdio_recv = anyio.create_memory_object_stream[SessionMessage | Exception](8)
        stdio_out_send, stdio_out_recv = anyio.create_memory_object_stream[SessionMessage](8)
        _http_send, http_recv = anyio.create_memory_object_stream[SessionMessage | Exception](8)
        http_out_send, http_out_recv = anyio.create_memory_object_stream[SessionMessage](8)

        @asynccontextmanager
        async def fake_stdio():
            yield (stdio_recv, stdio_out_send)

        @asynccontextmanager
        async def fake_http(url: str, *, http_client: Any = None, terminate_on_close: bool = True):
            assert url == "https://mcp.oneseventech.com/mcp"
            yield (http_recv, http_out_send, lambda: "sid")

        class FakeHttpClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        msg = SessionMessage(
            JSONRPCMessage(JSONRPCRequest(jsonrpc="2.0", id=1, method="initialize", params={}))
        )

        async def bridge() -> None:
            await run_hosted_bridge(
                "https://mcp.oneseventech.com/mcp",
                storage=store,
                redirect_handler=AsyncMock(),
            )

        async def drive() -> None:
            await anyio.sleep(0.05)
            await stdio_send.send(msg)
            await stdio_send.aclose()

        with patch("aws_diagnostics_mcp.hosted_bridge.stdio_server", fake_stdio):
            with patch("aws_diagnostics_mcp.hosted_bridge.streamable_http_client", fake_http):
                with patch(
                    "aws_diagnostics_mcp.hosted_bridge.create_mcp_http_client",
                    return_value=FakeHttpClient(),
                ):
                    with patch(
                        "aws_diagnostics_mcp.hosted_bridge.build_oauth_provider",
                        return_value=MagicMock(),
                    ):
                        async with anyio.create_task_group() as tg:
                            tg.start_soon(bridge)
                            tg.start_soon(drive)

        forwarded = http_out_recv.receive_nowait()
        assert forwarded.message.root.method == "initialize"  # type: ignore[union-attr]
        await stdio_out_recv.aclose()
        await http_out_recv.aclose()
        await _http_send.aclose()

    asyncio.run(_run())


def test_run_hosted_bridge_maps_httpx_errors(tmp_path: Path):
    async def _run() -> None:
        store = FileTokenStorage(tmp_path / "tok.json")

        class BoomClient:
            async def __aenter__(self):
                raise httpx.ConnectError("refused")

            async def __aexit__(self, *exc):
                return False

        with patch("aws_diagnostics_mcp.hosted_bridge.create_mcp_http_client", return_value=BoomClient()):
            with patch("aws_diagnostics_mcp.hosted_bridge.build_oauth_provider", return_value=MagicMock()):
                with pytest.raises(BridgeError, match="HTTP error"):
                    await run_hosted_bridge(
                        "https://mcp.oneseventech.com/mcp",
                        storage=store,
                        redirect_handler=AsyncMock(),
                    )

    asyncio.run(_run())
