"""Regression tests for Streamable HTTP Host header / DNS-rebinding settings."""

from __future__ import annotations

import os

import pytest
from mcp.server.fastmcp import FastMCP
from starlette.testclient import TestClient

from aws_diagnostics_mcp.server import transport_security_settings


INITIALIZE_PAYLOAD = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "host-header-regression", "version": "0.0.1"},
    },
}

REMOTE_HOST = "aws-diagnostics-mcp.onrender.com"


@pytest.fixture(autouse=True)
def _clear_security_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv("MCP_ALLOWED_HOSTS", raising=False)


def test_transport_security_defaults_to_none_for_local_stdio() -> None:
    assert transport_security_settings() is None


def test_transport_security_disables_protection_in_remote_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    settings = transport_security_settings()
    assert settings is not None
    assert settings.enable_dns_rebinding_protection is False


def test_transport_security_allowlists_hosts_when_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "aws-diagnostics-mcp.onrender.com,example.com:*")
    settings = transport_security_settings()
    assert settings is not None
    assert settings.enable_dns_rebinding_protection is True
    assert "aws-diagnostics-mcp.onrender.com" in settings.allowed_hosts
    assert "example.com:*" in settings.allowed_hosts
    assert "localhost:*" in settings.allowed_hosts
    assert "127.0.0.1:*" in settings.allowed_hosts


def test_remote_mode_accepts_render_host_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /mcp with a cloud Host must return 200 when MCP_REMOTE_MODE=1 (not 421)."""
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    mcp = FastMCP(
        "host-header-regression",
        transport_security=transport_security_settings(),
        streamable_http_path="/mcp",
    )
    app = mcp.streamable_http_app()

    with TestClient(app) as client:
        response = client.post(
            f"http://{REMOTE_HOST}/mcp",
            json=INITIALIZE_PAYLOAD,
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
        )

    assert response.status_code == 200, response.text
    assert "Invalid Host header" not in response.text
