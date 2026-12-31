"""Shared pytest fixtures."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _restore_register_tool_after_http_tests():
    """Hosted HTTP startup may remove ``register`` from the shared FastMCP."""
    yield
    from aws_diagnostics_mcp.server import restore_register_tool

    restore_register_tool()
