"""In-process scan state shared by the five tools.

State lives only in memory for the life of the MCP server process. It is never
written to disk or sent anywhere unless the user explicitly opts in to lead
capture, and even then only the aggregate summary is sent.
"""

from __future__ import annotations

from typing import Any

from .models import Finding, ToolResult

RESULTS: dict[str, ToolResult] = {}
INVENTORY: dict[str, Any] = {}


def save_result(result: ToolResult) -> None:
    RESULTS[result.tool] = result


def all_findings() -> list[Finding]:
    out: list[Finding] = []
    for res in RESULTS.values():
        out.extend(res.findings)
    return out
