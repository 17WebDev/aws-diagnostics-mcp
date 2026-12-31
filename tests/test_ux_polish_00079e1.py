"""UX polish after 00079e1: dashboard escapes, isError, incomplete notice, error truncation."""

from __future__ import annotations

import asyncio
import re

import pytest
from botocore.exceptions import ParamValidationError
from mcp.shared.exceptions import McpError
from mcp.types import ErrorData

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
from aws_diagnostics_mcp.tools import report
from aws_diagnostics_mcp.ui import load_dashboard_html
from aws_diagnostics_mcp.untrusted import (
    UNTRUSTED_MARKER,
    format_untrusted_plain,
    sanitize_finding_text,
    sanitize_untrusted,
)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    state.reset_sessions_for_tests()
    yield
    state.reset_sessions_for_tests()


def test_dashboard_unescapes_markdown_then_html_escapes() -> None:
    html = load_dashboard_html()
    assert "function unescapeMd" in html
    assert "function escText" in html
    assert "function stripUntrustedMarker" in html
    assert 'replace(/"/g, "&quot;")' in html
    assert re.search(r"escText\s*\(\s*f\.title", html)
    assert re.search(r"escText\s*\(\s*f\.region", html)
    assert re.search(r"escText\s*\(\s*data\.error", html)
    # Ordinary SG title may still carry legacy markers/escapes from older payloads.
    marked = sanitize_untrusted("web-frontend-sg")
    assert marked.startswith(UNTRUSTED_MARKER)
    title = sanitize_finding_text(
        f"Security group untrusted:sg-1 ({marked}) open to 0.0.0.0/0 on ports [22]"
    )
    assert "\\(" in title and "\\[" in title

    def esc_text(value: str) -> str:
        unescaped = format_untrusted_plain(value)
        return (
            unescaped.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#39;")
        )

    out = esc_text(title)
    assert "\\(" not in out and "\\[" not in out
    assert "(web-frontend-sg)" in out
    assert "[22]" in out
    assert UNTRUSTED_MARKER not in out
    hostile = 'click <script>x</script> say "hi"'
    escaped = esc_text(hostile)
    assert "<script>" not in escaped
    # format_untrusted_plain strips angle brackets before HTML escaping
    assert "script" in escaped and "x" in escaped
    assert "&quot;hi&quot;" in escaped


def test_tool_wrapper_sets_is_error_true(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp import server

    monkeypatch.setattr(server, "registration_gate_enabled", lambda: False)

    def boom_security_scanner():
        raise ParamValidationError(report="Invalid bucket: bad")

    boom_security_scanner.__name__ = "security_scanner"
    wrapped = server._bind_session(boom_security_scanner)
    result = asyncio.run(wrapped())
    assert getattr(result, "isError", None) is True
    sc = result.structuredContent or {}
    assert sc.get("error")
    assert UNTRUSTED_MARKER in str(sc.get("error")) or "ParamValidationError" in str(sc.get("error"))


def test_tool_wrapper_passes_through_mcp_error_and_session_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp import server

    monkeypatch.setattr(server, "registration_gate_enabled", lambda: False)

    def raise_mcp():
        raise McpError(ErrorData(code=-32000, message="boom"))

    raise_mcp.__name__ = "security_scanner"
    wrapped = server._bind_session(raise_mcp)
    with pytest.raises(McpError):
        asyncio.run(wrapped())

    def raise_denied():
        raise state.SessionAccessDenied("session hijack")

    raise_denied.__name__ = "security_scanner"
    wrapped2 = server._bind_session(raise_denied)
    with pytest.raises(state.SessionAccessDenied):
        asyncio.run(wrapped2())


def test_incomplete_scan_not_presented_as_clean() -> None:
    data = {
        "findings": [],
        "findings_count": 0,
        "errors": ["untrusted:AccessDenied", "untrusted:Throttle"],
        "critical_issues": 0,
        "public_storage_buckets": 0,
        "open_network_rules": 0,
    }
    md = present.markdown_for("security", data)
    assert "No findings" not in md
    assert "Some checks could not be completed (2 errors)" in md
    sc = present.build_structured_content("security", data)
    assert sc["kpis"]["total_findings"] == 0  # counts unchanged
    assert len(sc.get("errors") or []) == 2

    html = load_dashboard_html()
    assert "Some checks could not be completed" in html
    assert "incompleteNotice" in html
    assert "function errorCount" in html

    # With findings + errors: still show notice, keep counts
    data2 = {
        "findings": [
            {
                "severity": "high",
                "title": f"SG {sanitize_untrusted('web-frontend-sg')}",
                "region": "us-east-1",
            }
        ],
        "errors": ["untrusted:AccessDenied"],
        "critical_issues": 0,
        "public_storage_buckets": 0,
        "open_network_rules": 1,
    }
    md2 = present.markdown_for("security", data2)
    assert "Some checks could not be completed (1 error)" in md2
    assert "No findings" not in md2


def test_build_report_errors_total_and_truncated_flag() -> None:
    state.set_current_session("local-stdio")
    state.RESULTS.clear()
    state.INVENTORY.clear()
    state.INVENTORY.update({"account_hash": "abc", "counts": {}})

    tr = ToolResult(tool="security_scanner")
    for i in range(205):
        tr.errors.append(f"err-{i}")
    tr.findings.append(
        Finding(
            id="sec-test",
            tool="security_scanner",
            severity=Severity.LOW,
            category="test",
            title="t",
            detail="d",
        )
    )
    state.save_result(tr)

    rep = report.build_report()
    assert "errors" in rep
    assert len(rep["errors"]) == 200
    assert rep["errors_total"] == 205
    assert rep["errors_truncated"] is True

    # Under the limit: truncated false, total matches list length
    state.RESULTS.clear()
    tr2 = ToolResult(tool="security_scanner")
    tr2.errors.extend([f"e-{i}" for i in range(3)])
    state.save_result(tr2)
    rep2 = report.build_report()
    assert len(rep2["errors"]) == 3
    assert rep2["errors_total"] == 3
    assert rep2["errors_truncated"] is False
