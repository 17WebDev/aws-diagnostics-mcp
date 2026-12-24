"""PDF CTA eyebrow must say NEXT STEPS (not BOOK A FIX)."""

from __future__ import annotations

import inspect
from pathlib import Path

from pypdf import PdfReader

from aws_diagnostics_mcp.tools import report_pdf
from aws_diagnostics_mcp.tools.report_pdf import build_pdf


def test_pdf_source_uses_next_steps_constant() -> None:
    source = inspect.getsource(report_pdf)
    assert "BOOK A FIX" not in source
    assert "ONESEVEN TECH   ·   NEXT STEPS" in source
    assert "Review Your Findings   →" in source


def test_pdf_cta_uses_next_steps_not_book_a_fix(tmp_path: Path) -> None:
    rep = {
        "generated_at": "2026-03-24T00:00:00+00:00",
        "generator": "OneSeven Tech AWS Diagnostics MCP",
        "account_hash": "abc123",
        "tools_run": ["connect_and_inventory"],
        "inventory_summary": {"counts": {"ec2_instances": 1}},
        "spend": {},
        "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "top_gap_categories": [],
        "estimated_monthly_savings_usd": 0,
        "estimated_annual_savings_usd": 0,
        "findings": [],
        "remediation_roadmap": [],
        "errors": [],
    }
    out = tmp_path / "report.pdf"
    build_pdf(rep, "https://www.oneseventech.com/call", out)
    text = "\n".join((page.extract_text() or "") for page in PdfReader(str(out)).pages)
    assert "BOOK A FIX" not in text
    assert "NEXT STEPS" in text
    assert "Review Your Findings" in text
    assert "oneseventech.com/call" in text
