"""PDF CTA eyebrow must say NEXT STEPS (not BOOK A FIX)."""

from __future__ import annotations

import inspect
from pathlib import Path

from pypdf import PdfReader

from aws_diagnostics_mcp.tools import report_pdf
from aws_diagnostics_mcp.tools.report_pdf import build_pdf
from aws_diagnostics_mcp.untrusted import sanitize_finding_fields, sanitize_untrusted


def test_pdf_source_uses_next_steps_constant() -> None:
    source = inspect.getsource(report_pdf)
    assert "BOOK A FIX" not in source
    assert "ONESEVEN TECH   ·   NEXT STEPS" in source
    assert "Book a call to fix the findings   →" in source
    assert "Review Your Findings   →" not in source


def test_pdf_cta_uses_next_steps_not_book_a_fix(tmp_path: Path) -> None:
    from aws_diagnostics_mcp.tools.report_pdf import build_detailed_pdf
    from aws_diagnostics_mcp.untrusted import UNTRUSTED_DATA_NOTICE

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
    build_pdf(rep, "https://www.oneseventech.com/book-a-call", out)
    text = "\n".join((page.extract_text() or "") for page in PdfReader(str(out)).pages)
    assert "BOOK A FIX" not in text
    assert "NEXT STEPS" in text
    assert "Book a call to fix the findings" in text
    assert "Review Your Findings" not in text
    assert "oneseventech.com/book-a-call" in text
    # Executive brief omits the visible untrusted-data notice (handling stays in code).
    assert "untrusted data" not in text.lower()
    assert "AWS-derived" not in text
    assert "untrusted:" not in text.lower()
    # Detailed engineer PDF still carries the single plain notice.
    detailed = tmp_path / "detailed.pdf"
    build_detailed_pdf(rep, "https://www.oneseventech.com/book-a-call", detailed)
    dtext = "\n".join((page.extract_text() or "") for page in PdfReader(str(detailed)).pages)
    assert "untrusted data" in dtext.lower()
    assert dtext.lower().count("untrusted data") == 1
    assert "AWS-derived" in dtext or UNTRUSTED_DATA_NOTICE.split("—")[0].strip() in dtext


def test_pdf_does_not_show_markdown_backslash_escapes(tmp_path: Path) -> None:
    """PDF/HTML path must escape for HTML, not leave Markdown backslashes visible."""
    resource = sanitize_untrusted("<script>alert(1)</script>")
    finding = sanitize_finding_fields(
        {
            "id": "sec-s3-public-evil",
            "severity": "critical",
            "title": f"Public S3 bucket {resource}",
            "detail": resource,
            "recommendation": f"Lock down {resource}",
            "resource": resource,
            "region": "us-east-1",
            "category": "public_storage",
        }
    )
    # Customer-facing fields are plain (no untrusted: label, no MD backslashes).
    assert "\\" not in finding["title"]
    assert "untrusted:" not in finding["title"].lower()
    assert "<script>" not in finding["title"].lower()
    rep = {
        "generated_at": "2026-03-24T00:00:00+00:00",
        "generator": "OneSeven Tech AWS Diagnostics MCP",
        "account_hash": "abc123",
        "tools_run": ["security_scanner"],
        "inventory_summary": {"counts": {}},
        "spend": {},
        "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        "top_gap_categories": ["public_storage"],
        "estimated_monthly_savings_usd": 0,
        "estimated_annual_savings_usd": 0,
        "findings": [finding],
        "remediation_roadmap": [],
        "errors": [],
    }
    out = tmp_path / "report-escapes.pdf"
    build_pdf(rep, "https://www.oneseventech.com/book-a-call", out)
    reader = PdfReader(str(out))
    text = "\n".join((page.extract_text() or "") for page in reader.pages)
    # Executive brief uses plain-English leadership titles (no raw bucket names).
    assert "Public cloud storage" in text or "public" in text.lower()
    assert "oneseven-evil" not in text  # hostile resource name scrubbed from titles
    # Markdown backslashes must not appear; readers should see normal punctuation.
    assert "\\<" not in text
    assert "\\>" not in text
    assert "\\(" not in text
    assert "\\)" not in text
    # ReportLab still rendered (hostile markup was HTML-escaped before Paragraph).
    assert len(reader.pages) >= 1
    assert "NEXT STEPS" in text
    # Priority action is category-mapped leadership copy (not the raw recommendation).
    assert "public access" in text.lower() or "storage" in text.lower()
