"""Executive brief PDF: leadership layout, branding, and page budget."""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pypdf import PdfReader

from aws_diagnostics_mcp import state
from aws_diagnostics_mcp.tools import (
    config_drift_checker,
    connect_and_inventory,
    cost_analyzer,
    report_generator,
    security_scanner,
)
from aws_diagnostics_mcp.tools import report_pdf
from aws_diagnostics_mcp.tools.report_pdf import (
    build_detailed_pdf,
    build_pdf,
    _headline_verdict,
    _priority_actions,
    _risk_grade,
    _top_risks,
)


def _demo_report(tmp_path: Path, monkeypatch) -> tuple[dict, Path]:
    # Avoid remote-mode delivery from earlier tests (no local files.pdf).
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    config_drift_checker()
    out = report_generator(output_dir=str(tmp_path), formats=["pdf"])
    # Prefer on-disk path; fall back to rendering the executive PDF directly.
    files = out.get("files") or {}
    if files.get("pdf"):
        pdf = Path(files["pdf"])
    else:
        from aws_diagnostics_mcp.tools import report as report_mod

        pdf = tmp_path / "executive.pdf"
        build_pdf(report_mod.build_report(), out["cta"]["url"], pdf)
    return out, pdf


def test_executive_pdf_is_one_or_two_pages_with_leadership_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, pdf = _demo_report(tmp_path, monkeypatch)
    assert pdf.stat().st_size > 1000
    reader = PdfReader(str(pdf))
    assert 1 <= len(reader.pages) <= 2
    text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "Executive Brief" in text
    assert "OneSeven Tech" in text
    assert "CRITICAL ATTENTION" in text or "Action needed" in text
    assert "Top risks for leadership" in text or "Priority actions" in text
    assert "Priority actions" in text
    assert "$298" in text or "waste" in text.lower() or "Estimated" in text or "EST. MONTHLY" in text
    assert "oneseventech.com/book-a-call" in text
    assert "Review Your Findings" in text
    assert "NEXT STEPS" in text
    # Not the old multi-page engineer dump
    assert "Findings by severity" not in text
    assert "Prioritized remediation roadmap" not in text
    assert out["cta"]["url"].startswith("https://www.oneseventech.com/book-a-call")


def test_executive_helpers_pick_top_risks_and_actions() -> None:
    findings = [
        {
            "severity": "critical",
            "title": "[DEMO] Public S3 bucket demo",
            "category": "public_storage",
            "recommendation": "Enable Block Public Access.",
            "estimated_monthly_savings_usd": 0,
        },
        {
            "severity": "high",
            "title": "Idle EC2",
            "category": "idle_compute",
            "recommendation": "Stop or right-size the instance.",
            "estimated_monthly_savings_usd": 120,
        },
        {
            "severity": "medium",
            "title": "Missing tags",
            "category": "tagging",
            "recommendation": "Add Owner tags.",
            "estimated_monthly_savings_usd": 0,
        },
    ]
    risks = _top_risks(findings, limit=3)
    assert len(risks) == 3
    assert risks[0]["severity"] == "critical"
    assert "Public S3" in risks[0]["title"]
    assert "regulatory" in risks[0]["impact"].lower() or "trust" in risks[0]["impact"].lower()
    assert risks[1]["waste"] == 120
    actions = _priority_actions({"remediation_roadmap": []}, findings, limit=3)
    assert actions[0].startswith("Enable Block Public Access")
    grade = _risk_grade({"critical": 1, "high": 0, "medium": 0, "low": 0}, incomplete=False)
    assert grade["grade"] == "F"
    verdict = _headline_verdict(
        {"severity_counts": {"critical": 1, "high": 0}, "findings": findings, "errors_total": 0},
        grade,
        120.0,
    )
    assert "Action needed" in verdict
    assert "$120" in verdict


def test_executive_incomplete_scan_does_not_claim_clean(tmp_path: Path) -> None:
    from aws_diagnostics_mcp.models import ToolResult
    from aws_diagnostics_mcp.untrusted import sanitize_error_text

    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.INVENTORY.clear()
    state.RESULTS.clear()
    state.INVENTORY.update({"account_hash": "abc", "counts": {}})
    tr = ToolResult(tool="security_scanner")
    for i in range(5):
        tr.errors.append(sanitize_error_text(f"AccessDenied-{i}"))
    state.save_result(tr)
    from aws_diagnostics_mcp.tools import report as report_mod

    incomplete = report_mod.build_report()
    out = tmp_path / "incomplete-exec.pdf"
    build_pdf(incomplete, "https://www.oneseventech.com/book-a-call", out)
    text = "\n".join((p.extract_text() or "") for p in PdfReader(str(out)).pages)
    assert "could not be completed" in text or "incomplete" in text.lower()
    assert "clean account" in text.lower() or "Incomplete" in text
    assert "identified no findings" not in text.lower()


def test_detailed_pdf_still_available_for_engineers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detailed multi-page PDF remains as build_detailed_pdf (format isolation from #29)."""
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    from aws_diagnostics_mcp.tools import report as report_mod

    rep = report_mod.build_report()
    out = tmp_path / "detailed.pdf"
    build_detailed_pdf(rep, "https://www.oneseventech.com/book-a-call", out)
    text = "\n".join((p.extract_text() or "") for p in PdfReader(str(out)).pages)
    assert "Findings by severity" in text
    assert len(PdfReader(str(out)).pages) >= 2


def test_pdf_source_points_at_book_a_call() -> None:
    source = inspect.getsource(report_pdf)
    assert "oneseventech.com/book-a-call" in source
    assert "BOOK A FIX" not in source
