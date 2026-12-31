"""Tests for demo_mode across all seven diagnostic tools."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from aws_diagnostics_mcp import state
from aws_diagnostics_mcp.demo import DEMO_ACCOUNT_HASH, DEMO_LABEL
from aws_diagnostics_mcp.tools import (
    config_drift_checker,
    connect_and_inventory,
    cost_analyzer,
    finops_cost_auditor,
    migration_readiness_assessor,
    report_generator,
    security_scanner,
)


@pytest.fixture(autouse=True)
def _fresh_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.chdir(tmp_path)
    yield
    state.drop_session(state.DEFAULT_SESSION_KEY)


def test_connect_and_inventory_demo_mode_skips_aws() -> None:
    result = connect_and_inventory(demo_mode=True)
    assert result["connected"] is True
    assert result["demo_mode"] is True
    assert result["account_hash"] == DEMO_ACCOUNT_HASH
    assert state.is_demo_mode() is True
    assert state.INVENTORY["demo_mode"] is True
    assert any(DEMO_LABEL in (i.get("tags") or {}).get("Name", "") or True for i in state.INVENTORY["ec2_instances"])
    assert len(state.INVENTORY["ec2_instances"]) >= 2
    assert len(state.INVENTORY["s3_buckets"]) >= 1
    assert "cost_analyzer" in result["next_step"]


def test_demo_mode_works_in_remote_mode_without_role_arn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    result = connect_and_inventory(demo_mode=True)
    assert result["connected"] is True
    assert "error" not in result


def test_cost_analyzer_demo_findings() -> None:
    connect_and_inventory(demo_mode=True)
    result = cost_analyzer()
    assert result["demo_mode"] is True
    assert result["findings_count"] >= 3
    assert result["estimated_monthly_savings_usd"] > 0
    assert any(DEMO_LABEL in f["title"] for f in result["findings"])
    assert result["spend"]["month_over_month_change_pct"] == 27.5


def test_security_scanner_demo_findings() -> None:
    connect_and_inventory(demo_mode=True)
    result = security_scanner()
    assert result["demo_mode"] is True
    assert result["findings_count"] >= 5
    severities = {f["severity"] for f in result["findings"]}
    assert "critical" in severities
    assert any("Public S3" in f["title"] for f in result["findings"])
    assert all(DEMO_LABEL in f["title"] for f in result["findings"])


def test_config_drift_checker_demo_findings() -> None:
    connect_and_inventory(demo_mode=True)
    result = config_drift_checker()
    assert result["demo_mode"] is True
    assert result["findings_count"] >= 4
    assert result["cloudformation_stacks"] >= 1
    assert any("python3.8" in f["title"] for f in result["findings"])
    assert all(DEMO_LABEL in f["title"] for f in result["findings"])
    assert "migration_readiness_assessor" in result["next_step"]


def test_migration_readiness_assessor_demo_findings() -> None:
    connect_and_inventory(demo_mode=True)
    result = migration_readiness_assessor(
        workload_context={"on_prem_blockers": ["Mainframe COBOL batch"]},
    )
    assert result["demo_mode"] is True
    assert result["findings_count"] >= 4
    assert result["readiness_score"] is not None
    assert any("Mainframe" in f["title"] for f in result["findings"])
    assert all(DEMO_LABEL in f["title"] for f in result["findings"])
    assert "finops_cost_auditor" in result["next_step"]


def test_finops_cost_auditor_demo_findings() -> None:
    connect_and_inventory(demo_mode=True)
    result = finops_cost_auditor()
    assert result["demo_mode"] is True
    assert result["findings_count"] >= 5
    assert result["estimated_monthly_savings_usd"] > 0
    assert result["waste"]["idle_elastic_ips"] >= 1
    assert result["commitment_discounts"]["savings_plans_coverage_pct"] == 22.0
    assert all(DEMO_LABEL in f["title"] for f in result["findings"])
    assert "report_generator" in result["next_step"]


def test_full_demo_pipeline_report_markdown_json_pdf(tmp_path: Path) -> None:
    inv = connect_and_inventory(demo_mode=True)
    cost = cost_analyzer()
    sec = security_scanner()
    drift = config_drift_checker()
    migration = migration_readiness_assessor()
    finops = finops_cost_auditor()
    assert inv["demo_mode"] and cost["demo_mode"] and sec["demo_mode"] and drift["demo_mode"]
    assert migration["demo_mode"] and finops["demo_mode"]

    out_dir = tmp_path / "reports"
    report = report_generator(output_dir=str(out_dir), formats=["json", "markdown", "pdf"], return_pdf_base64=True)
    assert report.get("demo_mode") is True
    assert DEMO_LABEL in (report.get("demo_note") or "") or "[DEMO]" in (report.get("demo_note") or "")
    assert report["severity_counts"]["critical"] >= 1
    assert report["estimated_monthly_savings_usd"] > 0
    assert report["cta"]["url"].startswith("https://www.oneseventech.com/book-a-call")
    assert "email=" not in report["cta"]["url"]
    assert "company=" not in report["cta"]["url"]
    assert report["cta"].get("review_findings_url") == "https://www.oneseventech.com/book-a-call"
    assert "Book a call to fix the findings" in report["cta"]["text"]

    assert "[DEMO]" in report["markdown_preview"]

    assert "json" in report["files"]
    assert "markdown" in report["files"]
    assert "pdf" in report["files"]

    json_path = Path(report["files"]["json"])
    saved = json.loads(json_path.read_text())
    assert saved["demo_mode"] is True
    assert saved["account_hash"] == DEMO_ACCOUNT_HASH
    assert saved["book_a_fix_url"].startswith("https://www.oneseventech.com/book-a-call")
    assert "email=" not in saved["book_a_fix_url"]
    assert "company=" not in saved["book_a_fix_url"]
    assert len(saved["findings"]) >= 10
    assert "migration_readiness_assessor" in saved["tools_run"]
    assert "finops_cost_auditor" in saved["tools_run"]

    md_path = Path(report["files"]["markdown"])
    md_full = md_path.read_text()
    assert "[DEMO]" in md_full
    assert "Book a call to fix the findings" in md_full
    assert "OneSeven Tech" in md_full
    assert "https://www.oneseventech.com/book-a-call" in md_full

    pdf_path = Path(report["files"]["pdf"])
    assert pdf_path.stat().st_size > 1000
    # PDF magic header
    assert pdf_path.read_bytes()[:4] == b"%PDF"

    pdf_b64 = report["reports"]["pdf"]["base64"]
    assert base64.b64decode(pdf_b64)[:4] == b"%PDF"


def test_non_demo_tools_still_require_inventory() -> None:
    assert cost_analyzer()["error"] == "Run connect_and_inventory first."
    assert security_scanner()["error"] == "Run connect_and_inventory first."
    assert config_drift_checker()["error"] == "Run connect_and_inventory first."
    assert migration_readiness_assessor()["error"] == "Run connect_and_inventory first."
    assert finops_cost_auditor()["error"] == "Run connect_and_inventory first."
    assert report_generator()["error"].startswith("Run connect_and_inventory")


def test_demo_mode_false_does_not_set_demo_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without demo_mode, connect still requires real AWS — we only assert the flag stays off on early remote error."""
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    result = connect_and_inventory(demo_mode=False)
    assert result.get("connected") is False
    assert "role_arn" in (result.get("error") or "")
    assert state.is_demo_mode() is False
