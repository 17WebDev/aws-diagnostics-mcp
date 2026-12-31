"""Remediation fields on every finding type, plus present/report surfacing."""

from __future__ import annotations

from pathlib import Path

import pytest

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.models import Finding, Severity
from aws_diagnostics_mcp.remediation import (
    ALL_FINDING_TYPE_KEYS,
    BOOK_A_CALL_URL,
    CHECK_FIRST,
    FIX_COMMANDS_LABEL,
    PARTNER_FINDER_URL,
    REMEDIATION_BY_TYPE,
    REMEDIATION_SECTION_FOOTER,
    build_remediation_fields,
    resolve_finding_type_key,
    safe_cli_token,
)
from aws_diagnostics_mcp.tools import (
    config_drift_checker,
    connect_and_inventory,
    cost_analyzer,
    finops_cost_auditor,
    migration_readiness_assessor,
    report_generator,
    security_scanner,
)
from aws_diagnostics_mcp.tools import report as report_mod


@pytest.fixture(autouse=True)
def _fresh_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.chdir(tmp_path)
    yield
    state.drop_session(state.DEFAULT_SESSION_KEY)


def test_all_catalog_types_have_why_and_steps() -> None:
    assert len(ALL_FINDING_TYPE_KEYS) >= 40
    for key in ALL_FINDING_TYPE_KEYS:
        tmpl = REMEDIATION_BY_TYPE[key]
        assert tmpl.why_it_matters.strip(), key
        assert tmpl.fix_steps, key
        assert tmpl.effort.strip(), key
        assert tmpl.docs_url.startswith("https://"), key
        assert "OneSeven Tech" in tmpl.get_help, key
        assert BOOK_A_CALL_URL in tmpl.get_help, key
        assert PARTNER_FINDER_URL in tmpl.get_help, key


def test_resolve_longest_prefix() -> None:
    assert resolve_finding_type_key("sec-s3-public-my-bucket") == "sec-s3-public"
    assert resolve_finding_type_key("sec-s3-public-unverified-my-bucket") == "sec-s3-public-unverified"
    assert resolve_finding_type_key("demo-finops-eip-idle-us-east-1-eipalloc-0demo") == "finops-eip-idle"
    assert resolve_finding_type_key("demo-finops-snap-old-snap-0demoaged0001") == "finops-snap-old"
    assert resolve_finding_type_key("finops-co-i-abc-us-east-1") == "finops-co"
    assert resolve_finding_type_key("finops-co-no-instances") == "finops-co-no-instances"


def test_safe_cli_token_rejects_injection() -> None:
    assert safe_cli_token("i-0abc123", "<RESOURCE_ID>") == "'i-0abc123'"
    assert safe_cli_token("vol; rm -rf /", "<RESOURCE_ID>") == "<RESOURCE_ID>"
    assert safe_cli_token("bucket`id`", "<RESOURCE_ID>") == "<RESOURCE_ID>"


def test_finding_model_autofills_remediation() -> None:
    f = Finding(
        id="sec-s3-public-assets",
        tool="security_scanner",
        category="public_storage",
        severity=Severity.CRITICAL,
        title="Public S3 bucket assets",
        resource="oneseven-demo-public-assets",
        recommendation="Enable Block Public Access",
    )
    assert f.why_it_matters
    assert f.fix_steps
    assert any("Block Public Access" in s or "block" in s.lower() for s in f.fix_steps)
    assert f.effort
    assert f.docs_url.startswith("https://")
    assert "OneSeven Tech" in f.get_help
    assert any("put-public-access-block" in c for c in f.fix_commands)
    assert "oneseven-demo-public-assets" in " ".join(f.fix_commands)


def test_destructive_findings_include_check_first() -> None:
    for key in ("finops-eip-idle", "finops-snap-old", "cost-ebs-unattached", "sec-s3-public"):
        fields = build_remediation_fields(key, resource="res-1", region="us-east-1")
        joined = " ".join(fields["fix_steps"])
        assert CHECK_FIRST in joined, key


def test_get_help_wording_varies_by_specialty() -> None:
    sec = build_remediation_fields("sec-iam-root-mfa")["get_help"]
    fin = build_remediation_fields("finops-eip-idle")["get_help"]
    mig = build_remediation_fields("mig-ec2-legacy")["get_help"]
    net = build_remediation_fields("sec-sg-open")["get_help"]
    assert len({sec, fin, mig, net}) == 4
    assert "identity" in sec.lower() or "IAM" in sec
    assert "FinOps" in fin or "cost" in fin.lower()
    assert "migration" in mig.lower()
    assert "network" in net.lower()


def test_demo_pipeline_every_finding_has_remediation() -> None:
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    config_drift_checker()
    migration_readiness_assessor()
    finops_cost_auditor()

    findings = state.all_findings()
    assert len(findings) >= 15
    missing = []
    for f in findings:
        if not (f.why_it_matters and f.fix_steps and f.get_help and f.effort):
            missing.append(f.id)
    assert not missing, f"Findings missing remediation: {missing}"

    # Sample trio explicitly covered.
    by_id = {f.id: f for f in findings}
    public = next(f for f in findings if "s3-public" in f.id)
    eip = next(f for f in findings if "eip-idle" in f.id or "eip" in f.id)
    snap = next(f for f in findings if "snap-old" in f.id or "snapshot" in f.title.lower())
    assert public.why_it_matters and public.fix_steps
    assert eip.why_it_matters and any("Release" in s or "release" in s.lower() for s in eip.fix_steps)
    assert snap.why_it_matters and any(CHECK_FIRST in s for s in snap.fix_steps)
    assert by_id  # keep linter quiet


def test_present_markdown_includes_remediation() -> None:
    connect_and_inventory(demo_mode=True)
    sec = security_scanner()
    text = present.markdown_for("security", sec)
    assert "How to fix" in text
    assert "Why it matters" in text
    assert FIX_COMMANDS_LABEL in text or "read-only" in text.lower()
    assert REMEDIATION_SECTION_FOOTER in text
    assert BOOK_A_CALL_URL in text

    fin = finops_cost_auditor()
    ftext = present.markdown_for("finops", {
        **fin,
        "findings": fin["findings"],
    })
    assert "Why it matters" in ftext
    assert "Elastic IP" in ftext or "snapshot" in ftext.lower()


def test_present_structured_includes_remediation_fields() -> None:
    connect_and_inventory(demo_mode=True)
    sec = security_scanner()
    structured = present.build_structured_content("security", sec)
    assert structured["findings"]
    sample = structured["findings"][0]
    assert sample.get("why_it_matters")
    assert sample.get("fix_steps")
    assert sample.get("effort")
    assert sample.get("get_help")
    assert sample.get("fix_commands_label")


def test_report_markdown_json_and_detailed_pdf_include_remediation(tmp_path: Path) -> None:
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    config_drift_checker()
    migration_readiness_assessor()
    finops_cost_auditor()

    out = report_generator(
        output_dir=str(tmp_path / "reports"),
        formats=["json", "markdown", "pdf", "detailed_pdf"],
    )
    assert not out.get("pdf_error"), out.get("pdf_error")
    md_path = Path(out["files"]["markdown"])
    md = md_path.read_text()
    assert "Why it matters" in md
    assert "Fix steps" in md or "fix steps" in md.lower() or "- **Fix steps:**" in md
    assert FIX_COMMANDS_LABEL in md or "read-only" in md.lower()
    assert REMEDIATION_SECTION_FOOTER in md
    assert "Book a call to fix the findings" in md
    assert BOOK_A_CALL_URL in md
    assert out["cta"]["url"].startswith(BOOK_A_CALL_URL)
    assert out["cta"].get("review_findings_url") == BOOK_A_CALL_URL

    # Sample three finding types appear with remediation prose.
    assert "Public S3" in md or "public" in md.lower()
    assert "Elastic IP" in md
    assert "snapshot" in md.lower()

    # JSON findings carry structured remediation fields.
    import json

    payload = json.loads(Path(out["files"]["json"]).read_text())
    assert payload["findings"]
    sample = payload["findings"][0]
    assert sample.get("why_it_matters")
    assert sample.get("fix_steps")
    assert sample.get("effort")
    assert sample.get("get_help")
    assert "OneSeven Tech" in sample["get_help"]

    from pypdf import PdfReader

    # Executive brief: CTA only — no fix steps / CLI dump.
    exec_path = Path(out["files"]["pdf"])
    assert exec_path.stat().st_size > 1000
    exec_text = "\n".join((p.extract_text() or "") for p in PdfReader(str(exec_path)).pages)
    assert "Book a call to fix the findings" in exec_text
    assert "book-a-call" in exec_text or "oneseventech.com" in exec_text
    assert "put-public-access-block" not in exec_text
    assert FIX_COMMANDS_LABEL.split("(")[0].strip() not in exec_text
    assert "Findings by severity" not in exec_text

    # Detailed engineer PDF: why / steps / commands / get_help.
    detail_path = Path(out["files"]["detailed_pdf"])
    assert detail_path.stat().st_size > 1000
    detail_text = "\n".join((p.extract_text() or "") for p in PdfReader(str(detail_path)).pages)
    assert "Findings by severity" in detail_text
    assert "Why:" in detail_text or "Effort" in detail_text or "read-only" in detail_text.lower()
    assert "Book a call to fix the findings" in detail_text
    assert "OneSeven Tech" in detail_text


def test_report_to_markdown_samples_three_findings() -> None:
    """Golden-ish sample: public S3, unassociated EIP, old snapshot remediation Markdown."""
    findings = [
        Finding(
            id="sec-s3-public-oneseven-demo-public-assets",
            tool="security_scanner",
            category="public_storage",
            severity=Severity.CRITICAL,
            title="Public S3 bucket oneseven-demo-public-assets",
            resource="oneseven-demo-public-assets",
            recommendation="Enable Block Public Access",
        ),
        Finding(
            id="finops-eip-idle-us-east-1-eipalloc-0demo",
            tool="finops_cost_auditor",
            category="cost_waste",
            severity=Severity.LOW,
            title="Unassociated Elastic IP 203.0.113.10",
            resource="eipalloc-0demo",
            region="us-east-1",
            recommendation="Release unused Elastic IPs",
        ),
        Finding(
            id="finops-snap-old-snap-0demoaged0001",
            tool="finops_cost_auditor",
            category="cost_waste",
            severity=Severity.LOW,
            title="Old EBS snapshot snap-0demoaged0001 (400 days, 100 GB)",
            resource="snap-0demoaged0001",
            region="us-east-1",
            recommendation="Delete or lifecycle-expire aged snapshots",
        ),
    ]
    rep = {
        "generated_at": "2026-12-31T00:00:00+00:00",
        "demo_mode": False,
        "account_hash": "sample",
        "severity_counts": {"critical": 1, "high": 0, "medium": 0, "low": 2, "info": 0},
        "estimated_monthly_savings_usd": 5.0,
        "estimated_annual_savings_usd": 60.0,
        "savings_status": "complete",
        "findings": [f.model_dump(mode="json") for f in findings],
        "remediation_roadmap": [],
        "tools_run": ["security_scanner", "finops_cost_auditor"],
        "errors": [],
        "errors_total": 0,
        "errors_truncated": False,
        "spend": {},
    }
    md = report_mod.to_markdown(rep, BOOK_A_CALL_URL)
    assert "Public S3 bucket" in md
    assert "Why it matters" in md
    assert "put-public-access-block" in md
    assert "Unassociated Elastic IP" in md
    assert "release-address" in md
    assert "Old EBS snapshot" in md
    assert "delete-snapshot" in md
    assert CHECK_FIRST in md
    assert REMEDIATION_SECTION_FOOTER in md
    # Return sample for humans reading the failure output.
    print(md)
