"""Incomplete-scan notices: true totals, cost fallback, inventory, MD/PDF, real dashboard JS."""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ParamValidationError

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
from aws_diagnostics_mcp.tools import cost, report
from aws_diagnostics_mcp.tools.report_pdf import _incomplete_scan_plain, build_detailed_pdf, build_pdf
from aws_diagnostics_mcp.ui import load_dashboard_html
from aws_diagnostics_mcp.untrusted import UNTRUSTED_MARKER, sanitize_error_text


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    state.reset_sessions_for_tests()
    yield
    state.reset_sessions_for_tests()


def _md_table_rows(md: str, header_prefix: str = "| Month |") -> list[str]:
    """Return data rows of the first markdown table whose header starts with header_prefix."""
    lines = md.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith(header_prefix):
            start = i
            break
    assert start is not None, f"missing table header {header_prefix!r} in:\n{md}"
    assert lines[start + 1].startswith("|---"), "missing separator row — table broken"
    rows = []
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        rows.append(line)
    return rows


def _node_dashboard_api() -> str:
    """Shared Node prelude that loads the real dashboard IIFE and exposes helpers."""
    html = load_dashboard_html()
    m = re.search(r"<script>\s*(.*?)\s*</script>\s*</body>", html, re.S)
    assert m, "dashboard script not found"
    script = m.group(1)
    # Minimal DOM/window stubs so the IIFE can initialize and export helpers.
    return f"""
const rootEl = {{ innerHTML: "", querySelectorAll: () => [], scrollHeight: 0, observe() {{}} }};
const document = {{
  getElementById: (id) => (id === "root" ? rootEl : null),
  documentElement: {{ scrollHeight: 0 }},
  body: {{ scrollHeight: 0 }}
}};
const window = {{
  parent: {{ postMessage: () => {{}} }},
  addEventListener() {{}},
  openai: null,
  open() {{}},
  ResizeObserver: undefined
}};
globalThis.document = document;
globalThis.window = window;
{script}
"""


def _dashboard_call(fn: str, payload: dict[str, Any]) -> str:
    """Execute a real dashboard helper via Node (not a Python reimplementation)."""
    harness = (
        _node_dashboard_api()
        + f"""
const api = globalThis.__AWS_DIAG_DASHBOARD__;
if (!api || typeof api.{fn} !== "function") {{
  console.error("missing helper {fn}");
  process.exit(2);
}}
const out = api.{fn}({json.dumps(payload)});
process.stdout.write(typeof out === "string" ? out : JSON.stringify(out));
"""
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"node failed ({proc.returncode}): {proc.stderr}\n{proc.stdout}")
    return proc.stdout


# --- present summaries -------------------------------------------------------


@pytest.mark.parametrize("n", [0, 1, 30, 250])
def test_security_summary_uses_true_error_total(n: int) -> None:
    data = {
        "findings": [],
        "findings_count": 0,
        "errors": [sanitize_error_text(f"AccessDenied-{i}") for i in range(min(n, 20))],
        "errors_total": n,
        "errors_truncated": n > 20,
        "critical_issues": 0,
        "public_storage_buckets": 0,
        "open_network_rules": 0,
    }
    md = present.markdown_for("security", data)
    sc = present.build_structured_content("security", data)
    assert sc["errors_total"] == n
    assert sc["errors_truncated"] is (n > 20)
    assert len(sc["errors"]) == min(n, 20)
    if n == 0:
        assert "No findings" in md
        assert "could not be completed" not in md
    else:
        unit = "error" if n == 1 else "errors"
        assert f"Some checks could not be completed ({n} {unit})" in md
        assert "No findings" not in md
        if n > 20:
            assert "Error list shortened" in md


def test_inventory_summary_and_fail_outright() -> None:
    ok = present.markdown_for(
        "inventory",
        {
            "connected": True,
            "account_hash": "abc",
            "principal_type": "user",
            "regions_enabled": 2,
            "regions_scanned": ["us-east-1"],
            "counts": {"ec2_instances": 1},
            "errors": [sanitize_error_text("ec2:DescribeRegions: AccessDenied")],
            "errors_total": 1,
        },
    )
    assert "Some checks could not be completed (1 error)" in ok
    assert "| Ec2 Instances | 1 |" in ok

    failed = present.markdown_for(
        "inventory",
        {"connected": False, "error": sanitize_error_text("Could not assume role <boom>")},
    )
    assert "Connection failed" in failed
    assert "Resource | Count" not in failed
    assert UNTRUSTED_MARKER in failed or "Could not assume" in failed


def test_cost_table_parses_with_notices_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "regions_scanned": ["us-east-1"],
            "ec2_instances": [],
            "ebs_volumes": [],
            "rds_instances": [],
        }
    )

    calls = {"n": 0}

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            calls["n"] += 1
            group = kwargs.get("GroupBy") or []
            keys = [g.get("Key") for g in group]
            if "RECORD_TYPE" in keys:
                from botocore.exceptions import ClientError

                raise ClientError(
                    {"Error": {"Code": "ValidationException", "Message": "no record type"}},
                    "GetCostAndUsage",
                )
            return {
                "ResultsByTime": [
                    {
                        "TimePeriod": {"Start": "2026-01-01", "End": "2026-02-01"},
                        "Groups": [
                            {
                                "Keys": ["Amazon Elastic Compute Cloud - Compute"],
                                "Metrics": {"UnblendedCost": {"Amount": "10.0"}},
                            }
                        ],
                    }
                ]
            }

    class FakeConn:
        def client(self, service, region=None):
            if service == "ce":
                return FakeCE()
            return MagicMock()

    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())
    out = cost.cost_analyzer()
    assert out["spend"].get("record_type_fallback") is True
    # Recoverable CE primary failure must not leave an incomplete-scan error.
    assert out.get("errors") == []
    md = present.markdown_for("cost", out)
    rows = _md_table_rows(md)
    assert rows, "cost table has no data rows"
    assert "2026-01-01" in rows[0]
    assert "record-type breakdown unavailable" in md
    assert "could not be completed" not in md

    # When spend data is missing, incomplete notice applies.
    empty = {
        "spend": {},
        "findings": [],
        "errors": [sanitize_error_text("ce:GetCostAndUsage: AccessDenied")] * 2,
        "errors_total": 2,
        "estimated_monthly_savings_usd": 0,
        "estimated_annual_savings_usd": 0,
    }
    md2 = present.markdown_for("cost", empty)
    assert "Some checks could not be completed (2 errors)" in md2
    # Notice must sit above the table header.
    note_i = md2.index("Some checks could not be completed")
    table_i = md2.index("| Month |")
    assert note_i < table_i
    rows2 = _md_table_rows(md2)
    assert rows2 == ["| — | unavailable | unavailable | unavailable |"]
    assert "Latest gross" in md2 and "**unavailable**" in md2
    assert "$0.00" not in md2.split("Estimated savings")[0]
    sc2 = present.build_structured_content("cost", empty)
    assert isinstance(sc2["kpis"]["latest_gross_usd"], (int, float))
    assert sc2["kpis"]["latest_gross_usd"] == 0.0
    assert sc2["months"] == []


def test_cost_both_ce_queries_fail_marks_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {"regions_scanned": ["us-east-1"], "ec2_instances": [], "ebs_volumes": [], "rds_instances": []}
    )

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetCostAndUsage")

    class FakeConn:
        def client(self, service, region=None):
            if service == "ce":
                return FakeCE()
            return MagicMock()

    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())
    out = cost.cost_analyzer()
    assert out.get("spend") in ({}, None) or not (out.get("spend") or {}).get("months")
    assert len(out.get("errors") or []) >= 1
    md = present.markdown_for("cost", {**out, "errors_total": len(out.get("errors") or [])})
    assert "could not be completed" in md
    assert "Latest gross" in md and "**unavailable**" in md
    assert "Net spend" in md and "unavailable" in md
    # Structured numeric types unchanged even when display says unavailable.
    sc = present.build_structured_content("cost", {**out, "errors_total": len(out.get("errors") or [])})
    assert isinstance(sc["kpis"]["net_spend_usd"], (int, float))
    assert sc["months"] == []
    dash = _dashboard_call("renderCost", sc)
    assert "unavailable" in dash
    assert "Spend data unavailable" in dash
    # Spend KPI boxes must not fake a $0.00 total when CE failed.
    assert re.search(r'class="value[^"]*">\$0\.00<', dash) is None
    # Real $0.00 month still formats as money.
    zero = {
        "spend": {
            "months": [
                {
                    "month": "2026-01-01",
                    "gross_usd": 0.0,
                    "refunds_and_credits_usd": 0.0,
                    "net_usd": 0.0,
                }
            ]
        },
        "findings": [],
        "errors": [],
        "errors_total": 0,
        "estimated_monthly_savings_usd": 0,
        "estimated_annual_savings_usd": 0,
    }
    md_zero = present.markdown_for("cost", zero)
    assert "Latest gross" in md_zero and "**$0.00**" in md_zero
    assert "2026-01-01" in md_zero
    assert "unavailable" not in md_zero


# --- report formats ----------------------------------------------------------


def test_report_markdown_and_pdf_incomplete_vs_clean(tmp_path: Path) -> None:
    state.set_current_session("local-stdio")
    state.RESULTS.clear()
    state.INVENTORY.clear()
    state.INVENTORY.update({"account_hash": "abc", "counts": {}})

    # Clean account
    tr = ToolResult(tool="security_scanner")
    state.save_result(tr)
    clean = report.build_report()
    md_clean = report.to_markdown(clean, "https://example.com/call")
    assert "No findings recorded." in md_clean
    assert "could not be completed" not in md_clean
    assert _incomplete_scan_plain(clean) is None
    clean_pdf = tmp_path / "clean.pdf"
    build_pdf(clean, "https://example.com/call", clean_pdf)
    assert clean_pdf.stat().st_size > 100
    from pypdf import PdfReader

    clean_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(clean_pdf)).pages)
    assert "could not be completed" not in clean_text
    assert "no findings" in clean_text.lower() or "No findings" in clean_text

    # Incomplete: errors, no findings
    state.RESULTS.clear()
    tr2 = ToolResult(tool="security_scanner")
    for i in range(30):
        tr2.errors.append(sanitize_error_text(f"AccessDenied-{i}"))
    state.save_result(tr2)
    incomplete = report.build_report()
    assert incomplete["errors_total"] == 30
    md_inc = report.to_markdown(incomplete, "https://example.com/call")
    assert "Some checks could not be completed (30 errors)" in md_inc
    assert "Do not treat this as a clean account" in md_inc
    assert "No findings recorded." not in md_inc
    assert "identified no findings" not in md_inc.lower()
    inc_pdf = tmp_path / "incomplete.pdf"
    build_pdf(incomplete, "https://example.com/call", inc_pdf)
    inc_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(inc_pdf)).pages)
    assert "could not be completed" in inc_text or "30" in inc_text
    assert "clean account" in inc_text.lower() or "incomplete" in inc_text.lower()
    assert "identified no findings" not in inc_text.lower()

    # Truncation notice at 250
    state.RESULTS.clear()
    tr3 = ToolResult(tool="security_scanner")
    for i in range(250):
        tr3.errors.append(f"e-{i}")
    tr3.findings.append(
        Finding(
            id="sec-x",
            tool="security_scanner",
            severity=Severity.LOW,
            category="test",
            title="t",
            detail="d",
        )
    )
    state.save_result(tr3)
    big = report.build_report()
    assert big["errors_total"] == 250
    assert big["errors_truncated"] is True
    assert len(big["errors"]) == 200
    md_big = report.to_markdown(big, "https://example.com/call")
    assert "250 errors" in md_big
    assert "Error list shortened" in md_big


# --- dashboard real JS -------------------------------------------------------


def test_dashboard_js_true_totals_inventory_cost_fallback() -> None:
    # 0 errors → no notice, empty findings ok
    html0 = _dashboard_call("incompleteNotice", {"errors": [], "errors_total": 0})
    assert html0 == ""

    # 1 error
    html1 = _dashboard_call(
        "incompleteNotice",
        {"errors": ["untrusted:AccessDenied"], "errors_total": 1, "errors_truncated": False},
    )
    assert "1 error" in html1
    assert "shortened" not in html1

    # 30 errors, list capped at 20
    html30 = _dashboard_call(
        "incompleteNotice",
        {
            "errors": [f"untrusted:e{i}" for i in range(20)],
            "errors_total": 30,
            "errors_truncated": True,
        },
    )
    assert "30 errors" in html30
    assert "Error list shortened" in html30

    # 250
    html250 = _dashboard_call(
        "incompleteNotice",
        {"errors": [f"e{i}" for i in range(20)], "errors_total": 250, "errors_truncated": True},
    )
    assert "250 errors" in html250

    # Inventory fail-outright
    inv_fail = _dashboard_call(
        "renderInventory",
        {"connected": False, "error": "untrusted:Could not assume role"},
    )
    assert "error" in inv_fail
    assert "kpi-grid" not in inv_fail

    # Inventory with errors shows notice
    inv_ok = _dashboard_call(
        "renderInventory",
        {
            "connected": True,
            "account_hash": "abc",
            "principal_type": "user",
            "regions_enabled": 1,
            "regions_scanned": ["us-east-1"],
            "counts": {"ec2_instances": 0},
            "errors": ["untrusted:AccessDenied"],
            "errors_total": 1,
        },
    )
    assert "Some checks could not be completed (1 error)" in inv_ok

    # Cost fallback notice without incomplete
    cost_html = _dashboard_call(
        "renderCost",
        {
            "kpis": {
                "latest_gross_usd": 10,
                "peak_gross_usd": 10,
                "refunds_and_credits_usd": 0,
                "net_spend_usd": 10,
                "mom_net_change_pct": None,
            },
            "months": [{"month": "2026-01-01", "gross_usd": 10, "refunds_and_credits_usd": 0, "net_usd": 10}],
            "errors": [],
            "errors_total": 0,
            "record_type_fallback": True,
        },
    )
    assert "record-type breakdown unavailable" in cost_html
    assert "could not be completed" not in cost_html

    # Security empty + errors never says clean No findings alone
    sec = _dashboard_call(
        "renderSecurity",
        {
            "kpis": {
                "critical_issues": 0,
                "public_storage_buckets": 0,
                "open_network_rules": 0,
                "total_findings": 0,
            },
            "findings": [],
            "errors": ["untrusted:x"],
            "errors_total": 1,
        },
    )
    assert "could not be completed" in sec
    assert "No findings." not in sec

    # Ordinary SG title: peel untrusted:, unescape, then HTML-escape via real escText
    title = r"Security group \(untrusted:web-frontend-sg\) open on \[22\]"
    esc = _dashboard_call_str("escText", title)
    assert r"\(" not in esc
    assert r"\[" not in esc
    assert "(web-frontend-sg)" in esc
    assert "untrusted:" not in esc
    assert "[22]" in esc


def _dashboard_call_str(fn: str, value: str) -> str:
    harness = (
        _node_dashboard_api()
        + f"""
const api = globalThis.__AWS_DIAG_DASHBOARD__;
if (!api || typeof api.{fn} !== "function") {{
  console.error("missing helper {fn}");
  process.exit(2);
}}
process.stdout.write(api.{fn}({json.dumps(value)}));
"""
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_dashboard_all_checks_denied() -> None:
    payload = {
        "kpis": {
            "critical_issues": 0,
            "public_storage_buckets": 0,
            "open_network_rules": 0,
            "total_findings": 0,
        },
        "findings": [],
        "errors": [f"untrusted:AccessDenied-{i}" for i in range(20)],
        "errors_total": 30,
        "errors_truncated": True,
    }
    html = _dashboard_call("renderSecurity", payload)
    assert "30 errors" in html
    assert "Error list shortened" in html
    assert "No findings." not in html


def test_inventory_wrapper_param_validation_shows_error_on_dashboard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exception path returns connected=null + counts={} — dashboard must still show the error."""
    from aws_diagnostics_mcp import server

    monkeypatch.setattr(server, "registration_gate_enabled", lambda: False)

    def boom_connect_and_inventory(**_kwargs):
        raise ParamValidationError(report="Invalid role ARN: arn:aws:iam::123456789012:role/x")

    boom_connect_and_inventory.__name__ = "connect_and_inventory"
    wrapped = server._bind_session(boom_connect_and_inventory)
    result = asyncio.run(wrapped())
    assert getattr(result, "isError", None) is True
    sc = result.structuredContent or {}
    assert sc.get("error")
    assert sc.get("connected") is not True
    assert sc.get("counts") == {}
    html = _dashboard_call("renderInventory", sc)
    assert 'class="error"' in html
    assert "kpi-grid" not in html
    assert "ParamValidationError" in html or UNTRUSTED_MARKER in html
    # Markdown path also surfaces the cleaned error (not an empty inventory table).
    md = present.markdown_for("inventory", {
        "error": sc["error"],
        "errors": sc.get("errors") or [sc["error"]],
        "connected": sc.get("connected"),
        "counts": sc.get("counts") or {},
    })
    assert "Connection failed" in md
    assert "Resource | Count" not in md


def test_report_fallback_and_unavailable_spend_wording(tmp_path: Path) -> None:
    state.set_current_session("local-stdio")
    state.RESULTS.clear()
    state.INVENTORY.clear()
    state.INVENTORY.update({"account_hash": "abc", "counts": {}})

    # CE fallback: breakdown limited in present summary, MD report, PDF, dashboard.
    tr = ToolResult(tool="cost_analyzer")
    tr.summary = {
        "spend": {
            "months": [
                {
                    "month": "2026-01-01",
                    "gross_usd": 10.0,
                    "refunds_and_credits_usd": 0.0,
                    "net_usd": 10.0,
                    "total_usd": 10.0,
                    "top_services": {"Amazon Elastic Compute Cloud - Compute": 10.0},
                }
            ],
            "record_type_fallback": True,
        },
        "estimated_monthly_savings_usd": 0,
        "estimated_annual_savings_usd": 0,
    }
    state.save_result(tr)
    rep = report.build_report()
    assert rep["spend"].get("record_type_fallback") is True
    md = report.to_markdown(rep, "https://example.com/call")
    assert "record-type breakdown unavailable" in md
    assert "refunds and credits may not be separated" in md
    present_md = present.markdown_for("report", rep)
    assert "record-type breakdown unavailable" in present_md
    sc = present.build_structured_content("report", rep)
    assert sc["spend"]["record_type_fallback"] is True
    dash = _dashboard_call("renderReport", sc)
    assert "record-type breakdown unavailable" in dash
    # Spend-table wording lives on the detailed PDF (executive brief stays 1–2 pages).
    pdf_path = tmp_path / "fallback.pdf"
    build_detailed_pdf(rep, "https://example.com/call", pdf_path)
    from pypdf import PdfReader

    pdf_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(pdf_path)).pages)
    assert "record-type breakdown unavailable" in pdf_text or "service only" in pdf_text.lower()
    assert "Gross charges are separated from refunds and credits" not in pdf_text


def test_pdf_phase_empty_message_incomplete_vs_clean(tmp_path: Path) -> None:
    state.set_current_session("local-stdio")
    state.RESULTS.clear()
    state.INVENTORY.clear()
    state.INVENTORY.update({"account_hash": "abc", "counts": {}})
    from pypdf import PdfReader

    # Clean account — keep "No findings in this phase." (detailed roadmap PDF)
    state.save_result(ToolResult(tool="security_scanner"))
    clean = report.build_report()
    clean_pdf = tmp_path / "phase-clean.pdf"
    build_detailed_pdf(clean, "https://example.com/call", clean_pdf)
    clean_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(clean_pdf)).pages)
    assert "No findings in this phase" in clean_text
    assert "may be incomplete" not in clean_text

    # Incomplete with no findings — empty phases say checks may be incomplete.
    state.RESULTS.clear()
    tr = ToolResult(tool="security_scanner")
    for i in range(3):
        tr.errors.append(sanitize_error_text(f"AccessDenied-{i}"))
    state.save_result(tr)
    incomplete = report.build_report()
    assert incomplete["errors_total"] == 3
    inc_pdf = tmp_path / "phase-incomplete.pdf"
    build_detailed_pdf(incomplete, "https://example.com/call", inc_pdf)
    inc_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(inc_pdf)).pages)
    assert "Checks for this phase may be incomplete" in inc_text
    assert "No findings in this phase" not in inc_text


def test_report_spend_unavailable_when_ce_failed(tmp_path: Path) -> None:
    state.set_current_session("local-stdio")
    state.RESULTS.clear()
    state.INVENTORY.clear()
    state.INVENTORY.update({"account_hash": "abc", "counts": {}})
    tr = ToolResult(tool="cost_analyzer")
    tr.errors.append(sanitize_error_text("ce:GetCostAndUsage: AccessDenied"))
    tr.summary = {
        "spend": {},
        "estimated_monthly_savings_usd": 0,
        "estimated_annual_savings_usd": 0,
    }
    state.save_result(tr)
    rep = report.build_report()
    md = report.to_markdown(rep, "https://example.com/call")
    assert "Spend data unavailable" in md
    present_md = present.markdown_for("report", rep)
    assert "Spend data unavailable" in present_md
    pdf_path = tmp_path / "no-spend.pdf"
    build_pdf(rep, "https://example.com/call", pdf_path)
    from pypdf import PdfReader

    pdf_text = "\n".join(p.extract_text() or "" for p in PdfReader(str(pdf_path)).pages)
    assert "unavailable" in pdf_text.lower()
    assert "$0.00" not in pdf_text.split("Estimated savings")[0] if "Estimated savings" in pdf_text else True


@pytest.mark.parametrize("fn", ["renderMigration", "renderFinops"])
def test_dashboard_migration_and_finops_incomplete(fn: str) -> None:
    html = _dashboard_call(fn, {
        "kpis": {},
        "findings": [],
        "errors": [f"untrusted:AccessDenied-{i}" for i in range(20)],
        "errors_total": 30,
        "errors_truncated": True,
    })
    assert "30 errors" in html
    assert "Error list shortened" in html
    assert "No findings." not in html
