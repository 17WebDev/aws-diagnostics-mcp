"""Regression tests for real-account FinOps fixes (PR #19 retest).

Covers: RI/SP N/A vs applicable, CO enrollment gating, snapshot upper estimates,
DataUnavailableException wording, Lambda report dedupe, cost $0 context,
SG all-traffic/ICMP/port 0, PDF UTC scan date, budgets:ViewBudget, RDS floors.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
from aws_diagnostics_mcp.tools.cost import _is_smallest_practical_rds_class
from aws_diagnostics_mcp.tools.finops import EIP_MONTHLY, SNAPSHOT_GB_MONTHLY, finops_cost_auditor
from aws_diagnostics_mcp.tools.report import build_report, to_markdown
from aws_diagnostics_mcp.tools.report_pdf import _fmt_date
from aws_diagnostics_mcp.tools.security import _describe_open_permission, _protocol_kind


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    yield
    state.drop_session(state.DEFAULT_SESSION_KEY)


def _client_error(code: str = "AccessDeniedException") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "denied"}}, "op")


def _seed_empty_account(**overrides: Any) -> None:
    inv = {
        "account_hash": "emptyhash",
        "principal_type": "assumed-role",
        "regions_enabled": ["us-east-1"],
        "regions_scanned": ["us-east-1"],
        "ec2_instances": [],
        "ebs_volumes": [],
        "security_groups": [],
        "vpcs": [],
        "rds_instances": [],
        "lambda_functions": [],
        "ecs_clusters": [],
        "s3_buckets": [],
        "iam_users": [],
        "iam_roles": [],
        "inventory_completeness": {
            "ec2:DescribeInstances": {"us-east-1": "complete"},
            "ec2:DescribeVolumes": {"us-east-1": "complete"},
            "rds:DescribeDBInstances": {"us-east-1": "complete"},
        },
    }
    inv.update(overrides)
    state.INVENTORY.clear()
    state.INVENTORY.update(inv)


def _mock_conn(monkeypatch: pytest.MonkeyPatch, clients: dict[str, Any]) -> None:
    from aws_diagnostics_mcp.aws_client import Connection

    session = MagicMock()
    conn = Connection(
        session=session,
        account_id="123456789012",
        account_hash="emptyhash",
        arn="arn:aws:sts::123456789012:assumed-role/diag/sess",
        principal_type="assumed-role",
        regions=["us-east-1"],
    )

    def _client(service: str, region: str | None = None):
        if service in clients:
            return clients[service]
        return MagicMock(name=f"client-{service}")

    conn.client = _client  # type: ignore[method-assign]
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: conn)


def _zero_ce() -> MagicMock:
    ce = MagicMock()
    ce.get_reservation_coverage.return_value = {
        "Total": {
            "CoverageHours": {
                "CoverageHoursPercentage": "0",
                "OnDemandHours": "0",
                "ReservedHours": "0",
                "TotalRunningHours": "0",
            }
        }
    }
    ce.get_reservation_utilization.return_value = {
        "Total": {"UtilizationPercentage": "0", "PurchasedHours": "0"}
    }
    ce.get_savings_plans_coverage.return_value = {
        "SavingsPlansCoverages": [{
            "Coverage": {
                "CoveragePercentage": "0",
                "OnDemandCost": "0",
                "SpendCoveredBySavingsPlans": "0",
            }
        }]
    }
    ce.get_savings_plans_utilization.return_value = {
        "Total": {
            "Utilization": {
                "UtilizationPercentage": "0",
                "TotalCommitment": "0",
                "UsedCommitment": "0",
                "UnusedCommitment": "0",
            }
        }
    }
    return ce


def _real_empty_like_clients(
    *,
    eips: list[dict] | None = None,
    snaps: list[dict] | None = None,
    co_enrollment: dict | Exception | None = None,
    ce: MagicMock | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    ec2 = MagicMock()
    ec2.describe_addresses.return_value = {"Addresses": eips or []}
    elb = MagicMock()
    elb.describe_load_balancers.return_value = {"LoadBalancerDescriptions": []}
    elbv2 = MagicMock()
    cw = MagicMock()
    cw.get_metric_statistics.return_value = {"Datapoints": []}
    budgets = MagicMock()
    budgets.describe_budgets.return_value = {"Budgets": []}
    co = MagicMock()
    if isinstance(co_enrollment, Exception):
        co.get_enrollment_status.side_effect = co_enrollment
    elif co_enrollment is None:
        co.get_enrollment_status.return_value = {"status": "Active"}
    else:
        co.get_enrollment_status.return_value = co_enrollment
    co.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": []}
    clients = {
        "ec2": ec2,
        "elb": elb,
        "elbv2": elbv2,
        "cloudwatch": cw,
        "ce": ce or _zero_ce(),
        "budgets": budgets,
        "compute-optimizer": co,
        "_snaps": snaps if snaps is not None else [],
        "_now": now,
    }
    return clients


# ---------------------------------------------------------------------------
# 1. RI / SP: N/A vs applicable; missing totals never treated as zero
# ---------------------------------------------------------------------------


def test_ri_sp_zero_usage_and_purchases_are_not_applicable(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account()
    clients = _real_empty_like_clients()
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["commitment_discounts"]["reservation_coverage_status"] == "no_eligible_usage"
    assert out["commitment_discounts"]["reservation_utilization_status"] == "no_reservations"
    assert out["commitment_discounts"]["savings_plans_coverage_status"] == "no_eligible_usage"
    assert out["commitment_discounts"]["savings_plans_utilization_status"] == "no_reservations"
    assert not any(
        f["id"] in {
            "finops-ri-low-coverage",
            "finops-ri-low-utilization",
            "finops-sp-low-coverage",
            "finops-sp-low-utilization",
        }
        for f in out["findings"]
    )
    assert any(f["id"] == "finops-ri-coverage-na" for f in out["findings"])
    assert any(f["id"] == "finops-ri-utilization-na" for f in out["findings"])


def test_ri_missing_hour_totals_never_treated_as_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account()
    ce = MagicMock()
    # Percentage only — no hour fields → unavailable, not N/A and not a medium finding.
    ce.get_reservation_coverage.return_value = {
        "Total": {"CoverageHours": {"CoverageHoursPercentage": "0"}}
    }
    ce.get_reservation_utilization.return_value = {
        "Total": {"UtilizationPercentage": "0"}  # no PurchasedHours
    }
    ce.get_savings_plans_coverage.return_value = {
        "SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "0"}}]
    }
    ce.get_savings_plans_utilization.return_value = {
        "Total": {"Utilization": {"UtilizationPercentage": "0"}}
    }
    clients = _real_empty_like_clients(ce=ce)
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["commitment_discounts"]["reservation_coverage_status"] == "unavailable"
    assert out["commitment_discounts"]["reservation_utilization_status"] == "unavailable"
    assert out["commitment_discounts"]["savings_plans_coverage_status"] == "unavailable"
    assert out["commitment_discounts"]["savings_plans_utilization_status"] == "unavailable"
    assert not any(f["id"].endswith("-na") for f in out["findings"] if "ri-" in f["id"] or "sp-" in f["id"])
    assert not any("only 0%" in (f.get("title") or "") for f in out["findings"])


def test_ri_with_purchases_and_low_utilization_raises_medium(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account(ec2_instances=[{
        "region": "us-east-1", "id": "i-1", "state": "running", "type": "m5.large",
        "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
    }])
    ce = MagicMock()
    ce.get_reservation_coverage.return_value = {
        "Total": {
            "CoverageHours": {
                "CoverageHoursPercentage": "20.0",
                "OnDemandHours": "80",
                "ReservedHours": "20",
                "TotalRunningHours": "100",
            }
        }
    }
    ce.get_reservation_utilization.return_value = {
        "Total": {"UtilizationPercentage": "40.0", "PurchasedHours": "200"}
    }
    ce.get_savings_plans_coverage.return_value = {
        "SavingsPlansCoverages": [{
            "Coverage": {
                "CoveragePercentage": "15.0",
                "OnDemandCost": "85",
                "SpendCoveredBySavingsPlans": "15",
            }
        }]
    }
    ce.get_savings_plans_utilization.return_value = {
        "Total": {
            "Utilization": {
                "UtilizationPercentage": "50.0",
                "TotalCommitment": "100",
                "UsedCommitment": "50",
                "UnusedCommitment": "50",
            }
        }
    }
    clients = _real_empty_like_clients(ce=ce, co_enrollment={"status": "Active"})
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    ids = {f["id"] for f in out["findings"]}
    assert "finops-ri-low-coverage" in ids
    assert "finops-ri-low-utilization" in ids
    assert "finops-sp-low-coverage" in ids
    assert "finops-sp-low-utilization" in ids
    assert out["commitment_discounts"]["reservation_coverage_status"] == "applicable"
    assert out["commitment_discounts"]["reservation_utilization_status"] == "applicable"


# ---------------------------------------------------------------------------
# 2. Compute Optimizer enrollment
# ---------------------------------------------------------------------------


def test_co_enrollment_active_empty_list_is_complete_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account(ec2_instances=[{
        "region": "us-east-1", "id": "i-1", "state": "running", "type": "t3.micro",
        "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
    }])
    clients = _real_empty_like_clients(co_enrollment={"status": "Active"})
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["waste"]["underutilized_instances"] == 0
    assert out["waste_status"]["underutilized_instances"] == "complete"
    assert out["compute_optimizer_enrollment"]["status"] == "Active"
    clients["compute-optimizer"].get_ec2_instance_recommendations.assert_called()


def test_co_enrollment_inactive_does_not_complete_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account(ec2_instances=[{
        "region": "us-east-1", "id": "i-1", "state": "running", "type": "t3.micro",
        "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
    }])
    clients = _real_empty_like_clients(co_enrollment={"status": "Inactive"})
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["waste"]["underutilized_instances"] is None
    assert out["waste_status"]["underutilized_instances"] == "unavailable"
    assert any(f["id"] == "finops-co-not-enabled" for f in out["findings"])
    # Inactive must not gate confirmed EIP savings.
    assert "compute_optimizer_rightsizing" not in out["unavailable_checks"]


def test_co_enrollment_denied_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account(ec2_instances=[{
        "region": "us-east-1", "id": "i-1", "state": "running", "type": "t3.micro",
        "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
    }])
    clients = _real_empty_like_clients(co_enrollment=_client_error("AccessDeniedException"))
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["compute_optimizer_enrollment"]["status"] == "unknown"
    assert out["waste"]["underutilized_instances"] is None
    assert any(f["id"] == "finops-co-enrollment-unknown" for f in out["findings"])


def test_co_opt_in_required_treated_as_inactive(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account(ec2_instances=[{
        "region": "us-east-1", "id": "i-1", "state": "running", "type": "t3.micro",
        "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
    }])
    clients = _real_empty_like_clients(co_enrollment=_client_error("OptInRequiredException"))
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["compute_optimizer_enrollment"]["status"] == "Inactive"
    assert any(f["id"] == "finops-co-not-enabled" for f in out["findings"])
    # Tool must never call enroll / update enrollment.
    co = clients["compute-optimizer"]
    assert not hasattr(co, "update_enrollment_status") or not co.update_enrollment_status.called


def test_no_ec2_skips_rightsizing_without_gating_savings(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account()
    eips = [
        {"AllocationId": f"eipalloc-{i}", "PublicIp": f"203.0.113.{i}"}
        for i in range(4)
    ]
    clients = _real_empty_like_clients(eips=eips)
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert any(f["id"] == "finops-co-no-instances" for f in out["findings"])
    assert out["estimated_monthly_savings_usd"] == pytest.approx(4 * EIP_MONTHLY)
    assert out["savings_status"] == "complete"
    clients["compute-optimizer"].get_ec2_instance_recommendations.assert_not_called()


# ---------------------------------------------------------------------------
# 3. Snapshot upper estimates + real empty-ish account expected numbers
# ---------------------------------------------------------------------------


def test_real_account_like_eips_and_snapshot_upper_estimates(monkeypatch: pytest.MonkeyPatch) -> None:
    """Confirmed $14.60 from 4 EIPs + up to $2.00 separately for 5×8GB snaps; no RI findings."""
    now = datetime.now(timezone.utc)
    _seed_empty_account()
    eips = [
        {"AllocationId": f"eipalloc-{i}", "PublicIp": f"203.0.113.{i}"}
        for i in range(4)
    ]
    snaps = [
        {
            "SnapshotId": f"snap-{i}",
            "VolumeSize": 8,
            "StartTime": now - timedelta(days=120),
            "Description": "Created by CreateImage(i-abc) for ami-xyz" if i == 0 else "backup",
        }
        for i in range(5)
    ]
    clients = _real_empty_like_clients(eips=eips, snaps=snaps)
    _mock_conn(monkeypatch, clients)

    def _paginate(client, operation, result_key, **kwargs):
        if result_key == "Snapshots":
            return snaps
        return []

    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", _paginate)
    out = finops_cost_auditor()
    assert out["estimated_monthly_savings_usd"] == pytest.approx(14.60)
    assert out["upper_estimate_monthly_savings_usd"] == pytest.approx(5 * 8 * SNAPSHOT_GB_MONTHLY)
    assert out["upper_estimate_monthly_savings_usd"] == pytest.approx(2.0)
    assert not any(
        f["id"] in {"finops-ri-low-coverage", "finops-ri-low-utilization"}
        for f in out["findings"]
    )
    ami = next(f for f in out["findings"] if f["resource"] == "snap-0")
    assert "deregister" in (ami.get("recommendation") or "").lower()
    assert "ami" in (ami.get("recommendation") or "").lower()

    rep = build_report()
    assert rep["estimated_monthly_savings_usd"] == pytest.approx(14.60)
    assert rep["upper_estimate_monthly_savings_usd"] == pytest.approx(2.0)
    md = to_markdown(rep, "https://example.test/call")
    assert "14.60" in md
    assert "upper estimate" in md.lower()
    assert "2.00" in md
    sc = present.present_tool_result("finops", out).structuredContent
    assert sc["kpis"]["estimated_monthly_savings_usd"] == pytest.approx(14.60)
    assert sc["kpis"]["upper_estimate_monthly_savings_usd"] == pytest.approx(2.0)
    finops_md = present.markdown_for("finops", out)
    assert "upper estimate" in finops_md.lower()


# ---------------------------------------------------------------------------
# 4. DataUnavailableException wording
# ---------------------------------------------------------------------------


def test_ce_data_unavailable_not_described_as_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account()
    ce = MagicMock()
    ce.get_reservation_coverage.side_effect = _client_error("DataUnavailableException")
    ce.get_reservation_utilization.side_effect = _client_error("DataUnavailableException")
    ce.get_savings_plans_coverage.side_effect = _client_error("DataUnavailableException")
    ce.get_savings_plans_utilization.side_effect = _client_error("DataUnavailableException")
    clients = _real_empty_like_clients(ce=ce)
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    ce_findings = [f for f in out["findings"] if "unavailable" in f["id"]]
    assert ce_findings
    for f in ce_findings:
        detail = (f.get("detail") or "").lower()
        rec = (f.get("recommendation") or "").lower()
        assert "no cost explorer data" in detail or "dataunavailable" in detail.replace(" ", "")
        assert "grant ce:" not in rec
        assert "denied" not in detail


def test_ce_access_denied_still_advises_grant(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_empty_account()
    ce = MagicMock()
    ce.get_reservation_coverage.side_effect = _client_error("AccessDeniedException")
    ce.get_reservation_utilization.side_effect = _client_error("AccessDeniedException")
    ce.get_savings_plans_coverage.side_effect = _client_error("AccessDeniedException")
    ce.get_savings_plans_utilization.side_effect = _client_error("AccessDeniedException")
    clients = _real_empty_like_clients(ce=ce)
    _mock_conn(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert any("grant ce:" in (f.get("recommendation") or "").lower() for f in out["findings"])


# ---------------------------------------------------------------------------
# 5. Lambda drift+migration dedupe in combined report only
# ---------------------------------------------------------------------------


def test_report_dedupes_outdated_lambda_across_drift_and_migration() -> None:
    drift = ToolResult(tool="config_drift_checker")
    drift.findings.append(Finding(
        id="drift-lambda-old",
        tool="config_drift_checker",
        category="outdated_runtime",
        severity=Severity.MEDIUM,
        title="Lambda old-fn uses outdated runtime python3.8",
        resource="old-fn",
        region="us-east-1",
    ))
    mig = ToolResult(tool="migration_readiness_assessor")
    mig.findings.append(Finding(
        id="mig-lambda-old",
        tool="migration_readiness_assessor",
        category="legacy_runtime",
        severity=Severity.MEDIUM,
        title="Lambda old-fn uses outdated runtime python3.8",
        resource="old-fn",
        region="us-east-1",
    ))
    state.save_result(drift)
    state.save_result(mig)
    assert len(state.RESULTS["config_drift_checker"].findings) == 1
    assert len(state.RESULTS["migration_readiness_assessor"].findings) == 1
    rep = build_report()
    lambda_fs = [
        f for f in rep["findings"]
        if "outdated runtime" in (f.get("title") or "").lower() and "lambda" in (f.get("title") or "").lower()
    ]
    assert len(lambda_fs) == 1


# ---------------------------------------------------------------------------
# 6. cost_analyzer $0.00 names covered checks
# ---------------------------------------------------------------------------


def test_cost_zero_savings_names_covered_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp.tools.cost import cost_analyzer

    _seed_empty_account()
    state.INVENTORY["regions_scanned"] = ["us-east-1"]

    class FakeConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            m = MagicMock()
            if service == "ce":
                m.get_cost_and_usage.return_value = {"ResultsByTime": []}
            if service == "cloudwatch":
                m.get_metric_statistics.return_value = {"Datapoints": []}
            return m

    monkeypatch.setattr("aws_diagnostics_mcp.tools.cost.get_connection", lambda: FakeConn())
    out = cost_analyzer()
    assert out["estimated_monthly_savings_usd"] == 0.0
    md = present.markdown_for("cost", out)
    assert "$0.00" in md
    assert "stopped EC2" in md
    assert "unattached EBS" in md
    assert "oversized RDS" in md


# ---------------------------------------------------------------------------
# 7. Security group all-traffic / ICMP / port 0
# ---------------------------------------------------------------------------


def test_sg_all_traffic_icmp_and_port_zero_descriptions() -> None:
    all_traffic = {"IpProtocol": "-1", "FromPort": 0, "ToPort": 0}
    assert _protocol_kind(all_traffic) == "all"
    assert _describe_open_permission(all_traffic) == "all traffic"

    icmp = {"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1}
    assert "ICMP" in _describe_open_permission(icmp)
    assert "type 8" in _describe_open_permission(icmp)
    assert "port 8" not in _describe_open_permission(icmp)

    port0 = {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 0}
    assert _describe_open_permission(port0) == "port 0 (tcp)"

    all_ports = {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535}
    assert _describe_open_permission(all_ports) == "all ports"


def test_sg_severity_for_all_traffic_and_port_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp.tools import security

    state.INVENTORY.clear()
    state.INVENTORY.update({
        "s3_buckets": [],
        "security_groups": [
            {
                "region": "us-east-1",
                "id": "sg-all",
                "name": "open-all",
                "ingress": [{"IpProtocol": "-1", "FromPort": 0, "ToPort": 0, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            },
            {
                "region": "us-east-1",
                "id": "sg-p0",
                "name": "port-zero",
                "ingress": [{"IpProtocol": "tcp", "FromPort": 0, "ToPort": 0, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            },
        ],
        "iam_users": [],
        "iam_roles": [],
        "ebs_volumes": [],
        "rds_instances": [],
    })

    class FakeConn:
        account_id = "111122223333"

        def client(self, service, region=None):
            m = MagicMock()
            if service == "s3control":
                m.get_public_access_block.side_effect = ClientError(
                    {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}, "Get"
                )
            if service == "iam":
                m.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
            return m

    monkeypatch.setattr(security, "get_connection", lambda: FakeConn())
    out = security.security_scanner()
    by_sg = {f["resource"]: f for f in out["findings"] if f.get("category") == "network_exposure"}
    assert "all traffic" in by_sg["sg-all"]["title"]
    assert by_sg["sg-all"]["severity"] == "critical"
    assert "port 0" in by_sg["sg-p0"]["title"]
    assert by_sg["sg-p0"]["severity"] == "medium"


# ---------------------------------------------------------------------------
# 8. PDF scan date timezone
# ---------------------------------------------------------------------------


def test_pdf_scan_date_labeled_utc() -> None:
    assert "(UTC)" in _fmt_date("2026-12-31T00:11:00+00:00")
    assert "(UTC)" in _fmt_date("2026-12-31T00:11:00Z")


# ---------------------------------------------------------------------------
# 9. budgets:ViewBudget + optional GetEnrollmentStatus
# ---------------------------------------------------------------------------


def test_budgets_viewbudget_everywhere() -> None:
    import json

    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "iam" / "read-only-policy.json").read_text())
    actions = {a for stmt in policy["Statement"] for a in (stmt.get("Action") or [])}
    assert "budgets:ViewBudget" in actions
    assert "budgets:DescribeBudgets" not in actions
    assert "compute-optimizer:GetEnrollmentStatus" in actions
    from aws_diagnostics_mcp.aws_client import READONLY_SESSION_POLICY
    assert "budgets:ViewBudget" in READONLY_SESSION_POLICY
    assert "budgets:DescribeBudgets" not in READONLY_SESSION_POLICY
    readme = (root / "README.md").read_text()
    assert "budgets:ViewBudget" in readme
    assert "budgets:DescribeBudgets" not in readme
    assert "GetEnrollmentStatus" in readme


# ---------------------------------------------------------------------------
# 10. RDS r6idn.xlarge floor + malformed classes + page-cap docs
# ---------------------------------------------------------------------------


def test_rds_r6idn_xlarge_is_floor_and_malformed_skipped() -> None:
    assert _is_smallest_practical_rds_class("db.r6idn.xlarge") is True
    assert _is_smallest_practical_rds_class("db.r6idn.2xlarge") is False
    assert _is_smallest_practical_rds_class("db.r6in.xlarge") is True
    assert _is_smallest_practical_rds_class("db.broken") is True
    assert _is_smallest_practical_rds_class("") is True
    assert _is_smallest_practical_rds_class("db.") is True
    assert _is_smallest_practical_rds_class("not-a-class") is True
    assert _is_smallest_practical_rds_class("db.m5.xlarge") is False


def test_tool_descriptions_mention_page_caps() -> None:
    from aws_diagnostics_mcp.tools.cost import cost_analyzer
    from aws_diagnostics_mcp.tools.finops import finops_cost_auditor
    from aws_diagnostics_mcp.tools.inventory import connect_and_inventory

    assert "pagination" in (cost_analyzer.__doc__ or "").lower() or "cap" in (cost_analyzer.__doc__ or "").lower()
    assert "pagination" in (finops_cost_auditor.__doc__ or "").lower() or "cap" in (finops_cost_auditor.__doc__ or "").lower()
    assert "pagination" in (connect_and_inventory.__doc__ or "").lower() or "cap" in (connect_and_inventory.__doc__ or "").lower()
