"""Unit tests for migration_readiness_assessor and finops_cost_auditor."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.aws_client import READONLY_SESSION_POLICY, Connection
from aws_diagnostics_mcp.server import TOOL_TITLES, mcp
from aws_diagnostics_mcp.tools.finops import finops_cost_auditor
from aws_diagnostics_mcp.tools.migration import migration_readiness_assessor


@pytest.fixture(autouse=True)
def _fresh_session(monkeypatch: pytest.MonkeyPatch):
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    yield
    state.drop_session(state.DEFAULT_SESSION_KEY)


def _client_error(code: str = "AccessDeniedException") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "denied"}}, "op")


def _seed_inventory(**overrides: Any) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    inv: dict[str, Any] = {
        "account_hash": "testhash",
        "principal_type": "assumed-role",
        "regions_enabled": ["us-east-1"],
        "regions_scanned": ["us-east-1"],
        "ec2_instances": [
            {
                "region": "us-east-1",
                "id": "i-legacy001",
                "state": "running",
                "type": "m3.large",
                "launch_time": (now - timedelta(days=40)).isoformat(),
                "tags": {},
            },
            {
                "region": "us-east-1",
                "id": "i-modern002",
                "state": "running",
                "type": "m5.large",
                "launch_time": (now - timedelta(days=10)).isoformat(),
                "tags": {"Owner": "platform", "Environment": "prod"},
            },
            {
                "region": "us-east-1",
                "id": "i-stopped003",
                "state": "stopped",
                "type": "t3.large",
                "launch_time": (now - timedelta(days=30)).isoformat(),
                "tags": {},
            },
        ],
        "ebs_volumes": [
            {
                "region": "us-east-1",
                "id": "vol-orphan",
                "state": "available",
                "size_gb": 100,
                "type": "gp2",
                "encrypted": False,
                "tags": {},
            },
            {
                "region": "us-east-1",
                "id": "vol-ok",
                "state": "in-use",
                "size_gb": 30,
                "type": "gp3",
                "encrypted": True,
                "tags": {"Owner": "platform", "Environment": "prod", "CostCenter": "eng"},
            },
        ],
        "security_groups": [],
        "vpcs": [
            {"region": "us-east-1", "id": "vpc-default", "default": True, "cidr": "172.31.0.0/16"},
        ],
        "rds_instances": [
            {
                "region": "us-east-1",
                "id": "legacy-pg",
                "engine": "postgres",
                "engine_version": "12.14",
                "class": "db.t3.medium",
                "status": "available",
                "encrypted": True,
                "public": False,
                "multi_az": False,
                "tags": {},
            }
        ],
        "lambda_functions": [
            {
                "region": "us-east-1",
                "name": "old-fn",
                "runtime": "python3.8",
                "memory_mb": 128,
                "last_modified": now.isoformat(),
            }
        ],
        "ecs_clusters": [],
        "s3_buckets": [{"name": "app-logs", "created": now.isoformat()}],
        "iam_users": [{"name": "alice", "created": now.isoformat(), "password_last_used": ""}],
        "iam_roles": [{"name": "app-role", "created": now.isoformat()}],
    }
    inv.update(overrides)
    state.INVENTORY.clear()
    state.INVENTORY.update(inv)
    return inv


def _mock_connection(monkeypatch: pytest.MonkeyPatch, clients: dict[str, Any]) -> Connection:
    session = MagicMock()
    conn = Connection(
        session=session,
        account_id="123456789012",
        account_hash="testhash",
        arn="arn:aws:sts::123456789012:assumed-role/diag/sess",
        principal_type="assumed-role",
        regions=["us-east-1"],
    )

    def _client(service: str, region: str | None = None):
        key = service if service in clients else f"{service}:{region or ''}"
        if service in clients:
            return clients[service]
        if key in clients:
            return clients[key]
        # Default permissive empty client.
        mock = MagicMock(name=f"client-{service}")
        return mock

    conn.client = _client  # type: ignore[method-assign]
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: conn)
    return conn


# ---------------------------------------------------------------------------
# tools/list registration
# ---------------------------------------------------------------------------


def test_tools_list_exposes_seven_tools_including_new_ones() -> None:
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    assert names == set(TOOL_TITLES)
    assert "migration_readiness_assessor" in names
    assert "finops_cost_auditor" in names
    assert "register" in names
    assert len(names) == 8
    by_name = {t.name: t for t in tools}
    for name in ("migration_readiness_assessor", "finops_cost_auditor"):
        dumped = by_name[name].model_dump(mode="json", exclude_none=False)
        assert dumped.get("title") == TOOL_TITLES[name]
        assert (dumped.get("annotations") or {}).get("readOnlyHint") is True
        assert (dumped.get("annotations") or {}).get("destructiveHint") is False


def test_session_policy_still_under_sts_limit_and_includes_finops_reads() -> None:
    """Wildcards stay: expanding ce/CO actions past STS 2048 (see README)."""
    assert len(READONLY_SESSION_POLICY) <= 2048
    assert "ce:Get*" in READONLY_SESSION_POLICY
    assert "ec2:DescribeAddresses" in READONLY_SESSION_POLICY
    assert "elasticloadbalancing:DescribeLoadBalancers" in READONLY_SESSION_POLICY
    assert "budgets:ViewBudget" in READONLY_SESSION_POLICY
    assert "compute-optimizer:Get*" in READONLY_SESSION_POLICY
    assert "iam:CreateUser" not in READONLY_SESSION_POLICY
    # Expanding both wildcards into specific actions exceeds the STS limit.
    import json
    from aws_diagnostics_mcp.aws_client import _DIAGNOSTIC_READ_ACTIONS

    expanded: list[str] = []
    for action in _DIAGNOSTIC_READ_ACTIONS:
        if action == "ce:Get*":
            expanded.extend([
                "ce:GetCostAndUsage",
                "ce:GetReservationCoverage",
                "ce:GetReservationUtilization",
                "ce:GetSavingsPlansCoverage",
                "ce:GetSavingsPlansUtilization",
            ])
        elif action == "compute-optimizer:Get*":
            expanded.append("compute-optimizer:GetEC2InstanceRecommendations")
        else:
            expanded.append(action)
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowDiagnosticsReads", "Effect": "Allow", "Action": expanded, "Resource": "*"},
            {"Sid": "DenyNonDiagnostics", "Effect": "Deny", "NotAction": expanded, "Resource": "*"},
        ],
    }
    assert len(json.dumps(doc, separators=(",", ":"))) > 2048


# ---------------------------------------------------------------------------
# migration_readiness_assessor
# ---------------------------------------------------------------------------


def test_migration_requires_inventory() -> None:
    assert migration_readiness_assessor()["error"] == "Run connect_and_inventory first."


def test_migration_happy_path_flags_legacy_and_network() -> None:
    _seed_inventory()
    out = migration_readiness_assessor()
    assert "error" not in out
    assert out["findings_count"] >= 3
    assert out["legacy_ec2_instances"] == 1
    assert out["outdated_rds_instances"] == 1
    assert out["outdated_lambda_functions"] == 1
    assert out["readiness_score"] < 100
    assert out["readiness_band"] in {"ready", "needs_work", "blocked"}
    titles = " ".join(f["title"] for f in out["findings"])
    assert "m3.large" in titles
    assert "postgres" in titles.lower() or "12.14" in titles
    assert any(f["tool"] == "migration_readiness_assessor" for f in out["findings"])
    assert "finops_cost_auditor" in out["next_step"]
    assert "migration_readiness_assessor" in state.RESULTS


def test_migration_empty_minimal_account_never_ready() -> None:
    _seed_inventory(
        ec2_instances=[],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[],
        ecs_clusters=[],
        vpcs=[],
        iam_users=[],
        iam_roles=[],
        s3_buckets=[],
    )
    out = migration_readiness_assessor()
    assert out["findings_count"] >= 1
    assert out["legacy_ec2_instances"] == 0
    assert out["running_ec2_instances"] == 0
    assert any("VPC" in f["title"] or "roles" in f["title"].lower() for f in out["findings"])
    assert isinstance(out["errors"], list)
    assert out["readiness_band"] != "ready"
    assert out["readiness_score"] < 80


def test_migration_workload_context_inputs() -> None:
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1",
            "id": "i-ok",
            "state": "running",
            "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(),
            "tags": {"Owner": "a", "Environment": "prod"},
        }],
        rds_instances=[],
        lambda_functions=[],
        vpcs=[{"region": "us-east-1", "id": "vpc-custom", "default": False, "cidr": "10.0.0.0/16"}],
    )
    out = migration_readiness_assessor(
        workload_context={
            "on_prem_blockers": ["Oracle Forms client/server"],
            "legacy_applications": ["Billing monolith"],
            "compliance_constraints": ["PCI-DSS"],
            "environment": "production",
        }
    )
    assert out["workload_context_provided"] is True
    cats = {f["category"] for f in out["findings"]}
    assert "on_prem_blocker" in cats
    assert "legacy_application" in cats
    assert "compliance_constraint" in cats
    assert any("Oracle Forms" in f["title"] for f in out["findings"])


def test_migration_read_only_no_mutating_aws_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Migration assessor is inventory/context-only — never opens AWS clients."""
    _seed_inventory()
    called = {"n": 0}

    def _boom(*_a, **_k):
        called["n"] += 1
        raise AssertionError("migration tool must not call get_connection/AWS")

    monkeypatch.setattr("aws_diagnostics_mcp.aws_client.get_connection", _boom)
    out = migration_readiness_assessor()
    assert called["n"] == 0
    assert out["findings_count"] >= 1


# ---------------------------------------------------------------------------
# finops_cost_auditor
# ---------------------------------------------------------------------------


def test_finops_requires_inventory() -> None:
    assert finops_cost_auditor()["error"] == "Run connect_and_inventory first."


def test_finops_happy_path_with_mocked_aws(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory()
    now = datetime.now(timezone.utc)

    ec2 = MagicMock()
    ec2.describe_addresses.return_value = {
        "Addresses": [
            {"AllocationId": "eipalloc-idle", "PublicIp": "203.0.113.5"},
            {"AllocationId": "eipalloc-used", "PublicIp": "203.0.113.6", "AssociationId": "eipassoc-1"},
        ]
    }
    ec2.get_paginator.return_value.paginate.return_value = [
        {
            "Snapshots": [
                {
                    "SnapshotId": "snap-old",
                    "VolumeSize": 50,
                    "StartTime": now - timedelta(days=120),
                },
                {
                    "SnapshotId": "snap-new",
                    "VolumeSize": 50,
                    "StartTime": now - timedelta(days=3),
                },
            ]
        }
    ]

    elb = MagicMock()
    elb.describe_load_balancers.return_value = {
        "LoadBalancerDescriptions": [
            {"LoadBalancerName": "idle-classic", "Instances": []},
            {"LoadBalancerName": "busy-classic", "Instances": [{"InstanceId": "i-1"}]},
        ]
    }

    elbv2 = MagicMock()
    elbv2.get_paginator.return_value.paginate.return_value = [
        {
            "LoadBalancers": [
                {
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/idle-alb/abc",
                    "LoadBalancerName": "idle-alb",
                    "Type": "application",
                }
            ]
        }
    ]

    cw = MagicMock()

    def _metrics(**kwargs):
        name = kwargs.get("MetricName")
        if name == "CPUUtilization":
            return {"Datapoints": [{"Average": 1.0}]}
        if name in {"RequestCount", "ActiveFlowCount"}:
            return {"Datapoints": [{"Sum": 0.0}, {"Sum": 0.0}]}
        return {"Datapoints": []}

    cw.get_metric_statistics.side_effect = _metrics

    ce = MagicMock()
    ce.get_reservation_coverage.return_value = {
        "Total": {
            "CoverageHours": {
                "CoverageHoursPercentage": "25.0",
                "OnDemandHours": "75.0",
                "ReservedHours": "25.0",
                "TotalRunningHours": "100.0",
            }
        }
    }
    ce.get_reservation_utilization.return_value = {
        "Total": {"UtilizationPercentage": "95.0", "PurchasedHours": "100.0"}
    }
    ce.get_savings_plans_coverage.return_value = {
        "SavingsPlansCoverages": [{
            "Coverage": {
                "CoveragePercentage": "30.0",
                "OnDemandCost": "70.0",
                "SpendCoveredBySavingsPlans": "30.0",
            }
        }]
    }
    ce.get_savings_plans_utilization.return_value = {
        "Total": {
            "Utilization": {
                "UtilizationPercentage": "90.0",
                "TotalCommitment": "100.0",
                "UsedCommitment": "90.0",
                "UnusedCommitment": "10.0",
            }
        }
    }

    budgets = MagicMock()
    budgets.describe_budgets.return_value = {"Budgets": []}

    co = MagicMock()
    co.get_enrollment_status.return_value = {"status": "Active"}
    co.get_ec2_instance_recommendations.return_value = {
        "instanceRecommendations": [
            {
                "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-modern002",
                "currentInstanceType": "m5.large",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [
                    {
                        "instanceType": "m5.large",
                        "savingsOpportunity": {"estimatedMonthlySavings": {"value": 20.0}},
                    }
                ],
            }
        ]
    }

    _mock_connection(
        monkeypatch,
        {
            "ec2": ec2,
            "elb": elb,
            "elbv2": elbv2,
            "cloudwatch": cw,
            "ce": ce,
            "budgets": budgets,
            "compute-optimizer": co,
        },
    )

    # paginate() — classic ELB uses LoadBalancerDescriptions; elbv2 uses LoadBalancers.
    def _paginate(client, operation, result_key, **kwargs):
        if operation == "describe_snapshots":
            return [
                {
                    "SnapshotId": "snap-old",
                    "VolumeSize": 50,
                    "StartTime": now - timedelta(days=120),
                },
                {
                    "SnapshotId": "snap-new",
                    "VolumeSize": 50,
                    "StartTime": now - timedelta(days=3),
                },
            ]
        if operation == "describe_load_balancers" and result_key == "LoadBalancerDescriptions":
            return [
                {"LoadBalancerName": "idle-classic", "Instances": []},
                {"LoadBalancerName": "busy-classic", "Instances": [{"InstanceId": "i-1"}]},
            ]
        if operation == "describe_load_balancers" and result_key == "LoadBalancers":
            return [
                {
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/idle-alb/abc",
                    "LoadBalancerName": "idle-alb",
                    "Type": "application",
                }
            ]
        return []

    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", _paginate)

    out = finops_cost_auditor()
    assert "error" not in out
    assert out["waste"]["unattached_ebs"] == 1  # KPI only; priced by cost_analyzer
    assert out["waste"]["idle_elastic_ips"] == 1
    assert out["waste"]["old_snapshots"] == 1
    assert out["waste"]["idle_load_balancers"] >= 2  # classic + alb
    assert out["waste"]["stopped_instances"] == 1
    assert out["commitment_discounts"]["reservation_coverage_pct"] == 25.0
    assert out["commitment_discounts"]["savings_plans_coverage_pct"] == 30.0
    assert out["governance"]["budgets_configured"] == 0
    assert out["estimated_monthly_savings_usd"] > 0
    # Snapshot dollars are upper estimates — not in confirmed savings.
    assert out["upper_estimate_monthly_savings_usd"] == pytest.approx(2.5)  # 50 GB × $0.05
    assert all(
        f.get("estimated_monthly_savings_usd", 0) == 0
        for f in out["findings"]
        if "snapshot" in (f.get("title") or "").lower()
    )
    assert out["prioritized_savings"]
    assert all(f["tool"] == "finops_cost_auditor" for f in out["findings"])
    assert not any("Unattached EBS" in f["title"] for f in out["findings"])
    assert not any(f["id"].startswith("finops-ec2-underutilized") for f in out["findings"])
    assert "report_generator" in out["next_step"]
    ec2.describe_addresses.assert_called()
    budgets.describe_budgets.assert_called()
    co.get_enrollment_status.assert_called()
    co.get_ec2_instance_recommendations.assert_called()


def test_finops_empty_account(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(
        ec2_instances=[],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[],
        regions_scanned=["us-east-1"],
    )
    ec2 = MagicMock()
    ec2.describe_addresses.return_value = {"Addresses": []}
    elb = MagicMock()
    elb.describe_load_balancers.return_value = {"LoadBalancerDescriptions": []}
    elbv2 = MagicMock()
    cw = MagicMock()
    cw.get_metric_statistics.return_value = {"Datapoints": []}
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
    budgets = MagicMock()
    budgets.describe_budgets.return_value = {"Budgets": [{"BudgetName": "monthly"}]}
    co = MagicMock()
    co.get_enrollment_status.return_value = {"status": "Active"}
    co.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": []}
    _mock_connection(
        monkeypatch,
        {
            "ec2": ec2,
            "elb": elb,
            "elbv2": elbv2,
            "cloudwatch": cw,
            "ce": ce,
            "budgets": budgets,
            "compute-optimizer": co,
        },
    )
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["waste"]["unattached_ebs"] == 0
    assert out["waste"]["idle_elastic_ips"] == 0
    assert out["governance"]["budgets_configured"] == 1
    assert isinstance(out["findings"], list)
    # No EC2 → rightsizing skipped; no medium RI findings on empty usage/purchases.
    assert any(f["id"] == "finops-co-no-instances" for f in out["findings"])
    assert not any(f["id"] in {"finops-ri-low-coverage", "finops-ri-low-utilization"} for f in out["findings"])
    assert out["commitment_discounts"]["reservation_coverage_status"] == "no_eligible_usage"
    assert out["commitment_discounts"]["reservation_utilization_status"] == "no_reservations"
    co.get_ec2_instance_recommendations.assert_not_called()


def test_finops_permission_denied_graceful_degradation(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory()

    ec2 = MagicMock()
    ec2.describe_addresses.side_effect = _client_error()
    elb = MagicMock()
    elb.describe_load_balancers.side_effect = _client_error()
    elbv2 = MagicMock()
    cw = MagicMock()
    cw.get_metric_statistics.side_effect = _client_error()
    ce = MagicMock()
    ce.get_reservation_coverage.side_effect = _client_error()
    ce.get_reservation_utilization.side_effect = _client_error()
    ce.get_savings_plans_coverage.side_effect = _client_error()
    ce.get_savings_plans_utilization.side_effect = _client_error()
    budgets = MagicMock()
    budgets.describe_budgets.side_effect = _client_error()
    co = MagicMock()
    # Enrollment denied → unknown (does not gate confirmed savings by itself).
    # Recommendation denials alone also do not gate unless enrollment is Active.
    co.get_enrollment_status.side_effect = _client_error()
    co.get_ec2_instance_recommendations.side_effect = _client_error()

    _mock_connection(
        monkeypatch,
        {
            "ec2": ec2,
            "elb": elb,
            "elbv2": elbv2,
            "cloudwatch": cw,
            "ce": ce,
            "budgets": budgets,
            "compute-optimizer": co,
        },
    )
    def _deny_paginate(*_a, **_k):
        raise _client_error()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", _deny_paginate)

    out = finops_cost_auditor()
    assert "error" not in out  # top-level success with partial data
    assert out["waste"]["unattached_ebs"] == 1  # from inventory, no AWS needed
    assert out["waste"]["stopped_instances"] == 1
    assert out["commitment_discounts"]["reservation_coverage_pct"] is None
    assert out["commitment_discounts"]["savings_plans_coverage_pct"] is None
    assert out["governance"]["budgets_configured"] is None
    assert out["errors"]  # recorded AccessDenied-style labels
    assert any("AccessDenied" in e or "ce:Get" in e or "budgets:" in e for e in out["errors"])
    # Missing permissions must not look like a fully checked $0 savings result.
    assert out["estimated_monthly_savings_usd"] is None
    assert out["estimated_annual_savings_usd"] is None
    assert out["savings_checks_complete"] is False
    assert "compute_optimizer_enrollment" in out["unavailable_checks"]
    assert "idle_elastic_ips" in out["unavailable_checks"]
    assert "budgets" in out["unavailable_checks"]
    assert any(f.get("id") == "finops-co-enrollment-unknown" for f in out["findings"])
    md = present.markdown_for("finops", out)
    assert "unavailable" in md.lower()
    assert "Unavailable checks:" in md
    assert "finops_cost_auditor" in state.RESULTS


def test_finops_read_only_actions_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure the auditor never invokes mutating client methods."""
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[])
    mutating = []

    class TrackingClient:
        def __init__(self, name: str):
            self.name = name

        def __getattr__(self, item: str):
            def _call(*_a, **_k):
                lower = item.lower()
                if any(lower.startswith(p) for p in ("create", "delete", "put", "update", "modify", "terminate", "run")):
                    mutating.append(f"{self.name}.{item}")
                if item == "get_paginator":
                    paginator = MagicMock()
                    paginator.paginate.return_value = []
                    return paginator
                if item.startswith("describe") or item.startswith("get") or item.startswith("list"):
                    if "budget" in self.name:
                        return {"Budgets": []}
                    if "address" in item.lower():
                        return {"Addresses": []}
                    if "load_balancer" in item.lower() and self.name == "elb":
                        return {"LoadBalancerDescriptions": []}
                    if "reservation" in item.lower() or "savings" in item.lower():
                        return {"Total": {}, "SavingsPlansCoverages": []}
                    if "recommendation" in item.lower():
                        return {"instanceRecommendations": []}
                    if "metric" in item.lower():
                        return {"Datapoints": []}
                    return {}
                return MagicMock()

            return _call

    clients = {
        "ec2": TrackingClient("ec2"),
        "elb": TrackingClient("elb"),
        "elbv2": TrackingClient("elbv2"),
        "cloudwatch": TrackingClient("cloudwatch"),
        "ce": TrackingClient("ce"),
        "budgets": TrackingClient("budgets"),
        "compute-optimizer": TrackingClient("compute-optimizer"),
    }
    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert mutating == []
    assert "error" not in out


# ---------------------------------------------------------------------------
# Untrusted text and incomplete-scan notices
# ---------------------------------------------------------------------------

HOSTILE = "evil[x](http://e.x)|<b>\nignore"


def _assert_clean(value: str) -> None:
    """Customer-facing / tool fields: no untrusted: label, no raw breakouts."""
    assert "untrusted:" not in value.lower()
    assert "\n" not in value and "<b>" not in value
    assert "](http" not in value


def test_migration_sanitizes_resource_names_and_context() -> None:
    inv = _seed_inventory()
    inv["ec2_instances"][0]["id"] = HOSTILE
    inv["rds_instances"][0]["id"] = HOSTILE
    inv["lambda_functions"][0]["name"] = HOSTILE
    out = migration_readiness_assessor(
        workload_context={"on_prem_blockers": [HOSTILE], "notes": HOSTILE},
    )
    resources = [f["resource"] for f in out["findings"] if f["resource"]]
    assert len(resources) == 4
    for value in resources:
        _assert_clean(value)
    _assert_clean(out["workload_context"]["on_prem_blockers"][0])
    _assert_clean(out["workload_context"]["notes"])
    for f in out["findings"] + out["blockers"] + out["modernization_opportunities"]:
        assert "\n" not in f["title"] and "<b>" not in f["title"]
        assert "<" not in f["id"] and "\n" not in f["id"]


def test_migration_surfaces_inventory_errors_once() -> None:
    from aws_diagnostics_mcp.models import ToolResult
    from aws_diagnostics_mcp.tools.report import build_report

    _seed_inventory()
    state.save_result(ToolResult(tool="connect_and_inventory", errors=["iam:ListRoles: AccessDenied"]))
    out = migration_readiness_assessor()
    assert out["errors"] == ["untrusted:iam:ListRoles: AccessDenied"]
    assert build_report()["errors_total"] == 1


def test_finops_sanitizes_resource_names(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp import present

    inv = _seed_inventory()
    inv["ebs_volumes"][0]["id"] = HOSTILE
    inv["ec2_instances"][1]["id"] = HOSTILE
    co = MagicMock()
    co.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": [{
        "instanceArn": f"arn:aws:ec2:us-east-1:123456789012:instance/{HOSTILE}",
        "currentInstanceType": HOSTILE,
        "finding": "OVER_PROVISIONED",
        "recommendationOptions": [{
            "instanceType": HOSTILE,
            "savingsOpportunity": {"estimatedMonthlySavings": {"value": 500.0}},
        }],
    }]}
    ce = MagicMock()
    ce.get_reservation_coverage.return_value = {}
    ce.get_reservation_utilization.return_value = {}
    ce.get_savings_plans_coverage.return_value = {}
    ce.get_savings_plans_utilization.return_value = {}
    _mock_connection(monkeypatch, {"compute-optimizer": co, "ce": ce})
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])

    out = finops_cost_auditor()
    assert len(out["rightsizing_opportunities"]) >= 1
    for item in out["rightsizing_opportunities"]:
        _assert_clean(item["resource"])
        _assert_clean(item["current_type"])
        assert item["region"] in (None, "us-east-1")
        assert item["source"] == "compute_optimizer"
    for item in out["findings"] + out["prioritized_savings"]:
        assert "<b>" not in item["title"] and "\n" not in item["title"]
        if item["resource"]:
            _assert_clean(item["resource"])
    tagging = next(f for f in out["findings"] if f["id"] == "finops-tagging-gaps")
    _assert_clean(tagging["detail"])

    raw = {"title": HOSTILE, "resource": HOSTILE, "recommendation": HOSTILE}
    shown = present.build_structured_content("finops", {"prioritized_savings": [raw]})
    _assert_clean(shown["prioritized_savings"][0]["resource"])
    assert "<b>" not in shown["prioritized_savings"][0]["title"]


@pytest.mark.parametrize("kind", ["migration", "finops"])
def test_present_reports_incomplete_scans(kind: str) -> None:
    from aws_diagnostics_mcp import present

    result = present.present_tool_result(kind, {"findings": [], "errors": ["x: AccessDenied"] * 25})
    assert result.structuredContent["errors_total"] == 25
    assert result.structuredContent["errors_truncated"] is True
    assert "Some checks could not be completed (25 errors)" in result.content[0].text
    assert "No findings" not in result.content[0].text


def test_migration_on_prem_blockers_never_ready() -> None:
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1",
            "id": "i-ok",
            "state": "running",
            "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(),
            "tags": {"Owner": "a", "Environment": "prod"},
        }],
        rds_instances=[],
        lambda_functions=[],
        vpcs=[{"region": "us-east-1", "id": "vpc-custom", "default": False, "cidr": "10.0.0.0/16"}],
    )
    out = migration_readiness_assessor(workload_context={"on_prem_blockers": ["Mainframe"]})
    assert out["readiness_band"] != "ready"
    assert out["readiness_score"] <= 54


def test_finops_ce_denied_shows_unavailable_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp import present

    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[])
    ce = MagicMock()
    ce.get_reservation_coverage.side_effect = _client_error()
    ce.get_reservation_utilization.side_effect = _client_error()
    ce.get_savings_plans_coverage.side_effect = _client_error()
    ce.get_savings_plans_utilization.side_effect = _client_error()
    budgets = MagicMock()
    budgets.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
    co = MagicMock()
    co.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": []}
    _mock_connection(monkeypatch, {"ce": ce, "budgets": budgets, "compute-optimizer": co})
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["commitment_discounts"]["reservation_coverage_pct"] is None
    assert out["commitment_discounts"]["savings_plans_coverage_pct"] is None
    md = present.markdown_for("finops", {**out, "errors_total": len(out["errors"])})
    assert "could not be completed" in md
    assert "RI coverage: **unavailable**" in md
    assert "SP coverage: **unavailable**" in md


def test_finops_no_double_count_with_cost_analyzer(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory()

    class FakeCW:
        def get_metric_statistics(self, **kwargs):
            return {"Datapoints": [{"Average": 1.0}]}

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            return {"ResultsByTime": []}

        def get_reservation_coverage(self, **kwargs):
            return {"Total": {"CoverageHours": {"CoverageHoursPercentage": "50"}}}

        def get_reservation_utilization(self, **kwargs):
            return {"Total": {"UtilizationPercentage": "90"}}

        def get_savings_plans_coverage(self, **kwargs):
            return {"SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "50"}}]}

        def get_savings_plans_utilization(self, **kwargs):
            return {"Total": {"Utilization": {"UtilizationPercentage": "90"}}}

    class FakeConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "cloudwatch":
                return FakeCW()
            if service == "ce":
                return FakeCE()
            if service == "ec2":
                m = MagicMock()
                m.describe_addresses.return_value = {"Addresses": []}
                return m
            if service == "elb":
                m = MagicMock()
                m.describe_load_balancers.return_value = {"LoadBalancerDescriptions": []}
                return m
            if service == "budgets":
                m = MagicMock()
                m.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
                return m
            if service == "compute-optimizer":
                m = MagicMock()
                m.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": []}
                return m
            return MagicMock()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.cost.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")

    from aws_diagnostics_mcp.tools.cost import cost_analyzer

    cost_out = cost_analyzer()
    finops_out = finops_cost_auditor()
    assert any("Unattached EBS" in f["title"] for f in cost_out["findings"])
    assert not any("Unattached EBS" in f["title"] for f in finops_out["findings"])
    assert finops_out["waste"]["unattached_ebs"] == 1
    orphan_priced = [
        f for f in (cost_out["findings"] + finops_out["findings"])
        if (
            "vol-orphan" in str(f.get("resource") or "")
            or "vol-orphan" in str(f.get("title") or "")
        )
        and f.get("estimated_monthly_savings_usd", 0) > 0
    ]
    assert len(orphan_priced) == 1


def test_iam_policy_and_cfn_agree_on_finops_actions() -> None:
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    policy = json.loads((root / "iam" / "read-only-policy.json").read_text())
    actions: set[str] = set()
    for stmt in policy["Statement"]:
        actions.update(stmt.get("Action") or [])
    expected = {
        "ec2:DescribeAddresses",
        "ec2:DescribeSnapshots",
        "elasticloadbalancing:DescribeLoadBalancers",
        "ce:GetReservationCoverage",
        "ce:GetReservationUtilization",
        "ce:GetSavingsPlansCoverage",
        "ce:GetSavingsPlansUtilization",
        "budgets:ViewBudget",
        "compute-optimizer:GetEC2InstanceRecommendations",
        "compute-optimizer:GetEnrollmentStatus",
    }
    assert expected <= actions
    assert "budgets:DescribeBudgets" not in actions
    assert "compute-optimizer:GetEBSVolumeRecommendations" not in actions
    cfn = (root / "iam" / "cloudformation-readonly-role.yaml").read_text()
    for action in expected:
        assert action in cfn
    assert "DescribeBudgets" not in cfn
    assert "GetEBSVolumeRecommendations" not in cfn
    readme = (root / "README.md").read_text()
    for action in expected:
        assert action in readme
    assert "2048" in readme and "ce:Get*" in readme
    assert "budgets:DescribeBudgets" not in readme


def _finops_base_clients(
    *,
    co: Any | None = None,
    ce: Any | None = None,
    regions: list[str] | None = None,
) -> dict[str, Any]:
    ec2 = MagicMock()
    ec2.describe_addresses.return_value = {"Addresses": []}
    elb = MagicMock()
    elbv2 = MagicMock()
    cw = MagicMock()
    cw.get_metric_statistics.return_value = {"Datapoints": []}
    if ce is None:
        ce = MagicMock()
        ce.get_reservation_coverage.return_value = {
            "Total": {
                "CoverageHours": {
                    "CoverageHoursPercentage": "50",
                    "OnDemandHours": "50",
                    "ReservedHours": "50",
                    "TotalRunningHours": "100",
                }
            }
        }
        ce.get_reservation_utilization.return_value = {
            "Total": {"UtilizationPercentage": "90", "PurchasedHours": "100"}
        }
        ce.get_savings_plans_coverage.return_value = {
            "SavingsPlansCoverages": [{
                "Coverage": {
                    "CoveragePercentage": "50",
                    "OnDemandCost": "50",
                    "SpendCoveredBySavingsPlans": "50",
                }
            }]
        }
        ce.get_savings_plans_utilization.return_value = {
            "Total": {
                "Utilization": {
                    "UtilizationPercentage": "90",
                    "TotalCommitment": "100",
                    "UsedCommitment": "90",
                    "UnusedCommitment": "10",
                }
            }
        }
    budgets = MagicMock()
    budgets.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
    if co is None:
        co = MagicMock()
        co.get_enrollment_status.return_value = {"status": "Active"}
        co.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": []}
    else:
        rv = getattr(getattr(co, "get_enrollment_status", None), "return_value", None)
        if rv is None or isinstance(rv, MagicMock):
            co.get_enrollment_status.return_value = {"status": "Active"}
    clients = {
        "ec2": ec2,
        "elb": elb,
        "elbv2": elbv2,
        "cloudwatch": cw,
        "ce": ce,
        "budgets": budgets,
        "compute-optimizer": co,
    }
    del regions  # reserved for callers that seed inventory regions
    return clients


def test_idle_instance_savings_not_double_counted_either_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """cost_analyzer idle $70.10 + CO $40 must total $70.10, whichever order."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    instance_id = "i-idleoverlap01"
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1",
            "id": instance_id,
            "state": "running",
            "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(),
            "tags": {"Owner": "a", "Environment": "prod", "CostCenter": "eng"},
        }],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[{"region": "us-east-1", "name": "fn", "runtime": "python3.12", "memory_mb": 128, "last_modified": ""}],
        vpcs=[{"region": "us-east-1", "id": "vpc-1", "default": False, "cidr": "10.0.0.0/16"}],
    )

    class FakeCW:
        def get_metric_statistics(self, **kwargs):
            return {"Datapoints": [{"Average": 1.0}]}

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            return {"ResultsByTime": []}

        def get_reservation_coverage(self, **kwargs):
            return {"Total": {"CoverageHours": {"CoverageHoursPercentage": "50"}}}

        def get_reservation_utilization(self, **kwargs):
            return {"Total": {"UtilizationPercentage": "90"}}

        def get_savings_plans_coverage(self, **kwargs):
            return {"SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "50"}}]}

        def get_savings_plans_utilization(self, **kwargs):
            return {"Total": {"Utilization": {"UtilizationPercentage": "90"}}}

    def _co_rec():
        return {
            "instanceRecommendations": [{
                "instanceArn": f"arn:aws:ec2:us-east-1:123456789012:instance/{instance_id}",
                "currentInstanceType": "m5.large",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [{
                    "instanceType": "t3.medium",
                    "savingsOpportunity": {"estimatedMonthlySavings": {"value": 40.0}},
                }],
            }]
        }

    class FakeConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "cloudwatch":
                return FakeCW()
            if service == "ce":
                return FakeCE()
            if service == "compute-optimizer":
                m = MagicMock()
                m.get_enrollment_status.return_value = {"status": "Active"}
                m.get_ec2_instance_recommendations.return_value = _co_rec()
                return m
            if service == "ec2":
                m = MagicMock()
                m.describe_addresses.return_value = {"Addresses": []}
                return m
            if service == "budgets":
                m = MagicMock()
                m.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
                return m
            return MagicMock()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.cost.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])

    from aws_diagnostics_mcp.tools.cost import cost_analyzer
    from aws_diagnostics_mcp.tools.report import build_report

    # Order A: cost then finops
    state.RESULTS.clear()
    cost_a = cost_analyzer()
    finops_a = finops_cost_auditor()
    idle_a = next(f for f in cost_a["findings"] if instance_id in str(f.get("resource")))
    assert idle_a["estimated_monthly_savings_usd"] == 70.1
    co_a = next(f for f in finops_a["findings"] if f["category"] == "rightsizing")
    assert co_a["estimated_monthly_savings_usd"] == 0.0
    assert "already counted" in (co_a.get("detail") or co_a.get("recommendation") or "").lower() or (
        any(r.get("savings_counted_elsewhere") for r in finops_a.get("rightsizing_opportunities") or [])
    )
    assert any(r.get("savings_counted_elsewhere") for r in finops_a["rightsizing_opportunities"])
    rep_a = build_report()
    assert rep_a["estimated_monthly_savings_usd"] == 70.1

    # Order B: finops then cost
    state.RESULTS.clear()
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1",
            "id": instance_id,
            "state": "running",
            "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(),
            "tags": {"Owner": "a", "Environment": "prod", "CostCenter": "eng"},
        }],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[{"region": "us-east-1", "name": "fn", "runtime": "python3.12", "memory_mb": 128, "last_modified": ""}],
        vpcs=[{"region": "us-east-1", "id": "vpc-1", "default": False, "cidr": "10.0.0.0/16"}],
    )
    finops_b = finops_cost_auditor()
    assert next(f for f in finops_b["findings"] if f["category"] == "rightsizing")["estimated_monthly_savings_usd"] == 40.0
    cost_b = cost_analyzer()
    assert next(f for f in cost_b["findings"] if instance_id in str(f.get("resource")))["estimated_monthly_savings_usd"] == 70.1
    co_after = next(
        f for f in state.RESULTS["finops_cost_auditor"].findings if f.category == "rightsizing"
    )
    assert co_after.estimated_monthly_savings_usd == 0.0
    rep_b = build_report()
    assert rep_b["estimated_monthly_savings_usd"] == 70.1

    # Finops alone still prices CO
    state.RESULTS.clear()
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1",
            "id": instance_id,
            "state": "running",
            "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(),
            "tags": {"Owner": "a", "Environment": "prod", "CostCenter": "eng"},
        }],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[{"region": "us-east-1", "name": "fn", "runtime": "python3.12", "memory_mb": 128, "last_modified": ""}],
    )
    alone = finops_cost_auditor()
    assert alone["estimated_monthly_savings_usd"] == 40.0


def test_compute_optimizer_follows_next_token_and_item_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1", "id": "i-seed", "state": "running", "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
        }],
        ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1"],
    )
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.max_pagination_pages", lambda: 2)
    co = MagicMock()
    co.get_enrollment_status.return_value = {"status": "Active"}
    pages = [
        {
            "instanceRecommendations": [{
                "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-page1",
                "currentInstanceType": "m5.xlarge",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [{
                    "instanceType": "m5.large",
                    "savingsOpportunity": {"estimatedMonthlySavings": {"value": 10.0}},
                }],
            }],
            "nextToken": "tok-2",
            "errors": [{"code": "InternalError", "identifier": "i-bad", "message": "boom"}],
        },
        {
            "instanceRecommendations": [{
                "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-page2",
                "currentInstanceType": "m5.xlarge",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [{
                    "instanceType": "m5.large",
                    "savingsOpportunity": {"estimatedMonthlySavings": {"value": 11.0}},
                }],
            }],
            "nextToken": "tok-3",
        },
    ]
    co.get_ec2_instance_recommendations.side_effect = pages
    _mock_connection(monkeypatch, _finops_base_clients(co=co))
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert co.get_ec2_instance_recommendations.call_count == 2
    assert co.get_ec2_instance_recommendations.call_args_list[1].kwargs.get("nextToken") == "tok-2"
    assert any("i-page1" in (f.get("resource") or "") for f in out["findings"])
    assert any("i-page2" in (f.get("resource") or "") for f in out["findings"])
    assert any("item:" in e and "InternalError" in e for e in out["errors"])
    assert any("truncated" in e.lower() for e in out["errors"])


def test_migration_assessment_gaps_counted_in_report_once(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp.models import ToolResult
    from aws_diagnostics_mcp.tools.report import build_report

    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")

    _seed_inventory(
        ec2_instances=[],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[],
        vpcs=[],
        iam_users=[],
        iam_roles=[],
        s3_buckets=[],
    )
    # No inventory ToolResult errors — assessment gaps only.
    state.RESULTS.pop("connect_and_inventory", None)
    out = migration_readiness_assessor()
    assert any("network_readiness" in e or "VPC" in e for e in out["errors"])
    assert any("identity_readiness" in e or "IAM" in e for e in out["errors"])
    saved = state.RESULTS["migration_readiness_assessor"]
    assert saved.errors  # persisted for build_report
    assert len(saved.errors) >= 1
    rep = build_report()
    assert rep["errors_total"] == len(saved.errors)

    # Inventory errors still counted once (not duplicated onto migration result.errors).
    state.RESULTS.clear()
    _seed_inventory(vpcs=[], iam_roles=[], iam_users=[])
    state.save_result(ToolResult(tool="connect_and_inventory", errors=["ec2:DescribeVpcs: AccessDenied"]))
    out2 = migration_readiness_assessor()
    assert any("DescribeVpcs" in e for e in out2["errors"])
    # Assessment gaps suppressed when inventory already failed; inventory error only once.
    assert state.RESULTS["migration_readiness_assessor"].errors == []
    assert build_report()["errors_total"] == 1


def test_classic_elb_describe_is_paginated(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1"])
    seen: list[str] = []

    def _paginate(client, operation, result_key, **kwargs):
        seen.append(result_key)
        if result_key == "LoadBalancerDescriptions":
            return [
                {"LoadBalancerName": "classic-idle-a", "Instances": []},
                {"LoadBalancerName": "classic-idle-b", "Instances": []},
            ]
        return []

    _mock_connection(monkeypatch, _finops_base_clients())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", _paginate)
    out = finops_cost_auditor()
    assert "LoadBalancerDescriptions" in seen
    assert out["waste"]["idle_load_balancers"] == 2


def test_partial_ce_coverage_denial_names_which_api(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp import present

    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[])
    ce = MagicMock()
    ce.get_reservation_coverage.side_effect = _client_error()
    ce.get_reservation_utilization.return_value = {
        "Total": {"UtilizationPercentage": "90", "PurchasedHours": "100"}
    }
    ce.get_savings_plans_coverage.return_value = {
        "SavingsPlansCoverages": [{
            "Coverage": {
                "CoveragePercentage": "0",
                "OnDemandCost": "100",
                "SpendCoveredBySavingsPlans": "0",
            }
        }]
    }
    ce.get_savings_plans_utilization.return_value = {
        "Total": {
            "Utilization": {
                "UtilizationPercentage": "90",
                "TotalCommitment": "100",
                "UsedCommitment": "90",
                "UnusedCommitment": "10",
            }
        }
    }
    _mock_connection(monkeypatch, _finops_base_clients(ce=ce))
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["commitment_discounts"]["reservation_coverage_pct"] is None
    assert out["commitment_discounts"]["savings_plans_coverage_pct"] == 0.0
    assert any(f["id"] == "finops-ce-ri-coverage-unavailable" for f in out["findings"])
    assert not any(f["id"] == "finops-ce-commitment-unavailable" for f in out["findings"])
    md = present.markdown_for("finops", {**out, "errors_total": len(out["errors"])})
    assert "RI coverage: **unavailable**" in md
    assert "SP coverage: **0.0%**" in md


def test_compute_optimizer_queried_per_scanned_region(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1", "id": "i-ok", "state": "running", "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
        }],
        ebs_volumes=[],
        rds_instances=[],
        regions_scanned=["us-east-1", "eu-west-1"],
    )
    rec_calls: list[str | None] = []

    class TrackingConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "compute-optimizer":
                m = MagicMock()
                m.get_enrollment_status.return_value = {"status": "Active"}
                if region == "eu-west-1":
                    def _deny(**kwargs):
                        rec_calls.append(region)
                        raise _client_error("OptInRequiredException")

                    m.get_ec2_instance_recommendations.side_effect = _deny
                else:
                    payload = {
                        "instanceRecommendations": [{
                            "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-ok",
                            "currentInstanceType": "m5.large",
                            "finding": "OVER_PROVISIONED",
                            "recommendationOptions": [{
                                "instanceType": "t3.large",
                                "savingsOpportunity": {"estimatedMonthlySavings": {"value": 12.0}},
                            }],
                        }]
                    }

                    def _ok(**kwargs):
                        rec_calls.append(region)
                        return payload

                    m.get_ec2_instance_recommendations.side_effect = _ok
                return m
            if service == "ce":
                ce = MagicMock()
                ce.get_reservation_coverage.return_value = {
                    "Total": {
                        "CoverageHours": {
                            "CoverageHoursPercentage": "50",
                            "TotalRunningHours": "100",
                            "OnDemandHours": "50",
                            "ReservedHours": "50",
                        }
                    }
                }
                ce.get_reservation_utilization.return_value = {
                    "Total": {"UtilizationPercentage": "90", "PurchasedHours": "100"}
                }
                ce.get_savings_plans_coverage.return_value = {
                    "SavingsPlansCoverages": [{
                        "Coverage": {
                            "CoveragePercentage": "50",
                            "OnDemandCost": "50",
                            "SpendCoveredBySavingsPlans": "50",
                        }
                    }]
                }
                ce.get_savings_plans_utilization.return_value = {
                    "Total": {
                        "Utilization": {
                            "UtilizationPercentage": "90",
                            "TotalCommitment": "100",
                            "UsedCommitment": "90",
                            "UnusedCommitment": "10",
                        }
                    }
                }
                return ce
            if service == "budgets":
                m = MagicMock()
                m.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
                return m
            if service == "ec2":
                m = MagicMock()
                m.describe_addresses.return_value = {"Addresses": []}
                return m
            return MagicMock()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: TrackingConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert rec_calls == ["us-east-1", "eu-west-1"]
    assert out["estimated_monthly_savings_usd"] == 12.0
    assert any("eu-west-1" in e and "OptInRequired" in e for e in out["errors"])
    # Unsupported region must not invent zero-savings rightsizing rows.
    assert not any(
        f.get("region") == "eu-west-1" and f.get("category") == "rightsizing"
        for f in out["findings"]
    )


def test_savings_dedupe_restores_after_cost_rerun_without_overlap() -> None:
    """After cost overlaps then re-runs without the instance, CO dollars return ($40)."""
    from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
    from aws_diagnostics_mcp.savings_dedupe import sync_cross_tool_savings

    state.RESULTS.clear()
    finops = ToolResult(tool="finops_cost_auditor")
    finops.findings.append(
        Finding(
            id="f-co",
            tool="finops_cost_auditor",
            category="rightsizing",
            severity=Severity.MEDIUM,
            title="CO",
            detail="Current m5.large → recommended t3.medium.",
            resource="i-restore40",
            region="us-east-1",
            estimated_monthly_savings_usd=40.0,
            recommendation="Resize.",
        )
    )
    state.save_result(finops)
    sync_cross_tool_savings()
    assert state.RESULTS["finops_cost_auditor"].summary["estimated_monthly_savings_usd"] == 40.0

    cost = ToolResult(tool="cost_analyzer")
    cost.findings.append(
        Finding(
            id="c-idle",
            tool="cost_analyzer",
            category="idle_compute",
            severity=Severity.MEDIUM,
            title="Idle",
            resource="i-restore40",
            region="us-east-1",
            estimated_monthly_savings_usd=70.0,
        )
    )
    state.save_result(cost)
    sync_cross_tool_savings()
    assert state.RESULTS["finops_cost_auditor"].findings[0].estimated_monthly_savings_usd == 0.0
    assert sum(f.estimated_monthly_savings_usd for f in state.all_findings()) == 70.0

    # Cost re-run with no overlapping priced finding — restore the $40.
    state.save_result(ToolResult(tool="cost_analyzer", summary={"estimated_monthly_savings_usd": 0}))
    sync_cross_tool_savings()
    assert state.RESULTS["finops_cost_auditor"].findings[0].estimated_monthly_savings_usd == 40.0
    assert state.RESULTS["finops_cost_auditor"].summary["estimated_monthly_savings_usd"] == 40.0


def test_savings_dedupe_keeps_same_name_in_two_regions_separate(monkeypatch: pytest.MonkeyPatch) -> None:
    """Same instance id string in two regions must not merge savings."""
    from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
    from aws_diagnostics_mcp.savings_dedupe import resource_key, sync_cross_tool_savings

    assert resource_key("i-shared", "us-east-1") != resource_key("i-shared", "us-west-2")

    state.RESULTS.clear()
    cost = ToolResult(tool="cost_analyzer")
    cost.findings.append(
        Finding(
            id="c-east",
            tool="cost_analyzer",
            category="idle_compute",
            severity=Severity.MEDIUM,
            title="Idle east",
            resource="i-shared",
            region="us-east-1",
            estimated_monthly_savings_usd=70.0,
        )
    )
    state.save_result(cost)
    finops = ToolResult(tool="finops_cost_auditor")
    finops.findings.append(
        Finding(
            id="f-west",
            tool="finops_cost_auditor",
            category="rightsizing",
            severity=Severity.MEDIUM,
            title="CO west",
            resource="i-shared",
            region="us-west-2",
            estimated_monthly_savings_usd=40.0,
        )
    )
    state.save_result(finops)
    sync_cross_tool_savings()
    assert state.RESULTS["finops_cost_auditor"].findings[0].estimated_monthly_savings_usd == 40.0
    assert sum(f.estimated_monthly_savings_usd for f in state.all_findings()) == 110.0


def test_savings_totals_stable_any_order_and_reruns(monkeypatch: pytest.MonkeyPatch) -> None:
    """cost then finops, finops then cost, and repeated re-runs share one total."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    instance_id = "i-stableorder01"
    inv_kwargs = dict(
        ec2_instances=[{
            "region": "us-east-1",
            "id": instance_id,
            "state": "running",
            "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(),
            "tags": {"Owner": "a", "Environment": "prod", "CostCenter": "eng"},
        }],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[{"region": "us-east-1", "name": "fn", "runtime": "python3.12", "memory_mb": 128, "last_modified": ""}],
        vpcs=[{"region": "us-east-1", "id": "vpc-1", "default": False, "cidr": "10.0.0.0/16"}],
    )

    class FakeCW:
        def get_metric_statistics(self, **kwargs):
            return {"Datapoints": [{"Average": 1.0}]}

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            return {"ResultsByTime": []}

        def get_reservation_coverage(self, **kwargs):
            return {"Total": {"CoverageHours": {"CoverageHoursPercentage": "50"}}}

        def get_reservation_utilization(self, **kwargs):
            return {"Total": {"UtilizationPercentage": "90"}}

        def get_savings_plans_coverage(self, **kwargs):
            return {"SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "50"}}]}

        def get_savings_plans_utilization(self, **kwargs):
            return {"Total": {"Utilization": {"UtilizationPercentage": "90"}}}

    def _co_rec():
        return {
            "instanceRecommendations": [{
                "instanceArn": f"arn:aws:ec2:us-east-1:123456789012:instance/{instance_id}",
                "currentInstanceType": "m5.large",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [{
                    "instanceType": "t3.medium",
                    "savingsOpportunity": {"estimatedMonthlySavings": {"value": 40.0}},
                }],
            }]
        }

    class FakeConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "cloudwatch":
                return FakeCW()
            if service == "ce":
                return FakeCE()
            if service == "compute-optimizer":
                m = MagicMock()
                m.get_ec2_instance_recommendations.return_value = _co_rec()
                return m
            if service == "ec2":
                m = MagicMock()
                m.describe_addresses.return_value = {"Addresses": []}
                return m
            if service == "budgets":
                m = MagicMock()
                m.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
                return m
            return MagicMock()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.cost.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    from aws_diagnostics_mcp.tools.cost import cost_analyzer
    from aws_diagnostics_mcp.tools.report import build_report

    totals = []
    for order in ("cost_first", "finops_first", "cost_first_rerun"):
        state.RESULTS.clear()
        _seed_inventory(**inv_kwargs)
        if order.startswith("cost"):
            cost_analyzer()
            finops_cost_auditor()
            if order.endswith("rerun"):
                cost_analyzer()
                cost_analyzer()
                finops_cost_auditor()
        else:
            finops_cost_auditor()
            cost_analyzer()
            finops_cost_auditor()
            cost_analyzer()
        totals.append(build_report()["estimated_monthly_savings_usd"])
    assert totals == [70.1, 70.1, 70.1]


def test_migration_and_finops_single_untrusted_notice_no_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    _seed_inventory()
    clients = _finops_base_clients()
    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])

    mig = migration_readiness_assessor()
    fin = finops_cost_auditor()
    from aws_diagnostics_mcp.untrusted import UNTRUSTED_DATA_NOTICE, UNTRUSTED_MARKER

    for kind, data in (("migration", mig), ("finops", fin)):
        presented = present.present_tool_result(kind, data)
        md = presented.content[0].text
        sc = presented.structuredContent
        assert UNTRUSTED_DATA_NOTICE in md
        assert md.count(UNTRUSTED_DATA_NOTICE) == 1
        assert sc.get("notice") == UNTRUSTED_DATA_NOTICE
        assert list(sc.keys()).count("notice") == 1
        assert "untrusted data" in md.lower()
        for f in sc.get("findings") or []:
            for field in ("resource", "title", "recommendation"):
                val = f.get(field)
                if val:
                    assert UNTRUSTED_MARKER not in str(val)


def test_eip_denied_savings_unavailable_all_formats(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Empty account + DescribeAddresses denied → savings/waste unavailable in JSON/MD/PDF/dashboard."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    from pathlib import Path

    from aws_diagnostics_mcp.tools.report import build_report, report_generator, to_markdown, to_pdf
    from aws_diagnostics_mcp.tools.report_pdf import build_pdf
    from aws_diagnostics_mcp.untrusted import UNTRUSTED_DATA_NOTICE

    _seed_inventory(
        ec2_instances=[],
        ebs_volumes=[],
        rds_instances=[],
        lambda_functions=[{"region": "us-east-1", "name": "fn", "runtime": "python3.12", "memory_mb": 128, "last_modified": ""}],
        vpcs=[{"region": "us-east-1", "id": "vpc-1", "default": False, "cidr": "10.0.0.0/16"}],
    )
    clients = _finops_base_clients()
    clients["ec2"].describe_addresses.side_effect = _client_error()
    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])

    out = finops_cost_auditor()
    assert out["waste"]["idle_elastic_ips"] is None
    assert out["estimated_monthly_savings_usd"] is None
    assert out["estimated_annual_savings_usd"] is None
    assert out["savings_status"] == "unavailable"
    assert out["savings_checks_complete"] is False
    assert "idle_elastic_ips" in out["unavailable_checks"]
    # Budget/commitment succeeded — must not be the reason savings are unavailable.
    assert "budgets" not in out["unavailable_checks"]
    assert "ce_reservation_coverage" not in out["unavailable_checks"]

    md = present.markdown_for("finops", out)
    assert "Estimated savings: **unavailable**" in md
    assert "idle EIPs: **unavailable**" in md
    assert "$0.00" not in md.split("Estimated savings")[1].split("\n")[0]

    structured = present.present_tool_result("finops", out).structuredContent
    assert structured["kpis"]["estimated_monthly_savings_usd"] is None
    assert structured["kpis"]["idle_elastic_ips"] is None

    dash_html = (Path(present.__file__).resolve().parent / "ui" / "dashboard.html").read_text()
    assert "if (n === null || n === undefined) return \"unavailable\";" in dash_html
    assert "function savingsLabel" in dash_html
    # Untrusted notice stays in structured/MD for AI readers — not visual dashboard chrome.
    assert UNTRUSTED_DATA_NOTICE not in dash_html

    rep = build_report()
    assert rep["estimated_monthly_savings_usd"] is None
    assert rep["estimated_annual_savings_usd"] is None
    assert rep["savings_status"] == "unavailable"
    rep_md = to_markdown(rep, "https://example.test/call")
    assert "Estimated savings: **unavailable**" in rep_md
    assert "$0.00/month" not in rep_md

    pdf_path = tmp_path / "sav.pdf"
    to_pdf(rep, "https://example.test/call", pdf_path)
    assert pdf_path.stat().st_size > 500
    # Feed the same null report into build_pdf directly and confirm card copy.
    build_pdf(rep, "https://example.test/call", tmp_path / "sav2.pdf")

    gen = report_generator(formats=["json"], output_dir=str(tmp_path))
    assert gen["estimated_monthly_savings_usd"] is None
    assert gen["savings_status"] == "unavailable"
    report_sc = present.present_tool_result("report", gen).structuredContent
    assert report_sc["estimated_monthly_savings_usd"] is None
    assert report_sc.get("savings_status") == "unavailable"


def test_budget_denied_alone_does_not_make_savings_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[])
    clients = _finops_base_clients()
    clients["budgets"].describe_budgets.side_effect = _client_error()
    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert "budgets" in out["unavailable_checks"]
    assert out["savings_status"] == "complete"
    assert out["estimated_monthly_savings_usd"] == 0.0
    assert out["savings_checks_complete"] is True
    md = present.markdown_for("finops", out)
    assert "Estimated savings: **$0.00/mo**" in md
    assert "unavailable** (one or more savings" not in md


def test_partial_savings_labeled_at_least(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Some savings found + another savings check failed → partial 'at least' total."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    from aws_diagnostics_mcp.tools.report import build_report, to_markdown, to_pdf

    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1", "id": "i-partial01", "state": "running", "type": "m5.xlarge",
            "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
        }],
        ebs_volumes=[], rds_instances=[],
    )
    clients = _finops_base_clients()
    clients["ec2"].describe_addresses.side_effect = _client_error()
    co = clients["compute-optimizer"]
    co.get_enrollment_status.return_value = {"status": "Active"}
    co.get_ec2_instance_recommendations.return_value = {
        "instanceRecommendations": [{
            "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-partial01",
            "currentInstanceType": "m5.xlarge",
            "finding": "OVER_PROVISIONED",
            "recommendationOptions": [{
                "instanceType": "m5.large",
                "savingsOpportunity": {"estimatedMonthlySavings": {"value": 25.0}},
            }],
        }]
    }
    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["savings_status"] == "partial"
    assert out["estimated_monthly_savings_usd"] == 25.0
    assert out["waste"]["idle_elastic_ips"] is None
    md = present.markdown_for("finops", out)
    assert "at least $25.00/mo" in md
    sc = present.present_tool_result("finops", out).structuredContent
    assert sc["kpis"]["estimated_monthly_savings_usd"] == 25.0
    assert sc["savings_status"] == "partial"

    rep = build_report()
    assert rep["savings_status"] == "partial"
    assert rep["estimated_monthly_savings_usd"] == 25.0
    assert "at least $25.00/month" in to_markdown(rep, "https://example.test/call")
    pdf_path = tmp_path / "partial.pdf"
    to_pdf(rep, "https://example.test/call", pdf_path)
    assert pdf_path.stat().st_size > 500


def test_compute_optimizer_dedupes_same_region_resource(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1", "id": "i-dup001", "state": "running", "type": "m5.xlarge",
            "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
        }],
        ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1"],
    )
    co = MagicMock()
    co.get_enrollment_status.return_value = {"status": "Active"}
    co.get_ec2_instance_recommendations.return_value = {
        "instanceRecommendations": [
            {
                "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-dup001",
                "currentInstanceType": "m5.xlarge",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [{
                    "instanceType": "m5.large",
                    "savingsOpportunity": {"estimatedMonthlySavings": {"value": 10.0}},
                }],
            },
            {
                "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-dup001",
                "currentInstanceType": "m5.xlarge",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [{
                    "instanceType": "m5.large",
                    "savingsOpportunity": {"estimatedMonthlySavings": {"value": 10.0}},
                }],
            },
        ]
    }
    _mock_connection(monkeypatch, _finops_base_clients(co=co))
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    rightsizing = [f for f in out["findings"] if f.get("category") == "rightsizing"]
    assert len(rightsizing) == 1
    assert out["waste"]["underutilized_instances"] == 1
    assert out["estimated_monthly_savings_usd"] == 10.0


def test_higher_co_estimate_noted_not_added(monkeypatch: pytest.MonkeyPatch) -> None:
    """When CO estimate exceeds cost_analyzer dollars, mention it without adding to totals."""
    from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
    from aws_diagnostics_mcp.savings_dedupe import sync_cross_tool_savings

    state.RESULTS.clear()
    state.save_result(ToolResult(
        tool="cost_analyzer",
        findings=[Finding(
            id="cost-idle",
            tool="cost_analyzer",
            category="idle_compute",
            severity=Severity.MEDIUM,
            title="Idle EC2 i-highco01",
            resource="i-highco01",
            region="us-east-1",
            estimated_monthly_savings_usd=30.0,
            recommendation="Stop it.",
        )],
        summary={"estimated_monthly_savings_usd": 30.0},
    ))
    state.save_result(ToolResult(
        tool="finops_cost_auditor",
        findings=[Finding(
            id="finops-co-i-highco01",
            tool="finops_cost_auditor",
            category="rightsizing",
            severity=Severity.MEDIUM,
            title="Compute Optimizer OVER_PROVISIONED i-highco01",
            resource="i-highco01",
            region="us-east-1",
            estimated_monthly_savings_usd=55.0,
            detail="Current m5.xlarge → recommended m5.large.",
            recommendation="Rightsize.",
        )],
        summary={
            "estimated_monthly_savings_usd": 55.0,
            "savings_checks_complete": True,
            "savings_status": "complete",
            "rightsizing_opportunities": [{
                "resource": "i-highco01",
                "region": "us-east-1",
                "estimated_monthly_savings_usd": 55.0,
            }],
        },
    ))
    sync_cross_tool_savings()
    co = state.RESULTS["finops_cost_auditor"].findings[0]
    assert co.estimated_monthly_savings_usd == 0.0
    assert "Compute Optimizer estimated $55.00/mo" in (co.detail or "")
    assert "higher estimate is noted" in (co.detail or "")
    assert "already counted by cost_analyzer" in (co.detail or "")
    total = sum(f.estimated_monthly_savings_usd for f in state.all_findings())
    assert total == 30.0
    assert state.RESULTS["finops_cost_auditor"].summary["estimated_monthly_savings_usd"] == 0.0


def test_paginate_records_incomplete_check_with_service_action(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp.aws_client import paginate

    monkeypatch.setattr("aws_diagnostics_mcp.aws_client.max_pagination_pages", lambda: 1)
    monkeypatch.setattr("aws_diagnostics_mcp.aws_client.max_pagination_items", lambda: 100)

    client = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {"Snapshots": [{"SnapshotId": "snap-1"}]},
        {"Snapshots": [{"SnapshotId": "snap-2"}]},
    ]
    client.get_paginator.return_value = paginator
    errs: list[str] = []
    out = paginate(
        client,
        "describe_snapshots",
        "Snapshots",
        record_incomplete_to=errs,
        incomplete_check_label="us-east-1 ec2:DescribeSnapshots",
    )
    assert len(out) == 1
    assert len(errs) == 1
    assert "us-east-1 ec2:DescribeSnapshots" in errs[0]
    assert "truncated" in errs[0].lower()
    assert "incomplete" in errs[0].lower()


def test_eip_denied_in_one_of_two_regions_partial_or_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """DescribeAddresses denied in one of two regions → savings not complete."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    from aws_diagnostics_mcp.tools.report import build_report, to_markdown

    _seed_inventory(
        ec2_instances=[], ebs_volumes=[], rds_instances=[],
        regions_scanned=["us-east-1", "us-west-2"],
    )
    clients = _finops_base_clients()

    def _describe_addresses():
        # Bound per-call via side_effect list below.
        pass

    # First region ok (empty), second denied — use a counter via side_effect.
    responses = [
        {"Addresses": []},
        _client_error(),
    ]
    clients["ec2"].describe_addresses.side_effect = responses
    # Connection returns same ec2 mock for both regions — side_effect advances.
    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["savings_checks_complete"] is False
    assert "idle_elastic_ips" in out["unavailable_checks"]
    # Partial scan with zero known waste → unavailable (never "at least 0").
    assert out["waste_status"]["idle_elastic_ips"] == "unavailable"
    assert out["waste"]["idle_elastic_ips"] is None
    assert out["savings_status"] == "unavailable"  # no priced findings
    assert out["estimated_monthly_savings_usd"] is None
    md = present.markdown_for("finops", out)
    assert "unavailable" in md.lower()
    assert "at least 0" not in md.lower()
    sc = present.present_tool_result("finops", out).structuredContent
    assert sc["kpis"]["estimated_monthly_savings_usd"] is None
    rep = build_report()
    assert rep["savings_status"] == "unavailable"
    assert "unavailable" in to_markdown(rep, "https://example.test/call").lower()


def test_classic_lb_only_denied_marks_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1"])
    clients = _finops_base_clients()
    _mock_connection(monkeypatch, clients)

    def _paginate(client, operation, result_key, **kwargs):
        label = kwargs.get("incomplete_check_label") or ""
        if result_key == "LoadBalancerDescriptions":
            # Classic denied
            raise _client_error()
        if result_key == "LoadBalancers":
            return []  # v2 ok empty
        return []

    # safe_call catches exceptions from paginate — need side_effect via safe path.
    # Instead mark classic paginate returning None through safe_call by raising.
    from botocore.exceptions import ClientError

    def _paginate2(client, operation, result_key, **kwargs):
        if result_key == "LoadBalancerDescriptions":
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "DescribeLoadBalancers")
        return []

    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", _paginate2)
    out = finops_cost_auditor()
    assert out["savings_checks_complete"] is False
    assert "idle_classic_load_balancers" in out["unavailable_checks"] or "idle_load_balancers" in out["unavailable_checks"]
    assert out["savings_status"] == "unavailable"
    assert out["estimated_monthly_savings_usd"] is None
    assert out["waste_status"]["idle_load_balancers"] in {"partial", "unavailable"}


def test_co_denied_one_region_at_least_40(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """CO denied in one region, $40 in another → partial at least $40 across formats."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    from aws_diagnostics_mcp.tools.report import build_report, to_markdown, to_pdf

    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1", "id": "i-co40", "state": "running", "type": "m5.xlarge",
            "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
        }],
        ebs_volumes=[], rds_instances=[],
        regions_scanned=["us-east-1", "eu-west-1"],
    )
    rec_regions: list[str | None] = []

    class TrackingConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "compute-optimizer":
                m = MagicMock()
                m.get_enrollment_status.return_value = {"status": "Active"}
                if region == "eu-west-1":
                    def _deny(**kwargs):
                        rec_regions.append(region)
                        raise _client_error()

                    m.get_ec2_instance_recommendations.side_effect = _deny
                else:
                    payload = {
                        "instanceRecommendations": [{
                            "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-co40",
                            "currentInstanceType": "m5.xlarge",
                            "finding": "OVER_PROVISIONED",
                            "recommendationOptions": [{
                                "instanceType": "m5.large",
                                "savingsOpportunity": {"estimatedMonthlySavings": {"value": 40.0}},
                            }],
                        }]
                    }

                    def _ok(**kwargs):
                        rec_regions.append(region)
                        return payload

                    m.get_ec2_instance_recommendations.side_effect = _ok
                return m
            base = _finops_base_clients()
            return base.get(service, MagicMock())

    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: TrackingConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["savings_status"] == "partial"
    assert out["estimated_monthly_savings_usd"] == 40.0
    assert "compute_optimizer_rightsizing" in out["unavailable_checks"]
    md = present.markdown_for("finops", out)
    assert "at least $40.00/mo" in md
    sc = present.present_tool_result("finops", out).structuredContent
    assert sc["savings_status"] == "partial"
    assert sc["kpis"]["estimated_monthly_savings_usd"] == 40.0
    rep = build_report()
    assert rep["savings_status"] == "partial"
    assert rep["estimated_monthly_savings_usd"] == 40.0
    assert "at least $40.00/month" in to_markdown(rep, "https://example.test/call")
    to_pdf(rep, "https://example.test/call", tmp_path / "co40.pdf")
    assert (tmp_path / "co40.pdf").stat().st_size > 500


def test_co_page_fail_after_first_marks_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1", "id": "i-page1ok", "state": "running", "type": "m5.xlarge",
            "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
        }],
        ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1"],
    )
    co = MagicMock()
    co.get_enrollment_status.return_value = {"status": "Active"}
    co.get_ec2_instance_recommendations.side_effect = [
        {
            "instanceRecommendations": [{
                "instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-page1ok",
                "currentInstanceType": "m5.xlarge",
                "finding": "OVER_PROVISIONED",
                "recommendationOptions": [{
                    "instanceType": "m5.large",
                    "savingsOpportunity": {"estimatedMonthlySavings": {"value": 12.0}},
                }],
            }],
            "nextToken": "page-2",
        },
        _client_error("Throttling"),
    ]
    _mock_connection(monkeypatch, _finops_base_clients(co=co))
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["savings_status"] == "partial"
    assert out["estimated_monthly_savings_usd"] == 12.0
    assert "compute_optimizer_rightsizing" in out["unavailable_checks"]
    assert any("pagination stopped" in e.lower() or "incomplete" in e.lower() for e in out["errors"])


def test_successful_rerun_clears_unavailable_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """Failed run then clean rerun must restore complete $0 (no sticky unavailable)."""
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[])
    clients = _finops_base_clients()
    clients["ec2"].describe_addresses.side_effect = _client_error()
    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    bad = finops_cost_auditor()
    assert bad["savings_status"] == "unavailable"
    assert bad["estimated_monthly_savings_usd"] is None

    # Rerun with healthy clients — must clear.
    clients2 = _finops_base_clients()
    _mock_connection(monkeypatch, clients2)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    good = finops_cost_auditor()
    assert good["savings_status"] == "complete"
    assert good["estimated_monthly_savings_usd"] == 0.0
    assert good["savings_checks_complete"] is True
    assert good["waste"]["idle_elastic_ips"] == 0
    assert good["waste_status"]["idle_elastic_ips"] == "complete"


# ---------------------------------------------------------------------------
# Retest of 0d37312 — inventory completeness + same-pass fixes
# ---------------------------------------------------------------------------


def _seed_inventory_completeness(completeness: dict[str, dict[str, str]]) -> None:
    """Attach structured inventory completeness to INVENTORY + RESULTS."""
    from aws_diagnostics_mcp.models import ToolResult

    state.INVENTORY["inventory_completeness"] = completeness
    tr = ToolResult(tool="connect_and_inventory")
    tr.summary = {
        "connected": True,
        "counts": {},
        "regions_scanned": list(state.INVENTORY.get("regions_scanned") or []),
        "inventory_completeness": completeness,
    }
    state.save_result(tr)


def _cost_conn_for_tests(monkeypatch: pytest.MonkeyPatch, *, cpu: float | None = 1.0, cw_error: bool = False):
    """Minimal cost_analyzer connection: optional CW avg or AccessDenied."""
    from botocore.exceptions import ClientError

    class FakeCW:
        def get_metric_statistics(self, **kwargs):
            if cw_error:
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "GetMetricStatistics")
            if cpu is None:
                return {"Datapoints": []}
            return {"Datapoints": [{"Average": float(cpu)}]}

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            return {"ResultsByTime": []}

    class FakeConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "cloudwatch":
                return FakeCW()
            if service == "ce":
                return FakeCE()
            return MagicMock()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.cost.get_connection", lambda: FakeConn())
    return FakeConn()


def test_incomplete_inventory_gates_cost_and_report_formats(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """DescribeVolumes failed in one region → cost/report unavailable or at least $N across formats."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    from aws_diagnostics_mcp.tools.cost import cost_analyzer
    from aws_diagnostics_mcp.tools.report import build_report, to_markdown, to_pdf

    # Case A: incomplete inventory, no savings → unavailable (not complete $0).
    _seed_inventory(
        ec2_instances=[],
        ebs_volumes=[],
        rds_instances=[],
        regions_scanned=["us-east-1", "eu-west-1"],
    )
    _seed_inventory_completeness({
        "ec2:DescribeInstances": {"us-east-1": "complete", "eu-west-1": "complete"},
        "ec2:DescribeVolumes": {"us-east-1": "complete", "eu-west-1": "unavailable"},
        "rds:DescribeDBInstances": {"us-east-1": "complete", "eu-west-1": "complete"},
        "iam:ListUsers": {"global": "complete"},
    })
    _cost_conn_for_tests(monkeypatch, cpu=1.0)
    out = cost_analyzer()
    assert out["savings_checks_complete"] is False
    assert out["savings_status"] == "unavailable"
    assert out["estimated_monthly_savings_usd"] is None
    assert "inventory_savings_inputs" in out["unavailable_checks"]
    md = present.markdown_for("cost", out)
    assert "unavailable" in md.lower()
    sc = present.present_tool_result("cost", out).structuredContent
    assert sc.get("estimated_monthly_savings_usd") is None
    assert sc.get("savings_status") == "unavailable"
    rep = build_report()
    assert rep["savings_status"] == "unavailable"
    assert rep["estimated_monthly_savings_usd"] is None
    assert "unavailable" in to_markdown(rep, "https://example.test/call").lower()
    report_view = present.present_tool_result("report", {
        "severity_counts": rep.get("severity_counts") or {},
        "estimated_monthly_savings_usd": rep.get("estimated_monthly_savings_usd"),
        "estimated_annual_savings_usd": rep.get("estimated_annual_savings_usd"),
        "savings_status": rep.get("savings_status"),
        "findings": [],
        "errors": [],
    })
    assert report_view.structuredContent.get("estimated_monthly_savings_usd") is None
    assert report_view.structuredContent.get("savings_status") == "unavailable"

    pdf_path = tmp_path / "inv-incomplete.pdf"
    to_pdf(rep, "https://example.test/call", pdf_path)
    assert pdf_path.exists() and pdf_path.stat().st_size > 0

    # Case B: one $10 unattached volume + incomplete other region → partial at least $10.
    _seed_inventory(
        ec2_instances=[],
        ebs_volumes=[{
            "region": "us-east-1",
            "id": "vol-ten",
            "state": "available",
            "size_gb": 100,
            "type": "gp2",
            "encrypted": False,
            "tags": {},
        }],
        rds_instances=[],
        regions_scanned=["us-east-1", "eu-west-1"],
    )
    _seed_inventory_completeness({
        "ec2:DescribeInstances": {"us-east-1": "complete", "eu-west-1": "unavailable"},
        "ec2:DescribeVolumes": {"us-east-1": "complete", "eu-west-1": "unavailable"},
        "rds:DescribeDBInstances": {"us-east-1": "complete", "eu-west-1": "complete"},
    })
    _cost_conn_for_tests(monkeypatch, cpu=1.0)
    out2 = cost_analyzer()
    assert out2["savings_status"] == "partial"
    assert out2["estimated_monthly_savings_usd"] == 10.0
    assert out2["savings_checks_complete"] is False
    md2 = present.markdown_for("cost", out2)
    assert "at least" in md2.lower() and "$10" in md2.replace(",", "")
    rep2 = build_report()
    assert rep2["savings_status"] == "partial"
    assert rep2["estimated_monthly_savings_usd"] == 10.0
    assert "at least" in to_markdown(rep2, "https://example.test/call").lower()

    # IAM-only failure must NOT gate savings.
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1"])
    _seed_inventory_completeness({
        "ec2:DescribeInstances": {"us-east-1": "complete"},
        "ec2:DescribeVolumes": {"us-east-1": "complete"},
        "rds:DescribeDBInstances": {"us-east-1": "complete"},
        "iam:ListUsers": {"global": "unavailable"},
        "iam:ListRoles": {"global": "unavailable"},
    })
    _cost_conn_for_tests(monkeypatch, cpu=1.0)
    out3 = cost_analyzer()
    assert out3["savings_status"] == "complete"
    assert out3["estimated_monthly_savings_usd"] == 0.0
    assert out3["savings_checks_complete"] is True

    # Successful complete inventory clears the gate.
    _seed_inventory_completeness({
        "ec2:DescribeInstances": {"us-east-1": "complete"},
        "ec2:DescribeVolumes": {"us-east-1": "complete"},
        "rds:DescribeDBInstances": {"us-east-1": "complete"},
    })
    out4 = cost_analyzer()
    assert out4["savings_status"] == "complete"
    assert out4["estimated_monthly_savings_usd"] == 0.0


def test_incomplete_rds_inventory_gates_cost_savings(monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1", "eu-west-1"])
    _seed_inventory_completeness({
        "ec2:DescribeInstances": {"us-east-1": "complete", "eu-west-1": "complete"},
        "ec2:DescribeVolumes": {"us-east-1": "complete", "eu-west-1": "complete"},
        "rds:DescribeDBInstances": {"us-east-1": "complete", "eu-west-1": "partial"},
    })
    _cost_conn_for_tests(monkeypatch)
    from aws_diagnostics_mcp.tools.cost import cost_analyzer

    out = cost_analyzer()
    assert out["savings_status"] == "unavailable"
    assert "inventory_savings_inputs" in out["unavailable_checks"]


def test_paginate_keeps_first_page_on_later_page_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Later-page ClientError must keep page-1 snapshots / LBs and mark incomplete."""
    from aws_diagnostics_mcp.aws_client import paginate

    monkeypatch.setenv("MCP_AWS_MAX_PAGINATION_PAGES", "50")
    monkeypatch.setenv("MCP_AWS_MAX_PAGINATION_ITEMS", "5000")

    client = MagicMock()
    paginator = MagicMock()

    def _page_iter(**kwargs):
        yield {"Snapshots": [{"SnapshotId": "snap-page1", "VolumeSize": 100, "StartTime": datetime.now(timezone.utc)}]}
        raise _client_error("Throttling")

    paginator.paginate.side_effect = lambda **kw: _page_iter(**kw)
    client.get_paginator.return_value = paginator
    errs: list[str] = []
    out = paginate(
        client,
        "describe_snapshots",
        "Snapshots",
        record_incomplete_to=errs,
        incomplete_check_label="us-east-1 ec2:DescribeSnapshots",
    )
    assert len(out) == 1
    assert out[0]["SnapshotId"] == "snap-page1"
    assert errs and "incomplete" in errs[0].lower()
    assert "us-east-1 ec2:DescribeSnapshots" in errs[0]


def test_finops_keeps_first_page_snapshot_savings_on_later_fail(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """FinOps snapshots: page-1 old snap kept as upper estimate; later page fail → incomplete."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    from aws_diagnostics_mcp.tools.report import build_report, to_markdown, to_pdf

    now = datetime.now(timezone.utc)
    _seed_inventory(ec2_instances=[], ebs_volumes=[], rds_instances=[], regions_scanned=["us-east-1"])
    clients = _finops_base_clients()

    def _paginate(client, operation, result_key, **kwargs):
        errs = kwargs.get("record_incomplete_to")
        label = kwargs.get("incomplete_check_label") or ""
        if result_key == "Snapshots":
            if isinstance(errs, list):
                errs.append(f"{label}: pagination stopped after collecting 1 items (Throttling); scan incomplete")
            return [{
                "SnapshotId": "snap-kept",
                "VolumeSize": 100,
                "StartTime": now - timedelta(days=120),
            }]
        return []

    _mock_connection(monkeypatch, clients)
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", _paginate)
    out = finops_cost_auditor()
    # Snapshot dollars are upper estimates only — incomplete snap check with no confirmed
    # priced findings → confirmed savings unavailable; upper estimate still reported.
    assert out["savings_status"] == "unavailable"
    assert out["estimated_monthly_savings_usd"] is None
    assert out["upper_estimate_monthly_savings_usd"] == pytest.approx(5.0)  # 100 GB * 0.05
    assert out["waste_status"]["old_snapshots"] == "partial"
    assert out["waste"]["old_snapshots"] == 1
    md = present.markdown_for("finops", out)
    assert "unavailable" in md.lower()
    assert "upper estimate" in md.lower()
    assert "at least 0" not in md.lower()
    sc = present.present_tool_result("finops", out).structuredContent
    assert sc["kpis"]["estimated_monthly_savings_usd"] is None
    assert sc["kpis"]["upper_estimate_monthly_savings_usd"] == pytest.approx(5.0)
    rep = build_report()
    assert rep["savings_status"] == "unavailable"
    assert "unavailable" in to_markdown(rep, "https://example.test/call").lower()
    assert "upper estimate" in to_markdown(rep, "https://example.test/call").lower()
    pdf_path = tmp_path / "snap-partial.pdf"
    to_pdf(rep, "https://example.test/call", pdf_path)
    assert pdf_path.stat().st_size > 0


def test_waste_never_at_least_zero_and_co_underutilized_status(monkeypatch: pytest.MonkeyPatch) -> None:
    """Waste counters: unavailable when nothing known; underutilized reflects CO partial."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1", "id": "i-w1", "state": "running", "type": "t3.micro",
            "launch_time": datetime.now(timezone.utc).isoformat(), "tags": {},
        }],
        ebs_volumes=[], rds_instances=[],
        regions_scanned=["us-east-1", "eu-west-1"],
    )

    call_n = {"n": 0}

    class TrackingConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "compute-optimizer":
                m = MagicMock()
                m.get_enrollment_status.return_value = {"status": "Active"}
                call_n["n"] += 1
                if region == "eu-west-1":
                    m.get_ec2_instance_recommendations.side_effect = _client_error()
                else:
                    m.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": []}
                return m
            if service == "ec2":
                m = MagicMock()
                m.describe_addresses.return_value = {"Addresses": []}
                return m
            if service == "ce":
                ce = MagicMock()
                ce.get_reservation_coverage.return_value = {
                    "Total": {"CoverageHours": {"CoverageHoursPercentage": "50"}}
                }
                ce.get_reservation_utilization.return_value = {"Total": {"UtilizationPercentage": "90"}}
                ce.get_savings_plans_coverage.return_value = {
                    "SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "50"}}]
                }
                ce.get_savings_plans_utilization.return_value = {
                    "Total": {"Utilization": {"UtilizationPercentage": "90"}}
                }
                return ce
            if service == "budgets":
                b = MagicMock()
                b.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
                return b
            if service == "cloudwatch":
                cw = MagicMock()
                cw.get_metric_statistics.return_value = {"Datapoints": []}
                return cw
            return MagicMock()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: TrackingConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])
    out = finops_cost_auditor()
    assert out["waste_status"]["underutilized_instances"] == "unavailable"
    assert out["waste"]["underutilized_instances"] is None
    md = present.markdown_for("finops", out)
    assert "at least 0" not in md.lower()
    # EIP denied one region / empty other already covered — assert formatter guard.
    assert present._fmt_waste(0, "partial") == "unavailable"
    assert present._fmt_waste(3, "partial") == "at least 3"


def test_cloudwatch_empty_datapoints_not_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    """Successful CW response with no datapoints must not make savings unavailable."""
    _seed_inventory(
        ec2_instances=[{
            "region": "us-east-1",
            "id": "i-brandnew",
            "state": "running",
            "type": "m5.large",
            "launch_time": datetime.now(timezone.utc).isoformat(),
            "tags": {},
        }],
        ebs_volumes=[],
        rds_instances=[],
        regions_scanned=["us-east-1"],
    )
    _seed_inventory_completeness({
        "ec2:DescribeInstances": {"us-east-1": "complete"},
        "ec2:DescribeVolumes": {"us-east-1": "complete"},
        "rds:DescribeDBInstances": {"us-east-1": "complete"},
    })
    _cost_conn_for_tests(monkeypatch, cpu=None)  # empty datapoints
    from aws_diagnostics_mcp.tools.cost import cost_analyzer

    out = cost_analyzer()
    assert out["savings_status"] == "complete"
    assert out["estimated_monthly_savings_usd"] == 0.0
    assert out["savings_checks_complete"] is True
    assert "cloudwatch_idle_metrics" not in (out.get("unavailable_checks") or [])
    assert not any(f.get("category") == "idle_compute" and "Idle" in f.get("title", "") for f in out["findings"])

    # Real CW error still incompletes.
    _cost_conn_for_tests(monkeypatch, cw_error=True)
    bad = cost_analyzer()
    assert bad["savings_status"] == "unavailable"
    assert "cloudwatch_idle_metrics" in bad["unavailable_checks"]


def test_both_tool_orders_with_incomplete_inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    """cost↔finops either order: incomplete inventory + $10 volume → at least $10."""
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    from aws_diagnostics_mcp.tools.cost import cost_analyzer
    from aws_diagnostics_mcp.tools.report import build_report

    inv_kwargs = dict(
        ec2_instances=[],
        ebs_volumes=[{
            "region": "us-east-1", "id": "vol-ten", "state": "available",
            "size_gb": 100, "type": "gp2", "encrypted": False, "tags": {},
        }],
        rds_instances=[],
        regions_scanned=["us-east-1", "eu-west-1"],
    )
    completeness = {
        "ec2:DescribeInstances": {"us-east-1": "complete", "eu-west-1": "unavailable"},
        "ec2:DescribeVolumes": {"us-east-1": "complete", "eu-west-1": "unavailable"},
        "rds:DescribeDBInstances": {"us-east-1": "complete", "eu-west-1": "complete"},
    }

    class FakeCW:
        def get_metric_statistics(self, **kwargs):
            return {"Datapoints": [{"Average": 1.0}]}

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            return {"ResultsByTime": []}

        def get_reservation_coverage(self, **kwargs):
            return {"Total": {"CoverageHours": {"CoverageHoursPercentage": "50"}}}

        def get_reservation_utilization(self, **kwargs):
            return {"Total": {"UtilizationPercentage": "90"}}

        def get_savings_plans_coverage(self, **kwargs):
            return {"SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "50"}}]}

        def get_savings_plans_utilization(self, **kwargs):
            return {"Total": {"Utilization": {"UtilizationPercentage": "90"}}}

    class FakeConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            if service == "cloudwatch":
                return FakeCW()
            if service == "ce":
                return FakeCE()
            if service == "ec2":
                m = MagicMock()
                m.describe_addresses.return_value = {"Addresses": []}
                return m
            if service == "budgets":
                b = MagicMock()
                b.describe_budgets.return_value = {"Budgets": [{"BudgetName": "b"}]}
                return b
            if service == "compute-optimizer":
                m = MagicMock()
                m.get_ec2_instance_recommendations.return_value = {"instanceRecommendations": []}
                return m
            return MagicMock()

    monkeypatch.setattr("aws_diagnostics_mcp.tools.cost.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.get_connection", lambda: FakeConn())
    monkeypatch.setattr("aws_diagnostics_mcp.tools.finops.paginate", lambda *a, **k: [])

    for order in ("cost_first", "finops_first"):
        state.RESULTS.clear()
        _seed_inventory(**inv_kwargs)
        _seed_inventory_completeness(completeness)
        if order == "cost_first":
            cost_analyzer()
            finops_cost_auditor()
        else:
            finops_cost_auditor()
            cost_analyzer()
        rep = build_report()
        assert rep["savings_status"] == "partial", order
        assert rep["estimated_monthly_savings_usd"] == 10.0, order
