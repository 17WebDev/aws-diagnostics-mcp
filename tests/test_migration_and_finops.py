"""Unit tests for migration_readiness_assessor and finops_cost_auditor."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from aws_diagnostics_mcp import state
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
    assert len(names) == 7
    by_name = {t.name: t for t in tools}
    for name in ("migration_readiness_assessor", "finops_cost_auditor"):
        dumped = by_name[name].model_dump(mode="json", exclude_none=False)
        assert dumped.get("title") == TOOL_TITLES[name]
        assert (dumped.get("annotations") or {}).get("readOnlyHint") is True
        assert (dumped.get("annotations") or {}).get("destructiveHint") is False


def test_session_policy_still_under_sts_limit_and_includes_finops_reads() -> None:
    assert len(READONLY_SESSION_POLICY) <= 2048
    assert "ce:Get*" in READONLY_SESSION_POLICY
    assert "ec2:DescribeAddresses" in READONLY_SESSION_POLICY
    assert "elasticloadbalancing:DescribeLoadBalancers" in READONLY_SESSION_POLICY
    assert "budgets:DescribeBudgets" in READONLY_SESSION_POLICY
    assert "compute-optimizer:Get*" in READONLY_SESSION_POLICY
    assert "iam:CreateUser" not in READONLY_SESSION_POLICY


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
        "Total": {"CoverageHours": {"CoverageHoursPercentage": "25.0"}}
    }
    ce.get_reservation_utilization.return_value = {"Total": {"UtilizationPercentage": "95.0"}}
    ce.get_savings_plans_coverage.return_value = {
        "SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "30.0"}}]
    }
    ce.get_savings_plans_utilization.return_value = {
        "Total": {"Utilization": {"UtilizationPercentage": "90.0"}}
    }

    budgets = MagicMock()
    budgets.describe_budgets.return_value = {"Budgets": []}

    co = MagicMock()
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

    # paginate() uses client.get_paginator — wire describe_snapshots through it.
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
        if operation == "describe_load_balancers":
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
    assert out["waste"]["idle_load_balancers"] >= 1
    assert out["waste"]["stopped_instances"] == 1
    assert out["commitment_discounts"]["reservation_coverage_pct"] == 25.0
    assert out["commitment_discounts"]["savings_plans_coverage_pct"] == 30.0
    assert out["governance"]["budgets_configured"] == 0
    assert out["estimated_monthly_savings_usd"] > 0
    assert out["prioritized_savings"]
    assert all(f["tool"] == "finops_cost_auditor" for f in out["findings"])
    assert not any("Unattached EBS" in f["title"] for f in out["findings"])
    assert not any(f["id"].startswith("finops-ec2-underutilized") for f in out["findings"])
    assert "report_generator" in out["next_step"]
    # Read-only guarantee: only describe/list/get-style mocks were used.
    ec2.describe_addresses.assert_called()
    elb.describe_load_balancers.assert_called()
    budgets.describe_budgets.assert_called()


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
    ce.get_reservation_coverage.return_value = {"Total": {"CoverageHours": {"CoverageHoursPercentage": "100"}}}
    ce.get_reservation_utilization.return_value = {"Total": {"UtilizationPercentage": "100"}}
    ce.get_savings_plans_coverage.return_value = {
        "SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "100"}}]
    }
    ce.get_savings_plans_utilization.return_value = {
        "Total": {"Utilization": {"UtilizationPercentage": "100"}}
    }
    budgets = MagicMock()
    budgets.describe_budgets.return_value = {"Budgets": [{"BudgetName": "monthly"}]}
    co = MagicMock()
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
    assert value.startswith("untrusted:")
    assert "\n" not in value and "[x]" not in value and "<b>" not in value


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
        "budgets:DescribeBudgets",
        "compute-optimizer:GetEC2InstanceRecommendations",
    }
    assert expected <= actions
    assert "compute-optimizer:GetEBSVolumeRecommendations" not in actions
    cfn = (root / "iam" / "cloudformation-readonly-role.yaml").read_text()
    for action in expected:
        assert action in cfn
    assert "GetEBSVolumeRecommendations" not in cfn
