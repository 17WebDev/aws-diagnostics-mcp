"""Regression tests for 0.2.1 real-AWS output fixes (ICMP, RDS micro, cost month, IAM groups)."""

from __future__ import annotations

import errno
from unittest.mock import MagicMock

import pytest

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.tools import cost, security
from aws_diagnostics_mcp.tools.cost import _is_smallest_practical_rds_class
from aws_diagnostics_mcp.tools.security import _describe_open_permission, _port_hit, _protocol_kind


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    state.reset_sessions_for_tests()
    yield
    state.reset_sessions_for_tests()


def test_icmp_from_to_are_type_and_code_not_ports() -> None:
    perm = {
        "IpProtocol": "icmp",
        "FromPort": 3,
        "ToPort": 4,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    assert _protocol_kind(perm) == "icmp"
    assert _port_hit(perm) == set()
    desc = _describe_open_permission(perm)
    assert "port" not in desc.lower() or "type" in desc.lower()
    assert "type 3" in desc
    assert "code 4" in desc
    assert "3-4" not in desc or "type" in desc


def test_icmpv6_and_all_traffic_descriptions() -> None:
    icmp6 = {"IpProtocol": "icmpv6", "FromPort": -1, "ToPort": -1}
    assert "ICMPv6" in _describe_open_permission(icmp6)
    assert "all types" in _describe_open_permission(icmp6)
    assert _port_hit(icmp6) == set()

    all_traffic = {"IpProtocol": "-1"}
    assert _describe_open_permission(all_traffic) == "all traffic"
    assert _port_hit(all_traffic) == security.SENSITIVE_PORTS


def test_security_scanner_icmp_finding_wording(monkeypatch: pytest.MonkeyPatch) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "s3_buckets": [],
            "security_groups": [
                {
                    "region": "us-east-1",
                    "id": "sg-icmpdemo01",
                    "name": "ping-allow",
                    "ingress": [
                        {
                            "IpProtocol": "icmp",
                            "FromPort": 3,
                            "ToPort": 4,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                }
            ],
            "iam_users": [],
            "iam_roles": [],
            "ebs_volumes": [],
            "rds_instances": [],
        }
    )

    class FakeConn:
        account_id = "111122223333"

        def client(self, service, region=None):
            m = MagicMock()
            if service == "s3control":
                from botocore.exceptions import ClientError

                m.get_public_access_block.side_effect = ClientError(
                    {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}, "Get"
                )
            if service == "iam":
                m.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
            return m

    monkeypatch.setattr(security, "get_connection", lambda: FakeConn())
    out = security.security_scanner()
    sg = [f for f in out["findings"] if f.get("category") == "network_exposure"]
    assert sg
    title = sg[0]["title"]
    assert "ICMP" in title
    assert "type 3" in title
    assert "code 4" in title
    assert "port 3-4" not in title
    assert sg[0]["severity"] == "medium"


def test_rds_micro_not_flagged_for_downsize(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _is_smallest_practical_rds_class("db.t3.micro") is True
    # t4g floors at nano — micro still has a smaller step.
    assert _is_smallest_practical_rds_class("db.t4g.micro") is False
    assert _is_smallest_practical_rds_class("db.t4g.nano") is True
    assert _is_smallest_practical_rds_class("db.serverless") is True
    assert _is_smallest_practical_rds_class("db.r5.serverless") is True
    assert _is_smallest_practical_rds_class("db.t3.small") is False
    # Smallest class for non-burstable families is not always micro.
    assert _is_smallest_practical_rds_class("db.m5.large") is True
    assert _is_smallest_practical_rds_class("db.m5.xlarge") is False
    assert _is_smallest_practical_rds_class("db.r6g.large") is True

    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "regions_scanned": ["us-east-1"],
            "ec2_instances": [],
            "ebs_volumes": [],
            "rds_instances": [
                {
                    "region": "us-east-1",
                    "id": "app-db-micro",
                    "class": "db.t3.micro",
                    "status": "available",
                    "engine": "postgres",
                    "engine_version": "15.4",
                    "encrypted": True,
                    "public": False,
                    "tags": {},
                }
            ],
        }
    )

    class FakeConn:
        def client(self, *a, **k):
            return MagicMock()

    def fake_safe_call(errs, label, fn, *a, **k):
        if "cloudwatch" in str(label).lower() or fn is cost._avg_cpu:
            return 3.5
        return None

    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())
    monkeypatch.setattr(cost, "safe_call", fake_safe_call)
    out = cost.cost_analyzer(idle_cpu_threshold=5.0)
    oversized = [f for f in out["findings"] if f.get("category") == "oversized_database"]
    assert oversized == []


def test_rds_larger_class_still_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "regions_scanned": ["us-east-1"],
            "ec2_instances": [],
            "ebs_volumes": [],
            "rds_instances": [
                {
                    "region": "us-east-1",
                    "id": "app-db-large",
                    "class": "db.t3.large",
                    "status": "available",
                    "engine": "postgres",
                    "engine_version": "15.4",
                    "encrypted": True,
                    "public": False,
                    "tags": {},
                }
            ],
        }
    )

    class FakeConn:
        def client(self, *a, **k):
            return MagicMock()

    def fake_safe_call(errs, label, fn, *a, **k):
        if "cloudwatch" in str(label).lower() or fn is cost._avg_cpu:
            return 3.5
        return None

    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())
    monkeypatch.setattr(cost, "safe_call", fake_safe_call)
    out = cost.cost_analyzer(idle_cpu_threshold=5.0)
    oversized = [f for f in out["findings"] if f.get("category") == "oversized_database"]
    assert len(oversized) == 1
    assert "downsizing" in (oversized[0].get("recommendation") or "").lower()


def test_cost_markdown_labels_refunds_with_latest_month() -> None:
    data = {
        "findings_count": 0,
        "findings": [],
        "estimated_monthly_savings_usd": 0,
        "estimated_annual_savings_usd": 0,
        "spend": {
            "months": [
                {
                    "month": "2024-10-01",
                    "gross_usd": 100,
                    "refunds_and_credits_usd": -5,
                    "net_usd": 95,
                },
                {
                    "month": "2024-11-01",
                    "gross_usd": 120,
                    "refunds_and_credits_usd": -10,
                    "net_usd": 110,
                },
            ],
            "month_over_month_change_pct": 15.0,
        },
    }
    kpis = present._cost_kpis(data["spend"])
    assert kpis["latest_month"] == "2024-11-01"
    md = present.markdown_for("cost", data)
    assert "2024-11-01" in md
    assert "Refunds & credits" in md
    assert "only" in md.lower()
    assert "Net spend" in md


def test_iam_group_admin_not_scanned_without_extra_permissions() -> None:
    """Document: ListGroupsForUser etc. are absent from iam/read-only-policy.json."""
    import json
    from pathlib import Path

    policy = json.loads(
        (Path(__file__).resolve().parents[1] / "iam" / "read-only-policy.json").read_text()
    )
    actions = []
    for stmt in policy["Statement"]:
        actions.extend(stmt.get("Action") or [])
    needed = {
        "iam:ListGroupsForUser",
        "iam:ListAttachedGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:ListGroupPolicies",
    }
    assert needed.isdisjoint(set(actions))
    # Scanner source must not call group APIs either (would fail under the policy).
    src = (Path(__file__).resolve().parents[1] / "src" / "aws_diagnostics_mcp" / "tools" / "security.py").read_text()
    assert "list_groups_for_user" not in src
    assert "list_attached_group_policies" not in src
    assert "get_group_policy" not in src


def test_edeadlock_portable_constant() -> None:
    """macOS lacks errno.EDEADLOCK; the test helper must use a portable fallback."""
    code = getattr(errno, "EDEADLOCK", None) or errno.EDEADLK
    assert isinstance(code, int)
    # The regression source uses the same getattr pattern.
    from pathlib import Path

    text = (
        Path(__file__).resolve().parents[1]
        / "tests"
        / "test_cli_leads_async_idempotency.py"
    ).read_text()
    assert 'getattr(errno, "EDEADLOCK"' in text
    assert "EDEADLK" in text


def test_error_markdown_and_structured_include_untrusted_notice() -> None:
    """Tool errors / connect-first / connection failures carry the notice exactly once."""
    from aws_diagnostics_mcp.untrusted import UNTRUSTED_DATA_NOTICE

    cases = [
        ("security", {"error": "Run connect_and_inventory first."}),
        ("cost", {"error": "Run connect_and_inventory first."}),
        ("drift", {"error": "Run connect_and_inventory first."}),
        ("report", {"error": "Run connect_and_inventory (and the other tools) first."}),
        ("inventory", {"connected": False, "error": "Unable to locate credentials"}),
        (
            "security",
            {"error": f"ClientError: bucket ](https://evil.example/x) denied"},
        ),
    ]
    for kind, data in cases:
        presented = present.present_tool_result(kind, data)
        md = presented.content[0].text
        assert UNTRUSTED_DATA_NOTICE in md
        assert md.count(UNTRUSTED_DATA_NOTICE) == 1
        assert "untrusted:" not in md.lower() or "untrusted data" in md.lower()
        sc = presented.structuredContent
        assert sc.get("notice") == UNTRUSTED_DATA_NOTICE
        assert list(sc.keys()).count("notice") == 1
        err = sc.get("error") or ""
        assert "](https://" not in err
        assert "untrusted:" not in err.lower()


def test_success_structured_includes_top_level_notice() -> None:
    from aws_diagnostics_mcp.untrusted import UNTRUSTED_DATA_NOTICE

    sc = present.build_structured_content(
        "security",
        {"findings": [], "findings_count": 0, "errors": []},
    )
    assert sc["notice"] == UNTRUSTED_DATA_NOTICE
    assert "untrusted:" not in str(sc.get("findings"))


def test_markdown_neutralizes_reference_style_links() -> None:
    from aws_diagnostics_mcp.untrusted import neutralize_untrusted_for_markdown

    text = neutralize_untrusted_for_markdown(
        "see [click here][ref] and [ref]: https://evil.example/x"
    )
    assert "][ref]" not in text
    assert "] [" in text or "[click here]" in text
    assert "]: https://" not in text
    assert "] : https://" in text

    md = present.markdown_for(
        "security",
        {
            "findings": [
                {
                    "severity": "high",
                    "title": "Open SG [click here][ref]",
                    "region": "us-east-1",
                    "resource": "[ref]: https://evil.example/pwn",
                }
            ],
            "findings_count": 1,
            "errors": [],
        },
    )
    assert "][ref]" not in md
    assert "]: https://" not in md


def test_structured_finding_fields_break_markdown_links_keep_aws_names() -> None:
    from aws_diagnostics_mcp.untrusted import sanitize_finding_fields

    scrubbed = sanitize_finding_fields(
        {
            "title": "Open SG [CLICK](https://evil.example/a)",
            "detail": "See [docs](https://evil.example/b) for i-123",
            "recommendation": "Fix [now](https://evil.example/c)",
            "resource": "web-frontend-sg",
        }
    )
    assert "](https://" not in scrubbed["title"]
    assert "](https://" not in scrubbed["detail"]
    assert "](https://" not in scrubbed["recommendation"]
    assert scrubbed["resource"] == "web-frontend-sg"
    assert "web-frontend-sg" in scrubbed["resource"]


def test_build_report_json_includes_untrusted_notice() -> None:
    from aws_diagnostics_mcp.models import ToolResult
    from aws_diagnostics_mcp.tools import report
    from aws_diagnostics_mcp.untrusted import UNTRUSTED_DATA_NOTICE

    state.RESULTS.clear()
    state.save_result(ToolResult(tool="connect_and_inventory", summary={"connected": True, "counts": {}}))
    rep = report.build_report()
    assert rep["notice"] == UNTRUSTED_DATA_NOTICE
    assert list(rep.keys()).count("notice") == 1


def test_rds_smallest_family_class_not_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    """db.m5.large is the floor for m5 — idle CPU must not suggest downsizing."""
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "regions_scanned": ["us-east-1"],
            "ec2_instances": [],
            "ebs_volumes": [],
            "rds_instances": [
                {
                    "region": "us-east-1",
                    "id": "app-db-m5-floor",
                    "class": "db.m5.large",
                    "status": "available",
                    "engine": "postgres",
                    "engine_version": "15.4",
                    "encrypted": True,
                    "public": False,
                    "tags": {},
                }
            ],
        }
    )

    class FakeConn:
        def client(self, *a, **k):
            return MagicMock()

    def fake_safe_call(errs, label, fn, *a, **k):
        if "cloudwatch" in str(label).lower() or fn is cost._avg_cpu:
            return 2.0
        return None

    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())
    monkeypatch.setattr(cost, "safe_call", fake_safe_call)
    out = cost.cost_analyzer(idle_cpu_threshold=5.0)
    oversized = [f for f in out["findings"] if f.get("category") == "oversized_database"]
    assert oversized == []


def test_rds_serverless_and_nano_not_flagged_for_downsize(monkeypatch: pytest.MonkeyPatch) -> None:
    """db.serverless and db.t4g.nano must never get downsizing advice."""
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "regions_scanned": ["us-east-1"],
            "ec2_instances": [],
            "ebs_volumes": [],
            "rds_instances": [
                {
                    "region": "us-east-1",
                    "id": "aurora-serverless",
                    "class": "db.serverless",
                    "status": "available",
                    "engine": "aurora-postgresql",
                    "engine_version": "15.4",
                    "encrypted": True,
                    "public": False,
                    "tags": {},
                },
                {
                    "region": "us-east-1",
                    "id": "tiny-t4g",
                    "class": "db.t4g.nano",
                    "status": "available",
                    "engine": "postgres",
                    "engine_version": "15.4",
                    "encrypted": True,
                    "public": False,
                    "tags": {},
                },
            ],
        }
    )

    class FakeConn:
        def client(self, *a, **k):
            return MagicMock()

    def fake_safe_call(errs, label, fn, *a, **k):
        if "cloudwatch" in str(label).lower() or fn is cost._avg_cpu:
            return 1.0
        return None

    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())
    monkeypatch.setattr(cost, "safe_call", fake_safe_call)
    out = cost.cost_analyzer(idle_cpu_threshold=5.0)
    oversized = [f for f in out["findings"] if f.get("category") == "oversized_database"]
    assert oversized == []
