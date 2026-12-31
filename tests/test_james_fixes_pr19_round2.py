"""Regressions for James's seven PR #19 follow-ups (main 10d18b44 merge).

1. RDS metal/10xlarge/96xlarge downsizing advice restored
2. Family floors vs AWS Support matrix (r8gd starts at large)
3. cost_analyzer savings-check context for zero / positive / unavailable
4. Pagination labels ignore untrusted: marker (not untrusted:us)
5. PDF savings card subtitle fits; cents for sub-$1 amounts
6. RI/SP coverage+utilization: not applicable vs unavailable
7. SG titles show real IPv4/IPv6 open sources
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from reportlab.pdfgen import canvas as pdf_canvas

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.tools.cost import _is_smallest_practical_rds_class
from aws_diagnostics_mcp.tools.report_pdf import _make_flowables, _money_compact
from aws_diagnostics_mcp.tools.security import _open_world_sources
from aws_diagnostics_mcp.untrusted import sanitize_error_text


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    yield
    state.drop_session(state.DEFAULT_SESSION_KEY)


# ---------------------------------------------------------------------------
# 1. RDS: restore advice for 23 valid classes; keep no-advice edges
# ---------------------------------------------------------------------------

_STANDARD_NEED_ADVICE = [
    "db.m4.10xlarge",
    "db.m8i.96xlarge",
    "db.m8id.96xlarge",
    "db.r8i.96xlarge",
    "db.r8id.96xlarge",
]

_METAL_NEED_ADVICE = [
    "db.m6i.metal",
    "db.m6id.metal",
    "db.m6in.metal",
    "db.m7i.metal-24xl",
    "db.m7i.metal-48xl",
    "db.m8i.metal-48xl",
    "db.m8i.metal-96xl",
    "db.r6i.metal",
    "db.r6id.metal",
    "db.r6in.metal",
    "db.r7i.metal-24xl",
    "db.r7i.metal-48xl",
    "db.r8i.metal-48xl",
    "db.r8i.metal-96xl",
    "db.x2idn.metal",
    "db.x2iedn.metal",
    "db.x2iezn.metal",
    "db.x2m.metal",
]


def test_rds_standard_and_metal_classes_get_downsizing_advice() -> None:
    for cls in _STANDARD_NEED_ADVICE + _METAL_NEED_ADVICE:
        assert _is_smallest_practical_rds_class(cls) is False, cls
    # Prior edges: still no advice.
    assert _is_smallest_practical_rds_class("db.r6idn.xlarge") is True
    assert _is_smallest_practical_rds_class("db.r6in.xlarge") is True
    assert _is_smallest_practical_rds_class("db.broken") is True
    assert _is_smallest_practical_rds_class("db.m5.xlarge") is False


# ---------------------------------------------------------------------------
# 2. Family floors vs AWS docs — r8gd.large is the floor; 12xlarge gets advice
# ---------------------------------------------------------------------------


def test_r8gd_family_floor_matches_aws_support_matrix() -> None:
    # AWS Support matrix lists db.r8gd.large … 48xlarge; 12xlarge is not the floor.
    assert _is_smallest_practical_rds_class("db.r8gd.large") is True
    assert _is_smallest_practical_rds_class("db.r8gd.12xlarge") is False
    assert _is_smallest_practical_rds_class("db.r8gd.48xlarge") is False
    # Other documented floors stay correct.
    assert _is_smallest_practical_rds_class("db.x2idn.16xlarge") is True
    assert _is_smallest_practical_rds_class("db.x2idn.32xlarge") is False
    assert _is_smallest_practical_rds_class("db.x2iezn.2xlarge") is True
    assert _is_smallest_practical_rds_class("db.c6gd.medium") is True


# ---------------------------------------------------------------------------
# 3. cost_analyzer savings context for zero, positive, and unavailable
# ---------------------------------------------------------------------------


def test_cost_savings_context_for_zero_positive_and_unavailable() -> None:
    zero = present._savings_display_line(
        0.0, 0.0, savings_status="complete", zero_context=present._COST_SAVINGS_CHECKS
    )
    assert "covers stopped EC2" in zero
    assert "$0.00/mo" in zero

    positive = present._savings_display_line(
        12.5, 150.0, savings_status="complete", zero_context=present._COST_SAVINGS_CHECKS
    )
    assert "covers stopped EC2" in positive
    assert "$12.50/mo" in positive

    unavailable = present._savings_display_line(
        None, None, savings_status="unavailable", zero_context=present._COST_SAVINGS_CHECKS
    )
    assert "unavailable" in unavailable
    assert "covers stopped EC2" in unavailable


# ---------------------------------------------------------------------------
# 4. Pagination labels: real API/region despite untrusted: prefix
# ---------------------------------------------------------------------------


def test_pagination_cap_labels_ignore_untrusted_prefix() -> None:
    raw = (
        "us-east-1 ec2:DescribeSnapshots: results truncated at pagination cap "
        "(1 pages / 1 items); scan incomplete"
    )
    marked = sanitize_error_text(raw)
    assert marked.startswith("untrusted:")
    labels = present._pagination_cap_labels([marked])
    assert labels == ["us-east-1 ec2:DescribeSnapshots"]
    assert "untrusted:us" not in labels

    co = sanitize_error_text(
        "eu-west-1 compute-optimizer:GetEC2InstanceRecommendations: "
        "results truncated at pagination cap after 50 pages "
        "(5000 max recommendations); scan incomplete"
    )
    assert present._pagination_cap_labels([co]) == [
        "eu-west-1 compute-optimizer:GetEC2InstanceRecommendations"
    ]
    msg = present._incomplete_scan_message({"errors": [marked], "errors_total": 1})
    assert msg is not None
    assert "Pagination cap hit for us-east-1 ec2:DescribeSnapshots" in msg
    assert "untrusted:us" not in msg


# ---------------------------------------------------------------------------
# 5. PDF savings card: cents for small amounts + full subtitle fits
# ---------------------------------------------------------------------------


def test_money_compact_always_shows_cents() -> None:
    assert _money_compact(0.4) == "$0.40"
    assert _money_compact(0.0) == "$0.00"
    assert _money_compact(2.0) == "$2.00"
    assert _money_compact(14.60) == "$14.60"
    assert _money_compact(1234.0) == "$1,234.00"


def test_pdf_savings_card_subtitle_fits_full_upper_estimate(tmp_path: Path) -> None:
    fl = _make_flowables()
    # Exact production shape for zero confirmed + small upper estimate.
    sub = (
        f"No priced savings identified; "
        f"up to {_money_compact(0.4)}/mo upper estimate (old snapshots, separate)"
    )
    cards = [
        {"label": "Total findings", "value": "0", "sub": "Across 2 diagnostic tools", "accent": "#6C80FC"},
        {"label": "Critical & high", "value": "0", "sub": "0 critical · 0 high", "accent": "#E5484D"},
        {"label": "Monthly AWS spend", "value": "unavailable", "sub": "Cost Explorer spend data unavailable", "accent": "#6C80FC"},
        {"label": "Estimated savings", "value": f"{_money_compact(0)}/mo", "sub": sub, "accent": "#1FB89A"},
    ]
    flow = fl["KPICards"](cards)
    # Letter page content width used by the report (~CONTENT_W).
    content_w = 612 - 2 * 40
    flow.wrap(content_w, 200)

    out = tmp_path / "kpi_savings_card.pdf"
    c = pdf_canvas.Canvas(str(out), pagesize=(612, 200))
    flow.canv = c
    flow.draw()
    c.save()

    # Extract drawn subtitle strings via a second wrap check: full text must fit ≤3 lines
    # at the card width used on page 1.
    from aws_diagnostics_mcp.tools.report_pdf import _fonts, _wrap

    F = _fonts()
    n = 4
    gap = 10
    w = (content_w - gap * (n - 1)) / n
    lines = _wrap(sub, F["r"], 7.0, w - 22)
    assert len(lines) <= 3, lines
    joined = " ".join(lines)
    assert "up to $0.40/mo upper estimate (old snapshots, separate)" in joined
    assert not joined.rstrip().endswith("(old snapshots,")


# ---------------------------------------------------------------------------
# 6. RI/SP: not applicable vs unavailable (coverage + utilization)
# ---------------------------------------------------------------------------


def test_commitment_metric_not_applicable_vs_unavailable() -> None:
    assert present._fmt_commitment_metric(None, "no_eligible_usage") == "not applicable"
    assert present._fmt_commitment_metric(None, "no_reservations") == "not applicable"
    assert present._fmt_commitment_metric(None, "unavailable") == "unavailable"
    assert present._fmt_commitment_metric(None, None) == "unavailable"
    assert present._fmt_commitment_metric(42.5, "applicable") == "+42.5%"

    md = present.markdown_for(
        "finops",
        {
            "estimated_monthly_savings_usd": 0.0,
            "estimated_annual_savings_usd": 0.0,
            "savings_status": "complete",
            "waste": {},
            "waste_status": {},
            "commitment_discounts": {
                "reservation_coverage_pct": None,
                "reservation_coverage_status": "no_eligible_usage",
                "reservation_utilization_pct": None,
                "reservation_utilization_status": "no_reservations",
                "savings_plans_coverage_pct": None,
                "savings_plans_coverage_status": "no_eligible_usage",
                "savings_plans_utilization_pct": None,
                "savings_plans_utilization_status": "no_reservations",
            },
            "findings": [],
            "errors": [],
            "errors_total": 0,
        },
    )
    assert "RI coverage: **not applicable**" in md
    assert "RI utilization: **not applicable**" in md
    assert "SP coverage: **not applicable**" in md
    assert "SP utilization: **not applicable**" in md

    md_u = present.markdown_for(
        "finops",
        {
            "estimated_monthly_savings_usd": None,
            "estimated_annual_savings_usd": None,
            "savings_status": "unavailable",
            "waste": {},
            "waste_status": {},
            "commitment_discounts": {
                "reservation_coverage_pct": None,
                "reservation_coverage_status": "unavailable",
                "reservation_utilization_pct": None,
                "reservation_utilization_status": "unavailable",
                "savings_plans_coverage_pct": None,
                "savings_plans_coverage_status": "unavailable",
                "savings_plans_utilization_pct": None,
                "savings_plans_utilization_status": "unavailable",
            },
            "findings": [],
            "errors": ["ce denied"],
            "errors_total": 1,
            "unavailable_checks": ["ce"],
        },
    )
    assert "RI coverage: **unavailable**" in md_u
    assert "SP utilization: **unavailable**" in md_u


# ---------------------------------------------------------------------------
# 7. SG titles: actual IPv4 / IPv6 open sources
# ---------------------------------------------------------------------------


def test_sg_open_world_sources_ipv4_ipv6_and_both(monkeypatch: pytest.MonkeyPatch) -> None:
    from botocore.exceptions import ClientError

    from aws_diagnostics_mcp.tools import security

    ipv4 = {"IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}
    ipv6 = {"IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
    both = {
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
    }
    assert _open_world_sources(ipv4) == "0.0.0.0/0"
    assert _open_world_sources(ipv6) == "::/0"
    assert _open_world_sources(both) == "0.0.0.0/0 and ::/0"

    state.INVENTORY.clear()
    state.INVENTORY.update({
        "s3_buckets": [],
        "security_groups": [
            {
                "region": "us-east-1",
                "id": "sg-v6",
                "name": "ipv6-only",
                "ingress": [{
                    "IpProtocol": "tcp",
                    "FromPort": 3306,
                    "ToPort": 3306,
                    "IpRanges": [],
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                }],
            },
            {
                "region": "us-east-1",
                "id": "sg-both",
                "name": "dual-stack",
                "ingress": [{
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                }],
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
    assert "open to ::/0" in by_sg["sg-v6"]["title"]
    assert "0.0.0.0/0" not in by_sg["sg-v6"]["title"]
    assert "open to 0.0.0.0/0 and ::/0" in by_sg["sg-both"]["title"]
    # Severity unchanged from prior rules (sensitive DB port → high; 22 → critical).
    assert by_sg["sg-v6"]["severity"] == "high"
    assert by_sg["sg-both"]["severity"] == "critical"
    assert len([f for f in out["findings"] if f.get("category") == "network_exposure"]) == 2
