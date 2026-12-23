"""Tool 2: cost_analyzer.

Savings figures are rough estimates based on public on-demand list-price
approximations. They are directional, not a billing quote.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

from .. import state
from ..aws_client import get_connection, safe_call
from ..models import Finding, Severity, ToolResult

# Approximate monthly on-demand cost (USD) for common instance types.
EC2_MONTHLY = {
    "t3.micro": 7.6, "t3.small": 15.2, "t3.medium": 30.4, "t3.large": 60.7, "t3.xlarge": 121.5,
    "m5.large": 70.1, "m5.xlarge": 140.2, "m5.2xlarge": 280.3, "m5.4xlarge": 560.6,
    "c5.large": 62.1, "c5.xlarge": 124.1, "c5.2xlarge": 248.2,
    "r5.large": 91.98, "r5.xlarge": 183.96, "r5.2xlarge": 367.92,
}
EBS_GB_MONTHLY = {"gp2": 0.10, "gp3": 0.08, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015, "standard": 0.05}
STOPPED_DAYS_THRESHOLD = 7


def _avg_cpu(conn, region: str, namespace: str, dim_name: str, dim_value: str, days: int = 14) -> float | None:
    cw = conn.client("cloudwatch", region)
    end = datetime.now(timezone.utc)
    resp = cw.get_metric_statistics(
        Namespace=namespace,
        MetricName="CPUUtilization",
        Dimensions=[{"Name": dim_name, "Value": dim_value}],
        StartTime=end - timedelta(days=days),
        EndTime=end,
        Period=86400,
        Statistics=["Average"],
    )
    pts = resp.get("Datapoints", [])
    if not pts:
        return None
    return sum(p["Average"] for p in pts) / len(pts)


def cost_analyzer(idle_cpu_threshold: float = 5.0) -> dict[str, Any]:
    """Flag idle or stopped EC2, unattached EBS volumes, oversized RDS, and spend trends.

    Outputs estimated monthly and annual savings.
    """
    if not state.INVENTORY:
        return {"error": "Run connect_and_inventory first."}
    conn = get_connection()
    inv = state.INVENTORY
    result = ToolResult(tool="cost_analyzer")
    errs = result.errors
    findings = result.findings
    now = datetime.now(timezone.utc)

    for i in inv.get("ec2_instances", []):
        price = EC2_MONTHLY.get(i.get("type", ""), 0.0)
        if i.get("state") == "stopped":
            try:
                launched = datetime.fromisoformat(i["launch_time"])
                age_days = (now - launched).days
            except Exception:
                age_days = None
            if age_days is None or age_days >= STOPPED_DAYS_THRESHOLD:
                findings.append(Finding(
                    id=f"cost-ec2-stopped-{i['id']}", tool="cost_analyzer", category="idle_compute",
                    severity=Severity.LOW, title=f"Stopped EC2 instance {i['id']}",
                    detail="Stopped instances still incur EBS storage charges and may be forgotten.",
                    resource=i["id"], region=i["region"],
                    recommendation="Snapshot and terminate instances that are no longer needed.",
                ))
        elif i.get("state") == "running":
            cpu = safe_call(errs, f"{i['region']} cloudwatch:GetMetricStatistics", _avg_cpu, conn, i["region"], "AWS/EC2", "InstanceId", i["id"])
            if cpu is not None and cpu < idle_cpu_threshold:
                findings.append(Finding(
                    id=f"cost-ec2-idle-{i['id']}", tool="cost_analyzer", category="idle_compute",
                    severity=Severity.MEDIUM, title=f"Idle EC2 instance {i['id']} ({i.get('type')})",
                    detail=f"Average CPU {cpu:.1f}% over the last 14 days.",
                    resource=i["id"], region=i["region"], estimated_monthly_savings_usd=round(price, 2),
                    recommendation="Stop, downsize, or move to a scheduled/serverless pattern.",
                ))

    for v in inv.get("ebs_volumes", []):
        if v.get("state") == "available":
            monthly = (v.get("size_gb") or 0) * EBS_GB_MONTHLY.get(v.get("type", "gp3"), 0.08)
            findings.append(Finding(
                id=f"cost-ebs-unattached-{v['id']}", tool="cost_analyzer", category="orphaned_storage",
                severity=Severity.LOW, title=f"Unattached EBS volume {v['id']} ({v.get('size_gb')} GB {v.get('type')})",
                detail="Volume is not attached to any instance but is still billed.",
                resource=v["id"], region=v["region"], estimated_monthly_savings_usd=round(monthly, 2),
                recommendation="Snapshot if needed, then delete the unattached volume.",
            ))

    for db in inv.get("rds_instances", []):
        if db.get("status") != "available":
            continue
        cpu = safe_call(errs, f"{db['region']} cloudwatch:GetMetricStatistics", _avg_cpu, conn, db["region"], "AWS/RDS", "DBInstanceIdentifier", db["id"])
        if cpu is not None and cpu < idle_cpu_threshold:
            findings.append(Finding(
                id=f"cost-rds-oversized-{db['id']}", tool="cost_analyzer", category="oversized_database",
                severity=Severity.MEDIUM, title=f"Possibly oversized RDS instance {db['id']} ({db.get('class')})",
                detail=f"Average CPU {cpu:.1f}% over the last 14 days.",
                resource=db["id"], region=db["region"],
                recommendation="Review downsizing one class, or moving to Aurora Serverless / reserved capacity.",
            ))

    # Cost Explorer: last 3 full months of spend by service.
    spend: dict[str, Any] = {}
    ce = conn.client("ce", "us-east-1")
    today = date.today()
    start = (today.replace(day=1) - timedelta(days=90)).replace(day=1)
    resp = safe_call(
        errs, "ce:GetCostAndUsage", ce.get_cost_and_usage,
        TimePeriod={"Start": start.isoformat(), "End": today.replace(day=1).isoformat()},
        Granularity="MONTHLY", Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
    )
    if resp:
        months = []
        for period in resp.get("ResultsByTime", []):
            total = 0.0
            by_service: dict[str, float] = {}
            for g in period.get("Groups", []):
                amt = float(g["Metrics"]["UnblendedCost"]["Amount"])
                by_service[g["Keys"][0]] = round(amt, 2)
                total += amt
            top = dict(sorted(by_service.items(), key=lambda kv: kv[1], reverse=True)[:5])
            months.append({"month": period["TimePeriod"]["Start"], "total_usd": round(total, 2), "top_services": top})
        trend = None
        if len(months) >= 2 and months[-2]["total_usd"]:
            trend = round((months[-1]["total_usd"] - months[-2]["total_usd"]) / months[-2]["total_usd"] * 100, 1)
        spend = {"months": months, "month_over_month_change_pct": trend}
        if trend is not None and trend > 20:
            findings.append(Finding(
                id="cost-spend-spike", tool="cost_analyzer", category="spend_trend",
                severity=Severity.MEDIUM, title=f"Monthly spend up {trend}% month over month",
                detail="Review the top services driving the increase.",
                recommendation="Investigate the increase and set AWS Budgets alerts.",
            ))

    monthly_savings = round(sum(f.estimated_monthly_savings_usd for f in findings), 2)
    result.summary = {
        "findings_count": len(findings),
        "estimated_monthly_savings_usd": monthly_savings,
        "estimated_annual_savings_usd": round(monthly_savings * 12, 2),
        "savings_note": "Estimates use approximate on-demand list prices; RDS rightsizing savings are not priced.",
        "spend": spend,
    }
    state.save_result(result)
    return {
        **result.summary,
        "findings": [f.model_dump(mode="json") for f in findings],
        "errors": errs,
        "next_step": "Run security_scanner.",
    }
