"""Clearly labeled sample/demo AWS audit data for directory reviews and demos.

When ``connect_and_inventory(demo_mode=True)`` runs, the session is marked as
demo and subsequent tools return this sample data without calling AWS.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .models import Finding, Severity, ToolResult
from .untrusted import sanitize_id_component, sanitize_untrusted

DEMO_ACCOUNT_HASH = "demo-sample-account"
DEMO_LABEL = "[DEMO]"


def demo_inventory() -> dict[str, Any]:
    """Realistic multi-service inventory clearly marked as sample/demo data."""
    now = datetime.now(timezone.utc)
    launched = (now - timedelta(days=45)).isoformat()
    stopped = (now - timedelta(days=21)).isoformat()
    return {
        "demo_mode": True,
        "demo_label": DEMO_LABEL,
        "account_hash": DEMO_ACCOUNT_HASH,
        "principal_type": "assumed-role",
        "regions_enabled": ["us-east-1", "us-west-2"],
        "regions_scanned": ["us-east-1", "us-west-2"],
        "ec2_instances": [
            {
                "region": "us-east-1",
                "id": "i-0demoabc11111111",
                "state": "running",
                "type": "m5.xlarge",
                "launch_time": launched,
                "tags": {"Name": f"{DEMO_LABEL} web-api", "Owner": "platform", "Environment": "prod"},
            },
            {
                "region": "us-east-1",
                "id": "i-0demodef22222222",
                "state": "stopped",
                "type": "t3.large",
                "launch_time": stopped,
                "tags": {"Name": f"{DEMO_LABEL} staging-batch"},
            },
            {
                "region": "us-west-2",
                "id": "i-0demoidle3333333",
                "state": "running",
                "type": "c5.2xlarge",
                "launch_time": launched,
                "tags": {"Name": f"{DEMO_LABEL} idle-worker", "Owner": "data"},
            },
        ],
        "ebs_volumes": [
            {
                "region": "us-east-1",
                "id": "vol-0demoattached01",
                "state": "in-use",
                "size_gb": 100,
                "type": "gp3",
                "encrypted": True,
                "tags": {"Name": f"{DEMO_LABEL} root", "Owner": "platform", "Environment": "prod"},
            },
            {
                "region": "us-east-1",
                "id": "vol-0demoorphan0001",
                "state": "available",
                "size_gb": 500,
                "type": "gp2",
                "encrypted": False,
                "tags": {"Name": f"{DEMO_LABEL} orphaned-backup"},
            },
        ],
        "security_groups": [
            {
                "region": "us-east-1",
                "id": "sg-0demoweb0000001",
                "name": f"{DEMO_LABEL}-web",
                "ingress": [
                    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                ],
            },
            {
                "region": "us-east-1",
                "id": "sg-0demoopen000002",
                "name": f"{DEMO_LABEL}-legacy-ssh",
                "ingress": [
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                ],
            },
        ],
        "vpcs": [
            {"region": "us-east-1", "id": "vpc-0demodemo000001", "default": False, "cidr": "10.20.0.0/16"},
        ],
        "rds_instances": [
            {
                "region": "us-east-1",
                "id": "demo-prod-postgres",
                "engine": "postgres",
                "engine_version": "12.14",
                "class": "db.r5.xlarge",
                "status": "available",
                "encrypted": False,
                "public": True,
                "multi_az": False,
                "tags": {"Name": f"{DEMO_LABEL} prod-db"},
            },
        ],
        "lambda_functions": [
            {
                "region": "us-east-1",
                "name": "demo-legacy-worker",
                "runtime": "python3.8",
                "memory_mb": 512,
                "last_modified": launched,
            },
            {
                "region": "us-east-1",
                "name": "demo-api-handler",
                "runtime": "python3.12",
                "memory_mb": 256,
                "last_modified": launched,
            },
        ],
        "ecs_clusters": [
            {
                "region": "us-east-1",
                "name": f"{DEMO_LABEL}-apps",
                "status": "ACTIVE",
                "services": 3,
                "running_tasks": 6,
            },
        ],
        "s3_buckets": [
            {"name": "oneseven-demo-public-assets", "created": launched},
            {"name": "oneseven-demo-private-logs", "created": launched},
        ],
        "iam_users": [
            {"name": "demo-console-admin", "created": launched, "password_last_used": launched},
            {"name": "demo-ci-bot", "created": launched, "password_last_used": ""},
        ],
        "iam_roles": [
            {"name": "demo-ecs-task-role", "created": launched},
            {"name": "demo-lambda-exec", "created": launched},
        ],
    }


def demo_inventory_summary() -> dict[str, Any]:
    inv = demo_inventory()
    counts = {
        k: len(v)
        for k, v in inv.items()
        if isinstance(v, list) and k not in ("regions_enabled", "regions_scanned")
    }
    return {
        "connected": True,
        "demo_mode": True,
        "demo_note": f"{DEMO_LABEL} Sample AWS account — no live credentials used.",
        "account_hash": DEMO_ACCOUNT_HASH,
        "principal_type": "assumed-role",
        "regions_enabled": len(inv["regions_enabled"]),
        "regions_scanned": inv["regions_scanned"],
        "counts": counts,
    }


def demo_cost_result() -> ToolResult:
    result = ToolResult(tool="cost_analyzer")
    result.findings = [
        Finding(
            id="demo-cost-ec2-idle-i-0demoidle3333333",
            tool="cost_analyzer",
            category="idle_compute",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Idle EC2 instance i-0demoidle3333333 (c5.2xlarge)",
            detail="Average CPU 1.8% over the last 14 days (sample).",
            resource="i-0demoidle3333333",
            region="us-west-2",
            estimated_monthly_savings_usd=248.20,
            recommendation="Stop, downsize, or move to a scheduled/serverless pattern.",
        ),
        Finding(
            id="demo-cost-ec2-stopped-i-0demodef22222222",
            tool="cost_analyzer",
            category="idle_compute",
            severity=Severity.LOW,
            title=f"{DEMO_LABEL} Stopped EC2 instance i-0demodef22222222",
            detail="Stopped instances still incur EBS storage charges and may be forgotten.",
            resource="i-0demodef22222222",
            region="us-east-1",
            recommendation="Snapshot and terminate instances that are no longer needed.",
        ),
        Finding(
            id="demo-cost-ebs-unattached-vol-0demoorphan0001",
            tool="cost_analyzer",
            category="orphaned_storage",
            severity=Severity.LOW,
            title=f"{DEMO_LABEL} Unattached EBS volume vol-0demoorphan0001 (500 GB gp2)",
            detail="Volume is not attached to any instance but is still billed.",
            resource="vol-0demoorphan0001",
            region="us-east-1",
            estimated_monthly_savings_usd=50.00,
            recommendation="Snapshot if needed, then delete the unattached volume.",
        ),
        Finding(
            id="demo-cost-rds-oversized-demo-prod-postgres",
            tool="cost_analyzer",
            category="oversized_database",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Possibly oversized RDS instance demo-prod-postgres (db.r5.xlarge)",
            detail="Average CPU 3.2% over the last 14 days (sample).",
            resource="demo-prod-postgres",
            region="us-east-1",
            recommendation="Review downsizing one class, or moving to Aurora Serverless / reserved capacity.",
        ),
        Finding(
            id="demo-cost-spend-spike",
            tool="cost_analyzer",
            category="spend_trend",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Monthly spend up 27.5% month over month",
            detail="Review the top services driving the increase (sample Cost Explorer trend).",
            recommendation="Investigate the increase and set AWS Budgets alerts.",
        ),
    ]
    monthly = round(sum(f.estimated_monthly_savings_usd for f in result.findings), 2)
    result.summary = {
        "demo_mode": True,
        "findings_count": len(result.findings),
        "estimated_monthly_savings_usd": monthly,
        "estimated_annual_savings_usd": round(monthly * 12, 2),
        "savings_note": f"{DEMO_LABEL} Estimates use approximate on-demand list prices; sample data only.",
        "spend": {
            "months": [
                {
                    "month": "2025-10-01",
                    "total_usd": 4120.50,
                    "net_usd": 4120.50,
                    "gross_usd": 4120.50,
                    "refunds_usd": 0.0,
                    "credits_usd": 0.0,
                    "refunds_and_credits_usd": 0.0,
                    "adjustments": [],
                    "top_services": {
                        "Amazon Elastic Compute Cloud - Compute": 1980.0,
                        "Amazon Relational Database Service": 1120.0,
                        "Amazon Simple Storage Service": 420.0,
                    },
                    "top_services_basis": "gross charges, excluding refunds and credits",
                },
                {
                    "month": "2025-11-01",
                    "total_usd": 5253.64,
                    "net_usd": 5253.64,
                    "gross_usd": 5253.64,
                    "refunds_usd": 0.0,
                    "credits_usd": 0.0,
                    "refunds_and_credits_usd": 0.0,
                    "adjustments": [],
                    "top_services": {
                        "Amazon Elastic Compute Cloud - Compute": 2480.0,
                        "Amazon Relational Database Service": 1320.0,
                        "Amazon Simple Storage Service": 510.0,
                    },
                    "top_services_basis": "gross charges, excluding refunds and credits",
                },
            ],
            "month_over_month_change_pct": 27.5,
        },
    }
    return result


def demo_security_result() -> ToolResult:
    result = ToolResult(tool="security_scanner")
    result.findings = [
        Finding(
            id="demo-sec-s3-public-oneseven-demo-public-assets",
            tool="security_scanner",
            category="public_storage",
            severity=Severity.CRITICAL,
            title=f"{DEMO_LABEL} Public S3 bucket oneseven-demo-public-assets",
            detail="bucket policy is public (sample).",
            resource="oneseven-demo-public-assets",
            recommendation="Enable Block Public Access and review the bucket policy and ACLs.",
        ),
        Finding(
            id="demo-sec-sg-open-us-east-1-sg-0demoopen000002-22",
            tool="security_scanner",
            category="network_exposure",
            severity=Severity.CRITICAL,
            title=f"{DEMO_LABEL} Security group sg-0demoopen000002 ({DEMO_LABEL}-legacy-ssh) open to 0.0.0.0/0 on ports [22]",
            resource="sg-0demoopen000002",
            region="us-east-1",
            recommendation="Restrict inbound rules to known IP ranges, or use a VPN / SSM Session Manager.",
        ),
        Finding(
            id="demo-sec-iam-root-mfa",
            tool="security_scanner",
            category="identity",
            severity=Severity.CRITICAL,
            title=f"{DEMO_LABEL} Root account does not have MFA enabled",
            resource="root",
            recommendation="Enable MFA on the root user and avoid using root for daily work.",
        ),
        Finding(
            id="demo-sec-iam-user-mfa-demo-console-admin",
            tool="security_scanner",
            category="identity",
            severity=Severity.HIGH,
            title=f"{DEMO_LABEL} IAM user demo-console-admin has console access without MFA",
            resource="demo-console-admin",
            recommendation="Require MFA for all console users.",
        ),
        Finding(
            id="demo-sec-rds-unencrypted-demo-prod-postgres",
            tool="security_scanner",
            category="unencrypted_storage",
            severity=Severity.HIGH,
            title=f"{DEMO_LABEL} Unencrypted RDS instance demo-prod-postgres",
            resource="demo-prod-postgres",
            region="us-east-1",
            recommendation="Restore from an encrypted snapshot into a new encrypted instance.",
        ),
        Finding(
            id="demo-sec-rds-public-demo-prod-postgres",
            tool="security_scanner",
            category="network_exposure",
            severity=Severity.HIGH,
            title=f"{DEMO_LABEL} RDS instance demo-prod-postgres is publicly accessible",
            resource="demo-prod-postgres",
            region="us-east-1",
            recommendation="Disable public accessibility and reach the database through private networking.",
        ),
        Finding(
            id="demo-sec-ebs-unencrypted-vol-0demoorphan0001",
            tool="security_scanner",
            category="unencrypted_storage",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Unencrypted EBS volume vol-0demoorphan0001",
            resource="vol-0demoorphan0001",
            region="us-east-1",
            recommendation="Enable EBS encryption by default and migrate the volume to an encrypted copy.",
        ),
    ]
    result.summary = {"demo_mode": True, "findings_count": len(result.findings)}
    return result


def demo_drift_result() -> ToolResult:
    result = ToolResult(tool="config_drift_checker")
    result.findings = [
        Finding(
            id="demo-drift-cfn-us-east-1-demo-networking",
            tool="config_drift_checker",
            category="config_drift",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} CloudFormation stack demo-networking has drifted",
            detail="One or more stack resources differ from the template (likely manual console changes).",
            resource="demo-networking",
            region="us-east-1",
            recommendation="Run drift detection details and reconcile the stack with its template.",
        ),
        Finding(
            id="demo-drift-unmanaged-resources",
            tool="config_drift_checker",
            category="config_drift",
            severity=Severity.LOW,
            title=f"{DEMO_LABEL} 2 EC2/RDS resources are not managed by CloudFormation",
            detail="Resources created outside IaC are more likely to drift: i-0demodef22222222, demo-prod-postgres",
            recommendation="Bring long-lived resources under Terraform or CloudFormation.",
        ),
        Finding(
            id="demo-drift-untagged",
            tool="config_drift_checker",
            category="tagging",
            severity=Severity.LOW,
            title=f"{DEMO_LABEL} 3 resources are missing Owner/Environment tags",
            detail="i-0demodef22222222 (missing Owner, Environment); vol-0demoorphan0001 (missing Owner, Environment); demo-prod-postgres (missing Owner, Environment)",
            recommendation="Adopt a tagging standard so ownership, cost allocation, and environment are clear.",
        ),
        Finding(
            id="demo-drift-lambda-runtime-us-east-1-demo-legacy-worker",
            tool="config_drift_checker",
            category="outdated_runtime",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Lambda demo-legacy-worker uses outdated runtime python3.8",
            resource="demo-legacy-worker",
            region="us-east-1",
            recommendation="Upgrade to a supported runtime and re-test.",
        ),
        Finding(
            id="demo-drift-rds-version-demo-prod-postgres",
            tool="config_drift_checker",
            category="outdated_runtime",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} RDS demo-prod-postgres runs outdated postgres 12.14",
            resource="demo-prod-postgres",
            region="us-east-1",
            recommendation="Plan a major version upgrade before extended support fees or end of support.",
        ),
    ]
    result.summary = {
        "demo_mode": True,
        "findings_count": len(result.findings),
        "cloudformation_stacks": 2,
        "unmanaged_ec2_rds": 2,
        "untagged_resources": 3,
    }
    return result


def demo_migration_result(workload_context: dict[str, Any] | None = None) -> ToolResult:
    context = workload_context if isinstance(workload_context, dict) else {}
    result = ToolResult(tool="migration_readiness_assessor")
    result.findings = [
        Finding(
            id="demo-mig-ec2-legacy-i-0demolegacy4444",
            tool="migration_readiness_assessor",
            category="legacy_compute",
            severity=Severity.HIGH,
            title=f"{DEMO_LABEL} Legacy EC2 instance family m3.large on i-0demolegacy4444",
            detail="Previous-generation instance families often lack Nitro features (sample).",
            resource="i-0demolegacy4444",
            region="us-east-1",
            recommendation="Plan a migration to current-generation families or containerize onto ECS/Fargate.",
        ),
        Finding(
            id="demo-mig-rds-outdated-demo-prod-postgres",
            tool="migration_readiness_assessor",
            category="legacy_database",
            severity=Severity.HIGH,
            title=f"{DEMO_LABEL} Outdated RDS engine postgres 12.14 on demo-prod-postgres",
            detail="Older database engines increase migration risk (sample).",
            resource="demo-prod-postgres",
            region="us-east-1",
            recommendation="Upgrade in place or migrate to Aurora / a supported major version before cutover.",
        ),
        Finding(
            id="demo-mig-uncontainerized-workloads",
            tool="migration_readiness_assessor",
            category="modernization_opportunity",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} VM-centric footprint with limited container signals",
            detail="Sample account shows EC2-heavy workloads that are candidates for ECS/Fargate.",
            recommendation="Identify 12-factor candidates for container or serverless migration waves.",
        ),
        Finding(
            id="demo-mig-vpc-default-only",
            tool="migration_readiness_assessor",
            category="network_readiness",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Landing-zone networking needs review",
            detail="Ensure private subnets and controlled egress exist before cutover (sample).",
            recommendation="Stand up a landing zone (custom VPC, private subnets, NAT/TGW) before cutover.",
        ),
    ]
    for blocker in context.get("on_prem_blockers") or []:
        result.findings.append(
            Finding(
                id=f"demo-mig-onprem-{sanitize_id_component(blocker)}",
                tool="migration_readiness_assessor",
                category="on_prem_blocker",
                severity=Severity.HIGH,
                title=f"{DEMO_LABEL} On-prem / legacy blocker: {sanitize_untrusted(blocker)}",
                detail="Caller-supplied workload context (sample).",
                recommendation="Track this blocker in the migration wave plan and validate exit criteria.",
            )
        )
    # Mirror live scoring: on-prem blockers must never present as "ready".
    readiness_score = 48 if context.get("on_prem_blockers") else 58
    readiness_band = "blocked" if readiness_score < 55 else "needs_work"
    result.summary = {
        "demo_mode": True,
        "findings_count": len(result.findings),
        "readiness_score": readiness_score,
        "readiness_band": readiness_band,
        "legacy_ec2_instances": 1,
        "outdated_rds_instances": 1,
        "outdated_lambda_functions": 1,
        "running_ec2_instances": 2,
        "container_signals": 8,
        "custom_vpcs": 1,
        "workload_context_provided": any(context.values()),
        "workload_context": context,
        "blockers": [f.model_dump(mode="json") for f in result.findings if f.severity == Severity.HIGH][:10],
        "modernization_opportunities": [
            f.model_dump(mode="json")
            for f in result.findings
            if f.category in {"modernization_opportunity", "legacy_compute", "legacy_database"}
        ][:10],
    }
    return result


def demo_finops_result() -> ToolResult:
    result = ToolResult(tool="finops_cost_auditor")
    result.findings = [
        Finding(
            id="demo-finops-eip-idle-us-east-1-eipalloc-0demo",
            tool="finops_cost_auditor",
            category="cost_waste",
            severity=Severity.LOW,
            title=f"{DEMO_LABEL} Unassociated Elastic IP 203.0.113.10",
            detail="Idle Elastic IPs incur hourly charges (sample).",
            resource="eipalloc-0demo",
            region="us-east-1",
            estimated_monthly_savings_usd=3.65,
            recommendation="Release unused Elastic IPs or associate them with active resources.",
        ),
        Finding(
            id="demo-finops-snap-old-snap-0demoaged0001",
            tool="finops_cost_auditor",
            category="cost_waste",
            severity=Severity.LOW,
            title=f"{DEMO_LABEL} Old EBS snapshot snap-0demoaged0001 (180 days, 200 GB)",
            detail="Snapshot older than 90 days still incurs storage charges (sample).",
            resource="snap-0demoaged0001",
            region="us-east-1",
            estimated_monthly_savings_usd=10.0,
            recommendation="Verify retention needs, then delete or lifecycle-expire aged snapshots.",
        ),
        Finding(
            id="demo-finops-elb-idle-us-east-1-demo-legacy-elb",
            tool="finops_cost_auditor",
            category="cost_waste",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Idle classic load balancer demo-legacy-elb",
            detail="No registered instances; classic ELB hourly charges still apply (sample).",
            resource="demo-legacy-elb",
            region="us-east-1",
            estimated_monthly_savings_usd=16.0,
            recommendation="Delete unused classic load balancers or migrate remaining traffic to ALB/NLB.",
        ),
        Finding(
            id="demo-finops-co-i-0demodownsize01",
            tool="finops_cost_auditor",
            category="rightsizing",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Compute Optimizer: Over Provisioned i-0demodownsize01",
            detail="Current m5.2xlarge → recommended m5.large (sample; complementary to cost_analyzer idle checks).",
            resource="i-0demodownsize01",
            region="us-east-1",
            estimated_monthly_savings_usd=40.0,
            recommendation="Validate performance, then apply the rightsizing recommendation in a change window.",
        ),
        Finding(
            id="demo-finops-sp-low-coverage",
            tool="finops_cost_auditor",
            category="commitment_discounts",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} Savings Plans coverage only 22.0%",
            detail="Eligible compute spend is largely outside Savings Plans (sample).",
            recommendation="Purchase Compute Savings Plans sized to baseline usage after rightsizing.",
        ),
        Finding(
            id="demo-finops-no-budgets",
            tool="finops_cost_auditor",
            category="finops_governance",
            severity=Severity.MEDIUM,
            title=f"{DEMO_LABEL} No AWS Budgets configured",
            detail="Without budgets, spend spikes are easy to miss (sample).",
            recommendation="Create cost and anomaly-oriented budgets with email/SNS alerts.",
        ),
        Finding(
            id="demo-finops-tagging-gaps",
            tool="finops_cost_auditor",
            category="finops_governance",
            severity=Severity.LOW,
            title=f"{DEMO_LABEL} 3 resources missing cost-allocation tags",
            detail="i-0demodef22222222; vol-0demoorphan0001; demo-prod-postgres (sample).",
            recommendation="Require Owner/Environment/CostCenter/Project/Application tags for showback.",
        ),
    ]
    monthly = round(sum(f.estimated_monthly_savings_usd for f in result.findings), 2)
    prioritized = sorted(
        [f for f in result.findings if f.estimated_monthly_savings_usd > 0],
        key=lambda f: (-f.estimated_monthly_savings_usd, f.severity.value),
    )
    result.summary = {
        "demo_mode": True,
        "findings_count": len(result.findings),
        "estimated_monthly_savings_usd": monthly,
        "estimated_annual_savings_usd": round(monthly * 12, 2),
        "savings_checks_complete": True,
        "savings_status": "complete",
        "unavailable_checks": [],
        "savings_note": f"{DEMO_LABEL} Estimates use approximate on-demand list prices; sample data only.",
        "waste": {
            "unattached_ebs": 1,
            "idle_elastic_ips": 1,
            "old_snapshots": 1,
            "idle_load_balancers": 1,
            "stopped_instances": 1,
            "underutilized_instances": 1,
        },
        "rightsizing_opportunities": [
            {
                "resource": "i-0demodownsize01",
                "region": "us-east-1",
                "current_type": "m5.2xlarge",
                "recommended_type": "m5.large",
                "finding": "OVER_PROVISIONED",
                "source": "compute_optimizer",
                "estimated_monthly_savings_usd": 40.0,
            }
        ],
        "commitment_discounts": {
            "reservation_coverage_pct": 18.0,
            "reservation_utilization_pct": 92.0,
            "savings_plans_coverage_pct": 22.0,
            "savings_plans_utilization_pct": 88.0,
        },
        "governance": {
            "budgets_configured": 0,
            "untagged_resources": 3,
            "cost_allocation_tag_gaps": 3,
        },
        "prioritized_savings": [
            {
                "priority": n,
                "title": f.title,
                "category": f.category,
                "severity": f.severity.value,
                "estimated_monthly_savings_usd": f.estimated_monthly_savings_usd,
                "recommendation": f.recommendation,
                "resource": f.resource,
                "region": f.region,
            }
            for n, f in enumerate(prioritized[:15], start=1)
        ],
    }
    return result
