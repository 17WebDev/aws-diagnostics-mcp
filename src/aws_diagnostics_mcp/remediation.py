"""Actionable remediation guidance for every diagnostic finding type.

This MCP stays strictly read-only: fix_commands are labelled for the USER to run.
AWS-derived resource/region values are validated before insertion into commands.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .untrusted import format_untrusted_plain, strip_untrusted_controls

BOOK_A_CALL_URL = "https://www.oneseventech.com/book-a-call"
PARTNER_FINDER_URL = "https://partners.amazonaws.com/"
REMEDIATION_SECTION_FOOTER = (
    f"Want us to fix these for you? Book a call: {BOOK_A_CALL_URL}"
)
FIX_COMMANDS_LABEL = (
    "Commands to run yourself (this MCP is read-only and will not execute them)"
)
CHECK_FIRST = "Check first"

EFFORT_QUICK = "Quick (<15 min)"
EFFORT_MEDIUM = "Medium"
EFFORT_PROJECT = "Project"

# Only allow ordinary AWS id / name / region tokens into shell or IaC snippets.
_SAFE_CLI_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/=+\-@,]{0,254}$")
_SAFE_REGION = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+[a-z]?$")


@dataclass(frozen=True)
class RemediationTemplate:
    why_it_matters: str
    fix_steps: tuple[str, ...]
    fix_commands: tuple[str, ...] = ()
    docs_url: str = "https://docs.aws.amazon.com/"
    effort: str = EFFORT_MEDIUM
    get_help: str = ""
    specialty: str = "general"


def _help(specialty: str) -> str:
    """One short, non-salesy get-help line; wording varies by specialty."""
    variants = {
        "security": (
            f"You can apply the steps yourself, or bring in OneSeven Tech "
            f"({BOOK_A_CALL_URL}) or a security-focused partner from the AWS Partner "
            f"Solutions Finder ({PARTNER_FINDER_URL})."
        ),
        "finops": (
            f"These steps are DIY-friendly; for deeper FinOps work, OneSeven Tech "
            f"({BOOK_A_CALL_URL}) or a cost-optimization AWS Partner "
            f"({PARTNER_FINDER_URL}) can help."
        ),
        "networking": (
            f"Follow the steps above, or get networking help from OneSeven Tech "
            f"({BOOK_A_CALL_URL}) or a networking specialist via the AWS Partner "
            f"Solutions Finder ({PARTNER_FINDER_URL})."
        ),
        "migration": (
            f"You can drive this migration work yourself using the steps, or engage "
            f"OneSeven Tech ({BOOK_A_CALL_URL}) or a migration-focused AWS Partner "
            f"({PARTNER_FINDER_URL})."
        ),
        "identity": (
            f"DIY is fine with the steps listed; for IAM redesign, talk to OneSeven Tech "
            f"({BOOK_A_CALL_URL}) or an identity/security AWS Partner "
            f"({PARTNER_FINDER_URL})."
        ),
        "general": (
            f"You can fix this with the steps above, or get help from OneSeven Tech "
            f"({BOOK_A_CALL_URL}) or another specialist via the AWS Partner Solutions "
            f"Finder ({PARTNER_FINDER_URL})."
        ),
    }
    return variants.get(specialty, variants["general"])


def _t(
    why: str,
    steps: list[str],
    *,
    commands: list[str] | None = None,
    docs: str = "https://docs.aws.amazon.com/",
    effort: str = EFFORT_MEDIUM,
    specialty: str = "general",
) -> RemediationTemplate:
    return RemediationTemplate(
        why_it_matters=why,
        fix_steps=tuple(steps),
        fix_commands=tuple(commands or []),
        docs_url=docs,
        effort=effort,
        get_help=_help(specialty),
        specialty=specialty,
    )


# Longest-prefix match keys (sorted by length descending at lookup time).
REMEDIATION_BY_TYPE: dict[str, RemediationTemplate] = {
    # --- security_scanner -------------------------------------------------
    "sec-s3-account-pab": _t(
        "Without account-level Block Public Access, a single misconfigured bucket can expose data to the internet.",
        [
            "Open S3 → Block Public Access settings for this account.",
            "Enable all four Block Public Access settings.",
            f"{CHECK_FIRST}: confirm no intentional public website or partner-share buckets before blocking.",
            "Save changes and re-scan.",
        ],
        commands=[
            "aws s3control put-public-access-block --account-id <ACCOUNT_ID> "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        ],
        docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html",
        effort=EFFORT_QUICK,
        specialty="security",
    ),
    "sec-s3-public-unverified": _t(
        "Public-access checks could not fully verify this bucket; treat it as high risk until confirmed private.",
        [
            "Review the bucket policy, ACLs, and Block Public Access settings in the S3 console.",
            "Enable bucket-level Block Public Access if the bucket should not be public.",
            f"{CHECK_FIRST}: ensure legitimate public content has another delivery path (CloudFront) first.",
        ],
        commands=[
            "aws s3api get-bucket-policy-status --bucket {resource}",
            "aws s3api put-public-access-block --bucket {resource} "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        ],
        docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
        effort=EFFORT_MEDIUM,
        specialty="security",
    ),
    "sec-s3-public-blocked": _t(
        "Signals suggest public exposure may be partially mitigated; confirm Block Public Access and policies are complete.",
        [
            "Confirm all four Block Public Access settings are on for the bucket.",
            "Remove public ACL grants and tighten the bucket policy.",
        ],
        commands=[
            "aws s3api get-public-access-block --bucket {resource}",
            "aws s3api put-public-access-block --bucket {resource} "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        ],
        docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
        effort=EFFORT_QUICK,
        specialty="security",
    ),
    "sec-s3-public": _t(
        "A publicly readable or writable bucket can leak sensitive data or allow unauthorized writes.",
        [
            "In S3 → Buckets → {resource} → Permissions, enable Block Public Access.",
            f"{CHECK_FIRST}: blocking public access can break intentional public websites or open datasets.",
            "Remove AllUsers / AuthenticatedUsers ACL grants and rewrite any public bucket policy statements.",
            "Prefer CloudFront + OAC for public content instead of a public bucket.",
            "Terraform: set `aws_s3_bucket_public_access_block` with all four blocks = true.",
        ],
        commands=[
            "aws s3api put-public-access-block --bucket {resource} "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
            "aws s3api get-bucket-acl --bucket {resource}",
            "aws s3api get-bucket-policy --bucket {resource}",
        ],
        docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
        effort=EFFORT_QUICK,
        specialty="security",
    ),
    "sec-s3-unencrypted": _t(
        "Buckets without default encryption risk storing objects in cleartext if clients omit encryption headers.",
        [
            "Open the bucket → Properties → Default encryption.",
            "Enable SSE-S3 (AES256) or SSE-KMS.",
            "Optionally add a bucket policy denying PutObject without encryption.",
        ],
        commands=[
            "aws s3api put-bucket-encryption --bucket {resource} "
            "--server-side-encryption-configuration "
            "'{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"AES256\"}}]}'",
        ],
        docs="https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-encryption.html",
        effort=EFFORT_QUICK,
        specialty="security",
    ),
    "sec-sg-open": _t(
        "Security groups open to 0.0.0.0/0 expose management or data ports to the entire internet.",
        [
            "EC2 → Security Groups → {resource} → Inbound rules.",
            "Remove or tighten 0.0.0.0/0 (and ::/0) rules on SSH/RDP/database ports.",
            "Prefer SSM Session Manager or a bastion/VPN instead of public SSH.",
            f"{CHECK_FIRST}: confirm admin access still works via SSM/VPN before removing the open rule.",
        ],
        commands=[
            "aws ec2 describe-security-groups --group-ids {resource} --region {region}",
            "aws ec2 revoke-security-group-ingress --group-id {resource} --region {region} "
            "--ip-permissions <PASTE_OPEN_PERMISSION_JSON>",
        ],
        docs="https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",
        effort=EFFORT_MEDIUM,
        specialty="networking",
    ),
    "sec-iam-root-mfa": _t(
        "A root account without MFA is a single point of total account compromise.",
        [
            "Sign in as root → Security credentials → Assign MFA device.",
            "Store MFA recovery codes offline.",
            "Stop using root for daily tasks; use IAM Identity Center or IAM roles instead.",
        ],
        docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html#id_root-user_manage_mfa",
        effort=EFFORT_QUICK,
        specialty="identity",
    ),
    "sec-iam-user-mfa": _t(
        "Console users without MFA are easy targets for credential stuffing and phishing.",
        [
            "IAM → Users → {resource} → Security credentials → Assign MFA device.",
            "Enforce MFA via an IAM policy condition (aws:MultiFactorAuthPresent).",
            "Prefer federated SSO over long-lived IAM users when possible.",
        ],
        commands=[
            "aws iam list-mfa-devices --user-name {resource}",
        ],
        docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html",
        effort=EFFORT_QUICK,
        specialty="identity",
    ),
    "sec-iam-admin-user": _t(
        "AdministratorAccess on a long-lived IAM user greatly expands blast radius if credentials leak.",
        [
            "Detach AdministratorAccess from the user.",
            "Replace with a least-privilege role assumed via federation / Identity Center.",
            "Rotate any access keys that existed on this user.",
        ],
        commands=[
            "aws iam detach-user-policy --user-name {resource} "
            "--policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
        ],
        docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
        effort=EFFORT_MEDIUM,
        specialty="identity",
    ),
    "sec-iam-wildcard-user": _t(
        "Inline policies allowing Action=* on Resource=* grant unrestricted access.",
        [
            "Open IAM → Users → {resource} → Permissions and inspect the inline policy.",
            "Replace wildcards with the minimum actions and resources required.",
            "Prefer managed customer policies versioned in IaC.",
        ],
        docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege",
        effort=EFFORT_MEDIUM,
        specialty="identity",
    ),
    "sec-iam-admin-role": _t(
        "Roles with AdministratorAccess can be assumed by anything in their trust policy — keep them rare and tightly trusted.",
        [
            "Detach AdministratorAccess from role {resource}.",
            "Replace with a scoped permissions policy.",
            "Review the trust policy principals and external ID conditions.",
        ],
        commands=[
            "aws iam detach-role-policy --role-name {resource} "
            "--policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
        ],
        docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
        effort=EFFORT_MEDIUM,
        specialty="identity",
    ),
    "sec-ebs-unencrypted": _t(
        "Unencrypted EBS volumes expose data if the volume or snapshot is copied or shared.",
        [
            "Enable EBS encryption by default in the region.",
            "Create an encrypted snapshot of {resource}, then create a new encrypted volume from it.",
            "Swap the volume on the instance during a maintenance window.",
            f"{CHECK_FIRST}: stop or carefully detach the instance before volume swap.",
        ],
        commands=[
            "aws ec2 enable-ebs-encryption-by-default --region {region}",
            "aws ec2 create-snapshot --volume-id {resource} --region {region} "
            "--description 'pre-encrypt migration'",
        ],
        docs="https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html",
        effort=EFFORT_PROJECT,
        specialty="security",
    ),
    "sec-rds-unencrypted": _t(
        "Unencrypted RDS storage leaves database contents exposed in snapshots and physical media scenarios.",
        [
            "Create a snapshot of {resource}.",
            "Copy the snapshot with encryption enabled (KMS key).",
            "Restore a new instance from the encrypted snapshot and cut over.",
            f"{CHECK_FIRST}: plan downtime / replica cutover before deleting the old instance.",
        ],
        commands=[
            "aws rds create-db-snapshot --db-instance-identifier {resource} "
            "--db-snapshot-identifier {resource}-pre-encrypt --region {region}",
            "aws rds copy-db-snapshot --source-db-snapshot-identifier {resource}-pre-encrypt "
            "--target-db-snapshot-identifier {resource}-encrypted --kms-key-id alias/aws/rds "
            "--region {region}",
        ],
        docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html",
        effort=EFFORT_PROJECT,
        specialty="security",
    ),
    "sec-rds-public": _t(
        "A publicly accessible RDS instance can be scanned and attacked from the internet.",
        [
            "RDS → Databases → {resource} → Modify → Public access → No.",
            "Place the instance in private subnets; reach it via VPN, bastion, or SSM port forwarding.",
            "Confirm security groups allow only trusted CIDRs or SG references.",
            f"{CHECK_FIRST}: update application connection strings / DNS before disabling public access.",
        ],
        commands=[
            "aws rds modify-db-instance --db-instance-identifier {resource} "
            "--no-publicly-accessible --apply-immediately --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
        effort=EFFORT_MEDIUM,
        specialty="networking",
    ),
    # --- cost_analyzer ----------------------------------------------------
    "cost-ec2-stopped": _t(
        "Stopped instances still bill for attached EBS and Elastic IPs — forgotten ones add quiet monthly waste.",
        [
            "Confirm the instance is no longer needed.",
            "Create a final AMI/snapshot if you may need it later.",
            f"{CHECK_FIRST}: verify no production dependencies before terminate.",
            "Terminate the instance and delete unneeded volumes.",
        ],
        commands=[
            "aws ec2 create-image --instance-id {resource} --name '{resource}-final' "
            "--no-reboot --region {region}",
            "aws ec2 terminate-instances --instance-ids {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/terminating-instances.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "cost-ec2-idle": _t(
        "Near-idle compute still incurs full on-demand (or reserved) charges with little business value.",
        [
            "Review CloudWatch CPU/network for {resource}.",
            "Stop or schedule the instance if usage is intermittent.",
            "Downsize the instance type, or move the workload to serverless/containers.",
        ],
        commands=[
            "aws ec2 stop-instances --instance-ids {resource} --region {region}",
            "aws ec2 modify-instance-attribute --instance-id {resource} "
            "--instance-type '{\"Value\": \"<SMALLER_TYPE>\"}' --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-resize.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    "cost-ebs-unattached": _t(
        "Unattached EBS volumes bill for provisioned storage every month with no compute benefit.",
        [
            "Confirm the volume is not needed for a restore.",
            "Snapshot if retention is required.",
            f"{CHECK_FIRST}: deleting a volume is irreversible without a snapshot.",
            "Delete the unattached volume.",
        ],
        commands=[
            "aws ec2 create-snapshot --volume-id {resource} --region {region} "
            "--description 'pre-delete backup'",
            "aws ec2 delete-volume --volume-id {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/ebs/latest/userguide/ebs-deleting-volume.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "cost-rds-oversized": _t(
        "Chronically low CPU on RDS usually means you are paying for unused capacity.",
        [
            "Review CloudWatch CPU, memory, and connections for {resource}.",
            "In a change window, modify to a smaller instance class (or Aurora Serverless v2).",
            "Consider Reserved Instances / Savings Plans after rightsizing.",
        ],
        commands=[
            "aws rds modify-db-instance --db-instance-identifier {resource} "
            "--db-instance-class <SMALLER_CLASS> --apply-immediately --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.DBInstance.Modifying.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    "cost-spend-spike": _t(
        "A sudden MoM spend jump often signals runaway usage, misconfiguration, or a new unbudgeted workload.",
        [
            "Open Cost Explorer and compare top services vs the prior month.",
            "Check CloudTrail / Config for recent resource creations.",
            "Create AWS Budgets and anomaly detection alerts.",
        ],
        commands=[
            "aws budgets create-budget --account-id <ACCOUNT_ID> --budget "
            "file://budget.json --notifications-with-subscribers file://notifications.json",
        ],
        docs="https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    # --- config_drift_checker ---------------------------------------------
    "drift-cfn-failed": _t(
        "Failed or rolled-back stacks leave partial resources and block reliable IaC updates.",
        [
            "CloudFormation → Stacks → {resource} → Events to identify the failing resource.",
            "Fix the template or manually remediate the resource, then continue/update the stack.",
            f"{CHECK_FIRST}: deleting a failed stack can remove resources you still need — review retain policies.",
        ],
        commands=[
            "aws cloudformation describe-stack-events --stack-name {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/troubleshooting.html",
        effort=EFFORT_MEDIUM,
        specialty="general",
    ),
    "drift-cfn": _t(
        "Drifted stacks mean the live environment no longer matches the declared template — future deploys can surprise you.",
        [
            "Run drift detection on stack {resource}.",
            "Either revert console changes or update the template to match reality.",
            "Re-deploy so desired state and live state align.",
        ],
        commands=[
            "aws cloudformation detect-stack-drift --stack-name {resource} --region {region}",
            "aws cloudformation describe-stack-resource-drifts --stack-name {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html",
        effort=EFFORT_MEDIUM,
        specialty="general",
    ),
    "drift-unmanaged-resources": _t(
        "Resources created outside IaC drift silently and are hard to recover after incidents.",
        [
            "Import long-lived EC2/RDS resources into Terraform or CloudFormation.",
            "Block console-only creates via SCPs / permissions boundaries where practical.",
            "Document owners for any temporary unmanaged resources.",
        ],
        docs="https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/resource-import.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "drift-untagged": _t(
        "Missing Owner/Environment tags breaks cost allocation, ownership, and blast-radius decisions.",
        [
            "Adopt a tagging standard (Owner, Environment, CostCenter at minimum).",
            "Backfill tags on the listed resources.",
            "Enforce required tags with Config rules or IAM tag policies.",
        ],
        commands=[
            "aws ec2 create-tags --resources <RESOURCE_ID> --region {region} "
            "--tags Key=Owner,Value=<TEAM> Key=Environment,Value=<ENV>",
        ],
        docs="https://docs.aws.amazon.com/tag-editor/latest/userguide/best-practices-and-strats.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    "drift-lambda-runtime": _t(
        "Deprecated Lambda runtimes lose security patches and eventually cannot be updated.",
        [
            "Update function {resource} to a supported runtime.",
            "Run regression tests in a non-prod alias first.",
            "Use versions/aliases for safe traffic shifting.",
        ],
        commands=[
            "aws lambda update-function-configuration --function-name {resource} "
            "--runtime python3.12 --region {region}",
        ],
        docs="https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html",
        effort=EFFORT_MEDIUM,
        specialty="migration",
    ),
    "drift-rds-version": _t(
        "Outdated RDS majors risk extended-support fees and missing security fixes.",
        [
            "Review upgrade paths for {resource} in RDS blue/green or in-place upgrades.",
            "Test the new engine version on a snapshot restore first.",
            "Schedule the production upgrade before extended support charges apply.",
        ],
        docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_UpgradeDBInstance.Upgrading.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    # --- migration_readiness_assessor -------------------------------------
    "mig-ec2-legacy": _t(
        "Previous-generation instance families lack modern performance, Nitro features, and often cost more per unit of work.",
        [
            "Map {resource} to a current-generation family (m7i/c7i/r7i/t3).",
            "Validate AMI and networking compatibility.",
            "Migrate via new launch + cutover or instance resize where supported.",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-types.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "mig-rds-outdated": _t(
        "Outdated database engines complicate migration waves and may force expensive extended support.",
        [
            "Choose target engine/version (supported RDS major or Aurora).",
            "Run DMS or blue/green upgrade rehearsals.",
            "Cut over after application compatibility testing.",
        ],
        docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_UpgradeDBInstance.Major.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "mig-lambda-runtime": _t(
        "Legacy Lambda runtimes block modernization and will eventually stop receiving patches.",
        [
            "Upgrade {resource} to a supported runtime.",
            "Include the change in the migration wave checklist.",
        ],
        commands=[
            "aws lambda update-function-configuration --function-name {resource} "
            "--runtime python3.12 --region {region}",
        ],
        docs="https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html",
        effort=EFFORT_MEDIUM,
        specialty="migration",
    ),
    "mig-uncontainerized-workloads": _t(
        "VM-only estates are harder to scale elastically and often carry higher ops cost after a move to AWS.",
        [
            "Identify 12-factor / stateless services as first container candidates.",
            "Stand up ECS/EKS/Fargate or Lambda for those workloads.",
            "Keep stateful systems on managed databases during early waves.",
        ],
        docs="https://docs.aws.amazon.com/AmazonECS/latest/developerguide/getting-started.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "mig-low-containerization": _t(
        "A low container share versus EC2 footprint usually means migration waves will stay lift-and-shift heavy.",
        [
            "Prioritize batch and web tiers for containerization.",
            "Track container coverage as a readiness KPI per wave.",
        ],
        docs="https://docs.aws.amazon.com/AmazonECS/latest/developerguide/getting-started.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "mig-vpc-missing": _t(
        "Without visible VPC foundations, landing-zone networking and private connectivity cannot be assumed ready.",
        [
            "Confirm the read-only role can call ec2:DescribeVpcs.",
            "Create or import the landing-zone VPC design before cutover.",
        ],
        docs="https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html",
        effort=EFFORT_PROJECT,
        specialty="networking",
    ),
    "mig-vpc-default-only": _t(
        "Default VPCs lack the segmentation, private subnets, and controlled egress most migrations need.",
        [
            "Design a custom VPC with public/private subnets across AZs.",
            "Add NAT, endpoints, and (if needed) Transit Gateway before moving workloads.",
        ],
        docs="https://docs.aws.amazon.com/prescriptive-guidance/latest/migration-aws-environment/welcome.html",
        effort=EFFORT_PROJECT,
        specialty="networking",
    ),
    "mig-iam-user-heavy": _t(
        "Long-lived IAM users do not scale for federated, least-privilege cloud operations.",
        [
            "Move human access to IAM Identity Center (SSO).",
            "Replace user access keys with role assumption where possible.",
        ],
        docs="https://docs.aws.amazon.com/singlesignon/latest/userguide/what-is.html",
        effort=EFFORT_PROJECT,
        specialty="identity",
    ),
    "mig-iam-no-roles": _t(
        "Workload identity via IAM roles is a prerequisite for EC2/ECS/Lambda least privilege.",
        [
            "Create service roles for each workload class.",
            "Attach least-privilege policies and use instance/task role profiles.",
        ],
        docs="https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html",
        effort=EFFORT_MEDIUM,
        specialty="identity",
    ),
    "mig-rds-single-az": _t(
        "Single-AZ databases are weaker production targets and raise cutover risk.",
        [
            "Enable Multi-AZ on {resource} or migrate to Aurora with replicas.",
            "Test failover before production go-live.",
        ],
        commands=[
            "aws rds modify-db-instance --db-instance-identifier {resource} "
            "--multi-az --apply-immediately --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZ.html",
        effort=EFFORT_MEDIUM,
        specialty="migration",
    ),
    "mig-storage-modernization": _t(
        "Instance-local data stores are fragile migration targets compared with RDS/Aurora and S3.",
        [
            "Inventory databases and file shares on EC2 disks.",
            "Plan moves to RDS/Aurora and S3 (or EFS/FSx) before cutover.",
        ],
        docs="https://docs.aws.amazon.com/prescriptive-guidance/latest/migration-retargeting-database/welcome.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "mig-onprem": _t(
        "Caller-reported on-prem blockers often gate wave sequencing and exit criteria.",
        [
            "Document the blocker owner, dependency, and exit test.",
            "Place it on the critical path of the affected migration wave.",
        ],
        docs="https://docs.aws.amazon.com/prescriptive-guidance/latest/migration-strategy/welcome.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "mig-legacy-app": _t(
        "Legacy applications need an explicit rehost/replatform/refactor decision before move groups are locked.",
        [
            "Classify the application (7 Rs).",
            "Assign a wave owner and target pattern (EC2, container, serverless, SaaS).",
        ],
        docs="https://docs.aws.amazon.com/prescriptive-guidance/latest/large-migration-guide/welcome.html",
        effort=EFFORT_PROJECT,
        specialty="migration",
    ),
    "mig-compliance": _t(
        "Compliance constraints can force networking, logging, and encryption choices before any cutover.",
        [
            "Map each control to AWS services (Config, CloudTrail, KMS, PrivateLink).",
            "Bake controls into the landing zone before migrating in-scope data.",
        ],
        docs="https://docs.aws.amazon.com/whitepapers/latest/aws-overview-security-processes/welcome.html",
        effort=EFFORT_PROJECT,
        specialty="security",
    ),
    # --- finops_cost_auditor ----------------------------------------------
    "finops-eip-idle": _t(
        "Unassociated Elastic IPs incur hourly charges even when unused.",
        [
            "EC2 → Elastic IPs → select {resource}.",
            f"{CHECK_FIRST}: confirm no planned association (failover / blue-green) before release.",
            "Associate with an active instance/NAT, or Release the address.",
        ],
        commands=[
            "aws ec2 describe-addresses --allocation-ids {resource} --region {region}",
            "aws ec2 release-address --allocation-id {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/elastic-ip-addresses-eip.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-snap-old": _t(
        "Aged EBS snapshots keep billing for incremental storage long after they are useful.",
        [
            "Identify retention needs and AMI dependencies for {resource}.",
            f"{CHECK_FIRST}: if the snapshot backs an AMI, deregister the AMI before deleting the snapshot.",
            "Delete unneeded snapshots or apply a Data Lifecycle Manager policy.",
        ],
        commands=[
            "aws ec2 describe-snapshots --snapshot-ids {resource} --region {region}",
            "aws ec2 delete-snapshot --snapshot-id {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/ebs/latest/userguide/ebs-deleting-snapshot.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-elb-idle": _t(
        "Classic load balancers with no instances still charge hourly.",
        [
            f"{CHECK_FIRST}: confirm DNS and clients no longer point at this balancer.",
            "Delete the unused classic load balancer, or migrate remaining traffic to ALB/NLB.",
        ],
        commands=[
            "aws elb delete-load-balancer --load-balancer-name {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-getting-started.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-elbv2-idle": _t(
        "ALB/NLB resources with no traffic still accrue hourly and LCU-related charges.",
        [
            f"{CHECK_FIRST}: confirm no planned cutover still needs this load balancer.",
            "Delete the idle load balancer or consolidate listeners onto a shared ALB.",
        ],
        commands=[
            "aws elbv2 delete-load-balancer --load-balancer-arn <LOAD_BALANCER_ARN> --region {region}",
        ],
        docs="https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-delete.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-co-no-instances": _t(
        "Without running instances, Compute Optimizer has nothing meaningful to rightsizing-advise.",
        [
            "Confirm scanned regions match where workloads run.",
            "Re-run after launching or discovering the intended instances.",
        ],
        docs="https://docs.aws.amazon.com/compute-optimizer/latest/ug/what-is-compute-optimizer.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-co-not-enabled": _t(
        "Compute Optimizer must be enrolled before rightsizing recommendations appear.",
        [
            "Enable Compute Optimizer for the account (and member accounts if using Organizations).",
            "Wait for metrics to populate, then re-run this audit.",
        ],
        commands=[
            "aws compute-optimizer update-enrollment-status --status Active",
        ],
        docs="https://docs.aws.amazon.com/compute-optimizer/latest/ug/getting-started.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-co-enrollment-unknown": _t(
        "Enrollment status could not be confirmed, so rightsizing completeness is uncertain.",
        [
            "Verify compute-optimizer:GetEnrollmentStatus on the read-only role.",
            "Confirm enrollment in the Compute Optimizer console, then re-scan.",
        ],
        docs="https://docs.aws.amazon.com/compute-optimizer/latest/ug/getting-started.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-co-enrollment-pending": _t(
        "Pending enrollment means recommendations may be incomplete until status is Active.",
        [
            "Wait for Compute Optimizer enrollment to become Active.",
            "Re-run the FinOps audit afterward.",
        ],
        docs="https://docs.aws.amazon.com/compute-optimizer/latest/ug/getting-started.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-co-unavailable": _t(
        "Rightsizing data was incomplete, so savings from downsizing may be understated.",
        [
            "Grant compute-optimizer:GetEC2InstanceRecommendations (and related reads).",
            "Re-run after permissions and enrollment are healthy.",
        ],
        docs="https://docs.aws.amazon.com/compute-optimizer/latest/ug/security-iam.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    "finops-co-no-regions": _t(
        "No regions were available to query Compute Optimizer against.",
        [
            "Re-run connect_and_inventory with region access.",
            "Then re-run the FinOps audit.",
        ],
        docs="https://docs.aws.amazon.com/compute-optimizer/latest/ug/what-is-compute-optimizer.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-co": _t(
        "Compute Optimizer flagged over-provisioned capacity — continuing on the current size wastes money.",
        [
            "Review the recommended instance type in Compute Optimizer for {resource}.",
            "Validate performance in a non-prod window.",
            "Apply the resize during a change window.",
        ],
        commands=[
            "aws ec2 stop-instances --instance-ids {resource} --region {region}",
            "aws ec2 modify-instance-attribute --instance-id {resource} "
            "--instance-type '{\"Value\": \"<RECOMMENDED_TYPE>\"}' --region {region}",
            "aws ec2 start-instances --instance-ids {resource} --region {region}",
        ],
        docs="https://docs.aws.amazon.com/compute-optimizer/latest/ug/view-ec2-recommendations.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    "finops-ri-coverage-na": _t(
        "There is no eligible usage to measure RI coverage against yet.",
        [
            "No RI purchase action until steady compute usage exists.",
            "Revisit after workloads stabilize.",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-reserved-instances.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-ri-utilization-na": _t(
        "No reservations exist to utilize.",
        [
            "Skip utilization tuning until RIs are purchased for stable workloads.",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ri-modifying.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-ri-low-coverage": _t(
        "Low RI coverage leaves steady-state compute on higher on-demand rates.",
        [
            "Use Cost Explorer RI recommendations after rightsizing.",
            "Prefer Compute Savings Plans when flexibility matters more than instance-family lock-in.",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-reserved-instances.html",
        effort=EFFORT_PROJECT,
        specialty="finops",
    ),
    "finops-ri-low-utilization": _t(
        "Paying for under-used Reserved Instances wastes committed spend.",
        [
            "Modify/exchange RIs or move matching workloads onto reserved capacity.",
            "Avoid new RI purchases until utilization recovers.",
        ],
        docs="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ri-modifying.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    "finops-sp-coverage-na": _t(
        "No eligible usage is available to evaluate Savings Plans coverage.",
        [
            "Revisit Savings Plans after baseline compute exists and is rightsized.",
        ],
        docs="https://docs.aws.amazon.com/savingsplans/latest/userguide/what-is-savings-plans.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-sp-low-coverage": _t(
        "Eligible compute spend largely outside Savings Plans means avoidable on-demand premium.",
        [
            "Rightsize first, then purchase Compute Savings Plans sized to baseline usage.",
            "Monitor coverage weekly for the first month after purchase.",
        ],
        docs="https://docs.aws.amazon.com/savingsplans/latest/userguide/purchase-recommendations.html",
        effort=EFFORT_PROJECT,
        specialty="finops",
    ),
    "finops-sp-low-utilization": _t(
        "Under-utilized Savings Plans mean you are paying for commitment you are not consuming.",
        [
            "Broaden eligible usage or reduce commitment at renewal.",
            "Avoid stacking more plans until utilization improves.",
        ],
        docs="https://docs.aws.amazon.com/savingsplans/latest/userguide/sp-understanding-utilization.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
    "finops-sp-utilization-na": _t(
        "No Savings Plan exists to measure utilization against.",
        [
            "Purchase a plan only after rightsizing and establishing a stable baseline.",
        ],
        docs="https://docs.aws.amazon.com/savingsplans/latest/userguide/what-is-savings-plans.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-ce-commitment-unavailable": _t(
        "Commitment coverage APIs were denied, so RI/SP posture is unknown even if waste checks ran.",
        [
            "Grant ce:GetReservationCoverage and ce:GetSavingsPlansCoverage on the read-only role.",
            "Re-run the FinOps audit.",
        ],
        docs="https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetReservationCoverage.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-ce-ri-coverage-unavailable": _t(
        "Reserved Instance coverage data could not be retrieved.",
        [
            "If access was denied, grant ce:GetReservationCoverage.",
            "If DataUnavailableException, wait for Cost Explorer data and retry.",
        ],
        docs="https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetReservationCoverage.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-ce-sp-coverage-unavailable": _t(
        "Savings Plans coverage data could not be retrieved.",
        [
            "Grant ce:GetSavingsPlansCoverage if denied, or wait for CE data population.",
        ],
        docs="https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetSavingsPlansCoverage.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-ce-ri-utilization-unavailable": _t(
        "Reserved Instance utilization data could not be retrieved.",
        [
            "Grant ce:GetReservationUtilization or wait for Cost Explorer data.",
        ],
        docs="https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetReservationUtilization.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-ce-sp-utilization-unavailable": _t(
        "Savings Plans utilization data could not be retrieved.",
        [
            "Grant ce:GetSavingsPlansUtilization or wait for Cost Explorer data.",
        ],
        docs="https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetSavingsPlansUtilization.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-no-budgets": _t(
        "Without budgets, spend spikes and forgotten resources go unnoticed until the invoice arrives.",
        [
            "Create a monthly cost budget with alert thresholds (e.g. 50/80/100%).",
            "Add AWS Cost Anomaly Detection for unexpected service spikes.",
        ],
        docs="https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html",
        effort=EFFORT_QUICK,
        specialty="finops",
    ),
    "finops-tagging-gaps": _t(
        "Missing cost-allocation tags prevent accurate showback and chargeback.",
        [
            "Require Owner, Environment, CostCenter, Project, and Application tags.",
            "Backfill gaps and activate cost allocation tags in Billing.",
        ],
        docs="https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/cost-alloc-tags.html",
        effort=EFFORT_MEDIUM,
        specialty="finops",
    ),
}

# Stable list for coverage tests (production type keys only).
ALL_FINDING_TYPE_KEYS: tuple[str, ...] = tuple(sorted(REMEDIATION_BY_TYPE.keys()))

_CATEGORY_SPECIALTY = {
    "public_storage": "security",
    "unencrypted_storage": "security",
    "identity": "identity",
    "network_exposure": "networking",
    "network_readiness": "networking",
    "idle_compute": "finops",
    "orphaned_storage": "finops",
    "oversized_database": "finops",
    "spend_trend": "finops",
    "cost_waste": "finops",
    "rightsizing": "finops",
    "commitment_discounts": "finops",
    "finops_governance": "finops",
    "tagging": "finops",
    "config_drift": "general",
    "outdated_runtime": "migration",
    "legacy_compute": "migration",
    "legacy_database": "migration",
    "legacy_runtime": "migration",
    "legacy_application": "migration",
    "modernization_opportunity": "migration",
    "on_prem_blocker": "migration",
    "compliance_constraint": "migration",
    "identity_readiness": "identity",
}


def normalize_finding_type_id(finding_id: str) -> str:
    """Strip demo- prefix so demo findings share production remediation keys."""
    fid = str(finding_id or "")
    if fid.startswith("demo-"):
        return fid[len("demo-") :]
    return fid


def resolve_finding_type_key(finding_id: str) -> str | None:
    """Longest-prefix match against known remediation type keys."""
    fid = normalize_finding_type_id(finding_id)
    if not fid:
        return None
    # Exact match first.
    if fid in REMEDIATION_BY_TYPE:
        return fid
    best: str | None = None
    for key in REMEDIATION_BY_TYPE:
        if fid == key or fid.startswith(key + "-"):
            if best is None or len(key) > len(best):
                best = key
    return best


def safe_cli_token(value: Any, placeholder: str) -> str:
    """Return a single-quoted shell-safe token, or placeholder if untrusted/unsafe."""
    raw = format_untrusted_plain(strip_untrusted_controls(value))
    if not raw or not _SAFE_CLI_TOKEN.fullmatch(raw):
        return placeholder
    return "'" + raw.replace("'", "'\\''") + "'"


def safe_region_token(value: Any) -> str:
    raw = format_untrusted_plain(strip_untrusted_controls(value))
    if raw and _SAFE_REGION.fullmatch(raw):
        return raw
    return "<REGION>"


def _render(text: str, resource: str | None, region: str | None) -> str:
    res = safe_cli_token(resource, "<RESOURCE_ID>").strip("'")
    # For prose steps, prefer bare safe token without quotes; fall back to placeholder.
    raw_res = format_untrusted_plain(strip_untrusted_controls(resource))
    if not raw_res or not _SAFE_CLI_TOKEN.fullmatch(raw_res):
        prose_res = "<RESOURCE_ID>"
    else:
        prose_res = raw_res
    reg = safe_region_token(region)
    # Commands may include {resource}/{region}; steps use the same placeholders.
    out = text.replace("{resource}", prose_res).replace("{region}", reg)
    return out


def _render_command(text: str, resource: str | None, region: str | None) -> str:
    res = safe_cli_token(resource, "<RESOURCE_ID>")
    # Commands templates expect {resource} as a token; substitute quoted form without double-quoting.
    res_inner = res if res.startswith("'") else f"'{res}'"
    # If placeholder, leave unquoted placeholder form used in docs.
    if res == "<RESOURCE_ID>":
        res_inner = "<RESOURCE_ID>"
    else:
        res_inner = res  # already single-quoted
    reg = safe_region_token(region)
    return text.replace("{resource}", res_inner).replace("{region}", reg)


def build_remediation_fields(
    finding_id: str,
    *,
    category: str | None = None,
    resource: str | None = None,
    region: str | None = None,
) -> dict[str, Any]:
    """Return remediation field values for a finding id (empty strings/lists if unknown)."""
    key = resolve_finding_type_key(finding_id)
    if key is None:
        specialty = _CATEGORY_SPECIALTY.get(str(category or ""), "general")
        return {
            "why_it_matters": "",
            "fix_steps": [],
            "fix_commands": [],
            "docs_url": "",
            "effort": "",
            "get_help": _help(specialty),
            "finding_type": "",
        }
    tmpl = REMEDIATION_BY_TYPE[key]
    return {
        "why_it_matters": tmpl.why_it_matters,
        "fix_steps": [_render(s, resource, region) for s in tmpl.fix_steps],
        "fix_commands": [_render_command(c, resource, region) for c in tmpl.fix_commands],
        "docs_url": tmpl.docs_url,
        "effort": tmpl.effort,
        "get_help": tmpl.get_help or _help(tmpl.specialty),
        "finding_type": key,
    }


def apply_remediation_to_finding(finding: Any) -> Any:
    """Fill empty remediation fields on a Finding instance in place."""
    fields = build_remediation_fields(
        getattr(finding, "id", ""),
        category=getattr(finding, "category", None),
        resource=getattr(finding, "resource", None),
        region=getattr(finding, "region", None),
    )
    if not getattr(finding, "why_it_matters", None):
        finding.why_it_matters = fields["why_it_matters"]
    if not getattr(finding, "fix_steps", None):
        finding.fix_steps = list(fields["fix_steps"])
    if not getattr(finding, "fix_commands", None):
        finding.fix_commands = list(fields["fix_commands"])
    if not getattr(finding, "docs_url", None):
        finding.docs_url = fields["docs_url"]
    if not getattr(finding, "effort", None):
        finding.effort = fields["effort"]
    if not getattr(finding, "get_help", None):
        finding.get_help = fields["get_help"]
    return finding


def format_remediation_markdown(finding: dict[str, Any], *, condensed: bool = False) -> list[str]:
    """Markdown lines for one finding's remediation block."""
    lines: list[str] = []
    why = finding.get("why_it_matters") or ""
    effort = finding.get("effort") or ""
    steps = finding.get("fix_steps") or []
    commands = finding.get("fix_commands") or []
    docs = finding.get("docs_url") or ""
    help_line = finding.get("get_help") or ""

    if condensed:
        if why:
            lines.append(f"  - Why it matters: {why}")
        if effort:
            lines.append(f"  - Effort: {effort}")
        if steps:
            lines.append(f"  - Fix: {steps[0]}")
            if len(steps) > 1:
                lines.append(f"  - … {len(steps) - 1} more step(s); see docs / full report")
        if docs:
            lines.append(f"  - Docs: {docs}")
        if help_line:
            lines.append(f"  - Get help: {help_line}")
        return lines

    if why:
        lines.append(f"  - **Why it matters:** {why}")
    if effort:
        lines.append(f"  - **Effort:** {effort}")
    if steps:
        lines.append("  - **Fix steps:**")
        for step in steps:
            lines.append(f"    - {step}")
    if commands:
        lines.append(f"  - **{FIX_COMMANDS_LABEL}:**")
        for cmd in commands:
            lines.append(f"    - `{cmd}`")
    if docs:
        lines.append(f"  - **Docs:** {docs}")
    if help_line:
        lines.append(f"  - **Get help:** {help_line}")
    return lines


def remediation_fields_for_structured(finding: dict[str, Any]) -> dict[str, Any]:
    """Compact remediation subset for structuredContent / dashboard."""
    steps = list(finding.get("fix_steps") or [])[:8]
    commands = list(finding.get("fix_commands") or [])[:6]
    return {
        "why_it_matters": (finding.get("why_it_matters") or "")[:400] or None,
        "fix_steps": steps or None,
        "fix_commands": commands or None,
        "docs_url": finding.get("docs_url") or None,
        "effort": finding.get("effort") or None,
        "get_help": (finding.get("get_help") or "")[:400] or None,
        "fix_commands_label": FIX_COMMANDS_LABEL,
    }
