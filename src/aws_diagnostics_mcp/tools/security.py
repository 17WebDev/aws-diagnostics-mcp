"""Tool 3: security_scanner."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from .. import state
from ..aws_client import get_connection, safe_call
from ..models import Finding, Severity, ToolResult

SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433, 6379, 27017, 9200}


def _is_open_to_world(perm: dict[str, Any]) -> bool:
    return any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", [])
    )


def _port_hit(perm: dict[str, Any]) -> set[int]:
    if perm.get("IpProtocol") == "-1":
        return set(SENSITIVE_PORTS)
    lo, hi = perm.get("FromPort"), perm.get("ToPort")
    if lo is None or hi is None:
        return set()
    return {p for p in SENSITIVE_PORTS if lo <= p <= hi}


def _policy_is_admin(doc: dict[str, Any] | None) -> bool:
    if not doc:
        return False
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for s in stmts:
        if s.get("Effect") != "Allow":
            continue
        actions = s.get("Action", [])
        resources = s.get("Resource", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if "*" in actions and "*" in resources:
            return True
    return False


def _bucket_is_public(s3, name: str, errs: list[str]) -> tuple[bool, str]:
    reasons = []
    try:
        st = s3.get_bucket_policy_status(Bucket=name)
        if st.get("PolicyStatus", {}).get("IsPublic"):
            reasons.append("bucket policy is public")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code not in ("NoSuchBucketPolicy",):
            errs.append(f"s3:GetBucketPolicyStatus {name}: {code}")
    try:
        pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        blocked = all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        blocked = False
        if code != "NoSuchPublicAccessBlockConfiguration":
            errs.append(f"s3:GetPublicAccessBlock {name}: {code}")
    if not blocked:
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for g in acl.get("Grants", []):
                uri = g.get("Grantee", {}).get("URI", "")
                if uri.endswith("/AllUsers") or uri.endswith("/AuthenticatedUsers"):
                    reasons.append("ACL grants public access")
                    break
        except ClientError as exc:
            errs.append(f"s3:GetBucketAcl {name}: {exc.response.get('Error', {}).get('Code')}")
    return bool(reasons), "; ".join(reasons)


def security_scanner() -> dict[str, Any]:
    """Flag public S3 buckets, overly permissive IAM policies, missing MFA, open security groups, and unencrypted storage."""
    if not state.INVENTORY:
        return {"error": "Run connect_and_inventory first."}
    if state.is_demo_mode():
        from ..demo import demo_security_result

        result = demo_security_result()
        state.save_result(result)
        return {
            **result.summary,
            "findings": [f.model_dump(mode="json") for f in result.findings],
            "errors": result.errors,
            "next_step": "Run config_drift_checker.",
        }
    conn = get_connection()
    inv = state.INVENTORY
    result = ToolResult(tool="security_scanner")
    errs = result.errors
    findings = result.findings

    # S3 public access
    s3 = conn.client("s3")
    # Account-level Block Public Access
    s3c = conn.client("s3control")
    try:
        pab = s3c.get_public_access_block(AccountId=conn.account_id)["PublicAccessBlockConfiguration"]
        if not all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            raise KeyError
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code != "NoSuchPublicAccessBlockConfiguration":
            errs.append(f"s3:GetAccountPublicAccessBlock: {code}")
        else:
            findings.append(Finding(
                id="sec-s3-account-pab", tool="security_scanner", category="public_storage",
                severity=Severity.MEDIUM, title="Account-level S3 Block Public Access is not configured",
                recommendation="Enable all four S3 Block Public Access settings at the account level.",
            ))
    except KeyError:
        findings.append(Finding(
            id="sec-s3-account-pab", tool="security_scanner", category="public_storage",
            severity=Severity.MEDIUM, title="Account-level S3 Block Public Access is not fully enabled",
            recommendation="Enable all four S3 Block Public Access settings at the account level.",
        ))
    for b in inv.get("s3_buckets", []):
        public, why = _bucket_is_public(s3, b["name"], errs)
        if public:
            findings.append(Finding(
                id=f"sec-s3-public-{b['name']}", tool="security_scanner", category="public_storage",
                severity=Severity.CRITICAL, title=f"Public S3 bucket {b['name']}", detail=why,
                resource=b["name"], recommendation="Enable Block Public Access and review the bucket policy and ACLs.",
            ))
        try:
            s3.get_bucket_encryption(Bucket=b["name"])
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(Finding(
                    id=f"sec-s3-unencrypted-{b['name']}", tool="security_scanner", category="unencrypted_storage",
                    severity=Severity.LOW, title=f"S3 bucket {b['name']} has no default encryption configured",
                    resource=b["name"], recommendation="Enable default SSE-S3 or SSE-KMS encryption.",
                ))

    # Security groups open to the world
    for sg in inv.get("security_groups", []):
        for perm in sg.get("ingress", []):
            if not _is_open_to_world(perm):
                continue
            ports = _port_hit(perm)
            all_traffic = perm.get("IpProtocol") == "-1"
            sev = Severity.CRITICAL if (ports & {22, 3389}) or all_traffic else (Severity.HIGH if ports else Severity.MEDIUM)
            port_desc = "all traffic" if all_traffic else (f"ports {sorted(ports)}" if ports else f"port {perm.get('FromPort')}-{perm.get('ToPort')}")
            findings.append(Finding(
                id=f"sec-sg-open-{sg['region']}-{sg['id']}-{perm.get('FromPort', 'all')}", tool="security_scanner",
                category="network_exposure", severity=sev,
                title=f"Security group {sg['id']} ({sg.get('name')}) open to 0.0.0.0/0 on {port_desc}",
                resource=sg["id"], region=sg["region"],
                recommendation="Restrict inbound rules to known IP ranges, or use a VPN / SSM Session Manager.",
            ))

    # IAM: root and user MFA, admin policies
    iam = conn.client("iam")
    summary = safe_call(errs, "iam:GetAccountSummary", iam.get_account_summary)
    if summary and summary.get("SummaryMap", {}).get("AccountMFAEnabled") == 0:
        findings.append(Finding(
            id="sec-iam-root-mfa", tool="security_scanner", category="identity",
            severity=Severity.CRITICAL, title="Root account does not have MFA enabled", resource="root",
            recommendation="Enable MFA on the root user and avoid using root for daily work.",
        ))
    for u in inv.get("iam_users", []):
        mfa = safe_call(errs, f"iam:ListMFADevices {u['name']}", iam.list_mfa_devices, UserName=u["name"])
        login = True
        try:
            iam.get_login_profile(UserName=u["name"])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
                login = False
        if mfa is not None and not mfa.get("MFADevices") and login:
            findings.append(Finding(
                id=f"sec-iam-user-mfa-{u['name']}", tool="security_scanner", category="identity",
                severity=Severity.HIGH, title=f"IAM user {u['name']} has console access without MFA",
                resource=u["name"], recommendation="Require MFA for all console users.",
            ))
        attached = safe_call(errs, f"iam:ListAttachedUserPolicies {u['name']}", iam.list_attached_user_policies, UserName=u["name"])
        for p in (attached or {}).get("AttachedPolicies", []):
            if p.get("PolicyArn", "").endswith(":policy/AdministratorAccess"):
                findings.append(Finding(
                    id=f"sec-iam-admin-user-{u['name']}", tool="security_scanner", category="identity",
                    severity=Severity.HIGH, title=f"IAM user {u['name']} has AdministratorAccess attached",
                    resource=u["name"], recommendation="Replace with least-privilege roles assumed via federation.",
                ))
        for pname in (safe_call(errs, f"iam:ListUserPolicies {u['name']}", iam.list_user_policies, UserName=u["name"]) or {}).get("PolicyNames", []):
            doc = safe_call(errs, f"iam:GetUserPolicy {u['name']}", iam.get_user_policy, UserName=u["name"], PolicyName=pname)
            if _policy_is_admin((doc or {}).get("PolicyDocument")):
                findings.append(Finding(
                    id=f"sec-iam-wildcard-user-{u['name']}-{pname}", tool="security_scanner", category="identity",
                    severity=Severity.HIGH, title=f"IAM user {u['name']} inline policy {pname} allows * on *",
                    resource=u["name"], recommendation="Scope the policy to the specific actions and resources needed.",
                ))
    for r in inv.get("iam_roles", []):
        if r["name"].startswith("AWSServiceRoleFor"):
            continue
        attached = safe_call(errs, f"iam:ListAttachedRolePolicies {r['name']}", iam.list_attached_role_policies, RoleName=r["name"])
        for p in (attached or {}).get("AttachedPolicies", []):
            if p.get("PolicyArn", "").endswith(":policy/AdministratorAccess"):
                findings.append(Finding(
                    id=f"sec-iam-admin-role-{r['name']}", tool="security_scanner", category="identity",
                    severity=Severity.MEDIUM, title=f"IAM role {r['name']} has AdministratorAccess attached",
                    resource=r["name"], recommendation="Scope the role to least privilege.",
                ))

    # Encryption at rest
    for v in inv.get("ebs_volumes", []):
        if v.get("encrypted") is False:
            findings.append(Finding(
                id=f"sec-ebs-unencrypted-{v['id']}", tool="security_scanner", category="unencrypted_storage",
                severity=Severity.MEDIUM, title=f"Unencrypted EBS volume {v['id']}", resource=v["id"], region=v["region"],
                recommendation="Enable EBS encryption by default and migrate the volume to an encrypted copy.",
            ))
    for db in inv.get("rds_instances", []):
        if db.get("encrypted") is False:
            findings.append(Finding(
                id=f"sec-rds-unencrypted-{db['id']}", tool="security_scanner", category="unencrypted_storage",
                severity=Severity.HIGH, title=f"Unencrypted RDS instance {db['id']}", resource=db["id"], region=db["region"],
                recommendation="Restore from an encrypted snapshot into a new encrypted instance.",
            ))
        if db.get("public"):
            findings.append(Finding(
                id=f"sec-rds-public-{db['id']}", tool="security_scanner", category="network_exposure",
                severity=Severity.HIGH, title=f"RDS instance {db['id']} is publicly accessible", resource=db["id"], region=db["region"],
                recommendation="Disable public accessibility and reach the database through private networking.",
            ))

    result.summary = {"findings_count": len(findings)}
    state.save_result(result)
    return {
        **result.summary,
        "findings": [f.model_dump(mode="json") for f in findings],
        "errors": errs,
        "next_step": "Run config_drift_checker.",
    }
