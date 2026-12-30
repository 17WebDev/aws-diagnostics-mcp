"""AWS session helpers.

Credentials are resolved locally through the standard boto3 credential chain
(environment variables, shared config/profile, or an assumed read-only role).
Nothing here writes to AWS: every client call used by the tools is a
describe/list/get action.

In remote (hosted Streamable HTTP) mode the host's own credential chain is used
ONLY as the caller of ``sts:AssumeRole`` into the user's cross-account read-only
role. It is never used to scan the host account itself. Remote AssumeRole always
requires a strong ``external_id`` (confused-deputy mitigation) and binds the
role + external ID to the current MCP/OAuth session.

AssumeRole is further hardened by:
- rejecting ``role_arn`` that targets the host AWS account or any ID listed in
  ``MCP_BLOCKED_AWS_ACCOUNT_IDS``
- attaching a read-only inline session ``Policy`` and capping
  ``DurationSeconds`` at 900

The active connection is stored per MCP session (see ``state.py``).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger(__name__)

from . import __version__ as _pkg_version

BOTO_CONFIG = Config(
    retries={"max_attempts": 5, "mode": "standard"},
    user_agent_extra=f"aws-diagnostics-mcp/{_pkg_version}",
)

# Confused-deputy mitigation: remote AssumeRole must always send ExternalId, and
# the value must be long enough that guessing/omission is not viable.
MIN_EXTERNAL_ID_LENGTH = 16

# Cap assumed-session lifetime (seconds). AWS minimum is 900.
ASSUME_ROLE_DURATION_SECONDS = 900

ROLE_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):role/[\w+=,.@/-]+$")

# Read-only diagnostic actions used by the seven tools. Session Policy further
# restricts whatever the customer role grants (intersection).
# Keep the serialized policy under the STS AssumeRole Policy size limit (2048).
# ``ce:Get*`` and ``compute-optimizer:Get*`` stay as wildcards: expanding them to
# the specific actions used (mirrored in both Allow and Deny NotAction) exceeds
# 2048 bytes (~2199). The customer-managed policy JSON lists those actions
# explicitly — see README "Extra FinOps IAM actions".
_DIAGNOSTIC_READ_ACTIONS: tuple[str, ...] = (
    "sts:GetCallerIdentity",
    "ec2:DescribeRegions",
    "ec2:DescribeInstances",
    "ec2:DescribeVolumes",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeVpcs",
    "ec2:DescribeAddresses",
    "ec2:DescribeSnapshots",
    "rds:DescribeDBInstances",
    "lambda:ListFunctions",
    "ecs:ListClusters",
    "ecs:DescribeClusters",
    "s3:ListAllMyBuckets",
    "s3:GetBucketPolicyStatus",
    "s3:GetBucketAcl",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetEncryptionConfiguration",
    "s3:GetAccountPublicAccessBlock",
    "iam:ListUsers",
    "iam:ListRoles",
    "iam:ListMFADevices",
    "iam:GetLoginProfile",
    "iam:GetAccountSummary",
    "iam:ListAttachedUserPolicies",
    "iam:ListUserPolicies",
    "iam:GetUserPolicy",
    "iam:ListAttachedRolePolicies",
    "cloudwatch:GetMetricStatistics",
    "ce:Get*",
    "elasticloadbalancing:DescribeLoadBalancers",
    "budgets:DescribeBudgets",
    "compute-optimizer:Get*",
    "cloudformation:ListStacks",
    "cloudformation:ListStackResources",
)

READONLY_SESSION_POLICY_DOCUMENT: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowDiagnosticsReads",
            "Effect": "Allow",
            "Action": list(_DIAGNOSTIC_READ_ACTIONS),
            "Resource": "*",
        },
        {
            "Sid": "DenyNonDiagnostics",
            "Effect": "Deny",
            "NotAction": list(_DIAGNOSTIC_READ_ACTIONS),
            "Resource": "*",
        },
    ],
}

READONLY_SESSION_POLICY = json.dumps(READONLY_SESSION_POLICY_DOCUMENT, separators=(",", ":"))

_host_account_lock = threading.Lock()
_host_account_id: str | None = None
_host_account_resolve_attempted = False


@dataclass
class Connection:
    session: boto3.session.Session
    account_id: str
    account_hash: str
    arn: str
    principal_type: str
    regions: list[str] = field(default_factory=list)
    role_arn: str | None = None
    external_id: str | None = None

    def client(self, service: str, region: str | None = None):
        return self.session.client(service, region_name=region, config=BOTO_CONFIG)


def hash_account_id(account_id: str) -> str:
    salt = os.environ.get("AWS_DIAGNOSTICS_HASH_SALT", "oneseven-aws-diagnostics")
    return hashlib.sha256(f"{salt}:{account_id}".encode()).hexdigest()[:16]


def _principal_type(arn: str) -> str:
    if ":assumed-role/" in arn:
        return "assumed-role"
    if ":user/" in arn:
        return "iam-user"
    if arn.endswith(":root"):
        return "root"
    return "other"


class RemoteAuthError(ValueError):
    """Raised when a remote session tries to connect without a valid cross-account role."""


def normalize_external_id(external_id: str | None) -> str | None:
    """Trim whitespace; treat blank / whitespace-only as missing."""
    if external_id is None:
        return None
    trimmed = str(external_id).strip()
    return trimmed or None


def require_remote_external_id(external_id: str | None) -> str:
    """Fail closed unless ``external_id`` is present and at least 16 characters (trimmed)."""
    trimmed = normalize_external_id(external_id)
    if trimmed is None:
        raise RemoteAuthError(
            "Remote mode requires external_id: a secret of at least "
            f"{MIN_EXTERNAL_ID_LENGTH} characters that matches the sts:ExternalId "
            "condition on your read-only role trust policy. Roles that can be "
            "assumed without an ExternalId are not accepted."
        )
    if len(trimmed) < MIN_EXTERNAL_ID_LENGTH:
        raise RemoteAuthError(
            f"external_id must be at least {MIN_EXTERNAL_ID_LENGTH} characters "
            f"(got {len(trimmed)} after trimming). Short or blank values are rejected."
        )
    return trimmed


def parse_role_account_id(role_arn: str) -> str | None:
    """Extract the 12-digit AWS account ID from an IAM role ARN, or None if invalid."""
    match = ROLE_ARN_RE.match((role_arn or "").strip())
    if not match:
        return None
    return match.group(1)


def blocked_aws_account_ids() -> frozenset[str]:
    """Account IDs from ``MCP_BLOCKED_AWS_ACCOUNT_IDS`` (comma-separated)."""
    raw = os.environ.get("MCP_BLOCKED_AWS_ACCOUNT_IDS") or ""
    ids: set[str] = set()
    for part in raw.split(","):
        value = part.strip()
        if re.fullmatch(r"\d{12}", value):
            ids.add(value)
    return frozenset(ids)


def resolve_host_account_id(sts_client: Any | None = None) -> str | None:
    """Return the host AWS account ID (cached), or None if STS identity cannot be resolved.

    Uses ``sts:GetCallerIdentity`` on the first successful call. Subsequent calls
    return the cached value without contacting STS again.
    """
    global _host_account_id, _host_account_resolve_attempted
    with _host_account_lock:
        if _host_account_id is not None:
            return _host_account_id
        if _host_account_resolve_attempted and sts_client is None:
            # Prior failure with no new client supplied — avoid hammering STS.
            return None
        _host_account_resolve_attempted = True
        try:
            client = sts_client
            if client is None:
                client = boto3.client("sts", config=BOTO_CONFIG)
            account = str(client.get_caller_identity()["Account"]).strip()
            if not re.fullmatch(r"\d{12}", account):
                logger.warning("sts:GetCallerIdentity returned unexpected Account value")
                return None
            _host_account_id = account
            return _host_account_id
        except Exception as exc:
            logger.warning("Failed to resolve host AWS account ID: %s", type(exc).__name__)
            return None


def reset_host_account_cache_for_tests() -> None:
    """Clear cached host account identity between tests."""
    global _host_account_id, _host_account_resolve_attempted
    with _host_account_lock:
        _host_account_id = None
        _host_account_resolve_attempted = False


def assert_role_arn_allowed(role_arn: str, *, require_role: bool, sts_client: Any) -> str:
    """Hard-reject role ARNs targeting the host or blocked internal accounts.

    In remote mode (``require_role=True``) fail closed when the host account ID
    cannot be determined. Returns the 12-digit account ID from ``role_arn``.
    """
    account = parse_role_account_id(role_arn)
    if account is None:
        raise RemoteAuthError(
            "role_arn must be an IAM role ARN like arn:aws:iam::123456789012:role/OneSevenDiagnosticsReadOnly."
        )

    host = resolve_host_account_id(sts_client)
    if require_role and host is None:
        raise RemoteAuthError(
            "Could not determine the host AWS account ID; refusing AssumeRole "
            "(fail closed in remote mode)."
        )

    blocked = blocked_aws_account_ids()
    if host is not None and account == host:
        raise RemoteAuthError(
            "role_arn must not target the host AWS account. Pass a cross-account "
            "read-only role in the customer's AWS account."
        )
    if account in blocked:
        raise RemoteAuthError(
            "role_arn targets a blocked internal AWS account and is not allowed."
        )
    return account


def connect(
    profile: str | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
    *,
    require_role: bool = False,
) -> Connection:
    """Create a session and validate it with STS GetCallerIdentity.

    With ``require_role=True`` (remote mode) a ``role_arn`` and a strong
    ``external_id`` are mandatory, ``profile`` is rejected, ``AssumeRole`` always
    passes ``ExternalId``, and the resulting identity must be the assumed role.
    There is no fallback to the host's own credentials.
    """
    from . import state

    resolved_external_id = normalize_external_id(external_id)
    if require_role:
        if not role_arn:
            raise RemoteAuthError(
                "Remote mode requires role_arn: the ARN of a read-only IAM role in your AWS account "
                "that trusts OneSeven Tech's scanner role and requires an ExternalId."
            )
        if profile:
            raise RemoteAuthError("The profile option is not available in remote mode; pass role_arn instead.")
        if not ROLE_ARN_RE.match(role_arn.strip()):
            raise RemoteAuthError("role_arn must be an IAM role ARN like arn:aws:iam::123456789012:role/OneSevenDiagnosticsReadOnly.")
        role_arn = role_arn.strip()
        resolved_external_id = require_remote_external_id(resolved_external_id)
    elif role_arn:
        role_arn = role_arn.strip()
        if not ROLE_ARN_RE.match(role_arn):
            raise RemoteAuthError(
                "role_arn must be an IAM role ARN like arn:aws:iam::123456789012:role/OneSevenDiagnosticsReadOnly."
            )

    base = boto3.session.Session(profile_name=profile) if profile else boto3.session.Session()
    if role_arn:
        sts = base.client("sts", config=BOTO_CONFIG)
        # Reject host-account / blocked-account self-assumption before AssumeRole.
        assert_role_arn_allowed(role_arn, require_role=require_role, sts_client=sts)
        kwargs: dict[str, Any] = {
            "RoleArn": role_arn,
            "RoleSessionName": "oneseven-aws-diagnostics",
            "DurationSeconds": ASSUME_ROLE_DURATION_SECONDS,
            "Policy": READONLY_SESSION_POLICY,
        }
        # Remote mode always sends ExternalId (validated above). Local optional AssumeRole
        # only includes it when the caller provided one.
        if require_role:
            kwargs["ExternalId"] = resolved_external_id
        elif resolved_external_id:
            kwargs["ExternalId"] = resolved_external_id
        creds = sts.assume_role(**kwargs)["Credentials"]
        session = boto3.session.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=base.region_name,
        )
    else:
        session = base

    ident = session.client("sts", config=BOTO_CONFIG).get_caller_identity()
    if require_role:
        arn = ident["Arn"]
        role_name = role_arn.split(":role/", 1)[1].split("/")[-1]
        role_account = role_arn.split(":")[4]
        if ":assumed-role/" not in arn or f":assumed-role/{role_name}/" not in arn or ident["Account"] != role_account:
            raise RemoteAuthError("Could not confirm the assumed cross-account role; refusing to scan.")

    conn = Connection(
        session=session,
        account_id=ident["Account"],
        account_hash=hash_account_id(ident["Account"]),
        arn=ident["Arn"],
        principal_type=_principal_type(ident["Arn"]),
        role_arn=role_arn,
        external_id=resolved_external_id,
    )
    sess = state.get_session()
    sess.connection = conn
    if role_arn and resolved_external_id:
        state.bind_aws_role(role_arn=role_arn, external_id=resolved_external_id, key=state.current_session_key())
    return conn


def get_connection() -> Connection:
    """Return this session's active connection.

    Locally, connects with the default credential chain if needed (unchanged
    behavior). In remote mode it never falls back to the host credentials and
    raises RemoteAuthError until connect_and_inventory has assumed the user's role.
    """
    from . import state

    conn = state.get_session().connection
    if conn is None:
        if state.is_remote_mode():
            raise RemoteAuthError(
                "Not connected. Call connect_and_inventory with your read-only role_arn first."
            )
        return connect()
    return conn


def safe_call(errors: list[str], label: str, fn, *args, **kwargs):
    """Run an AWS call; record access/other errors instead of raising.

    Labels and AWS error codes may embed resource names — sanitize the full
    error line before appending so errors are safe for structuredContent /
    report JSON (idempotent if boundaries sanitize again).
    """
    from .untrusted import sanitize_error_text

    try:
        return fn(*args, **kwargs)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        errors.append(sanitize_error_text(f"{label}: {code}"))
    except BotoCoreError as exc:
        errors.append(sanitize_error_text(f"{label}: {type(exc).__name__}"))
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(sanitize_error_text(f"{label}: {type(exc).__name__}"))
    return None


DEFAULT_MAX_PAGINATION_ITEMS = 5_000
DEFAULT_MAX_PAGINATION_PAGES = 50


def max_pagination_items() -> int:
    try:
        return max(1, int(os.environ.get("MCP_AWS_MAX_PAGINATION_ITEMS", str(DEFAULT_MAX_PAGINATION_ITEMS))))
    except ValueError:
        return DEFAULT_MAX_PAGINATION_ITEMS


def max_pagination_pages() -> int:
    try:
        return max(1, int(os.environ.get("MCP_AWS_MAX_PAGINATION_PAGES", str(DEFAULT_MAX_PAGINATION_PAGES))))
    except ValueError:
        return DEFAULT_MAX_PAGINATION_PAGES


def paginate(client, operation: str, result_key: str, **kwargs) -> list[Any]:
    """Paginate an AWS operation with hard caps on pages and total items.

    Huge accounts cannot exhaust process memory/time via unbounded pagination.
    Caps are configurable via ``MCP_AWS_MAX_PAGINATION_ITEMS`` /
    ``MCP_AWS_MAX_PAGINATION_PAGES``.

    When a later page fails after earlier pages succeeded, keep the collected
    items and record an incomplete notice (when ``record_incomplete_to`` is set)
    instead of discarding the first-page results.

    Optional kwargs (not forwarded to AWS):
      ``record_incomplete_to`` — error list to append a truncation notice to
      ``incomplete_check_label`` — service/action label for that notice
        (e.g. ``us-east-1 ec2:DescribeSnapshots``)
    """
    from .untrusted import sanitize_error_text

    errors = kwargs.pop("record_incomplete_to", None)
    incomplete_label = kwargs.pop("incomplete_check_label", None)
    paginator = client.get_paginator(operation)
    out: list[Any] = []
    max_items = max_pagination_items()
    max_pages = max_pagination_pages()
    # boto3 PaginationConfig MaxItems stops after N items across pages.
    pagination_config = dict(kwargs.pop("PaginationConfig", None) or {})
    pagination_config.setdefault("MaxItems", max_items)
    pages = 0
    truncated = False
    page_iter = paginator.paginate(PaginationConfig=pagination_config, **kwargs)
    try:
        for page in page_iter:
            pages += 1
            batch = page.get(result_key, []) or []
            remaining = max_items - len(out)
            if remaining <= 0:
                truncated = True
                break
            if len(batch) > remaining:
                out.extend(batch[:remaining])
                truncated = True
                break
            out.extend(batch)
            if pages >= max_pages:
                truncated = True
                break
            if len(out) >= max_items:
                truncated = True
                break
    except (ClientError, BotoCoreError) as exc:
        # Keep earlier pages (snapshots / load balancers / inventory lists).
        if out:
            if isinstance(errors, list):
                label = incomplete_label or f"{operation}/{result_key}"
                if isinstance(exc, ClientError):
                    code = exc.response.get("Error", {}).get("Code", "ClientError")
                else:
                    code = type(exc).__name__
                errors.append(sanitize_error_text(
                    f"{label}: pagination stopped after collecting {len(out)} items "
                    f"({code}); scan incomplete"
                ))
            return out
        raise
    if truncated and isinstance(errors, list):
        label = incomplete_label or f"{operation}/{result_key}"
        errors.append(sanitize_error_text(
            f"{label}: results truncated at pagination cap "
            f"({pages} pages / {len(out)} items); scan incomplete"
        ))
    return out


def enabled_regions(conn: Connection) -> list[str]:
    ec2 = conn.client("ec2", conn.session.region_name or "us-east-1")
    resp = ec2.describe_regions(AllRegions=False)
    return sorted(r["RegionName"] for r in resp.get("Regions", []))
