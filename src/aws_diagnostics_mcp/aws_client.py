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

The active connection is stored per MCP session (see ``state.py``).
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

BOTO_CONFIG = Config(retries={"max_attempts": 5, "mode": "standard"}, user_agent_extra="aws-diagnostics-mcp/0.1.0")

# Confused-deputy mitigation: remote AssumeRole must always send ExternalId, and
# the value must be long enough that guessing/omission is not viable.
MIN_EXTERNAL_ID_LENGTH = 16

ROLE_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+$")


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

    base = boto3.session.Session(profile_name=profile) if profile else boto3.session.Session()
    if role_arn:
        sts = base.client("sts", config=BOTO_CONFIG)
        kwargs: dict[str, Any] = {"RoleArn": role_arn, "RoleSessionName": "oneseven-aws-diagnostics"}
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
    """Run an AWS call; record access/other errors instead of raising."""
    try:
        return fn(*args, **kwargs)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        errors.append(f"{label}: {code}")
    except BotoCoreError as exc:
        errors.append(f"{label}: {type(exc).__name__}")
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"{label}: {type(exc).__name__}")
    return None


def paginate(client, operation: str, result_key: str, **kwargs) -> list[Any]:
    paginator = client.get_paginator(operation)
    out: list[Any] = []
    for page in paginator.paginate(**kwargs):
        out.extend(page.get(result_key, []))
    return out


def enabled_regions(conn: Connection) -> list[str]:
    ec2 = conn.client("ec2", conn.session.region_name or "us-east-1")
    resp = ec2.describe_regions(AllRegions=False)
    return sorted(r["RegionName"] for r in resp.get("Regions", []))
