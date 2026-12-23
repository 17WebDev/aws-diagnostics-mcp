"""AWS session helpers.

Credentials are resolved locally through the standard boto3 credential chain
(environment variables, shared config/profile, or an assumed read-only role).
Nothing here writes to AWS: every client call used by the tools is a
describe/list/get action.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

BOTO_CONFIG = Config(retries={"max_attempts": 5, "mode": "standard"}, user_agent_extra="oneseven-aws-diagnostics-mcp/0.1.0")


@dataclass
class Connection:
    session: boto3.session.Session
    account_id: str
    account_hash: str
    arn: str
    principal_type: str
    regions: list[str] = field(default_factory=list)

    def client(self, service: str, region: str | None = None):
        return self.session.client(service, region_name=region, config=BOTO_CONFIG)


_CONNECTION: Connection | None = None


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


def connect(profile: str | None = None, role_arn: str | None = None, external_id: str | None = None) -> Connection:
    """Create a session and validate it with STS GetCallerIdentity."""
    global _CONNECTION
    base = boto3.session.Session(profile_name=profile) if profile else boto3.session.Session()
    if role_arn:
        sts = base.client("sts", config=BOTO_CONFIG)
        kwargs: dict[str, Any] = {"RoleArn": role_arn, "RoleSessionName": "oneseven-aws-diagnostics"}
        if external_id:
            kwargs["ExternalId"] = external_id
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
    conn = Connection(
        session=session,
        account_id=ident["Account"],
        account_hash=hash_account_id(ident["Account"]),
        arn=ident["Arn"],
        principal_type=_principal_type(ident["Arn"]),
    )
    _CONNECTION = conn
    return conn


def get_connection() -> Connection:
    """Return the active connection, connecting with the default chain if needed."""
    if _CONNECTION is None:
        return connect()
    return _CONNECTION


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
