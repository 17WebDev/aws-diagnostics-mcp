"""Effective S3 public exposure using Block Public Access semantics.

AWS Block Public Access keys (account or bucket):

- ``RestrictPublicBuckets`` — limits access granted by a *public bucket policy*
  that already exists (neutralizes policy-based public access).
- ``IgnorePublicAcls`` — ignores public ACLs (neutralizes ACL-based public access).
- ``BlockPublicPolicy`` / ``BlockPublicAcls`` — only prevent *new* public
  policies/ACLs; they do **not** neutralize ones already on the bucket.

Missing Public Access Block configuration means the setting is off (not blocked).
An access-denied / other read error means the setting could not be verified —
never treat that as blocked, and never claim certainty.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from botocore.exceptions import ClientError

from ..untrusted import sanitize_error_text

_MISSING_PAB_CODES = frozenset(
    {"NoSuchPublicAccessBlockConfiguration", "NoSuchConfiguration"}
)
_MISSING_POLICY_CODES = frozenset({"NoSuchBucketPolicy", "NoSuchPolicy"})


@dataclass
class PublicAccessBlockState:
    """Resolved PAB flags; None means 'could not verify' (access error)."""

    block_public_acls: bool | None = None
    ignore_public_acls: bool | None = None
    block_public_policy: bool | None = None
    restrict_public_buckets: bool | None = None
    # True when the configuration resource itself is absent (not an access error).
    missing: bool = False
    # True when Get* failed for a reason other than missing config.
    access_error: bool = False
    error_code: str | None = None

    def from_config(self, cfg: dict[str, Any]) -> PublicAccessBlockState:
        self.block_public_acls = bool(cfg.get("BlockPublicAcls"))
        self.ignore_public_acls = bool(cfg.get("IgnorePublicAcls"))
        self.block_public_policy = bool(cfg.get("BlockPublicPolicy"))
        self.restrict_public_buckets = bool(cfg.get("RestrictPublicBuckets"))
        self.missing = False
        self.access_error = False
        self.error_code = None
        return self

    def as_missing(self) -> PublicAccessBlockState:
        self.block_public_acls = False
        self.ignore_public_acls = False
        self.block_public_policy = False
        self.restrict_public_buckets = False
        self.missing = True
        self.access_error = False
        self.error_code = None
        return self

    def as_access_error(self, code: str | None) -> PublicAccessBlockState:
        self.block_public_acls = None
        self.ignore_public_acls = None
        self.block_public_policy = None
        self.restrict_public_buckets = None
        self.missing = False
        self.access_error = True
        self.error_code = code
        return self

    def all_four_enabled(self) -> bool:
        return all(
            v is True
            for v in (
                self.block_public_acls,
                self.ignore_public_acls,
                self.block_public_policy,
                self.restrict_public_buckets,
            )
        )


@dataclass
class BucketExposure:
    """Result of evaluating whether a bucket is effectively public."""

    effectively_public: bool = False
    # Human reasons for critical exposure (policy/ACL not neutralized).
    exposure_reasons: list[str] = field(default_factory=list)
    # Public policy/ACL present but neutralized by RestrictPublicBuckets / IgnorePublicAcls.
    neutralized_notes: list[str] = field(default_factory=list)
    # True when policy/ACL/PAB could not be fully verified (access errors).
    unverified: bool = False
    unverified_reasons: list[str] = field(default_factory=list)


def _or_flag(bucket: bool | None, account: bool | None) -> bool | None:
    """Effective flag: True if either level is True; False if both known False; else None."""
    if bucket is True or account is True:
        return True
    if bucket is False and account is False:
        return False
    if bucket is None or account is None:
        return None
    return False


def read_bucket_pab(s3, name: str, errs: list[str]) -> PublicAccessBlockState:
    state = PublicAccessBlockState()
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        return state.from_config(cfg)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code in _MISSING_PAB_CODES:
            return state.as_missing()
        errs.append(sanitize_error_text(f"s3:GetPublicAccessBlock {name}: {code}"))
        return state.as_access_error(code)


def read_account_pab(s3control, account_id: str, errs: list[str]) -> PublicAccessBlockState:
    state = PublicAccessBlockState()
    try:
        cfg = s3control.get_public_access_block(AccountId=account_id)[
            "PublicAccessBlockConfiguration"
        ]
        return state.from_config(cfg)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code in _MISSING_PAB_CODES:
            return state.as_missing()
        errs.append(sanitize_error_text(f"s3:GetAccountPublicAccessBlock: {code}"))
        return state.as_access_error(code)


def evaluate_bucket_exposure(
    *,
    policy_is_public: bool | None,
    policy_read_error: str | None,
    acl_public: bool | None,
    acl_read_error: str | None,
    bucket_pab: PublicAccessBlockState,
    account_pab: PublicAccessBlockState,
) -> BucketExposure:
    """Decide effective exposure from policy/ACL signals and PAB at both levels."""
    out = BucketExposure()

    restrict = _or_flag(bucket_pab.restrict_public_buckets, account_pab.restrict_public_buckets)
    ignore_acls = _or_flag(bucket_pab.ignore_public_acls, account_pab.ignore_public_acls)

    if policy_read_error:
        out.unverified = True
        out.unverified_reasons.append(
            f"bucket policy status could not be verified ({policy_read_error})"
        )
    elif policy_is_public:
        if restrict is True:
            out.neutralized_notes.append(
                "bucket policy is public but RestrictPublicBuckets blocks public policy access"
            )
        elif restrict is False:
            out.effectively_public = True
            out.exposure_reasons.append("bucket policy is public")
        else:
            out.unverified = True
            out.unverified_reasons.append(
                "bucket policy is public but RestrictPublicBuckets could not be verified"
            )

    if acl_read_error:
        out.unverified = True
        out.unverified_reasons.append(f"bucket ACL could not be verified ({acl_read_error})")
    elif acl_public:
        if ignore_acls is True:
            out.neutralized_notes.append(
                "ACL grants public access but IgnorePublicAcls ignores public ACLs"
            )
        elif ignore_acls is False:
            out.effectively_public = True
            out.exposure_reasons.append("ACL grants public access")
        else:
            out.unverified = True
            out.unverified_reasons.append(
                "ACL grants public access but IgnorePublicAcls could not be verified"
            )

    return out


def probe_bucket_policy_public(s3, name: str, errs: list[str]) -> tuple[bool | None, str | None]:
    """Return (is_public, error_code). is_public None on access error; False when no policy."""
    try:
        st = s3.get_bucket_policy_status(Bucket=name)
        return bool(st.get("PolicyStatus", {}).get("IsPublic")), None
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code in _MISSING_POLICY_CODES:
            return False, None
        errs.append(sanitize_error_text(f"s3:GetBucketPolicyStatus {name}: {code}"))
        return None, code


def probe_bucket_acl_public(s3, name: str, errs: list[str]) -> tuple[bool | None, str | None]:
    try:
        acl = s3.get_bucket_acl(Bucket=name)
        for g in acl.get("Grants", []):
            uri = g.get("Grantee", {}).get("URI", "") or ""
            if uri.endswith("/AllUsers") or uri.endswith("/AuthenticatedUsers"):
                return True, None
        return False, None
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        errs.append(sanitize_error_text(f"s3:GetBucketAcl {name}: {code}"))
        return None, code


def assess_bucket(
    s3,
    name: str,
    account_pab: PublicAccessBlockState,
    errs: list[str],
) -> BucketExposure:
    bucket_pab = read_bucket_pab(s3, name, errs)
    policy_public, policy_err = probe_bucket_policy_public(s3, name, errs)
    acl_public, acl_err = probe_bucket_acl_public(s3, name, errs)
    return evaluate_bucket_exposure(
        policy_is_public=policy_public,
        policy_read_error=policy_err,
        acl_public=acl_public,
        acl_read_error=acl_err,
        bucket_pab=bucket_pab,
        account_pab=account_pab,
    )
