"""Effective S3 public exposure: RestrictPublicBuckets / IgnorePublicAcls semantics."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.tools import security
from aws_diagnostics_mcp.tools.s3_public import (
    PublicAccessBlockState,
    assess_bucket,
    evaluate_bucket_exposure,
)


def _pab(**flags: bool) -> PublicAccessBlockState:
    cfg = {
        "BlockPublicAcls": flags.get("BlockPublicAcls", False),
        "IgnorePublicAcls": flags.get("IgnorePublicAcls", False),
        "BlockPublicPolicy": flags.get("BlockPublicPolicy", False),
        "RestrictPublicBuckets": flags.get("RestrictPublicBuckets", False),
    }
    return PublicAccessBlockState().from_config(cfg)


def _cerr(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "x"}}, "Op")


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    state.reset_sessions_for_tests()
    yield
    state.reset_sessions_for_tests()


def test_policy_only_public_without_restrict_is_effective() -> None:
    out = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=False,
        acl_read_error=None,
        bucket_pab=_pab(),
        account_pab=_pab(),
    )
    assert out.effectively_public is True
    assert "bucket policy is public" in out.exposure_reasons
    assert not out.neutralized_notes


def test_policy_public_restricted_by_bucket_pab_is_neutralized() -> None:
    out = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=False,
        acl_read_error=None,
        bucket_pab=_pab(RestrictPublicBuckets=True),
        account_pab=_pab(),
    )
    assert out.effectively_public is False
    assert out.neutralized_notes
    assert "RestrictPublicBuckets" in out.neutralized_notes[0]


def test_policy_public_restricted_by_account_pab_is_neutralized() -> None:
    out = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=False,
        acl_read_error=None,
        bucket_pab=_pab(),
        account_pab=_pab(RestrictPublicBuckets=True),
    )
    assert out.effectively_public is False
    assert out.neutralized_notes


def test_block_public_policy_alone_does_not_neutralize_existing_policy() -> None:
    """BlockPublicPolicy only stops *new* public policies."""
    out = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=False,
        acl_read_error=None,
        bucket_pab=_pab(BlockPublicPolicy=True),
        account_pab=_pab(BlockPublicPolicy=True),
    )
    assert out.effectively_public is True


def test_acl_only_public_without_ignore_is_effective() -> None:
    out = evaluate_bucket_exposure(
        policy_is_public=False,
        policy_read_error=None,
        acl_public=True,
        acl_read_error=None,
        bucket_pab=_pab(),
        account_pab=_pab(),
    )
    assert out.effectively_public is True
    assert "ACL grants public access" in out.exposure_reasons


def test_acl_public_ignored_by_ignore_public_acls() -> None:
    out = evaluate_bucket_exposure(
        policy_is_public=False,
        policy_read_error=None,
        acl_public=True,
        acl_read_error=None,
        bucket_pab=_pab(IgnorePublicAcls=True),
        account_pab=_pab(),
    )
    assert out.effectively_public is False
    assert out.neutralized_notes
    assert "IgnorePublicAcls" in out.neutralized_notes[0]


def test_block_public_acls_alone_does_not_neutralize_existing_acl() -> None:
    out = evaluate_bucket_exposure(
        policy_is_public=False,
        policy_read_error=None,
        acl_public=True,
        acl_read_error=None,
        bucket_pab=_pab(BlockPublicAcls=True),
        account_pab=_pab(BlockPublicAcls=True),
    )
    assert out.effectively_public is True


def test_both_policy_and_acl_public_partial_neutralization() -> None:
    """Restricting policy leaves ACL exposure; ignoring ACL leaves policy exposure."""
    policy_only_blocked = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=True,
        acl_read_error=None,
        bucket_pab=_pab(RestrictPublicBuckets=True),
        account_pab=_pab(),
    )
    assert policy_only_blocked.effectively_public is True
    assert any("ACL" in r for r in policy_only_blocked.exposure_reasons)
    assert any("RestrictPublicBuckets" in n for n in policy_only_blocked.neutralized_notes)

    both_blocked = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=True,
        acl_read_error=None,
        bucket_pab=_pab(RestrictPublicBuckets=True, IgnorePublicAcls=True),
        account_pab=_pab(),
    )
    assert both_blocked.effectively_public is False
    assert len(both_blocked.neutralized_notes) == 2


def test_missing_pab_is_not_blocked() -> None:
    missing = PublicAccessBlockState().as_missing()
    assert missing.restrict_public_buckets is False
    assert missing.missing is True
    out = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=False,
        acl_read_error=None,
        bucket_pab=missing,
        account_pab=missing,
    )
    assert out.effectively_public is True


def test_access_denied_pab_does_not_claim_blocked_or_certainty() -> None:
    denied = PublicAccessBlockState().as_access_error("AccessDenied")
    out = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=False,
        acl_read_error=None,
        bucket_pab=denied,
        account_pab=denied,
    )
    assert out.effectively_public is False
    assert out.unverified is True
    assert any("could not be verified" in r for r in out.unverified_reasons)
    assert not out.neutralized_notes


def test_scanner_emits_info_not_critical_when_neutralized(monkeypatch: pytest.MonkeyPatch) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "s3_buckets": [{"name": "acme-logs-bucket", "created": "2020-01-01"}],
            "security_groups": [],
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
                m.get_public_access_block.return_value = {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    }
                }
            if service == "s3":
                m.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": True}}
                m.get_public_access_block.side_effect = _cerr("NoSuchPublicAccessBlockConfiguration")
                m.get_bucket_acl.return_value = {"Grants": []}
                m.get_bucket_encryption.return_value = {}
            if service == "iam":
                m.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
            return m

    monkeypatch.setattr(security, "get_connection", lambda: FakeConn())
    out = security.security_scanner()
    public = [f for f in out["findings"] if f.get("category") == "public_storage"]
    assert public
    assert all(f["severity"] != "critical" for f in public)
    info = [f for f in public if f["severity"] == "info"]
    assert info
    assert "neutralized" in info[0]["title"].lower() or "Block Public Access" in info[0]["title"]
    # Must not tell the user to turn on Block Public Access when it already neutralizes.
    assert "Enable Block Public Access" not in (info[0].get("recommendation") or "")

    kpis = present._security_kpis(out, out["findings"])
    assert kpis["public_storage_buckets"] == 0


def test_kpi_counts_distinct_critical_buckets_not_account_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "s3_buckets": [
                {"name": "bucket-a", "created": "2020-01-01"},
                {"name": "bucket-b", "created": "2020-01-01"},
            ],
            "security_groups": [],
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
                m.get_public_access_block.side_effect = _cerr("NoSuchPublicAccessBlockConfiguration")
            if service == "s3":
                m.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": True}}
                m.get_public_access_block.side_effect = _cerr("NoSuchPublicAccessBlockConfiguration")
                m.get_bucket_acl.return_value = {"Grants": []}
                m.get_bucket_encryption.return_value = {}
            if service == "iam":
                m.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
            return m

    monkeypatch.setattr(security, "get_connection", lambda: FakeConn())
    out = security.security_scanner()
    public = [f for f in out["findings"] if f.get("category") == "public_storage"]
    # Account PAB finding + 2 critical buckets
    assert any(f.get("id") == "sec-s3-account-pab" for f in public)
    critical = [f for f in public if f["severity"] == "critical"]
    assert len(critical) == 2
    kpis = present._security_kpis(out, out["findings"])
    assert kpis["public_storage_buckets"] == 2  # not 3


def test_assess_bucket_wires_probes() -> None:
    s3 = MagicMock()
    s3.get_public_access_block.side_effect = _cerr("NoSuchPublicAccessBlockConfiguration")
    s3.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": True}}
    s3.get_bucket_acl.return_value = {
        "Grants": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}]
    }
    errs: list[str] = []
    out = assess_bucket(s3, "demo-bucket", _pab(), errs)
    assert out.effectively_public is True
    assert "bucket policy is public" in out.exposure_reasons
    assert "ACL grants public access" in out.exposure_reasons


def test_partial_neutralization_with_unverified_acl_is_not_blocked_info() -> None:
    """Account RestrictPublicBuckets only + bucket PAB unread → policy neutralized, ACL unverified.

    Must not emit the info "blocked" finding while any exposure path is unverified.
    """
    out = evaluate_bucket_exposure(
        policy_is_public=True,
        policy_read_error=None,
        acl_public=True,
        acl_read_error=None,
        bucket_pab=PublicAccessBlockState().as_access_error("AccessDenied"),
        account_pab=_pab(RestrictPublicBuckets=True),
    )
    assert out.effectively_public is False
    assert out.unverified is True
    assert out.neutralized_notes  # policy path neutralized
    assert any("IgnorePublicAcls" in r for r in out.unverified_reasons)


def test_scanner_prefers_unverified_over_neutralized_when_mixed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "s3_buckets": [{"name": "mixed-exposure-bucket", "created": "2020-01-01"}],
            "security_groups": [],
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
                m.get_public_access_block.return_value = {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": False,
                        "IgnorePublicAcls": False,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": True,
                    }
                }
            if service == "s3":
                m.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": True}}
                m.get_public_access_block.side_effect = _cerr("AccessDenied")
                m.get_bucket_acl.return_value = {
                    "Grants": [
                        {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}
                    ]
                }
                m.get_bucket_encryption.return_value = {}
            if service == "iam":
                m.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
            return m

    monkeypatch.setattr(security, "get_connection", lambda: FakeConn())
    out = security.security_scanner()
    public = [
        f
        for f in out["findings"]
        if f.get("category") == "public_storage" and f.get("resource")
    ]
    assert len(public) == 1
    finding = public[0]
    assert finding["severity"] == "medium"
    assert "could not be fully verified" in finding["title"]
    assert finding["severity"] != "info"
    assert "Public access is currently blocked" not in (finding.get("recommendation") or "")
    detail = finding.get("detail") or ""
    assert "RestrictPublicBuckets" in detail or "policy" in detail.lower()
    assert "could not be verified" in detail.lower() or "IgnorePublicAcls" in detail


def test_scanner_emits_unverified_when_policy_or_acl_read_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Policy/ACL AccessDenied must yield a per-bucket unverified finding (not critical)."""
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update(
        {
            "s3_buckets": [{"name": "denied-read-bucket", "created": "2020-01-01"}],
            "security_groups": [],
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
                m.get_public_access_block.side_effect = _cerr(
                    "NoSuchPublicAccessBlockConfiguration"
                )
            if service == "s3":
                m.get_bucket_policy_status.side_effect = _cerr("AccessDenied")
                m.get_public_access_block.side_effect = _cerr(
                    "NoSuchPublicAccessBlockConfiguration"
                )
                m.get_bucket_acl.side_effect = _cerr("AccessDenied")
                m.get_bucket_encryption.return_value = {}
            if service == "iam":
                m.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
            return m

    monkeypatch.setattr(security, "get_connection", lambda: FakeConn())
    out = security.security_scanner()
    bucket_findings = [
        f
        for f in out["findings"]
        if f.get("resource") and "denied-read-bucket" in str(f.get("resource"))
    ]
    unverified = [f for f in bucket_findings if "unverified" in str(f.get("id", ""))]
    assert len(unverified) == 1
    assert unverified[0]["severity"] == "medium"
    assert unverified[0]["severity"] != "critical"
    title = unverified[0]["title"].lower()
    assert "denied-read-bucket" in title or "denied-read-bucket" in str(
        unverified[0].get("resource")
    ).lower()
    assert "public s3 bucket" not in title
    detail = (unverified[0].get("detail") or "").lower()
    assert "policy" in detail or "acl" in detail
    # Incomplete-scan notice may exist, but the per-bucket finding must still be present.
    assert out.get("errors")
    kpis = present._security_kpis(out, out["findings"])
    assert kpis["public_storage_buckets"] == 0
