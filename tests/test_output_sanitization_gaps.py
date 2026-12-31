"""Regression: errors, SDK exceptions, cost fields, session fail-open, drift marker."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ParamValidationError

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
from aws_diagnostics_mcp.tools import cost, drift, report, security
from aws_diagnostics_mcp.untrusted import (
    UNTRUSTED_MARKER,
    sanitize_error_list,
    sanitize_error_text,
    sanitize_finding_fields,
    sanitize_finding_text,
    sanitize_untrusted,
)


HOSTILE = '<script>alert(1)</script>](https://evil.example)\u202e\u200b'


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    state.reset_sessions_for_tests()
    yield
    state.reset_sessions_for_tests()


def _assert_no_raw_hostile(blob: str) -> None:
    assert "\u202e" not in blob
    assert "\u200b" not in blob
    # Raw script tag must not appear as an executable HTML/Markdown injection.
    # Customer-facing text may strip angle brackets entirely (neutralize) or HTML-escape.
    if "<script>" in blob.lower():
        assert (
            UNTRUSTED_MARKER in blob
            or "\\<" in blob
            or "&lt;" in blob
            or "scriptalert" in blob.lower().replace(" ", "")
        )


def test_security_errors_sanitize_bucket_and_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    from botocore.exceptions import ClientError

    errs: list[str] = []

    class FakeS3:
        def get_bucket_policy_status(self, Bucket):
            raise ClientError({"Error": {"Code": f"Boom{HOSTILE}"}}, "GetBucketPolicyStatus")

        def get_public_access_block(self, Bucket):
            raise ClientError(
                {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}},
                "GetPublicAccessBlock",
            )

        def get_bucket_acl(self, Bucket):
            raise ClientError({"Error": {"Code": f"Acl{HOSTILE}"}}, "GetBucketAcl")

    security._bucket_is_public(FakeS3(), HOSTILE, errs)
    assert errs
    for e in errs:
        assert e.startswith(UNTRUSTED_MARKER)
        _assert_no_raw_hostile(e)
    # Boundary re-sanitize does not double-mark.
    again = sanitize_error_list(errs)
    assert again == errs


def test_sanitize_finding_text_preserves_leading_resource_marker() -> None:
    """Intermediate sanitize_finding_text may keep markers; customer fields peel them.

    Injection intent preserved: both resource ids remain present and cleaned; the
    presentation layer removes ``untrusted:`` labels without dropping the names.
    """
    a = sanitize_untrusted("i-aaa")
    b = sanitize_untrusted("i-bbb")
    detail = f"{a} (missing Owner); {b} (missing Environment)"
    assert detail.startswith(UNTRUSTED_MARKER)
    cleaned = sanitize_finding_text(detail)
    assert cleaned.startswith(UNTRUSTED_MARKER)
    assert cleaned.count(UNTRUSTED_MARKER) >= 2
    scrubbed = sanitize_finding_fields(
        {"id": "drift-untagged", "title": "untagged", "detail": detail, "severity": "low"}
    )
    # Customer-facing detail: no marker / no visible MD backslashes; both ids kept
    assert UNTRUSTED_MARKER not in scrubbed["detail"]
    assert "\\(" not in scrubbed["detail"]
    assert "i-aaa" in scrubbed["detail"] and "i-bbb" in scrubbed["detail"]


def test_cost_sanitizes_service_names_and_rejects_bad_months(monkeypatch: pytest.MonkeyPatch) -> None:
    state.set_current_session("local-stdio")
    state.INVENTORY.clear()
    state.INVENTORY.update({"regions_scanned": ["us-east-1"], "ec2_instances": [], "ebs_volumes": [], "rds_instances": []})

    class FakeCE:
        def get_cost_and_usage(self, **kwargs):
            return {
                "ResultsByTime": [
                    {
                        "TimePeriod": {"Start": f"2026-01-01{HOSTILE}", "End": "2026-02-01"},
                        "Groups": [
                            {
                                "Keys": [HOSTILE, "Usage"],
                                "Metrics": {"UnblendedCost": {"Amount": "12.5"}},
                            },
                            {
                                "Keys": ["Amazon Elastic Compute Cloud - Compute", "Usage"],
                                "Metrics": {"UnblendedCost": {"Amount": "7.5"}},
                            },
                        ],
                    },
                    {
                        "TimePeriod": {"Start": "2026-02-01", "End": "2026-03-01"},
                        "Groups": [
                            {
                                "Keys": ["Amazon Elastic Compute Cloud - Compute", "Usage"],
                                "Metrics": {"UnblendedCost": {"Amount": "10.0"}},
                            },
                        ],
                    },
                ]
            }

    class FakeConn:
        def client(self, service, region=None):
            if service == "ce":
                return FakeCE()
            return MagicMock()

    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())
    out = cost.cost_analyzer()
    spend = out["spend"]
    months = spend["months"]
    assert months
    assert months[0]["month"] == "invalid-month"
    assert months[1]["month"] == "2026-02-01"
    # Totals unchanged (12.5 + 7.5 = 20)
    assert months[0]["gross_usd"] == 20.0
    top = months[0]["top_services"]
    # Customer-facing service keys: sanitized without untrusted: label
    assert all(UNTRUSTED_MARKER not in str(k) for k in top)
    ordinary = [k for k in top if "Elastic Compute" in k]
    assert ordinary
    for k in top:
        _assert_no_raw_hostile(k)
        assert UNTRUSTED_MARKER not in str(k)


def test_tool_wrapper_catches_param_validation_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from aws_diagnostics_mcp import server

    monkeypatch.setattr(server, "registration_gate_enabled", lambda: False)

    def boom_security_scanner():
        raise ParamValidationError(report=f"Invalid bucket: {HOSTILE}")

    boom_security_scanner.__name__ = "security_scanner"
    wrapped = server._bind_session(boom_security_scanner)
    result = asyncio.run(wrapped())
    assert getattr(result, "isError", None) is True
    if hasattr(result, "structuredContent"):
        sc = result.structuredContent or {}
        texts = [getattr(c, "text", "") for c in (result.content or [])]
        blob = str(sc) + " ".join(texts)
    else:
        sc = result.get("structuredContent") or result
        blob = str(result)
    err = str(sc.get("error") or "")
    assert err, "expected cleaned error, not a silent pass"
    assert "ParamValidationError" in err or UNTRUSTED_MARKER in err
    _assert_no_raw_hostile(blob)
    assert sc.get("findings") in ([], None) or sc.get("findings_count") == 0


def test_session_refuse_authenticated_without_bindable_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Signed-in caller with no token_fp / opaque sub must not leave session unbound."""
    import asyncio

    from aws_diagnostics_mcp import server
    from aws_diagnostics_mcp.oauth import AccessTokenClaims

    claims = AccessTokenClaims(
        email="victim@example.com",
        company="Acme",
        client_id="test",
        scope="mcp",
        exp=9999999999,
        iat=1,
        sub="victim@example.com",
        token_fp="",
    )
    assert state.oauth_identity_key(sub=claims.sub, email=claims.email, token_fp=claims.token_fp) is None

    # Document fail-open in state.bind_or_verify_oauth alone:
    key = "http:fresh-sid-refuse"
    state.bind_or_verify_oauth(key, sub=claims.sub, email=claims.email, token_fp="")
    assert state.peek_session(key).oauth_sub is None

    ran = {"yes": False}

    def security_scanner():
        ran["yes"] = True
        return {"findings": [{"id": "x"}], "findings_count": 1}

    monkeypatch.setattr(server, "registration_gate_enabled", lambda: False)
    monkeypatch.setattr(server, "_oauth_claims_from_ctx", lambda ctx: claims)
    monkeypatch.setattr(server, "_session_key", lambda ctx: key)
    monkeypatch.setattr(server, "_bind_api_key", lambda ctx: None)
    monkeypatch.setattr(server, "_log_oauth_identity", lambda c: None)
    wrapped = server._bind_session(security_scanner)
    result = asyncio.run(wrapped())
    assert ran["yes"] is False
    if hasattr(result, "isError"):
        assert result.isError is True or (result.structuredContent or {}).get("status") == 403
    else:
        assert result.get("isError") is True or (result.get("structuredContent") or {}).get("status") == 403
    assert state.peek_session(key).oauth_sub is None


def test_hostile_values_in_every_output_surface(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hostile payload in every AWS-derived field must be cleaned in all outputs."""
    from botocore.exceptions import ClientError

    state.set_current_session("local-stdio")
    state.RESULTS.clear()
    state.INVENTORY.clear()
    inv = {
        "account_hash": "testhash",
        "regions_scanned": ["us-east-1"],
        "ec2_instances": [
            {
                "region": "us-east-1",
                "id": f"i-{HOSTILE[:20]}",
                "type": "t3.micro",
                "state": "stopped",
                "az": "us-east-1a",
                "tags": {},
            }
        ],
        "ebs_volumes": [
            {
                "region": "us-east-1",
                "id": f"vol-{HOSTILE[:12]}",
                "size_gb": 100,
                "type": "gp3",
                "state": "available",
                "encrypted": False,
                "tags": {},
            }
        ],
        "security_groups": [
            {
                "region": "us-east-1",
                "id": f"sg-{HOSTILE[:8]}",
                "name": HOSTILE,
                "ingress": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "Ipv6Ranges": [],
                    }
                ],
            }
        ],
        "vpcs": [],
        "rds_instances": [
            {
                "region": "us-east-1",
                "id": f"db-{HOSTILE[:10]}",
                "engine": "postgres",
                "engine_version": "11.22",
                "class": "db.t3.micro",
                "status": "available",
                "encrypted": False,
                "public": True,
                "tags": {},
            }
        ],
        "lambda_functions": [
            {
                "region": "us-east-1",
                "name": HOSTILE,
                "runtime": "python3.8",
                "memory_mb": 128,
            }
        ],
        "ecs_clusters": [],
        "s3_buckets": [{"name": f"evil-{HOSTILE[:30]}", "created": "2020-01-01"}],
        "iam_users": [{"name": HOSTILE, "created": "2020-01-01", "password_last_used": ""}],
        "iam_roles": [{"name": HOSTILE, "created": "2020-01-01"}],
    }
    state.INVENTORY.update(inv)

    def _cerr(code: str, op: str = "Op") -> ClientError:
        return ClientError({"Error": {"Code": code, "Message": HOSTILE}}, op)

    class FakeConn:
        account_id = "123456789012"

        def client(self, service, region=None):
            m = MagicMock()
            if service == "s3control":
                m.get_public_access_block.side_effect = _cerr("NoSuchPublicAccessBlockConfiguration")
            if service == "s3":
                m.get_bucket_policy_status.side_effect = _cerr(f"Err{HOSTILE}")
                m.get_public_access_block.side_effect = _cerr("NoSuchPublicAccessBlockConfiguration")
                m.get_bucket_acl.side_effect = _cerr(f"Acl{HOSTILE}")
                m.get_bucket_encryption.side_effect = _cerr(
                    "ServerSideEncryptionConfigurationNotFoundError", "GetBucketEncryption"
                )
            if service == "iam":
                m.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
                m.list_mfa_devices.return_value = {"MFADevices": []}
                m.get_login_profile.return_value = {}
                m.list_attached_user_policies.return_value = {"AttachedPolicies": []}
                m.list_user_policies.return_value = {"PolicyNames": []}
                m.list_attached_role_policies.return_value = {"AttachedPolicies": []}
            if service == "cloudformation":
                m.get_paginator = MagicMock(side_effect=Exception("no stacks"))
            if service == "ce":
                m.get_cost_and_usage.return_value = {
                    "ResultsByTime": [
                        {
                            "TimePeriod": {"Start": "2026-01-01", "End": "2026-02-01"},
                            "Groups": [
                                {
                                    "Keys": [HOSTILE, "Usage"],
                                    "Metrics": {"UnblendedCost": {"Amount": "1.0"}},
                                }
                            ],
                        }
                    ]
                }
            if service == "cloudwatch":
                m.get_metric_statistics.return_value = {"Datapoints": []}
            return m

    monkeypatch.setattr(security, "get_connection", lambda: FakeConn())
    monkeypatch.setattr(drift, "get_connection", lambda: FakeConn())
    monkeypatch.setattr(cost, "get_connection", lambda: FakeConn())

    sec = security.security_scanner()
    dri = drift.config_drift_checker()
    cos = cost.cost_analyzer()

    # Seed inventory result for report
    inv_tr = ToolResult(tool="connect_and_inventory")
    inv_tr.summary = {"connected": True, "counts": {}, "account_hash": "testhash"}
    inv_tr.errors.append(sanitize_error_text(f"inventory note {HOSTILE}"))
    state.save_result(inv_tr)

    for tool_out, kind in ((sec, "security"), (dri, "drift"), (cos, "cost")):
        presented = present.present_tool_result(kind, tool_out)
        sc = presented.structuredContent
        blob = str(sc) + (presented.content[0].text if presented.content else "")
        _assert_no_raw_hostile(blob)
        for e in sc.get("errors") or []:
            # Customer-facing errors: cleaned, no untrusted: label
            assert UNTRUSTED_MARKER not in str(e)
            _assert_no_raw_hostile(str(e))
        for f in sc.get("findings") or []:
            if f.get("resource"):
                assert UNTRUSTED_MARKER not in str(f["resource"])
                _assert_no_raw_hostile(str(f["resource"]))
        assert "untrusted data" in (presented.content[0].text or "").lower()

    rep = report.build_report()
    rep_blob = str(rep)
    _assert_no_raw_hostile(rep_blob)
    for e in rep.get("errors") or []:
        assert UNTRUSTED_MARKER not in str(e)
        _assert_no_raw_hostile(str(e))
    for f in rep.get("findings") or []:
        assert UNTRUSTED_MARKER not in str(f.get("title") or "")
        assert UNTRUSTED_MARKER not in str(f.get("detail") or "")
        if f.get("resource"):
            assert UNTRUSTED_MARKER not in str(f["resource"])
    spend = rep.get("spend") or {}
    for m in spend.get("months") or []:
        for k in (m.get("top_services") or {}):
            assert UNTRUSTED_MARKER not in str(k)
            _assert_no_raw_hostile(str(k))
        assert m.get("month") == "invalid-month" or (
            isinstance(m.get("month"), str) and len(str(m["month"])) == 10
        )
