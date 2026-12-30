"""Security tests: remote ExternalId requirement + OAuth session binding.

Covers confused-deputy mitigation (required external_id) and cross-customer
session isolation (Caller B cannot reuse Caller A's MCP session / AWS role).
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import yaml
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from aws_diagnostics_mcp import oauth, state
from aws_diagnostics_mcp.aws_client import (
    ASSUME_ROLE_DURATION_SECONDS,
    MIN_EXTERNAL_ID_LENGTH,
    READONLY_SESSION_POLICY,
    RemoteAuthError,
    connect,
    normalize_external_id,
    require_remote_external_id,
    reset_host_account_cache_for_tests,
)
from aws_diagnostics_mcp.server import McpOAuthGate
from aws_diagnostics_mcp.tools.inventory import connect_and_inventory

ROLE_ARN = "arn:aws:iam::123456789012:role/OneSevenAWSDiagnosticsReadOnly"
STRONG_EXTERNAL_ID = "customer-a-secret-id-ok"  # 22 chars
CFN_PATH = Path(__file__).resolve().parents[1] / "iam" / "cloudformation-readonly-role.yaml"


HOST_ACCOUNT = "999999999999"


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_KEY_SECRET", "test-oauth-signing-secret-for-pytest")
    monkeypatch.delenv("MCP_REQUIRE_OAUTH", raising=False)
    monkeypatch.delenv("MCP_BLOCKED_AWS_ACCOUNT_IDS", raising=False)
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()
    reset_host_account_cache_for_tests()
    yield
    state.reset_sessions_for_tests()
    oauth.reset_oauth_state_for_tests()
    reset_host_account_cache_for_tests()


# --- (a) Remote mode rejects missing / short external_id --------------------


def test_min_external_id_length_is_at_least_16() -> None:
    assert MIN_EXTERNAL_ID_LENGTH >= 16


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "   ",
        "\t\n",
        "short",
        "123456789012345",  # 15 chars
        "   123456789012345   ",  # 15 after trim
    ],
)
def test_require_remote_external_id_rejects_missing_or_short(value: str | None) -> None:
    with pytest.raises(RemoteAuthError) as exc:
        require_remote_external_id(value)
    msg = str(exc.value).lower()
    assert "external_id" in msg


def test_require_remote_external_id_accepts_trimmed_16_plus() -> None:
    assert require_remote_external_id("  abcdefghijklmnop  ") == "abcdefghijklmnop"
    assert len(require_remote_external_id(STRONG_EXTERNAL_ID)) >= MIN_EXTERNAL_ID_LENGTH


def test_normalize_external_id_strips_blank_to_none() -> None:
    assert normalize_external_id("  ") is None
    assert normalize_external_id(None) is None
    assert normalize_external_id("  secret-value-here  ") == "secret-value-here"


def test_connect_remote_rejects_missing_external_id_before_sts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        with pytest.raises(RemoteAuthError, match="external_id"):
            connect(role_arn=ROLE_ARN, external_id=None, require_role=True)
        session_cls.assert_not_called()


def test_connect_remote_rejects_short_external_id_before_sts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        with pytest.raises(RemoteAuthError, match="at least 16"):
            connect(role_arn=ROLE_ARN, external_id="too-short", require_role=True)
        session_cls.assert_not_called()


def test_connect_remote_always_passes_external_id_to_assume_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    state.set_current_session("http:sess-a")

    fake_creds = {
        "AccessKeyId": "ASIATEST",
        "SecretAccessKey": "secret",
        "SessionToken": "token",
    }
    assume_kwargs: dict[str, Any] = {}
    identity_calls = {"n": 0}

    def fake_assume_role(**kwargs):
        assume_kwargs.update(kwargs)
        return {"Credentials": fake_creds}

    def fake_get_caller_identity():
        # 1st call: host identity (before AssumeRole). 2nd: assumed role identity.
        identity_calls["n"] += 1
        if identity_calls["n"] == 1:
            return {
                "Account": HOST_ACCOUNT,
                "Arn": f"arn:aws:iam::{HOST_ACCOUNT}:role/HostScanner",
                "UserId": "AIDHOST",
            }
        return {
            "Account": "123456789012",
            "Arn": "arn:aws:sts::123456789012:assumed-role/OneSevenAWSDiagnosticsReadOnly/oneseven-aws-diagnostics",
            "UserId": "AIDATEST",
        }

    sts = MagicMock()
    sts.assume_role.side_effect = fake_assume_role
    sts.get_caller_identity.side_effect = fake_get_caller_identity

    base_session = MagicMock()
    base_session.region_name = "us-east-1"
    base_session.client.return_value = sts

    assumed_session = MagicMock()
    assumed_session.region_name = "us-east-1"
    assumed_session.client.return_value = sts

    with patch("aws_diagnostics_mcp.aws_client.boto3.session.Session") as session_cls:
        session_cls.side_effect = [base_session, assumed_session]
        conn = connect(role_arn=ROLE_ARN, external_id=STRONG_EXTERNAL_ID, require_role=True)

    assert assume_kwargs["RoleArn"] == ROLE_ARN
    assert assume_kwargs["ExternalId"] == STRONG_EXTERNAL_ID
    assert assume_kwargs["DurationSeconds"] == ASSUME_ROLE_DURATION_SECONDS
    assert assume_kwargs["Policy"] == READONLY_SESSION_POLICY
    assert conn.external_id == STRONG_EXTERNAL_ID
    assert conn.role_arn == ROLE_ARN
    sess = state.get_session("http:sess-a")
    assert sess.role_arn == ROLE_ARN
    assert sess.external_id == STRONG_EXTERNAL_ID


def test_inventory_remote_rejects_missing_external_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    result = connect_and_inventory(role_arn=ROLE_ARN, external_id=None)
    assert result["connected"] is False
    assert "external_id" in result["error"].lower()


def test_inventory_remote_rejects_short_external_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    result = connect_and_inventory(role_arn=ROLE_ARN, external_id="abcdefghijklmno")  # 15
    assert result["connected"] is False
    assert "16" in result["error"]


def test_inventory_remote_still_allows_demo_without_external_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    result = connect_and_inventory(demo_mode=True)
    assert result["connected"] is True


# --- (b) CloudFormation template requires ExternalId ------------------------


def _load_cfn(path: Path) -> dict[str, Any]:
    """Parse CloudFormation YAML, treating intrinsic tags (!Ref, !GetAtt, …) as plain values."""

    class _CfnLoader(yaml.SafeLoader):
        pass

    def _construct_cfn_tag(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node):
        if isinstance(node, yaml.ScalarNode):
            return {f"Fn::{tag_suffix}" if tag_suffix != "Ref" else "Ref": loader.construct_scalar(node)}
        if isinstance(node, yaml.SequenceNode):
            return {f"Fn::{tag_suffix}": loader.construct_sequence(node)}
        if isinstance(node, yaml.MappingNode):
            return {f"Fn::{tag_suffix}": loader.construct_mapping(node)}
        return None

    _CfnLoader.add_multi_constructor("!", _construct_cfn_tag)
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_CfnLoader)


def test_cloudformation_requires_external_id_min_length_16() -> None:
    doc = _load_cfn(CFN_PATH)
    params = doc["Parameters"]
    assert "ExternalId" in params
    ext = params["ExternalId"]
    assert int(ext["MinLength"]) >= 16
    assert "Default" not in ext
    desc = (ext.get("Description") or "").lower()
    assert "optional" not in desc
    assert "leave blank" not in desc
    assert "required" in desc


def test_cloudformation_always_includes_sts_external_id_condition() -> None:
    raw = CFN_PATH.read_text(encoding="utf-8")
    doc = _load_cfn(CFN_PATH)
    assert "Conditions" not in doc or "HasExternalId" not in (doc.get("Conditions") or {})
    assert "Leave blank" not in raw
    assert "!If" not in raw
    assert "AWS::NoValue" not in raw
    role = doc["Resources"]["DiagnosticsReadOnlyRole"]
    stmt = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    condition = stmt["Condition"]
    # Condition must be concrete (not !If / conditional omit).
    assert "StringEquals" in condition
    assert "sts:ExternalId" in condition["StringEquals"]
    ext_ref = condition["StringEquals"]["sts:ExternalId"]
    assert ext_ref == {"Ref": "ExternalId"} or "ExternalId" in str(ext_ref)


# --- (c) Caller B cannot access Caller A's session / role -------------------


def _token(email: str, company: str = "Acme") -> str:
    token, _ = oauth.issue_access_token(email=email, company=company, client_id="test-client")
    return token


def test_bind_or_verify_oauth_binds_then_rejects_other_caller() -> None:
    key = "http:session-alice"
    state.bind_or_verify_oauth(
        key, sub="tok_alice", email="alice@acme.com", token_fp="atp_alice"
    )
    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == "atp_alice"

    # Same caller OK
    state.bind_or_verify_oauth(
        key, sub="tok_alice", email="alice@acme.com", token_fp="atp_alice"
    )

    # Different caller rejected
    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(
            key, sub="tok_bob", email="bob@other.com", token_fp="atp_bob"
        )

    # Missing token on bound session rejected
    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(key, sub=None, email=None)

    # Legacy email-shaped sub without fingerprint does not bind
    key2 = "http:session-legacy-email-only"
    state.bind_or_verify_oauth(key2, sub="alice@acme.com", email="alice@acme.com")
    sess2 = state.peek_session(key2)
    assert sess2 is not None
    assert sess2.oauth_sub is None


def test_caller_b_cannot_read_caller_a_findings_via_session_key() -> None:
    key = "http:shared-sid"
    state.set_current_session(key)
    state.bind_or_verify_oauth(
        key, sub="tok_alice", email="alice@acme.com", token_fp="atp_alice"
    )
    state.bind_aws_role(role_arn=ROLE_ARN, external_id=STRONG_EXTERNAL_ID, key=key)

    # Seed Caller A's inventory/findings into the session.
    from aws_diagnostics_mcp.models import Finding, Severity, ToolResult

    state.INVENTORY["account_hash"] = "alice-hash"
    state.INVENTORY["secret_bucket"] = "alice-private-bucket"
    result = ToolResult(tool="security_scanner")
    result.findings.append(
        Finding(
            id="S1",
            tool="security_scanner",
            severity=Severity.HIGH,
            category="security",
            title="Alice finding",
            detail="private",
            resource="arn:aws:s3:::alice-private-bucket",
        )
    )
    state.save_result(result)

    # Caller B tries to attach to the same session key.
    with pytest.raises(state.SessionAccessDenied):
        state.bind_or_verify_oauth(
            key, sub="tok_bob", email="bob@other.com", token_fp="atp_bob"
        )

    # Alice's data remains; Bob never got a bound session of his own on that key.
    sess = state.peek_session(key)
    assert sess is not None
    assert sess.oauth_sub == "atp_alice"
    assert sess.inventory.get("secret_bucket") == "alice-private-bucket"
    assert sess.role_arn == ROLE_ARN
    assert any(f.title == "Alice finding" for f in state.all_findings())


def _gated_ok_app():
    async def ok(request):
        return PlainTextResponse("ok")

    return McpOAuthGate(Starlette(routes=[Route("/mcp", endpoint=ok, methods=["GET", "POST"])]))


def test_http_gate_returns_403_when_caller_b_reuses_caller_a_session() -> None:
    sid = "mcp-sid-alice"
    key = f"http:{sid}"
    alice = _token("alice@acme.com")
    bob = _token("bob@other.com", company="Other Co")
    alice_claims = oauth.verify_access_token(alice)
    assert alice_claims is not None
    state.bind_or_verify_oauth(
        key,
        sub=alice_claims.sub,
        email=alice_claims.email,
        token_fp=alice_claims.token_fp,
    )
    state.bind_aws_role(role_arn=ROLE_ARN, external_id=STRONG_EXTERNAL_ID, key=key)

    with TestClient(_gated_ok_app()) as client:
        # Alice can use her session
        resp_a = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {alice}", "mcp-session-id": sid},
        )
        assert resp_a.status_code == 200

        # Bob with Alice's mcp-session-id is forbidden
        resp_b = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {bob}", "mcp-session-id": sid},
        )
        assert resp_b.status_code == 403
        body = resp_b.json()
        assert body["error"] == "forbidden"
        assert "identity" in body["error_description"].lower()

        # Unauthenticated reuse of Alice's session is 401
        resp_anon = client.post("/mcp", content=b"{}", headers={"mcp-session-id": sid})
        assert resp_anon.status_code == 401


def test_http_gate_binds_oauth_on_first_authenticated_request() -> None:
    sid = "mcp-sid-new"
    token = _token("ops@oneseventech.com", company="OneSeven Tech")
    claims = oauth.verify_access_token(token)
    assert claims is not None
    with TestClient(_gated_ok_app()) as client:
        resp = client.post(
            "/mcp",
            content=b"{}",
            headers={"Authorization": f"Bearer {token}", "mcp-session-id": sid},
        )
        assert resp.status_code == 200
    sess = state.peek_session(f"http:{sid}")
    assert sess is not None
    # Bound to per-token fingerprint (not the email address).
    assert sess.oauth_sub == claims.token_fp
    assert sess.oauth_sub.startswith("atp_")
    assert sess.oauth_email == "ops@oneseventech.com"


def test_bind_aws_role_rejects_conflicting_role_on_same_session() -> None:
    key = "http:sess-role"
    state.bind_aws_role(role_arn=ROLE_ARN, external_id=STRONG_EXTERNAL_ID, key=key)
    with pytest.raises(state.SessionAccessDenied):
        state.bind_aws_role(
            role_arn="arn:aws:iam::999999999999:role/OtherRole",
            external_id=STRONG_EXTERNAL_ID,
            key=key,
        )
    with pytest.raises(state.SessionAccessDenied):
        state.bind_aws_role(role_arn=ROLE_ARN, external_id="different-external-id-xx", key=key)


def test_tool_wrapper_rejects_mismatched_oauth_identity() -> None:
    """_bind_session must fail closed before running tools for a hijacked session."""
    from aws_diagnostics_mcp.server import _bind_session

    key = "http:wrap-sid"
    alice_tok = _token("alice@acme.com")
    alice_claims = oauth.verify_access_token(alice_tok)
    assert alice_claims is not None
    state.bind_or_verify_oauth(
        key,
        sub=alice_claims.sub,
        email=alice_claims.email,
        token_fp=alice_claims.token_fp,
    )

    called = {"n": 0}

    def fake_tool() -> dict:
        called["n"] += 1
        return {"ok": True}

    fake_tool.__name__ = "connect_and_inventory"
    wrapped = _bind_session(fake_tool)

    class FakeHeaders(dict):
        def get(self, name, default=None):
            return super().get(name.lower(), default)

    class FakeRequest:
        headers = FakeHeaders(
            {
                "authorization": f"Bearer {_token('bob@other.com', company='Other')}",
                "mcp-session-id": "wrap-sid",
            }
        )
        query_params = {}

    class FakeRequestContext:
        request = FakeRequest()

    class FakeCtx:
        request_context = FakeRequestContext()
        session = object()

    out = asyncio.run(wrapped(ctx=FakeCtx()))
    assert called["n"] == 0
    assert out.get("isError") is True
    assert out["structuredContent"]["status"] == 403
