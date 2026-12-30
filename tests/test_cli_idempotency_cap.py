"""Regression: CLI signup idempotency store — 24h TTL, hard cap, no recent drops."""

from __future__ import annotations

import time

import pytest

from aws_diagnostics_mcp import registration


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    # Tiny cap so hard-cap tests stay fast.
    monkeypatch.setattr(registration, "_CLI_IDEMPOTENCY_MAX", 5)
    monkeypatch.setattr(registration, "_CLI_IDEMPOTENCY_TTL_SECONDS", 24 * 60 * 60)
    registration.reset_cli_idempotency_for_tests()
    yield
    registration.reset_cli_idempotency_for_tests()


def _fill_success(n: int, *, completed_at: float | None = None) -> None:
    ts = time.time() if completed_at is None else completed_at
    for i in range(n):
        registration.idempotency_store(
            f"done-{i}",
            {
                "state": "success",
                "fingerprint": f"fp-{i}",
                "response": {"ok": True, "i": i},
                "completed_at": ts,
            },
        )


def test_recent_completed_not_dropped_on_new_signup() -> None:
    """Recent completed keys must survive; retries stay idempotent (unlike LRU drop)."""
    _fill_success(5)
    assert len(registration._cli_idempotency) == 5
    # New key at capacity → unavailable (503 path), not eviction of recent rows.
    action, cached = registration.idempotency_begin("new-key", "fp-new")
    assert action == "unavailable"
    assert cached is None
    assert "new-key" not in registration._cli_idempotency
    assert "done-0" in registration._cli_idempotency
    assert "done-4" in registration._cli_idempotency


def test_expired_completed_purged_then_new_key_proceeds() -> None:
    old = time.time() - (25 * 60 * 60)
    _fill_success(5, completed_at=old)
    action, _ = registration.idempotency_begin("fresh", "fp-fresh")
    assert action == "proceed"
    assert "fresh" in registration._cli_idempotency
    # Expired completed rows were removed.
    assert "done-0" not in registration._cli_idempotency


def test_inflight_never_purged_or_dropped() -> None:
    registration.idempotency_begin("protect-me", "fp-p")
    old = time.time() - (25 * 60 * 60)
    for i in range(10):
        registration.idempotency_store(
            f"old-{i}",
            {
                "state": "success",
                "fingerprint": str(i),
                "response": {"i": i},
                "completed_at": old,
            },
        )
    assert registration._cli_idempotency["protect-me"]["state"] == "in_flight"
    # Flood of recent completed must not drop in-flight; at cap new keys → unavailable.
    now = time.time()
    for i in range(20):
        registration.idempotency_store(
            f"recent-{i}",
            {
                "state": "success",
                "fingerprint": f"r-{i}",
                "response": {"i": i},
                "completed_at": now,
            },
        )
    assert "protect-me" in registration._cli_idempotency
    assert registration._cli_idempotency["protect-me"]["state"] == "in_flight"
    action, _ = registration.idempotency_begin("another", "fp-a")
    assert action == "unavailable"


def test_complete_records_completed_at_for_ttl() -> None:
    registration.idempotency_begin("lead-1", "fp-1")
    registration.idempotency_complete("lead-1", "fp-1", {"ok": True, "crm_sent": True})
    row = registration.idempotency_lookup("lead-1")
    assert row is not None
    assert row["state"] == "success"
    assert isinstance(row.get("completed_at"), float)
    assert row["completed_at"] > 0
    # Same key retry is cached (not a second lead).
    action, cached = registration.idempotency_begin("lead-1", "fp-1")
    assert action == "cached"
    assert cached and cached.get("ok") is True


def test_waiter_on_inflight_still_completes() -> None:
    registration.idempotency_begin("lead-1", "fp-1")
    registration.idempotency_complete("lead-1", "fp-1", {"ok": True, "crm_sent": True})
    cached = registration.idempotency_lookup("lead-1")
    assert cached is not None
    assert cached["state"] == "success"
    action, row = registration.idempotency_begin("lead-1", "fp-1")
    assert action == "cached"
    assert row is not None
