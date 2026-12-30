"""Regression: CLI signup idempotency store must stay bounded on every path."""

from __future__ import annotations

import pytest

from aws_diagnostics_mcp import registration


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("INSTANTLY_API_KEY", raising=False)
    monkeypatch.delenv("INSTANTLY_CAMPAIGN_ID", raising=False)
    # Tiny cap so tests stay fast.
    monkeypatch.setattr(registration, "_CLI_IDEMPOTENCY_MAX", 5)
    registration.reset_cli_idempotency_for_tests()
    yield
    registration.reset_cli_idempotency_for_tests()


def _fill_success(n: int) -> None:
    for i in range(n):
        registration.idempotency_store(
            f"done-{i}",
            {"state": "success", "fingerprint": f"fp-{i}", "response": {"ok": True, "i": i}},
        )


def test_idempotency_begin_respects_cap_without_dropping_inflight() -> None:
    # Fill to capacity with completed entries.
    _fill_success(5)
    assert len(registration._cli_idempotency) == 5

    # Begin a new in-flight signup — must evict completed, not refuse.
    action, cached = registration.idempotency_begin("new-key", "fp-new")
    assert action == "proceed"
    assert cached is None
    assert "new-key" in registration._cli_idempotency
    assert registration._cli_idempotency["new-key"]["state"] == "in_flight"
    # Store stayed at/under max after inserting (evicted completed first).
    assert len(registration._cli_idempotency) <= 5

    # Mark more completed to re-fill, then start another in-flight while one is active.
    registration.idempotency_complete("new-key", "fp-new", {"ok": True})
    _fill_success(10)  # store path also capped
    assert len(registration._cli_idempotency) <= 5

    # Create in-flight that must survive subsequent begin eviction.
    action, _ = registration.idempotency_begin("keep-inflight", "fp-keep")
    assert action == "proceed"
    # Fill with new completed via begin+complete on other keys until at cap.
    for i in range(8):
        k = f"extra-{i}"
        a, _ = registration.idempotency_begin(k, f"fp-extra-{i}")
        if a == "proceed":
            registration.idempotency_complete(k, f"fp-extra-{i}", {"ok": True, "k": k})
    # In-flight (if still present) or completed keep-inflight must not have been
    # dropped while in_flight; after complete it may be the LRU victim later.
    # Re-create in-flight and ensure a flood of completed begin paths cannot drop it.
    registration.reset_cli_idempotency_for_tests()
    monkeypatch_max = registration._CLI_IDEMPOTENCY_MAX
    assert monkeypatch_max == 5

    registration.idempotency_begin("protect-me", "fp-p")
    for i in range(20):
        a, _ = registration.idempotency_begin(f"flood-{i}", f"fp-f-{i}")
        if a == "proceed":
            # Leave flood keys completed so eviction prefers them over in_flight.
            registration.idempotency_complete(f"flood-{i}", f"fp-f-{i}", {"ok": True})
    assert "protect-me" in registration._cli_idempotency
    assert registration._cli_idempotency["protect-me"]["state"] == "in_flight"


def test_idempotency_complete_respects_cap() -> None:
    _fill_success(5)
    # complete on a missing key inserts — must evict completed first.
    registration.idempotency_complete("brand-new", "fp-bn", {"ok": True, "x": 1})
    assert "brand-new" in registration._cli_idempotency
    assert len(registration._cli_idempotency) <= 5
    row = registration._cli_idempotency["brand-new"]
    assert row["state"] == "success"
    assert row["response"]["ok"] is True


def test_idempotency_store_still_capped() -> None:
    for i in range(20):
        registration.idempotency_store(
            f"store-{i}",
            {"state": "success", "fingerprint": str(i), "response": {"i": i}},
        )
    assert len(registration._cli_idempotency) <= 5


def test_inflight_not_evicted_when_all_inflight() -> None:
    """When every row is in-flight, allow temporary overshoot rather than drop."""
    for i in range(5):
        registration.idempotency_begin(f"fly-{i}", f"fp-{i}")
    assert len(registration._cli_idempotency) == 5
    action, _ = registration.idempotency_begin("fly-extra", "fp-extra")
    assert action == "proceed"
    # Overshoot is acceptable; all in-flight keys remain.
    for i in range(5):
        assert registration._cli_idempotency[f"fly-{i}"]["state"] == "in_flight"
    assert registration._cli_idempotency["fly-extra"]["state"] == "in_flight"


def test_waiter_on_inflight_still_completes_after_cap_pressure() -> None:
    """Completing an in-flight key under cap pressure still records success once."""
    registration.idempotency_begin("lead-1", "fp-1")
    for i in range(10):
        registration.idempotency_store(
            f"old-{i}",
            {"state": "success", "fingerprint": str(i), "response": {"i": i}},
        )
    # lead-1 must still be present (in_flight protected) or we re-begin.
    if "lead-1" not in registration._cli_idempotency:
        registration.idempotency_begin("lead-1", "fp-1")
    registration.idempotency_complete("lead-1", "fp-1", {"ok": True, "crm_sent": True})
    cached = registration.idempotency_lookup("lead-1")
    assert cached is not None
    assert cached["state"] == "success"
    # Idempotent re-begin returns cached — no duplicate lead path.
    action, row = registration.idempotency_begin("lead-1", "fp-1")
    assert action == "cached"
    assert (row or {}).get("ok") is True
