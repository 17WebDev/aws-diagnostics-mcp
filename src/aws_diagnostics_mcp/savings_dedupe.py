"""Cross-tool savings dedupe so one resource is not priced twice in totals.

``cost_analyzer`` idle EC2 and ``finops_cost_auditor`` Compute Optimizer
rightsizing can both attach dollars to the same instance. Prefer the
cost_analyzer amount when both exist; keep the rightsizing finding but zero
its savings and note that dollars were already counted. Works regardless of
tool run order; call after each tool saves and again in ``build_report``.

Matching keys include region so the same resource name in two regions is not
merged. Re-running either tool restores CO dollars when cost no longer prices
that resource, so totals stay stable across any order and any number of runs.
"""

from __future__ import annotations

from typing import Iterable

from . import state
from .models import Finding
from .untrusted import UNTRUSTED_MARKER, sanitize_untrusted

_ALREADY_COUNTED_NOTE = (
    "Savings for this instance are already counted by cost_analyzer; "
    "this rightsizing recommendation is informational only."
)


def _higher_co_estimate_note(co_amount: float, cost_amount: float) -> str:
    return (
        f"Compute Optimizer estimated ${co_amount:,.2f}/mo, which is higher than "
        f"the ${cost_amount:,.2f}/mo already counted by cost_analyzer; "
        "the higher estimate is noted here but not added to totals."
    )

_COST_CATEGORIES = frozenset({"idle_compute", "orphaned_storage"})
_FINOPS_RIGHTSIZING = frozenset({"rightsizing"})
_ORIGINAL_ATTR = "_dedupe_original_monthly_savings_usd"


def resource_key(resource: str | None, region: str | None = None) -> str | None:
    """Normalize resource id + region for overlap checks (strip untrusted marker)."""
    if not resource:
        return None
    text = str(resource).strip()
    if not text:
        return None
    lower = text.lower()
    if lower.startswith(UNTRUSTED_MARKER):
        text = text[len(UNTRUSTED_MARKER) :].lstrip()
    # Compare on a second sanitize pass without marking so escapes match.
    base = sanitize_untrusted(text, mark=False).lower() or None
    if not base:
        return None
    reg = (str(region).strip().lower() if region else "") or "_"
    return f"{reg}|{base}"


def _stash_original_savings(finding: Finding) -> float:
    """Remember the pre-dedupe CO dollars so a later sync can restore them."""
    stored = getattr(finding, _ORIGINAL_ATTR, None)
    if isinstance(stored, (int, float)):
        return float(stored)
    original = float(finding.estimated_monthly_savings_usd or 0.0)
    # Findings created already-zeroed with the note have no recoverable dollars
    # unless a prior stash exists; keep 0 in that edge case.
    object.__setattr__(finding, _ORIGINAL_ATTR, original)
    return original


def _strip_already_counted_notes(text: str | None) -> str:
    """Remove prior already-counted / higher-estimate notes for restore or rewrite."""
    raw = text or ""
    raw = raw.replace(_ALREADY_COUNTED_NOTE, "")
    # Drop any prior higher-estimate sentences we appended.
    parts = [p.strip() for p in raw.split(". ") if p.strip()]
    kept = [
        p if p.endswith(".") else f"{p}."
        for p in parts
        if "Compute Optimizer estimated $" not in p
        and "higher estimate is noted" not in p
        and "already counted by cost_analyzer" not in p
    ]
    return " ".join(kept).strip()


def _mark_rightsizing_already_counted(finding: Finding, cost_amount: float) -> None:
    original = _stash_original_savings(finding)
    finding.estimated_monthly_savings_usd = 0.0
    if original > cost_amount + 0.009:
        note = _higher_co_estimate_note(original, cost_amount)
    else:
        note = _ALREADY_COUNTED_NOTE
    # Rewrite notes so re-runs with a different cost amount stay accurate.
    base_detail = _strip_already_counted_notes(finding.detail)
    base_rec = _strip_already_counted_notes(finding.recommendation)
    finding.detail = f"{base_detail} {note}".strip() if base_detail else note
    finding.recommendation = f"{base_rec} {note}".strip() if base_rec else note


def _restore_rightsizing_savings(finding: Finding) -> None:
    """Undo a prior zeroing when cost no longer prices this resource+region."""
    original = _stash_original_savings(finding)
    if original <= 0 and finding.estimated_monthly_savings_usd <= 0:
        # Nothing to restore (created informational-only with no stashable dollars).
        return
    if finding.estimated_monthly_savings_usd != original:
        finding.estimated_monthly_savings_usd = original
    finding.detail = _strip_already_counted_notes(finding.detail)
    finding.recommendation = _strip_already_counted_notes(finding.recommendation)


def dedupe_cost_and_finops_savings(findings: Iterable[Finding]) -> None:
    """In-place: at most one priced savings total per overlapping EC2 resource+region."""
    cost_by_key: dict[str, list[Finding]] = {}
    finops_by_key: dict[str, list[Finding]] = {}
    for f in findings:
        key = resource_key(f.resource, f.region)
        if not key:
            continue
        if f.tool == "cost_analyzer" and f.category in _COST_CATEGORIES:
            cost_by_key.setdefault(key, []).append(f)
        elif f.tool == "finops_cost_auditor" and f.category in _FINOPS_RIGHTSIZING:
            finops_by_key.setdefault(key, []).append(f)

    cost_amount_by_key = {
        key: max((f.estimated_monthly_savings_usd for f in cost_fs), default=0.0)
        for key, cost_fs in cost_by_key.items()
        if any(f.estimated_monthly_savings_usd > 0 for f in cost_fs)
    }

    for key, finops_fs in finops_by_key.items():
        cost_amount = cost_amount_by_key.get(key)
        if cost_amount is not None and cost_amount > 0:
            for f in finops_fs:
                _mark_rightsizing_already_counted(f, cost_amount)
        else:
            for f in finops_fs:
                _restore_rightsizing_savings(f)


def _refresh_tool_savings_summary(tool: str) -> None:
    result = state.RESULTS.get(tool)
    if result is None:
        return
    monthly = round(sum(f.estimated_monthly_savings_usd for f in result.findings), 2)
    if tool in {"finops_cost_auditor", "cost_analyzer"}:
        complete = result.summary.get("savings_checks_complete") is not False
        if not complete and monthly <= 0:
            # Preserve unavailable — never rewrite a failed check into a fake $0.
            result.summary["estimated_monthly_savings_usd"] = None
            result.summary["estimated_annual_savings_usd"] = None
            result.summary["savings_status"] = "unavailable"
        elif not complete:
            result.summary["estimated_monthly_savings_usd"] = monthly
            result.summary["estimated_annual_savings_usd"] = round(monthly * 12, 2)
            result.summary["savings_status"] = "partial"
        else:
            result.summary["estimated_monthly_savings_usd"] = monthly
            result.summary["estimated_annual_savings_usd"] = round(monthly * 12, 2)
            result.summary["savings_status"] = "complete"
    else:
        result.summary["estimated_monthly_savings_usd"] = monthly
        result.summary["estimated_annual_savings_usd"] = round(monthly * 12, 2)
    if tool != "finops_cost_auditor":
        return
    # Keep rightsizing opportunity rows aligned with finding dollars.
    opportunities = result.summary.get("rightsizing_opportunities")
    if isinstance(opportunities, list):
        by_res = {
            resource_key(f.resource, f.region): f
            for f in result.findings
            if f.category == "rightsizing"
        }
        for item in opportunities:
            if not isinstance(item, dict):
                continue
            f = by_res.get(resource_key(item.get("resource"), item.get("region")))
            if f is None:
                continue
            item["estimated_monthly_savings_usd"] = f.estimated_monthly_savings_usd
            detail = f.detail or ""
            counted_elsewhere = f.estimated_monthly_savings_usd <= 0 and (
                _ALREADY_COUNTED_NOTE in detail
                or "higher estimate is noted" in detail
                or "already counted by cost_analyzer" in detail
            )
            item["savings_counted_elsewhere"] = counted_elsewhere
    prioritized = [
        f for f in result.findings if f.estimated_monthly_savings_usd > 0
    ]
    prioritized.sort(key=lambda f: (-f.estimated_monthly_savings_usd, f.severity.value))
    result.summary["prioritized_savings"] = [
        {
            "priority": n,
            "title": f.title,
            "category": f.category,
            "severity": f.severity.value,
            "estimated_monthly_savings_usd": f.estimated_monthly_savings_usd,
            "recommendation": f.recommendation,
            "resource": f.resource,
            "region": f.region,
        }
        for n, f in enumerate(prioritized[:15], start=1)
    ]


def sync_cross_tool_savings() -> None:
    """Dedupe overlapping savings across saved tool results and refresh summaries."""
    dedupe_cost_and_finops_savings(state.all_findings())
    _refresh_tool_savings_summary("cost_analyzer")
    _refresh_tool_savings_summary("finops_cost_auditor")


def cost_analyzer_priced_keys() -> set[str]:
    """Resource+region keys already carrying dollars from cost_analyzer."""
    result = state.RESULTS.get("cost_analyzer")
    if result is None:
        return set()
    keys: set[str] = set()
    for f in result.findings:
        if f.category not in _COST_CATEGORIES or f.estimated_monthly_savings_usd <= 0:
            continue
        key = resource_key(f.resource, f.region)
        if key:
            keys.add(key)
    return keys
