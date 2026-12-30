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


def _strip_already_counted_note(text: str | None) -> str:
    raw = text or ""
    return raw.replace(_ALREADY_COUNTED_NOTE, "").strip()


def _mark_rightsizing_already_counted(finding: Finding) -> None:
    _stash_original_savings(finding)
    finding.estimated_monthly_savings_usd = 0.0
    if _ALREADY_COUNTED_NOTE not in (finding.detail or ""):
        finding.detail = f"{(finding.detail or '').rstrip()} {_ALREADY_COUNTED_NOTE}".strip()
    if _ALREADY_COUNTED_NOTE not in (finding.recommendation or ""):
        finding.recommendation = (
            f"{(finding.recommendation or '').rstrip()} {_ALREADY_COUNTED_NOTE}"
        ).strip()


def _restore_rightsizing_savings(finding: Finding) -> None:
    """Undo a prior zeroing when cost no longer prices this resource+region."""
    original = _stash_original_savings(finding)
    if original <= 0 and finding.estimated_monthly_savings_usd <= 0:
        # Nothing to restore (created informational-only with no stashable dollars).
        return
    if finding.estimated_monthly_savings_usd != original:
        finding.estimated_monthly_savings_usd = original
    if _ALREADY_COUNTED_NOTE in (finding.detail or ""):
        finding.detail = _strip_already_counted_note(finding.detail)
    if _ALREADY_COUNTED_NOTE in (finding.recommendation or ""):
        finding.recommendation = _strip_already_counted_note(finding.recommendation)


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

    priced_keys = {
        key
        for key, cost_fs in cost_by_key.items()
        if any(f.estimated_monthly_savings_usd > 0 for f in cost_fs)
    }

    for key, finops_fs in finops_by_key.items():
        if key in priced_keys:
            for f in finops_fs:
                _mark_rightsizing_already_counted(f)
        else:
            for f in finops_fs:
                _restore_rightsizing_savings(f)


def _refresh_tool_savings_summary(tool: str) -> None:
    result = state.RESULTS.get(tool)
    if result is None:
        return
    monthly = round(sum(f.estimated_monthly_savings_usd for f in result.findings), 2)
    # Preserve explicit "unavailable" (None) when FinOps savings checks did not complete
    # and there are no priced findings — never rewrite that into a fake $0.
    if (
        tool == "finops_cost_auditor"
        and result.summary.get("savings_checks_complete") is False
        and monthly <= 0
        and result.summary.get("estimated_monthly_savings_usd") is None
    ):
        result.summary["estimated_annual_savings_usd"] = None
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
            if f.estimated_monthly_savings_usd <= 0 and _ALREADY_COUNTED_NOTE in (f.detail or ""):
                item["savings_counted_elsewhere"] = True
            else:
                item["savings_counted_elsewhere"] = False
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
