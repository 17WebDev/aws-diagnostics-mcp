"""Present tool results as Markdown text + compact structuredContent for MCP Apps."""

from __future__ import annotations

import json
from typing import Any

from mcp.types import (
    BlobResourceContents,
    CallToolResult,
    EmbeddedResource,
    ResourceLink,
    TextContent,
)

from .ui import DASHBOARD_URI
from .untrusted import (
    UNTRUSTED_DATA_NOTICE,
    format_untrusted_structured_text,
    neutralize_untrusted_for_markdown,
    sanitize_error_list,
    sanitize_error_text,
    sanitize_finding_fields,
    strip_untrusted_markers_for_display,
)

# Keep structured payloads well under host limits; never embed base64 PDFs.
_MAX_FINDINGS = 50
_MAX_STRUCTURED_CHARS = 140_000
_DASHBOARD_ERROR_LIMIT = 20

REVIEW_FINDINGS_URL = "https://www.oneseventech.com/book-a-call"
REVIEW_FINDINGS_TEXT = "Book a call to fix the findings"

RESULT_META = {
    "ui": {"resourceUri": DASHBOARD_URI},
    "ui/resourceUri": DASHBOARD_URI,
    "openai/outputTemplate": DASHBOARD_URI,
}


def _fmt_usd(value: Any) -> str:
    # Explicit null → unavailable (never coerce a failed check into $0.00).
    if value is None:
        return "unavailable"
    try:
        n = float(value)
    except (TypeError, ValueError):
        return "$0.00"
    sign = "-" if n < 0 else ""
    return f"{sign}${abs(n):,.2f}"


def _fmt_int(value: Any) -> str:
    # Explicit null → unavailable (never coerce a failed check into 0).
    if value is None:
        return "unavailable"
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "0"


_COST_SAVINGS_CHECKS = (
    "stopped EC2, idle EC2 CPU, unattached EBS, and oversized RDS"
)


def _savings_display_line(
    monthly: Any,
    annual: Any,
    *,
    savings_status: str | None = None,
    zero_context: str | None = None,
    upper_estimate_monthly: Any = None,
    upper_estimate_note: str | None = None,
) -> str:
    """Format estimated savings for Markdown (unavailable / at least / exact)."""
    status = (savings_status or "").lower()
    covers_suffix = f"; covers {zero_context}" if zero_context else ""
    if monthly is None and annual is None:
        base = (
            "Estimated savings: **unavailable** "
            f"(one or more savings checks could not run{covers_suffix})"
        )
    elif status == "partial" and monthly is not None:
        base = (
            f"Estimated savings: **at least {_fmt_usd(monthly)}/mo** "
            f"(**at least {_fmt_usd(annual if annual is not None else round(float(monthly) * 12, 2))}/yr**; "
            f"partial — some savings checks could not run{covers_suffix})"
        )
    else:
        base = (
            f"Estimated savings: **{_fmt_usd(monthly)}/mo** "
            f"(**{_fmt_usd(annual)}/yr**{covers_suffix})"
        )
    try:
        upper = float(upper_estimate_monthly) if upper_estimate_monthly is not None else 0.0
    except (TypeError, ValueError):
        upper = 0.0
    if upper > 0:
        note = upper_estimate_note or (
            "upper estimate from old EBS snapshots (incremental; not in confirmed total)"
        )
        base += f"  \nUpper estimate (separate): **{_fmt_usd(upper)}/mo** ({note})"
    return base


def _fmt_pct(value: Any) -> str:
    try:
        n = float(value)
    except (TypeError, ValueError):
        return "n/a"
    sign = "+" if n > 0 else ""
    return f"{sign}{n:.1f}%"


def _fmt_commitment_metric(pct: Any, status: str | None) -> str:
    """Format RI/SP coverage or utilization for Markdown.

    ``not applicable`` when there is no eligible usage / no reservations;
    ``unavailable`` when the check failed or data is missing; otherwise the pct.
    """
    st = (status or "").lower()
    if st in {"no_eligible_usage", "no_reservations"}:
        return "not applicable"
    if pct is not None:
        return _fmt_pct(pct)
    if st == "applicable":
        return _fmt_pct(pct)
    return "unavailable"


def _escape_md(text: Any) -> str:
    # Customer-readable Markdown: neutralize injection without visible ``\\(`` escapes.
    return neutralize_untrusted_for_markdown(text)


def _untrusted_notice_lines() -> list[str]:
    """Single notice so models treat AWS text as data without per-name labels."""
    return [f"**Note:** {UNTRUSTED_DATA_NOTICE}", ""]


def _structured_notice() -> dict[str, str]:
    """Top-level structuredContent notice (exactly once per tool result)."""
    return {"notice": UNTRUSTED_DATA_NOTICE}


def _customer_error_text(value: Any) -> str:
    """Sanitize + neutralize link breakouts for structured/JSON error fields."""
    return format_untrusted_structured_text(sanitize_error_text(value))


def _error_stats(data: dict[str, Any]) -> tuple[int, bool]:
    """Return (true_total, truncated) for error lists that may be capped at boundaries."""
    errs = data.get("errors") if isinstance(data.get("errors"), list) else []
    total = data.get("errors_total")
    if not isinstance(total, int) or total < 0:
        total = len(errs)
    truncated = bool(data.get("errors_truncated")) or total > len(errs)
    return total, truncated


def _pagination_cap_labels(errors: list[Any]) -> list[str]:
    """Extract service/action labels from pagination-cap truncation errors.

    Matches both shared ``paginate()`` notices and Compute Optimizer's
    ``truncated at pagination cap after N pages`` wording.

    Sanitized errors are prefixed with ``untrusted:``; peel that marker and
    match region + ``service:Action`` (Action starts with an uppercase letter)
    so labels stay ``us-east-1 ec2:DescribeSnapshots``, not ``untrusted:us``.
    """
    import re

    labels: list[str] = []
    seen: set[str] = set()
    # Region like us-east-1 / ap-southeast-2, then service:PascalCaseAction.
    label_re = re.compile(
        r"((?:[a-z]{2}(?:-[a-z0-9]+)+-\d+\s+)?[a-z0-9-]+:[A-Z][A-Za-z0-9]+)"
    )
    for e in errors:
        text = strip_untrusted_markers_for_display(str(e or ""))
        lower = text.lower()
        if "truncated" not in lower:
            continue
        if "pagination" not in lower and "pagination cap" not in lower:
            continue
        m = label_re.search(text)
        if not m:
            continue
        label = m.group(1).strip()
        if label not in seen:
            seen.add(label)
            labels.append(label)
    return labels


def _incomplete_scan_message(data: dict[str, Any]) -> str | None:
    """Plain notice when some AWS checks failed — never imply a clean scan.

    Uses the true error total when present (even if the list itself was capped).
    Names service:Action when a pagination cap truncated results.
    """
    n, truncated = _error_stats(data)
    if n <= 0:
        return None
    unit = "error" if n == 1 else "errors"
    msg = f"Some checks could not be completed ({n} {unit})."
    errs = data.get("errors") if isinstance(data.get("errors"), list) else []
    caps = _pagination_cap_labels(errs)
    if caps:
        msg += " Pagination cap hit for " + ", ".join(caps) + "."
    if truncated:
        msg += " Error list shortened."
    return msg


def _fmt_waste(value: Any, status: str | None = None) -> str:
    """Format a waste counter: unavailable / at least N / N.

    Never renders ``at least 0`` — a partial scan with no known waste is unavailable.
    """
    st = (status or "").lower()
    if value is None or st == "unavailable":
        return "unavailable"
    try:
        n = int(value)
    except (TypeError, ValueError):
        return "unavailable"
    if st == "partial":
        if n <= 0:
            return "unavailable"
        return f"at least {n:,}"
    return f"{n:,}"


def _findings_empty_row(data: dict[str, Any]) -> str:
    notice = _incomplete_scan_message(data)
    if notice:
        return f"| — | {notice} | — |"
    return "| — | No findings | — |"


def _errors_fields(data: dict[str, Any], *, limit: int = _DASHBOARD_ERROR_LIMIT) -> dict[str, Any]:
    """Capped error list plus true total / truncated flag for structuredContent."""
    errs = data.get("errors") if isinstance(data.get("errors"), list) else []
    total = data.get("errors_total")
    if not isinstance(total, int) or total < 0:
        total = len(errs)
    truncated = bool(data.get("errors_truncated")) or total > limit
    # Peel labels and neutralize link breakouts for customer-facing structuredContent.
    cleaned = [format_untrusted_structured_text(e) for e in sanitize_error_list(errs, limit=limit)]
    return {
        "errors": cleaned,
        "errors_total": total,
        "errors_truncated": truncated,
    }


def _severity_rank(sev: str) -> int:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return order.get(str(sev).lower(), 9)


def _cap_findings(findings: list[Any] | None, limit: int = _MAX_FINDINGS) -> list[dict[str, Any]]:
    from .remediation import remediation_fields_for_structured

    items: list[dict[str, Any]] = []
    for f in findings or []:
        if isinstance(f, dict):
            items.append(f)
        else:
            dump = getattr(f, "model_dump", None)
            items.append(dump(mode="json") if callable(dump) else {"title": str(f)})
    items.sort(key=lambda f: (_severity_rank(f.get("severity", "")), f.get("title") or ""))
    compact: list[dict[str, Any]] = []
    for f in items[:limit]:
        sanitized = sanitize_finding_fields({
            "severity": f.get("severity"),
            "title": f.get("title"),
            "region": f.get("region"),
            "category": f.get("category"),
            "resource": f.get("resource"),
            "recommendation": (f.get("recommendation") or "")[:240] or None,
            "why_it_matters": f.get("why_it_matters"),
            "fix_steps": f.get("fix_steps"),
            "fix_commands": f.get("fix_commands"),
            "docs_url": f.get("docs_url"),
            "effort": f.get("effort"),
            "get_help": f.get("get_help"),
        })
        rem = remediation_fields_for_structured(sanitized)
        for k, v in rem.items():
            if v is not None:
                sanitized[k] = v
        compact.append(sanitized)
    return compact


def _append_finding_remediation_md(
    lines: list[str],
    findings: list[dict[str, Any]],
    *,
    full_limit: int = 10,
) -> None:
    """Append How-to-fix blocks; first full_limit get full steps, rest condensed."""
    from .remediation import REMEDIATION_SECTION_FOOTER, format_remediation_markdown

    actionable = [f for f in findings if f.get("why_it_matters") or f.get("fix_steps")]
    if not actionable:
        return
    lines += ["", "### How to fix", ""]
    for i, f in enumerate(actionable):
        condensed = i >= full_limit
        lines.append(
            f"- **[{_escape_md(str(f.get('severity', '')).upper())}]** "
            f"{_escape_md(f.get('title'))}"
        )
        for row in format_remediation_markdown(f, condensed=condensed):
            # format_remediation_markdown already indents; escape dynamic parts lightly
            lines.append(row)
        lines.append("")
    lines.append(REMEDIATION_SECTION_FOOTER)


def _count_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = str(f.get("severity") or "").lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def _security_kpis(data: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, int]:
    # Count distinct effectively-public buckets (critical public_storage with a resource),
    # not every finding in the category (account-level PAB / neutralized notes excluded).
    public_buckets = {
        str(f.get("resource"))
        for f in findings
        if f.get("category") == "public_storage"
        and str(f.get("severity") or "").lower() == "critical"
        and f.get("resource")
    }
    return {
        "critical_issues": sum(1 for f in findings if str(f.get("severity")).lower() == "critical"),
        "public_storage_buckets": len(public_buckets),
        "open_network_rules": sum(1 for f in findings if f.get("category") == "network_exposure"),
        "total_findings": int(data.get("findings_count") or len(findings)),
    }


def _spend_months(spend: dict[str, Any] | None) -> list[dict[str, Any]]:
    months = []
    for m in (spend or {}).get("months") or []:
        if not isinstance(m, dict):
            continue
        months.append({
            "month": m.get("month"),
            "gross_usd": m.get("gross_usd", m.get("total_usd", 0)),
            "refunds_and_credits_usd": m.get("refunds_and_credits_usd", 0),
            "net_usd": m.get("net_usd", m.get("total_usd", 0)),
        })
    return months


def _cost_kpis(spend: dict[str, Any] | None) -> dict[str, Any]:
    months = _spend_months(spend)
    latest = months[-1] if months else {}
    peak_gross = max((float(m.get("gross_usd") or 0) for m in months), default=0.0)
    latest_gross = float(latest.get("gross_usd") or 0)
    refunds = float(latest.get("refunds_and_credits_usd") or 0)
    net = float(latest.get("net_usd") or 0)
    mom = (spend or {}).get("month_over_month_change_pct")
    latest_month = latest.get("month") or None
    return {
        "latest_month": latest_month,
        "latest_gross_usd": latest_gross,
        "peak_gross_usd": peak_gross,
        "refunds_and_credits_usd": refunds,
        "net_spend_usd": net,
        "mom_net_change_pct": mom,
    }


def _pdf_info(data: dict[str, Any]) -> dict[str, Any] | None:
    reports = data.get("reports") if isinstance(data.get("reports"), dict) else {}
    pdf = reports.get("pdf") if isinstance(reports, dict) else None
    files = data.get("files") if isinstance(data.get("files"), dict) else {}
    filename = None
    download_url = None
    path = None
    resource_uri = None
    embedded = None
    size_bytes = None
    if isinstance(pdf, dict):
        filename = pdf.get("filename")
        download_url = pdf.get("download_url")
        path = pdf.get("path")
        resource_uri = pdf.get("resource_uri")
        embedded = pdf.get("embedded")
        size_bytes = pdf.get("size_bytes")
    if not path and files.get("pdf"):
        path = str(files["pdf"])
    if not filename and path:
        filename = str(path).rsplit("/", 1)[-1]
    if not filename and not download_url and not path and not resource_uri:
        return None
    info: dict[str, Any] = {"filename": filename, "download_url": download_url}
    if path:
        info["path"] = path
    if resource_uri:
        info["resource_uri"] = resource_uri
    if embedded is not None:
        info["embedded"] = embedded
    if size_bytes is not None:
        info["size_bytes"] = size_bytes
    return info


def _report_pdf_content_blocks(data: dict[str, Any]) -> list[Any]:
    """MCP EmbeddedResource / ResourceLink blocks for a local PDF attachment."""
    reports = data.get("reports") if isinstance(data.get("reports"), dict) else {}
    pdf = reports.get("pdf") if isinstance(reports, dict) else None
    if not isinstance(pdf, dict):
        return []
    filename = str(pdf.get("filename") or "aws-diagnostics-report.pdf")
    uri = str(pdf.get("resource_uri") or "")
    path = pdf.get("path") or (data.get("files") or {}).get("pdf")
    if not uri and path:
        uri = f"file://{path}"
    if not uri:
        return []
    blob_b64 = pdf.get("base64")
    mime = str(pdf.get("mime_type") or "application/pdf")
    blocks: list[Any] = []
    if blob_b64 and pdf.get("embedded") is not False:
        blocks.append(
            EmbeddedResource(
                type="resource",
                resource=BlobResourceContents(
                    uri=uri,  # type: ignore[arg-type]
                    mimeType=mime,
                    blob=str(blob_b64),
                ),
            )
        )
    else:
        # Over-cap or no blob: still advertise a readable resource link.
        blocks.append(
            ResourceLink(
                type="resource_link",
                uri=uri,  # type: ignore[arg-type]
                name=filename,
                mimeType=mime,
                description="AWS Diagnostics PDF report",
            )
        )
    return blocks


def _inventory_structured(data: dict[str, Any]) -> dict[str, Any]:
    regions_enabled = data.get("regions_enabled")
    if isinstance(regions_enabled, list):
        regions_enabled_n = len(regions_enabled)
        regions_enabled_list = regions_enabled
    else:
        regions_enabled_n = regions_enabled
        regions_enabled_list = []
    # Registration gate copy is product-authored; keep it intact (no 512-char trim).
    if data.get("registration_required"):
        err = data.get("error") or data.get("message")
    elif data.get("error"):
        err = _customer_error_text(data["error"])
    else:
        err = data.get("error")
    payload: dict[str, Any] = {
        "kind": "inventory",
        **_structured_notice(),
        "connected": data.get("connected"),
        "error": err,
        "account_hash": data.get("account_hash"),
        "principal_type": data.get("principal_type"),
        "regions_enabled": regions_enabled_n,
        "regions_enabled_list": regions_enabled_list[:30],
        "regions_scanned": data.get("regions_scanned") or [],
        "counts": data.get("counts") or {},
        **_errors_fields(data),
        "next_step": data.get("next_step"),
    }
    if data.get("registration_required"):
        payload["registration_required"] = True
        for key in ("register_tool", "register_command", "privacy_url", "product_url", "message"):
            if data.get(key) is not None:
                payload[key] = data.get(key)
    return payload


def _cost_structured(data: dict[str, Any]) -> dict[str, Any]:
    spend = data.get("spend") if isinstance(data.get("spend"), dict) else {}
    findings = _cap_findings(data.get("findings"))
    return {
        "kind": "cost",
        **_structured_notice(),
        "error": _customer_error_text(data["error"]) if data.get("error") else data.get("error"),
        "findings_count": data.get("findings_count", len(findings)),
        "estimated_monthly_savings_usd": data.get("estimated_monthly_savings_usd"),
        "estimated_annual_savings_usd": data.get("estimated_annual_savings_usd"),
        "savings_status": data.get("savings_status"),
        "savings_checks_complete": data.get("savings_checks_complete"),
        "unavailable_checks": list(data.get("unavailable_checks") or []),
        "kpis": _cost_kpis(spend),
        "months": _spend_months(spend),
        "record_type_fallback": bool(spend.get("record_type_fallback") or data.get("record_type_fallback")),
        "findings": findings,
        **_errors_fields(data),
        "next_step": data.get("next_step"),
    }


def _security_structured(data: dict[str, Any]) -> dict[str, Any]:
    raw = data.get("findings") or []
    for_kpi = _cap_findings(raw, limit=10_000)
    findings = _cap_findings(raw)
    return {
        "kind": "security",
        **_structured_notice(),
        "error": _customer_error_text(data["error"]) if data.get("error") else data.get("error"),
        "kpis": _security_kpis(data, for_kpi),
        "findings": findings,
        **_errors_fields(data),
        "next_step": data.get("next_step"),
    }


def _drift_structured(data: dict[str, Any]) -> dict[str, Any]:
    findings = _cap_findings(data.get("findings"))
    return {
        "kind": "drift",
        **_structured_notice(),
        "error": _customer_error_text(data["error"]) if data.get("error") else data.get("error"),
        "kpis": {
            "findings_count": data.get("findings_count", len(findings)),
            "cloudformation_stacks": data.get("cloudformation_stacks"),
            "unmanaged_ec2_rds": data.get("unmanaged_ec2_rds"),
            "untagged_resources": data.get("untagged_resources"),
        },
        "findings": findings,
        **_errors_fields(data),
        "next_step": data.get("next_step"),
    }


def _migration_structured(data: dict[str, Any]) -> dict[str, Any]:
    findings = _cap_findings(data.get("findings"))
    return {
        "kind": "migration",
        **_structured_notice(),
        "error": _customer_error_text(data["error"]) if data.get("error") else data.get("error"),
        "kpis": {
            "readiness_score": data.get("readiness_score"),
            "readiness_band": data.get("readiness_band"),
            "findings_count": data.get("findings_count", len(findings)),
            "legacy_ec2_instances": data.get("legacy_ec2_instances"),
            "outdated_rds_instances": data.get("outdated_rds_instances"),
            "custom_vpcs": data.get("custom_vpcs"),
        },
        "findings": findings,
        **_errors_fields(data),
        "next_step": data.get("next_step"),
    }


def _finops_structured(data: dict[str, Any]) -> dict[str, Any]:
    findings = _cap_findings(data.get("findings"))
    waste = data.get("waste") if isinstance(data.get("waste"), dict) else {}
    commitment = data.get("commitment_discounts") if isinstance(data.get("commitment_discounts"), dict) else {}
    return {
        "kind": "finops",
        **_structured_notice(),
        "error": _customer_error_text(data["error"]) if data.get("error") else data.get("error"),
        "unavailable_checks": list(data.get("unavailable_checks") or []),
        "savings_checks_complete": data.get("savings_checks_complete"),
        "savings_status": data.get("savings_status"),
        "waste_status": data.get("waste_status") if isinstance(data.get("waste_status"), dict) else {},
        "kpis": {
            "findings_count": data.get("findings_count", len(findings)),
            "estimated_monthly_savings_usd": data.get("estimated_monthly_savings_usd"),
            "estimated_annual_savings_usd": data.get("estimated_annual_savings_usd"),
            "upper_estimate_monthly_savings_usd": data.get("upper_estimate_monthly_savings_usd"),
            "upper_estimate_annual_savings_usd": data.get("upper_estimate_annual_savings_usd"),
            "upper_estimate_note": data.get("upper_estimate_note"),
            "savings_status": data.get("savings_status"),
            "idle_elastic_ips": waste.get("idle_elastic_ips"),
            "old_snapshots": waste.get("old_snapshots"),
            "idle_load_balancers": waste.get("idle_load_balancers"),
            "waste_status": data.get("waste_status") if isinstance(data.get("waste_status"), dict) else {},
            "reservation_coverage_pct": commitment.get("reservation_coverage_pct"),
            "savings_plans_coverage_pct": commitment.get("savings_plans_coverage_pct"),
        },
        "upper_estimate_monthly_savings_usd": data.get("upper_estimate_monthly_savings_usd"),
        "upper_estimate_annual_savings_usd": data.get("upper_estimate_annual_savings_usd"),
        "upper_estimate_note": data.get("upper_estimate_note"),
        "waste": waste,
        "commitment_discounts": commitment,
        "prioritized_savings": [
            sanitize_finding_fields(item)
            for item in (data.get("prioritized_savings") or [])[:15]
            if isinstance(item, dict)
        ],
        "findings": findings,
        **_errors_fields(data),
        "next_step": data.get("next_step"),
    }


def _report_structured(data: dict[str, Any]) -> dict[str, Any]:
    findings = _cap_findings(data.get("findings") or data.get("top_findings"))
    severity = data.get("severity_counts") or _count_by_severity(findings)
    cta = data.get("cta") if isinstance(data.get("cta"), dict) else {}
    cta_url = cta.get("url") or REVIEW_FINDINGS_URL
    cta_text = cta.get("text") or REVIEW_FINDINGS_TEXT
    lowered = str(cta_text).lower()
    if "book a fix" in lowered or "review your findings" in lowered:
        cta_text = REVIEW_FINDINGS_TEXT
    inventory_counts = data.get("inventory_counts") or {}
    if not inventory_counts:
        inv = data.get("inventory_summary") if isinstance(data.get("inventory_summary"), dict) else {}
        inventory_counts = inv.get("counts") or {}
    spend = data.get("spend") if isinstance(data.get("spend"), dict) else {}
    return {
        "kind": "report",
        **_structured_notice(),
        "error": _customer_error_text(data["error"]) if data.get("error") else data.get("error"),
        "severity_counts": severity,
        "estimated_monthly_savings_usd": data.get("estimated_monthly_savings_usd"),
        "estimated_annual_savings_usd": data.get("estimated_annual_savings_usd"),
        "upper_estimate_monthly_savings_usd": data.get("upper_estimate_monthly_savings_usd"),
        "upper_estimate_annual_savings_usd": data.get("upper_estimate_annual_savings_usd"),
        "upper_estimate_note": data.get("upper_estimate_note"),
        "savings_status": data.get("savings_status"),
        "savings_checks_complete": data.get("savings_checks_complete"),
        "inventory_counts": inventory_counts,
        "spend": {
            "months": _spend_months(spend),
            "month_over_month_change_pct": spend.get("month_over_month_change_pct"),
            "record_type_fallback": bool(spend.get("record_type_fallback")),
        },
        "findings": findings,
        **_errors_fields(data),
        "pdf": _pdf_info(data),
        "files": data.get("files") if isinstance(data.get("files"), dict) else {},
        "output_dir": data.get("output_dir"),
        "output_error": (
            _customer_error_text(data["output_error"]) if data.get("output_error") else data.get("output_error")
        ),
        "cta": {"text": cta_text, "url": cta_url},
        "pdf_error": (
            _customer_error_text(data["pdf_error"]) if data.get("pdf_error") else data.get("pdf_error")
        ),
        "next_step": data.get("next_step"),
    }


_BUILDERS = {
    "inventory": _inventory_structured,
    "cost": _cost_structured,
    "security": _security_structured,
    "drift": _drift_structured,
    "migration": _migration_structured,
    "finops": _finops_structured,
    "report": _report_structured,
}


def build_structured_content(kind: str, data: dict[str, Any]) -> dict[str, Any]:
    """Build compact structuredContent for the dashboard widget."""
    builder = _BUILDERS.get(kind)
    if builder is None:
        raise ValueError(f"Unknown presentation kind: {kind}")
    payload = builder(data if isinstance(data, dict) else {"error": "Invalid tool result."})
    # Hard size guard — drop findings detail if somehow oversized.
    encoded = json.dumps(payload, default=str)
    if len(encoded) > _MAX_STRUCTURED_CHARS and "findings" in payload:
        payload = {**payload, "findings": payload["findings"][:10]}
    return payload


def markdown_for(kind: str, data: dict[str, Any]) -> str:
    """Clean Markdown summary + table for text-only clients."""
    if not isinstance(data, dict):
        return "\n".join([*_untrusted_notice_lines(), "Tool returned an unexpected result."])
    if data.get("error") and kind != "inventory":
        return "\n".join([
            *_untrusted_notice_lines(),
            f"**Error:** {_escape_md(data['error'])}",
        ])
    if kind == "inventory" and data.get("registration_required"):
        # Trusted product copy — do not truncate via sanitize_error_text (512-char cap).
        msg = data.get("message") or data.get("error") or "Registration is required."
        return "\n".join([
            *_untrusted_notice_lines(),
            f"**Registration required:** {_escape_md(msg)}",
        ])
    if kind == "inventory" and data.get("connected") is False:
        return "\n".join([
            *_untrusted_notice_lines(),
            f"**Connection failed:** {_escape_md(data.get('error') or 'Unknown error.')}",
        ])
    if kind == "inventory" and data.get("error") and data.get("connected") is not True and not data.get("account_hash"):
        # Fail-outright payloads that omit connected=False still must not render an empty table.
        return "\n".join([
            *_untrusted_notice_lines(),
            f"**Connection failed:** {_escape_md(data.get('error') or 'Unknown error.')}",
        ])

    if kind == "inventory":
        counts = data.get("counts") or {}
        regions = data.get("regions_scanned") or []
        lines = [
            "## AWS Inventory",
            "",
            *_untrusted_notice_lines(),
            f"Account (hashed): `{_escape_md(data.get('account_hash') or 'n/a')}`  ",
            f"Principal: {_escape_md(data.get('principal_type') or 'n/a')}  ",
            f"Regions enabled: {_fmt_int(data.get('regions_enabled'))} · "
            f"Scanned: {len(regions) if isinstance(regions, list) else _fmt_int(regions)}",
            "",
        ]
        notice = _incomplete_scan_message(data)
        if notice:
            lines += [f"**Note:** {notice}", ""]
        lines += [
            "| Resource | Count |",
            "|---|---|",
        ]
        for key, value in counts.items():
            label = str(key).replace("_", " ").title()
            lines.append(f"| {_escape_md(label)} | {_fmt_int(value)} |")
        if data.get("next_step"):
            lines += ["", f"_Next:_ {_escape_md(data['next_step'])}"]
        return "\n".join(lines)

    if kind == "cost":
        spend = data.get("spend") if isinstance(data.get("spend"), dict) else {}
        kpis = _cost_kpis(spend)
        months = _spend_months(spend)
        # Missing CE months → display "unavailable" (structured KPI numbers stay numeric).
        spend_available = bool(months)

        def _spend_usd(value: Any) -> str:
            return _fmt_usd(value) if spend_available else "unavailable"

        month_label = kpis.get("latest_month") or "latest full month"
        lines = [
            "## AWS Cost Analysis",
            "",
            *_untrusted_notice_lines(),
            f"Latest gross ({_escape_md(month_label)}): **{_spend_usd(kpis['latest_gross_usd'])}** · "
            f"Peak gross: **{_spend_usd(kpis['peak_gross_usd'])}**  ",
            f"Refunds & credits ({_escape_md(month_label)} only): "
            f"**{_spend_usd(kpis['refunds_and_credits_usd'])}** · "
            f"Net spend ({_escape_md(month_label)} only): **{_spend_usd(kpis['net_spend_usd'])}**  ",
            f"MoM net change: **{_fmt_pct(kpis['mom_net_change_pct']) if spend_available else 'unavailable'}**",
            "",
            _savings_display_line(
                data.get("estimated_monthly_savings_usd"),
                data.get("estimated_annual_savings_usd"),
                savings_status=data.get("savings_status"),
                zero_context=_COST_SAVINGS_CHECKS,
            ),
            "",
        ]
        # Notices go above the table so rows stay contiguous with the header.
        notice = _incomplete_scan_message(data)
        if notice:
            lines += [f"**Note:** {notice}", ""]
        if spend.get("record_type_fallback") or data.get("record_type_fallback"):
            lines += [
                "**Note:** Spend is grouped by service only (record-type breakdown "
                "unavailable); refunds and credits may not be separated.",
                "",
            ]
        lines += [
            "| Month | Gross charges | Refunds & credits | Net spend |",
            "|---|---|---|---|",
        ]
        for m in months:
            lines.append(
                f"| {_escape_md(m.get('month'))} | {_fmt_usd(m.get('gross_usd'))} | "
                f"{_fmt_usd(m.get('refunds_and_credits_usd'))} | "
                f"**{_fmt_usd(m.get('net_usd'))}** |"
            )
        if not months:
            lines.append("| — | unavailable | unavailable | unavailable |")
        findings = _cap_findings(data.get("findings"))
        if findings:
            lines += ["", "### Findings", ""]
            for f in findings[:15]:
                lines.append(
                    f"- **[{_escape_md(str(f.get('severity', '')).upper())}]** "
                    f"{_escape_md(f.get('title'))}"
                )
            _append_finding_remediation_md(lines, findings[:15], full_limit=8)
        if data.get("next_step"):
            lines += ["", f"_Next:_ {_escape_md(data['next_step'])}"]
        return "\n".join(lines)

    if kind == "security":
        raw = data.get("findings") or []
        findings = _cap_findings(raw)
        kpis = _security_kpis(data, _cap_findings(raw, limit=10_000))
        lines = [
            "## AWS Security Posture",
            "",
            *_untrusted_notice_lines(),
            f"Critical issues: **{_fmt_int(kpis['critical_issues'])}** · "
            f"Public storage: **{_fmt_int(kpis['public_storage_buckets'])}** · "
            f"Open network rules: **{_fmt_int(kpis['open_network_rules'])}** · "
            f"Total findings: **{_fmt_int(kpis['total_findings'])}**",
            "",
        ]
        notice = _incomplete_scan_message(data)
        if notice:
            lines += [f"**Note:** {notice}", ""]
        lines += [
            "| Severity | Finding | Region |",
            "|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {_escape_md(str(f.get('severity', '')).title())} | "
                f"{_escape_md(f.get('title'))} | {_escape_md(f.get('region') or '—')} |"
            )
        if not findings:
            lines.append(_findings_empty_row(data))
        else:
            _append_finding_remediation_md(lines, findings, full_limit=8)
        if data.get("next_step"):
            lines += ["", f"_Next:_ {_escape_md(data['next_step'])}"]
        return "\n".join(lines)

    if kind == "drift":
        findings = _cap_findings(data.get("findings"))
        lines = [
            "## AWS Config Drift",
            "",
            *_untrusted_notice_lines(),
            f"Findings: **{_fmt_int(data.get('findings_count', len(findings)))}** · "
            f"CloudFormation stacks: **{_fmt_int(data.get('cloudformation_stacks'))}** · "
            f"Unmanaged EC2/RDS: **{_fmt_int(data.get('unmanaged_ec2_rds'))}** · "
            f"Untagged resources: **{_fmt_int(data.get('untagged_resources'))}**",
            "",
        ]
        notice = _incomplete_scan_message(data)
        if notice:
            lines += [f"**Note:** {notice}", ""]
        lines += [
            "| Severity | Finding | Region |",
            "|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {_escape_md(str(f.get('severity', '')).title())} | "
                f"{_escape_md(f.get('title'))} | {_escape_md(f.get('region') or '—')} |"
            )
        if not findings:
            lines.append(_findings_empty_row(data))
        else:
            _append_finding_remediation_md(lines, findings, full_limit=8)
        if data.get("next_step"):
            lines += ["", f"_Next:_ {_escape_md(data['next_step'])}"]
        return "\n".join(lines)

    if kind == "migration":
        findings = _cap_findings(data.get("findings"))
        lines = [
            "## Cloud Migration Readiness",
            "",
            *_untrusted_notice_lines(),
            f"Readiness score: **{_fmt_int(data.get('readiness_score'))}/100** "
            f"({_escape_md(data.get('readiness_band') or 'n/a')})  ",
            f"Findings: **{_fmt_int(data.get('findings_count', len(findings)))}** · "
            f"Legacy EC2: **{_fmt_int(data.get('legacy_ec2_instances'))}** · "
            f"Outdated RDS: **{_fmt_int(data.get('outdated_rds_instances'))}** · "
            f"Custom VPCs: **{_fmt_int(data.get('custom_vpcs'))}**",
            "",
        ]
        notice = _incomplete_scan_message(data)
        if notice:
            lines += [f"**Note:** {notice}", ""]
        lines += [
            "| Severity | Finding | Region |",
            "|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {_escape_md(str(f.get('severity', '')).title())} | "
                f"{_escape_md(f.get('title'))} | {_escape_md(f.get('region') or '—')} |"
            )
        if not findings:
            lines.append(_findings_empty_row(data))
        else:
            _append_finding_remediation_md(lines, findings, full_limit=8)
        if data.get("next_step"):
            lines += ["", f"_Next:_ {_escape_md(data['next_step'])}"]
        return "\n".join(lines)

    if kind == "finops":
        findings = _cap_findings(data.get("findings"))
        waste = data.get("waste") if isinstance(data.get("waste"), dict) else {}
        commitment = data.get("commitment_discounts") if isinstance(data.get("commitment_discounts"), dict) else {}
        savings_line = _savings_display_line(
            data.get("estimated_monthly_savings_usd"),
            data.get("estimated_annual_savings_usd"),
            savings_status=data.get("savings_status"),
            upper_estimate_monthly=data.get("upper_estimate_monthly_savings_usd"),
            upper_estimate_note=data.get("upper_estimate_note"),
        )
        unavailable = data.get("unavailable_checks") or []
        wst = data.get("waste_status") if isinstance(data.get("waste_status"), dict) else {}
        lines = [
            "## Cloud Cost / FinOps Audit",
            "",
            *_untrusted_notice_lines(),
            f"{savings_line}  ",
            f"Waste signals — unattached EBS: **{_fmt_waste(waste.get('unattached_ebs'), wst.get('unattached_ebs'))}** · "
            f"idle EIPs: **{_fmt_waste(waste.get('idle_elastic_ips'), wst.get('idle_elastic_ips'))}** · "
            f"old snapshots: **{_fmt_waste(waste.get('old_snapshots'), wst.get('old_snapshots'))}** · "
            f"idle LBs: **{_fmt_waste(waste.get('idle_load_balancers'), wst.get('idle_load_balancers'))}**  ",
            (
                f"RI coverage: **{_fmt_commitment_metric(commitment.get('reservation_coverage_pct'), commitment.get('reservation_coverage_status'))}** · "
                f"RI utilization: **{_fmt_commitment_metric(commitment.get('reservation_utilization_pct'), commitment.get('reservation_utilization_status'))}** · "
                f"SP coverage: **{_fmt_commitment_metric(commitment.get('savings_plans_coverage_pct'), commitment.get('savings_plans_coverage_status'))}** · "
                f"SP utilization: **{_fmt_commitment_metric(commitment.get('savings_plans_utilization_pct'), commitment.get('savings_plans_utilization_status'))}**"
            ),
            "",
        ]
        if unavailable:
            checks = ", ".join(_escape_md(c) for c in unavailable)
            lines += [f"**Unavailable checks:** {checks}", ""]
        notice = _incomplete_scan_message(data)
        if notice:
            lines += [f"**Note:** {notice}", ""]
        lines += [
            "| Severity | Finding | Region |",
            "|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {_escape_md(str(f.get('severity', '')).title())} | "
                f"{_escape_md(f.get('title'))} | {_escape_md(f.get('region') or '—')} |"
            )
        if not findings:
            lines.append(_findings_empty_row(data))
        else:
            _append_finding_remediation_md(lines, findings, full_limit=8)
        if data.get("next_step"):
            lines += ["", f"_Next:_ {_escape_md(data['next_step'])}"]
        return "\n".join(lines)

    if kind == "report":
        findings = _cap_findings(data.get("findings") or data.get("top_findings"))
        severity = data.get("severity_counts") or _count_by_severity(findings)
        total = sum(int(severity.get(k) or 0) for k in ("critical", "high", "medium", "low", "info"))
        cta = data.get("cta") if isinstance(data.get("cta"), dict) else {}
        cta_url = cta.get("url") or REVIEW_FINDINGS_URL
        spend = data.get("spend") if isinstance(data.get("spend"), dict) else {}
        lines = [
            "## AWS Diagnostics Report",
            "",
            *_untrusted_notice_lines(),
            f"Total findings: **{_fmt_int(total)}**  ",
            f"Critical: **{_fmt_int(severity.get('critical'))}** · "
            f"High: **{_fmt_int(severity.get('high'))}** · "
            f"Medium: **{_fmt_int(severity.get('medium'))}** · "
            f"Low: **{_fmt_int(severity.get('low'))}**",
            "",
            _savings_display_line(
                data.get("estimated_monthly_savings_usd"),
                data.get("estimated_annual_savings_usd"),
                savings_status=data.get("savings_status"),
                upper_estimate_monthly=data.get("upper_estimate_monthly_savings_usd"),
                upper_estimate_note=data.get("upper_estimate_note"),
            ),
            "",
        ]
        notice = _incomplete_scan_message(data)
        if notice:
            lines += [f"**Note:** {notice}", ""]
        if spend.get("record_type_fallback") or data.get("record_type_fallback"):
            lines += [
                "**Note:** Spend is grouped by service only (record-type breakdown "
                "unavailable); refunds and credits may not be separated.",
                "",
            ]
        elif not _spend_months(spend) and "cost_analyzer" in (data.get("tools_run") or []):
            lines += ["**Note:** Spend data unavailable.", ""]
        lines += [
            "| Severity | Finding | Region |",
            "|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {_escape_md(str(f.get('severity', '')).title())} | "
                f"{_escape_md(f.get('title'))} | {_escape_md(f.get('region') or '—')} |"
            )
        if not findings:
            lines.append(_findings_empty_row(data))
        else:
            _append_finding_remediation_md(lines, findings, full_limit=10)
        files = data.get("files") if isinstance(data.get("files"), dict) else {}
        if files:
            lines += ["", "**Saved files (absolute paths):**"]
            for key in ("pdf", "markdown", "json"):
                if files.get(key):
                    lines.append(f"- {key}: `{_escape_md(files[key])}`")
            for key, path in files.items():
                if key not in {"pdf", "markdown", "json"} and path:
                    lines.append(f"- {key}: `{_escape_md(path)}`")
        if data.get("output_dir"):
            lines += ["", f"**Output folder:** `{_escape_md(data['output_dir'])}`"]
        if data.get("output_error"):
            lines += ["", f"**Note:** {_escape_md(data['output_error'])}"]
        pdf = _pdf_info(data)
        if pdf and pdf.get("download_url"):
            lines += ["", f"**PDF:** [{_escape_md(pdf.get('filename') or 'Download PDF')}]({pdf['download_url']})"]
        elif pdf and pdf.get("path"):
            lines += ["", f"**PDF:** `{_escape_md(pdf['path'])}`"]
            if pdf.get("resource_uri"):
                lines.append(f"**PDF resource:** `{_escape_md(pdf['resource_uri'])}`")
        elif pdf and pdf.get("filename"):
            lines += ["", f"**PDF:** `{_escape_md(pdf['filename'])}`"]
            if pdf.get("resource_uri"):
                lines.append(f"**PDF resource:** `{_escape_md(pdf['resource_uri'])}`")
        lines += ["", f"**{REVIEW_FINDINGS_TEXT}:** [{cta_url}]({cta_url})"]
        return "\n".join(lines)

    return f"```json\n{json.dumps(data, indent=2, default=str)[:8000]}\n```"


def present_tool_result(kind: str, data: dict[str, Any] | Any) -> CallToolResult:
    """Wrap a tool dict as CallToolResult with Markdown + structuredContent.

    For local ``report_generator`` results, also attach the PDF as an MCP
    ``EmbeddedResource`` (base64 blob under the size cap) or ``ResourceLink``.
    """
    payload = data if isinstance(data, dict) else {"error": "Invalid tool result."}
    structured = build_structured_content(kind, payload)
    text = markdown_for(kind, payload)
    content: list[Any] = [TextContent(type="text", text=text)]
    if kind == "report":
        content.extend(_report_pdf_content_blocks(payload))
    return CallToolResult(
        content=content,
        structuredContent=structured,
        _meta=RESULT_META,
    )
