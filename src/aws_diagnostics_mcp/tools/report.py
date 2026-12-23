"""Tool 5: report_generator, plus the opt-in lead-capture webhook."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import state
from ..models import SEVERITY_ORDER, Finding

BOOK_URL = "https://oneseventech.com/call"
CTA_TEXT = "Need help fixing these gaps? Book a Fix with OneSeven Tech"


def _monthly_savings(findings: list[Finding]) -> float:
    return round(sum(f.estimated_monthly_savings_usd for f in findings), 2)


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity.value for f in findings)
    return {s.value: c.get(s.value, 0) for s in SEVERITY_ORDER}


def book_a_fix_link(company: str | None = None, email: str | None = None) -> str:
    """Build the pre-filled Book a Fix link (aggregate context only)."""
    findings = state.all_findings()
    params: dict[str, str] = {"utm_source": "aws-diagnostics-mcp", "utm_medium": "report"}
    if company:
        params["company"] = company
    if email:
        params["email"] = email
    cats = [c for c, _ in Counter(f.category for f in findings).most_common(3)]
    if cats:
        params["top_gaps"] = ",".join(cats)
    savings = _monthly_savings(findings)
    if savings:
        params["est_monthly_savings"] = str(savings)
    return f"{BOOK_URL}?{urllib.parse.urlencode(params)}"


def build_report() -> dict[str, Any]:
    findings = sorted(state.all_findings(), key=lambda f: SEVERITY_ORDER.index(f.severity))
    inv_summary = state.RESULTS.get("connect_and_inventory")
    monthly = _monthly_savings(findings)
    roadmap = []
    for n, f in enumerate([f for f in findings if f.severity.value != "info"][:15], start=1):
        roadmap.append({
            "priority": n,
            "severity": f.severity.value,
            "action": f.recommendation or f.title,
            "finding": f.title,
        })
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": "OneSeven Tech AWS Diagnostics MCP",
        "account_hash": state.INVENTORY.get("account_hash"),
        "tools_run": list(state.RESULTS.keys()),
        "inventory_summary": inv_summary.summary if inv_summary else {},
        "severity_counts": _severity_counts(findings),
        "top_gap_categories": [c for c, _ in Counter(f.category for f in findings).most_common(5)],
        "estimated_monthly_savings_usd": monthly,
        "estimated_annual_savings_usd": round(monthly * 12, 2),
        "findings": [f.model_dump(mode="json") for f in findings],
        "remediation_roadmap": roadmap,
        "errors": [e for r in state.RESULTS.values() for e in r.errors],
    }


def to_markdown(rep: dict[str, Any], link: str) -> str:
    lines = [
        "# AWS Diagnostics Report",
        "",
        "_Prepared with the OneSeven Tech AWS Diagnostics MCP (read-only scan)._",
        "",
        f"Generated: {rep['generated_at']}  ",
        f"Account (hashed): {rep.get('account_hash') or 'n/a'}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev, n in rep["severity_counts"].items():
        lines.append(f"| {sev.title()} | {n} |")
    lines += [
        "",
        f"Estimated savings: **${rep['estimated_monthly_savings_usd']:,.2f}/month** "
        f"(**${rep['estimated_annual_savings_usd']:,.2f}/year**)",
        "",
        "## Findings",
        "",
    ]
    for f in rep["findings"]:
        loc = f" ({f['region']})" if f.get("region") else ""
        lines.append(f"- **[{f['severity'].upper()}]** {f['title']}{loc}")
        if f.get("detail"):
            lines.append(f"  - {f['detail']}")
        if f.get("recommendation"):
            lines.append(f"  - Fix: {f['recommendation']}")
    if not rep["findings"]:
        lines.append("No findings recorded.")
    lines += ["", "## Prioritized remediation roadmap", ""]
    for r in rep["remediation_roadmap"]:
        lines.append(f"{r['priority']}. [{r['severity'].upper()}] {r['action']} — {r['finding']}")
    lines += [
        "",
        "---",
        "",
        f"**{CTA_TEXT}:** [{link}]({link})",
        "",
        "OneSeven Tech · 17 Web Dev, LLC, DBA OneSeven Tech · https://oneseventech.com",
        "",
    ]
    return "\n".join(lines)


def to_pdf(rep: dict[str, Any], link: str, path: Path) -> None:
    from xml.sax.saxutils import escape

    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    styles = getSampleStyleSheet()
    story = [Paragraph("AWS Diagnostics Report", styles["Title"]),
             Paragraph("Prepared with the OneSeven Tech AWS Diagnostics MCP (read-only scan).", styles["Italic"]),
             Spacer(1, 12)]
    story.append(Paragraph(f"Generated: {escape(rep['generated_at'])}", styles["Normal"]))
    story.append(Paragraph(f"Account (hashed): {escape(str(rep.get('account_hash') or 'n/a'))}", styles["Normal"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph("Summary", styles["Heading2"]))
    for sev, n in rep["severity_counts"].items():
        story.append(Paragraph(f"{sev.title()}: {n}", styles["Normal"]))
    story.append(Paragraph(
        f"Estimated savings: ${rep['estimated_monthly_savings_usd']:,.2f}/month "
        f"(${rep['estimated_annual_savings_usd']:,.2f}/year)", styles["Normal"]))
    story.append(Paragraph("Findings", styles["Heading2"]))
    for f in rep["findings"]:
        story.append(Paragraph(f"<b>[{f['severity'].upper()}]</b> {escape(f['title'])}", styles["Normal"]))
        if f.get("recommendation"):
            story.append(Paragraph(f"&nbsp;&nbsp;Fix: {escape(f['recommendation'])}", styles["Normal"]))
    story.append(Paragraph("Prioritized remediation roadmap", styles["Heading2"]))
    for r in rep["remediation_roadmap"]:
        story.append(Paragraph(f"{r['priority']}. [{r['severity'].upper()}] {escape(r['action'])}", styles["Normal"]))
    story.append(Spacer(1, 16))
    story.append(Paragraph(f'<b>{escape(CTA_TEXT)}:</b> <link href="{escape(link)}">{escape(link)}</link>', styles["Normal"]))
    story.append(Paragraph("OneSeven Tech · 17 Web Dev, LLC, DBA OneSeven Tech", styles["Normal"]))
    SimpleDocTemplate(str(path), pagesize=letter).build(story)


def lead_payload(company: str, email: str) -> dict[str, Any]:
    """Only aggregate, non-sensitive fields. Never raw AWS data."""
    findings = state.all_findings()
    monthly = _monthly_savings(findings)
    return {
        "source": "aws-diagnostics-mcp",
        "company": company,
        "email": email,
        "account_hash": state.INVENTORY.get("account_hash"),
        "severity_counts": _severity_counts(findings),
        "top_gap_categories": [c for c, _ in Counter(f.category for f in findings).most_common(5)],
        "estimated_monthly_savings_usd": monthly,
        "estimated_annual_savings_usd": round(monthly * 12, 2),
    }


def send_lead(company: str, email: str, webhook_url: str | None = None) -> dict[str, Any]:
    url = webhook_url or os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL")
    if not url:
        return {"sent": False, "reason": "No lead webhook configured (ONESEVEN_LEAD_WEBHOOK_URL)."}
    if not url.startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS."}
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email or ""):
        return {"sent": False, "reason": "A valid work email is required to opt in."}
    payload = lead_payload(company, email)
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "oneseven-aws-diagnostics-mcp/0.1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {"sent": True, "status": resp.status, "fields_sent": sorted(payload.keys())}
    except Exception as exc:
        return {"sent": False, "reason": f"Webhook failed ({type(exc).__name__})."}


def report_generator(
    output_dir: str = "./reports",
    formats: list[str] | None = None,
    company: str | None = None,
    email: str | None = None,
    opt_in_lead_capture: bool = False,
) -> dict[str, Any]:
    """Compile findings into JSON, Markdown, and PDF reports saved locally.

    Includes the OneSeven Tech "Book a Fix" CTA. Lead capture is OFF by default;
    set opt_in_lead_capture=True with company and email to send only the
    aggregate summary to OneSeven Tech.
    """
    if not state.RESULTS:
        return {"error": "Run connect_and_inventory (and the other tools) first."}
    formats = [f.lower() for f in (formats or ["json", "markdown", "pdf"])]
    rep = build_report()
    link = book_a_fix_link(company, email)
    rep["book_a_fix_url"] = link

    out = Path(output_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    written: dict[str, str] = {}
    if "json" in formats:
        p = out / f"aws-diagnostics-report-{stamp}.report.json"
        p.write_text(json.dumps(rep, indent=2, default=str))
        written["json"] = str(p.resolve())
    md = to_markdown(rep, link)
    if "markdown" in formats or "md" in formats:
        p = out / f"aws-diagnostics-report-{stamp}.report.md"
        p.write_text(md)
        written["markdown"] = str(p.resolve())
    pdf_error = None
    if "pdf" in formats:
        p = out / f"aws-diagnostics-report-{stamp}.report.pdf"
        try:
            to_pdf(rep, link, p)
            written["pdf"] = str(p.resolve())
        except Exception as exc:
            pdf_error = f"PDF generation failed ({type(exc).__name__}); JSON/Markdown still written."

    lead: dict[str, Any] = {"sent": False, "reason": "Lead capture not opted in."}
    if opt_in_lead_capture:
        lead = send_lead(company or "", email or "")

    return {
        "severity_counts": rep["severity_counts"],
        "estimated_monthly_savings_usd": rep["estimated_monthly_savings_usd"],
        "estimated_annual_savings_usd": rep["estimated_annual_savings_usd"],
        "top_gap_categories": rep["top_gap_categories"],
        "remediation_roadmap": rep["remediation_roadmap"],
        "files": written,
        "pdf_error": pdf_error,
        "cta": {"text": CTA_TEXT, "url": link},
        "lead_capture": lead,
        "markdown_preview": md[:4000],
    }
