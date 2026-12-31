"""OneSeven Tech branded PDF reports (ReportLab).

``build_pdf`` renders the 1–2 page **executive brief** for leadership sharing
(headline verdict, grade, top risks, estimated monthly waste, priority actions,
CTA). ``build_detailed_pdf`` keeps the multi-page engineer diagnostic.

Light-mode pages (white #FFFFFF, subtle #F7F8FA card tint, #E5E7EB borders,
charcoal headings, slate body text) with the OneSeven Tech Capabilities Deck
2026 accents: the cover header and "Book a call to fix the findings" CTA card
keep the deck's near-black #010101 / #141414 surfaces with the white "ost"
wordmark, periwinkle #6C80FC and mint #60F4D0. Logo assets live in ../assets.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..untrusted import (
    UNTRUSTED_DATA_NOTICE,
    format_untrusted_for_html,
    format_untrusted_plain,
)

ASSETS = Path(__file__).resolve().parent.parent / "assets"

# Deck palette
BG = "#FFFFFF"          # page background (light mode)
DARK = "#010101"        # deck near-black: cover header
NAVY = "#141414"        # deck charcoal: table headers, CTA card
NAVY_2 = "#1C1C1E"      # decorative glow on dark surfaces
NAVY_3 = "#26262A"      # decorative glow on dark surfaces
ACCENT = "#6C80FC"      # periwinkle accent (deck)
ACCENT_SOFT = "#B7BEE7" # light periwinkle (on dark surfaces)
ACCENT_DARK = "#4F63E0" # periwinkle darkened for text on light surfaces
MINT = "#60F4D0"        # mint highlight (deck)
INK = "#0F1117"         # headings / primary text
BODY = "#374151"        # body text
MUTED = "#4B5563"       # secondary text
LINE = "#E5E7EB"        # borders / dividers
SURFACE = "#F7F8FA"     # card fill
SURFACE_2 = "#F1F2F5"   # raised badge fill
ZEBRA = "#FBFBFC"       # alternate table row
WHITE = "#FFFFFF"

# Severity colors tuned for dark surfaces (light text on tinted dark fills)


SEVERITY_STYLE = {
    "critical": {"label": "Critical", "fg": "#B42318", "bg": "#FEE4E2", "bar": "#D92D20", "group": "#FEF3F2"},
    "high": {"label": "High", "fg": "#B93815", "bg": "#FFE6D5", "bar": "#F97316", "group": "#FFF4ED"},
    "medium": {"label": "Medium", "fg": "#854A0E", "bg": "#FEF0C7", "bar": "#E0B13A", "group": "#FFFAEB"},
    "low": {"label": "Low", "fg": "#344054", "bg": "#E4E7EC", "bar": "#64748B", "group": "#F2F4F7"},
    "info": {"label": "Info", "fg": "#344054", "bg": "#E4E7EC", "bar": "#94A3B8", "group": "#F2F4F7"},
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

PAGE_W, PAGE_H = 612.0, 792.0
MARGIN_X = 42.0
CONTENT_W = PAGE_W - 2 * MARGIN_X
FOOTER_Y = 30.0

_FONTS: dict[str, str] | None = None


def _fonts() -> dict[str, str]:
    """Register bundled Inter fonts; fall back to Helvetica if unavailable."""
    global _FONTS
    if _FONTS is not None:
        return _FONTS
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfbase.pdfmetrics import registerFontFamily

    names = {"r": "OSTInter", "m": "OSTInter-Medium", "sb": "OSTInter-SemiBold", "b": "OSTInter-Bold"}
    try:
        for key, fname in (("r", "Inter-Regular"), ("m", "Inter-Medium"),
                           ("sb", "Inter-SemiBold"), ("b", "Inter-Bold")):
            pdfmetrics.registerFont(TTFont(names[key], str(ASSETS / f"{fname}.ttf")))
        registerFontFamily("OSTInter", normal=names["r"], bold=names["b"],
                           italic=names["r"], boldItalic=names["b"])
        _FONTS = names
    except Exception:
        _FONTS = {"r": "Helvetica", "m": "Helvetica", "sb": "Helvetica-Bold", "b": "Helvetica-Bold"}
    return _FONTS


def _hex(c: str):
    from reportlab.lib.colors import HexColor
    return HexColor(c)


def _logo(variant: str) -> Path | None:
    p = ASSETS / f"oneseven-logo-{variant}.png"
    return p if p.exists() else None


LOGO_RATIO = 1563 / 3316


def _money(v: float | None, decimals: int = 0) -> str:
    if v is None:
        return "n/a"
    sign = "-" if v < 0 else ""
    return f"{sign}${abs(v):,.{decimals}f}"


def _money_compact(v: float | None) -> str:
    """Format money for KPI values/subtitles with cents (so $14.60 never becomes $15)."""
    if v is None:
        return "n/a"
    try:
        n = float(v)
    except (TypeError, ValueError):
        return "n/a"
    return _money(n, 2)


def _fmt_date(iso: str | None) -> str:
    if not iso:
        return "n/a"
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%B %-d, %Y (UTC)")
    except Exception:
        return str(iso)[:10]


def _month_label(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%b %Y")
    except Exception:
        return iso


def _wrap(text: str, font: str, size: float, width: float) -> list[str]:
    from reportlab.pdfbase import pdfmetrics
    words = str(text).split()
    lines: list[str] = []
    cur = ""
    for w in words:
        trial = f"{cur} {w}".strip()
        if pdfmetrics.stringWidth(trial, font, size) <= width:
            cur = trial
            continue
        if cur:
            lines.append(cur)
        while pdfmetrics.stringWidth(w, font, size) > width and len(w) > 1:
            k = len(w)
            while k > 1 and pdfmetrics.stringWidth(w[:k], font, size) > width:
                k -= 1
            lines.append(w[:k])
            w = w[k:]
        cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


def _spend_months(rep: dict[str, Any]) -> list[dict[str, Any]]:
    spend = rep.get("spend") or {}
    return list(spend.get("months") or [])


def _phases(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    spec = [
        ("Phase 1", "Immediate  ·  next 48 hours", "Contain the critical exposures first.", ("critical",), "#D92D20"),
        ("Phase 2", "This week", "Resolve high-severity risks.", ("high",), "#F97316"),
        ("Phase 3", "30-day hygiene", "Harden medium and low findings and prevent drift.", ("medium", "low"), "#6C80FC"),
    ]
    out = []
    for name, timing, blurb, sevs, color in spec:
        items = [f for f in findings if f.get("severity") in sevs]
        groups: dict[str, dict[str, Any]] = {}
        for f in items:
            action = f.get("recommendation") or f.get("title") or "Review finding"
            g = groups.setdefault(action, {
                "action": action,
                "count": 0,
                "examples": [],
                "why_it_matters": f.get("why_it_matters") or "",
                "fix_steps": list(f.get("fix_steps") or [])[:4],
                "effort": f.get("effort") or "",
                "docs_url": f.get("docs_url") or "",
                "get_help": f.get("get_help") or "",
            })
            g["count"] += 1
            label = f.get("resource") or f.get("title")
            if label and label not in g["examples"]:
                g["examples"].append(label)
            # Prefer the richest remediation already captured for the group.
            if not g.get("fix_steps") and f.get("fix_steps"):
                g["fix_steps"] = list(f.get("fix_steps") or [])[:4]
            if not g.get("why_it_matters") and f.get("why_it_matters"):
                g["why_it_matters"] = f.get("why_it_matters")
        out.append({"name": name, "timing": timing, "blurb": blurb, "color": color,
                    "count": len(items), "groups": list(groups.values())})
    return out


# Plain-English business impact for leadership (category → impact sentence).
BUSINESS_IMPACT = {
    "public_storage": "Public exposure can leak data, trigger regulatory fines, and damage trust.",
    "network_exposure": "Open network paths raise the odds of unauthorized access and ransomware.",
    "identity": "Weak identity controls let attackers take over accounts and escalate privileges.",
    "unencrypted_storage": "Unencrypted data increases breach impact and compliance exposure.",
    "idle_compute": "Idle compute burns budget every month with no business return.",
    "orphaned_storage": "Orphaned storage is pure waste that accumulates quietly on the bill.",
    "oversized_database": "Oversized databases inflate monthly spend without improving outcomes.",
    "spend_trend": "Rising spend without ownership can hide waste and surprise finance.",
    "config_drift": "Drift from intended config creates silent security and reliability gaps.",
    "tagging": "Poor tagging blocks cost ownership and slows incident response.",
    "outdated_runtime": "Unsupported runtimes miss security patches and invite exploit risk.",
    "cost_waste": "Identified waste is money leaving the business every month.",
    "rightsizing": "Rightsizing recovers spend while keeping the needed performance.",
    "commitment_discounts": "Missing commitments leave easy, low-risk savings on the table.",
    "finops_governance": "Weak FinOps governance lets waste and shadow spend grow.",
    "legacy_compute": "Legacy compute raises support cost and slows delivery.",
    "legacy_database": "Legacy databases increase operating cost and change risk.",
    "modernization_opportunity": "Modernization can cut cost and improve resilience together.",
    "network_readiness": "Network gaps can block migration and increase outage risk.",
    "on_prem_blocker": "On-prem blockers delay cloud value and extend dual-running cost.",
}


def _plain_title(title: str | None) -> str:
    text = format_untrusted_plain(title or "")
    for prefix in ("[DEMO] ", "[DEMO]"):
        if text.startswith(prefix):
            text = text[len(prefix):].lstrip()
    return text


# Leadership-facing titles by category (technical IDs stay in the detailed PDF).
LEADERSHIP_TITLE = {
    "public_storage": "Public cloud storage is reachable from the internet",
    "network_exposure": "Network rules allow public access to sensitive systems",
    "identity": "Cloud sign-in lacks multi-factor protection",
    "unencrypted_storage": "Stored data is not encrypted at rest",
    "idle_compute": "Servers are running with little or no useful work",
    "orphaned_storage": "Unused storage volumes are still billing every month",
    "oversized_database": "Database capacity looks larger than the workload needs",
    "spend_trend": "Monthly AWS spend is rising sharply",
    "config_drift": "Live infrastructure has drifted from the intended setup",
    "tagging": "Resources lack ownership tags that finance and ops need",
    "outdated_runtime": "Software runtimes are past support and missing patches",
    "cost_waste": "Cloud spend includes identifiable monthly waste",
    "rightsizing": "Workloads are oversized for what they actually use",
    "commitment_discounts": "Discount commitments are missing easy savings",
    "finops_governance": "Cost ownership and spend controls are weak",
    "legacy_compute": "Legacy compute is raising cost and change risk",
    "legacy_database": "Legacy databases are raising cost and change risk",
    "modernization_opportunity": "Modernization could cut cost and improve resilience",
    "network_readiness": "Network gaps could block migration or raise outage risk",
    "on_prem_blocker": "On-prem blockers are delaying cloud value",
}

LEADERSHIP_ACTION = {
    "public_storage": "Block public access on exposed storage and review who can reach it.",
    "network_exposure": "Limit inbound access to known networks or a VPN — do not leave admin ports open to the world.",
    "identity": "Require multi-factor authentication for root and every console user.",
    "unencrypted_storage": "Encrypt data at rest (new volume or snapshot restore) and turn encryption on by default.",
    "idle_compute": "Stop, downsize, or schedule idle servers so they are not burning budget unused.",
    "orphaned_storage": "Snapshot if needed, then delete unused volumes that are no longer attached.",
    "oversized_database": "Right-size the database class to match real demand, after a short performance check.",
    "spend_trend": "Review the month-over-month spend jump with finance and the service owners.",
    "config_drift": "Reconcile live resources with the intended infrastructure definition.",
    "tagging": "Require Owner and Environment tags so cost and incidents have clear owners.",
    "outdated_runtime": "Upgrade unsupported runtimes onto a supported version and re-test.",
    "cost_waste": "Remove or right-size the waste items FinOps flagged this month.",
    "rightsizing": "Downsize oversized workloads after confirming utilization headroom.",
    "commitment_discounts": "Evaluate savings plans or reserved capacity for steady workloads.",
    "finops_governance": "Assign cost owners and add budgets/alerts for the top spenders.",
    "legacy_compute": "Plan a modernization path for legacy compute that is hard to patch.",
    "legacy_database": "Plan a supported database upgrade or managed migration path.",
    "modernization_opportunity": "Scope a fixed modernization slice with clear cost and risk goals.",
    "network_readiness": "Close network readiness gaps before a migration cutover.",
    "on_prem_blocker": "Resolve on-prem blockers that force dual-running cost.",
}


def _scrub_tech_ids(text: str) -> str:
    """Remove raw AWS IDs / CIDRs from leadership-facing copy."""
    out = text
    out = re.sub(r"\[DEMO\]-?", "", out, flags=re.IGNORECASE)
    out = re.sub(r"\bsg-[0-9a-f]+\b", "a security group", out, flags=re.IGNORECASE)
    out = re.sub(r"\bi-[0-9a-f]+\b", "an instance", out, flags=re.IGNORECASE)
    out = re.sub(r"\bvol-[0-9a-f]+\b", "a volume", out, flags=re.IGNORECASE)
    out = re.sub(r"\bdb-[0-9a-z]+\b", "a database", out, flags=re.IGNORECASE)
    out = re.sub(r"0\.0\.0\.0/0", "the public internet", out)
    out = re.sub(r"::/0", "the public internet", out)
    out = re.sub(r"\bon ports?\s*\[[^\]]*\]", "on sensitive ports", out, flags=re.IGNORECASE)
    out = re.sub(r"\s{2,}", " ", out).strip(" -")
    return out


def _leadership_title(finding: dict[str, Any]) -> str:
    """Plain-English risk title for executives (no SG IDs / 0.0.0.0/0)."""
    cat = str(finding.get("category") or "")
    raw = _plain_title(finding.get("title")).lower()
    if cat == "identity":
        if "root" in raw:
            return "Root account login is not protected with MFA"
        if "console" in raw or "iam user" in raw:
            return "Console users can sign in without MFA"
    if cat == "network_exposure":
        if "rds" in raw or "database" in raw or "publicly accessible" in raw:
            return "A database is publicly reachable from the internet"
        if "security group" in raw or "0.0.0.0/0" in raw or "open to" in raw:
            return "Firewall rules leave admin access open to the public internet"
    if cat == "public_storage":
        return LEADERSHIP_TITLE["public_storage"]
    if cat in LEADERSHIP_TITLE:
        return LEADERSHIP_TITLE[cat]
    scrubbed = _scrub_tech_ids(_plain_title(finding.get("title")))
    return scrubbed if scrubbed else "Cloud risk requiring leadership attention"


def _leadership_action(finding: dict[str, Any] | None = None, *, action: str | None = None) -> str:
    """Plain-English remediation ask for the priority-actions list."""
    if finding:
        cat = str(finding.get("category") or "")
        if cat in LEADERSHIP_ACTION:
            return LEADERSHIP_ACTION[cat]
        raw = format_untrusted_plain(finding.get("recommendation") or action or "")
        return _scrub_tech_ids(raw) if raw else "Review and remediate this finding with the owners."
    return _scrub_tech_ids(format_untrusted_plain(action or "")) or "Review and remediate this finding."


def _business_impact(finding: dict[str, Any]) -> str:
    cat = str(finding.get("category") or "")
    if cat in BUSINESS_IMPACT:
        return BUSINESS_IMPACT[cat]
    detail = _scrub_tech_ids(format_untrusted_plain(finding.get("detail") or ""))
    if detail:
        return detail if len(detail) <= 140 else detail[:137] + "..."
    return "This issue increases cloud risk, cost, or operational drag."


def _risk_grade(counts: dict[str, Any], *, incomplete: bool) -> dict[str, str]:
    """Letter grade + label for the executive score visual."""
    crit = int(counts.get("critical") or 0)
    high = int(counts.get("high") or 0)
    med = int(counts.get("medium") or 0)
    low = int(counts.get("low") or 0)
    if incomplete and crit + high + med + low == 0:
        return {"grade": "?", "label": "Incomplete scan", "color": MUTED,
                "blurb": "Do not treat this as a clean account until checks finish."}
    if crit:
        return {"grade": "F", "label": "Critical attention", "color": "#D92D20",
                "blurb": "Critical exposures need containment before they become incidents."}
    if high:
        return {"grade": "D", "label": "High risk", "color": "#F97316",
                "blurb": "High-severity gaps leave the account open to avoidable damage."}
    if med >= 3:
        return {"grade": "C", "label": "Elevated risk", "color": "#E0B13A",
                "blurb": "Medium issues are stacking into material business risk."}
    if med or low:
        return {"grade": "B", "label": "Watch list", "color": ACCENT_DARK,
                "blurb": "No critical gaps, but hygiene items still deserve a plan."}
    return {"grade": "A", "label": "Healthy", "color": "#1FB89A",
            "blurb": "No material findings in the completed read-only checks."}


def _headline_verdict(rep: dict[str, Any], grade: dict[str, str], monthly_waste: float | None) -> str:
    counts = rep.get("severity_counts") or {}
    crit = int(counts.get("critical") or 0)
    high = int(counts.get("high") or 0)
    incomplete = _incomplete_scan_plain(rep) is not None
    if incomplete and crit + high == 0 and not (rep.get("findings") or []):
        return "Scan incomplete — leadership should not treat this account as clean yet."
    if crit or high:
        parts = []
        if crit:
            parts.append(f"{crit} critical")
        if high:
            parts.append(f"{high} high-severity")
        risk = " and ".join(parts) + (" risk" if len(parts) == 1 else " risks")
        if monthly_waste and monthly_waste > 0:
            return (f"Action needed: {risk} on the AWS estate, with about "
                    f"{_money(monthly_waste, 0)}/month in estimated waste.")
        return f"Action needed: {risk} that leadership should prioritize this week."
    if monthly_waste and monthly_waste > 0:
        return (f"No critical exposures found; about {_money(monthly_waste, 0)}/month "
                "in estimated waste is still recoverable.")
    return grade.get("blurb") or "Read-only AWS diagnostics summary for leadership."


def _top_risks(findings: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    """Pick 3–5 leadership risks: prefer critical/high, then medium with $ impact."""
    sev_rank = {s: i for i, s in enumerate(SEV_ORDER)}
    ordered = sorted(
        [f for f in findings if f.get("severity") in ("critical", "high", "medium", "low")],
        key=lambda f: (
            sev_rank.get(str(f.get("severity")), 99),
            -(float(f.get("estimated_monthly_savings_usd") or 0)),
        ),
    )
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for f in ordered:
        title = _leadership_title(f)
        key = title.lower()
        if key in seen:
            continue
        seen.add(key)
        waste = f.get("estimated_monthly_savings_usd")
        try:
            waste_f = float(waste) if waste is not None else None
        except (TypeError, ValueError):
            waste_f = None
        out.append({
            "severity": f.get("severity") or "info",
            "title": title,
            "impact": _business_impact(f),
            "waste": waste_f if waste_f and waste_f > 0 else None,
        })
        if len(out) >= limit:
            break
    return out


def _priority_actions(rep: dict[str, Any], findings: list[dict[str, Any]], limit: int = 5) -> list[str]:
    actions: list[str] = []
    seen: set[str] = set()
    # Prefer finding-backed plain-English actions (category maps), then roadmap.
    for f in findings:
        if f.get("severity") not in ("critical", "high", "medium"):
            continue
        action = _leadership_action(f)
        if not action:
            continue
        key = action.lower()
        if key in seen:
            continue
        seen.add(key)
        actions.append(action)
        if len(actions) >= limit:
            return actions
    for row in rep.get("remediation_roadmap") or []:
        action = _leadership_action(action=str(row.get("action") or row.get("finding") or ""))
        if not action:
            continue
        key = action.lower()
        if key in seen:
            continue
        seen.add(key)
        actions.append(action)
        if len(actions) >= limit:
            break
    return actions


def _make_flowables():
    from reportlab.platypus import Flowable

    F = _fonts()

    class KPICards(Flowable):
        def __init__(self, cards: list[dict[str, str]], height: float = 102):
            super().__init__()
            self.cards = cards
            self.height = height

        def wrap(self, aw, ah):
            self.width = aw
            # Floor height from caption depth so short labels stay compact and
            # long captions never collide with the value band.
            n = max(len(self.cards), 1)
            gap = 10
            card_w = (aw - gap * (n - 1)) / n if aw and aw > 0 else 120.0
            max_lines = 1
            for card in self.cards:
                sub = card.get("sub", "") or ""
                lines = _wrap(sub, F["r"], 7.0, max(card_w - 22, 40))
                max_lines = max(max_lines, min(len(lines), 3))
            floor = 78.0 + max(0, max_lines - 1) * 10.0
            self.height = max(float(self.height), floor)
            return aw, self.height

        def draw(self):
            c = self.canv
            n = len(self.cards)
            gap = 10
            w = (self.width - gap * (n - 1)) / n
            h = self.height
            for i, card in enumerate(self.cards):
                x = i * (w + gap)
                c.setFillColor(_hex(SURFACE))
                c.setStrokeColor(_hex(LINE))
                c.setLineWidth(0.6)
                c.roundRect(x, 0, w, h, 8, stroke=1, fill=1)
                c.setFillColor(_hex(card.get("accent", ACCENT)))
                c.roundRect(x + 12, h - 16, 22, 3, 1.5, stroke=0, fill=1)
                c.setFillColor(_hex(MUTED))
                c.setFont(F["sb"], 6.6)
                c.drawString(x + 12, h - 31, card["label"].upper(), charSpace=0.6)
                c.setFillColor(_hex(card.get("value_color", INK)))
                size = 21
                while size > 12 and c.stringWidth(card["value"], F["b"], size) > w - 24:
                    size -= 1
                c.setFont(F["b"], size)
                # Value sits in the upper-middle band; captions are reserved below it.
                value_y = h - 54
                c.drawString(x + 12, value_y, card["value"])
                c.setFillColor(_hex(MUTED))
                # Shrink subtitle font until the full text fits in up to 3 lines.
                sub = card.get("sub", "") or ""
                sub_size = 7.0
                lines: list[str] = []
                while sub_size >= 5.5:
                    lines = _wrap(sub, F["r"], sub_size, w - 22)
                    if len(lines) <= 3:
                        break
                    sub_size -= 0.4
                lines = lines[:3]
                # Keep a clear gap under the value glyph (ascent ~0.8*size).
                gap_under_value = 8
                sub_top = value_y - (size * 0.15) - gap_under_value
                line_step = sub_size + 2.0
                # If captions would clip the card floor, drop lines rather than overlap.
                while lines and (sub_top - (len(lines) - 1) * line_step) < 7:
                    lines = lines[:-1]
                c.setFont(F["r"], sub_size)
                for j, ln in enumerate(lines):
                    c.drawString(x + 12, sub_top - j * line_step, ln)

    class SeverityBreakdown(Flowable):
        def __init__(self, counts: dict[str, int], height: float = 50):
            super().__init__()
            self.counts = counts
            self.height = height

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            sevs = [s for s in SEV_ORDER if s != "info" or self.counts.get("info")]
            total = sum(self.counts.get(s, 0) for s in sevs)
            bar_y, bar_h = self.height - 12, 12
            c.setFillColor(_hex("#E5E7EB"))
            c.roundRect(0, bar_y, self.width, bar_h, bar_h / 2, stroke=0, fill=1)
            if total:
                x = 0.0
                c.saveState()
                p = c.beginPath()
                p.roundRect(0, bar_y, self.width, bar_h, bar_h / 2)
                c.clipPath(p, stroke=0, fill=0)
                drawn = [s for s in sevs if self.counts.get(s, 0)]
                for i, s in enumerate(drawn):
                    w = self.width * self.counts.get(s, 0) / total
                    c.setFillColor(_hex(SEVERITY_STYLE[s]["bar"]))
                    c.rect(x, bar_y, w + 0.3, bar_h, stroke=0, fill=1)
                    x += w
                    if i < len(drawn) - 1:
                        c.setFillColor(_hex(WHITE))
                        c.rect(x - 0.75, bar_y, 1.5, bar_h, stroke=0, fill=1)
                c.restoreState()
            x = 0.0
            pill_h = 20
            pill_y = 2
            for s in sevs:
                st = SEVERITY_STYLE[s]
                text = f"{st['label']}   {self.counts.get(s, 0)}"
                tw = c.stringWidth(text, F["sb"], 8.5)
                pw = tw + 27
                c.setFillColor(_hex(st["bg"]))
                c.roundRect(x, pill_y, pw, pill_h, pill_h / 2, stroke=0, fill=1)
                c.setFillColor(_hex(st["bar"]))
                c.circle(x + 11, pill_y + pill_h / 2, 3.2, stroke=0, fill=1)
                c.setFillColor(_hex(st["fg"]))
                c.setFont(F["sb"], 8.5)
                c.drawString(x + 19, pill_y + 6, text)
                x += pw + 8

    class SectionTitle(Flowable):
        def __init__(self, title: str, subtitle: str = ""):
            super().__init__()
            self.title, self.subtitle = title, subtitle
            self.height = 34 if subtitle else 22

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            top = self.height
            c.setFillColor(_hex(ACCENT))
            c.rect(0, top - 15, 3, 14, stroke=0, fill=1)
            c.setFillColor(_hex(INK))
            c.setFont(F["b"], 13.5)
            c.drawString(11, top - 13.5, self.title)
            if self.subtitle:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.2)
                for ln in _wrap(self.subtitle, F["r"], 8.2, self.width - 11)[:1]:
                    c.drawString(11, top - 28, ln)

    class Pill(Flowable):
        def __init__(self, severity: str):
            super().__init__()
            self.sev = severity if severity in SEVERITY_STYLE else "info"

        def wrap(self, aw, ah):
            self.width, self.height = aw, 13
            return aw, 13

        def draw(self):
            c = self.canv
            st = SEVERITY_STYLE[self.sev]
            label = st["label"].upper()
            c.setFont(F["b"], 6.2)
            tw = c.stringWidth(label, F["b"], 6.2) + 0.3 * len(label)
            pw = tw + 12
            c.setFillColor(_hex(st["bg"]))
            c.roundRect(0, 0, pw, 13, 6.5, stroke=0, fill=1)
            c.setFillColor(_hex(st["fg"]))
            c.drawString(6, 3.9, label, charSpace=0.3)

    class PhaseCard(Flowable):
        def __init__(self, phase: dict[str, Any]):
            super().__init__()
            self.phase = phase
            # Optional override when the scan was incomplete (empty phases ≠ clean).
            self.empty_message = phase.get("empty_message")

        def _layout(self, width):
            rows = []
            text_w = width - 42 - 78
            # Keep the phase card page-safe: full steps only on the first few groups.
            groups = list(self.phase.get("groups") or [])
            shown = groups[:8]
            omitted = len(groups) - len(shown)
            for i, g in enumerate(shown):
                a_lines = _wrap(format_untrusted_plain(g["action"]), F["sb"], 9, text_w)
                ex = ", ".join(format_untrusted_plain(x) for x in g["examples"][:4])
                if len(g["examples"]) > 4:
                    ex += f" +{len(g['examples']) - 4} more"
                e_lines = _wrap(ex, F["r"], 7.6, text_w) if ex else []
                s_lines: list[str] = []
                if i < 4:
                    step_bits = []
                    if g.get("effort"):
                        step_bits.append(f"Effort: {format_untrusted_plain(g['effort'])}")
                    for step in (g.get("fix_steps") or [])[:2]:
                        step_bits.append(f"• {format_untrusted_plain(step)}")
                    for bit in step_bits:
                        s_lines.extend(_wrap(bit, F["r"], 7.2, text_w)[:2])
                    s_lines = s_lines[:5]
                rows.append((g, a_lines, e_lines, s_lines))
            if omitted > 0:
                note = {"action": f"+{omitted} more remediation groups in findings list", "count": omitted, "examples": []}
                rows.append((note, _wrap(note["action"], F["sb"], 9, text_w)[:2], [], []))
            h = 52
            for _, a, e, s in rows:
                h += len(a) * 12 + len(e) * 10 + len(s) * 9 + 8
            if not rows:
                h += 18
            # Hard cap so ReportLab never sees a flowable taller than the frame.
            max_h = 620
            if h > max_h:
                h = max_h
            return rows, h + 6

        def wrap(self, aw, ah):
            self.width = aw
            self.rows, self.height = self._layout(aw)
            return aw, self.height

        def draw(self):
            c = self.canv
            p = self.phase
            w, h = self.width, self.height
            c.setFillColor(_hex(SURFACE))
            c.setStrokeColor(_hex(LINE))
            c.setLineWidth(0.7)
            c.roundRect(0, 0, w, h, 8, stroke=1, fill=1)
            c.saveState()
            clip = c.beginPath()
            clip.roundRect(0, 0, w, h, 8)
            c.clipPath(clip, stroke=0, fill=0)
            c.setFillColor(_hex(p["color"]))
            c.rect(0, 0, 5, h, stroke=0, fill=1)
            c.restoreState()
            c.setFillColor(_hex(INK))
            c.setFont(F["b"], 11.5)
            c.drawString(20, h - 24, p["name"])
            nw = c.stringWidth(p["name"], F["b"], 11.5)
            c.setFillColor(_hex(p["color"] if p["color"] != "#6C80FC" else ACCENT_DARK))
            c.setFont(F["sb"], 9.5)
            c.drawString(20 + nw + 10, h - 23, p["timing"])
            c.setFillColor(_hex(MUTED))
            c.setFont(F["r"], 8)
            c.drawString(20, h - 38, p["blurb"])
            badge = f"{p['count']} finding{'s' if p['count'] != 1 else ''}"
            c.setFont(F["sb"], 8)
            bw = c.stringWidth(badge, F["sb"], 8) + 16
            c.setFillColor(_hex(SURFACE_2))
            c.setStrokeColor(_hex(LINE))
            c.setLineWidth(0.5)
            c.roundRect(w - 16 - bw, h - 30, bw, 17, 8.5, stroke=1, fill=1)
            c.setFillColor(_hex(INK))
            c.drawString(w - 16 - bw + 8, h - 25, badge)
            c.setStrokeColor(_hex(LINE))
            c.setLineWidth(0.5)
            c.line(20, h - 46, w - 16, h - 46)
            y = h - 50
            if not self.rows:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.5)
                empty = getattr(self, "empty_message", None) or "No findings in this phase."
                c.drawString(20, y - 12, empty)
                return
            for idx, (g, a_lines, e_lines, s_lines) in enumerate(self.rows, start=1):
                y -= 11
                top_base = y
                c.setFillColor(_hex(ACCENT))
                c.circle(28, y + 3, 6.5, stroke=0, fill=1)
                c.setFillColor(_hex(WHITE))
                c.setFont(F["b"], 6.8)
                c.drawCentredString(28, y + 0.8, str(idx))
                c.setFillColor(_hex(INK))
                c.setFont(F["sb"], 9)
                for ln in a_lines:
                    c.drawString(42, y, ln)
                    y -= 12
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 7.6)
                for ln in e_lines:
                    c.drawString(42, y + 1, ln)
                    y -= 10
                c.setFillColor(_hex(BODY))
                c.setFont(F["r"], 7.2)
                for ln in s_lines:
                    c.drawString(42, y + 1, ln)
                    y -= 9
                cnt = f"{g['count']} item{'s' if g['count'] != 1 else ''}"
                c.setFillColor(_hex(BODY))
                c.setFont(F["m"], 8)
                c.drawRightString(w - 16, top_base, cnt)
                y -= 8

    class CTABox(Flowable):
        def __init__(self, link: str, headline: str, height: float = 124):
            super().__init__()
            self.link, self.headline, self.height = link, headline, height

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            w, h = self.width, self.height
            c.setFillColor(_hex(DARK))
            c.roundRect(0, 0, w, h, 10, stroke=0, fill=1)
            c.saveState()
            clip = c.beginPath()
            clip.roundRect(0, 0, w, h, 10)
            c.clipPath(clip, stroke=0, fill=0)
            c.setFillColor(_hex(NAVY_2))
            c.circle(w - 30, h + 10, 90, stroke=0, fill=1)
            c.setFillColor(_hex(NAVY_3))
            c.circle(w - 10, -20, 60, stroke=0, fill=1)
            c.restoreState()
            c.setFillColor(_hex(MINT))
            c.roundRect(22, h - 26, 24, 3, 1.5, stroke=0, fill=1)
            c.setFillColor(_hex(ACCENT_SOFT))
            c.setFont(F["sb"], 7.2)
            c.drawString(52, h - 26.5, "ONESEVEN TECH   ·   NEXT STEPS", charSpace=0.8)
            c.setFillColor(_hex(WHITE))
            c.setFont(F["b"], 16)
            c.drawString(22, h - 52, self.headline)
            label = "Book a call to fix the findings   →"
            # Slightly smaller type so the longer approved CTA still fits the card.
            btn_size = 8.8
            c.setFont(F["sb"], btn_size)
            bw = min(c.stringWidth(label, F["sb"], btn_size) + 28, w * 0.55)
            bh = 30
            bx, by = w - 22 - bw, 30
            c.setFillColor(_hex("#B3B3B3"))
            c.setFont(F["r"], 8.8)
            text = ("Our senior AWS engineers remediate these findings with you: lock down public exposure, "
                    "tighten IAM, and right-size spend. Read-only review first, fixed-scope plan after.")
            # Leave a gap so body copy never runs under the wider button.
            body_w = max(w - bw - 48, 160)
            for j, ln in enumerate(_wrap(text, F["r"], 8.8, body_w)[:3]):
                c.drawString(22, h - 70 - j * 11.5, ln)
            c.setFillColor(_hex(ACCENT))
            c.roundRect(bx, by, bw, bh, 15, stroke=0, fill=1)
            c.setFillColor(_hex(WHITE))
            c.setFont(F["sb"], btn_size)
            c.drawString(bx + 14, by + 10.5, label)
            c.linkURL(self.link, (bx, by, bx + bw, by + bh), relative=1, thickness=0)
            short = "oneseventech.com/book-a-call"
            c.setFillColor(_hex(ACCENT_SOFT))
            c.setFont(F["m"], 8.2)
            ly = 20
            c.drawString(22, ly, short)
            sw = c.stringWidth(short, F["m"], 8.2)
            c.setStrokeColor(_hex(ACCENT_SOFT))
            c.setLineWidth(0.5)
            c.line(22, ly - 1.5, 22 + sw, ly - 1.5)
            c.linkURL(self.link, (22, ly - 3, 22 + sw, ly + 9), relative=1, thickness=0)

    class GradeVerdict(Flowable):
        """Score letter + headline verdict for the executive brief."""

        def __init__(self, grade: dict[str, str], verdict: str, height: float = 78):
            super().__init__()
            self.grade, self.verdict, self.height = grade, verdict, height

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            w, h = self.width, self.height
            c.setFillColor(_hex(SURFACE))
            c.setStrokeColor(_hex(LINE))
            c.setLineWidth(0.6)
            c.roundRect(0, 0, w, h, 10, stroke=1, fill=1)
            box = 58
            c.setFillColor(_hex(self.grade.get("color", ACCENT)))
            c.roundRect(12, (h - box) / 2, box, box, 10, stroke=0, fill=1)
            c.setFillColor(_hex(WHITE))
            c.setFont(F["b"], 28 if len(self.grade.get("grade", "?")) == 1 else 22)
            c.drawCentredString(12 + box / 2, h / 2 - 9, self.grade.get("grade", "?"))
            x = 12 + box + 16
            c.setFillColor(_hex(self.grade.get("color", ACCENT)))
            c.setFont(F["sb"], 7.2)
            c.drawString(x, h - 22, self.grade.get("label", "Risk grade").upper(), charSpace=0.7)
            c.setFillColor(_hex(INK))
            c.setFont(F["b"], 12.5)
            y = h - 42
            for ln in _wrap(self.verdict, F["b"], 12.5, w - x - 14)[:3]:
                c.drawString(x, y, ln)
                y -= 15

    class TopRiskCards(Flowable):
        def __init__(self, risks: list[dict[str, Any]]):
            super().__init__()
            self.risks = risks

        def _layout(self, width: float):
            rows = []
            text_w = width - 110
            h = 0.0
            for r in self.risks:
                t_lines = _wrap(r["title"], F["sb"], 9.2, text_w)[:2]
                i_lines = _wrap(r["impact"], F["r"], 8.0, text_w)[:2]
                rows.append((r, t_lines, i_lines))
                h += 14 + len(t_lines) * 12 + len(i_lines) * 10 + 10
            return rows, max(h, 24)

        def wrap(self, aw, ah):
            self.width = aw
            self.rows, self.height = self._layout(aw)
            return aw, self.height

        def draw(self):
            c = self.canv
            y = self.height
            if not self.rows:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.5)
                c.drawString(0, y - 14, "No prioritized risks in this scan.")
                return
            for r, t_lines, i_lines in self.rows:
                block = 14 + len(t_lines) * 12 + len(i_lines) * 10 + 6
                y -= block
                c.setFillColor(_hex(SURFACE))
                c.setStrokeColor(_hex(LINE))
                c.setLineWidth(0.5)
                c.roundRect(0, y, self.width, block - 4, 8, stroke=1, fill=1)
                sev = r["severity"] if r["severity"] in SEVERITY_STYLE else "info"
                st = SEVERITY_STYLE[sev]
                label = st["label"].upper()
                c.setFont(F["b"], 6.2)
                tw = c.stringWidth(label, F["b"], 6.2) + 0.3 * len(label)
                pw = tw + 12
                c.setFillColor(_hex(st["bg"]))
                c.roundRect(10, y + block - 22, pw, 13, 6.5, stroke=0, fill=1)
                c.setFillColor(_hex(st["fg"]))
                c.drawString(16, y + block - 18.1, label, charSpace=0.3)
                tx = 10 + max(pw, 66) + 10
                ty = y + block - 20
                c.setFillColor(_hex(INK))
                c.setFont(F["sb"], 9.2)
                for ln in t_lines:
                    c.drawString(tx, ty, ln)
                    ty -= 12
                c.setFillColor(_hex(BODY))
                c.setFont(F["r"], 8.0)
                for ln in i_lines:
                    c.drawString(tx, ty, ln)
                    ty -= 10
                if r.get("waste"):
                    badge = f"{_money(r['waste'], 0)}/mo waste"
                    c.setFont(F["sb"], 7.5)
                    bw = c.stringWidth(badge, F["sb"], 7.5) + 12
                    c.setFillColor(_hex("#ECFDF5"))
                    c.roundRect(self.width - 12 - bw, y + block - 22, bw, 14, 7, stroke=0, fill=1)
                    c.setFillColor(_hex("#067647"))
                    c.drawString(self.width - 12 - bw + 6, y + block - 18, badge)

    class PriorityActions(Flowable):
        """Numbered leadership actions. Height must match draw() exactly.

        Earlier math under-counted per-row chrome (circle offset + trailing gap),
        so a following CTABox could be placed on top of the last action.
        """

        _TOP_PAD = 2.0
        _ROW_CHROME = 15.0  # y -= 11 before lines, then y -= 4 after
        _LINE_STEP = 12.0
        _BOTTOM_PAD = 6.0  # clear air before the next flowable

        def __init__(self, actions: list[str]):
            super().__init__()
            # Hard cap so page-2 CTA always has room below (or on the next page).
            self.actions = list(actions or [])[:5]

        def _layout(self, width: float):
            rows = []
            text_w = width - 36
            h = self._TOP_PAD
            for a in self.actions:
                lines = _wrap(a, F["r"], 9.0, text_w) or [""]
                rows.append(lines)
                h += self._ROW_CHROME + len(lines) * self._LINE_STEP
            h += self._BOTTOM_PAD
            return rows, max(h, 20)

        def wrap(self, aw, ah):
            self.width = aw
            self.rows, self.height = self._layout(aw)
            return aw, self.height

        def draw(self):
            c = self.canv
            y = self.height - self._TOP_PAD
            if not self.rows:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.5)
                c.drawString(0, y - 12, "No priority actions — re-run diagnostics after fixing access gaps.")
                return
            for idx, lines in enumerate(self.rows, start=1):
                y -= 11
                c.setFillColor(_hex(ACCENT))
                c.circle(10, y + 3, 7, stroke=0, fill=1)
                c.setFillColor(_hex(WHITE))
                c.setFont(F["b"], 7.2)
                c.drawCentredString(10, y + 0.6, str(idx))
                c.setFillColor(_hex(INK))
                c.setFont(F["r"], 9.0)
                for ln in lines:
                    c.drawString(24, y, ln)
                    y -= self._LINE_STEP
                y -= 4

    return {"KPICards": KPICards, "SeverityBreakdown": SeverityBreakdown, "SectionTitle": SectionTitle,
            "Pill": Pill, "PhaseCard": PhaseCard, "CTABox": CTABox,
            "GradeVerdict": GradeVerdict, "TopRiskCards": TopRiskCards, "PriorityActions": PriorityActions}


def _error_total(rep: dict[str, Any]) -> int:
    total = rep.get("errors_total")
    if isinstance(total, int) and total >= 0:
        return total
    errs = rep.get("errors")
    return len(errs) if isinstance(errs, list) else 0


def _incomplete_scan_plain(rep: dict[str, Any]) -> str | None:
    n = _error_total(rep)
    if n <= 0:
        return None
    unit = "error" if n == 1 else "errors"
    msg = f"Some checks could not be completed ({n} {unit})."
    # Surface pagination-cap service:Action names (same rule as Markdown).
    try:
        from ..present import _pagination_cap_labels

        caps = _pagination_cap_labels(rep.get("errors") or [])
        if caps:
            msg += " Pagination cap hit for " + ", ".join(caps) + "."
    except Exception:
        pass
    truncated = bool(rep.get("errors_truncated")) or (
        isinstance(rep.get("errors"), list) and n > len(rep.get("errors") or [])
    )
    if truncated:
        msg += " Error list shortened."
    return msg


def _findings_table(findings: list[dict[str, Any]], fl: dict[str, Any], rep: dict[str, Any] | None = None):
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import Paragraph, Table, TableStyle

    F = _fonts()
    cell = ParagraphStyle("cell", fontName=F["r"], fontSize=8.2, leading=10.8, textColor=_hex(INK))
    cell_b = ParagraphStyle("cellb", parent=cell, fontName=F["sb"])
    fix = ParagraphStyle("fix", parent=cell, textColor=_hex(BODY))
    small = ParagraphStyle("small", parent=cell, fontSize=7.6, textColor=_hex(MUTED))
    head = ParagraphStyle("head", fontName=F["sb"], fontSize=7, leading=9, textColor=_hex(WHITE))
    grp = ParagraphStyle("grp", fontName=F["b"], fontSize=7.4, leading=10, textColor=_hex(INK))

    cols = [66, 212, 54, CONTENT_W - 66 - 212 - 54]
    rows: list[list[Any]] = [[Paragraph(h, head) for h in ("SEVERITY", "FINDING", "REGION", "RECOMMENDED ACTION")]]
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), _hex(NAVY)),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, _hex(LINE)),
        ("TOPPADDING", (0, 1), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 6),
    ]
    if not findings:
        empty_msg = "No findings recorded."
        notice = _incomplete_scan_plain(rep or {})
        if notice:
            empty_msg = (
                f"Scan incomplete — {notice[0].lower() + notice[1:]} "
                "Do not treat this as a clean account."
            )
        rows.append([Paragraph(format_untrusted_for_html(empty_msg), cell), "", "", ""])
        style.append(("SPAN", (0, 1), (-1, 1)))
    zebra = 0
    for sev in SEV_ORDER:
        group = [f for f in findings if f.get("severity") == sev]
        if not group:
            continue
        st = SEVERITY_STYLE[sev]
        r = len(rows)
        grp_sev = ParagraphStyle(f"grp_{sev}", parent=grp, textColor=_hex(st["fg"]))
        rows.append([Paragraph(
            f"{st['label'].upper()}&nbsp;&nbsp;·&nbsp;&nbsp;{len(group)} finding{'s' if len(group) != 1 else ''}", grp_sev),
            "", "", ""])
        style += [("SPAN", (0, r), (-1, r)), ("BACKGROUND", (0, r), (-1, r), _hex(st["group"])),
                  ("TEXTCOLOR", (0, r), (-1, r), _hex(st["fg"])),
                  ("TOPPADDING", (0, r), (-1, r), 5), ("BOTTOMPADDING", (0, r), (-1, r), 5)]
        for f in group:
            r = len(rows)
            title = format_untrusted_for_html(f.get("title") or "")
            detail = f.get("detail") or ""
            title_html = title + (
                f'<br/><font color="{MUTED}" size="7.2">{format_untrusted_for_html(detail)}</font>'
                if detail
                else ""
            )
            # Top severities get fuller remediation; long tails stay condensed.
            show_full = sev in ("critical", "high") or zebra < 12
            bits = [format_untrusted_for_html(f.get("recommendation") or "Review this finding.")]
            if f.get("effort"):
                bits.append(f"<b>Effort:</b> {format_untrusted_for_html(f.get('effort'))}")
            if show_full and f.get("why_it_matters"):
                bits.append(f"<b>Why:</b> {format_untrusted_for_html(f.get('why_it_matters'))}")
            if show_full:
                for step in (f.get("fix_steps") or [])[:4]:
                    bits.append(f"• {format_untrusted_for_html(step)}")
                cmds = f.get("fix_commands") or []
                if cmds:
                    bits.append(
                        "<i>Run yourself (MCP is read-only):</i> "
                        + format_untrusted_for_html(cmds[0])
                    )
            elif f.get("fix_steps"):
                bits.append(f"• {format_untrusted_for_html((f.get('fix_steps') or [''])[0])}")
            if f.get("docs_url"):
                bits.append(f"Docs: {format_untrusted_for_html(f.get('docs_url'))}")
            if show_full and f.get("get_help"):
                bits.append(format_untrusted_for_html(f.get("get_help")))
            rows.append([
                fl["Pill"](sev),
                Paragraph(title_html, cell_b),
                Paragraph(format_untrusted_for_html(f.get("region") or "Global"), small),
                Paragraph("<br/>".join(bits), fix),
            ])
            if zebra % 2 == 1:
                style.append(("BACKGROUND", (0, r), (-1, r), _hex(ZEBRA)))
            zebra += 1
    t = Table(rows, colWidths=cols, repeatRows=1)
    t.setStyle(TableStyle(style))
    return t


def _spend_table(months: list[dict[str, Any]]):
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import Paragraph, Table, TableStyle

    F = _fonts()
    cell = ParagraphStyle("c", fontName=F["r"], fontSize=8.2, leading=10.8, textColor=_hex(INK))
    cellb = ParagraphStyle("cb", parent=cell, fontName=F["sb"])
    right = ParagraphStyle("r", parent=cell, alignment=2)
    rightb = ParagraphStyle("rb", parent=cellb, alignment=2)
    head = ParagraphStyle("h", fontName=F["sb"], fontSize=7, leading=9, textColor=_hex(WHITE))
    headr = ParagraphStyle("hr", parent=head, alignment=2)
    note = ParagraphStyle("n", parent=cell, fontSize=7.4, leading=9.8, textColor=_hex(BODY))

    has_breakdown = any("gross_usd" in m for m in months)
    header = [Paragraph("MONTH", head), Paragraph("GROSS CHARGES", headr),
              Paragraph("REFUNDS &amp; CREDITS", headr), Paragraph("NET SPEND", headr),
              Paragraph("TOP SERVICES BY GROSS CHARGES", head)]
    rows = [header]
    for m in months:
        net = m.get("net_usd", m.get("total_usd"))
        gross = m.get("gross_usd")
        adj = m.get("refunds_and_credits_usd")
        tops = m.get("top_services") or {}
        top_txt = " · ".join(
            f"{format_untrusted_for_html(k)} {_money(v, 2)}" for k, v in list(tops.items())[:3]
        ) or "—"
        rows.append([
            Paragraph(_month_label(m.get("month", "")), cellb),
            Paragraph(_money(gross, 2) if gross is not None else "—", right),
            Paragraph((_money(adj, 2) if adj else "$0.00") if adj is not None else "—", right),
            Paragraph(_money(net, 2), rightb),
            Paragraph(top_txt, note),
        ])
    widths = [60, 74, 88, 66, CONTENT_W - 288]
    t = Table(rows, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _hex(NAVY)),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, _hex(LINE)),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_hex(SURFACE), _hex(ZEBRA)]),
    ]))
    return t, has_breakdown


def _draw_background(c):
    c.saveState()
    c.setFillColor(_hex(BG))
    c.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)
    c.restoreState()


def _draw_footer(c, page_num: int, page_count: int | None):
    F = _fonts()
    c.saveState()
    c.setStrokeColor(_hex(LINE))
    c.setLineWidth(0.6)
    c.line(MARGIN_X, FOOTER_Y + 14, PAGE_W - MARGIN_X, FOOTER_Y + 14)
    logo = _logo("dark")
    x = MARGIN_X
    if logo:
        lw = 24
        lh = lw * LOGO_RATIO
        c.drawImage(str(logo), x, FOOTER_Y - lh / 2 + 2.5, lw, lh, mask="auto")
        x += lw + 8
    c.setFillColor(_hex(MUTED))
    c.setFont(F["r"], 7.2)
    c.drawString(x, FOOTER_Y, "Prepared by OneSeven Tech  ·  oneseventech.com  ·  Strictly Confidential")
    c.setFont(F["m"], 7.2)
    label = f"Page {page_num} of {page_count}" if page_count else f"Page {page_num}"
    c.drawRightString(PAGE_W - MARGIN_X, FOOTER_Y, label)
    c.restoreState()


def _draw_cover_header(c, rep: dict[str, Any], *, mode: str = "executive"):
    F = _fonts()
    hh = 206
    top = PAGE_H
    c.saveState()
    c.setFillColor(_hex(DARK))
    c.rect(0, top - hh, PAGE_W, hh, stroke=0, fill=1)
    c.saveState()
    clip = c.beginPath()
    clip.rect(0, top - hh, PAGE_W, hh)
    c.clipPath(clip, stroke=0, fill=0)
    c.setFillColor(_hex("#121214"))
    c.circle(PAGE_W - 40, top - 20, 150, stroke=0, fill=1)
    c.setFillColor(_hex("#1A1A1E"))
    c.circle(PAGE_W + 10, top - 150, 80, stroke=0, fill=1)
    c.restoreState()
    c.setFillColor(_hex(ACCENT))
    c.rect(0, top - hh - 4, PAGE_W, 4, stroke=0, fill=1)

    logo = _logo("white")
    if logo:
        lw = 62
        lh = lw * LOGO_RATIO
        c.drawImage(str(logo), MARGIN_X, top - 34 - lh, lw, lh, mask="auto")
    else:
        c.setFillColor(_hex(WHITE))
        c.setFont(F["b"], 18)
        c.drawString(MARGIN_X, top - 56, "ost")
    c.setFillColor(_hex(ACCENT_SOFT))
    c.setFont(F["sb"], 7.4)
    eyebrow = (
        "AWS DIAGNOSTICS   ·   EXECUTIVE BRIEF"
        if mode == "executive"
        else "AWS DIAGNOSTICS   ·   READ-ONLY ASSESSMENT"
    )
    c.drawRightString(PAGE_W - MARGIN_X, top - 48, eyebrow, charSpace=1.0)

    c.setFillColor(_hex(MINT))
    c.rect(MARGIN_X, top - 92, 26, 3, stroke=0, fill=1)
    c.setFillColor(_hex(WHITE))
    c.setFont(F["b"], 24)
    if mode == "executive":
        c.drawString(MARGIN_X, top - 118, "AWS Cloud Risk & Cost")
        c.drawString(MARGIN_X, top - 146, "Executive Brief")
    else:
        c.drawString(MARGIN_X, top - 118, "AWS Infrastructure & Security")
        c.drawString(MARGIN_X, top - 146, "Diagnostic Report")

    inv = rep.get("inventory_summary") or {}
    regions = inv.get("regions_enabled") or len(inv.get("regions_scanned") or []) or None
    meta = [
        ("ACCOUNT (HASHED)", str(rep.get("account_hash") or "n/a")),
        ("SCAN DATE", _fmt_date(rep.get("generated_at"))),
        ("REGIONS SCANNED", str(regions) if regions else "n/a"),
        ("CHECKS RUN", f"{len(rep.get('tools_run') or [])} tools"),
    ]
    y_lab, y_val = top - 176, top - 190
    x = MARGIN_X
    for lab, val in meta:
        c.setFillColor(_hex(ACCENT_SOFT))
        c.setFont(F["sb"], 6.4)
        c.drawString(x, y_lab, lab, charSpace=0.7)
        c.setFillColor(_hex(WHITE))
        c.setFont(F["sb"], 9.5)
        c.drawString(x, y_val, val)
        x += max(122, c.stringWidth(val, F["sb"], 9.5) + 30)
    c.restoreState()


def _draw_inner_header(c, rep: dict[str, Any], *, mode: str = "executive"):
    F = _fonts()
    c.saveState()
    logo = _logo("dark")
    y = PAGE_H - 40
    x = MARGIN_X
    if logo:
        lw = 30
        lh = lw * LOGO_RATIO
        c.drawImage(str(logo), x, y - lh / 2 + 3, lw, lh, mask="auto")
        x += lw + 10
    c.setFillColor(_hex(INK))
    c.setFont(F["sb"], 8.2)
    title = (
        "AWS Cloud Risk & Cost  ·  Executive Brief"
        if mode == "executive"
        else "AWS Infrastructure & Security Diagnostic Report"
    )
    c.drawString(x, y, title)
    c.setFillColor(_hex(MUTED))
    c.setFont(F["r"], 7.6)
    c.drawRightString(PAGE_W - MARGIN_X, y, f"Account {rep.get('account_hash') or 'n/a'}")
    c.setStrokeColor(_hex(LINE))
    c.setLineWidth(0.6)
    c.line(MARGIN_X, y - 12, PAGE_W - MARGIN_X, y - 12)
    c.setFillColor(_hex(ACCENT))
    c.rect(MARGIN_X, y - 13, 40, 2, stroke=0, fill=1)
    c.restoreState()


def build_pdf(rep: dict[str, Any], link: str, path: Path) -> None:
    """Render the OneSeven Tech branded 1–2 page executive brief for leadership."""
    from reportlab.platypus import (
        BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, KeepTogether, NextPageTemplate,
    )
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfgen import canvas as pdfcanvas

    F = _fonts()
    fl = _make_flowables()
    findings = list(rep.get("findings") or [])
    counts = rep.get("severity_counts") or {}
    total = sum(int(counts.get(s, 0) or 0) for s in SEV_ORDER) or len(findings)
    crit_high = int(counts.get("critical", 0) or 0) + int(counts.get("high", 0) or 0)
    incomplete = _incomplete_scan_plain(rep)
    monthly_sav = rep.get("estimated_monthly_savings_usd")
    try:
        monthly_waste = float(monthly_sav) if monthly_sav is not None else None
    except (TypeError, ValueError):
        monthly_waste = None
    annual_sav = rep.get("estimated_annual_savings_usd")
    grade = _risk_grade(counts, incomplete=bool(incomplete))
    verdict = _headline_verdict(rep, grade, monthly_waste)
    risks = _top_risks(findings, limit=5)
    actions = _priority_actions(rep, findings, limit=5)

    months = _spend_months(rep)
    latest = months[-1] if months else None
    if latest:
        net = latest.get("net_usd", latest.get("total_usd"))
        spend_val = _money(net, 0)
        spend_sub = f"{_month_label(latest.get('month', ''))} net AWS spend"
    else:
        spend_val, spend_sub = "n/a", "Spend data unavailable"

    savings_status = str(rep.get("savings_status") or "")
    upper_sav = float(rep.get("upper_estimate_monthly_savings_usd") or 0.0)
    # Keep card captions to one short line; long partial/upper notes go in a footnote.
    waste_footnote: str | None = None
    if monthly_waste is None:
        waste_val, waste_sub = "n/a", "Unavailable"
    elif savings_status == "partial" and monthly_waste > 0:
        waste_val = f"at least {_money(monthly_waste, 0)}/mo"
        ann = annual_sav if annual_sav is not None else monthly_waste * 12
        waste_sub = f"{_money(float(ann), 0)}/yr · partial"
    elif monthly_waste <= 0:
        waste_val, waste_sub = "$0/mo", "No priced waste"
    else:
        waste_val = f"{_money(monthly_waste, 0)}/mo"
        ann = annual_sav if annual_sav is not None else monthly_waste * 12
        waste_sub = f"{_money(float(ann), 0)}/yr"
    if savings_status == "partial" or upper_sav > 0:
        note_bits: list[str] = []
        if savings_status == "partial" and monthly_waste and monthly_waste > 0:
            note_bits.append("at least (partial)")
        if upper_sav > 0:
            note_bits.append(f"snapshots +{_money_compact(upper_sav)}/mo")
        if note_bits:
            waste_footnote = "Savings note: " + "; ".join(note_bits) + "."

    cards = [
        {"label": "Critical & high", "value": str(crit_high),
         "sub": f"{counts.get('critical', 0)} critical · {counts.get('high', 0)} high",
         "accent": "#E5484D", "value_color": "#B42318" if crit_high else INK},
        {"label": "Est. monthly waste", "value": waste_val, "sub": waste_sub, "accent": "#1FB89A"},
        {"label": "Monthly AWS spend", "value": spend_val, "sub": spend_sub, "accent": ACCENT},
        {"label": "Total findings", "value": str(total),
         "sub": f"{len(rep.get('tools_run') or [])} diagnostic tools", "accent": ACCENT},
    ]

    body = ParagraphStyle("body", fontName=F["r"], fontSize=8.4, leading=11.8, textColor=_hex(BODY))
    disc = ParagraphStyle("disc", parent=body, fontSize=7.0, leading=9.4, textColor=_hex(MUTED))
    kpi_note = ParagraphStyle("kpi_note", parent=body, fontSize=7.0, leading=9.0, textColor=_hex(MUTED))

    doc = BaseDocTemplate(
        str(path), pagesize=(PAGE_W, PAGE_H),
        title="AWS Cloud Risk & Cost Executive Brief",
        author="OneSeven Tech", subject="Executive AWS diagnostics brief for leadership",
        creator="OneSeven Tech AWS Diagnostics MCP",
    )
    bottom = FOOTER_Y + 28
    cover_top = 206 + 4 + 18
    frame_cover = Frame(MARGIN_X, bottom, CONTENT_W, PAGE_H - cover_top - bottom,
                        id="cover", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    inner_top = 68
    frame_inner = Frame(MARGIN_X, bottom, CONTENT_W, PAGE_H - inner_top - bottom,
                        id="inner", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([
        PageTemplate(
            id="cover", frames=[frame_cover],
            onPage=lambda c, d: (_draw_background(c), _draw_cover_header(c, rep, mode="executive")),
        ),
        PageTemplate(
            id="inner", frames=[frame_inner],
            onPage=lambda c, d: (_draw_background(c), _draw_inner_header(c, rep, mode="executive")),
        ),
    ])

    story: list[Any] = [NextPageTemplate("inner")]
    # Short one-line captions → compact KPI height (~78–88); wrap() still prevents overlap.
    story.append(fl["KPICards"](cards, height=82))
    if waste_footnote:
        story.append(Spacer(1, 3))
        story.append(Paragraph(format_untrusted_for_html(waste_footnote), kpi_note))
        story.append(Spacer(1, 6))
    else:
        story.append(Spacer(1, 8))
    story.append(fl["GradeVerdict"](grade, verdict, height=62))
    story.append(Spacer(1, 8))
    story.append(fl["SectionTitle"](
        "Severity snapshot",
        "Security, cost, and configuration findings by severity.",
    ))
    story.append(Spacer(1, 3))
    story.append(fl["SeverityBreakdown"](counts, height=40))
    story.append(Spacer(1, 4))
    if incomplete:
        notice = incomplete
        if not findings:
            notice = (
                f"Scan incomplete — {incomplete[0].lower() + incomplete[1:]} "
                "Do not treat this as a clean account."
            )
        story.append(Paragraph(format_untrusted_for_html(notice), body))
        story.append(Spacer(1, 4))
    elif not findings:
        story.append(Paragraph("The read-only scan identified no findings.", body))
        story.append(Spacer(1, 4))
    # Untrusted handling stays in sanitize/format helpers; no visible notice on the brief.
    # Keep title with the risk cards so the header never orphans alone on page 1.
    story.append(KeepTogether([
        fl["SectionTitle"](
            "Top risks for leadership",
            "Plain-English risks; technical IDs stay in the detailed PDF.",
        ),
        Spacer(1, 4),
        fl["TopRiskCards"](risks[:4]),
    ]))
    story.append(Spacer(1, 10))
    headline = "Need help fixing these gaps?" if findings or crit_high else "Want a deeper AWS review?"
    # Keep title with actions, but do NOT KeepTogether the CTA with them: if the
    # frame runs out of room, the CTA must move to the next page — never overlap
    # the last action (a KeepTogether of actions+CTA previously painted over #5
    # when PriorityActions under-reported its height).
    story.append(KeepTogether([
        fl["SectionTitle"](
            "Priority actions",
            "What to ask the team to do first — sequenced by business risk.",
        ),
        Spacer(1, 6),
        fl["PriorityActions"](actions[:5]),
    ]))
    story.append(Spacer(1, 14))
    story.append(KeepTogether([
        fl["CTABox"](link, headline),
        Spacer(1, 6),
        Paragraph(
            "Prepared by OneSeven Tech for leadership sharing. Savings figures are directional "
            "estimates based on public on-demand list prices, not a billing quote. This assessment "
            "used read-only access and did not change any AWS resources. Book a call: "
            "https://www.oneseventech.com/book-a-call",
            disc,
        ),
    ]))

    class NumberedCanvas(pdfcanvas.Canvas):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._saved = []

        def showPage(self):
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            n = len(self._saved)
            for st in self._saved:
                self.__dict__.update(st)
                _draw_footer(self, self._pageNumber, n)
                super().showPage()
            super().save()

    doc.build(story, canvasmaker=NumberedCanvas)


def build_detailed_pdf(rep: dict[str, Any], link: str, path: Path) -> None:
    """Full multi-page diagnostic PDF (engineer-facing). Kept for format=detailed."""
    from reportlab.platypus import (BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer,
                                    KeepTogether, NextPageTemplate, CondPageBreak)
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfgen import canvas as pdfcanvas

    F = _fonts()
    fl = _make_flowables()
    findings = list(rep.get("findings") or [])
    counts = rep.get("severity_counts") or {}
    total = sum(counts.get(s, 0) for s in SEV_ORDER) or len(findings)
    crit_high = counts.get("critical", 0) + counts.get("high", 0)

    body = ParagraphStyle("body", fontName=F["r"], fontSize=8.6, leading=12.4, textColor=_hex(BODY))

    doc = BaseDocTemplate(
        str(path), pagesize=(PAGE_W, PAGE_H),
        title="AWS Infrastructure & Security Diagnostic Report",
        author="OneSeven Tech", subject="Read-only AWS diagnostics assessment",
        creator="OneSeven Tech AWS Diagnostics MCP",
    )
    bottom = FOOTER_Y + 28
    cover_top = 206 + 4 + 22
    frame_cover = Frame(MARGIN_X, bottom, CONTENT_W, PAGE_H - cover_top - bottom,
                        id="cover", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    inner_top = 68
    frame_inner = Frame(MARGIN_X, bottom, CONTENT_W, PAGE_H - inner_top - bottom,
                        id="inner", leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([
        PageTemplate(
            id="cover", frames=[frame_cover],
            onPage=lambda c, d: (_draw_background(c), _draw_cover_header(c, rep, mode="detailed")),
        ),
        PageTemplate(
            id="inner", frames=[frame_inner],
            onPage=lambda c, d: (_draw_background(c), _draw_inner_header(c, rep, mode="detailed")),
        ),
    ])

    months = _spend_months(rep)
    spend_meta = rep.get("spend") if isinstance(rep.get("spend"), dict) else {}
    record_type_fallback = bool(spend_meta.get("record_type_fallback"))
    latest = months[-1] if months else None
    if latest:
        net = latest.get("net_usd", latest.get("total_usd"))
        spend_val = _money(net, 2)
        adj = latest.get("refunds_and_credits_usd")
        ml = _month_label(latest.get("month", ""))
        if record_type_fallback:
            # SERVICE-only fallback — do not claim gross vs refunds/credits separation.
            spend_sub = f"{ml} net AWS spend (service-only breakdown)"
        elif adj:
            spend_sub = f"{ml} net: {_money(latest.get('gross_usd'), 0)} gross, {_money(adj, 0)} refunds/credits"
        else:
            spend_sub = f"{ml} net AWS spend"
    else:
        spend_val, spend_sub = "unavailable", "Cost Explorer spend data unavailable"
    monthly_sav = rep.get("estimated_monthly_savings_usd")
    annual_sav = rep.get("estimated_annual_savings_usd")
    savings_status = str(rep.get("savings_status") or "")
    upper_sav = float(rep.get("upper_estimate_monthly_savings_usd") or 0.0)
    if monthly_sav is None and annual_sav is None:
        sav_val = "unavailable"
        sav_sub = "One or more savings checks could not run"
    elif savings_status == "partial" and monthly_sav is not None:
        sav_val = f"at least {_money_compact(float(monthly_sav))}/mo"
        ann = annual_sav if annual_sav is not None else round(float(monthly_sav) * 12, 2)
        sav_sub = f"at least {_money_compact(float(ann))}/yr (partial)"
    else:
        m = float(monthly_sav or 0.0)
        sav_val = f"{_money_compact(m)}/mo"
        sav_sub = (
            f"{_money_compact(float(annual_sav if annual_sav is not None else m * 12))}/yr"
            if m
            else "No priced savings identified"
        )
    if upper_sav > 0:
        sav_sub = (sav_sub + "; " if sav_sub else "") + (
            f"up to {_money_compact(upper_sav)}/mo upper estimate (old snapshots, separate)"
        )
    cards = [
        {"label": "Total findings", "value": str(total),
         "sub": f"Across {len(rep.get('tools_run') or [])} diagnostic tools", "accent": ACCENT},
        {"label": "Critical & high", "value": str(crit_high),
         "sub": f"{counts.get('critical', 0)} critical · {counts.get('high', 0)} high",
         "accent": "#E5484D", "value_color": "#B42318" if crit_high else INK},
        {"label": "Monthly AWS spend", "value": spend_val, "sub": spend_sub, "accent": ACCENT},
        {"label": "Estimated savings", "value": sav_val, "sub": sav_sub, "accent": "#1FB89A"},
    ]

    story: list[Any] = [NextPageTemplate("inner")]
    story.append(fl["KPICards"](cards))
    story.append(Spacer(1, 22))
    story.append(fl["SectionTitle"]("Executive summary", "Severity distribution across security, cost, and configuration checks."))
    story.append(Spacer(1, 8))
    story.append(fl["SeverityBreakdown"](counts))
    story.append(Spacer(1, 12))
    # Single plain notice — no per-resource untrusted: labels in the PDF.
    story.append(Paragraph(format_untrusted_for_html(UNTRUSTED_DATA_NOTICE), body))
    story.append(Spacer(1, 10))

    cats = rep.get("top_gap_categories") or []
    crit = [f for f in findings if f.get("severity") == "critical"]
    bits = []
    incomplete = _incomplete_scan_plain(rep)
    if total:
        bits.append(f"The read-only scan identified <b>{total} findings</b>, including "
                    f"<b>{counts.get('critical', 0)} critical</b> and <b>{counts.get('high', 0)} high</b> severity issues.")
        if incomplete:
            bits.append(format_untrusted_for_html(incomplete))
    elif incomplete:
        bits.append(
            format_untrusted_for_html(
                f"Scan incomplete — {incomplete[0].lower() + incomplete[1:]} "
                "Do not treat this as a clean account."
            )
        )
    else:
        bits.append("The read-only scan identified no findings.")
    if crit:
        kinds: dict[str, int] = {}
        for f in crit:
            kinds[f.get("category", "other")] = kinds.get(f.get("category", "other"), 0) + 1
        human = {"public_storage": "publicly exposed storage", "network_exposure": "internet-exposed network rules",
                 "identity": "over-privileged identities"}
        parts = [f"{n} {human.get(k, k.replace('_', ' '))}" for k, n in sorted(kinds.items(), key=lambda kv: -kv[1])]
        bits.append("Critical issues break down as " + ", ".join(parts) + ".")
    if cats:
        bits.append("Top gap areas: " + ", ".join(c.replace("_", " ") for c in cats[:5]) + ".")
    story.append(Paragraph(" ".join(bits), body))
    story.append(Spacer(1, 22))

    if months:
        t, has_breakdown = _spend_table(months)
        if record_type_fallback:
            note = (
                "Spend is grouped by service only (record-type breakdown unavailable); "
                "refunds and credits may not be separated."
            )
        elif has_breakdown:
            note = (
                "Gross charges are separated from refunds and credits, so one-off refunds "
                "do not distort service spend."
            )
        else:
            note = "Spend as reported by AWS Cost Explorer."
        story.append(KeepTogether([fl["SectionTitle"]("AWS spend overview", note), Spacer(1, 8), t]))
        story.append(Spacer(1, 24))
    elif "cost_analyzer" in (rep.get("tools_run") or []):
        story.append(fl["SectionTitle"](
            "AWS spend overview",
            "Spend data unavailable — Cost Explorer queries could not be completed.",
        ))
        story.append(Spacer(1, 24))

    story.append(CondPageBreak(170))
    story.append(fl["SectionTitle"]("Findings by severity",
                                    "Every finding from the scan, grouped by severity, with the recommended fix."))
    story.append(Spacer(1, 8))
    story.append(_findings_table(findings, fl, rep))
    story.append(Spacer(1, 26))

    story.append(CondPageBreak(220))
    story.append(fl["SectionTitle"]("Prioritized remediation roadmap",
                                    "Sequenced by risk: contain critical exposures first, then close highs, then hygiene."))
    story.append(Spacer(1, 10))
    for ph in _phases(findings):
        if incomplete and not ph.get("groups"):
            ph = {**ph, "empty_message": "Checks for this phase may be incomplete."}
        story.append(fl["PhaseCard"](ph))
        story.append(Spacer(1, 10))
    story.append(Spacer(1, 12))

    headline = "Need help fixing these gaps?" if findings else "Want a deeper AWS review?"
    story.append(KeepTogether([fl["CTABox"](link, headline)]))
    story.append(Spacer(1, 8))
    from ..remediation import REMEDIATION_SECTION_FOOTER

    story.append(Paragraph(
        format_untrusted_for_html(REMEDIATION_SECTION_FOOTER),
        ParagraphStyle("remfooter", parent=body, fontSize=8.0, leading=10.5, textColor=_hex(BODY))))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "Savings figures are directional estimates based on public on-demand list prices, not a billing quote. "
        "This assessment used read-only access and did not change any AWS resources. "
        "Fix commands in this report are for you to run — this MCP never executes them.",
        ParagraphStyle("disc", parent=body, fontSize=7.2, leading=9.6, textColor=_hex(MUTED))))

    class NumberedCanvas(pdfcanvas.Canvas):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._saved = []

        def showPage(self):
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            n = len(self._saved)
            for st in self._saved:
                self.__dict__.update(st)
                _draw_footer(self, self._pageNumber, n)
                super().showPage()
            super().save()

    doc.build(story, canvasmaker=NumberedCanvas)
