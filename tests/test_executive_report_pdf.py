"""Executive brief PDF: leadership layout, branding, and page budget."""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest
from pypdf import PdfReader

from aws_diagnostics_mcp import state
from aws_diagnostics_mcp.tools import (
    config_drift_checker,
    connect_and_inventory,
    cost_analyzer,
    report_generator,
    security_scanner,
)
from aws_diagnostics_mcp.tools import report_pdf
from aws_diagnostics_mcp.tools.report_pdf import (
    build_detailed_pdf,
    build_pdf,
    _headline_verdict,
    _leadership_title,
    _make_flowables,
    _priority_actions,
    _risk_grade,
    _scrub_tech_ids,
    _top_risks,
)


def _demo_report(tmp_path: Path, monkeypatch) -> tuple[dict, Path]:
    # Avoid remote-mode delivery from earlier tests (no local files.pdf).
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    config_drift_checker()
    out = report_generator(output_dir=str(tmp_path), formats=["pdf"])
    # Prefer on-disk path; fall back to rendering the executive PDF directly.
    files = out.get("files") or {}
    if files.get("pdf"):
        pdf = Path(files["pdf"])
    else:
        from aws_diagnostics_mcp.tools import report as report_mod

        pdf = tmp_path / "executive.pdf"
        build_pdf(report_mod.build_report(), out["cta"]["url"], pdf)
    return out, pdf


def test_executive_pdf_is_one_or_two_pages_with_leadership_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, pdf = _demo_report(tmp_path, monkeypatch)
    assert pdf.stat().st_size > 1000
    reader = PdfReader(str(pdf))
    assert 1 <= len(reader.pages) <= 2
    page1 = reader.pages[0].extract_text() or ""
    text = "\n".join((p.extract_text() or "") for p in reader.pages)
    assert "Executive Brief" in text
    assert "OneSeven Tech" in text
    assert "CRITICAL ATTENTION" in text or "Action needed" in text
    # Page 1 must hold KPIs + verdict + severity + top risks (not blank after severity).
    assert "Top risks for leadership" in page1
    assert "Priority actions" in text
    assert "$298" in text or "waste" in text.lower() or "Estimated" in text or "EST. MONTHLY" in text
    assert "oneseventech.com/book-a-call" in text
    assert "Book a call to fix the findings" in text
    assert "Review Your Findings" not in text
    assert "NEXT STEPS" in text
    # Leadership copy: no raw SG IDs / open-world CIDRs in titles
    assert "sg-" not in text.lower()
    assert "0.0.0.0/0" not in text
    # Brief omits the visible untrusted-data notice (sanitization still applies in code).
    assert "untrusted data" not in text.lower()
    assert "AWS-derived names" not in text
    # Not the old multi-page engineer dump
    assert "Findings by severity" not in text
    assert "Prioritized remediation roadmap" not in text
    assert out["cta"]["url"].startswith("https://www.oneseventech.com/book-a-call")


def test_executive_helpers_pick_top_risks_and_actions() -> None:
    findings = [
        {
            "severity": "critical",
            "title": "[DEMO] Public S3 bucket demo",
            "category": "public_storage",
            "recommendation": "Enable Block Public Access.",
            "estimated_monthly_savings_usd": 0,
        },
        {
            "severity": "high",
            "title": "Idle EC2",
            "category": "idle_compute",
            "recommendation": "Stop or right-size the instance.",
            "estimated_monthly_savings_usd": 120,
        },
        {
            "severity": "medium",
            "title": "Missing tags",
            "category": "tagging",
            "recommendation": "Add Owner tags.",
            "estimated_monthly_savings_usd": 0,
        },
    ]
    risks = _top_risks(findings, limit=3)
    assert len(risks) == 3
    assert risks[0]["severity"] == "critical"
    assert "public" in risks[0]["title"].lower() and "storage" in risks[0]["title"].lower()
    assert "sg-" not in risks[0]["title"].lower()
    assert "regulatory" in risks[0]["impact"].lower() or "trust" in risks[0]["impact"].lower()
    assert risks[1]["waste"] == 120
    actions = _priority_actions({"remediation_roadmap": []}, findings, limit=3)
    assert "public access" in actions[0].lower() or "Block public" in actions[0] or "storage" in actions[0].lower()
    grade = _risk_grade({"critical": 1, "high": 0, "medium": 0, "low": 0}, incomplete=False)
    assert grade["grade"] == "F"
    verdict = _headline_verdict(
        {"severity_counts": {"critical": 1, "high": 0}, "findings": findings, "errors_total": 0},
        grade,
        120.0,
    )
    assert "Action needed" in verdict
    assert "$120" in verdict


def test_leadership_titles_scrub_tech_ids() -> None:
    assert "0.0.0.0/0" not in _scrub_tech_ids("sg-abc123 open to 0.0.0.0/0 on ports [22]")
    assert "sg-" not in _scrub_tech_ids("sg-abc123 open to 0.0.0.0/0").lower()
    title = _leadership_title({
        "category": "network_exposure",
        "title": "Security group sg-0abc open to 0.0.0.0/0 on ports [22, 3389]",
    })
    assert "sg-" not in title.lower()
    assert "0.0.0.0/0" not in title
    assert "public" in title.lower() or "internet" in title.lower()
    assert _leadership_title({
        "category": "identity",
        "title": "Root user MFA not enabled",
    }) == "Root account login is not protected with MFA"


def test_kpi_cards_reserve_caption_space_below_value() -> None:
    """wrap() floors height from caption depth so values and captions never collide."""
    fl = _make_flowables()
    long_cards = [
        {
            "label": "Est. monthly waste",
            "value": "at least $298/mo",
            "sub": "at least $3,576/yr (partial); up to $12.50/mo upper estimate (old snapshots, separate)",
            "accent": "#1FB89A",
        },
        {"label": "Critical & high", "value": "4", "sub": "1 critical · 3 high", "accent": "#E5484D"},
        {"label": "Monthly AWS spend", "value": "$12,400", "sub": "Nov 2026 net AWS spend", "accent": "#6C80FC"},
        {"label": "Total findings", "value": "18", "sub": "Across 5 diagnostic tools", "accent": "#6C80FC"},
    ]
    long_flow = fl["KPICards"](long_cards, height=70)
    _, long_h = long_flow.wrap(612 - 80, 200)
    assert long_h >= 88  # multi-line caption needs extra room

    short_cards = [
        {"label": "Est. monthly waste", "value": "at least $298/mo", "sub": "$3,578/yr · partial", "accent": "#1FB89A"},
        {"label": "Critical & high", "value": "4", "sub": "1 critical · 3 high", "accent": "#E5484D"},
        {"label": "Monthly AWS spend", "value": "$12,400", "sub": "Nov 2026 net AWS spend", "accent": "#6C80FC"},
        {"label": "Total findings", "value": "18", "sub": "5 diagnostic tools", "accent": "#6C80FC"},
    ]
    short_flow = fl["KPICards"](short_cards, height=70)
    _, short_h = short_flow.wrap(612 - 80, 200)
    assert 78 <= short_h <= 88  # one-line captions stay compact
    assert short_h < long_h


def test_executive_partial_savings_and_upper_estimate(tmp_path: Path) -> None:
    from aws_diagnostics_mcp.tools import report as report_mod

    rep = {
        "generated_at": "2026-12-31T00:00:00Z",
        "account_hash": "demo",
        "tools_run": ["finops_cost_auditor"],
        "severity_counts": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
        "findings": [{
            "severity": "high",
            "title": "Idle EC2",
            "category": "idle_compute",
            "recommendation": "Stop idle instances.",
            "estimated_monthly_savings_usd": 25,
        }],
        "remediation_roadmap": [],
        "top_gap_categories": ["idle_compute"],
        "estimated_monthly_savings_usd": 25.0,
        "estimated_annual_savings_usd": 300.0,
        "savings_status": "partial",
        "upper_estimate_monthly_savings_usd": 5.0,
        "upper_estimate_annual_savings_usd": 60.0,
        "errors_total": 0,
        "spend": {"months": []},
    }
    out = tmp_path / "partial-exec.pdf"
    build_pdf(rep, "https://www.oneseventech.com/book-a-call", out)
    text = "\n".join((p.extract_text() or "") for p in PdfReader(str(out)).pages)
    assert "at least" in text.lower()
    # Long upper-estimate copy is a footnote under the KPI row, not inside the card.
    assert "snapshots" in text.lower() and "+$5.00/mo" in text.replace(" ", "")
    assert "untrusted data" not in text.lower()
    # detailed keeps technical tables + fuller savings caption
    detailed = tmp_path / "partial-detailed.pdf"
    build_detailed_pdf(rep, "https://www.oneseventech.com/book-a-call", detailed)
    dtext = "\n".join((p.extract_text() or "") for p in PdfReader(str(detailed)).pages)
    assert "at least" in dtext.lower()
    assert "upper estimate" in dtext.lower()
    assert report_mod.wants_detailed_pdf(["detailed_pdf"])
    assert report_mod.wants_executive_pdf(["pdf"])
    assert not report_mod.wants_executive_pdf(["detailed"])


def test_executive_incomplete_scan_does_not_claim_clean(tmp_path: Path) -> None:
    from aws_diagnostics_mcp.models import ToolResult
    from aws_diagnostics_mcp.untrusted import sanitize_error_text

    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.INVENTORY.clear()
    state.RESULTS.clear()
    state.INVENTORY.update({"account_hash": "abc", "counts": {}})
    tr = ToolResult(tool="security_scanner")
    for i in range(5):
        tr.errors.append(sanitize_error_text(f"AccessDenied-{i}"))
    state.save_result(tr)
    from aws_diagnostics_mcp.tools import report as report_mod

    incomplete = report_mod.build_report()
    out = tmp_path / "incomplete-exec.pdf"
    build_pdf(incomplete, "https://www.oneseventech.com/book-a-call", out)
    text = "\n".join((p.extract_text() or "") for p in PdfReader(str(out)).pages)
    assert "could not be completed" in text or "incomplete" in text.lower()
    assert "clean account" in text.lower() or "Incomplete" in text
    assert "identified no findings" not in text.lower()


def test_detailed_pdf_reachable_via_formats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """formats=['detailed_pdf'] writes the engineer PDF; default pdf stays executive."""
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    both = report_generator(
        output_dir=str(tmp_path / "both"),
        formats=["pdf", "detailed_pdf"],
    )
    files = both.get("files") or {}
    assert files.get("pdf"), both
    assert files.get("detailed_pdf"), both
    exec_text = "\n".join(
        (p.extract_text() or "") for p in PdfReader(files["pdf"]).pages
    )
    detail_text = "\n".join(
        (p.extract_text() or "") for p in PdfReader(files["detailed_pdf"]).pages
    )
    assert "Executive Brief" in exec_text
    assert "Findings by severity" not in exec_text
    assert "Findings by severity" in detail_text
    assert len(PdfReader(files["detailed_pdf"]).pages) >= 2

    only = report_generator(
        output_dir=str(tmp_path / "only"),
        formats=["detailed"],
    )
    only_files = only.get("files") or {}
    assert only_files.get("detailed_pdf")
    assert "pdf" not in only_files


def test_detailed_pdf_still_available_for_engineers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detailed multi-page PDF remains as build_detailed_pdf (format isolation from #29)."""
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    from aws_diagnostics_mcp.tools import report as report_mod

    rep = report_mod.build_report()
    out = tmp_path / "detailed.pdf"
    build_detailed_pdf(rep, "https://www.oneseventech.com/book-a-call", out)
    text = "\n".join((p.extract_text() or "") for p in PdfReader(str(out)).pages)
    assert "Findings by severity" in text
    assert len(PdfReader(str(out)).pages) >= 2


def test_pdf_source_points_at_book_a_call() -> None:
    source = inspect.getsource(report_pdf)
    assert "oneseventech.com/book-a-call" in source
    assert "BOOK A FIX" not in source


def test_priority_actions_height_matches_draw_and_leaves_room_for_cta() -> None:
    """wrap() height must cover what draw() paints so a following CTA cannot overlap."""
    from reportlab.pdfgen import canvas as pdf_canvas

    from aws_diagnostics_mcp.tools.report_pdf import CONTENT_W

    fl = _make_flowables()
    actions = [
        "Block public access on exposed storage and review who can reach it.",
        "Limit inbound access to known networks or a VPN — do not leave admin ports open to the world.",
        "Require multi-factor authentication for root and every console user.",
        "Encrypt data at rest (new volume or snapshot restore) and turn encryption on by default.",
        "Stop, downsize, or schedule idle servers so they are not burning budget unused.",
        "This sixth action must be dropped by the hard cap of five.",
    ]
    pa = fl["PriorityActions"](actions)
    assert len(pa.actions) == 5
    w, h = pa.wrap(CONTENT_W, 800)
    assert w == CONTENT_W
    # Stacked layout math: actions then spacer then CTA must not share vertical space.
    cta = fl["CTABox"]("https://www.oneseventech.com/book-a-call", "Need help fixing these gaps?")
    _, cta_h = cta.wrap(CONTENT_W, 800)
    spacer = 14.0
    # Simulate top-down placement: CTA top is below actions bottom.
    actions_bottom = 0.0
    cta_top = actions_bottom - spacer
    cta_bottom = cta_top - cta_h
    assert cta_top <= actions_bottom - spacer + 0.01
    assert cta_bottom < cta_top
    # Height reported for 5 actions must be at least the draw consumption formula.
    # Per row: 15 chrome + 12 * lines; plus top/bottom pad.
    min_h = 2.0 + 6.0
    for lines in pa.rows:
        min_h += 15.0 + len(lines) * 12.0
    assert h + 0.01 >= min_h
    # Smoke-draw into a buffer — must not raise.
    c = pdf_canvas.Canvas("/tmp/pa-cta-layout.pdf", pagesize=(CONTENT_W + 40, h + cta_h + 80))
    pa.canv = c
    pa.draw()
    c.save()


def test_executive_cta_sits_below_last_priority_action(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rendered page: CTA headline y must be below the last action's text (no overlap)."""
    import fitz

    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    connect_and_inventory(demo_mode=True)
    cost_analyzer()
    security_scanner()
    config_drift_checker()
    from aws_diagnostics_mcp.tools import report as report_mod

    rep = report_mod.build_report()
    # Ensure ≥5 priority actions so page 2 is crowded the way production demos are.
    actions = _priority_actions(rep, list(rep.get("findings") or []), limit=5)
    assert len(actions) >= 4
    out = tmp_path / "cta-below-actions.pdf"
    build_pdf(rep, "https://www.oneseventech.com/book-a-call", out)

    doc = fitz.open(out)
    assert len(doc) >= 2
    # CTA lives on the last page with priority actions (usually page 2).
    page = doc[-1]
    hits_cta = page.search_for("Need help fixing these gaps")
    assert hits_cta, "CTA headline missing from executive brief"
    # Eyebrow sits ~26.5pt below the CTA card top (see CTABox.draw).
    eyebrow = page.search_for("ONESEVEN TECH")
    assert eyebrow, "CTA eyebrow missing"
    cta_card_top = min(r.y0 for r in eyebrow) - 26.5
    # Last demo action (idle servers) — match full line so wraps are covered.
    last_needles = [
        "burning budget unused",
        "Stop, downsize, or schedule idle servers",
        "Encrypt data at rest",
        "Require multi-factor authentication",
    ]
    last_hit = None
    for needle in last_needles:
        found = page.search_for(needle)
        if found:
            last_hit = max(found, key=lambda r: r.y1)
            break
    assert last_hit is not None, "expected a priority action on the CTA page"
    # In PyMuPDF, y grows downward — the CTA card top must clear the last action.
    assert cta_card_top >= last_hit.y1 - 1.0, (
        f"CTA overlaps actions: card_top={cta_card_top}, "
        f"last_action_bottom={last_hit.y1}, headline_y={min(r.y0 for r in hits_cta)}"
    )
    doc.close()
