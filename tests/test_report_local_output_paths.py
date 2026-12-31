"""Local report_generator output paths, write-failure inline fallback, PDF embed."""

from __future__ import annotations

import base64
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from mcp.types import BlobResourceContents, EmbeddedResource, ResourceLink, TextContent

from aws_diagnostics_mcp import present, state
from aws_diagnostics_mcp.models import Finding, Severity, ToolResult
from aws_diagnostics_mcp.tools import report as report_mod
from aws_diagnostics_mcp.tools.report import (
    LOCAL_PDF_EMBED_MAX_BYTES,
    REPORT_DIR_ENV,
    clear_registered_reports,
    default_local_report_dir,
    read_registered_report,
    report_generator,
    resolve_local_output_dir,
)


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", "http://127.0.0.1:9/dummy-crm")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv(REPORT_DIR_ENV, raising=False)
    # Isolate default folder from the real home Downloads.
    fake_home = tmp_path / "home"
    downloads = fake_home / "Downloads"
    downloads.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    state.drop_session(state.DEFAULT_SESSION_KEY)
    state.set_current_session(state.DEFAULT_SESSION_KEY)
    state.set_demo_mode(False)
    clear_registered_reports()
    yield
    clear_registered_reports()
    state.drop_session(state.DEFAULT_SESSION_KEY)


def _seed_results() -> None:
    state.RESULTS.clear()
    state.INVENTORY.clear()
    state.INVENTORY.update({"account_hash": "reporthash", "counts": {}})
    state.save_result(
        ToolResult(
            tool="connect_and_inventory",
            summary={"connected": True, "account_hash": "reporthash", "counts": {}},
        )
    )
    state.save_result(
        ToolResult(
            tool="security_scanner",
            summary={"findings_count": 1},
            findings=[
                Finding(
                    id="f1",
                    tool="security_scanner",
                    category="public_storage",
                    severity=Severity.HIGH,
                    title="Public bucket",
                    region="us-east-1",
                )
            ],
        )
    )


def _embedded_pdf_blocks(result):
    return [c for c in (result.content or []) if isinstance(c, EmbeddedResource)]


def _decode_embedded_pdf(block: EmbeddedResource) -> bytes:
    assert isinstance(block.resource, BlobResourceContents)
    raw = base64.b64decode(block.resource.blob)
    assert raw.startswith(b"%PDF")
    return raw


def test_default_local_report_dir_prefers_downloads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_home = Path.home()
    assert (fake_home / "Downloads").is_dir()
    assert default_local_report_dir() == (fake_home / "Downloads" / "AWS Diagnostics Reports").resolve()


def test_default_local_report_dir_falls_back_without_downloads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "no-dl-home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    assert default_local_report_dir() == (fake_home / "aws-diagnostics-reports").resolve()


def test_env_override_and_relative_tilde_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom = tmp_path / "custom-reports"
    monkeypatch.setenv(REPORT_DIR_ENV, str(custom))
    assert resolve_local_output_dir(None) == custom.resolve()
    assert resolve_local_output_dir("./reports") == custom.resolve()
    assert resolve_local_output_dir("subdir") == (custom / "subdir").resolve()
    assert resolve_local_output_dir("~/elsewhere").is_absolute()
    abs_out = tmp_path / "abs"
    assert resolve_local_output_dir(str(abs_out)) == abs_out.resolve()


def test_cwd_root_does_not_write_to_slash_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_results()
    monkeypatch.chdir("/")
    # Unwritable-looking cwd must not be used; default folder under fake home.
    out = report_generator(formats=["json", "markdown", "pdf"])
    assert "error" not in out or out.get("error") is None
    assert out.get("output_error") is None
    pdf_path = Path(out["files"]["pdf"])
    assert pdf_path.is_file()
    assert pdf_path.read_bytes().startswith(b"%PDF")
    assert "/reports/" not in str(pdf_path) or str(pdf_path).startswith(str(Path.home()))
    assert not Path("/reports").exists()
    assert out["output_dir"] == str(default_local_report_dir())
    assert pdf_path.is_absolute()


def test_write_failure_still_returns_inline_report_and_embedded_pdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_results()
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    monkeypatch.setenv(REPORT_DIR_ENV, str(blocked))
    # Make mkdir/write fail by pointing at a non-writable path via resolve + open.
    real_resolve = report_mod.resolve_local_output_dir

    def boom_dir(_output_dir=None):
        # File path masquerading as a directory → mkdir fails.
        f = tmp_path / "not-a-dir"
        f.write_text("x")
        return f

    monkeypatch.setattr(report_mod, "resolve_local_output_dir", boom_dir)
    out = report_generator(formats=["json", "markdown", "pdf"])
    assert out.get("output_error")
    assert "Could not create or write report folder" in out["output_error"]
    assert out.get("delivery") == "inline"
    assert out.get("files") == {}
    assert "markdown" in (out.get("reports") or {})
    assert "report_json" in (out.get("reports") or {})
    pdf = (out.get("reports") or {}).get("pdf") or {}
    assert pdf.get("base64")
    assert pdf.get("embedded") is True
    raw = base64.b64decode(pdf["base64"])
    assert raw.startswith(b"%PDF")
    # Tool presentation embeds the PDF for chat clients.
    presented = present.present_tool_result("report", out)
    blocks = _embedded_pdf_blocks(presented)
    assert len(blocks) == 1
    _decode_embedded_pdf(blocks[0])
    text = "\n".join(c.text for c in presented.content if isinstance(c, TextContent))
    assert "Could not create or write report folder" in text


def test_normal_path_embeds_valid_pdf_resource(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _seed_results()
    out_dir = tmp_path / "out"
    out = report_generator(output_dir=str(out_dir), formats=["json", "markdown", "pdf"])
    assert out["files"]["pdf"]
    assert Path(out["files"]["pdf"]).is_absolute()
    presented = present.present_tool_result("report", out)
    blocks = _embedded_pdf_blocks(presented)
    assert len(blocks) == 1
    raw = _decode_embedded_pdf(blocks[0])
    assert blocks[0].resource.mimeType == "application/pdf"
    uri = str(blocks[0].resource.uri)
    assert uri.startswith("aws-diagnostics://reports/")
    # resources/read registry
    name = uri.rsplit("/", 1)[-1]
    registered = read_registered_report(name)
    assert registered == raw
    text = "\n".join(c.text for c in presented.content if isinstance(c, TextContent))
    assert out["files"]["pdf"] in text


def test_over_cap_falls_back_to_path_and_resource_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_results()
    monkeypatch.setattr(report_mod, "LOCAL_PDF_EMBED_MAX_BYTES", 64)
    # Keep import-level constant used by payload helper in sync for this process.
    monkeypatch.setattr(
        "aws_diagnostics_mcp.tools.report.LOCAL_PDF_EMBED_MAX_BYTES",
        64,
    )
    out_dir = tmp_path / "out-cap"
    # Patch the helper's compared constant by wrapping _pdf_delivery_payload via small PDF inflate.
    real_bytes = report_mod._pdf_bytes

    def fat_pdf(rep, link):
        data = real_bytes(rep, link)
        # Pad past the test cap while keeping a valid %PDF prefix for registry reads.
        return data + (b"\n%" + b"X" * 200)

    monkeypatch.setattr(report_mod, "_pdf_bytes", fat_pdf)
    monkeypatch.setattr(report_mod, "LOCAL_PDF_EMBED_MAX_BYTES", 100)
    out = report_generator(output_dir=str(out_dir), formats=["pdf"])
    pdf = (out.get("reports") or {}).get("pdf") or {}
    assert pdf.get("embedded") is False
    assert not pdf.get("base64")
    assert pdf.get("path")
    assert Path(pdf["path"]).is_file()
    presented = present.present_tool_result("report", out)
    assert _embedded_pdf_blocks(presented) == []
    links = [c for c in (presented.content or []) if isinstance(c, ResourceLink)]
    assert links
    assert str(links[0].uri).startswith("aws-diagnostics://reports/")
    name = str(links[0].uri).rsplit("/", 1)[-1]
    registered = read_registered_report(name)
    assert registered is not None and registered.startswith(b"%PDF")
    text = "\n".join(c.text for c in presented.content if isinstance(c, TextContent))
    assert pdf["path"] in text


def test_pdf_headline_money_shows_cents_for_fourteen_sixty() -> None:
    from aws_diagnostics_mcp.tools.report_pdf import _money_compact

    assert _money_compact(14.60) == "$14.60"
    assert _money_compact(14.6) == "$14.60"
