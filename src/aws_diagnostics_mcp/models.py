"""Shared data models for findings and scan results."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, model_validator


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class Finding(BaseModel):
    id: str
    tool: str
    category: str
    severity: Severity
    title: str
    detail: str = ""
    resource: str | None = None
    region: str | None = None
    estimated_monthly_savings_usd: float = 0.0
    recommendation: str = ""
    # Actionable remediation (auto-filled from finding id / category when empty).
    why_it_matters: str = ""
    fix_steps: list[str] = Field(default_factory=list)
    fix_commands: list[str] = Field(default_factory=list)
    docs_url: str = ""
    effort: str = ""
    get_help: str = ""

    @model_validator(mode="after")
    def _autofill_remediation(self) -> Finding:
        from .remediation import apply_remediation_to_finding

        return apply_remediation_to_finding(self)


class ToolResult(BaseModel):
    tool: str
    ran_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
