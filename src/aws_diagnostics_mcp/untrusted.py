"""Sanitize AWS-derived (external) text before it reaches AI clients.

Resource names, tags, and similar account-controlled strings can embed
Markdown/HTML/prompt-injection payloads. Helpers here strip control and
invisible Unicode, length-cap values, escape Markdown/JSON breakout
characters, and mark the result as untrusted data — without changing
finding severity, scores, or field names/types.
"""

from __future__ import annotations

import re
from typing import Any

# Cap keeps tables readable and limits prompt-injection surface area.
UNTRUSTED_MAX_LEN = 128
# Full finding titles are longer (our prose + marked name); still bound them.
FINDING_TEXT_MAX_LEN = 512

# Explicit marker so hosts/models treat the value as data, never instructions.
UNTRUSTED_MARKER = "untrusted:"

# C0 controls (except TAB/LF/CR which we normalize), DEL, and bidi/zero-width.
_CONTROL_AND_INVISIBLE_RE = re.compile(
    "["
    "\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f"
    "\u200b-\u200f"
    "\u202a-\u202e"
    "\u2060-\u2064"
    "\u2066-\u2069"
    "\ufeff"
    "\u180e"
    "]+"
)

# Characters that can break Markdown tables, links, images, code, or HTML.
_MD_BREAKOUT_RE = re.compile(r"[\\|`[\]()<>{}]")


def strip_untrusted_controls(value: Any) -> str:
    """Remove control, zero-width, and bidirectional characters; normalize whitespace."""
    if value is None:
        return ""
    text = str(value)
    text = _CONTROL_AND_INVISIBLE_RE.sub("", text)
    # Collapse newlines/tabs to spaces so values cannot break table rows or inject blocks.
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = re.sub(r" +", " ", text).strip()
    return text


def escape_untrusted_markdown(value: str) -> str:
    """Neutralize Markdown/HTML metacharacters so the value stays plain text."""
    return _MD_BREAKOUT_RE.sub(lambda m: "\\" + m.group(0), value)


def sanitize_untrusted(
    value: Any,
    *,
    max_len: int = UNTRUSTED_MAX_LEN,
    mark: bool = True,
) -> str:
    """Length-cap, strip invisible/control chars, escape breakouts, optionally mark.

    Returns a plain string suitable for Finding.title / Finding.resource and for
    Markdown / JSON structuredContent. Already-marked values are not double-wrapped.
    """
    cleaned = strip_untrusted_controls(value)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    cleaned = escape_untrusted_markdown(cleaned)
    if not cleaned:
        return f"{UNTRUSTED_MARKER}(empty)" if mark else ""
    if not mark:
        return cleaned
    if cleaned.startswith(UNTRUSTED_MARKER):
        return cleaned
    return f"{UNTRUSTED_MARKER}{cleaned}"


def sanitize_finding_text(value: Any, *, max_len: int = FINDING_TEXT_MAX_LEN) -> str:
    """Strip/escape/cap a finding title or detail without adding a new untrusted marker."""
    return sanitize_untrusted(value, max_len=max_len, mark=False)


def sanitize_finding_fields(finding: dict[str, Any]) -> dict[str, Any]:
    """Sanitize external-facing string fields on a finding dict (presentation layer)."""
    out = dict(finding)
    if out.get("title") is not None:
        out["title"] = sanitize_finding_text(out["title"])
    if out.get("detail") is not None:
        out["detail"] = sanitize_finding_text(out["detail"])
    if out.get("recommendation") is not None:
        rec = sanitize_finding_text(out["recommendation"], max_len=240)
        out["recommendation"] = rec or None
    if out.get("resource") is not None:
        out["resource"] = sanitize_untrusted(out["resource"], mark=True)
    return out
