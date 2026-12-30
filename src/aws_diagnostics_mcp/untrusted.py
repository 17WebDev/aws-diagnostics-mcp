"""Sanitize AWS-derived (external) text before it reaches AI clients.

Resource names, tags, and similar account-controlled strings can embed
Markdown/HTML/prompt-injection payloads. Helpers here strip control and
invisible Unicode, length-cap values, escape Markdown/JSON breakout
characters, and mark the result as untrusted data — without changing
finding severity, scores, or field names/types.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

# Cap keeps tables readable and limits prompt-injection surface area.
UNTRUSTED_MAX_LEN = 128
# Full finding titles are longer (our prose + marked name); still bound them.
FINDING_TEXT_MAX_LEN = 512
# Finding id components stay compact and filesystem/JSON friendly.
FINDING_ID_PART_MAX_LEN = 96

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
_MD_BREAKOUT_CHARS = r"\\|`[\]()<>{}"
_MD_BREAKOUT_RE = re.compile(f"[{_MD_BREAKOUT_CHARS}]")
# Undo a single layer of our own escapes so a second sanitize pass stays stable.
_MD_UNESCAPE_RE = re.compile(r"\\([\\|`[\]()<>{}])")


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
    """Neutralize Markdown/HTML metacharacters so the value stays plain text.

    Idempotent when paired with :func:`_unescape_untrusted_markdown`: peeling our
    own escapes then re-escaping yields the same string.
    """
    return _MD_BREAKOUT_RE.sub(lambda m: "\\" + m.group(0), value)


def _unescape_untrusted_markdown(value: str) -> str:
    return _MD_UNESCAPE_RE.sub(r"\1", value)


def _peel_untrusted_markers(text: str) -> str:
    """Strip every leading ``untrusted:`` prefix (ours or attacker-imitated)."""
    marker = UNTRUSTED_MARKER
    while text.startswith(marker):
        text = text[len(marker) :]
    return text


def sanitize_untrusted(
    value: Any,
    *,
    max_len: int = UNTRUSTED_MAX_LEN,
    mark: bool = True,
) -> str:
    """Length-cap, strip invisible/control chars, escape breakouts, optionally mark.

    Always peels existing ``untrusted:`` prefixes before cleaning so an
    attacker-chosen name that starts with (or closes) the marker cannot skip
    capping/escaping. A second pass over our own output stays single-marked and
    readable (escape is applied once after unescaping our prior layer).
    """
    cleaned = strip_untrusted_controls(value)
    cleaned = _peel_untrusted_markers(cleaned)
    cleaned = _unescape_untrusted_markdown(cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    cleaned = escape_untrusted_markdown(cleaned)
    if not cleaned:
        return f"{UNTRUSTED_MARKER}(empty)" if mark else ""
    if not mark:
        return cleaned
    return f"{UNTRUSTED_MARKER}{cleaned}"


def sanitize_finding_text(value: Any, *, max_len: int = FINDING_TEXT_MAX_LEN) -> str:
    """Strip/escape/cap a finding title or detail without adding a new untrusted marker."""
    return sanitize_untrusted(value, max_len=max_len, mark=False)


def sanitize_id_component(value: Any, *, max_len: int = FINDING_ID_PART_MAX_LEN) -> str:
    """Stable, injection-safe fragment for Finding.id (string type preserved).

    Same input always yields the same output. Strips controls/bidi, length-caps,
    and replaces characters outside a conservative safe set so raw resource
    names never appear verbatim in ids that reach report JSON / the AI.
    """
    text = strip_untrusted_controls(value)
    if not text:
        return "empty"
    # Preserve readability for common AWS id chars; fold everything else.
    safe = re.sub(r"[^A-Za-z0-9._:/=+-]+", "_", text)
    safe = safe.strip("_") or "empty"
    if len(safe) > max_len:
        # Keep a short content hash so distinct long names stay distinct after cap.
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:10]
        keep = max_len - 11
        safe = f"{safe[:keep].rstrip('_')}_{digest}"
    return safe


def sanitize_finding_fields(finding: dict[str, Any]) -> dict[str, Any]:
    """Sanitize external-facing string fields on a finding dict (presentation layer)."""
    out = dict(finding)
    if out.get("id") is not None:
        # Ids may embed resource names; scrub without changing type (still str).
        out["id"] = sanitize_id_component(out["id"], max_len=FINDING_TEXT_MAX_LEN)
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
