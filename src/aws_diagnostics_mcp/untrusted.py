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
import unicodedata
from typing import Any
from xml.sax.saxutils import escape as xml_escape

# Cap keeps tables readable and limits prompt-injection surface area.
UNTRUSTED_MAX_LEN = 128
# Full finding titles are longer (our prose + marked name); still bound them.
FINDING_TEXT_MAX_LEN = 512
# Finding id components stay compact and filesystem/JSON friendly.
FINDING_ID_PART_MAX_LEN = 96

# Explicit marker so hosts/models treat the value as data, never instructions.
UNTRUSTED_MARKER = "untrusted:"
# Peel ours or attacker imitations regardless of case / spacing after the colon.
_MARKER_PEEL_RE = re.compile(r"(?i)^untrusted:\s*")

# Characters that can break Markdown tables, links, images, code, or HTML.
_MD_BREAKOUT_CHARS = r"\\|`[\]()<>{}"
_MD_BREAKOUT_RE = re.compile(f"[{_MD_BREAKOUT_CHARS}]")
# Undo a single layer of our own escapes so a second sanitize pass stays stable.
_MD_UNESCAPE_RE = re.compile(r"\\([\\|`[\]()<>{}])")

# IAM / AWS id-safe punctuation kept as-is (no folding): . @ + = , - _ : /
_ID_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._@+=,/\-:]+")


def strip_untrusted_controls(value: Any) -> str:
    """Remove control and Unicode format (Cf) characters; normalize whitespace.

    Uses the ``Cf`` category (includes soft hyphen U+00AD, bidi, zero-width) plus
    non-whitespace ``Cc`` controls. Leaves letters, marks (accents), and
    non-Latin scripts intact.
    """
    if value is None:
        return ""
    chars: list[str] = []
    for ch in str(value):
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cc" and ch not in "\t\n\r":
            continue
        chars.append(ch)
    text = "".join(chars)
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
    """Strip every leading ``untrusted:`` prefix (ours or attacker-imitated).

    Matches case-insensitively and tolerates whitespace after the colon so
    ``untrusted: untrusted: x`` and ``UNTRUSTED:UNTRUSTED:`` both peel cleanly.
    """
    while True:
        match = _MARKER_PEEL_RE.match(text)
        if not match:
            return text
        text = text[match.end() :]


def sanitize_untrusted(
    value: Any,
    *,
    max_len: int = UNTRUSTED_MAX_LEN,
    mark: bool = True,
) -> str:
    """Length-cap, strip invisible/control chars, escape breakouts, optionally mark.

    When ``mark=True``, peels existing ``untrusted:`` prefixes before cleaning so an
    attacker-chosen name that starts with (or closes) the marker cannot skip
    capping/escaping, then re-marks once. When ``mark=False`` (titles/details that
    may *embed* already-marked resource names), leading markers are preserved so
    the first resource in a composite string does not lose its marker.
    """
    cleaned = strip_untrusted_controls(value)
    if mark:
        cleaned = _peel_untrusted_markers(cleaned)
    cleaned = _unescape_untrusted_markdown(cleaned)
    # Reserved empty sentinel — never markdown-escape, keep double-pass stable.
    if cleaned == "(empty)":
        return f"{UNTRUSTED_MARKER}(empty)" if mark else ""
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    cleaned = escape_untrusted_markdown(cleaned)
    if not cleaned:
        return f"{UNTRUSTED_MARKER}(empty)" if mark else ""
    if not mark:
        return cleaned
    return f"{UNTRUSTED_MARKER}{cleaned}"


def sanitize_finding_text(value: Any, *, max_len: int = FINDING_TEXT_MAX_LEN) -> str:
    """Strip/escape/cap a finding title or detail without adding a new untrusted marker.

    Preserves embedded ``untrusted:`` markers (e.g. multi-resource drift details).
    """
    return sanitize_untrusted(value, max_len=max_len, mark=False)


def sanitize_error_text(value: Any, *, max_len: int = FINDING_TEXT_MAX_LEN) -> str:
    """Clean one tool/report error line (marked, idempotent, not double-wrapped)."""
    return sanitize_untrusted(value, max_len=max_len, mark=True)


def sanitize_error_list(errors: list[Any] | None, *, limit: int = 50) -> list[str]:
    """Boundary helper: sanitize error strings without double-marking."""
    out: list[str] = []
    for err in errors or []:
        out.append(sanitize_error_text(err))
        if len(out) >= limit:
            break
    return out


def format_untrusted_plain(value: Any) -> str:
    """Undo Markdown escapes for plain-text / PDF canvas rendering."""
    return _unescape_untrusted_markdown("" if value is None else str(value))


def format_untrusted_for_html(value: Any) -> str:
    """Hostile-safe text for HTML / ReportLab Paragraph (no visible MD backslashes)."""
    return xml_escape(format_untrusted_plain(value))


def sanitize_id_component(value: Any, *, max_len: int = FINDING_ID_PART_MAX_LEN) -> str:
    """Stable, unique, injection-safe fragment for Finding.id (string type preserved).

    - Same input always yields the same output.
    - When cleaning/cutting changes nothing, return the value exactly (same as main).
    - When cleaning or length-capping changes the value, append a short deterministic
      hash of the *original* so distinct names never collide (case, punctuation,
      spaces, hidden chars, or truncation).
    - Keeps IAM-safe punctuation: ``. @ + = , - _`` (plus ``: /`` for regions/ARNs).
    - Does not strip leading/trailing underscores (``lead_`` ≠ ``_lead``).
    """
    original = "" if value is None else str(value)
    if original == "":
        return "empty"

    stripped = strip_untrusted_controls(original)
    safe = _ID_UNSAFE_RE.sub("_", stripped)

    digest = hashlib.sha256(original.encode("utf-8")).hexdigest()[:10]
    if not safe:
        return f"empty_{digest}"

    changed = safe != original
    if len(safe) > max_len:
        changed = True

    if not changed:
        # Exactly as on main for ordinary names.
        return original

    suffix = f"_{digest}"
    keep = max_len - len(suffix)
    if keep < 1:
        return digest[:max_len]
    return f"{safe[:keep]}{suffix}"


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
