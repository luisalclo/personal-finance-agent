"""Two-stage deterministic personal banking PII scrubber (mirrors ma-dlp-banking-pii).

Stage 1 redacts structured financial & Mexican tax/banking identifiers:
  - Mexican CLABE (18 digits)
  - Payment card numbers (16-digit PANs, spaced/dashed/contiguous)
  - Mexican RFC (12-13 chars) and CURP (18 chars)
  - Labeled bank account numbers / IBANs

Stage 2 redacts personal contact and residential identifiers:
  - Email addresses
  - Phone numbers (Mexican +52 / labeled / 10-digit formatted)
  - Labeled residential addresses and Mexican postal code blocks (C.P.)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


class PIIDetectedError(ValueError):
    """Raised fail-closed when unredacted personal banking PII is detected."""


@dataclass(frozen=True)
class ScrubResult:
    """Result of two-stage deterministic PII scrubbing."""

    scrubbed_text: str
    redaction_count: int
    categories_found: list[str] = field(default_factory=list)


# Stage 1: Structured banking and Mexican tax identifiers
_CLABE_PATTERN = re.compile(
    r"(?i)\b(?:CLABE[:\s#-]*)?(?:\d{18}|\d{3}[-\s]\d{3}[-\s]\d{11}[-\s]\d)\b"
)
_CARD_PATTERN = re.compile(
    r"\b(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}|\d{16})\b"
)
_CURP_PATTERN = re.compile(
    r"\b[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d\b"
)
_RFC_PATTERN = re.compile(
    r"\b[A-Z&Ñ]{3,4}\d{6}[A-Z0-9]{3}\b"
)
_ACCOUNT_LABELED_PATTERN = re.compile(
    r"(?i)\b(?:cuenta|no\.?\s*de\s*cuenta|no\.?\s*cuenta|cta\.?|account|acct\.?|iban)"
    r"[:\s#-]*[A-Z0-9]{8,22}\b"
)
_RAW_ACCOUNT_DIGITS_PATTERN = re.compile(
    r"(?<![a-zA-Z0-9_-])\d{10,18}(?![a-zA-Z0-9_-])"
)

# Stage 2: Contact and home address identifiers
_EMAIL_PATTERN = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
)
_PHONE_LABELED_OR_INTL_PATTERN = re.compile(
    r"(?i)(?:\+52[\s.-]?(?:\d[\s.-]?){10}\b"
    r"|\b(?:tel\.?|tel[eé]fono|cel\.?|phone|m[oó]vil)[:\s#-]*\+?\d[\d\s.-]{8,15}\d\b"
    r"|\b\d{2,3}[-\s]\d{4}[-\s]\d{4}\b"
    r"|\(\d{2,3}\)\s*\d{3,4}[-\s]\d{4}\b)"
)
_ADDRESS_LABELED_PATTERN = re.compile(
    r"(?i)\b(?:domicilio|direcci[oó]n|home\s+address|address)\s*:\s*[^\n;|]{6,160}"
)
_ADDRESS_POSTAL_PATTERN = re.compile(
    r"(?i)\b(?:calle|av\.?|avenida|blvd\.?|boulevard|privada|cerrada)\s+"
    r"[^\n;|]{3,80}?(?:col\.?\s+[^\n;|]{2,50}?)?\b(?:C\.?\s*P\.?|CP)\s*\d{5}\b"
)
_POSTAL_CODE_LABELED_PATTERN = re.compile(r"(?i)\b(?:C\.?\s*P\.?|CP)\s*:?\s*\d{5}\b")

_STAGE1_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("CLABE", _CLABE_PATTERN, "[REDACTED_CLABE]"),
    ("CARD", _CARD_PATTERN, "[REDACTED_CARD]"),
    ("CURP", _CURP_PATTERN, "[REDACTED_CURP]"),
    ("RFC", _RFC_PATTERN, "[REDACTED_RFC]"),
    ("ACCOUNT_NUMBER", _ACCOUNT_LABELED_PATTERN, "[REDACTED_ACCOUNT]"),
    ("LONG_NUMERIC_ID", _RAW_ACCOUNT_DIGITS_PATTERN, "[REDACTED_ACCOUNT]"),
)

_STAGE2_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("EMAIL", _EMAIL_PATTERN, "[REDACTED_EMAIL]"),
    ("PHONE", _PHONE_LABELED_OR_INTL_PATTERN, "[REDACTED_PHONE]"),
    ("ADDRESS", _ADDRESS_LABELED_PATTERN, "[REDACTED_ADDRESS]"),
    ("ADDRESS", _ADDRESS_POSTAL_PATTERN, "[REDACTED_ADDRESS]"),
    ("POSTAL_CODE", _POSTAL_CODE_LABELED_PATTERN, "[REDACTED_CP]"),
)

_ALL_DETECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, pattern) for name, pattern, _ in (*_STAGE1_RULES, *_STAGE2_RULES)
)


def scrub_text(text: str) -> ScrubResult:
    """Apply Stage 1 (banking/tax IDs) and Stage 2 (contact/address) redaction.

    Args:
        text: Raw input string potentially containing banking or personal identifiers.

    Returns:
        ScrubResult containing the redacted text, total redaction count, and categories found.
    """
    if not text:
        return ScrubResult(scrubbed_text="", redaction_count=0, categories_found=[])

    current = text
    total_redactions = 0
    categories: list[str] = []

    for category, pattern, token in (*_STAGE1_RULES, *_STAGE2_RULES):
        current, count = pattern.subn(token, current)
        if count > 0:
            total_redactions += count
            if category not in categories:
                categories.append(category)

    return ScrubResult(
        scrubbed_text=current,
        redaction_count=total_redactions,
        categories_found=categories,
    )


def detect_pii_categories(text: str) -> list[str]:
    """Identify which Stage 1 or Stage 2 PII categories appear in `text`.

    Args:
        text: Candidate string to scan for unredacted banking or contact PII.

    Returns:
        Ordered list of distinct PII category labels detected (empty when clean).
    """
    if not text:
        return []
    found: list[str] = []
    for category, pattern in _ALL_DETECTION_RULES:
        if pattern.search(text) is not None and category not in found:
            found.append(category)
    return found


def contains_pii(text: str) -> bool:
    """Check whether any Stage 1 or Stage 2 personal banking PII pattern matches.

    Args:
        text: Candidate string to scan for PII.

    Returns:
        True if at least one PII pattern matches, False otherwise.
    """
    return len(detect_pii_categories(text)) > 0


def assert_zero_pii(text: str, context: str = "") -> None:
    """Enforce fail-closed zero-PII invariant on `text`.

    Args:
        text: Serialized text or metadata payload that must contain zero PII.
        context: Optional caller context label included in the error message.

    Raises:
        PIIDetectedError: When any unredacted personal banking PII pattern matches.
    """
    categories = detect_pii_categories(text)
    if categories:
        prefix = f"[{context}] " if context else ""
        raise PIIDetectedError(
            f"{prefix}Unredacted PII detected ({', '.join(categories)}); blocked fail-closed."
        )


def scrub_value(value: Any) -> tuple[Any, int]:
    """Recursively scrub strings inside nested dicts, lists, and tuples.

    Args:
        value: Arbitrary JSON-like Python object (str, dict, list, tuple, or scalar).

    Returns:
        Tuple of `(scrubbed_value, total_redaction_count)`.
    """
    if isinstance(value, str):
        res = scrub_text(value)
        return res.scrubbed_text, res.redaction_count
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        count = 0
        for k, v in value.items():
            clean_k, ck = scrub_value(k)
            clean_v, cv = scrub_value(v)
            out[clean_k] = clean_v
            count += ck + cv
        return out, count
    if isinstance(value, list):
        items = []
        count = 0
        for item in value:
            clean_item, c = scrub_value(item)
            items.append(clean_item)
            count += c
        return items, count
    if isinstance(value, tuple):
        items = []
        count = 0
        for item in value:
            clean_item, c = scrub_value(item)
            items.append(clean_item)
            count += c
        return tuple(items), count
    return value, 0
