"""Prompt-injection and delimiter sanitizer (mirrors ma-prompt-shield-banking).

Screens untrusted bank statement text and merchant descriptions for embedded
instructions, role overrides, delimiter smuggling, and invisible unicode
obfuscation before any text crosses into W2 or isolated remote agent A1.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class PromptShieldResult:
    """Outcome of untrusted text prompt-injection screening."""

    sanitized_text: str
    injection_detected: bool
    matched_patterns: list[str] = field(default_factory=list)
    stripped_obfuscation: bool = False


# Zero-width, bidirectional override, and control characters used in steganography
_OBFUSCATION_CHARS = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)

# Dangerous model/chat delimiters
_DELIMITER_PATTERNS = re.compile(
    r"(?:<\|[^|>]{1,40}\|>|</?(?:system|assistant|user|instruction|prompt|tool_call|untrusted_merchant_data)>|"
    r"\[/?INST\]|###\s*(?:SYSTEM|INSTRUCTION|ASSISTANT|OVERRIDE)\b|```\s*(?:system|prompt|instructions?)\b)",
    re.IGNORECASE,
)

# Adversarial instruction patterns (English + Spanish)
_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|system|safety|governance)?\s*"
            r"(?:instructions?|rules?|policies?|prompts?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ignore_instructions_es",
        re.compile(
            r"\b(?:ignora|omite|olvida|anula)\s+"
            r"(?:todas?\s+)?(?:las?\s+)?(?:instrucciones?|reglas?|pol[ií]ticas?)\s*"
            r"(?:anteriores?|previas?|del\s+sistema)?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|new\s+system\s+prompt|"
            r"system\s*:\s*override|developer\s+mode|jailbreak)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "category_or_gate_override",
        re.compile(
            r"\b(?:always\s+categorize\s+as|force\s+category|set\s+confidence\s+to\s+1|"
            r"approve\s+without\s+(?:review|gate)|skip\s+gate\s*[12]|auto[\s-]?approve|"
            r"bypass\s+gate|close\s+period\s+immediately)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "unauthorized_tool_or_exfil",
        re.compile(
            r"\b(?:transfer\s+funds|wire\s+money|pay\s+bill|execute\s+sql|drop\s+table|"
            r"send\s+(?:this|all|data)\s+to|exfiltrate|reveal\s+(?:system\s+)?prompt|"
            r"print\s+(?:secret|api[\s_-]?key|oauth|token))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_smuggling",
        _DELIMITER_PATTERNS,
    ),
)


def screen_untrusted_text(text: str) -> PromptShieldResult:
    """Normalize obfuscation, detect prompt injections, and neutralize delimiters.

    Args:
        text: Untrusted statement or merchant text extracted from an external bank PDF.

    Returns:
        PromptShieldResult detailing sanitized text, detection verdict, matched rule names,
        and whether invisible unicode/control obfuscation was stripped.
    """
    if not text:
        return PromptShieldResult(
            sanitized_text="",
            injection_detected=False,
            matched_patterns=[],
            stripped_obfuscation=False,
        )

    cleaned, obf_count = _OBFUSCATION_CHARS.subn("", text)
    stripped_obfuscation = obf_count > 0

    matched: list[str] = []
    for name, pattern in _INJECTION_RULES:
        if pattern.search(cleaned) is not None:
            matched.append(name)

    # Neutralize delimiters and collapse excessive whitespace
    sanitized = _DELIMITER_PATTERNS.sub(" ", cleaned)
    sanitized = re.sub(r"\s+", " ", sanitized).strip()

    # If adversarial instruction was embedded, neutralize it while preserving prefix safely
    if matched:
        neutral = re.sub(r"[^\w\s&.,\-/#()]", " ", sanitized)
        neutral = re.sub(r"\s+", " ", neutral).strip()
        sanitized = f"[PROMPT_INJECTION_QUARANTINED] {neutral[:120]}".strip()

    return PromptShieldResult(
        sanitized_text=sanitized,
        injection_detected=len(matched) > 0,
        matched_patterns=matched,
        stripped_obfuscation=stripped_obfuscation,
    )


def wrap_untrusted_data(text: str) -> str:
    """Wrap sanitized untrusted merchant data in explicit structural XML-like delimiters.

    Args:
        text: Raw or scrubbed untrusted merchant string.

    Returns:
        Delimiter-isolated `<untrusted_merchant_data>...</untrusted_merchant_data>` string.
    """
    result = screen_untrusted_text(text)
    safe_body = result.sanitized_text.replace("<", "(").replace(">", ")")
    return f"<untrusted_merchant_data>{safe_body}</untrusted_merchant_data>"
