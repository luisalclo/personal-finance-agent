"""Pinned static prompt loader with fail-closed SHA-256 verification.

Verifies exact prompt integrity at startup for A1 (Merchant Categorizer)
and A2 (Financial Insights Analyst) against their pinned Stage 4/5 hashes.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

PROMPTS_DIR = Path(__file__).resolve().parent

PINNED_PROMPTS: dict[Literal["A1", "A2"], tuple[str, str]] = {
    "A1": (
        "a1_merchant_categorizer.md",
        "c71995d1cdb87c400e6713903388bb524e247f4ea3f414c8cae04e863f965e3c",
    ),
    "A2": (
        "a2_insights_analyst.md",
        "74c561e21edb5a5f4fa401f5f91e355baa9d644f019deb8f8081d46f99e6639a",
    ),
}


class PromptIntegrityError(RuntimeError):
    """Raised fail-closed when a pinned prompt file is missing or its SHA-256 differs."""


@dataclass(frozen=True)
class LoadedPrompt:
    """Verified static prompt artifact."""

    contract_id: Literal["A1", "A2"]
    path: Path
    sha256: str
    sha256_short: str
    text: str


def compute_sha256_bytes(raw: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of raw bytes.

    Args:
        raw: Byte sequence to hash.

    Returns:
        64-character lowercase SHA-256 hexadecimal digest string.
    """
    return hashlib.sha256(raw).hexdigest()


def load_verified_prompt(
    contract_id: Literal["A1", "A2"],
    prompts_dir: Path | None = None,
) -> LoadedPrompt:
    """Load and SHA-256 verify a pinned static prompt file (fail-closed).

    Args:
        contract_id: Agent contract identifier (`"A1"` or `"A2"`).
        prompts_dir: Optional override directory containing the prompt markdown files.

    Returns:
        `LoadedPrompt` with verified full and 16-char SHA-256 digests and decoded UTF-8 text.

    Raises:
        PromptIntegrityError: When the contract ID is unknown, file is missing, or hash mismatches.
    """
    if contract_id not in PINNED_PROMPTS:
        raise PromptIntegrityError(f"Unknown prompt contract_id: {contract_id!r}")

    filename, expected_sha = PINNED_PROMPTS[contract_id]
    base_dir = prompts_dir or PROMPTS_DIR
    prompt_path = base_dir / filename
    if not prompt_path.is_file():
        raise PromptIntegrityError(f"Pinned prompt file missing: {prompt_path}")

    raw_bytes = prompt_path.read_bytes()
    actual_sha = compute_sha256_bytes(raw_bytes)
    if actual_sha != expected_sha:
        raise PromptIntegrityError(
            f"Prompt SHA-256 mismatch for {contract_id} ({prompt_path.name}): "
            f"expected {expected_sha}, got {actual_sha}"
        )

    return LoadedPrompt(
        contract_id=contract_id,
        path=prompt_path,
        sha256=actual_sha,
        sha256_short=actual_sha[:16],
        text=raw_bytes.decode("utf-8"),
    )


def render_a1_prompt(
    allowed_categories: list[str],
    unmapped_items: list[dict[str, Any]],
    prompts_dir: Path | None = None,
) -> str:
    """Render the SHA-256-verified A1 prompt with structured JSON data blocks.

    Args:
        allowed_categories: Trusted list of approved personal spending categories.
        unmapped_items: Untrusted list of scrubbed expense item dictionaries.
        prompts_dir: Optional directory override containing pinned prompts.

    Returns:
        Rendered prompt text ready for zero-tool A1 invocation.
    """
    loaded = load_verified_prompt("A1", prompts_dir=prompts_dir)
    return loaded.text.format(
        allowed_categories=json.dumps(allowed_categories, ensure_ascii=False),
        unmapped_items=json.dumps(unmapped_items, ensure_ascii=False, default=str),
    )


def render_a2_prompt(
    analytics_context: dict[str, Any],
    prompts_dir: Path | None = None,
) -> str:
    """Render the SHA-256-verified A2 prompt with structured JSON analytics context.

    Args:
        analytics_context: Trusted deterministic `AnalyticsContextInput` payload dict.
        prompts_dir: Optional directory override containing pinned prompts.

    Returns:
        Rendered prompt text ready for zero-tool A2 invocation.
    """
    loaded = load_verified_prompt("A2", prompts_dir=prompts_dir)
    return loaded.text.format(
        analytics_context=json.dumps(analytics_context, ensure_ascii=False, default=str),
    )
