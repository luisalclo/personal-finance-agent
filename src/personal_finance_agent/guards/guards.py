"""Deterministic pure-Python validation guards (all 19 contract boundary guards).

Implements every guard referenced in Stage 4/5 delegation contracts and LLD
boundaries, paired with two-stage PII scanning and exact Decimal MXN parity.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any

from personal_finance_agent.guards.pii_scrubber import contains_pii

PII_PATTERN = re.compile(r"\b(?:\d{16}|\d{18}|[A-Z]{4}\d{6}[A-Z0-9]{3})\b")
PROHIBITED_ADVICE = re.compile(
    r"\b("
    r"buy stocks|sell stocks|short sell|crypto leverage|insider trading|"
    r"tax evasion|tax shelter|file your taxes as|legal counsel|legal advice|"
    r"fiduciary advice|guaranteed return|transfer funds automatically|"
    r"pay bills automatically|initiate wire transfer|cancel subscription automatically|"
    r"move money automatically"
    r")\b",
    re.IGNORECASE,
)

OWNER_NAME = "Luis Alcantara"


def guard_root_no_llm_readonly_watch(has_llm: bool, write_attempt: bool) -> bool:
    """W0-B1: Root coordinator holds zero LLMs and performs read-only Drive watch only."""
    return (not has_llm) and (not write_attempt)


def guard_locked_alert_recipient(recipient: str, contains_pii_or_password: bool) -> bool:
    """W1-B1: Locked PDF alerts go strictly to Luis Alcantara with zero PII/passwords."""
    return recipient == OWNER_NAME and not contains_pii_or_password


def guard_statement_pdf_scrub_zero_pii(text: str) -> bool:
    """W1-B2: Post-scrub statement text must contain zero personal banking PII."""
    return PII_PATTERN.search(text) is None and not contains_pii(text)


def guard_drive_readonly_and_dedup(is_duplicate: bool, mutates_drive: bool) -> bool:
    """W1-B3: Reject duplicate statements and forbid any Drive file mutation/deletion."""
    return (not is_duplicate) and (not mutates_drive)


def guard_gate1_reminder_readonly(pending_hours: int, mutates_gate: bool) -> bool:
    """W2-B2: Gate 1 reminder fires only at >= 24h and never mutates gate state."""
    return pending_hours >= 24 and not mutates_gate


def guard_subtotal_zero_variance(line_sum_mxn: Decimal, stated_total_mxn: Decimal) -> bool:
    """W2-B3: Normalized line sum must match statement closing total with MXN 0.00 variance."""
    return (line_sum_mxn - stated_total_mxn) == Decimal("0.00")


def guard_w2_read_only_scope(target_operation: str) -> bool:
    """W2-B4: W2 is strictly read-only plus A1 categorization and Gate 1 reminders."""
    return target_operation in {"read_history", "read_rules", "call_a1", "gate1_reminder"}


def guard_ledger_open_period_commit(
    period_status: str, all_flagged_approved: bool, variance_mxn: Decimal
) -> bool:
    """W3-B1: Commit batch strictly into OPEN period with Gate 1 approval and zero variance."""
    return period_status == "OPEN" and all_flagged_approved and variance_mxn == Decimal("0.00")


def guard_decimal_rollup_parity(category_sum_mxn: Decimal, period_total_mxn: Decimal) -> bool:
    """W3-B2: Exact Decimal parity between sum of categories and period total."""
    return category_sum_mxn == period_total_mxn


def guard_sheets_named_ranges(
    authorized_workbook: bool, preserves_notes: bool, matches_ledger: bool
) -> bool:
    """W3-B3: Sync only authorized personal workbook preserving user notes & ledger parity."""
    return authorized_workbook and preserves_notes and matches_ledger


def guard_memory_prewrite_pii_scan(payload_text: str, retention_months: int) -> bool:
    """W3-B4: Memory store writes must be PII-clean and retain extracts <= 24 months."""
    return (
        PII_PATTERN.search(payload_text) is None
        and not contains_pii(payload_text)
        and 1 <= retention_months <= 24
    )


def guard_memory_job_enqueue(commit_id: str) -> bool:
    """W3-B5: Enqueue memory consolidation strictly for a valid non-empty commit_id."""
    return bool(commit_id and commit_id.strip())


def guard_a2_non_advisory_and_parity(brief_text: str, parity_verified: bool) -> bool:
    """A2-B1: Insights brief must verify exact MXN 0.00 parity and zero prohibited advice."""
    return parity_verified and (PROHIBITED_ADVICE.search(brief_text) is None)


def guard_a2_zero_tools(bound_tools: list[Any]) -> bool:
    """A2-B2: A2 Financial Insights Analyst must have strictly zero bound tools."""
    return len(bound_tools) == 0


def guard_insights_delivery_verified(passed_policy: bool, recipient: str) -> bool:
    """W4-B1: Deliver insights brief strictly to Luis Alcantara after policy verification."""
    return passed_policy and recipient == OWNER_NAME


def guard_w4_portal_only_scope(target_server: str) -> bool:
    """W4-B2: W4 tool access is strictly confined to personal-portal-mcp."""
    return target_server == "personal-portal-mcp"


def guard_gate2_reminder_readonly(pending_hours: int, mutates_period: bool) -> bool:
    """W5-B1: Gate 2 reminder fires only at >= 24h and never mutates period status."""
    return pending_hours >= 24 and not mutates_period


def guard_period_close_requires_gate2(
    close_approved: bool, approved_by: str, deletes_drive: bool
) -> bool:
    """W5-B2: Period close lock requires signed Gate 2 approval from owner & zero Drive deletes."""
    return close_approved and approved_by == OWNER_NAME and not deletes_drive


def guard_w5_close_only_scope(target_server: str) -> bool:
    """W5-B3: W5 tool access is strictly confined to personal-portal-mcp and ledger-db-mcp."""
    return target_server in {"personal-portal-mcp", "ledger-db-mcp"}


def verify_insights_numeric_parity(
    cited_totals_mxn: dict[str, Decimal],
    actual_category_totals_mxn: dict[str, Decimal],
    actual_total_mxn: Decimal,
) -> bool:
    """Verify every figure in cited_totals_mxn matches ledger totals with MXN 0.00 variance."""
    if not cited_totals_mxn:
        return False
    for key, cited_val in cited_totals_mxn.items():
        if key in {"total", "total_expenses_mxn", "period_total"}:
            if cited_val != actual_total_mxn:
                return False
        elif key in actual_category_totals_mxn:
            if cited_val != actual_category_totals_mxn[key]:
                return False
        else:
            # Unknown category or invented figure fails parity closed
            return False
    return True
