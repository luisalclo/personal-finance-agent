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
    """W0-B1: Enforce that U0 holds zero LLMs and performs read-only Drive watch only.

    Args:
        has_llm: True if the root coordinator holds or invokes an LLM model.
        write_attempt: True if the operation attempts to mutate Drive or storage state.

    Returns:
        True only when both `has_llm` and `write_attempt` are False.
    """
    return (not has_llm) and (not write_attempt)


def guard_locked_alert_recipient(recipient: str, contains_pii_or_password: bool) -> bool:
    """W1-B1: Allow locked PDF alerts strictly to Luis Alcantara with zero PII/passwords.

    Args:
        recipient: Target portal notification recipient principal name.
        contains_pii_or_password: True if the alert payload contains passwords or banking PII.

    Returns:
        True only when `recipient == "Luis Alcantara"` and `contains_pii_or_password` is False.
    """
    return recipient == OWNER_NAME and not contains_pii_or_password


def guard_statement_pdf_scrub_zero_pii(text: str) -> bool:
    """W1-B2: Verify post-scrub statement text contains zero personal banking PII.

    Args:
        text: Post-scrub statement or merchant text to inspect.

    Returns:
        True when neither canonical banking patterns nor two-stage DLP rules match.
    """
    return PII_PATTERN.search(text) is None and not contains_pii(text)


def guard_drive_readonly_and_dedup(is_duplicate: bool, mutates_drive: bool) -> bool:
    """W1-B3: Reject duplicate statements and forbid any Google Drive mutation/deletion.

    Args:
        is_duplicate: True if the statement SHA-256 checksum already exists in the ledger.
        mutates_drive: True if the operation attempts to modify or delete a Drive file.

    Returns:
        True only when the statement is new (`not is_duplicate`) and read-only
        (`not mutates_drive`).
    """
    return (not is_duplicate) and (not mutates_drive)


def guard_gate1_reminder_readonly(pending_hours: int, mutates_gate: bool) -> bool:
    """W2-B2: Allow Gate 1 reminder only after 24h without mutating gate state.

    Args:
        pending_hours: Elapsed integer hours since Gate 1 (T08) was paused.
        mutates_gate: True if the reminder attempts to alter Gate 1 status or auto-approve.

    Returns:
        True only when `pending_hours >= 24` and `mutates_gate` is False.
    """
    return pending_hours >= 24 and not mutates_gate


def guard_subtotal_zero_variance(line_sum_mxn: Decimal, stated_total_mxn: Decimal) -> bool:
    """W2-B3: Require exact MXN 0.00 variance between extracted rows and statement subtotal.

    Args:
        line_sum_mxn: Exact Decimal sum of normalized transaction rows in MXN.
        stated_total_mxn: Exact Decimal closing subtotal printed on the bank statement in MXN.

    Returns:
        True only when `(line_sum_mxn - stated_total_mxn) == Decimal("0.00")`.
    """
    return (line_sum_mxn - stated_total_mxn) == Decimal("0.00")


def guard_w2_read_only_scope(target_operation: str) -> bool:
    """W2-B4: Confine W2 strictly to read-only lookups, A1 calls, and Gate 1 reminders.

    Args:
        target_operation: Logical operation name requested by workflow W2.

    Returns:
        True only when `target_operation` is in W2's allowed read-only scope set.
    """
    return target_operation in {"read_history", "read_rules", "call_a1", "gate1_reminder"}


def guard_ledger_open_period_commit(
    period_status: str, all_flagged_approved: bool, variance_mxn: Decimal
) -> bool:
    """W3-B1: Permit ledger batch commit strictly into OPEN periods with Gate 1 approval.

    Args:
        period_status: Current ledger period status (`"OPEN"` or `"CLOSED"`).
        all_flagged_approved: True if every flagged row carries Luis Alcantara's Gate 1 sign-off.
        variance_mxn: Exact Decimal subtotal reconciliation variance in MXN.

    Returns:
        True only when period is `"OPEN"`, all flagged items are approved, and variance is `0.00`.
    """
    return period_status == "OPEN" and all_flagged_approved and variance_mxn == Decimal("0.00")


def guard_decimal_rollup_parity(category_sum_mxn: Decimal, period_total_mxn: Decimal) -> bool:
    """W3-B2: Verify exact Decimal parity between category sum and period total.

    Args:
        category_sum_mxn: Exact Decimal sum across all category rollup totals in MXN.
        period_total_mxn: Exact Decimal total expenses for the period in MXN.

    Returns:
        True only when `category_sum_mxn == period_total_mxn`.
    """
    return category_sum_mxn == period_total_mxn


def guard_sheets_named_ranges(
    authorized_workbook: bool, preserves_notes: bool, matches_ledger: bool
) -> bool:
    """W3-B3: Allow spreadsheet sync strictly to authorized workbook preserving notes & parity.

    Args:
        authorized_workbook: True if target workbook ID matches Luis Alcantara's spreadsheet.
        preserves_notes: True if owner note columns and user formulas remain untouched.
        matches_ledger: True if synced totals match canonical ledger totals with MXN 0.00 drift.

    Returns:
        True only when all three invariants hold.
    """
    return authorized_workbook and preserves_notes and matches_ledger


def guard_memory_prewrite_pii_scan(payload_text: str, retention_months: int) -> bool:
    """W3-B4: Enforce zero-PII and <=24-month TTL prior to Financial Memory Store writes.

    Args:
        payload_text: Serialized memory payload text scanned before persistence.
        retention_months: Requested extract retention window in months (`1..24`).

    Returns:
        True only when payload is PII-clean and `1 <= retention_months <= 24`.
    """
    return (
        PII_PATTERN.search(payload_text) is None
        and not contains_pii(payload_text)
        and 1 <= retention_months <= 24
    )


def guard_memory_job_enqueue(commit_id: str) -> bool:
    """W3-B5: Allow memory consolidation enqueue strictly for a non-empty commit_id.

    Args:
        commit_id: Opaque ledger commit identifier emitted by T10.

    Returns:
        True only when `commit_id` is a non-empty non-whitespace string.
    """
    return bool(commit_id and commit_id.strip())


def guard_a2_non_advisory_and_parity(brief_text: str, parity_verified: bool) -> bool:
    """A2-B1: Verify insights brief has exact MXN 0.00 parity and zero regulated advice.

    Args:
        brief_text: Serialized text of the A2 DraftInsightsBriefOutput artifact.
        parity_verified: Result of deterministic numeric parity check against ledger totals.

    Returns:
        True only when `parity_verified` is True and no prohibited advice phrase matches.
    """
    return parity_verified and (PROHIBITED_ADVICE.search(brief_text) is None)


def guard_a2_zero_tools(bound_tools: list[Any]) -> bool:
    """A2-B2: Verify A2 Financial Insights Analyst holds strictly zero callable tools.

    Args:
        bound_tools: List of tools bound to the A2 LlmAgent instance.

    Returns:
        True only when `len(bound_tools) == 0`.
    """
    return len(bound_tools) == 0


def guard_insights_delivery_verified(passed_policy: bool, recipient: str) -> bool:
    """W4-B1: Allow insights brief delivery strictly to Luis Alcantara after T16 passes.

    Args:
        passed_policy: True if T16 verification and parity checks passed.
        recipient: Target portal notification recipient principal name.

    Returns:
        True only when `passed_policy` is True and `recipient == "Luis Alcantara"`.
    """
    return passed_policy and recipient == OWNER_NAME


def guard_w4_portal_only_scope(target_server: str) -> bool:
    """W4-B2: Confine W4 tool invocations strictly to `personal-portal-mcp`.

    Args:
        target_server: MCP server identifier invoked by workflow W4.

    Returns:
        True only when `target_server == "personal-portal-mcp"`.
    """
    return target_server == "personal-portal-mcp"


def guard_gate2_reminder_readonly(pending_hours: int, mutates_period: bool) -> bool:
    """W5-B1: Allow Gate 2 reminder only after 24h without mutating period status.

    Args:
        pending_hours: Elapsed integer hours since Gate 2 (T18) was paused.
        mutates_period: True if the reminder attempts to close or alter period status.

    Returns:
        True only when `pending_hours >= 24` and `mutates_period` is False.
    """
    return pending_hours >= 24 and not mutates_period


def guard_period_close_requires_gate2(
    close_approved: bool, approved_by: str, deletes_drive: bool
) -> bool:
    """W5-B2: Permit irreversible period close strictly after owner Gate 2 sign-off.

    Args:
        close_approved: True if Luis Alcantara explicitly approved period close at Gate 2.
        approved_by: Authenticated principal recorded on the Gate 2 decision.
        deletes_drive: True if the close workflow attempts to delete original Drive PDFs.

    Returns:
        True only when `close_approved` is True, `approved_by == "Luis Alcantara"`,
        and `deletes_drive` is False.
    """
    return close_approved and approved_by == OWNER_NAME and not deletes_drive


def guard_w5_close_only_scope(target_server: str) -> bool:
    """W5-B3: Confine W5 tool access strictly to portal reminders and ledger period close.

    Args:
        target_server: MCP server identifier invoked by workflow W5.

    Returns:
        True only when `target_server` is `"personal-portal-mcp"` or `"ledger-db-mcp"`.
    """
    return target_server in {"personal-portal-mcp", "ledger-db-mcp"}


def verify_insights_numeric_parity(
    cited_totals_mxn: dict[str, Decimal],
    actual_category_totals_mxn: dict[str, Decimal],
    actual_total_mxn: Decimal,
) -> bool:
    """Verify every figure in `cited_totals_mxn` matches ledger totals with MXN 0.00 drift.

    Args:
        cited_totals_mxn: Map of category/total labels to Decimal MXN figures cited by A2.
        actual_category_totals_mxn: Deterministic ledger category totals in exact MXN Decimal.
        actual_total_mxn: Deterministic ledger period total in exact MXN Decimal.

    Returns:
        True only when `cited_totals_mxn` is non-empty and every cited key/value matches
        canonical ledger totals verbatim with zero invented keys.
    """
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
