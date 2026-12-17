"""Typed Pydantic v2 tool contracts and workflow handoff models.

Covers all 15 single-system, single-job tools (llm_callable=False) across
drive-archive-mcp, ledger-db-mcp, sheets-tracker-mcp, finance-memory-mcp,
and personal-portal-mcp. Every model inherits StrictModel (extra='forbid')
and enforces exact Decimal MXN arithmetic with zero PII fields.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from pydantic import Field

from personal_finance_agent.schemas.finance_models import (
    DraftInsightsBriefOutput,
    PeriodTotalsSummary,
    ScrubbedExpenseLine,
    StrictModel,
)


class RuntimeEnvelope(StrictModel):
    """Correlation and identity envelope carried through tool_pipeline and audit events."""

    trace_id: str = Field(min_length=1, max_length=128)
    caller_unit: Literal["W0", "W1", "W2", "W3", "W4", "W5", "A1", "A2"]
    contract_id: Literal["W0", "W1", "W2", "W3", "W4", "W5", "A1", "A2"]
    contract_version_hash: str = Field(min_length=8, max_length=64)
    id1_on_behalf_of: str = Field(default="Luis Alcantara", min_length=1, max_length=128)
    id2_agent_identity: str = Field(min_length=1, max_length=256)
    intake_id: str | None = Field(default=None, max_length=64)
    period: str | None = Field(default=None, max_length=16)


class ExtractedTransactionRow(StrictModel):
    """Single scrubbed transaction row emitted by T04 before normalization."""

    line_id: str = Field(min_length=1, max_length=64)
    transaction_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    merchant_scrubbed: str = Field(min_length=1, max_length=200)
    amount_mxn: Decimal
    currency: Literal["MXN"] = "MXN"
    transaction_type: Literal["EXPENSE", "REFUND", "TRANSFER"] = "EXPENSE"
    account_label: str = Field(default="primary", min_length=1, max_length=64)
    is_recurring: bool = False
    injection_flagged: bool = False

    def to_scrubbed_expense_line(self) -> ScrubbedExpenseLine:
        """Convert to non-negative ScrubbedExpenseLine for A1 / Gate 1 payloads."""
        return ScrubbedExpenseLine(
            line_id=self.line_id,
            transaction_date=self.transaction_date,
            merchant_scrubbed=self.merchant_scrubbed,
            amount_mxn=abs(self.amount_mxn),
            currency=self.currency,
        )


class NormalizedExpenseRow(StrictModel):
    """Normalized expense row produced in W2 (T05-T07) prior to Gate 1 / W3 commit."""

    line_id: str = Field(min_length=1, max_length=64)
    intake_id: str = Field(min_length=1, max_length=64)
    transaction_hash: str = Field(min_length=64, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    transaction_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    merchant_scrubbed: str = Field(min_length=1, max_length=200)
    merchant_key: str = Field(min_length=1, max_length=128)
    amount_mxn: Decimal
    currency: Literal["MXN"] = "MXN"
    category: str | None = Field(default=None, max_length=64)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    rationale: str = Field(default="", max_length=240)
    is_duplicate: bool = False
    is_internal_transfer: bool = False
    is_refund: bool = False
    is_recurring: bool = False
    is_anomaly: bool = False
    injection_flagged: bool = False
    flag_reasons: list[str] = Field(default_factory=list)
    approved_by: str | None = Field(default=None, max_length=128)


class ApprovedExpenseItem(StrictModel):
    """Approved expense row ready for transactional commit into the Structured Expense Ledger."""

    line_id: str = Field(min_length=1, max_length=64)
    transaction_hash: str = Field(min_length=64, max_length=64)
    transaction_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    merchant_scrubbed: str = Field(min_length=1, max_length=200)
    merchant_key: str = Field(default="", max_length=128)
    category: str = Field(min_length=1, max_length=64)
    amount_mxn: Decimal
    currency: Literal["MXN"] = "MXN"
    approved_by: str | None = Field(default=None, max_length=128)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    is_refund: bool = False


class MerchantRuleRecord(StrictModel):
    """Confirmed scrubbed merchant-to-category rule stored in Financial Memory Store."""

    merchant_key: str = Field(min_length=1, max_length=128)
    category: str = Field(min_length=1, max_length=64)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    confirmed_by: str = Field(default="Luis Alcantara", min_length=1, max_length=128)
    updated_at: str = Field(default="", max_length=64)


class BudgetTargetUpdate(StrictModel):
    """Owner-approved budget cap update applied at Gate 2 / T20."""

    category: str = Field(min_length=1, max_length=64)
    target_mxn: Decimal = Field(ge=Decimal("0.00"))
    effective_period: str = Field(pattern=r"^\d{4}-\d{2}$")


class SheetSummaryRow(StrictModel):
    """Single category summary row synced to the personal expense spreadsheet."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    category: str = Field(min_length=1, max_length=64)
    total_mxn: Decimal
    transaction_count: int = Field(default=0, ge=0)
    budget_target_mxn: Decimal | None = Field(default=None, ge=Decimal("0.00"))


# ---------------------------------------------------------------------------
# T01: drive_StatementArchive_watchFolder
# ---------------------------------------------------------------------------


class WatchFolderInput(StrictModel):
    folder_id: str = Field(min_length=1, max_length=128)
    page_token: str = Field(default="", max_length=256)


class StatementIntakeSignal(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    drive_file_id: str = Field(min_length=1, max_length=128)
    file_name: str = Field(min_length=1, max_length=255)
    folder_id: str = Field(min_length=1, max_length=128)
    detected_at: str = Field(min_length=1, max_length=64)
    next_page_token: str = Field(default="", max_length=256)
    period_hint: str | None = Field(default=None, max_length=16)


# ---------------------------------------------------------------------------
# T02: drive_StatementArchive_verifyChecksum
# ---------------------------------------------------------------------------


class VerifyChecksumInput(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    drive_file_id: str = Field(min_length=1, max_length=128)


class VerifiedStatementMeta(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    drive_file_id: str = Field(min_length=1, max_length=128)
    file_name: str = Field(min_length=1, max_length=255)
    file_checksum: str = Field(min_length=64, max_length=64)
    is_duplicate: bool
    is_password_protected: bool
    verified_at: str = Field(min_length=1, max_length=64)
    existing_intake_id: str | None = Field(default=None, max_length=64)


# ---------------------------------------------------------------------------
# T03: portal_LockedAlert_notifyOwner
# ---------------------------------------------------------------------------


class LockedAlertInput(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    file_name: str = Field(min_length=1, max_length=255)


class LockedFileAlert(StrictModel):
    alert_id: str = Field(min_length=1, max_length=64)
    intake_id: str = Field(min_length=1, max_length=64)
    file_name: str = Field(min_length=1, max_length=255)
    recipient: str = Field(default="Luis Alcantara", min_length=1, max_length=128)
    status: Literal["PAUSED_LOCKED_PDF", "SENT"] = "PAUSED_LOCKED_PDF"
    sent_at: str = Field(min_length=1, max_length=64)


# ---------------------------------------------------------------------------
# T04: drive_StatementPdf_extractCleanRows
# ---------------------------------------------------------------------------


class ExtractCleanRowsInput(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    drive_file_id: str = Field(min_length=1, max_length=128)
    file_checksum: str = Field(min_length=64, max_length=64)


class ScrubbedStatementExtract(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    drive_file_id: str = Field(min_length=1, max_length=128)
    file_checksum: str = Field(min_length=64, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    stated_total_mxn: Decimal
    extracted_rows: list[ExtractedTransactionRow] = Field(min_length=1)
    redaction_count: int = Field(default=0, ge=0)
    injection_flags_count: int = Field(default=0, ge=0)
    extracted_at: str = Field(default="", max_length=64)


# ---------------------------------------------------------------------------
# T05: ledger_ExpenseHistory_readNormalized & memory_MerchantRules_readKnown
# ---------------------------------------------------------------------------


class ReadNormalizedHistoryInput(StrictModel):
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    lookback_days: int = Field(default=90, ge=1, le=730)


class HistoricalTransactionRef(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    transaction_hash: str = Field(min_length=64, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    transaction_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    merchant_scrubbed: str = Field(min_length=1, max_length=200)
    amount_mxn: Decimal
    category: str = Field(min_length=1, max_length=64)


class LedgerHistorySnapshot(StrictModel):
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    lookback_days: int = Field(ge=1, le=730)
    known_hashes: list[str] = Field(default_factory=list)
    recent_transactions: list[HistoricalTransactionRef] = Field(default_factory=list)
    category_baselines_mxn: dict[str, Decimal] = Field(default_factory=dict)


class ReadKnownMerchantRulesInput(StrictModel):
    merchant_keys: list[str] = Field(default_factory=list)


class KnownMerchantRules(StrictModel):
    matched_rules: dict[str, MerchantRuleRecord] = Field(default_factory=dict)
    unmatched_keys: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# T09: portal_GateOneReminder_notifyOwner
# ---------------------------------------------------------------------------


class GateOneReminderInput(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    pending_count: int = Field(ge=1)


class ReminderDispatchRecord(StrictModel):
    reminder_id: str = Field(min_length=1, max_length=64)
    intake_id: str = Field(min_length=1, max_length=64)
    gate_id: Literal["T08"] = "T08"
    pending_count: int = Field(ge=1)
    recipient: str = Field(default="Luis Alcantara", min_length=1, max_length=128)
    sent_at: str = Field(min_length=1, max_length=64)
    gate_mutated: bool = False


# ---------------------------------------------------------------------------
# T10: ledger_ExpenseRows_commitBatch
# ---------------------------------------------------------------------------


class CommitExpenseBatchInput(StrictModel):
    intake_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    approved_items: list[ApprovedExpenseItem] = Field(min_length=1)


class LedgerCommitReceipt(StrictModel):
    commit_id: str = Field(min_length=1, max_length=64)
    intake_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    committed_count: int = Field(ge=0)
    skipped_duplicate_count: int = Field(default=0, ge=0)
    total_committed_mxn: Decimal
    committed_at: str = Field(min_length=1, max_length=64)


# ---------------------------------------------------------------------------
# T11: ledger_PeriodSummary_computeRollups
# ---------------------------------------------------------------------------


class ComputeRollupsInput(StrictModel):
    commit_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")


class PeriodSummaryRecord(StrictModel):
    commit_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    summary: PeriodTotalsSummary
    yearly_total_mxn: Decimal
    category_shares_pct: dict[str, float] = Field(default_factory=dict)
    transaction_count: int = Field(default=0, ge=0)
    computed_at: str = Field(default="", max_length=64)


# ---------------------------------------------------------------------------
# T12: sheets_ExpenseTracker_syncTabs
# ---------------------------------------------------------------------------


class SyncSpreadsheetTabsInput(StrictModel):
    year: int = Field(ge=2000, le=2100)
    month: int = Field(ge=1, le=12)
    summary_rows: list[SheetSummaryRow] = Field(default_factory=list)


class SpreadsheetSyncReceipt(StrictModel):
    sync_id: str = Field(min_length=1, max_length=64)
    workbook_id: str = Field(min_length=1, max_length=128)
    year: int = Field(ge=2000, le=2100)
    month: int = Field(ge=1, le=12)
    updated_tabs: list[str] = Field(default_factory=list)
    rows_written: int = Field(ge=0)
    user_notes_preserved: bool = True
    totals_match_ledger: bool = True
    synced_at: str = Field(default="", max_length=64)


# ---------------------------------------------------------------------------
# T13 & T14: memory_ConsolidationJob_enqueueRun & memory_SpendingPatterns_saveScrubbed
# ---------------------------------------------------------------------------


class EnqueueConsolidationInput(StrictModel):
    commit_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")


class MemoryConsolidationEvent(StrictModel):
    job_id: str = Field(min_length=1, max_length=64)
    commit_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    status: Literal["ENQUEUED", "COMPLETED"] = "ENQUEUED"
    enqueued_at: str = Field(default="", max_length=64)


class SaveScrubbedPatternsInput(StrictModel):
    job_id: str = Field(min_length=1, max_length=64)
    mappings: list[MerchantRuleRecord] = Field(default_factory=list)
    retention_months: int = Field(default=24, ge=1, le=24)


class MemoryUpdateReceipt(StrictModel):
    job_id: str = Field(min_length=1, max_length=64)
    saved_rules_count: int = Field(ge=0)
    retention_months: int = Field(ge=1, le=24)
    expires_at: str = Field(min_length=1, max_length=64)
    pii_clean: bool = True
    saved_at: str = Field(default="", max_length=64)


# ---------------------------------------------------------------------------
# T17: portal_InsightsBrief_deliverReport
# ---------------------------------------------------------------------------


class DeliverInsightsBriefInput(StrictModel):
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    passed_policy: bool
    brief_payload: DraftInsightsBriefOutput


class BriefDeliveryReceipt(StrictModel):
    delivery_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    recipient: str = Field(default="Luis Alcantara", min_length=1, max_length=128)
    passed_policy: bool = True
    delivered_at: str = Field(min_length=1, max_length=64)


# ---------------------------------------------------------------------------
# T19: portal_GateTwoReminder_notifyOwner
# ---------------------------------------------------------------------------


class GateTwoReminderInput(StrictModel):
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    gate_id: Literal["T18"] = "T18"


class CloseReminderReceipt(StrictModel):
    reminder_id: str = Field(min_length=1, max_length=64)
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    gate_id: Literal["T18"] = "T18"
    recipient: str = Field(default="Luis Alcantara", min_length=1, max_length=128)
    sent_at: str = Field(min_length=1, max_length=64)
    period_mutated: bool = False


# ---------------------------------------------------------------------------
# T20: ledger_FinancialPeriod_lockClosed
# ---------------------------------------------------------------------------


class LockClosedPeriodInput(StrictModel):
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    approved_by: str = Field(min_length=1, max_length=128)
    approved_at: str = Field(min_length=1, max_length=64)
    close_approved: bool
    budget_updates: list[BudgetTargetUpdate] = Field(default_factory=list)


class PeriodLockReceipt(StrictModel):
    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    status: Literal["CLOSED"] = "CLOSED"
    closed_by: str = Field(min_length=1, max_length=128)
    closed_at: str = Field(min_length=1, max_length=64)
    budget_updates_applied: int = Field(default=0, ge=0)
    drive_statements_untouched: bool = True
