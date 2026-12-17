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

    trace_id: str = Field(
        min_length=1,
        max_length=128,
        description="Distributed OpenTelemetry trace identifier correlating workflow steps.",
    )
    caller_unit: Literal["W0", "W1", "W2", "W3", "W4", "W5", "A1", "A2"] = Field(
        description="Contract identifier of the invoking workflow or agent unit.",
    )
    contract_id: Literal["W0", "W1", "W2", "W3", "W4", "W5", "A1", "A2"] = Field(
        description="Pinned delegation contract identifier recorded in audit telemetry.",
    )
    contract_version_hash: str = Field(
        min_length=8,
        max_length=64,
        description="Hexadecimal contract version hash pinned for the invoking unit.",
    )
    id1_on_behalf_of: str = Field(
        default="Luis Alcantara",
        min_length=1,
        max_length=128,
        description="Human principal identity on whose behalf the action executes (sole owner).",
    )
    id2_agent_identity: str = Field(
        min_length=1,
        max_length=256,
        description="System-attested Agent Identity URI for the invoking Agent Runtime unit.",
    )
    intake_id: str | None = Field(
        default=None,
        max_length=64,
        description="Optional statement intake identifier scoped to W0-W3 workflows.",
    )
    period: str | None = Field(
        default=None,
        max_length=16,
        description="Optional YYYY-MM financial period scoped to W3-W5 workflows.",
    )


class ExtractedTransactionRow(StrictModel):
    """Single scrubbed transaction row emitted by T04 before normalization."""

    line_id: str = Field(
        min_length=1,
        max_length=64,
        description="Deterministic row identifier within the extracted statement.",
    )
    transaction_date: str = Field(
        pattern=r"^\d{4}-\d{2}-\d{2}$",
        description="ISO-8601 transaction posting date in YYYY-MM-DD format.",
    )
    merchant_scrubbed: str = Field(
        min_length=1,
        max_length=200,
        description="PII-scrubbed and prompt-shielded merchant description text.",
    )
    amount_mxn: Decimal = Field(
        description=(
            "Signed exact MXN amount (positive for expenses, negative for refunds/credits)."
        ),
    )
    currency: Literal["MXN"] = Field(
        default="MXN",
        description="ISO-4217 currency code pinned strictly to MXN.",
    )
    transaction_type: Literal["EXPENSE", "REFUND", "TRANSFER"] = Field(
        default="EXPENSE",
        description="Extracted transaction classification: EXPENSE, REFUND, or TRANSFER.",
    )
    account_label: str = Field(
        default="primary",
        min_length=1,
        max_length=64,
        description="Non-PII synthetic account alias (never an account number, PAN, or CLABE).",
    )
    is_recurring: bool = Field(
        default=False,
        description="True when the statement marks the charge as a recurring subscription/payment.",
    )
    injection_flagged: bool = Field(
        default=False,
        description="True when prompt-injection screening flagged the raw merchant text.",
    )

    def to_scrubbed_expense_line(self) -> ScrubbedExpenseLine:
        """Convert this row to a non-negative ScrubbedExpenseLine for A1 or Gate 1.

        Returns:
            ScrubbedExpenseLine with exact non-negative Decimal MXN magnitude.
        """
        return ScrubbedExpenseLine(
            line_id=self.line_id,
            transaction_date=self.transaction_date,
            merchant_scrubbed=self.merchant_scrubbed,
            amount_mxn=abs(self.amount_mxn),
            currency=self.currency,
        )


class NormalizedExpenseRow(StrictModel):
    """Normalized expense row produced in W2 (T05-T07) prior to Gate 1 / W3 commit."""

    line_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique row identifier within the statement intake.",
    )
    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Parent statement intake identifier.",
    )
    transaction_hash: str = Field(
        min_length=64,
        max_length=64,
        description="64-character SHA-256 deduplication fingerprint for the normalized row.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Posting financial period in YYYY-MM format.",
    )
    transaction_date: str = Field(
        pattern=r"^\d{4}-\d{2}-\d{2}$",
        description="ISO-8601 transaction posting date in YYYY-MM-DD format.",
    )
    merchant_scrubbed: str = Field(
        min_length=1,
        max_length=200,
        description="PII-scrubbed merchant label displayed in Gate 1 and stored in ledger.",
    )
    merchant_key: str = Field(
        min_length=1,
        max_length=128,
        description="Canonical normalized lookup key used to match Financial Memory Store rules.",
    )
    amount_mxn: Decimal = Field(
        description="Signed exact MXN amount (negative for refunds, positive for expenses).",
    )
    currency: Literal["MXN"] = Field(
        default="MXN",
        description="ISO-4217 currency code pinned strictly to MXN.",
    )
    category: str | None = Field(
        default=None,
        max_length=64,
        description="Assigned spending category from known rules, A1 prediction, or owner edit.",
    )
    confidence: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Category confidence score in [0.0, 1.0] (1.0 for known deterministic rules).",
    )
    rationale: str = Field(
        default="",
        max_length=240,
        description="Short plain-English rationale explaining the category assignment.",
    )
    is_duplicate: bool = Field(
        default=False,
        description="True when transaction_hash already exists in prior ledger history.",
    )
    is_internal_transfer: bool = Field(
        default=False,
        description="True when matched to an opposite-sign MXN transfer within 3 days (DEC-05).",
    )
    is_refund: bool = Field(
        default=False,
        description="True when the row represents a merchant refund posted forward in open month.",
    )
    is_recurring: bool = Field(
        default=False,
        description="True when the transaction is a recognized recurring charge.",
    )
    is_anomaly: bool = Field(
        default=False,
        description="True when deterministic checks flag unusual spend or injection risk.",
    )
    injection_flagged: bool = Field(
        default=False,
        description="True when prompt-injection content was detected during T04/A1 screening.",
    )
    flag_reasons: list[str] = Field(
        default_factory=list,
        description="List of deterministic reasons causing Gate 1 human review.",
    )
    approved_by: str | None = Field(
        default=None,
        max_length=128,
        description="Owner identity who approved the row at Gate 1, or None for routine auto-pass.",
    )


class ApprovedExpenseItem(StrictModel):
    """Approved expense row ready for transactional commit into the Structured Expense Ledger."""

    line_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique line identifier within the statement intake.",
    )
    transaction_hash: str = Field(
        min_length=64,
        max_length=64,
        description="64-character SHA-256 fingerprint forming composite ledger primary key.",
    )
    transaction_date: str = Field(
        pattern=r"^\d{4}-\d{2}-\d{2}$",
        description="ISO-8601 transaction date in YYYY-MM-DD format.",
    )
    merchant_scrubbed: str = Field(
        min_length=1,
        max_length=200,
        description="PII-scrubbed merchant label persisted in the canonical ledger.",
    )
    merchant_key: str = Field(
        default="",
        max_length=128,
        description="Canonical merchant key persisted to memory rules upon consolidation.",
    )
    category: str = Field(
        min_length=1,
        max_length=64,
        description="Confirmed personal spending category.",
    )
    amount_mxn: Decimal = Field(
        description="Signed exact MXN amount stored as NUMERIC(14,2) in the ledger.",
    )
    currency: Literal["MXN"] = Field(
        default="MXN",
        description="ISO-4217 currency code pinned strictly to MXN.",
    )
    approved_by: str | None = Field(
        default=None,
        max_length=128,
        description="Owner identity recorded for Gate 1 approved items.",
    )
    confidence: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
        description="Final confidence score in [0.0, 1.0] after rule lookup or owner review.",
    )
    is_refund: bool = Field(
        default=False,
        description="True if this approved item is a refund credited in the open posting month.",
    )


class MerchantRuleRecord(StrictModel):
    """Confirmed scrubbed merchant-to-category rule stored in Financial Memory Store."""

    merchant_key: str = Field(
        min_length=1,
        max_length=128,
        description="Canonical PII-free normalized merchant key.",
    )
    category: str = Field(
        min_length=1,
        max_length=64,
        description="Confirmed personal spending category mapped to merchant_key.",
    )
    confidence: float = Field(
        default=1.0,
        ge=0.0,
        le=1.0,
        description="Confidence score in [0.0, 1.0] for the stored merchant mapping.",
    )
    confirmed_by: str = Field(
        default="Luis Alcantara",
        min_length=1,
        max_length=128,
        description="Owner principal who confirmed the merchant rule.",
    )
    updated_at: str = Field(
        default="",
        max_length=64,
        description="ISO-8601 UTC timestamp when the rule was last confirmed or updated.",
    )


class BudgetTargetUpdate(StrictModel):
    """Owner-approved budget cap update applied at Gate 2 / T20."""

    category: str = Field(
        min_length=1,
        max_length=64,
        description="Spending category whose monthly MXN budget target is updated.",
    )
    target_mxn: Decimal = Field(
        ge=Decimal("0.00"),
        description="New non-negative monthly budget target in exact MXN Decimal.",
    )
    effective_period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) from which the updated budget target takes effect.",
    )


class SheetSummaryRow(StrictModel):
    """Single category summary row synced to the personal expense spreadsheet."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Reporting month in YYYY-MM format.",
    )
    category: str = Field(
        min_length=1,
        max_length=64,
        description="Approved personal spending category label.",
    )
    total_mxn: Decimal = Field(
        description="Exact deterministic category total in MXN matching the ledger.",
    )
    transaction_count: int = Field(
        default=0,
        ge=0,
        description="Number of ledger transactions included in this category total.",
    )
    budget_target_mxn: Decimal | None = Field(
        default=None,
        ge=Decimal("0.00"),
        description="Optional active monthly MXN budget target for comparison.",
    )


# ---------------------------------------------------------------------------
# T01: drive_StatementArchive_watchFolder
# ---------------------------------------------------------------------------


class WatchFolderInput(StrictModel):
    """Input schema for T01 drive_StatementArchive_watchFolder."""

    folder_id: str = Field(
        min_length=1,
        max_length=128,
        description="Identifier of Luis Alcantara's designated Google Drive statements folder.",
    )
    page_token: str = Field(
        default="",
        max_length=256,
        description=(
            "Opaque pagination cursor from the previous folder watch poll (empty for first)."
        ),
    )


class StatementIntakeSignal(StrictModel):
    """Output schema for T01 drive_StatementArchive_watchFolder (metadata only, zero content)."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique deterministic intake identifier assigned to the detected file.",
    )
    drive_file_id: str = Field(
        min_length=1,
        max_length=128,
        description="Google Drive file identifier of the newly saved bank statement PDF.",
    )
    file_name: str = Field(
        min_length=1,
        max_length=255,
        description="Original PDF filename in the statements folder (metadata only).",
    )
    folder_id: str = Field(
        min_length=1,
        max_length=128,
        description="Designated Google Drive folder identifier containing the file.",
    )
    detected_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the file arrival was detected.",
    )
    next_page_token: str = Field(
        default="",
        max_length=256,
        description=(
            "Pagination cursor to pass to the next watchFolder poll without skipping files."
        ),
    )
    period_hint: str | None = Field(
        default=None,
        max_length=16,
        description="Optional YYYY-MM period inferred from filename metadata.",
    )


# ---------------------------------------------------------------------------
# T02: drive_StatementArchive_verifyChecksum
# ---------------------------------------------------------------------------


class VerifyChecksumInput(StrictModel):
    """Input schema for T02 drive_StatementArchive_verifyChecksum."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier generated by T01.",
    )
    drive_file_id: str = Field(
        min_length=1,
        max_length=128,
        description="Google Drive file identifier to inspect read-only in memory.",
    )


class VerifiedStatementMeta(StrictModel):
    """Output schema for T02 drive_StatementArchive_verifyChecksum."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier being verified.",
    )
    drive_file_id: str = Field(
        min_length=1,
        max_length=128,
        description="Google Drive file identifier of the statement PDF.",
    )
    file_name: str = Field(
        min_length=1,
        max_length=255,
        description="Statement PDF filename.",
    )
    file_checksum: str = Field(
        min_length=64,
        max_length=64,
        description="64-character lowercase SHA-256 hex digest of the raw PDF bytes.",
    )
    is_duplicate: bool = Field(
        description="True if file_checksum already exists in ledger statement_checksums.",
    )
    is_password_protected: bool = Field(
        description="True if the PDF is encrypted/password-locked (triggers T03 pause).",
    )
    verified_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp of checksum and lock verification.",
    )
    existing_intake_id: str | None = Field(
        default=None,
        max_length=64,
        description="Prior intake_id if is_duplicate is True, otherwise None.",
    )


# ---------------------------------------------------------------------------
# T03: portal_LockedAlert_notifyOwner
# ---------------------------------------------------------------------------


class LockedAlertInput(StrictModel):
    """Input schema for T03 portal_LockedAlert_notifyOwner."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier paused due to PDF password protection.",
    )
    file_name: str = Field(
        min_length=1,
        max_length=255,
        description=(
            "PII-free filename of the locked PDF (never includes passwords or banking IDs)."
        ),
    )


class LockedFileAlert(StrictModel):
    """Output schema for T03 portal_LockedAlert_notifyOwner."""

    alert_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique notification receipt identifier from the Personal Notification Portal.",
    )
    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Paused statement intake identifier referenced by the alert.",
    )
    file_name: str = Field(
        min_length=1,
        max_length=255,
        description="Locked PDF filename surfaced to Luis Alcantara.",
    )
    recipient: str = Field(
        default="Luis Alcantara",
        min_length=1,
        max_length=128,
        description="Sole authorized alert recipient (strictly Luis Alcantara).",
    )
    status: Literal["PAUSED_LOCKED_PDF", "SENT"] = Field(
        default="PAUSED_LOCKED_PDF",
        description="Locked-statement notification delivery status.",
    )
    sent_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the alert was dispatched.",
    )


# ---------------------------------------------------------------------------
# T04: drive_StatementPdf_extractCleanRows
# ---------------------------------------------------------------------------


class ExtractCleanRowsInput(StrictModel):
    """Input schema for T04 drive_StatementPdf_extractCleanRows."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier for extraction and scrubbing.",
    )
    drive_file_id: str = Field(
        min_length=1,
        max_length=128,
        description="Google Drive file identifier of the unlocked statement PDF.",
    )
    file_checksum: str = Field(
        min_length=64,
        max_length=64,
        description="Expected 64-character SHA-256 checksum verified during T02.",
    )


class ScrubbedStatementExtract(StrictModel):
    """Output schema for T04 drive_StatementPdf_extractCleanRows."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier.",
    )
    drive_file_id: str = Field(
        min_length=1,
        max_length=128,
        description="Google Drive file identifier of the processed PDF.",
    )
    file_checksum: str = Field(
        min_length=64,
        max_length=64,
        description="Verified 64-character SHA-256 digest of the statement PDF.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Statement reporting month in YYYY-MM format.",
    )
    stated_total_mxn: Decimal = Field(
        description="Exact closing subtotal printed on the bank statement in MXN.",
    )
    extracted_rows: list[ExtractedTransactionRow] = Field(
        min_length=1,
        description="Non-empty list of PII-scrubbed and prompt-screened transaction rows.",
    )
    redaction_count: int = Field(
        default=0,
        ge=0,
        description="Count of personal banking PII tokens redacted during two-stage scrubbing.",
    )
    injection_flags_count: int = Field(
        default=0,
        ge=0,
        description="Count of extracted rows flagged for embedded prompt-injection patterns.",
    )
    extracted_at: str = Field(
        default="",
        max_length=64,
        description="ISO-8601 UTC timestamp when extraction and zero-PII verification completed.",
    )


# ---------------------------------------------------------------------------
# T05: ledger_ExpenseHistory_readNormalized & memory_MerchantRules_readKnown
# ---------------------------------------------------------------------------


class ReadNormalizedHistoryInput(StrictModel):
    """Input schema for T05 ledger_ExpenseHistory_readNormalized."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Target financial period (YYYY-MM) for history and baseline lookup.",
    )
    lookback_days: int = Field(
        default=90,
        ge=1,
        le=730,
        description="Lookback window in days (1-730) for duplicate and internal-transfer checks.",
    )


class HistoricalTransactionRef(StrictModel):
    """Compact historical ledger row reference used for dedup and transfer matching."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Intake identifier under which the historical row was committed.",
    )
    transaction_hash: str = Field(
        min_length=64,
        max_length=64,
        description="64-character SHA-256 fingerprint of the historical expense row.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) of the historical transaction.",
    )
    transaction_date: str = Field(
        pattern=r"^\d{4}-\d{2}-\d{2}$",
        description="ISO-8601 transaction date in YYYY-MM-DD format.",
    )
    merchant_scrubbed: str = Field(
        min_length=1,
        max_length=200,
        description="PII-scrubbed merchant description from the ledger.",
    )
    amount_mxn: Decimal = Field(
        description="Signed exact MXN amount of the historical transaction.",
    )
    category: str = Field(
        min_length=1,
        max_length=64,
        description="Committed spending category of the historical transaction.",
    )


class LedgerHistorySnapshot(StrictModel):
    """Output schema for T05 ledger_ExpenseHistory_readNormalized."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Target financial period (YYYY-MM) queried.",
    )
    lookback_days: int = Field(
        ge=1,
        le=730,
        description="Lookback window in days applied to the ledger query.",
    )
    known_hashes: list[str] = Field(
        default_factory=list,
        description="Previously committed transaction_hash values for deduplication.",
    )
    recent_transactions: list[HistoricalTransactionRef] = Field(
        default_factory=list,
        description="Recent normalized ledger entries for 3-day internal-transfer matching.",
    )
    category_baselines_mxn: dict[str, Decimal] = Field(
        default_factory=dict,
        description="Historical average monthly MXN spend per category for anomaly detection.",
    )


class ReadKnownMerchantRulesInput(StrictModel):
    """Input schema for T05 memory_MerchantRules_readKnown."""

    merchant_keys: list[str] = Field(
        default_factory=list,
        description="Canonical normalized merchant keys to resolve deterministically.",
    )


class KnownMerchantRules(StrictModel):
    """Output schema for T05 memory_MerchantRules_readKnown."""

    matched_rules: dict[str, MerchantRuleRecord] = Field(
        default_factory=dict,
        description="Mapping of matched merchant_key to confirmed MerchantRuleRecord.",
    )
    unmatched_keys: list[str] = Field(
        default_factory=list,
        description="Merchant keys absent from memory that must be routed to A1 (U6).",
    )


# ---------------------------------------------------------------------------
# T09: portal_GateOneReminder_notifyOwner
# ---------------------------------------------------------------------------


class GateOneReminderInput(StrictModel):
    """Input schema for T09 portal_GateOneReminder_notifyOwner."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier whose Gate 1 (T08) review has been pending >=24h.",
    )
    pending_count: int = Field(
        ge=1,
        description="Count of flagged expense items awaiting Luis Alcantara's Gate 1 decision.",
    )


class ReminderDispatchRecord(StrictModel):
    """Output schema for T09 portal_GateOneReminder_notifyOwner."""

    reminder_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique reminder receipt identifier.",
    )
    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Paused Gate 1 intake identifier.",
    )
    gate_id: Literal["T08"] = Field(
        default="T08",
        description="Fixed gate identifier ('T08' for Gate 1).",
    )
    pending_count: int = Field(
        ge=1,
        description="Number of pending flagged items reported in the reminder.",
    )
    recipient: str = Field(
        default="Luis Alcantara",
        min_length=1,
        max_length=128,
        description="Sole authorized reminder recipient (strictly Luis Alcantara).",
    )
    sent_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the reminder was dispatched.",
    )
    gate_mutated: bool = Field(
        default=False,
        description="Always False; confirms the non-blocking reminder did not mutate Gate 1 state.",
    )


# ---------------------------------------------------------------------------
# T10: ledger_ExpenseRows_commitBatch
# ---------------------------------------------------------------------------


class CommitExpenseBatchInput(StrictModel):
    """Input schema for T10 ledger_ExpenseRows_commitBatch."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier forming part of the composite ledger PK.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Target OPEN financial period in YYYY-MM format.",
    )
    approved_items: list[ApprovedExpenseItem] = Field(
        min_length=1,
        description="Routine and Gate 1 owner-approved expense items to commit transactionally.",
    )


class LedgerCommitReceipt(StrictModel):
    """Output schema for T10 ledger_ExpenseRows_commitBatch."""

    commit_id: str = Field(
        min_length=1,
        max_length=64,
        description="Deterministic ledger commit identifier used downstream by T11 and T13.",
    )
    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Committed statement intake identifier.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="OPEN financial period into which rows were committed.",
    )
    committed_count: int = Field(
        ge=0,
        description="Number of newly inserted expense rows.",
    )
    skipped_duplicate_count: int = Field(
        default=0,
        ge=0,
        description="Number of duplicate rows safely skipped via ON CONFLICT DO NOTHING.",
    )
    total_committed_mxn: Decimal = Field(
        description="Exact Decimal sum in MXN of all newly committed rows in this batch.",
    )
    committed_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp of the transactional ledger commit.",
    )


# ---------------------------------------------------------------------------
# T11: ledger_PeriodSummary_computeRollups
# ---------------------------------------------------------------------------


class ComputeRollupsInput(StrictModel):
    """Input schema for T11 ledger_PeriodSummary_computeRollups."""

    commit_id: str = Field(
        min_length=1,
        max_length=64,
        description="Ledger commit identifier from T10 triggering deterministic rollups.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) for which monthly and yearly rollups are computed.",
    )


class PeriodSummaryRecord(StrictModel):
    """Output schema for T11 ledger_PeriodSummary_computeRollups."""

    commit_id: str = Field(
        min_length=1,
        max_length=64,
        description="Originating ledger commit identifier.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Reporting month in YYYY-MM format.",
    )
    summary: PeriodTotalsSummary = Field(
        description="Exact Decimal monthly totals, category sums, and MoM/YoY percentages.",
    )
    yearly_total_mxn: Decimal = Field(
        description="Exact deterministic year-to-date MXN total for the period's calendar year.",
    )
    category_shares_pct: dict[str, float] = Field(
        default_factory=dict,
        description="Percentage share (0-100) of period total per spending category.",
    )
    transaction_count: int = Field(
        default=0,
        ge=0,
        description="Total count of ledger transactions aggregated in the period.",
    )
    computed_at: str = Field(
        default="",
        max_length=64,
        description="ISO-8601 UTC timestamp when deterministic rollups were computed.",
    )


# ---------------------------------------------------------------------------
# T12: sheets_ExpenseTracker_syncTabs
# ---------------------------------------------------------------------------


class SyncSpreadsheetTabsInput(StrictModel):
    """Input schema for T12 sheets_ExpenseTracker_syncTabs."""

    year: int = Field(
        ge=2000,
        le=2100,
        description="Four-digit calendar year of the yearly summary tab to refresh.",
    )
    month: int = Field(
        ge=1,
        le=12,
        description="Calendar month (1-12) of the monthly detail tab to refresh.",
    )
    summary_rows: list[SheetSummaryRow] = Field(
        default_factory=list,
        description="Deterministic category summary rows matching ledger totals.",
    )


class SpreadsheetSyncReceipt(StrictModel):
    """Output schema for T12 sheets_ExpenseTracker_syncTabs."""

    sync_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique spreadsheet sync receipt identifier.",
    )
    workbook_id: str = Field(
        min_length=1,
        max_length=128,
        description="Authorized personal Expense Spreadsheet workbook identifier.",
    )
    year: int = Field(
        ge=2000,
        le=2100,
        description="Calendar year synchronized.",
    )
    month: int = Field(
        ge=1,
        le=12,
        description="Calendar month (1-12) synchronized.",
    )
    updated_tabs: list[str] = Field(
        default_factory=list,
        description="Names of yearly and monthly tabs refreshed in the workbook.",
    )
    rows_written: int = Field(
        ge=0,
        description="Count of named summary rows written.",
    )
    user_notes_preserved: bool = Field(
        default=True,
        description="Confirms owner note columns and custom formulas were preserved untouched.",
    )
    totals_match_ledger: bool = Field(
        default=True,
        description="Confirms synced spreadsheet totals match canonical ledger totals (MXN 0.00).",
    )
    synced_at: str = Field(
        default="",
        max_length=64,
        description="ISO-8601 UTC timestamp of the spreadsheet synchronization.",
    )


# ---------------------------------------------------------------------------
# T13 & T14: memory_ConsolidationJob_enqueueRun & memory_SpendingPatterns_saveScrubbed
# ---------------------------------------------------------------------------


class EnqueueConsolidationInput(StrictModel):
    """Input schema for T13 memory_ConsolidationJob_enqueueRun."""

    commit_id: str = Field(
        min_length=1,
        max_length=64,
        description="Opaque committed ledger commit_id referencing the source batch (zero PII).",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) associated with the consolidation run.",
    )


class MemoryConsolidationEvent(StrictModel):
    """Output schema for T13 memory_ConsolidationJob_enqueueRun."""

    job_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique asynchronous memory consolidation job identifier.",
    )
    commit_id: str = Field(
        min_length=1,
        max_length=64,
        description="Source committed ledger commit_id.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) queued for consolidation.",
    )
    status: Literal["ENQUEUED", "COMPLETED"] = Field(
        default="ENQUEUED",
        description="Current lifecycle status of the consolidation job.",
    )
    enqueued_at: str = Field(
        default="",
        max_length=64,
        description="ISO-8601 UTC timestamp when the job was enqueued.",
    )


class SaveScrubbedPatternsInput(StrictModel):
    """Input schema for T14 memory_SpendingPatterns_saveScrubbed."""

    job_id: str = Field(
        min_length=1,
        max_length=64,
        description="Consolidation job identifier returned by T13.",
    )
    mappings: list[MerchantRuleRecord] = Field(
        default_factory=list,
        description="PII-free confirmed merchant-to-category rules to persist in memory.",
    )
    retention_months: int = Field(
        default=24,
        ge=1,
        le=24,
        description="Retention window in months (strictly <= 24 per CONF-03).",
    )


class MemoryUpdateReceipt(StrictModel):
    """Output schema for T14 memory_SpendingPatterns_saveScrubbed."""

    job_id: str = Field(
        min_length=1,
        max_length=64,
        description="Consolidation job identifier that completed the write.",
    )
    saved_rules_count: int = Field(
        ge=0,
        description="Number of confirmed merchant rules stored in Financial Memory Store.",
    )
    retention_months: int = Field(
        ge=1,
        le=24,
        description="Applied retention window in months (<= 24).",
    )
    expires_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC expiration timestamp enforcing the 24-month TTL.",
    )
    pii_clean: bool = Field(
        default=True,
        description="Confirms pre-write PII scan passed with zero banking identifiers.",
    )
    saved_at: str = Field(
        default="",
        max_length=64,
        description="ISO-8601 UTC timestamp when patterns were saved.",
    )


# ---------------------------------------------------------------------------
# T17: portal_InsightsBrief_deliverReport
# ---------------------------------------------------------------------------


class DeliverInsightsBriefInput(StrictModel):
    """Input schema for T17 portal_InsightsBrief_deliverReport."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial reporting period (YYYY-MM) covered by the verified insights brief.",
    )
    passed_policy: bool = Field(
        description="Must be True (verified by T16 parity, non-advisory, and zero-PII checks).",
    )
    brief_payload: DraftInsightsBriefOutput = Field(
        description="Policy-verified DraftInsightsBriefOutput artifact to deliver to owner.",
    )


class BriefDeliveryReceipt(StrictModel):
    """Output schema for T17 portal_InsightsBrief_deliverReport."""

    delivery_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique delivery receipt identifier from the Personal Notification Portal.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) of the delivered insights brief.",
    )
    recipient: str = Field(
        default="Luis Alcantara",
        min_length=1,
        max_length=128,
        description="Sole authorized report recipient (strictly Luis Alcantara).",
    )
    passed_policy: bool = Field(
        default=True,
        description="Confirms T16 and OPA allow_insights_brief_delivery both passed.",
    )
    delivered_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the insights brief was delivered.",
    )


# ---------------------------------------------------------------------------
# T19: portal_GateTwoReminder_notifyOwner
# ---------------------------------------------------------------------------


class GateTwoReminderInput(StrictModel):
    """Input schema for T19 portal_GateTwoReminder_notifyOwner."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) whose Gate 2 (T18) review has been pending >=24h.",
    )
    gate_id: Literal["T18"] = Field(
        default="T18",
        description="Fixed gate identifier ('T18' for Gate 2).",
    )


class CloseReminderReceipt(StrictModel):
    """Output schema for T19 portal_GateTwoReminder_notifyOwner."""

    reminder_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique Gate 2 reminder receipt identifier.",
    )
    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) remaining paused at Gate 2.",
    )
    gate_id: Literal["T18"] = Field(
        default="T18",
        description="Fixed gate identifier ('T18' for Gate 2).",
    )
    recipient: str = Field(
        default="Luis Alcantara",
        min_length=1,
        max_length=128,
        description="Sole authorized reminder recipient (strictly Luis Alcantara).",
    )
    sent_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the reminder was dispatched.",
    )
    period_mutated: bool = Field(
        default=False,
        description="Always False; confirms the reminder did not mutate financial period status.",
    )


# ---------------------------------------------------------------------------
# T20: ledger_FinancialPeriod_lockClosed
# ---------------------------------------------------------------------------


class LockClosedPeriodInput(StrictModel):
    """Input schema for T20 ledger_FinancialPeriod_lockClosed."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="OPEN financial period (YYYY-MM) to transition irreversibly to CLOSED.",
    )
    approved_by: str = Field(
        min_length=1,
        max_length=128,
        description="Signed approver principal from Gate 2 (must strictly equal Luis Alcantara).",
    )
    approved_at: str = Field(
        min_length=1,
        max_length=64,
        description="Valid ISO-8601 UTC timestamp of Luis Alcantara's Gate 2 approval.",
    )
    close_approved: bool = Field(
        description="Explicit Gate 2 close approval flag (must be True to lock period).",
    )
    budget_updates: list[BudgetTargetUpdate] = Field(
        default_factory=list,
        description="Optional owner-approved budget cap updates applied atomically with close.",
    )


class PeriodLockReceipt(StrictModel):
    """Output schema for T20 ledger_FinancialPeriod_lockClosed."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) now locked as CLOSED.",
    )
    status: Literal["CLOSED"] = Field(
        default="CLOSED",
        description="Final immutable period status ('CLOSED').",
    )
    closed_by: str = Field(
        min_length=1,
        max_length=128,
        description="Sole owner identity recorded on the immutable period lock.",
    )
    closed_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the period was locked CLOSED.",
    )
    budget_updates_applied: int = Field(
        default=0,
        ge=0,
        description="Count of approved budget target updates applied during period close.",
    )
    drive_statements_untouched: bool = Field(
        default=True,
        description=(
            "Always True; confirms original Google Drive bank statements were not modified."
        ),
    )
