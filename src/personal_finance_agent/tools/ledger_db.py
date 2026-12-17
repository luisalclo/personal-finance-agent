"""Structured Expense Ledger tools (ledger-db-mcp / SRC-019) — T05, T10, T11, T20.

All 4 tools have `llm_callable=False`:
- `ledger_ExpenseHistory_readNormalized` (T05, caller: W2)
- `ledger_ExpenseRows_commitBatch` (T10, caller: W3)
- `ledger_PeriodSummary_computeRollups` (T11, caller: W3)
- `ledger_FinancialPeriod_lockClosed` (T20, caller: W5)
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from personal_finance_agent.guards.guards import (
    guard_decimal_rollup_parity,
    guard_period_close_requires_gate2,
)
from personal_finance_agent.guards.pii_scrubber import assert_zero_pii
from personal_finance_agent.schemas.tool_models import (
    CommitExpenseBatchInput,
    ComputeRollupsInput,
    LedgerCommitReceipt,
    LedgerHistorySnapshot,
    LockClosedPeriodInput,
    PeriodLockReceipt,
    PeriodSummaryRecord,
    ReadNormalizedHistoryInput,
)
from personal_finance_agent.storage.ledger_store import (
    LedgerStoreError,
    LedgerStoreProtocol,
    RollupParityError,
    quantize_mxn,
)


def ledger_ExpenseHistory_readNormalized(
    payload: ReadNormalizedHistoryInput | dict[str, Any],
    *,
    ledger_store: LedgerStoreProtocol,
) -> LedgerHistorySnapshot:
    """T05: Read prior normalized expense hashes and recent rows for dedup & transfer checks.

    Single-system read-only tool (`ledger-db-mcp` / `SRC-019`, `llm_callable=False`,
    allowed caller: `W2`). Provides deterministic transaction hash history, recent
    cross-account entries within `lookback_days` (for 3-day internal transfer exclusion),
    and historical per-category `Decimal` MXN spending baselines.

    Args:
        payload (ReadNormalizedHistoryInput | dict[str, Any]): Strictly validated read
            request containing:
            - `period` (str, pattern `YYYY-MM`): Target statement period defining the
              lookback window end date and prior-period baseline cutoff.
            - `lookback_days` (int, 1..730, default `90`): Number of trailing calendar
              days to include in `recent_transactions`.
        ledger_store (LedgerStoreProtocol): Canonical Structured Expense Ledger backing
            store scoped to read-only access on normalized expense rows.

    Returns:
        LedgerHistorySnapshot: Snapshot containing `known_hashes` (dedup keys),
            `recent_transactions` (`list[HistoricalTransactionRef]`), and
            `category_baselines_mxn` (`dict[str, Decimal]`).

    Raises:
        pydantic.ValidationError: If `payload` fails `ReadNormalizedHistoryInput` validation.
        LedgerStoreError: If the underlying ledger read fails.
    """
    req = (
        payload
        if isinstance(payload, ReadNormalizedHistoryInput)
        else ReadNormalizedHistoryInput.model_validate(payload)
    )
    return ledger_store.read_normalized_history(period=req.period, lookback_days=req.lookback_days)


def ledger_ExpenseRows_commitBatch(
    payload: CommitExpenseBatchInput | dict[str, Any],
    *,
    ledger_store: LedgerStoreProtocol,
) -> LedgerCommitReceipt:
    """T10: Transactionally commit approved expense rows into an OPEN ledger period.

    Single-system reversible-write tool (`ledger-db-mcp` / `SRC-019`, `llm_callable=False`,
    allowed caller: `W3`). Performs a fail-closed zero-PII scan across the batch before
    writing rows idempotently under composite primary key `(intake_id, transaction_hash)`
    with `ON CONFLICT DO NOTHING`. Any write targeting a `CLOSED` period is rejected both
    in application logic and by database-level triggers (`W3-B1`).

    Args:
        payload (CommitExpenseBatchInput | dict[str, Any]): Strictly validated commit
            request containing:
            - `intake_id` (str, 1..64 chars): Statement intake correlation ID forming the
              first half of the composite ledger primary key.
            - `period` (str, pattern `YYYY-MM`): Target `OPEN` financial posting month.
            - `approved_items` (list[ApprovedExpenseItem], min_length=1): Routine and
              Gate-1-approved scrubbed MXN expense/refund items with exact `Decimal`
              `amount_mxn`, 64-hex `transaction_hash`, `category`, and `approved_by`.
        ledger_store (LedgerStoreProtocol): Canonical Structured Expense Ledger store
            enforcing open-period transactional writes.

    Returns:
        LedgerCommitReceipt: Commit receipt containing deterministic `commit_id`,
            `committed_count`, `skipped_duplicate_count`, exact `Decimal`
            `total_committed_mxn`, and UTC `committed_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `CommitExpenseBatchInput` validation.
        PIIDetectedError: If any unredacted personal banking PII is found in the batch.
        ClosedPeriodError: If `period` is already locked `CLOSED`.
        LedgerStoreError: If `approved_items` is empty or the database transaction fails.
    """
    req = (
        payload
        if isinstance(payload, CommitExpenseBatchInput)
        else CommitExpenseBatchInput.model_validate(payload)
    )
    # Fail-closed zero-PII check across batch payload before persisting to canonical ledger
    assert_zero_pii(req.model_dump_json(), context="T10.ledger_ExpenseRows_commitBatch")
    return ledger_store.commit_batch(
        intake_id=req.intake_id,
        period=req.period,
        approved_items=req.approved_items,
    )


def ledger_PeriodSummary_computeRollups(
    payload: ComputeRollupsInput | dict[str, Any],
    *,
    ledger_store: LedgerStoreProtocol,
) -> PeriodSummaryRecord:
    """T11: Compute exact Decimal monthly, yearly, category, MoM, and YoY rollups.

    Single-system deterministic rollup tool (`ledger-db-mcp` / `SRC-019`,
    `llm_callable=False`, allowed caller: `W3`). Aggregates committed ledger rows strictly
    with Python `Decimal` / `NUMERIC(14,2)` arithmetic (zero float drift, zero LLM math),
    sets `mom_change_pct` and `yoy_change_pct` to `None` whenever baseline spend is absent
    or `MXN 0.00`, and asserts `MXN 0.00` parity between category sums and period total
    (`W3-B2`).

    Args:
        payload (ComputeRollupsInput | dict[str, Any]): Strictly validated rollup request
            containing:
            - `commit_id` (str, 1..64 chars): Ledger commit identifier returned by T10
              used as the idempotency prefix (`commit_id:rollups`).
            - `period` (str, pattern `YYYY-MM`): Financial period to aggregate and store
              in `period_summaries`.
        ledger_store (LedgerStoreProtocol): Canonical Structured Expense Ledger store.

    Returns:
        PeriodSummaryRecord: Persisted rollup record containing `PeriodTotalsSummary`
            (`total_expenses_mxn`, `category_totals_mxn`, nullable `mom_change_pct` and
            `yoy_change_pct`), `yearly_total_mxn`, `category_shares_pct`,
            `transaction_count`, and UTC `computed_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `ComputeRollupsInput` validation.
        RollupParityError: If the sum of category totals deviates from `total_expenses_mxn`
            by any non-zero `Decimal` amount (`W3-B2`).
    """
    req = (
        payload
        if isinstance(payload, ComputeRollupsInput)
        else ComputeRollupsInput.model_validate(payload)
    )
    record = ledger_store.compute_rollups(commit_id=req.commit_id, period=req.period)
    category_sum = sum(record.summary.category_totals_mxn.values(), Decimal("0.00"))
    if not guard_decimal_rollup_parity(
        quantize_mxn(category_sum), record.summary.total_expenses_mxn
    ):
        raise RollupParityError(
            f"W3-B2 parity violation: category_sum={category_sum} != "
            f"total_expenses_mxn={record.summary.total_expenses_mxn}."
        )
    return record


def ledger_FinancialPeriod_lockClosed(
    payload: LockClosedPeriodInput | dict[str, Any],
    *,
    ledger_store: LedgerStoreProtocol,
) -> PeriodLockReceipt:
    """T20: Apply owner-approved budget updates and irreversibly lock the financial period.

    Single-system irreversible-write tool (`ledger-db-mcp` / `SRC-019`,
    `llm_callable=False`, allowed caller: `W5`). Enforces `guard_period_close_requires_gate2`
    (`W5-B2`) so a period can only transition to `CLOSED` with explicit signed approval
    from `Luis Alcantara`, atomically writes approved `budget_updates`, activates DB-level
    CLOSED-period write triggers, and never deletes original Google Drive statements.

    Args:
        payload (LockClosedPeriodInput | dict[str, Any]): Strictly validated close-lock
            request containing:
            - `period` (str, pattern `YYYY-MM`): Financial period to lock irreversibly as
              `CLOSED`.
            - `approved_by` (str, 1..128 chars): Authenticated approver name; must equal
              `"Luis Alcantara"`.
            - `approved_at` (str, 1..64 chars): ISO-8601 UTC timestamp of the signed
              Gate 2 (`T18`) approval decision.
            - `close_approved` (bool): Explicit Gate 2 close confirmation flag; must be
              `True` or the lock fails closed.
            - `budget_updates` (list[BudgetTargetUpdate], default `[]`): Optional
              owner-approved category budget cap updates (`category`, `target_mxn`,
              `effective_period`) committed atomically with the period lock.
        ledger_store (LedgerStoreProtocol): Canonical Structured Expense Ledger store.

    Returns:
        PeriodLockReceipt: Immutable close receipt with `period`, `status="CLOSED"`,
            `closed_by`, `closed_at`, `budget_updates_applied`, and
            `drive_statements_untouched=True`.

    Raises:
        pydantic.ValidationError: If `payload` fails `LockClosedPeriodInput` validation.
        LedgerStoreError: If Gate 2 approval is missing, `approved_by` is not
            `"Luis Alcantara"`, or `approved_at` is blank (`W5-B2`).
    """
    req = (
        payload
        if isinstance(payload, LockClosedPeriodInput)
        else LockClosedPeriodInput.model_validate(payload)
    )
    if not guard_period_close_requires_gate2(
        close_approved=req.close_approved,
        approved_by=req.approved_by,
        deletes_drive=False,
    ):
        raise LedgerStoreError(
            "W5-B2 violation: period close requires signed Gate 2 approval from Luis Alcantara."
        )
    return ledger_store.lock_period_closed(
        period=req.period,
        approved_by=req.approved_by,
        approved_at=req.approved_at,
        close_approved=req.close_approved,
        budget_updates=req.budget_updates,
    )
