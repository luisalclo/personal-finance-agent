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
    """T05: Read prior normalized expense hashes and recent rows for dedup & transfer checks."""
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
    """T10: Transactionally commit approved expense rows into an OPEN ledger period."""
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
    """T11: Compute exact Decimal monthly, yearly, category, MoM, and YoY rollups."""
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
    """T20: Apply owner-approved budget updates and irreversibly lock the financial period."""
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
