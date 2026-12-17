"""Expense Spreadsheet tool (sheets-tracker-mcp / SRC-018) — T12.

- `sheets_ExpenseTracker_syncTabs` (T12, caller: W3, `llm_callable=False`)
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from personal_finance_agent.schemas.tool_models import (
    SpreadsheetSyncReceipt,
    SyncSpreadsheetTabsInput,
)
from personal_finance_agent.storage.sheets_store import SheetsStoreProtocol


def sheets_ExpenseTracker_syncTabs(
    payload: SyncSpreadsheetTabsInput | dict[str, Any],
    *,
    sheets_store: SheetsStoreProtocol,
    expected_total_mxn: Decimal | None = None,
    target_workbook_id: str | None = None,
) -> SpreadsheetSyncReceipt:
    """T12: Deterministically sync monthly and yearly spreadsheet tabs preserving user notes.

    Single-system reversible-write tool (`sheets-tracker-mcp` / `SRC-018`,
    `llm_callable=False`, allowed caller: `W3`). Updates named data ranges on the
    authorized personal expense workbook (`YYYY-MM` monthly tab and `Summary_YYYY` yearly
    tab) using raw values (`valueInputOption=RAW` in production), never deletes historical
    year tabs, and preserves all custom owner notes and formulas (`W3-B3`).

    Args:
        payload (SyncSpreadsheetTabsInput | dict[str, Any]): Strictly validated sync
            request containing:
            - `year` (int, 2000..2100): Four-digit calendar year of the target yearly
              summary (`Summary_YYYY`) and monthly tabs.
            - `month` (int, 1..12): Calendar month number (`1`–`12`) of the target
              monthly tab (`YYYY-MM`).
            - `summary_rows` (list[SheetSummaryRow]): Scrubbed per-category summary rows
              (`period`, `category`, exact `Decimal` `total_mxn`, `transaction_count`,
              optional `budget_target_mxn`) derived from `PeriodSummaryRecord`.
        sheets_store (SheetsStoreProtocol): Expense spreadsheet adapter bound to the
            owner's authorized personal workbook.
        expected_total_mxn (Decimal | None): Optional canonical ledger period total in
            MXN; when provided, sync fails closed unless `sum(summary_rows.total_mxn)`
            matches with `MXN 0.00` variance.
        target_workbook_id (str | None): Optional explicit workbook ID to verify against
            `sheets_store.workbook_id` before writing (`W3-B3`).

    Returns:
        SpreadsheetSyncReceipt: Sync receipt with deterministic `sync_id`, `workbook_id`,
            `year`, `month`, `updated_tabs`, `rows_written`, `user_notes_preserved=True`,
            `totals_match_ledger=True`, and UTC `synced_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `SyncSpreadsheetTabsInput` validation.
        PIIDetectedError: If any summary row contains unredacted personal banking PII.
        SheetsSyncError: If the workbook is unauthorized or `summary_rows` deviate from
            `expected_total_mxn` (`W3-B3`).
    """
    req = (
        payload
        if isinstance(payload, SyncSpreadsheetTabsInput)
        else SyncSpreadsheetTabsInput.model_validate(payload)
    )
    return sheets_store.sync_tabs(
        year=req.year,
        month=req.month,
        summary_rows=req.summary_rows,
        expected_total_mxn=expected_total_mxn,
        target_workbook_id=target_workbook_id,
    )
