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
    """T12: Deterministically sync monthly and yearly tabs preserving user notes & formulas."""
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
