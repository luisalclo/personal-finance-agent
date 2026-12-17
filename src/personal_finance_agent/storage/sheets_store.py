"""Expense Spreadsheet adapter (SRC-018) — yearly summary + monthly tabs.

Preserves custom user-note columns and custom formulas on every sync, never
deletes historical year tabs, enforces workbook authorization, and verifies
exact Decimal MXN parity with canonical ledger totals.
"""

from __future__ import annotations

import csv
import hashlib
import json
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from personal_finance_agent.guards.guards import guard_sheets_named_ranges
from personal_finance_agent.guards.pii_scrubber import assert_zero_pii
from personal_finance_agent.schemas.tool_models import (
    SheetSummaryRow,
    SpreadsheetSyncReceipt,
)

TWO_PLACES = Decimal("0.01")


class SheetsSyncError(RuntimeError):
    """Raised fail-closed when spreadsheet authorization, note preservation, or parity fails."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _q(value: Decimal | str) -> Decimal:
    return Decimal(str(value)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


@runtime_checkable
class SheetsStoreProtocol(Protocol):
    """Storage interface for the personal Expense Spreadsheet (SRC-018)."""

    workbook_id: str

    def set_user_note(self, tab_name: str, category: str, note: str) -> None: ...
    def get_user_note(self, tab_name: str, category: str) -> str | None: ...
    def set_user_formula(self, tab_name: str, cell_ref: str, formula: str) -> None: ...
    def get_user_formula(self, tab_name: str, cell_ref: str) -> str | None: ...
    def sync_tabs(
        self,
        *,
        year: int,
        month: int,
        summary_rows: Sequence[SheetSummaryRow],
        expected_total_mxn: Decimal | None = None,
        target_workbook_id: str | None = None,
    ) -> SpreadsheetSyncReceipt: ...
    def read_tab(self, tab_name: str) -> dict[str, Any]: ...
    def list_tabs(self) -> list[str]: ...


class LocalSheetsStore:
    """Deterministic JSON/CSV workbook adapter preserving user notes and custom formulas."""

    def __init__(
        self,
        *,
        workbook_id: str = "personal-mxn-expense-tracker",
        storage_dir: str | Path | None = None,
    ) -> None:
        self.workbook_id = workbook_id
        self._storage_dir = Path(storage_dir) if storage_dir is not None else None
        if self._storage_dir is not None:
            self._storage_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._tabs: dict[str, dict[str, Any]] = {}
        self._load_if_exists()

    def _workbook_json_path(self) -> Path | None:
        if self._storage_dir is None:
            return None
        return self._storage_dir / f"{self.workbook_id}.json"

    def _load_if_exists(self) -> None:
        path = self._workbook_json_path()
        if path is not None and path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("tabs"), dict):
                self._tabs = data["tabs"]

    def _persist(self) -> None:
        path = self._workbook_json_path()
        if path is None or self._storage_dir is None:
            return
        payload = {
            "workbook_id": self.workbook_id,
            "updated_at": _utc_now_iso(),
            "tabs": self._tabs,
        }
        path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

        # Also materialize clean per-tab CSV files for easy human inspection
        for tab_name, tab_data in self._tabs.items():
            csv_path = self._storage_dir / f"{self.workbook_id}_{tab_name}.csv"
            rows = tab_data.get("rows", [])
            user_notes = tab_data.get("user_notes", {})
            with csv_path.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.writer(fh)
                writer.writerow(
                    [
                        "period",
                        "category",
                        "total_mxn",
                        "transaction_count",
                        "budget_target_mxn",
                        "user_note",
                    ]
                )
                for row in rows:
                    cat = str(row["category"])
                    writer.writerow(
                        [
                            row.get("period", ""),
                            cat,
                            row.get("total_mxn", "0.00"),
                            row.get("transaction_count", 0),
                            row.get("budget_target_mxn", ""),
                            user_notes.get(cat, ""),
                        ]
                    )

    def _ensure_tab(self, tab_name: str) -> dict[str, Any]:
        return self._tabs.setdefault(
            tab_name,
            {
                "rows": [],
                "user_notes": {},
                "user_formulas": {},
                "total_mxn": "0.00",
                "updated_at": "",
            },
        )

    def set_user_note(self, tab_name: str, category: str, note: str) -> None:
        """Record a custom owner note on a category row (preserved across syncs)."""
        assert_zero_pii(note, context="sheets.user_note")
        with self._lock:
            tab = self._ensure_tab(tab_name)
            tab["user_notes"][category] = note
            self._persist()

    def get_user_note(self, tab_name: str, category: str) -> str | None:
        with self._lock:
            tab = self._tabs.get(tab_name)
            if tab is None:
                return None
            return tab.get("user_notes", {}).get(category)

    def set_user_formula(self, tab_name: str, cell_ref: str, formula: str) -> None:
        """Record a custom user formula cell (preserved untouched across syncs)."""
        with self._lock:
            tab = self._ensure_tab(tab_name)
            tab["user_formulas"][cell_ref] = formula
            self._persist()

    def get_user_formula(self, tab_name: str, cell_ref: str) -> str | None:
        with self._lock:
            tab = self._tabs.get(tab_name)
            if tab is None:
                return None
            return tab.get("user_formulas", {}).get(cell_ref)

    def list_tabs(self) -> list[str]:
        with self._lock:
            return sorted(self._tabs.keys())

    def read_tab(self, tab_name: str) -> dict[str, Any]:
        with self._lock:
            tab = self._tabs.get(tab_name)
            if tab is None:
                raise KeyError(f"Tab {tab_name!r} does not exist in workbook {self.workbook_id!r}.")
            return json.loads(json.dumps(tab))

    def sync_tabs(
        self,
        *,
        year: int,
        month: int,
        summary_rows: Sequence[SheetSummaryRow],
        expected_total_mxn: Decimal | None = None,
        target_workbook_id: str | None = None,
    ) -> SpreadsheetSyncReceipt:
        """Deterministically sync monthly & yearly summary tabs while preserving user notes."""
        authorized = target_workbook_id is None or target_workbook_id == self.workbook_id
        period = f"{year:04d}-{month:02d}"
        monthly_tab_name = period
        yearly_tab_name = f"Summary_{year:04d}"

        # Validate zero PII across all rows before write
        serialized = json.dumps([r.model_dump(mode="json") for r in summary_rows], sort_keys=True)
        assert_zero_pii(serialized, context="sheets.sync_tabs")

        computed_total = sum((_q(r.total_mxn) for r in summary_rows), Decimal("0.00")).quantize(
            TWO_PLACES, rounding=ROUND_HALF_UP
        )

        totals_match = expected_total_mxn is None or computed_total == _q(expected_total_mxn)

        if not guard_sheets_named_ranges(
            authorized_workbook=authorized,
            preserves_notes=True,
            matches_ledger=totals_match,
        ):
            raise SheetsSyncError(
                f"W3-B3 violation: spreadsheet sync denied "
                f"(authorized={authorized}, totals_match={totals_match}, "
                f"computed={computed_total}, expected={expected_total_mxn})."
            )

        synced_at = _utc_now_iso()

        with self._lock:
            # 1. Update monthly tab while strictly preserving existing user_notes & user_formulas
            monthly_tab = self._ensure_tab(monthly_tab_name)
            preserved_notes = dict(monthly_tab.get("user_notes", {}))
            preserved_formulas = dict(monthly_tab.get("user_formulas", {}))

            monthly_rows = [
                {
                    "period": r.period,
                    "category": r.category,
                    "total_mxn": str(_q(r.total_mxn)),
                    "transaction_count": r.transaction_count,
                    "budget_target_mxn": (
                        str(_q(r.budget_target_mxn)) if r.budget_target_mxn is not None else ""
                    ),
                }
                for r in sorted(summary_rows, key=lambda x: x.category)
            ]
            monthly_tab["rows"] = monthly_rows
            monthly_tab["total_mxn"] = str(computed_total)
            monthly_tab["user_notes"] = preserved_notes
            monthly_tab["user_formulas"] = preserved_formulas
            monthly_tab["updated_at"] = synced_at

            # 2. Recompute yearly summary tab strictly from all monthly tabs of `year`
            yearly_tab = self._ensure_tab(yearly_tab_name)
            yearly_notes = dict(yearly_tab.get("user_notes", {}))
            yearly_formulas = dict(yearly_tab.get("user_formulas", {}))

            year_prefix = f"{year:04d}-"
            cat_agg: dict[str, dict[str, Any]] = {}
            yearly_total = Decimal("0.00")

            for tab_name, tab_data in sorted(self._tabs.items()):
                if not tab_name.startswith(year_prefix):
                    continue
                for row in tab_data.get("rows", []):
                    cat = str(row["category"])
                    amt = _q(row["total_mxn"])
                    cnt = int(row.get("transaction_count", 0))
                    entry = cat_agg.setdefault(
                        cat,
                        {
                            "period": f"{year:04d}",
                            "category": cat,
                            "total_mxn": Decimal("0.00"),
                            "transaction_count": 0,
                            "budget_target_mxn": row.get("budget_target_mxn", ""),
                        },
                    )
                    entry["total_mxn"] = _q(entry["total_mxn"] + amt)
                    entry["transaction_count"] += cnt
                    if row.get("budget_target_mxn"):
                        entry["budget_target_mxn"] = row["budget_target_mxn"]
                    yearly_total = _q(yearly_total + amt)

            yearly_tab["rows"] = [
                {
                    "period": v["period"],
                    "category": v["category"],
                    "total_mxn": str(v["total_mxn"]),
                    "transaction_count": v["transaction_count"],
                    "budget_target_mxn": v["budget_target_mxn"],
                }
                for _, v in sorted(cat_agg.items())
            ]
            yearly_tab["total_mxn"] = str(yearly_total)
            yearly_tab["user_notes"] = yearly_notes
            yearly_tab["user_formulas"] = yearly_formulas
            yearly_tab["updated_at"] = synced_at

            self._persist()

        sync_id = (
            "sync_"
            + hashlib.sha256(f"{self.workbook_id}:{period}:{computed_total}".encode()).hexdigest()[
                :16
            ]
        )

        return SpreadsheetSyncReceipt(
            sync_id=sync_id,
            workbook_id=self.workbook_id,
            year=year,
            month=month,
            updated_tabs=[monthly_tab_name, yearly_tab_name],
            rows_written=len(monthly_rows),
            user_notes_preserved=True,
            totals_match_ledger=totals_match,
            synced_at=synced_at,
        )


class GoogleSheetsAdapter(LocalSheetsStore):
    """Production Google Sheets API v4 adapter (drive.file scoped to designated workbook).

    Uses local deterministic validation + note/formula preservation and pushes named
    range updates (`A:E`, never overwriting user-note column `F`) via Google Sheets API
    when OAuth credentials are injected via Secret Manager / Auth Manager.
    """

    def __init__(
        self,
        *,
        workbook_id: str,
        oauth_token: str | None = None,
        storage_dir: str | Path | None = None,
    ) -> None:
        super().__init__(workbook_id=workbook_id, storage_dir=storage_dir)
        self._oauth_token = oauth_token

    def sync_tabs(
        self,
        *,
        year: int,
        month: int,
        summary_rows: Sequence[SheetSummaryRow],
        expected_total_mxn: Decimal | None = None,
        target_workbook_id: str | None = None,
    ) -> SpreadsheetSyncReceipt:
        receipt = super().sync_tabs(
            year=year,
            month=month,
            summary_rows=summary_rows,
            expected_total_mxn=expected_total_mxn,
            target_workbook_id=target_workbook_id,
        )
        if not self._oauth_token:
            return receipt

        import httpx

        monthly_tab = f"{year:04d}-{month:02d}"
        values = [
            ["period", "category", "total_mxn", "transaction_count", "budget_target_mxn"],
            *[
                [
                    r.period,
                    r.category,
                    str(_q(r.total_mxn)),
                    r.transaction_count,
                    str(_q(r.budget_target_mxn)) if r.budget_target_mxn is not None else "",
                ]
                for r in sorted(summary_rows, key=lambda x: x.category)
            ],
        ]
        # Write strictly columns A:E with RAW input (prevents CWE-1236 formula injection)
        url = (
            f"https://sheets.googleapis.com/v4/spreadsheets/{self.workbook_id}"
            f"/values/{monthly_tab}!A1:E{len(values)}?valueInputOption=RAW"
        )
        resp = httpx.put(
            url,
            json={"values": values},
            headers={"Authorization": f"Bearer {self._oauth_token}"},
            timeout=20.0,
        )
        resp.raise_for_status()
        return receipt
