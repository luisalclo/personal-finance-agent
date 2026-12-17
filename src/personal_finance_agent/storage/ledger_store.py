"""Canonical Structured Expense Ledger storage (SQLite default + Cloud SQL PostgreSQL adapter).

Implements:
- `financial_periods` (OPEN / CLOSED) with DB-level triggers rejecting any
  INSERT, UPDATE, or DELETE on CLOSED periods and forbidding period reopening.
- `expense_rows` with composite primary key `(intake_id, transaction_hash)`
  and `ON CONFLICT DO NOTHING` idempotent batch commits.
- `statement_checksums` with unique SHA-256 index for duplicate upload detection.
- `period_summaries` and `budget_targets`.
- Exact `Decimal` / `NUMERIC(14,2)` MXN arithmetic with zero float drift and
  `None` (null) MoM / YoY percentages whenever the baseline period spend is `0.00`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from personal_finance_agent.guards.guards import OWNER_NAME, guard_decimal_rollup_parity
from personal_finance_agent.schemas.finance_models import PeriodTotalsSummary
from personal_finance_agent.schemas.tool_models import (
    ApprovedExpenseItem,
    BudgetTargetUpdate,
    HistoricalTransactionRef,
    LedgerCommitReceipt,
    LedgerHistorySnapshot,
    PeriodLockReceipt,
    PeriodSummaryRecord,
)

TWO_PLACES = Decimal("0.01")


class LedgerStoreError(RuntimeError):
    """Base error raised by the Structured Expense Ledger."""


class ClosedPeriodError(LedgerStoreError):
    """Raised fail-closed when any write targets a CLOSED financial period."""


class RollupParityError(LedgerStoreError):
    """Raised fail-closed when category sum deviates from period total."""


# Canonical Cloud SQL PostgreSQL DDL (us-central1 production deployment)
POSTGRESQL_DDL: str = """
CREATE TABLE IF NOT EXISTS financial_periods (
  period VARCHAR(16) PRIMARY KEY,
  status VARCHAR(16) NOT NULL CHECK (status IN ('OPEN', 'CLOSED')),
  closed_by VARCHAR(128),
  closed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS statement_checksums (
  file_checksum VARCHAR(64) PRIMARY KEY,
  intake_id VARCHAR(64) NOT NULL,
  drive_file_id VARCHAR(128) NOT NULL,
  file_name VARCHAR(255) NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_statement_checksums_sha256
  ON statement_checksums (file_checksum);

CREATE TABLE IF NOT EXISTS expense_rows (
  intake_id VARCHAR(64) NOT NULL,
  transaction_hash VARCHAR(64) NOT NULL,
  period VARCHAR(16) NOT NULL REFERENCES financial_periods(period),
  transaction_date DATE NOT NULL,
  merchant_scrubbed VARCHAR(256) NOT NULL,
  merchant_key VARCHAR(128) NOT NULL DEFAULT '',
  category VARCHAR(64) NOT NULL,
  amount_mxn NUMERIC(14,2) NOT NULL,
  approved_by VARCHAR(128),
  is_refund BOOLEAN NOT NULL DEFAULT FALSE,
  committed_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (intake_id, transaction_hash)
);

CREATE TABLE IF NOT EXISTS period_summaries (
  period VARCHAR(16) PRIMARY KEY REFERENCES financial_periods(period),
  commit_id VARCHAR(64) NOT NULL,
  total_expenses_mxn NUMERIC(14,2) NOT NULL,
  yearly_total_mxn NUMERIC(14,2) NOT NULL,
  category_totals_json JSONB NOT NULL,
  category_shares_json JSONB NOT NULL,
  mom_change_pct DOUBLE PRECISION,
  yoy_change_pct DOUBLE PRECISION,
  transaction_count INTEGER NOT NULL,
  computed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_targets (
  category VARCHAR(64) NOT NULL,
  effective_period VARCHAR(16) NOT NULL,
  target_mxn NUMERIC(14,2) NOT NULL,
  updated_by VARCHAR(128) NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (category, effective_period)
);

CREATE TABLE IF NOT EXISTS commit_log (
  commit_id VARCHAR(64) PRIMARY KEY,
  intake_id VARCHAR(64) NOT NULL,
  period VARCHAR(16) NOT NULL REFERENCES financial_periods(period),
  committed_count INTEGER NOT NULL,
  skipped_duplicate_count INTEGER NOT NULL,
  total_committed_mxn NUMERIC(14,2) NOT NULL,
  committed_at TIMESTAMPTZ NOT NULL
);

CREATE OR REPLACE FUNCTION reject_closed_period_mutation()
RETURNS TRIGGER AS $$
DECLARE
  target_period VARCHAR(16);
  target_status VARCHAR(16);
BEGIN
  target_period := COALESCE(NEW.period, OLD.period);
  SELECT status INTO target_status FROM financial_periods WHERE period = target_period;
  IF target_status = 'CLOSED' THEN
    RAISE EXCEPTION
      'CLOSED_PERIOD_IMMUTABLE: cannot mutate expense_rows for CLOSED period %',
      target_period;
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.period IS DISTINCT FROM NEW.period THEN
    SELECT status INTO target_status FROM financial_periods WHERE period = OLD.period;
    IF target_status = 'CLOSED' THEN
      RAISE EXCEPTION 'CLOSED_PERIOD_IMMUTABLE: cannot move row out of CLOSED period %', OLD.period;
    END IF;
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_expense_rows_closed_guard ON expense_rows;
CREATE TRIGGER trg_expense_rows_closed_guard
  BEFORE INSERT OR UPDATE OR DELETE ON expense_rows
  FOR EACH ROW EXECUTE FUNCTION reject_closed_period_mutation();
""".strip()

_SQLITE_DDL: str = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS financial_periods (
  period TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('OPEN', 'CLOSED')),
  closed_by TEXT,
  closed_at TEXT
);

CREATE TABLE IF NOT EXISTS statement_checksums (
  file_checksum TEXT PRIMARY KEY,
  intake_id TEXT NOT NULL,
  drive_file_id TEXT NOT NULL,
  file_name TEXT NOT NULL,
  recorded_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_statement_checksums_sha256
  ON statement_checksums (file_checksum);

CREATE TABLE IF NOT EXISTS expense_rows (
  intake_id TEXT NOT NULL,
  transaction_hash TEXT NOT NULL,
  period TEXT NOT NULL REFERENCES financial_periods(period),
  transaction_date TEXT NOT NULL,
  merchant_scrubbed TEXT NOT NULL,
  merchant_key TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  amount_mxn TEXT NOT NULL,
  approved_by TEXT,
  is_refund INTEGER NOT NULL DEFAULT 0,
  committed_at TEXT NOT NULL,
  PRIMARY KEY (intake_id, transaction_hash)
);

CREATE INDEX IF NOT EXISTS idx_expense_rows_period
  ON expense_rows (period);

CREATE INDEX IF NOT EXISTS idx_expense_rows_date
  ON expense_rows (transaction_date);

CREATE TABLE IF NOT EXISTS period_summaries (
  period TEXT PRIMARY KEY REFERENCES financial_periods(period),
  commit_id TEXT NOT NULL,
  total_expenses_mxn TEXT NOT NULL,
  yearly_total_mxn TEXT NOT NULL,
  category_totals_json TEXT NOT NULL,
  category_shares_json TEXT NOT NULL,
  mom_change_pct REAL,
  yoy_change_pct REAL,
  transaction_count INTEGER NOT NULL,
  computed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_targets (
  category TEXT NOT NULL,
  effective_period TEXT NOT NULL,
  target_mxn TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (category, effective_period)
);

CREATE TABLE IF NOT EXISTS commit_log (
  commit_id TEXT PRIMARY KEY,
  intake_id TEXT NOT NULL,
  period TEXT NOT NULL REFERENCES financial_periods(period),
  committed_count INTEGER NOT NULL,
  skipped_duplicate_count INTEGER NOT NULL,
  total_committed_mxn TEXT NOT NULL,
  committed_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_expense_rows_block_insert_closed
BEFORE INSERT ON expense_rows
WHEN (SELECT status FROM financial_periods WHERE period = NEW.period) = 'CLOSED'
BEGIN
  SELECT RAISE(ABORT, 'CLOSED_PERIOD_IMMUTABLE: cannot insert into CLOSED period');
END;

CREATE TRIGGER IF NOT EXISTS trg_expense_rows_block_update_closed
BEFORE UPDATE ON expense_rows
WHEN (SELECT status FROM financial_periods WHERE period = OLD.period) = 'CLOSED'
  OR (SELECT status FROM financial_periods WHERE period = NEW.period) = 'CLOSED'
BEGIN
  SELECT RAISE(ABORT, 'CLOSED_PERIOD_IMMUTABLE: cannot update CLOSED period');
END;

CREATE TRIGGER IF NOT EXISTS trg_expense_rows_block_delete_closed
BEFORE DELETE ON expense_rows
WHEN (SELECT status FROM financial_periods WHERE period = OLD.period) = 'CLOSED'
BEGIN
  SELECT RAISE(ABORT, 'CLOSED_PERIOD_IMMUTABLE: cannot delete from CLOSED period');
END;

CREATE TRIGGER IF NOT EXISTS trg_financial_periods_block_reopen
BEFORE UPDATE ON financial_periods
WHEN OLD.status = 'CLOSED' AND NEW.status != 'CLOSED'
BEGIN
  SELECT RAISE(ABORT, 'CLOSED_PERIOD_IMMUTABLE: cannot reopen CLOSED period');
END;

CREATE TRIGGER IF NOT EXISTS trg_financial_periods_block_delete_closed
BEFORE DELETE ON financial_periods
WHEN OLD.status = 'CLOSED'
BEGIN
  SELECT RAISE(ABORT, 'CLOSED_PERIOD_IMMUTABLE: cannot delete CLOSED period');
END;
"""


def quantize_mxn(value: Decimal | str | int) -> Decimal:
    """Convert numeric input to exact 2-decimal MXN Decimal (forbids float inputs)."""
    if isinstance(value, float):
        raise TypeError("Float arithmetic is forbidden for MXN currency; pass Decimal or str.")
    return Decimal(str(value)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _previous_month(period: str) -> str:
    year_s, month_s = period.split("-")
    year, month = int(year_s), int(month_s)
    if month == 1:
        return f"{year - 1:04d}-12"
    return f"{year:04d}-{month - 1:02d}"


def _previous_year_period(period: str) -> str:
    year_s, month_s = period.split("-")
    return f"{int(year_s) - 1:04d}-{int(month_s):02d}"


def _period_end_date(period: str) -> date:
    year_s, month_s = period.split("-")
    year, month = int(year_s), int(month_s)
    if month == 12:
        return date(year, 12, 31)
    return date(year, month + 1, 1) - timedelta(days=1)


def _pct_change(current: Decimal, baseline: Decimal | None) -> float | None:
    """Compute exact Decimal percentage change; return None when baseline is missing or 0.00."""
    if baseline is None or baseline == Decimal("0.00"):
        return None
    pct = ((current - baseline) / baseline * Decimal("100")).quantize(
        TWO_PLACES, rounding=ROUND_HALF_UP
    )
    return float(pct)


@runtime_checkable
class LedgerStoreProtocol(Protocol):
    """Storage interface for the Canonical Structured Expense Ledger (SRC-019)."""

    def get_period_status(self, period: str) -> str: ...
    def ensure_period_open(self, period: str) -> None: ...
    def find_checksum(self, file_checksum: str) -> dict[str, Any] | None: ...
    def record_checksum(
        self,
        *,
        file_checksum: str,
        intake_id: str,
        drive_file_id: str,
        file_name: str,
    ) -> bool: ...
    def read_normalized_history(
        self, period: str, lookback_days: int = 90
    ) -> LedgerHistorySnapshot: ...
    def commit_batch(
        self,
        *,
        intake_id: str,
        period: str,
        approved_items: Sequence[ApprovedExpenseItem],
    ) -> LedgerCommitReceipt: ...
    def commit_exists(self, commit_id: str) -> bool: ...
    def compute_rollups(self, *, commit_id: str, period: str) -> PeriodSummaryRecord: ...
    def lock_period_closed(
        self,
        *,
        period: str,
        approved_by: str,
        approved_at: str,
        close_approved: bool,
        budget_updates: Sequence[BudgetTargetUpdate] = (),
    ) -> PeriodLockReceipt: ...
    def get_period_summary(self, period: str) -> PeriodSummaryRecord | None: ...
    def list_prior_summaries(self, period: str, limit: int = 24) -> list[PeriodTotalsSummary]: ...
    def get_budget_targets(self, period: str | None = None) -> dict[str, Decimal]: ...
    def get_expense_rows(self, period: str) -> list[dict[str, Any]]: ...


class SQLiteLedgerStore:
    """Deterministic SQLite implementation of the Structured Expense Ledger.

    Uses exact `Decimal` strings for `NUMERIC(14,2)` storage and SQLite BEFORE
    triggers to enforce immutable CLOSED periods at the database layer.
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path_str = str(db_path)
        if self._db_path_str != ":memory:":
            Path(self._db_path_str).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path_str, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SQLITE_DDL)
            self._conn.commit()

    @property
    def connection(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for trigger verification in tests."""
        return self._conn

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_period_status(self, period: str) -> str:
        """Return 'OPEN' or 'CLOSED' for a period (uncreated periods default to 'OPEN')."""
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM financial_periods WHERE period = ?", (period,)
            ).fetchone()
            return str(row["status"]) if row is not None else "OPEN"

    def ensure_period_open(self, period: str) -> None:
        """Create period as OPEN if absent; raise ClosedPeriodError if CLOSED."""
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM financial_periods WHERE period = ?", (period,)
            ).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO financial_periods (period, status) VALUES (?, 'OPEN')",
                    (period,),
                )
                self._conn.commit()
            elif row["status"] == "CLOSED":
                raise ClosedPeriodError(
                    f"Financial period {period!r} is CLOSED and immutable; "
                    "subsequent refunds must post forward into an OPEN period."
                )

    def find_checksum(self, file_checksum: str) -> dict[str, Any] | None:
        """Look up an existing statement SHA-256 checksum."""
        with self._lock:
            row = self._conn.execute(
                "SELECT file_checksum, intake_id, drive_file_id, file_name, recorded_at "
                "FROM statement_checksums WHERE file_checksum = ?",
                (file_checksum,),
            ).fetchone()
            return dict(row) if row is not None else None

    def record_checksum(
        self,
        *,
        file_checksum: str,
        intake_id: str,
        drive_file_id: str,
        file_name: str,
    ) -> bool:
        """Insert SHA-256 checksum if unseen; return True if newly recorded, False if duplicate."""
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO statement_checksums "
                "(file_checksum, intake_id, drive_file_id, file_name, recorded_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(file_checksum) DO NOTHING",
                (file_checksum, intake_id, drive_file_id, file_name, _utc_now_iso()),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def read_normalized_history(
        self, period: str, lookback_days: int = 90
    ) -> LedgerHistorySnapshot:
        """Read known transaction hashes, recent rows, and category baselines."""
        end_dt = _period_end_date(period)
        start_dt = end_dt - timedelta(days=lookback_days)
        start_iso = start_dt.isoformat()
        end_iso = end_dt.isoformat()

        with self._lock:
            hash_rows = self._conn.execute(
                "SELECT DISTINCT transaction_hash FROM expense_rows"
            ).fetchall()
            known_hashes = [str(r["transaction_hash"]) for r in hash_rows]

            recent_rows = self._conn.execute(
                "SELECT intake_id, transaction_hash, period, transaction_date, "
                "merchant_scrubbed, amount_mxn, category "
                "FROM expense_rows "
                "WHERE transaction_date >= ? AND transaction_date <= ? "
                "ORDER BY transaction_date DESC, intake_id ASC",
                (start_iso, end_iso),
            ).fetchall()

            recent_refs = [
                HistoricalTransactionRef(
                    intake_id=str(r["intake_id"]),
                    transaction_hash=str(r["transaction_hash"]),
                    period=str(r["period"]),
                    transaction_date=str(r["transaction_date"]),
                    merchant_scrubbed=str(r["merchant_scrubbed"]),
                    amount_mxn=quantize_mxn(r["amount_mxn"]),
                    category=str(r["category"]),
                )
                for r in recent_rows
            ]

            # Deterministic per-category average baseline across periods prior to `period`
            prior_rows = self._conn.execute(
                "SELECT period, category, amount_mxn FROM expense_rows WHERE period < ?",
                (period,),
            ).fetchall()

        per_cat_periods: dict[str, dict[str, Decimal]] = {}
        for r in prior_rows:
            cat = str(r["category"])
            per = str(r["period"])
            amt = quantize_mxn(r["amount_mxn"])
            bucket = per_cat_periods.setdefault(cat, {})
            bucket[per] = quantize_mxn(bucket.get(per, Decimal("0.00")) + amt)

        baselines: dict[str, Decimal] = {}
        for cat, period_map in sorted(per_cat_periods.items()):
            total = sum(period_map.values(), Decimal("0.00"))
            avg = (total / Decimal(len(period_map))).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            baselines[cat] = avg

        return LedgerHistorySnapshot(
            period=period,
            lookback_days=lookback_days,
            known_hashes=known_hashes,
            recent_transactions=recent_refs,
            category_baselines_mxn=baselines,
        )

    def commit_batch(
        self,
        *,
        intake_id: str,
        period: str,
        approved_items: Sequence[ApprovedExpenseItem],
    ) -> LedgerCommitReceipt:
        """Transactionally commit approved expense rows into an OPEN period.

        Uses composite PK `(intake_id, transaction_hash)` with `ON CONFLICT DO NOTHING`.
        """
        if not approved_items:
            raise LedgerStoreError("approved_items must be non-empty.")

        committed_at = _utc_now_iso()
        commit_id = "cmt_" + hashlib.sha256(f"{intake_id}:{period}".encode()).hexdigest()[:16]

        with self._lock:
            self.ensure_period_open(period)

            committed_count = 0
            skipped_count = 0
            total_committed = Decimal("0.00")

            try:
                with self._conn:
                    for item in approved_items:
                        amount = quantize_mxn(item.amount_mxn)
                        cur = self._conn.execute(
                            "INSERT INTO expense_rows "
                            "(intake_id, transaction_hash, period, transaction_date, "
                            "merchant_scrubbed, merchant_key, category, amount_mxn, "
                            "approved_by, is_refund, committed_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                            "ON CONFLICT(intake_id, transaction_hash) DO NOTHING",
                            (
                                intake_id,
                                item.transaction_hash,
                                period,
                                item.transaction_date,
                                item.merchant_scrubbed,
                                item.merchant_key,
                                item.category,
                                str(amount),
                                item.approved_by,
                                1 if item.is_refund else 0,
                                committed_at,
                            ),
                        )
                        if cur.rowcount == 1:
                            committed_count += 1
                            total_committed = quantize_mxn(total_committed + amount)
                        else:
                            skipped_count += 1

                    existing_commit = self._conn.execute(
                        "SELECT committed_count, skipped_duplicate_count, total_committed_mxn "
                        "FROM commit_log WHERE commit_id = ?",
                        (commit_id,),
                    ).fetchone()
                    if existing_commit is None:
                        self._conn.execute(
                            "INSERT INTO commit_log "
                            "(commit_id, intake_id, period, committed_count, "
                            "skipped_duplicate_count, total_committed_mxn, committed_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (
                                commit_id,
                                intake_id,
                                period,
                                committed_count,
                                skipped_count,
                                str(total_committed),
                                committed_at,
                            ),
                        )
                    else:
                        updated_total = quantize_mxn(
                            quantize_mxn(existing_commit["total_committed_mxn"]) + total_committed
                        )
                        self._conn.execute(
                            "UPDATE commit_log SET "
                            "committed_count = ?, "
                            "skipped_duplicate_count = ?, "
                            "total_committed_mxn = ? "
                            "WHERE commit_id = ?",
                            (
                                int(existing_commit["committed_count"]) + committed_count,
                                int(existing_commit["skipped_duplicate_count"]) + skipped_count,
                                str(updated_total),
                                commit_id,
                            ),
                        )
            except sqlite3.IntegrityError as exc:
                if "CLOSED_PERIOD_IMMUTABLE" in str(exc):
                    raise ClosedPeriodError(str(exc)) from exc
                raise LedgerStoreError(f"Ledger commit failed: {exc}") from exc

        return LedgerCommitReceipt(
            commit_id=commit_id,
            intake_id=intake_id,
            period=period,
            committed_count=committed_count,
            skipped_duplicate_count=skipped_count,
            total_committed_mxn=total_committed,
            committed_at=committed_at,
        )

    def commit_exists(self, commit_id: str) -> bool:
        """Check whether `commit_id` corresponds to a persisted ledger commit."""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM commit_log WHERE commit_id = ?", (commit_id,)
            ).fetchone()
            return row is not None

    def _period_raw_total(self, period: str) -> Decimal | None:
        row = self._conn.execute(
            "SELECT COUNT(*) AS cnt FROM expense_rows WHERE period = ?", (period,)
        ).fetchone()
        if row is None or int(row["cnt"]) == 0:
            return None
        rows = self._conn.execute(
            "SELECT amount_mxn FROM expense_rows WHERE period = ?", (period,)
        ).fetchall()
        total = Decimal("0.00")
        for r in rows:
            total = quantize_mxn(total + quantize_mxn(r["amount_mxn"]))
        return total

    def compute_rollups(self, *, commit_id: str, period: str) -> PeriodSummaryRecord:
        """Compute exact Decimal monthly, yearly, category, MoM, and YoY rollups."""
        computed_at = _utc_now_iso()
        year_prefix = f"{period[:4]}-%"

        with self._lock:
            self._conn.execute(
                "INSERT INTO financial_periods (period, status) VALUES (?, 'OPEN') "
                "ON CONFLICT(period) DO NOTHING",
                (period,),
            )

            period_rows = self._conn.execute(
                "SELECT category, amount_mxn FROM expense_rows WHERE period = ?",
                (period,),
            ).fetchall()

            category_totals: dict[str, Decimal] = {}
            period_total = Decimal("0.00")
            for r in period_rows:
                cat = str(r["category"])
                amt = quantize_mxn(r["amount_mxn"])
                category_totals[cat] = quantize_mxn(category_totals.get(cat, Decimal("0.00")) + amt)
                period_total = quantize_mxn(period_total + amt)

            # Sort categories deterministically
            category_totals = dict(sorted(category_totals.items()))
            category_sum = sum(category_totals.values(), Decimal("0.00")).quantize(
                TWO_PLACES, rounding=ROUND_HALF_UP
            )
            if not guard_decimal_rollup_parity(category_sum, period_total):
                raise RollupParityError(
                    f"Decimal rollup parity mismatch: "
                    f"categories={category_sum} != total={period_total}"
                )

            # Yearly total computed strictly in Decimal across all months in the same year
            year_rows = self._conn.execute(
                "SELECT amount_mxn FROM expense_rows WHERE period LIKE ?",
                (year_prefix,),
            ).fetchall()
            yearly_total = Decimal("0.00")
            for r in year_rows:
                yearly_total = quantize_mxn(yearly_total + quantize_mxn(r["amount_mxn"]))

            # MoM and YoY baselines — null (None) when baseline spend is absent or 0.00
            prev_month_total = self._period_raw_total(_previous_month(period))
            prev_year_total = self._period_raw_total(_previous_year_period(period))
            mom_pct = _pct_change(period_total, prev_month_total)
            yoy_pct = _pct_change(period_total, prev_year_total)

            category_shares: dict[str, float] = {}
            for cat, amt in category_totals.items():
                if period_total > Decimal("0.00"):
                    share = (amt / period_total * Decimal("100")).quantize(
                        TWO_PLACES, rounding=ROUND_HALF_UP
                    )
                    category_shares[cat] = float(share)
                else:
                    category_shares[cat] = 0.0

            effective_total = max(period_total, Decimal("0.00"))
            summary = PeriodTotalsSummary(
                period=period,
                total_expenses_mxn=effective_total,
                category_totals_mxn=category_totals,
                mom_change_pct=mom_pct,
                yoy_change_pct=yoy_pct,
            )

            with self._conn:
                self._conn.execute(
                    "INSERT INTO period_summaries "
                    "(period, commit_id, total_expenses_mxn, yearly_total_mxn, "
                    "category_totals_json, category_shares_json, mom_change_pct, "
                    "yoy_change_pct, transaction_count, computed_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(period) DO UPDATE SET "
                    "commit_id = excluded.commit_id, "
                    "total_expenses_mxn = excluded.total_expenses_mxn, "
                    "yearly_total_mxn = excluded.yearly_total_mxn, "
                    "category_totals_json = excluded.category_totals_json, "
                    "category_shares_json = excluded.category_shares_json, "
                    "mom_change_pct = excluded.mom_change_pct, "
                    "yoy_change_pct = excluded.yoy_change_pct, "
                    "transaction_count = excluded.transaction_count, "
                    "computed_at = excluded.computed_at",
                    (
                        period,
                        commit_id,
                        str(effective_total),
                        str(yearly_total),
                        json.dumps({k: str(v) for k, v in category_totals.items()}),
                        json.dumps(category_shares),
                        mom_pct,
                        yoy_pct,
                        len(period_rows),
                        computed_at,
                    ),
                )

        return PeriodSummaryRecord(
            commit_id=commit_id,
            period=period,
            summary=summary,
            yearly_total_mxn=yearly_total,
            category_shares_pct=category_shares,
            transaction_count=len(period_rows),
            computed_at=computed_at,
        )

    def lock_period_closed(
        self,
        *,
        period: str,
        approved_by: str,
        approved_at: str,
        close_approved: bool,
        budget_updates: Sequence[BudgetTargetUpdate] = (),
    ) -> PeriodLockReceipt:
        """Apply approved budget updates and irreversibly lock `period` as CLOSED."""
        if not close_approved:
            raise LedgerStoreError("close_approved must be True to lock a financial period.")
        if approved_by != OWNER_NAME:
            raise LedgerStoreError(
                f"Only {OWNER_NAME!r} may lock a financial period; got {approved_by!r}."
            )
        if not approved_at or not approved_at.strip():
            raise LedgerStoreError("approved_at timestamp is required for Gate 2 close.")

        with self._lock:
            existing = self._conn.execute(
                "SELECT status, closed_by, closed_at FROM financial_periods WHERE period = ?",
                (period,),
            ).fetchone()

            if existing is not None and existing["status"] == "CLOSED":
                return PeriodLockReceipt(
                    period=period,
                    status="CLOSED",
                    closed_by=str(existing["closed_by"] or approved_by),
                    closed_at=str(existing["closed_at"] or approved_at),
                    budget_updates_applied=0,
                    drive_statements_untouched=True,
                )

            with self._conn:
                self._conn.execute(
                    "INSERT INTO financial_periods (period, status, closed_by, closed_at) "
                    "VALUES (?, 'CLOSED', ?, ?) "
                    "ON CONFLICT(period) DO UPDATE SET "
                    "status = 'CLOSED', "
                    "closed_by = excluded.closed_by, "
                    "closed_at = excluded.closed_at",
                    (period, approved_by, approved_at),
                )

                for upd in budget_updates:
                    target = quantize_mxn(upd.target_mxn)
                    self._conn.execute(
                        "INSERT INTO budget_targets "
                        "(category, effective_period, target_mxn, updated_by, updated_at) "
                        "VALUES (?, ?, ?, ?, ?) "
                        "ON CONFLICT(category, effective_period) DO UPDATE SET "
                        "target_mxn = excluded.target_mxn, "
                        "updated_by = excluded.updated_by, "
                        "updated_at = excluded.updated_at",
                        (upd.category, upd.effective_period, str(target), approved_by, approved_at),
                    )

        return PeriodLockReceipt(
            period=period,
            status="CLOSED",
            closed_by=approved_by,
            closed_at=approved_at,
            budget_updates_applied=len(budget_updates),
            drive_statements_untouched=True,
        )

    def get_period_summary(self, period: str) -> PeriodSummaryRecord | None:
        """Load persisted PeriodSummaryRecord for `period`, if computed."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM period_summaries WHERE period = ?", (period,)
            ).fetchone()
            if row is None:
                return None
            cat_totals = {
                k: quantize_mxn(v) for k, v in json.loads(str(row["category_totals_json"])).items()
            }
            cat_shares = {
                k: float(v) for k, v in json.loads(str(row["category_shares_json"])).items()
            }
            return PeriodSummaryRecord(
                commit_id=str(row["commit_id"]),
                period=str(row["period"]),
                summary=PeriodTotalsSummary(
                    period=str(row["period"]),
                    total_expenses_mxn=quantize_mxn(row["total_expenses_mxn"]),
                    category_totals_mxn=cat_totals,
                    mom_change_pct=row["mom_change_pct"],
                    yoy_change_pct=row["yoy_change_pct"],
                ),
                yearly_total_mxn=quantize_mxn(row["yearly_total_mxn"]),
                category_shares_pct=cat_shares,
                transaction_count=int(row["transaction_count"]),
                computed_at=str(row["computed_at"]),
            )

    def list_prior_summaries(self, period: str, limit: int = 24) -> list[PeriodTotalsSummary]:
        """Return up to `limit` historical PeriodTotalsSummary records strictly before `period`."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT period, total_expenses_mxn, category_totals_json, "
                "mom_change_pct, yoy_change_pct "
                "FROM period_summaries WHERE period < ? "
                "ORDER BY period DESC LIMIT ?",
                (period, limit),
            ).fetchall()
            out: list[PeriodTotalsSummary] = []
            for row in rows:
                cat_totals = {
                    k: quantize_mxn(v)
                    for k, v in json.loads(str(row["category_totals_json"])).items()
                }
                out.append(
                    PeriodTotalsSummary(
                        period=str(row["period"]),
                        total_expenses_mxn=quantize_mxn(row["total_expenses_mxn"]),
                        category_totals_mxn=cat_totals,
                        mom_change_pct=row["mom_change_pct"],
                        yoy_change_pct=row["yoy_change_pct"],
                    )
                )
            return out

    def get_budget_targets(self, period: str | None = None) -> dict[str, Decimal]:
        """Return latest effective MXN budget target per category (optionally <= `period`)."""
        with self._lock:
            if period is None:
                rows = self._conn.execute(
                    "SELECT category, target_mxn FROM budget_targets ORDER BY effective_period ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT category, target_mxn FROM budget_targets "
                    "WHERE effective_period <= ? ORDER BY effective_period ASC",
                    (period,),
                ).fetchall()
            targets: dict[str, Decimal] = {}
            for row in rows:
                targets[str(row["category"])] = quantize_mxn(row["target_mxn"])
            return targets

    def get_expense_rows(self, period: str) -> list[dict[str, Any]]:
        """Return all committed expense rows for `period` with exact Decimal amounts."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT intake_id, transaction_hash, period, transaction_date, "
                "merchant_scrubbed, merchant_key, category, amount_mxn, approved_by, "
                "is_refund, committed_at "
                "FROM expense_rows WHERE period = ? "
                "ORDER BY transaction_date ASC, transaction_hash ASC",
                (period,),
            ).fetchall()
            result: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                item["amount_mxn"] = quantize_mxn(item["amount_mxn"])
                item["is_refund"] = bool(item["is_refund"])
                result.append(item)
            return result


class CloudSQLPostgresLedgerAdapter:
    """Production Cloud SQL PostgreSQL adapter interface (us-central1, CMEK-backed).

    Requires `psycopg` and an authenticated Cloud SQL connection URI injected via
    Secret Manager / Agent Identity Auth Manager. Uses `POSTGRESQL_DDL` to enforce
    CLOSED-period immutability at the PostgreSQL trigger layer.
    """

    def __init__(self, dsn: str) -> None:
        if not dsn or not dsn.strip():
            raise ValueError("Cloud SQL PostgreSQL DSN must be non-empty.")
        self._dsn = dsn

    @property
    def ddl(self) -> str:
        """Return canonical Cloud SQL PostgreSQL DDL including CLOSED-period triggers."""
        return POSTGRESQL_DDL

    def _connect(self) -> Any:
        try:
            import psycopg  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "psycopg is required for CloudSQLPostgresLedgerAdapter; "
                "use SQLiteLedgerStore for local/offline Agent Runtime execution."
            ) from exc
        return psycopg.connect(self._dsn)

    def ensure_schema(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(POSTGRESQL_DDL)
            conn.commit()
