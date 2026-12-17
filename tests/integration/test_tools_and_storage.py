"""Integration tests for all 15 single-system tools, storage engines, and synthetic fixtures."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from personal_finance_agent.guards.pii_scrubber import PIIDetectedError, contains_pii
from personal_finance_agent.schemas.finance_models import (
    DraftInsightsBriefOutput,
    SpendingRecommendationItem,
)
from personal_finance_agent.schemas.tool_models import (
    ApprovedExpenseItem,
    BudgetTargetUpdate,
    CommitExpenseBatchInput,
    ComputeRollupsInput,
    DeliverInsightsBriefInput,
    EnqueueConsolidationInput,
    ExtractCleanRowsInput,
    GateOneReminderInput,
    GateTwoReminderInput,
    LockClosedPeriodInput,
    LockedAlertInput,
    MerchantRuleRecord,
    ReadKnownMerchantRulesInput,
    ReadNormalizedHistoryInput,
    RuntimeEnvelope,
    SaveScrubbedPatternsInput,
    SheetSummaryRow,
    SyncSpreadsheetTabsInput,
    VerifyChecksumInput,
    WatchFolderInput,
)
from personal_finance_agent.shared.config import CONTRACT_HASHES, AppConfig
from personal_finance_agent.shared.tool_pipeline import PolicyDeniedError, UnauthorizedCallerError
from personal_finance_agent.storage.ledger_store import ClosedPeriodError, SQLiteLedgerStore
from personal_finance_agent.storage.memory_store import LocalMemoryStore
from personal_finance_agent.storage.sheets_store import LocalSheetsStore, SheetsSyncError
from personal_finance_agent.tools.registry import TOOL_METADATA, build_tool_registry

FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "fixtures"


def _env(
    unit: str,
    *,
    intake_id: str | None = "intake-int-001",
    period: str | None = "2026-02",
    trace_id: str = "trace-int-001",
) -> RuntimeEnvelope:
    return RuntimeEnvelope(
        trace_id=trace_id,
        caller_unit=unit,  # type: ignore[arg-type]
        contract_id=unit,  # type: ignore[arg-type]
        contract_version_hash=CONTRACT_HASHES[unit],
        id1_on_behalf_of="Luis Alcantara",
        id2_agent_identity=f"agent-{unit.lower()}",
        intake_id=intake_id,
        period=period,
    )


def _tx_hash(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def test_registry_exposes_all_15_tools_with_llm_callable_false(tmp_config: AppConfig) -> None:
    registry = build_tool_registry(config=tmp_config, drive_folder_dir=FIXTURES_DIR)
    expected_tools = {
        "drive_StatementArchive_watchFolder",
        "drive_StatementArchive_verifyChecksum",
        "drive_StatementPdf_extractCleanRows",
        "portal_LockedAlert_notifyOwner",
        "ledger_ExpenseHistory_readNormalized",
        "memory_MerchantRules_readKnown",
        "portal_GateOneReminder_notifyOwner",
        "ledger_ExpenseRows_commitBatch",
        "ledger_PeriodSummary_computeRollups",
        "sheets_ExpenseTracker_syncTabs",
        "memory_ConsolidationJob_enqueueRun",
        "memory_SpendingPatterns_saveScrubbed",
        "portal_InsightsBrief_deliverReport",
        "portal_GateTwoReminder_notifyOwner",
        "ledger_FinancialPeriod_lockClosed",
    }
    assert set(registry.list_tool_names()) == expected_tools
    assert len(TOOL_METADATA) == 15

    for tool_name in expected_tools:
        reg = registry.get(tool_name)
        assert reg.llm_callable is False
        assert reg.spec.llm_callable is False
        assert registry.check_auth_scope(tool_name, "A1") is False
        assert registry.check_auth_scope(tool_name, "A2") is False

    # Cross-unit caller violation rejected fail-closed (W2 cannot call W3 ledger commit)
    with pytest.raises(UnauthorizedCallerError):
        registry.invoke(
            "ledger_ExpenseRows_commitBatch",
            CommitExpenseBatchInput(
                intake_id="i1",
                period="2026-02",
                approved_items=[
                    ApprovedExpenseItem(
                        line_id="L1",
                        transaction_hash=_tx_hash("x"),
                        transaction_date="2026-02-05",
                        merchant_scrubbed="OXXO",
                        category="Groceries",
                        amount_mxn=Decimal("100.00"),
                    )
                ],
            ),
            _env("W2"),
            phase="W2",
        )


def test_all_15_tools_end_to_end_and_idempotency(tmp_config: AppConfig) -> None:
    """Exercise every single one of the 15 tools through ToolRegistry + ToolPipeline."""
    registry = build_tool_registry(config=tmp_config, in_memory=False)
    normal_pdf = FIXTURES_DIR / "statement_2026_02_normal.pdf"
    locked_pdf = FIXTURES_DIR / "statement_2026_02_locked.pdf"
    assert normal_pdf.is_file() and locked_pdf.is_file()

    # Register synthetic PDFs into read-only Drive adapter
    normal_file_id = registry.drive_adapter.register_file(normal_pdf, drive_file_id="drv-normal-01")
    locked_file_id = registry.drive_adapter.register_file(locked_pdf, drive_file_id="drv-locked-01")

    # 1. T01: drive_StatementArchive_watchFolder (W0)
    r_watch = registry.invoke(
        "drive_StatementArchive_watchFolder",
        WatchFolderInput(folder_id=tmp_config.drive_folder_id, page_token=""),
        _env("W0", intake_id=None, period=None),
        phase="W0",
    )
    signal = r_watch.output
    assert signal.drive_file_id in {normal_file_id, locked_file_id}

    # 2. T02: drive_StatementArchive_verifyChecksum (W1) on normal PDF
    r_chk = registry.invoke(
        "drive_StatementArchive_verifyChecksum",
        VerifyChecksumInput(intake_id="intake-normal-01", drive_file_id=normal_file_id),
        _env("W1", intake_id="intake-normal-01"),
        phase="W1",
    )
    meta = r_chk.output
    assert meta.is_duplicate is False
    assert meta.is_password_protected is False
    assert len(meta.file_checksum) == 64

    # 3. T04: drive_StatementPdf_extractCleanRows (W1) — scrubs PII cleanly
    r_ext = registry.invoke(
        "drive_StatementPdf_extractCleanRows",
        ExtractCleanRowsInput(
            intake_id="intake-normal-01",
            drive_file_id=normal_file_id,
            file_checksum=meta.file_checksum,
        ),
        _env("W1", intake_id="intake-normal-01"),
        phase="W1",
    )
    extract = r_ext.output
    assert extract.period == "2026-02"
    assert extract.redaction_count >= 1
    assert not contains_pii(extract.model_dump_json())

    # 4. T03: portal_LockedAlert_notifyOwner (W1) on password-protected PDF
    r_chk_locked = registry.invoke(
        "drive_StatementArchive_verifyChecksum",
        VerifyChecksumInput(intake_id="intake-locked-01", drive_file_id=locked_file_id),
        _env("W1", intake_id="intake-locked-01"),
        phase="W1",
    )
    assert r_chk_locked.output.is_password_protected is True
    r_lock_alert = registry.invoke(
        "portal_LockedAlert_notifyOwner",
        LockedAlertInput(intake_id="intake-locked-01", file_name=locked_pdf.name),
        _env("W1", intake_id="intake-locked-01"),
        phase="W1",
        policy_input={
            "is_password_protected": True,
            "recipient": "Luis Alcantara",
            "contains_password_or_pii": False,
        },
    )
    assert r_lock_alert.output.status == "PAUSED_LOCKED_PDF"
    assert r_lock_alert.output.recipient == "Luis Alcantara"

    # 5. T05a: ledger_ExpenseHistory_readNormalized (W2)
    r_hist = registry.invoke(
        "ledger_ExpenseHistory_readNormalized",
        ReadNormalizedHistoryInput(period="2026-02", lookback_days=90),
        _env("W2", intake_id="intake-normal-01"),
        phase="W2",
    )
    assert r_hist.output.period == "2026-02"

    # 6. T05b: memory_MerchantRules_readKnown (W2)
    registry.memory_store.upsert_merchant_rule(
        MerchantRuleRecord(
            merchant_key="OXXO REFORMA 142",
            category="Groceries",
            confidence=1.0,
            confirmed_by="Luis Alcantara",
        )
    )
    r_rules = registry.invoke(
        "memory_MerchantRules_readKnown",
        ReadKnownMerchantRulesInput(merchant_keys=["OXXO REFORMA 142", "UNKNOWN SHOP"]),
        _env("W2", intake_id="intake-normal-01"),
        phase="W2",
    )
    assert "OXXO REFORMA 142" in r_rules.output.matched_rules
    assert "UNKNOWN SHOP" in r_rules.output.unmatched_keys

    # 7. T09: portal_GateOneReminder_notifyOwner (W2)
    r_g1_rem = registry.invoke(
        "portal_GateOneReminder_notifyOwner",
        GateOneReminderInput(intake_id="intake-normal-01", pending_count=2),
        _env("W2", intake_id="intake-normal-01"),
        phase="W2",
        policy_input={
            "pending_hours": 24,
            "recipient": "Luis Alcantara",
            "mutates_gate_state": False,
        },
    )
    assert r_g1_rem.output.gate_mutated is False

    # 8. T10: ledger_ExpenseRows_commitBatch (W3) + idempotency replay check
    approved = [
        ApprovedExpenseItem(
            line_id="L1",
            transaction_hash=_tx_hash("intake-normal-01:L1"),
            transaction_date="2026-02-02",
            merchant_scrubbed="OXXO REFORMA 142",
            merchant_key="OXXO REFORMA 142",
            category="Groceries",
            amount_mxn=Decimal("195.00"),
            approved_by="Luis Alcantara",
        ),
        ApprovedExpenseItem(
            line_id="L2",
            transaction_hash=_tx_hash("intake-normal-01:L2"),
            transaction_date="2026-02-11",
            merchant_scrubbed="CAFE NIN HAVRE ROMA",
            merchant_key="CAFE NIN HAVRE ROMA",
            category="Dining & Coffee",
            amount_mxn=Decimal("340.00"),
            approved_by="Luis Alcantara",
        ),
    ]
    commit_payload = CommitExpenseBatchInput(
        intake_id="intake-normal-01", period="2026-02", approved_items=approved
    )
    commit_policy = {
        "period_status": "OPEN",
        "all_flagged_approved_by_owner": True,
        "subtotal_variance_mxn": 0,
    }
    r_commit = registry.invoke(
        "ledger_ExpenseRows_commitBatch",
        commit_payload,
        _env("W3", intake_id="intake-normal-01"),
        phase="W3",
        policy_input=commit_policy,
    )
    assert r_commit.cached is False
    assert r_commit.output.committed_count == 2
    assert r_commit.output.total_committed_mxn == Decimal("535.00")

    # Re-invoking with same intake_id hits idempotency cache and creates ZERO duplicates
    r_commit_replay = registry.invoke(
        "ledger_ExpenseRows_commitBatch",
        commit_payload,
        _env("W3", intake_id="intake-normal-01"),
        phase="W3",
        policy_input=commit_policy,
    )
    assert r_commit_replay.cached is True
    assert len(registry.ledger_store.get_expense_rows("2026-02")) == 2

    # 9. T11: ledger_PeriodSummary_computeRollups (W3)
    commit_id = r_commit.output.commit_id
    r_rollup = registry.invoke(
        "ledger_PeriodSummary_computeRollups",
        ComputeRollupsInput(commit_id=commit_id, period="2026-02"),
        _env("W3", intake_id="intake-normal-01"),
        phase="W3",
    )
    summary_rec = r_rollup.output
    assert summary_rec.summary.total_expenses_mxn == Decimal("535.00")
    assert summary_rec.summary.mom_change_pct is None  # no prior 2026-01 spend -> null
    assert summary_rec.summary.yoy_change_pct is None

    # 10. T12: sheets_ExpenseTracker_syncTabs (W3)
    sheet_rows = [
        SheetSummaryRow(period="2026-02", category=cat, total_mxn=amt, transaction_count=1)
        for cat, amt in summary_rec.summary.category_totals_mxn.items()
    ]
    r_sheet = registry.invoke(
        "sheets_ExpenseTracker_syncTabs",
        SyncSpreadsheetTabsInput(year=2026, month=2, summary_rows=sheet_rows),
        _env("W3", intake_id="intake-normal-01"),
        phase="W3",
        policy_input={
            "target_workbook_authorized": True,
            "preserves_user_notes": True,
            "totals_match_ledger": True,
        },
        expected_total_mxn=Decimal("535.00"),
    )
    assert r_sheet.output.totals_match_ledger is True
    assert r_sheet.output.user_notes_preserved is True
    assert "2026-02" in r_sheet.output.updated_tabs
    assert "Summary_2026" in r_sheet.output.updated_tabs

    # 11. T13: memory_ConsolidationJob_enqueueRun (W3)
    r_enq = registry.invoke(
        "memory_ConsolidationJob_enqueueRun",
        EnqueueConsolidationInput(commit_id=commit_id, period="2026-02"),
        _env("W3", intake_id="intake-normal-01"),
        phase="W3",
    )
    job_id = r_enq.output.job_id
    assert r_enq.output.status == "ENQUEUED"

    # 12. T14: memory_SpendingPatterns_saveScrubbed (W3)
    r_mem = registry.invoke(
        "memory_SpendingPatterns_saveScrubbed",
        SaveScrubbedPatternsInput(
            job_id=job_id,
            mappings=[
                MerchantRuleRecord(
                    merchant_key="CAFE NIN HAVRE ROMA",
                    category="Dining & Coffee",
                    confidence=0.96,
                    confirmed_by="Luis Alcantara",
                )
            ],
            retention_months=24,
        ),
        _env("W3", intake_id="intake-normal-01"),
        phase="W3",
        policy_input={"pii_clean": True, "retention_months": 24},
    )
    assert r_mem.output.saved_rules_count == 1
    assert r_mem.output.retention_months == 24
    assert r_mem.output.pii_clean is True

    # 13. T17: portal_InsightsBrief_deliverReport (W4)
    brief = DraftInsightsBriefOutput(
        period="2026-02",
        cited_totals_mxn={
            "total": Decimal("535.00"),
            "Groceries": Decimal("195.00"),
            "Dining & Coffee": Decimal("340.00"),
        },
        recommendations=[
            SpendingRecommendationItem(
                title="Track dining outlays",
                category="Dining & Coffee",
                action_summary="Monitor cafe frequency weekly.",
                trade_offs="Requires logging receipts.",
            )
        ],
        non_advisory_notice=(
            "Personal budgeting brief only; not licensed tax, legal, or investment advice."
        ),
    )
    r_brief = registry.invoke(
        "portal_InsightsBrief_deliverReport",
        DeliverInsightsBriefInput(period="2026-02", passed_policy=True, brief_payload=brief),
        _env("W4", intake_id=None, period="2026-02"),
        phase="W4",
        policy_input={
            "passed_policy": True,
            "numeric_parity_verified": True,
            "prohibited_advice_detected": False,
            "pii_clean": True,
            "recipient": "Luis Alcantara",
        },
    )
    assert r_brief.output.passed_policy is True

    # 14. T19: portal_GateTwoReminder_notifyOwner (W5)
    r_g2_rem = registry.invoke(
        "portal_GateTwoReminder_notifyOwner",
        GateTwoReminderInput(period="2026-02", gate_id="T18"),
        _env("W5", intake_id=None, period="2026-02"),
        phase="W5",
        policy_input={
            "pending_hours": 24,
            "recipient": "Luis Alcantara",
            "mutates_period_status": False,
        },
    )
    assert r_g2_rem.output.period_mutated is False

    # 15. T20: ledger_FinancialPeriod_lockClosed (W5)
    r_lock = registry.invoke(
        "ledger_FinancialPeriod_lockClosed",
        LockClosedPeriodInput(
            period="2026-02",
            approved_by="Luis Alcantara",
            approved_at="2026-03-01T10:00:00Z",
            close_approved=True,
            budget_updates=[
                BudgetTargetUpdate(
                    category="Dining & Coffee",
                    target_mxn=Decimal("3000.00"),
                    effective_period="2026-03",
                )
            ],
        ),
        _env("W5", intake_id=None, period="2026-02"),
        phase="W5",
        policy_input={
            "close_approved": True,
            "approved_by": "Luis Alcantara",
            "has_valid_gate2_timestamp": True,
            "deletes_drive_statements": False,
        },
    )
    assert r_lock.output.status == "CLOSED"
    assert r_lock.output.drive_statements_untouched is True
    assert r_lock.output.budget_updates_applied == 1


def test_sha256_duplicate_statement_rejection(tmp_config: AppConfig) -> None:
    registry = build_tool_registry(config=tmp_config, in_memory=True)
    orig = FIXTURES_DIR / "statement_2026_02_normal.pdf"
    dup = FIXTURES_DIR / "statement_2026_02_duplicate.pdf"

    fid1 = registry.drive_adapter.register_file(orig, drive_file_id="drv-orig")
    fid2 = registry.drive_adapter.register_file(dup, drive_file_id="drv-dup")

    r1 = registry.invoke(
        "drive_StatementArchive_verifyChecksum",
        VerifyChecksumInput(intake_id="intake-01", drive_file_id=fid1),
        _env("W1", intake_id="intake-01"),
        phase="W1",
    )
    assert r1.output.is_duplicate is False

    # Same SHA-256 bytes under a new file_id / intake_id MUST be flagged duplicate
    r2 = registry.invoke(
        "drive_StatementArchive_verifyChecksum",
        VerifyChecksumInput(intake_id="intake-02", drive_file_id=fid2),
        _env("W1", intake_id="intake-02"),
        phase="W1",
    )
    assert r2.output.is_duplicate is True
    assert r2.output.file_checksum == r1.output.file_checksum
    assert r2.output.existing_intake_id == "intake-01"


def test_closed_period_db_trigger_immutability_and_composite_pk_dedup(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.sqlite3"
    ledger = SQLiteLedgerStore(db_path)

    item1 = ApprovedExpenseItem(
        line_id="L1",
        transaction_hash=_tx_hash("2026-01:L1"),
        transaction_date="2026-01-10",
        merchant_scrubbed="SORIANA",
        category="Groceries",
        amount_mxn=Decimal("1200.00"),
        approved_by="Luis Alcantara",
    )
    rec1 = ledger.commit_batch(intake_id="intake-jan", period="2026-01", approved_items=[item1])
    assert rec1.committed_count == 1

    # Duplicate composite PK (intake_id, transaction_hash) ignored via ON CONFLICT DO NOTHING
    rec_dup = ledger.commit_batch(intake_id="intake-jan", period="2026-01", approved_items=[item1])
    assert rec_dup.committed_count == 0
    assert rec_dup.skipped_duplicate_count == 1
    assert len(ledger.get_expense_rows("2026-01")) == 1

    # Lock period 2026-01 CLOSED
    ledger.lock_period_closed(
        period="2026-01",
        approved_by="Luis Alcantara",
        approved_at="2026-02-01T00:00:00Z",
        close_approved=True,
    )
    assert ledger.get_period_status("2026-01") == "CLOSED"

    # Application-layer commit into CLOSED period fails closed
    with pytest.raises(ClosedPeriodError):
        ledger.commit_batch(
            intake_id="intake-late",
            period="2026-01",
            approved_items=[
                ApprovedExpenseItem(
                    line_id="L2",
                    transaction_hash=_tx_hash("2026-01:L2"),
                    transaction_date="2026-01-20",
                    merchant_scrubbed="LATE REFUND",
                    category="Groceries",
                    amount_mxn=Decimal("-100.00"),
                )
            ],
        )

    # Direct raw SQLite INSERT / UPDATE / DELETE / REOPEN MUST fail at DB trigger layer
    raw_conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="CLOSED_PERIOD_IMMUTABLE"):
            raw_conn.execute(
                "INSERT INTO expense_rows "
                "(intake_id, transaction_hash, period, transaction_date, merchant_scrubbed, "
                "merchant_key, category, amount_mxn, approved_by, is_refund, committed_at) "
                "VALUES (?, ?, '2026-01', '2026-01-25', 'BYPASS', 'BYPASS', 'Other', '50.00', "
                "'Luis Alcantara', 0, '2026-02-02T00:00:00Z')",
                ("raw-bypass", _tx_hash("bypass")),
            )

        with pytest.raises(sqlite3.IntegrityError, match="CLOSED_PERIOD_IMMUTABLE"):
            raw_conn.execute(
                "UPDATE expense_rows SET amount_mxn = '999.00' WHERE period = '2026-01'"
            )

        with pytest.raises(sqlite3.IntegrityError, match="CLOSED_PERIOD_IMMUTABLE"):
            raw_conn.execute("DELETE FROM expense_rows WHERE period = '2026-01'")

        with pytest.raises(sqlite3.IntegrityError, match="CLOSED_PERIOD_IMMUTABLE"):
            raw_conn.execute(
                "UPDATE financial_periods SET status = 'OPEN' WHERE period = '2026-01'"
            )

        with pytest.raises(sqlite3.IntegrityError, match="CLOSED_PERIOD_IMMUTABLE"):
            raw_conn.execute("DELETE FROM financial_periods WHERE period = '2026-01'")
    finally:
        raw_conn.close()
        ledger.close()


def test_zero_baseline_null_mom_yoy_and_exact_decimal_rollups() -> None:
    ledger = SQLiteLedgerStore(":memory:")
    try:
        # Month 1 (2026-01): no prior month, no prior year -> MoM & YoY MUST be None
        c1 = ledger.commit_batch(
            intake_id="in-2026-01",
            period="2026-01",
            approved_items=[
                ApprovedExpenseItem(
                    line_id="L1",
                    transaction_hash=_tx_hash("m1-1"),
                    transaction_date="2026-01-05",
                    merchant_scrubbed="SORIANA",
                    category="Groceries",
                    amount_mxn=Decimal("2000.00"),
                ),
                ApprovedExpenseItem(
                    line_id="L2",
                    transaction_hash=_tx_hash("m1-2"),
                    transaction_date="2026-01-12",
                    merchant_scrubbed="CFE",
                    category="Housing & Utilities",
                    amount_mxn=Decimal("500.00"),
                ),
            ],
        )
        s1 = ledger.compute_rollups(commit_id=c1.commit_id, period="2026-01")
        assert s1.summary.total_expenses_mxn == Decimal("2500.00")
        assert s1.summary.mom_change_pct is None
        assert s1.summary.yoy_change_pct is None

        # Month 2 (2026-02): prior month 2500.00 -> current 3000.00 = +20.00% MoM; YoY still None
        c2 = ledger.commit_batch(
            intake_id="in-2026-02",
            period="2026-02",
            approved_items=[
                ApprovedExpenseItem(
                    line_id="L1",
                    transaction_hash=_tx_hash("m2-1"),
                    transaction_date="2026-02-05",
                    merchant_scrubbed="SORIANA",
                    category="Groceries",
                    amount_mxn=Decimal("3000.00"),
                )
            ],
        )
        s2 = ledger.compute_rollups(commit_id=c2.commit_id, period="2026-02")
        assert s2.summary.total_expenses_mxn == Decimal("3000.00")
        assert s2.yearly_total_mxn == Decimal("5500.00")
        assert s2.summary.mom_change_pct == 20.0
        assert s2.summary.yoy_change_pct is None

        # Zero-spend period 2026-03 followed by 2026-04: 0.00 baseline -> MoM MUST be None (no /0)
        ledger.ensure_period_open("2026-03")
        c4 = ledger.commit_batch(
            intake_id="in-2026-04",
            period="2026-04",
            approved_items=[
                ApprovedExpenseItem(
                    line_id="L1",
                    transaction_hash=_tx_hash("m4-1"),
                    transaction_date="2026-04-03",
                    merchant_scrubbed="CAFE",
                    category="Dining & Coffee",
                    amount_mxn=Decimal("400.00"),
                )
            ],
        )
        s4 = ledger.compute_rollups(commit_id=c4.commit_id, period="2026-04")
        assert s4.summary.mom_change_pct is None
    finally:
        ledger.close()


def test_spreadsheet_sync_preserves_user_notes_formulas_and_enforces_parity(
    tmp_path: Path,
) -> None:
    sheets = LocalSheetsStore(
        workbook_id="personal-mxn-expense-tracker", storage_dir=tmp_path / "sheets"
    )
    sheets.set_user_note("2026-02", "Groceries", "Bought bulk olive oil for Q1")
    sheets.set_user_formula("2026-02", "G10", "=SUM(C2:C9)")

    rows = [
        SheetSummaryRow(
            period="2026-02",
            category="Groceries",
            total_mxn=Decimal("2410.50"),
            transaction_count=2,
        ),
        SheetSummaryRow(
            period="2026-02",
            category="Dining & Coffee",
            total_mxn=Decimal("340.00"),
            transaction_count=1,
        ),
    ]
    receipt = sheets.sync_tabs(
        year=2026,
        month=2,
        summary_rows=rows,
        expected_total_mxn=Decimal("2750.50"),
    )
    assert receipt.user_notes_preserved is True
    assert receipt.totals_match_ledger is True
    assert sheets.get_user_note("2026-02", "Groceries") == "Bought bulk olive oil for Q1"
    assert sheets.get_user_formula("2026-02", "G10") == "=SUM(C2:C9)"

    # Mismatched ledger total fails closed
    with pytest.raises(SheetsSyncError, match="W3-B3"):
        sheets.sync_tabs(
            year=2026,
            month=2,
            summary_rows=rows,
            expected_total_mxn=Decimal("2750.51"),
        )

    # Unauthorized workbook fails closed
    with pytest.raises(SheetsSyncError, match="W3-B3"):
        sheets.sync_tabs(
            year=2026,
            month=2,
            summary_rows=rows,
            expected_total_mxn=Decimal("2750.50"),
            target_workbook_id="rogue-workbook-999",
        )


def test_memory_store_prewrite_pii_block_24m_ttl_and_uncommitted_enqueue(
    tmp_config: AppConfig,
) -> None:
    memory = LocalMemoryStore(":memory:")
    try:
        # PII in merchant rule blocked fail-closed
        with pytest.raises(PIIDetectedError):
            memory.upsert_merchant_rule(
                MerchantRuleRecord(
                    merchant_key="CFE CLABE 012180001234567890",
                    category="Housing & Utilities",
                    confidence=1.0,
                )
            )

        with pytest.raises(PIIDetectedError):
            memory.save_scrubbed_patterns(
                job_id="job-pii",
                mappings=[
                    MerchantRuleRecord(
                        merchant_key="CLINICA RFC XAXX010101000",
                        category="Healthcare",
                        confidence=0.95,
                    )
                ],
                retention_months=24,
            )

        # Retention > 24 months blocked fail-closed
        with pytest.raises(ValueError, match="CONF-03"):
            memory.save_scrubbed_patterns(
                job_id="job-ttl",
                mappings=[],
                retention_months=25,
            )

        # Clean write persists with <= 730-day TTL and purges cleanly after expiration
        receipt = memory.save_scrubbed_patterns(
            job_id="job-clean",
            mappings=[
                MerchantRuleRecord(
                    merchant_key="CAFE QUENTIN ROMA",
                    category="Dining & Coffee",
                    confidence=0.98,
                )
            ],
            retention_months=24,
        )
        assert receipt.saved_rules_count == 1
        assert receipt.retention_months == 24
        assert memory.purge_expired_patterns(now=datetime.now(UTC) + timedelta(days=700)) == 0
        assert memory.purge_expired_patterns(now=datetime.now(UTC) + timedelta(days=731)) == 1
    finally:
        memory.close()

    # T13 rejects uncommitted commit_id via ToolRegistry
    registry = build_tool_registry(config=tmp_config, in_memory=True)
    with pytest.raises(ValueError, match="W3-B5"):
        registry.invoke(
            "memory_ConsolidationJob_enqueueRun",
            EnqueueConsolidationInput(commit_id="commit-does-not-exist", period="2026-02"),
            _env("W3"),
            phase="W3",
        )

    # T14 denied by OPA policy when pii_clean=False
    with pytest.raises(PolicyDeniedError):
        registry.invoke(
            "memory_SpendingPatterns_saveScrubbed",
            SaveScrubbedPatternsInput(job_id="job-x", mappings=[], retention_months=24),
            _env("W3"),
            phase="W3",
            policy_input={"pii_clean": False, "retention_months": 24},
        )


def test_drive_watch_folder_pagination_never_drops_multifile_arrivals(
    tmp_config: AppConfig,
) -> None:
    """REQ-03 regression: polling watchFolder yields every file sequentially without skipping."""
    registry = build_tool_registry(config=tmp_config, in_memory=True)
    pdfs = [
        FIXTURES_DIR / "statement_2026_01_baseline.pdf",
        FIXTURES_DIR / "statement_2026_02_normal.pdf",
        FIXTURES_DIR / "statement_2026_02_high_value.pdf",
    ]
    expected_ids = [
        registry.drive_adapter.register_file(p, drive_file_id=f"drv-page-{idx}")
        for idx, p in enumerate(pdfs)
    ]

    seen: list[str] = []
    token = ""
    for idx in range(len(expected_ids)):
        res = registry.invoke(
            "drive_StatementArchive_watchFolder",
            WatchFolderInput(folder_id=tmp_config.drive_folder_id, page_token=token),
            _env("W0", intake_id=None, period=None, trace_id=f"trace-page-{idx}"),
            phase="W0",
        )
        seen.append(res.output.drive_file_id)
        token = res.output.next_page_token

    assert seen == expected_ids


def test_all_15_tools_and_registry_have_explicit_parameter_docstrings() -> None:
    """Verify every tool function & ToolRegistry API explicitly documents all parameters."""
    import inspect

    from personal_finance_agent.tools import (
        drive_archive,
        finance_memory,
        ledger_db,
        personal_portal,
        sheets_tracker,
    )
    from personal_finance_agent.tools import (
        registry as registry_mod,
    )

    tool_modules = (
        drive_archive,
        ledger_db,
        sheets_tracker,
        finance_memory,
        personal_portal,
    )
    tool_funcs: dict[str, object] = {}
    for mod in tool_modules:
        for name in TOOL_METADATA:
            fn = getattr(mod, name, None)
            if fn is not None:
                tool_funcs[name] = fn

    assert set(tool_funcs.keys()) == set(TOOL_METADATA.keys())

    for tool_name, fn in tool_funcs.items():
        doc = inspect.getdoc(fn) or ""
        assert "Args:" in doc, f"{tool_name} docstring missing Args: section"
        assert "Returns:" in doc, f"{tool_name} docstring missing Returns: section"

        sig = inspect.signature(fn)  # type: ignore[arg-type]
        for param_name in sig.parameters:
            assert param_name in doc, (
                f"{tool_name} docstring missing Python parameter {param_name!r}"
            )

        input_model = TOOL_METADATA[tool_name]["input_model"]
        for field_name in input_model.model_fields:
            assert field_name in doc, (
                f"{tool_name} docstring missing input schema field {field_name!r}"
            )

    # Also verify ToolRegistry public methods and build_tool_registry factory
    for label, target in (
        ("ToolRegistry.invoke", registry_mod.ToolRegistry.invoke),
        ("ToolRegistry.get", registry_mod.ToolRegistry.get),
        ("ToolRegistry.get_spec", registry_mod.ToolRegistry.get_spec),
        ("ToolRegistry.check_auth_scope", registry_mod.ToolRegistry.check_auth_scope),
        ("ToolRegistry.build_idempotency_key", registry_mod.ToolRegistry.build_idempotency_key),
        ("build_tool_registry", registry_mod.build_tool_registry),
    ):
        doc = inspect.getdoc(target) or ""
        assert "Args:" in doc, f"{label} missing Args: section"
        assert "Returns:" in doc, f"{label} missing Returns: section"
        for param_name in inspect.signature(target).parameters:
            if param_name == "self":
                continue
            assert param_name in doc, f"{label} missing parameter {param_name!r} in docstring"
