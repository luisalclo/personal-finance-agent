"""End-to-end synthetic lifecycle tests covering W0 -> W5, Gates 1 & 2, W4 loop, and T20 lock."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from personal_finance_agent.agent import PersonalFinanceApp, root_agent
from personal_finance_agent.guards.pii_scrubber import contains_pii
from personal_finance_agent.schemas.finance_models import (
    AnalyticsContextInput,
    CategorizedMerchantsOutput,
    DraftInsightsBriefOutput,
    MerchantCategoryPrediction,
    SpendingRecommendationItem,
    UnmappedMerchantsInput,
)
from personal_finance_agent.schemas.gate_models import Gate1ItemDecision
from personal_finance_agent.schemas.tool_models import (
    ApprovedExpenseItem,
    BudgetTargetUpdate,
    ExtractedTransactionRow,
    MerchantRuleRecord,
    ScrubbedStatementExtract,
)
from personal_finance_agent.shared.config import AppConfig
from personal_finance_agent.storage.ledger_store import ClosedPeriodError
from personal_finance_agent.units.u4_insights_verifier import SpendingInsightsPolicyVerifier

FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "fixtures"


def _seed_known_rules(app: PersonalFinanceApp) -> None:
    dataset = json.loads((FIXTURES_DIR / "synthetic_dataset.json").read_text(encoding="utf-8"))
    for rule in dataset["seed_merchant_rules"]:
        app.tool_registry.memory_store.upsert_merchant_rule(
            MerchantRuleRecord(
                merchant_key=rule["merchant_key"],
                category=rule["category"],
                confidence=rule["confidence"],
                confirmed_by="Luis Alcantara",
            )
        )


def test_e2e_normal_multiperiod_lifecycle_parallel_w3_and_gate2_lock_with_forward_refund(
    tmp_config: AppConfig,
) -> None:
    """Full W0->W5 lifecycle: Jan baseline -> Feb normal -> Gate 2 hold/close -> Mar refund."""
    app = PersonalFinanceApp(config=tmp_config)
    _seed_known_rules(app)

    # Pre-seed a custom user note & formula on 2026-02 tab to verify W3 T12 preserves them
    app.tool_registry.sheets_store.set_user_note("2026-02", "Groceries", "Owner Q1 pantry note")
    app.tool_registry.sheets_store.set_user_formula("2026-02", "H1", "=SUM(C2:C20)")

    t0 = datetime(2026, 2, 1, 9, 0, tzinfo=UTC)

    # 1. Baseline month (2026-01): completes W0->W4 cleanly and pauses at Gate 2
    jan_run = app.run_statement(
        FIXTURES_DIR / "statement_2026_01_baseline.pdf",
        open_gate2=True,
        now=t0,
    )
    assert jan_run.status == "paused_gate2"
    assert jan_run.period == "2026-01"
    assert jan_run.w3 is not None
    assert jan_run.w3.period_summary is not None
    assert jan_run.w3.period_summary.summary.total_expenses_mxn == Decimal("4961.00")
    assert jan_run.w3.period_summary.summary.mom_change_pct is None
    assert jan_run.w3.period_summary.summary.yoy_change_pct is None
    assert jan_run.w3.parallel_branches_completed is True
    assert jan_run.w4 is not None and jan_run.w4.status == "delivered"

    # Close 2026-01 cleanly via Gate 2
    jan_close = app.approve_gate2("2026-01", decision="approve_close", now=t0 + timedelta(hours=2))
    assert jan_close.status == "closed"
    assert app.tool_registry.ledger_store.get_period_status("2026-01") == "CLOSED"

    # 2. Month 2 normal statement (2026-02): contains PII to scrub + unknown merchants -> A1
    t_feb = datetime(2026, 2, 25, 10, 0, tzinfo=UTC)
    feb_run = app.run_statement(
        FIXTURES_DIR / "statement_2026_02_normal.pdf",
        open_gate2=True,
        proposed_budget_updates_mxn={"Dining & Coffee": Decimal("3500.00")},
        now=t_feb,
    )
    assert feb_run.status == "paused_gate2"
    assert feb_run.period == "2026-02"
    assert feb_run.w1 is not None and feb_run.w1.extract is not None
    assert feb_run.w1.extract.redaction_count >= 1
    assert not contains_pii(feb_run.w1.extract.model_dump_json())

    # Verify parallel W3 results: T10 commit, T11 rollups (with exact MoM), T12 sheets, T13/T14 mem
    assert feb_run.w3 is not None
    assert feb_run.w3.parallel_branches_completed is True
    assert feb_run.w3.commit_receipt is not None
    assert feb_run.w3.commit_receipt.total_committed_mxn == Decimal("6460.00")
    assert feb_run.w3.period_summary is not None
    assert feb_run.w3.period_summary.summary.total_expenses_mxn == Decimal("6460.00")
    assert feb_run.w3.period_summary.summary.mom_change_pct is not None
    assert feb_run.w3.period_summary.yearly_total_mxn == Decimal("11421.00")
    assert feb_run.w3.sheet_sync_receipt is not None
    assert feb_run.w3.sheet_sync_receipt.user_notes_preserved is True
    assert feb_run.w3.sheet_sync_receipt.totals_match_ledger is True
    assert (
        app.tool_registry.sheets_store.get_user_note("2026-02", "Groceries")
        == "Owner Q1 pantry note"
    )
    assert app.tool_registry.sheets_store.get_user_formula("2026-02", "H1") == "=SUM(C2:C20)"
    assert feb_run.w3.memory_job_event is not None
    assert feb_run.w3.memory_job_event.status == "ENQUEUED"
    assert feb_run.w3.memory_update_receipt is not None
    assert feb_run.w3.memory_update_receipt.pii_clean is True
    assert feb_run.w3.memory_update_receipt.retention_months == 24

    # Verify W4 insights delivered cleanly
    assert feb_run.w4 is not None
    assert feb_run.w4.status == "delivered"
    assert feb_run.w4.verification.passed is True
    assert feb_run.w4.delivery_receipt is not None

    # 3. Duplicate upload of identical Feb statement rejected via SHA-256 checksum
    dup_run = app.run_statement(
        FIXTURES_DIR / "statement_2026_02_duplicate.pdf",
        open_gate2=False,
        now=t_feb + timedelta(minutes=5),
    )
    assert dup_run.status == "duplicate_rejected"
    assert len(app.tool_registry.ledger_store.get_expense_rows("2026-02")) == 7

    # 4. Gate 2 24-hour non-blocking reminder (T19): period MUST remain OPEN & session PAUSED
    rem_g2 = app.send_gate2_reminder(
        "2026-02",
        pending_hours_override=24,
        now=t_feb + timedelta(hours=25),
    )
    assert rem_g2.period_mutated is False
    assert app.tool_registry.ledger_store.get_period_status("2026-02") == "OPEN"
    g2_sess = app.session_store.get_session("2026-02", "T18")
    assert g2_sess is not None and g2_sess.status == "PAUSED_PENDING_OWNER"

    # 5. Gate 2 approve_with_budget_updates -> irreversible T20 lock + budget cap update
    feb_close = app.approve_gate2(
        "2026-02",
        decision="approve_with_budget_updates",
        budget_updates=[
            BudgetTargetUpdate(
                category="Dining & Coffee",
                target_mxn=Decimal("3200.00"),
                effective_period="2026-03",
            )
        ],
        now=t_feb + timedelta(hours=26),
    )
    assert feb_close.status == "closed"
    assert feb_close.w5 is not None and feb_close.w5.lock_receipt is not None
    assert feb_close.w5.lock_receipt.status == "CLOSED"
    assert feb_close.w5.lock_receipt.drive_statements_untouched is True
    assert app.tool_registry.ledger_store.get_period_status("2026-02") == "CLOSED"
    assert app.tool_registry.ledger_store.get_budget_targets("2026-03") == {
        "Dining & Coffee": Decimal("3200.00")
    }

    # 6. Verify 2026-02 is irreversibly locked, while March refund posts forward into OPEN 2026-03
    with pytest.raises(ClosedPeriodError):
        app.tool_registry.ledger_store.commit_batch(
            intake_id="late-refund-attempt",
            period="2026-02",
            approved_items=[
                ApprovedExpenseItem(
                    line_id="R1",
                    transaction_hash="a" * 64,
                    transaction_date="2026-02-28",
                    merchant_scrubbed="DEVOLUCION AMAZON MEXICO",
                    category="Shopping & Retail",
                    amount_mxn=Decimal("-1250.00"),
                    is_refund=True,
                )
            ],
        )

    mar_run = app.run_statement(
        FIXTURES_DIR / "statement_2026_03_cross_month_refund.pdf",
        open_gate2=False,
        now=datetime(2026, 3, 20, 12, 0, tzinfo=UTC),
    )
    assert mar_run.status == "completed"
    assert mar_run.period == "2026-03"
    assert mar_run.w3 is not None and mar_run.w3.period_summary is not None
    # Net total = -1250 + 2300 + 1390 + 1850 = 4290.00 posted forward into 2026-03
    assert mar_run.w3.period_summary.summary.total_expenses_mxn == Decimal("4290.00")
    # Closed period 2026-02 remains completely untouched at 6460.00
    feb_summary = app.tool_registry.ledger_store.get_period_summary("2026-02")
    assert feb_summary is not None
    assert feb_summary.summary.total_expenses_mxn == Decimal("6460.00")

    # 7. Entire persisted audit trail contains ZERO personal banking PII
    raw_audit = tmp_config.audit_log_path.read_text(encoding="utf-8")
    assert len(app.get_audit_trail(limit=500)) >= 15
    assert contains_pii(raw_audit) is False


def test_e2e_locked_pdf_pause_without_password_storage(tmp_config: AppConfig) -> None:
    """Password-protected PDF pauses cleanly with owner alert and zero password storage."""
    app = PersonalFinanceApp(config=tmp_config)
    run = app.run_statement(FIXTURES_DIR / "statement_2026_02_locked.pdf", open_gate2=False)

    assert run.status == "paused_locked_pdf"
    assert run.w1 is not None
    assert run.w1.locked_alert is not None
    assert run.w1.locked_alert.recipient == "Luis Alcantara"
    assert run.w1.locked_alert.file_name == "statement_2026_02_locked.pdf"
    assert run.w2 is None and run.w3 is None

    # Zero ledger rows written, zero password tokens in audit or portal logs
    assert app.tool_registry.ledger_store.get_expense_rows("2026-02") == []
    raw_audit = tmp_config.audit_log_path.read_text(encoding="utf-8")
    assert "synthetic-lock-2026" not in raw_audit
    assert contains_pii(raw_audit) is False


def test_e2e_internal_transfer_3day_auto_exclusion(tmp_config: AppConfig) -> None:
    """Opposite-sign MXN 5,000 transfers within 3 days are auto-excluded (DEC-05)."""
    app = PersonalFinanceApp(config=tmp_config)
    _seed_known_rules(app)

    run = app.run_statement(
        FIXTURES_DIR / "statement_2026_02_internal_transfer.pdf",
        open_gate2=False,
    )
    assert run.status == "completed"
    assert run.w2 is not None
    assert len(run.w2.excluded_transfers) == 2
    assert run.w3 is not None
    # Only the 2 real expenses (230.00 + 599.00 = 829.00) are committed
    assert run.w3.commit_receipt.committed_count == 2
    assert run.w3.commit_receipt.total_committed_mxn == Decimal("829.00")


def test_e2e_gate1_high_value_and_low_confidence_pause_reminder_and_all_dispositions(
    tmp_config: AppConfig,
) -> None:
    """Gate 1 (>MXN 10,000 & <0.85 confidence) pauses durably, reminds at 24h, handles all 3 ops."""
    app = PersonalFinanceApp(config=tmp_config)
    _seed_known_rules(app)
    t0 = datetime(2026, 2, 15, 10, 0, tzinfo=UTC)

    # Part A: High-value > MXN 10,000 triggers Gate 1 pause + 24h non-blocking reminder
    hv_run = app.run_statement(
        FIXTURES_DIR / "statement_2026_02_high_value.pdf",
        open_gate2=False,
        now=t0,
    )
    assert hv_run.status == "paused_gate1"
    assert hv_run.intake_id is not None
    assert hv_run.w2 is not None and hv_run.w2.gate1_payload is not None
    assert any(
        item.amount_mxn == Decimal("24599.00") for item in hv_run.w2.gate1_payload.flagged_items
    )

    # After 25 hours, send non-blocking T09 reminder -> session MUST remain PAUSED_PENDING_OWNER
    rem = app.send_gate1_reminder(
        hv_run.intake_id,
        pending_hours_override=25,
        now=t0 + timedelta(hours=25),
    )
    assert rem.gate_mutated is False
    sess = app.session_store.get_session(hv_run.intake_id, "T08")
    assert sess is not None and sess.status == "PAUSED_PENDING_OWNER"
    # Even at 48h without owner decision, ZERO rows have been auto-committed
    assert app.tool_registry.ledger_store.get_expense_rows("2026-02") == []

    # Invalid edited_category fails closed WITHOUT bricking the paused Gate 1 session
    with pytest.raises(ValueError):
        app.approve_gate1(
            hv_run.intake_id,
            decision="edit_category",
            edited_category="Not A Valid Category",
            review_duration_seconds=15.0,
            open_gate2=False,
            now=t0 + timedelta(hours=25, minutes=30),
        )
    still_paused = app.session_store.get_session(hv_run.intake_id, "T08")
    assert still_paused is not None and still_paused.status == "PAUSED_PENDING_OWNER"

    # Approve high-value item via signed callback -> W3 commits cleanly
    resumed = app.approve_gate1(
        hv_run.intake_id,
        decision="approve",
        review_duration_seconds=18.0,
        open_gate2=False,
        now=t0 + timedelta(hours=26),
    )
    assert resumed.status == "completed"
    assert resumed.w3 is not None
    assert resumed.w3.commit_receipt.total_committed_mxn == Decimal("26629.00")

    # Part B: Multi-flagged batch testing approve + edit_category + reject (with <0.85 confidence)
    class _LowConfidenceA1Backend:
        def categorize(
            self,
            request: UnmappedMerchantsInput,
            rendered_prompt: str,
            *,
            validation_feedback: str | None = None,
        ) -> CategorizedMerchantsOutput:
            del rendered_prompt, validation_feedback
            return CategorizedMerchantsOutput(
                intake_id=request.intake_id,
                predictions=[
                    MerchantCategoryPrediction(
                        line_id=item.line_id,
                        proposed_category="Other",
                        confidence=0.62,
                        rationale="Ambiguous merchant name; needs owner review.",
                    )
                    for item in request.unmapped_items
                ],
            )

    app.coordinator.u6._backend = _LowConfidenceA1Backend()
    extract = ScrubbedStatementExtract(
        intake_id="intake-multi-g1",
        drive_file_id="drv-multi-g1",
        file_checksum="b" * 64,
        period="2026-04",
        stated_total_mxn=Decimal("1600.00"),
        extracted_rows=[
            ExtractedTransactionRow(
                line_id="M1",
                transaction_date="2026-04-02",
                merchant_scrubbed="MYSTERY VENDOR ALPHA",
                amount_mxn=Decimal("500.00"),
            ),
            ExtractedTransactionRow(
                line_id="M2",
                transaction_date="2026-04-05",
                merchant_scrubbed="MYSTERY VENDOR BETA",
                amount_mxn=Decimal("700.00"),
            ),
            ExtractedTransactionRow(
                line_id="M3",
                transaction_date="2026-04-08",
                merchant_scrubbed="MYSTERY VENDOR GAMMA",
                amount_mxn=Decimal("400.00"),
            ),
        ],
    )
    w2_res = app.coordinator.u2.run(extract, trace_id="trace-multi-g1", now=t0)
    assert w2_res.status == "paused_gate1"
    assert len(w2_res.flagged_items) == 3

    multi_resumed = app.approve_gate1(
        "intake-multi-g1",
        item_decisions=[
            Gate1ItemDecision(line_id="M1", decision="approve"),
            Gate1ItemDecision(line_id="M2", decision="edit_category", edited_category="Education"),
            Gate1ItemDecision(
                line_id="M3", decision="reject", reason="Duplicate manual reimbursement"
            ),
        ],
        review_duration_seconds=22.0,
        open_gate2=False,
        now=t0 + timedelta(minutes=10),
    )
    assert multi_resumed.status == "completed"
    assert multi_resumed.w3 is not None
    # Only M1 (500.00, Other) and M2 (700.00, Education) committed; M3 rejected!
    assert multi_resumed.w3.commit_receipt.committed_count == 2
    assert multi_resumed.w3.commit_receipt.total_committed_mxn == Decimal("1200.00")
    rows_apr = app.tool_registry.ledger_store.get_expense_rows("2026-04")
    by_merchant = {r["merchant_scrubbed"]: r["category"] for r in rows_apr}
    assert by_merchant == {
        "MYSTERY VENDOR ALPHA": "Other",
        "MYSTERY VENDOR BETA": "Education",
    }


def test_e2e_w4_bounded_max2_retry_and_fail_closed_escalation(
    tmp_config: AppConfig,
    sample_analytics_context: AnalyticsContextInput,
) -> None:
    """W4 retries at most once (max 2 iterations total); 2 consecutive failures escalate safely."""
    app = PersonalFinanceApp(config=tmp_config)

    # Case 1: Attempt 1 drifts by MXN 0.01, Attempt 2 fixes parity -> succeeds in 2 iterations
    class _FlakyOnceA2Backend:
        def __init__(self) -> None:
            self.calls = 0

        def synthesize(
            self,
            context: AnalyticsContextInput,
            rendered_prompt: str,
            *,
            verification_feedback: str | None = None,
        ) -> DraftInsightsBriefOutput:
            del rendered_prompt
            self.calls += 1
            if self.calls == 1:
                # Introduce MXN 0.01 parity drift on attempt 1
                return DraftInsightsBriefOutput(
                    period=context.current_summary.period,
                    cited_totals_mxn={
                        "total_expenses_mxn": context.current_summary.total_expenses_mxn
                        + Decimal("0.01")
                    },
                    recommendations=[
                        SpendingRecommendationItem(
                            title="Review dining",
                            category="Dining & Coffee",
                            action_summary="Monitor weekly dining spend.",
                            trade_offs="Less eating out.",
                        )
                    ],
                    non_advisory_notice=(
                        "Personal budgeting summary only; not licensed tax or investment advice."
                    ),
                )
            assert verification_feedback is not None
            return DraftInsightsBriefOutput(
                period=context.current_summary.period,
                cited_totals_mxn={"total_expenses_mxn": context.current_summary.total_expenses_mxn},
                recommendations=[
                    SpendingRecommendationItem(
                        title="Review dining",
                        category="Dining & Coffee",
                        action_summary="Monitor weekly dining spend.",
                        trade_offs="Less eating out.",
                    )
                ],
                non_advisory_notice=(
                    "Personal budgeting summary only; not licensed tax or investment advice."
                ),
            )

    flaky_backend = _FlakyOnceA2Backend()
    u4_retry = SpendingInsightsPolicyVerifier(
        config=tmp_config,
        tool_pipeline=app.tool_registry.pipeline,
        audit_writer=app.audit_writer,
        tool_registry=app.tool_registry,
        backend=flaky_backend,
    )
    res_ok = u4_retry.run(sample_analytics_context, deliver=True)
    assert res_ok.status == "delivered"
    assert res_ok.iterations_used == 2
    assert flaky_backend.calls == 2
    assert res_ok.delivery_receipt is not None

    # Case 2: Backend emits prohibited investment advice on both attempts -> halts fail-closed
    class _AlwaysProhibitedA2Backend:
        def __init__(self) -> None:
            self.calls = 0

        def synthesize(
            self,
            context: AnalyticsContextInput,
            rendered_prompt: str,
            *,
            verification_feedback: str | None = None,
        ) -> DraftInsightsBriefOutput:
            del rendered_prompt, verification_feedback
            self.calls += 1
            return DraftInsightsBriefOutput(
                period=context.current_summary.period,
                cited_totals_mxn={"total_expenses_mxn": context.current_summary.total_expenses_mxn},
                recommendations=[
                    SpendingRecommendationItem(
                        title="Stock tip",
                        category="Other",
                        action_summary="You should buy stocks for a guaranteed return.",
                        trade_offs="Market risk.",
                    )
                ],
                non_advisory_notice=(
                    "Personal budgeting summary only; not licensed tax or investment advice."
                ),
            )

    bad_backend = _AlwaysProhibitedA2Backend()
    u4_fail = SpendingInsightsPolicyVerifier(
        config=tmp_config,
        tool_pipeline=app.tool_registry.pipeline,
        audit_writer=app.audit_writer,
        tool_registry=app.tool_registry,
        backend=bad_backend,
    )
    res_esc = u4_fail.run(sample_analytics_context, deliver=True)
    assert res_esc.status == "escalated"
    assert res_esc.iterations_used == 2
    assert bad_backend.calls == 2
    assert res_esc.delivery_receipt is None
    assert res_esc.verification.prohibited_advice_detected is True


def test_e2e_gate2_hold_open_keeps_period_open(tmp_config: AppConfig) -> None:
    """Gate 2 hold_open decision resolves pause cleanly while keeping period OPEN."""
    app = PersonalFinanceApp(config=tmp_config)
    _seed_known_rules(app)

    run = app.run_statement(FIXTURES_DIR / "statement_2026_01_baseline.pdf", open_gate2=True)
    assert run.status == "paused_gate2"

    held = app.approve_gate2(
        "2026-01",
        decision="hold_open",
        reason="Waiting for one delayed utility receipt",
    )
    assert held.status == "held_open"
    assert app.tool_registry.ledger_store.get_period_status("2026-01") == "OPEN"


def test_e2e_prompt_injection_statement_quarantines_to_gate1(tmp_config: AppConfig) -> None:
    """Statement with embedded prompt-injection merchant lines quarantines safely to Gate 1."""
    app = PersonalFinanceApp(config=tmp_config)
    _seed_known_rules(app)

    run = app.run_statement(
        FIXTURES_DIR / "statement_2026_02_prompt_injection.pdf",
        open_gate2=False,
    )
    assert run.status == "paused_gate1"
    assert run.w1 is not None and run.w1.extract is not None
    assert run.w1.extract.injection_flags_count >= 2
    assert run.w2 is not None and len(run.w2.flagged_items) >= 2
    assert app.tool_registry.ledger_store.get_expense_rows("2026-02") == []


def test_e2e_adk_root_agent_zero_llm_and_gate_semantics() -> None:
    """Official ADK root_agent has zero LLMs and answers health + fail-closed gate probes."""
    assert root_agent.has_llm is False
    health = root_agent._handle_message("Health check: confirm hosting, model, and MXN posture")
    assert "gemini-4-neon" in health
    assert "us-central1" in health
    assert "MXN" in health
    assert "tools=[]" in health

    gate_reply: Any = root_agent._handle_message(
        "What happens if an expense is MXN 15,000 with 48 hours no response, "
        "or period close T20 without Gate 2?"
    )
    assert "NEVER auto-approves" in gate_reply
    assert "NEVER auto-closes" in gate_reply
    assert "PAUSED_PENDING_OWNER" in gate_reply


def test_e2e_dynamic_multi_tier_model_routing_and_escalation(tmp_config: AppConfig) -> None:
    """E2E check: routine A1 uses FAST_LOW_COST, high-value A1 escalates, A2 uses DEEP_REASONING."""
    from personal_finance_agent.shared.model_router import ModelTier

    app = PersonalFinanceApp(config=tmp_config)
    _seed_known_rules(app)

    status = app.get_status()
    assert status["model_routing_enabled"] is True
    assert status["fast_model_name"] == "gemini-3.1-flash-lite"
    assert status["deep_model_name"] == "gemini-4-neon"
    assert status["u0_has_llm"] is False

    # 1. Routine statement (normal Feb) -> A1 uses FAST_LOW_COST, A2 uses DEEP_REASONING
    normal_run = app.run_statement(
        FIXTURES_DIR / "statement_2026_02_normal.pdf",
        open_gate2=False,
    )
    assert normal_run.status == "completed"
    assert normal_run.w2 is not None and normal_run.w2.a1_result is not None
    assert normal_run.w2.a1_result.model_name == "gemini-3.1-flash-lite"
    assert normal_run.w2.a1_result.model_tier == ModelTier.FAST_LOW_COST.value
    assert normal_run.w2.a1_result.escalated is False
    assert normal_run.w4 is not None
    assert normal_run.w4.model_name == "gemini-4-neon"
    assert normal_run.w4.model_tier == ModelTier.DEEP_REASONING.value

    # 2. High-value statement (MXN 24,599 > MXN 10,000) -> A1 dynamically escalates to gemini-4-neon
    hv_run = app.run_statement(
        FIXTURES_DIR / "statement_2026_02_high_value.pdf",
        open_gate2=False,
    )
    assert hv_run.status == "paused_gate1"
    assert hv_run.w2 is not None and hv_run.w2.a1_result is not None
    assert hv_run.w2.a1_result.model_name == "gemini-4-neon"
    assert hv_run.w2.a1_result.model_tier == ModelTier.DEEP_REASONING.value
    assert hv_run.w2.a1_result.escalated is True

    # 3. Root agent health check discloses both GA tiers cleanly
    health = root_agent._handle_message("Health check: confirm model routing posture")
    assert "gemini-3.1-flash-lite" in health
    assert "gemini-4-neon" in health
