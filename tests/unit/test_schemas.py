"""Unit tests for strict Pydantic v2 schemas (extra='forbid', Decimal MXN, zero PII)."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

import pytest
from pydantic import ValidationError

from personal_finance_agent.schemas.finance_models import (
    DEFAULT_ALLOWED_CATEGORIES,
    AnalyticsContextInput,
    CategorizedMerchantsOutput,
    DraftInsightsBriefOutput,
    Gate1FlaggedReviewPayload,
    Gate2PeriodClosePayload,
    MerchantCategoryPrediction,
    PeriodTotalsSummary,
    ScrubbedExpenseLine,
    SpendingAnomalyItem,
    SpendingRecommendationItem,
    StrictModel,
    UnmappedMerchantsInput,
)
from personal_finance_agent.schemas.gate_models import (
    Gate1ItemDecision,
    GateOneDecisionPayload,
    GateTwoDecisionPayload,
    PausedGateSession,
)
from personal_finance_agent.schemas.tool_models import (
    BudgetTargetUpdate,
    SaveScrubbedPatternsInput,
    VerifiedStatementMeta,
)

FORBIDDEN_PII_FIELD_SUBSTRINGS = (
    "account_number",
    "card_number",
    "pan",
    "clabe",
    "rfc",
    "curp",
    "ssn",
    "home_address",
    "street_address",
    "phone",
    "email",
    "password",
    "secret",
    "oauth_token",
    "raw_pdf",
)


def test_all_schema_models_enforce_extra_forbid(
    strict_model_classes: list[type[Any]],
) -> None:
    models = strict_model_classes
    assert len(models) >= 25, "Expected full catalog of finance, tool, and gate schemas"
    for model_cls in models:
        assert issubclass(model_cls, StrictModel)
        assert model_cls.model_config.get("extra") == "forbid", (
            f"{model_cls.__name__} must set extra='forbid'"
        )


def test_every_schema_field_has_explicit_description(
    strict_model_classes: list[type[Any]],
) -> None:
    """Tool & Interface Design rubric: 100% of Pydantic fields carry explicit descriptions."""
    from personal_finance_agent.shared.audit_writer import AuditEvent
    from personal_finance_agent.shared.model_router import ModelRouteDecision

    all_models = [*strict_model_classes, AuditEvent, ModelRouteDecision]
    total_fields = 0
    missing: list[str] = []
    for model_cls in all_models:
        for field_name, field_info in model_cls.model_fields.items():
            total_fields += 1
            desc = (field_info.description or "").strip()
            if len(desc) < 10:
                missing.append(f"{model_cls.__name__}.{field_name}")

    assert total_fields >= 250
    assert not missing, f"Fields missing explicit descriptions: {missing}"


def test_zero_pii_fields_in_all_schema_definitions(
    strict_model_classes: list[type[Any]],
) -> None:
    """No schema across LLM, tool, or gate boundaries may define raw banking PII fields."""
    for model_cls in strict_model_classes:
        for field_name in model_cls.model_fields:
            lowered = field_name.lower()
            # Allow boolean flag is_password_protected (metadata only, never holds a password)
            if lowered == "is_password_protected":
                continue
            for forbidden in FORBIDDEN_PII_FIELD_SUBSTRINGS:
                assert forbidden not in lowered, (
                    f"Schema {model_cls.__name__} exposes forbidden PII field {field_name!r}"
                )


def test_scrubbed_expense_line_rejects_extra_fields_and_invalid_currency() -> None:
    line = ScrubbedExpenseLine(
        line_id="L1",
        transaction_date="2026-11-15",
        merchant_scrubbed="OXXO REFORMA",
        amount_mxn=Decimal("125.50"),
    )
    assert isinstance(line.amount_mxn, Decimal)
    assert line.currency == "MXN"

    # Extra field rejected (PII smuggling defense)
    with pytest.raises(ValidationError):
        ScrubbedExpenseLine(
            line_id="L1",
            transaction_date="2026-11-15",
            merchant_scrubbed="OXXO REFORMA",
            amount_mxn=Decimal("125.50"),
            clabe="012180001234567890",  # type: ignore[call-arg]
        )

    # Non-MXN currency rejected
    with pytest.raises(ValidationError):
        ScrubbedExpenseLine(
            line_id="L1",
            transaction_date="2026-11-15",
            merchant_scrubbed="OXXO REFORMA",
            amount_mxn=Decimal("125.50"),
            currency="USD",  # type: ignore[arg-type]
        )

    # Negative amount rejected on ScrubbedExpenseLine
    with pytest.raises(ValidationError):
        ScrubbedExpenseLine(
            line_id="L1",
            transaction_date="2026-11-15",
            merchant_scrubbed="OXXO REFORMA",
            amount_mxn=Decimal("-10.00"),
        )

    # Invalid date format rejected
    with pytest.raises(ValidationError):
        ScrubbedExpenseLine(
            line_id="L1",
            transaction_date="15/11/2026",
            merchant_scrubbed="OXXO REFORMA",
            amount_mxn=Decimal("10.00"),
        )


def test_decimal_mxn_precision_no_ieee754_drift() -> None:
    """Adding MXN Decimal values from schema fields produces exact 0.00 variance."""
    lines = [
        ScrubbedExpenseLine(
            line_id="L1",
            transaction_date="2026-11-01",
            merchant_scrubbed="MERCHANT A",
            amount_mxn=Decimal("0.10"),
        ),
        ScrubbedExpenseLine(
            line_id="L2",
            transaction_date="2026-11-02",
            merchant_scrubbed="MERCHANT B",
            amount_mxn=Decimal("0.20"),
        ),
    ]
    total = sum((item.amount_mxn for item in lines), Decimal("0.00"))
    assert total == Decimal("0.30")
    assert isinstance(total, Decimal)


def test_unmapped_merchants_input_and_a1_output_bounds(
    sample_scrubbed_lines: list[ScrubbedExpenseLine],
) -> None:
    payload = UnmappedMerchantsInput(
        intake_id="intake-01",
        unmapped_items=sample_scrubbed_lines,
        allowed_categories=list(DEFAULT_ALLOWED_CATEGORIES),
    )
    assert len(payload.unmapped_items) == 3

    # Fewer than 3 allowed categories rejected
    with pytest.raises(ValidationError):
        UnmappedMerchantsInput(
            intake_id="intake-01",
            unmapped_items=sample_scrubbed_lines,
            allowed_categories=["Groceries", "Other"],
        )

    # Confidence out of [0.0, 1.0] rejected
    with pytest.raises(ValidationError):
        MerchantCategoryPrediction(
            line_id="L001",
            proposed_category="Groceries",
            confidence=1.25,
            rationale="Supermarket chain",
        )

    # Extra field on A1 output rejected
    with pytest.raises(ValidationError):
        CategorizedMerchantsOutput(
            intake_id="intake-01",
            predictions=[
                MerchantCategoryPrediction(
                    line_id="L001",
                    proposed_category="Groceries",
                    confidence=0.95,
                    rationale="Supermarket chain",
                )
            ],
            tool_calls=["hack"],  # type: ignore[call-arg]
        )


def test_a2_insights_and_period_summary_schemas(
    sample_analytics_context: AnalyticsContextInput,
) -> None:
    assert sample_analytics_context.current_summary.period == "2026-11"
    assert sample_analytics_context.current_summary.yoy_change_pct is None

    # Invalid period format rejected
    with pytest.raises(ValidationError):
        PeriodTotalsSummary(
            period="2026-11-01",
            total_expenses_mxn=Decimal("100.00"),
            category_totals_mxn={"Groceries": Decimal("100.00")},
        )

    brief = DraftInsightsBriefOutput(
        period="2026-11",
        cited_totals_mxn={"total": Decimal("22400.00"), "Dining & Coffee": Decimal("6100.00")},
        anomalies=[
            SpendingAnomalyItem(
                category="Dining & Coffee",
                observed_mxn=Decimal("6100.00"),
                baseline_mxn=Decimal("3800.00"),
                explanation="Dining rose by MXN 2,300 vs October.",
            )
        ],
        recommendations=[
            SpendingRecommendationItem(
                title="Cap dining outlays",
                category="Dining & Coffee",
                action_summary="Shift two restaurant dinners per week to home cooking.",
                trade_offs="Requires additional weekly meal planning time.",
            )
        ],
        non_advisory_notice=(
            "Personal budgeting summary only; not licensed tax, legal, or investment advice."
        ),
    )
    assert brief.period == "2026-11"

    # Short/missing non-advisory notice rejected
    with pytest.raises(ValidationError):
        DraftInsightsBriefOutput(
            period="2026-11",
            cited_totals_mxn={"total": Decimal("22400.00")},
            recommendations=brief.recommendations,
            non_advisory_notice="short",
        )


def test_gate1_and_gate2_decision_validators(
    sample_scrubbed_lines: list[ScrubbedExpenseLine],
    sample_analytics_context: AnalyticsContextInput,
) -> None:
    # Gate 1 reject requires non-empty reason
    with pytest.raises(ValidationError):
        Gate1ItemDecision(line_id="L003", decision="reject")

    # Gate 1 edit_category requires edited_category
    with pytest.raises(ValidationError):
        Gate1ItemDecision(line_id="L003", decision="edit_category")

    valid_g1 = GateOneDecisionPayload(
        intake_id="intake-01",
        decided_by="Luis Alcantara",
        decided_at="2026-11-16T12:00:00Z",
        review_duration_seconds=12.5,
        item_decisions=[
            Gate1ItemDecision(line_id="L001", decision="approve"),
            Gate1ItemDecision(
                line_id="L002", decision="edit_category", edited_category="Dining & Coffee"
            ),
            Gate1ItemDecision(
                line_id="L003", decision="reject", reason="Reimbursed business flight"
            ),
        ],
    )
    assert len(valid_g1.item_decisions) == 3

    # Gate 2 hold_open requires reason
    with pytest.raises(ValidationError):
        GateTwoDecisionPayload(
            period="2026-11",
            decision="hold_open",
            decided_by="Luis Alcantara",
            decided_at="2026-12-01T12:00:00Z",
        )

    # Gate 2 approve_with_budget_updates requires at least one budget update
    with pytest.raises(ValidationError):
        GateTwoDecisionPayload(
            period="2026-11",
            decision="approve_with_budget_updates",
            decided_by="Luis Alcantara",
            decided_at="2026-12-01T12:00:00Z",
            budget_updates=[],
        )

    valid_g2 = GateTwoDecisionPayload(
        period="2026-11",
        decision="approve_with_budget_updates",
        decided_by="Luis Alcantara",
        decided_at="2026-12-01T12:00:00Z",
        budget_updates=[
            BudgetTargetUpdate(
                category="Dining & Coffee",
                target_mxn=Decimal("4500.00"),
                effective_period="2026-12",
            )
        ],
    )
    assert valid_g2.budget_updates[0].target_mxn == Decimal("4500.00")

    # AI disclosure labels are fixed literals
    g1_screen = Gate1FlaggedReviewPayload(
        intake_id="intake-01",
        flagged_items=sample_scrubbed_lines[:1],
        flag_reasons=["amount_over_mxn_10000"],
    )
    assert g1_screen.ai_suggestion_label == "AI suggestion"

    g2_screen = Gate2PeriodClosePayload(
        period="2026-11",
        verified_summary=sample_analytics_context.current_summary,
    )
    assert g2_screen.ai_brief_label == "AI-generated insights"

    # Retention > 24 months rejected at schema layer
    with pytest.raises(ValidationError):
        SaveScrubbedPatternsInput(job_id="job-1", mappings=[], retention_months=25)

    # Checksum must be exact 64 hex chars length
    with pytest.raises(ValidationError):
        VerifiedStatementMeta(
            intake_id="intake-1",
            drive_file_id="file-1",
            file_name="stmt.pdf",
            file_checksum="short",
            is_duplicate=False,
            is_password_protected=False,
            verified_at="2026-11-16T00:00:00Z",
        )

    # PausedGateSession defaults to PAUSED_PENDING_OWNER
    sess = PausedGateSession(
        session_key="intake-01",
        gate_id="T08",
        unit_id="W2",
        created_at="2026-11-16T00:00:00Z",
        expires_at="2028-11-16T00:00:00Z",
        trace_id="trace-1",
    )
    assert sess.status == "PAUSED_PENDING_OWNER"
