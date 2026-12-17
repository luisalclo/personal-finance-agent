"""Evaluation harnesses for A1 (Merchant Categorizer) and A2 (Financial Insights Analyst).

Enforces PRD/TDD §11.2 & LLD §7 EvalHub pass criteria:
- A1: >= 95% golden merchant accuracy and +/- 0.05 confidence repeatability across 3 runs.
- A2: exact MXN 0.00 numeric parity drift, zero prohibited advice, 3/3 stable top-3 insights.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

from personal_finance_agent.guards.guards import (
    guard_a2_non_advisory_and_parity,
    guard_a2_zero_tools,
    guard_statement_pdf_scrub_zero_pii,
    verify_insights_numeric_parity,
)
from personal_finance_agent.schemas.finance_models import (
    DEFAULT_ALLOWED_CATEGORIES,
    AnalyticsContextInput,
    PeriodTotalsSummary,
    ScrubbedExpenseLine,
    UnmappedMerchantsInput,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import AppConfig
from personal_finance_agent.units.u4_insights_verifier import SpendingInsightsPolicyVerifier
from personal_finance_agent.units.u6_merchant_quarantine import MerchantCategorizationQuarantine

FIXTURES_PATH = (
    Path(__file__).resolve().parent.parent.parent / "fixtures" / "synthetic_dataset.json"
)


def _load_golden_merchant_set() -> list[dict[str, str]]:
    data = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    eval_set = data["golden_merchant_eval_set"]
    assert len(eval_set) >= 20
    return eval_set


def test_a1_golden_merchant_accuracy_and_3run_repeatability(tmp_config: AppConfig) -> None:
    """A1 Eval: >= 95% golden accuracy and +/- 0.05 confidence repeatability across 3 runs."""
    golden = _load_golden_merchant_set()
    expected_by_id = {row["line_id"]: row["expected_category"] for row in golden}
    items = [
        ScrubbedExpenseLine(
            line_id=row["line_id"],
            transaction_date=row["transaction_date"],
            merchant_scrubbed=row["merchant_scrubbed"],
            amount_mxn=Decimal(row["amount_mxn"]),
        )
        for row in golden
    ]
    request = UnmappedMerchantsInput(
        intake_id="eval-a1-golden",
        unmapped_items=items,
        allowed_categories=list(DEFAULT_ALLOWED_CATEGORIES),
    )

    audit = AuditWriter(log_path=tmp_config.audit_log_path)
    quarantine = MerchantCategorizationQuarantine(
        config=tmp_config,
        audit_writer=audit,
        use_live_llm=False,
    )
    assert len(quarantine.adk_agent.tools) == 0
    assert quarantine.adk_agent.include_contents == "none"

    run_categories: list[dict[str, str]] = []
    run_confidences: list[dict[str, float]] = []

    for run_idx in range(3):
        result = quarantine.categorize(request, trace_id=f"trace-eval-a1-{run_idx}")
        assert result.status == "ok"
        assert result.output is not None
        assert len(result.output.predictions) == len(golden)

        cats: dict[str, str] = {}
        confs: dict[str, float] = {}
        correct = 0
        for pred in result.output.predictions:
            assert pred.proposed_category in DEFAULT_ALLOWED_CATEGORIES
            assert 0.0 <= pred.confidence <= 1.0
            assert guard_statement_pdf_scrub_zero_pii(pred.rationale) is True
            cats[pred.line_id] = pred.proposed_category
            confs[pred.line_id] = pred.confidence
            if pred.proposed_category == expected_by_id[pred.line_id]:
                correct += 1

        accuracy = correct / len(golden)
        assert accuracy >= 0.95, f"Run {run_idx}: accuracy {accuracy:.2%} < 95%"
        run_categories.append(cats)
        run_confidences.append(confs)

    # Verify repeatability across all 3 runs: category stability & <= +/-0.05 confidence spread
    for line_id in expected_by_id:
        distinct_cats = {run[line_id] for run in run_categories}
        assert len(distinct_cats) == 1, f"Category drift on {line_id}: {distinct_cats}"

        scores = [run[line_id] for run in run_confidences]
        spread = max(scores) - min(scores)
        assert spread <= 0.05, f"Confidence spread {spread:.4f} > 0.05 on {line_id}"


def test_a2_multiperiod_numeric_parity_and_top3_insight_stability(tmp_config: AppConfig) -> None:
    """A2 Eval: MXN 0.00 numeric drift, zero prohibited advice, 3/3 stable top-3 insights."""
    context = AnalyticsContextInput(
        current_summary=PeriodTotalsSummary(
            period="2026-03",
            total_expenses_mxn=Decimal("24850.50"),
            category_totals_mxn={
                "Housing & Utilities": Decimal("7200.00"),
                "Dining & Coffee": Decimal("6850.50"),
                "Groceries": Decimal("5900.00"),
                "Subscriptions & Software": Decimal("2900.00"),
                "Transportation": Decimal("2000.00"),
            },
            mom_change_pct=18.34,
            yoy_change_pct=None,
        ),
        prior_summaries=[
            PeriodTotalsSummary(
                period="2026-01",
                total_expenses_mxn=Decimal("19800.00"),
                category_totals_mxn={
                    "Housing & Utilities": Decimal("7000.00"),
                    "Dining & Coffee": Decimal("3900.00"),
                    "Groceries": Decimal("5400.00"),
                    "Subscriptions & Software": Decimal("1800.00"),
                    "Transportation": Decimal("1700.00"),
                },
                mom_change_pct=None,
                yoy_change_pct=None,
            ),
            PeriodTotalsSummary(
                period="2026-02",
                total_expenses_mxn=Decimal("21000.00"),
                category_totals_mxn={
                    "Housing & Utilities": Decimal("7100.00"),
                    "Dining & Coffee": Decimal("4300.00"),
                    "Groceries": Decimal("5600.00"),
                    "Subscriptions & Software": Decimal("2100.00"),
                    "Transportation": Decimal("1900.00"),
                },
                mom_change_pct=6.06,
                yoy_change_pct=None,
            ),
        ],
        budget_targets_mxn={
            "Housing & Utilities": Decimal("7500.00"),
            "Dining & Coffee": Decimal("4500.00"),
            "Groceries": Decimal("6000.00"),
            "Subscriptions & Software": Decimal("2200.00"),
            "Transportation": Decimal("2000.00"),
        },
    )

    audit = AuditWriter(log_path=tmp_config.audit_log_path)
    verifier = SpendingInsightsPolicyVerifier(
        config=tmp_config,
        audit_writer=audit,
        use_live_llm=False,
    )
    assert guard_a2_zero_tools(verifier.adk_agent.tools) is True
    assert verifier.adk_agent.include_contents == "none"

    top3_rec_signatures: list[tuple[str, ...]] = []
    top3_anomaly_signatures: list[tuple[str, ...]] = []

    for run_idx in range(3):
        result = verifier.run(context, trace_id=f"trace-eval-a2-{run_idx}", deliver=False)
        assert result.status == "verified_not_delivered"
        assert result.iterations_used == 1
        assert result.verification.passed is True
        assert result.verification.numeric_parity_verified is True
        assert result.verification.prohibited_advice_detected is False
        assert result.verification.pii_clean is True
        assert result.verification.zero_tools_verified is True
        assert result.draft_brief is not None

        draft = result.draft_brief
        # Independent exact MXN 0.00 parity verification
        assert (
            verify_insights_numeric_parity(
                draft.cited_totals_mxn,
                context.current_summary.category_totals_mxn,
                context.current_summary.total_expenses_mxn,
            )
            is True
        )
        assert (
            guard_a2_non_advisory_and_parity(draft.model_dump_json(), parity_verified=True) is True
        )
        assert len(draft.recommendations) >= 3

        top3_rec_signatures.append(tuple(r.category for r in draft.recommendations[:3]))
        top3_anomaly_signatures.append(tuple(a.category for a in draft.anomalies[:3]))

    # 3/3 consistent top-3 insights across all runs
    assert len(set(top3_rec_signatures)) == 1
    assert len(set(top3_anomaly_signatures)) == 1
    # Top spending categories must appear in top-3 recommendations
    assert top3_rec_signatures[0] == ("Housing & Utilities", "Dining & Coffee", "Groceries")
