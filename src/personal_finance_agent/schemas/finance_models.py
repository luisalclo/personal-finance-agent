"""Typed Pydantic v2 schemas for Personal Finance Agent.

All models enforce extra='forbid'. LLM input models explicitly exclude
sensitive personal banking identifiers (account numbers, card digits,
CLABE, RFC, home addresses, emails, phone numbers, tax identifiers).
All monetary math uses exact Decimal MXN values.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    """Base model forbidding unexpected fields."""

    model_config = ConfigDict(extra="forbid")


class ScrubbedExpenseLine(StrictModel):
    """Single scrubbed merchant line item passed to remote agent A1."""

    line_id: str = Field(min_length=1, max_length=64)
    transaction_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    merchant_scrubbed: str = Field(min_length=1, max_length=200)
    amount_mxn: Decimal = Field(ge=Decimal("0.00"))
    currency: Literal["MXN"] = "MXN"


class UnmappedMerchantsInput(StrictModel):
    """LLM input schema for remote agent A1 (zero raw banking PII)."""

    intake_id: str = Field(min_length=1, max_length=64)
    unmapped_items: list[ScrubbedExpenseLine] = Field(min_length=1, max_length=50)
    allowed_categories: list[str] = Field(min_length=3, max_length=20)


class MerchantCategoryPrediction(StrictModel):
    """Single categorized merchant prediction emitted by A1."""

    line_id: str = Field(min_length=1, max_length=64)
    proposed_category: str = Field(min_length=1, max_length=64)
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(min_length=1, max_length=240)


class CategorizedMerchantsOutput(StrictModel):
    """Structured output contract for A1 Merchant Categorizer."""

    intake_id: str = Field(min_length=1, max_length=64)
    predictions: list[MerchantCategoryPrediction] = Field(min_length=1, max_length=50)


class PeriodTotalsSummary(StrictModel):
    """Deterministic aggregated totals passed to in-workflow agent A2."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    total_expenses_mxn: Decimal = Field(ge=Decimal("0.00"))
    category_totals_mxn: dict[str, Decimal]
    mom_change_pct: float | None = None
    yoy_change_pct: float | None = None


class AnalyticsContextInput(StrictModel):
    """LLM input schema for in-workflow skill A2 (trusted summaries only)."""

    current_summary: PeriodTotalsSummary
    prior_summaries: list[PeriodTotalsSummary] = Field(default_factory=list, max_length=24)
    budget_targets_mxn: dict[str, Decimal] = Field(default_factory=dict)


class SpendingAnomalyItem(StrictModel):
    """Structured anomaly highlight grounded in ledger totals."""

    category: str = Field(min_length=1, max_length=64)
    observed_mxn: Decimal = Field(ge=Decimal("0.00"))
    baseline_mxn: Decimal = Field(ge=Decimal("0.00"))
    explanation: str = Field(min_length=1, max_length=320)


class SpendingRecommendationItem(StrictModel):
    """Personal budgeting or savings recommendation (non-advisory)."""

    title: str = Field(min_length=1, max_length=120)
    category: str = Field(min_length=1, max_length=64)
    action_summary: str = Field(min_length=1, max_length=320)
    trade_offs: str = Field(min_length=1, max_length=240)


class DraftInsightsBriefOutput(StrictModel):
    """Structured output contract for A2 Financial Insights Analyst."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    cited_totals_mxn: dict[str, Decimal]
    anomalies: list[SpendingAnomalyItem] = Field(default_factory=list)
    recommendations: list[SpendingRecommendationItem] = Field(min_length=1, max_length=10)
    non_advisory_notice: str = Field(min_length=10, max_length=240)


class Gate1FlaggedReviewPayload(StrictModel):
    """Gate 1 (T08) human approval screen input payload."""

    intake_id: str = Field(min_length=1, max_length=64)
    flagged_items: list[ScrubbedExpenseLine] = Field(min_length=1)
    ai_predictions: list[MerchantCategoryPrediction] = Field(default_factory=list)
    flag_reasons: list[str] = Field(min_length=1)
    ai_suggestion_label: Literal["AI suggestion"] = "AI suggestion"


class Gate2PeriodClosePayload(StrictModel):
    """Gate 2 (T18) human approval screen input payload."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    verified_summary: PeriodTotalsSummary
    spot_check_sample: list[ScrubbedExpenseLine] = Field(default_factory=list)
    proposed_budget_updates_mxn: dict[str, Decimal] = Field(default_factory=dict)
    ai_brief_label: Literal["AI-generated insights"] = "AI-generated insights"


DEFAULT_ALLOWED_CATEGORIES: tuple[str, ...] = (
    "Housing & Utilities",
    "Groceries",
    "Dining & Coffee",
    "Transportation",
    "Healthcare",
    "Subscriptions & Software",
    "Shopping & Retail",
    "Travel & Lodging",
    "Entertainment",
    "Insurance & Fees",
    "Education",
    "Personal Care",
    "Other",
)
