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
    """Base model forbidding unexpected fields (`extra='forbid'`)."""

    model_config = ConfigDict(extra="forbid")


class ScrubbedExpenseLine(StrictModel):
    """Single scrubbed merchant line item passed to remote agent A1."""

    line_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique deterministic line identifier within a bank statement intake.",
    )
    transaction_date: str = Field(
        pattern=r"^\d{4}-\d{2}-\d{2}$",
        description="ISO-8601 transaction posting date in YYYY-MM-DD format.",
    )
    merchant_scrubbed: str = Field(
        min_length=1,
        max_length=200,
        description="PII-scrubbed and prompt-shielded merchant description with zero banking IDs.",
    )
    amount_mxn: Decimal = Field(
        ge=Decimal("0.00"),
        description="Non-negative exact transaction amount in Mexican Pesos (MXN, Decimal).",
    )
    currency: Literal["MXN"] = Field(
        default="MXN",
        description="ISO-4217 currency code pinned strictly to MXN.",
    )


class UnmappedMerchantsInput(StrictModel):
    """LLM input schema for remote agent A1 (zero raw banking PII)."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique statement intake identifier correlating the categorization batch.",
    )
    unmapped_items: list[ScrubbedExpenseLine] = Field(
        min_length=1,
        max_length=50,
        description="Unmapped scrubbed merchant lines (1-50 items) tagged as untrusted data.",
    )
    allowed_categories: list[str] = Field(
        min_length=3,
        max_length=20,
        description="Closed taxonomy of approved personal spending categories (3-20 entries).",
    )


class MerchantCategoryPrediction(StrictModel):
    """Single categorized merchant prediction emitted by A1."""

    line_id: str = Field(
        min_length=1,
        max_length=64,
        description="Identifier matching the input ScrubbedExpenseLine.line_id.",
    )
    proposed_category: str = Field(
        min_length=1,
        max_length=64,
        description="Proposed personal spending category selected from allowed_categories.",
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Model confidence score in [0.0, 1.0]; scores < 0.85 trigger Gate 1 review.",
    )
    rationale: str = Field(
        min_length=1,
        max_length=240,
        description="Concise plain-English justification explaining the proposed category.",
    )


class CategorizedMerchantsOutput(StrictModel):
    """Structured output contract for A1 Merchant Categorizer."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier echoed from UnmappedMerchantsInput.",
    )
    predictions: list[MerchantCategoryPrediction] = Field(
        min_length=1,
        max_length=50,
        description="Ordered list of per-line category predictions (1-50 items).",
    )


class PeriodTotalsSummary(StrictModel):
    """Deterministic aggregated totals passed to in-workflow agent A2."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial reporting month in YYYY-MM format.",
    )
    total_expenses_mxn: Decimal = Field(
        ge=Decimal("0.00"),
        description="Exact deterministic total MXN expenses for the reporting period.",
    )
    category_totals_mxn: dict[str, Decimal] = Field(
        description="Exact deterministic MXN subtotal keyed by approved spending category.",
    )
    mom_change_pct: float | None = Field(
        default=None,
        description="Month-over-month percentage change, or None when prior baseline is 0.00.",
    )
    yoy_change_pct: float | None = Field(
        default=None,
        description="Year-over-year percentage change, or None when prior-year baseline is 0.00.",
    )


class AnalyticsContextInput(StrictModel):
    """LLM input schema for in-workflow skill A2 (trusted summaries only)."""

    current_summary: PeriodTotalsSummary = Field(
        description="Verified deterministic totals summary for the active reporting period.",
    )
    prior_summaries: list[PeriodTotalsSummary] = Field(
        default_factory=list,
        max_length=24,
        description="Up to 24 prior monthly PeriodTotalsSummary snapshots for trend grounding.",
    )
    budget_targets_mxn: dict[str, Decimal] = Field(
        default_factory=dict,
        description="Owner-configured monthly MXN budget targets keyed by category.",
    )


class SpendingAnomalyItem(StrictModel):
    """Structured anomaly highlight grounded in ledger totals."""

    category: str = Field(
        min_length=1,
        max_length=64,
        description="Spending category exhibiting a notable variance against baseline.",
    )
    observed_mxn: Decimal = Field(
        ge=Decimal("0.00"),
        description="Exact observed period spend in MXN matching ledger totals.",
    )
    baseline_mxn: Decimal = Field(
        ge=Decimal("0.00"),
        description="Exact reference baseline spend in MXN from prior periods or budget.",
    )
    explanation: str = Field(
        min_length=1,
        max_length=320,
        description="Plain-English non-advisory explanation of the observed spending variance.",
    )


class SpendingRecommendationItem(StrictModel):
    """Personal budgeting or savings recommendation (non-advisory)."""

    title: str = Field(
        min_length=1,
        max_length=120,
        description="Short actionable title for the personal budgeting recommendation.",
    )
    category: str = Field(
        min_length=1,
        max_length=64,
        description="Target personal spending category addressed by the recommendation.",
    )
    action_summary: str = Field(
        min_length=1,
        max_length=320,
        description="Practical personal budgeting habit adjustment (never regulated advice).",
    )
    trade_offs: str = Field(
        min_length=1,
        max_length=240,
        description="Explicit lifestyle or convenience trade-offs associated with the action.",
    )


class DraftInsightsBriefOutput(StrictModel):
    """Structured output contract for A2 Financial Insights Analyst."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial reporting month in YYYY-MM format covered by the brief.",
    )
    cited_totals_mxn: dict[str, Decimal] = Field(
        description="Every numeric total cited in the brief, verified for MXN 0.00 ledger parity.",
    )
    anomalies: list[SpendingAnomalyItem] = Field(
        default_factory=list,
        description="List of grounded spending anomalies identified across periods.",
    )
    recommendations: list[SpendingRecommendationItem] = Field(
        min_length=1,
        max_length=10,
        description="1-10 practical personal budgeting recommendations with trade-offs.",
    )
    non_advisory_notice: str = Field(
        min_length=10,
        max_length=240,
        description=(
            "Mandatory disclaimer stating the brief is not licensed tax/legal/investment advice."
        ),
    )


class Gate1FlaggedReviewPayload(StrictModel):
    """Gate 1 (T08) human approval screen input payload."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Unique statement intake identifier paused at Gate 1.",
    )
    flagged_items: list[ScrubbedExpenseLine] = Field(
        min_length=1,
        description="Scrubbed expense lines requiring explicit owner approval at Gate 1.",
    )
    ai_predictions: list[MerchantCategoryPrediction] = Field(
        default_factory=list,
        description="AI category suggestions produced by A1 for flagged unmapped merchants.",
    )
    flag_reasons: list[str] = Field(
        min_length=1,
        description="Deterministic policy reasons explaining why each item triggered Gate 1.",
    )
    ai_suggestion_label: Literal["AI suggestion"] = Field(
        default="AI suggestion",
        description="Mandatory UI disclosure label marking A1 predictions as AI suggestions.",
    )


class Gate2PeriodClosePayload(StrictModel):
    """Gate 2 (T18) human approval screen input payload."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial reporting month in YYYY-MM format awaiting owner close approval.",
    )
    verified_summary: PeriodTotalsSummary = Field(
        description="Policy-verified deterministic period totals summary for final review.",
    )
    spot_check_sample: list[ScrubbedExpenseLine] = Field(
        default_factory=list,
        description="Deterministic 10% routine expense sample surfaced for owner spot-checking.",
    )
    proposed_budget_updates_mxn: dict[str, Decimal] = Field(
        default_factory=dict,
        description="Optional proposed MXN category budget target adjustments for owner sign-off.",
    )
    ai_brief_label: Literal["AI-generated insights"] = Field(
        default="AI-generated insights",
        description="Mandatory UI disclosure label marking A2 insights as AI-generated.",
    )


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
