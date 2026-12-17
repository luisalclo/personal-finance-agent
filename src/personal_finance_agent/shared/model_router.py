"""Dynamic multi-tier model router for Personal Finance Agent.

Routes routine merchant classification (`T06` / `A1`) to the GA fast/low-cost
tier (`gemini-3.1-flash-lite`, `global`) and dynamically escalates to the GA
deep-reasoning tier (`gemini-4-neon`, `global`) for retry recovery, high-value
batches (`> MXN 10,000`), large batches (`>= 20` items), or low-confidence
follow-ups (`< 0.85`). Multi-period financial synthesis (`T15` / `A2`) routes
directly to `DEEP_REASONING` (`gemini-4-neon`, `global`).
"""

from __future__ import annotations

from decimal import Decimal
from enum import StrEnum

from pydantic import Field

from personal_finance_agent.schemas.finance_models import StrictModel
from personal_finance_agent.shared.config import (
    DEFAULT_DEEP_MODEL_LOCATION,
    DEFAULT_DEEP_MODEL_NAME,
    DEFAULT_FAST_MODEL_LOCATION,
    DEFAULT_FAST_MODEL_NAME,
    AppConfig,
)

DEFAULT_LARGE_BATCH_THRESHOLD = 20

_A1_TASK_ALIASES = frozenset({"t06", "a1", "merchant_categorizer"})
_A2_TASK_ALIASES = frozenset({"t15", "a2", "financial_insights_analyst"})


class ModelTier(StrEnum):
    """Supported Vertex AI Gemini execution tiers for dynamic model routing."""

    FAST_LOW_COST = "fast_low_cost"
    DEEP_REASONING = "deep_reasoning"


class ModelRouteDecision(StrictModel):
    """Auditable routing verdict returned by `ModelRouter.select_model`."""

    tier: ModelTier = Field(
        description="Selected cost/capability model tier (FAST_LOW_COST or DEEP_REASONING).",
    )
    model_id: str = Field(
        min_length=1,
        max_length=128,
        description="Vertex AI GA Gemini model identifier selected for this invocation.",
    )
    model_location: str = Field(
        min_length=1,
        max_length=64,
        description=(
            "Vertex AI publisher endpoint location for the selected model (e.g., 'global')."
        ),
    )
    reason: str = Field(
        min_length=1,
        max_length=320,
        description="Deterministic explanation of why this tier and model were chosen.",
    )
    escalated: bool = Field(
        default=False,
        description="True when A1 dynamically escalated from FAST_LOW_COST to DEEP_REASONING.",
    )


class ModelRouter:
    """Deterministic multi-tier model router with dynamic escalation for A1 and A2."""

    def __init__(
        self,
        config: AppConfig | None = None,
        *,
        fast_model_name: str | None = None,
        fast_model_location: str | None = None,
        deep_model_name: str | None = None,
        deep_model_location: str | None = None,
        mxn_review_threshold: Decimal | None = None,
        min_category_confidence: float | None = None,
        large_batch_threshold: int = DEFAULT_LARGE_BATCH_THRESHOLD,
    ) -> None:
        """Initialize `ModelRouter` from `AppConfig` or explicit routing parameters.

        Args:
            config: Optional `AppConfig` supplying model IDs, locations, and thresholds.
            fast_model_name: Override for the `FAST_LOW_COST` GA model ID.
            fast_model_location: Override for the `FAST_LOW_COST` Vertex model location.
            deep_model_name: Override for the `DEEP_REASONING` GA model ID.
            deep_model_location: Override for the `DEEP_REASONING` Vertex model location.
            mxn_review_threshold: High-value MXN threshold triggering A1 escalation.
            min_category_confidence: Confidence floor below which A1 escalates.
            large_batch_threshold: Item count at or above which A1 escalates to deep reasoning.

        Raises:
            ValueError: When `large_batch_threshold < 1`.
        """
        if large_batch_threshold < 1:
            raise ValueError("large_batch_threshold must be >= 1.")

        self.fast_model_name = (
            fast_model_name
            or (config.fast_model_name if config is not None else DEFAULT_FAST_MODEL_NAME)
        )
        self.fast_model_location = (
            fast_model_location
            or (config.fast_model_location if config is not None else DEFAULT_FAST_MODEL_LOCATION)
        )
        self.deep_model_name = (
            deep_model_name
            or (config.deep_model_name if config is not None else DEFAULT_DEEP_MODEL_NAME)
        )
        self.deep_model_location = (
            deep_model_location
            or (config.deep_model_location if config is not None else DEFAULT_DEEP_MODEL_LOCATION)
        )
        self.mxn_review_threshold = (
            mxn_review_threshold
            if mxn_review_threshold is not None
            else (config.mxn_review_threshold if config is not None else Decimal("10000.00"))
        )
        self.min_category_confidence = (
            min_category_confidence
            if min_category_confidence is not None
            else (config.min_category_confidence if config is not None else 0.85)
        )
        self.large_batch_threshold = large_batch_threshold

    def select_model(
        self,
        task_id: str,
        *,
        attempt: int = 1,
        item_count: int = 0,
        max_amount_mxn: Decimal | None = None,
        prior_confidence: float | None = None,
    ) -> ModelRouteDecision:
        """Select the optimal GA Gemini model tier for an A1 (`T06`) or A2 (`T15`) call.

        Args:
            task_id: Task or contract identifier (`"T06"`/`"A1"` or `"T15"`/`"A2"`).
            attempt: 1-based execution attempt number; `attempt > 1` escalates A1.
            item_count: Number of unmapped merchant lines in the A1 batch.
            max_amount_mxn: Highest exact MXN amount in the batch (escalates if `> 10,000`).
            prior_confidence: Minimum confidence observed in a prior A1 pass
                (escalates if `< 0.85`).

        Returns:
            ModelRouteDecision specifying selected `tier`, `model_id`, `model_location`,
            human-readable `reason`, and `escalated` flag.

        Raises:
            ValueError: When `task_id` is unrecognized, `attempt < 1`, or `item_count < 0`.
        """
        if attempt < 1:
            raise ValueError(f"attempt must be >= 1, got {attempt}")
        if item_count < 0:
            raise ValueError(f"item_count must be >= 0, got {item_count}")

        normalized = task_id.strip().lower()
        if normalized in _A1_TASK_ALIASES:
            triggers: list[str] = []
            if attempt > 1:
                triggers.append(f"retry_attempt={attempt}")
            if max_amount_mxn is not None and max_amount_mxn > self.mxn_review_threshold:
                triggers.append(
                    f"max_amount_mxn={max_amount_mxn} > {self.mxn_review_threshold}"
                )
            if item_count >= self.large_batch_threshold:
                triggers.append(f"item_count={item_count} >= {self.large_batch_threshold}")
            if (
                prior_confidence is not None
                and prior_confidence < self.min_category_confidence
            ):
                triggers.append(
                    f"prior_confidence={prior_confidence:.2f} < {self.min_category_confidence:.2f}"
                )

            if triggers:
                return ModelRouteDecision(
                    tier=ModelTier.DEEP_REASONING,
                    model_id=self.deep_model_name,
                    model_location=self.deep_model_location,
                    reason=(
                        "Escalated A1 categorization to DEEP_REASONING due to: "
                        + ", ".join(triggers)
                    ),
                    escalated=True,
                )

            return ModelRouteDecision(
                tier=ModelTier.FAST_LOW_COST,
                model_id=self.fast_model_name,
                model_location=self.fast_model_location,
                reason="Routine A1 merchant categorization routed to FAST_LOW_COST GA tier.",
                escalated=False,
            )

        if normalized in _A2_TASK_ALIASES:
            suffix = f" (verification retry attempt={attempt})" if attempt > 1 else ""
            return ModelRouteDecision(
                tier=ModelTier.DEEP_REASONING,
                model_id=self.deep_model_name,
                model_location=self.deep_model_location,
                reason=(
                    "A2 multi-period financial insights synthesis routed directly to "
                    f"DEEP_REASONING GA tier{suffix}."
                ),
                escalated=False,
            )

        raise ValueError(
            f"Unsupported task_id for ModelRouter: {task_id!r}. "
            "Expected A1/T06 or A2/T15."
        )
