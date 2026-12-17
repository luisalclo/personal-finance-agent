"""Typed Pydantic v2 models for Gate 1 (T08) and Gate 2 (T18) callbacks and sessions.

Both gates are durable, fail-closed human approval boundaries exclusively for
Luis Alcantara (Owner). Neither gate auto-approves or auto-closes on timeout.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, model_validator

from personal_finance_agent.schemas.finance_models import StrictModel
from personal_finance_agent.schemas.tool_models import BudgetTargetUpdate


class Gate1ItemDecision(StrictModel):
    """Per-item owner disposition at Gate 1 (T08)."""

    line_id: str = Field(
        min_length=1,
        max_length=64,
        description="Flagged statement line identifier being dispositioned by Luis Alcantara.",
    )
    decision: Literal["approve", "edit_category", "reject"] = Field(
        description="Owner disposition: 'approve', 'edit_category', or 'reject'.",
    )
    edited_category: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        description="Replacement category from allowed_categories (required for 'edit_category').",
    )
    reason: str | None = Field(
        default=None,
        min_length=1,
        max_length=320,
        description="Written rationale from the owner (mandatory when decision is 'reject').",
    )

    @model_validator(mode="after")
    def _validate_decision_fields(self) -> Gate1ItemDecision:
        if self.decision == "reject" and not (self.reason and self.reason.strip()):
            raise ValueError("Gate 1 'reject' decision requires a non-empty written reason.")
        if self.decision == "edit_category" and not (
            self.edited_category and self.edited_category.strip()
        ):
            raise ValueError("Gate 1 'edit_category' decision requires 'edited_category'.")
        return self


class GateOneDecisionPayload(StrictModel):
    """Owner decision payload resuming Gate 1 (T08) in W2."""

    intake_id: str = Field(
        min_length=1,
        max_length=64,
        description="Statement intake identifier matching the paused Gate 1 session key.",
    )
    gate_id: Literal["T08"] = Field(
        default="T08",
        description="Fixed gate identifier ('T08' for Gate 1).",
    )
    decided_by: str = Field(
        min_length=1,
        max_length=128,
        description="Authenticated owner principal making the decision (Luis Alcantara).",
    )
    decided_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when Luis Alcantara submitted the Gate 1 decision.",
    )
    review_duration_seconds: float = Field(
        default=0.0,
        ge=0.0,
        description="Elapsed seconds the owner spent reviewing Gate 1 (for rubber-stamp tripwire).",
    )
    item_decisions: list[Gate1ItemDecision] = Field(
        min_length=1,
        description="Exhaustive list of per-item dispositions covering every flagged line.",
    )


class GateTwoDecisionPayload(StrictModel):
    """Owner decision payload resuming Gate 2 (T18) in W5."""

    period: str = Field(
        pattern=r"^\d{4}-\d{2}$",
        description="Financial period (YYYY-MM) matching the paused Gate 2 session key.",
    )
    gate_id: Literal["T18"] = Field(
        default="T18",
        description="Fixed gate identifier ('T18' for Gate 2).",
    )
    decision: Literal["approve_close", "approve_with_budget_updates", "hold_open"] = Field(
        description=(
            "Owner period-close disposition: approve_close, approve_with_budget_updates, "
            "or hold_open."
        ),
    )
    decided_by: str = Field(
        min_length=1,
        max_length=128,
        description="Authenticated owner principal making the decision (Luis Alcantara).",
    )
    decided_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when Luis Alcantara submitted the Gate 2 decision.",
    )
    review_duration_seconds: float = Field(
        default=0.0,
        ge=0.0,
        description="Elapsed seconds the owner spent reviewing Gate 2 (for rubber-stamp tripwire).",
    )
    reason: str | None = Field(
        default=None,
        min_length=1,
        max_length=320,
        description="Written owner reason (mandatory when decision is 'hold_open').",
    )
    budget_updates: list[BudgetTargetUpdate] = Field(
        default_factory=list,
        description=(
            "Budget target adjustments (required when decision is "
            "'approve_with_budget_updates')."
        ),
    )

    @model_validator(mode="after")
    def _validate_decision_fields(self) -> GateTwoDecisionPayload:
        if self.decision == "hold_open" and not (self.reason and self.reason.strip()):
            raise ValueError("Gate 2 'hold_open' decision requires a non-empty written reason.")
        if self.decision == "approve_with_budget_updates" and len(self.budget_updates) == 0:
            raise ValueError(
                "Gate 2 'approve_with_budget_updates' requires at least one budget update."
            )
        return self


class SignedGateCallback(StrictModel):
    """HMAC-SHA256 authenticated callback envelope for resuming Gate 1 or Gate 2."""

    gate_id: Literal["T08", "T18"] = Field(
        description="Target human approval gate identifier ('T08' or 'T18').",
    )
    session_key: str = Field(
        min_length=1,
        max_length=128,
        description="Durable session key (intake_id for T08, YYYY-MM period for T18).",
    )
    principal: str = Field(
        min_length=1,
        max_length=128,
        description="Authenticated caller principal verified against sole owner Luis Alcantara.",
    )
    timestamp: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC signing timestamp validated within clock-skew window.",
    )
    nonce: str = Field(
        min_length=8,
        max_length=128,
        description="Single-use random hex nonce preventing callback replay attacks.",
    )
    payload_json: str = Field(
        min_length=2,
        description="Canonical serialized JSON string of the Gate 1 or Gate 2 decision payload.",
    )
    hmac_signature: str = Field(
        min_length=64,
        max_length=64,
        description="64-character lowercase hex HMAC-SHA256 signature over canonical fields.",
    )


class PausedGateSession(StrictModel):
    """Durable session record for Gate 1 (keyed by intake_id) and Gate 2 (keyed by period)."""

    session_key: str = Field(
        min_length=1,
        max_length=128,
        description="Session key (intake_id for Gate 1, YYYY-MM period for Gate 2).",
    )
    gate_id: Literal["T08", "T18"] = Field(
        description="Human gate identifier ('T08' or 'T18').",
    )
    unit_id: str = Field(
        min_length=1,
        max_length=64,
        description="Originating workflow unit identifier (e.g., 'W2' or 'W5').",
    )
    status: Literal[
        "PAUSED_PENDING_OWNER",
        "RESUMED_APPROVED",
        "RESUMED_REJECTED",
        "RESUMED_HELD_OPEN",
    ] = Field(
        default="PAUSED_PENDING_OWNER",
        description=(
            "Current durable gate status; stays PAUSED_PENDING_OWNER indefinitely until "
            "owner acts."
        ),
    )
    created_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the durable gate pause was created.",
    )
    expires_at: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC retention expiration timestamp enforcing the 24-month TTL.",
    )
    reminder_sent_at: str | None = Field(
        default=None,
        max_length=64,
        description="ISO-8601 UTC timestamp when the 24-hour non-blocking reminder was dispatched.",
    )
    resumed_at: str | None = Field(
        default=None,
        max_length=64,
        description=(
            "ISO-8601 UTC timestamp when Luis Alcantara's signed decision resumed the gate."
        ),
    )
    trace_id: str = Field(
        min_length=1,
        max_length=128,
        description="OpenTelemetry trace identifier correlating pause and resume audit records.",
    )
    payload: dict[str, Any] = Field(
        default_factory=dict,
        description="Zero-PII serialized gate review screen payload and workflow resume context.",
    )
    decision: dict[str, Any] | None = Field(
        default=None,
        description="Zero-PII serialized owner decision recorded upon gate resolution.",
    )


class RubberStampMetrics(StrictModel):
    """Rubber-stamp tripwire telemetry for Gate 1 (<3s) and Gate 2 (<5s) at >98% unchanged."""

    gate_id: Literal["T08", "T18"] = Field(
        description="Gate identifier ('T08' or 'T18') whose approval cadence was evaluated.",
    )
    sample_count: int = Field(
        ge=0,
        description="Total number of resolved owner gate decisions in the evaluation window.",
    )
    median_review_seconds: float = Field(
        ge=0.0,
        description="Median owner review duration in seconds across sampled decisions.",
    )
    unchanged_approval_ratio: float = Field(
        ge=0.0,
        le=1.0,
        description=(
            "Fraction [0.0, 1.0] of decisions approved without any category or budget edits."
        ),
    )
    tripwire_triggered: bool = Field(
        default=False,
        description="True when median duration is below threshold and unchanged ratio exceeds 98%.",
    )
    alert_message: str | None = Field(
        default=None,
        description="Human-readable calibration alert surfaced to Luis Alcantara when triggered.",
    )
