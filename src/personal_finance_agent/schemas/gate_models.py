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

    line_id: str = Field(min_length=1, max_length=64)
    decision: Literal["approve", "edit_category", "reject"]
    edited_category: str | None = Field(default=None, min_length=1, max_length=64)
    reason: str | None = Field(default=None, min_length=1, max_length=320)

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

    intake_id: str = Field(min_length=1, max_length=64)
    gate_id: Literal["T08"] = "T08"
    decided_by: str = Field(min_length=1, max_length=128)
    decided_at: str = Field(min_length=1, max_length=64)
    review_duration_seconds: float = Field(default=0.0, ge=0.0)
    item_decisions: list[Gate1ItemDecision] = Field(min_length=1)


class GateTwoDecisionPayload(StrictModel):
    """Owner decision payload resuming Gate 2 (T18) in W5."""

    period: str = Field(pattern=r"^\d{4}-\d{2}$")
    gate_id: Literal["T18"] = "T18"
    decision: Literal["approve_close", "approve_with_budget_updates", "hold_open"]
    decided_by: str = Field(min_length=1, max_length=128)
    decided_at: str = Field(min_length=1, max_length=64)
    review_duration_seconds: float = Field(default=0.0, ge=0.0)
    reason: str | None = Field(default=None, min_length=1, max_length=320)
    budget_updates: list[BudgetTargetUpdate] = Field(default_factory=list)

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

    gate_id: Literal["T08", "T18"]
    session_key: str = Field(min_length=1, max_length=128)
    principal: str = Field(min_length=1, max_length=128)
    timestamp: str = Field(min_length=1, max_length=64)
    nonce: str = Field(min_length=8, max_length=128)
    payload_json: str = Field(min_length=2)
    hmac_signature: str = Field(min_length=64, max_length=64)


class PausedGateSession(StrictModel):
    """Durable session record for Gate 1 (keyed by intake_id) and Gate 2 (keyed by period)."""

    session_key: str = Field(min_length=1, max_length=128)
    gate_id: Literal["T08", "T18"]
    unit_id: str = Field(min_length=1, max_length=64)
    status: Literal[
        "PAUSED_PENDING_OWNER",
        "RESUMED_APPROVED",
        "RESUMED_REJECTED",
        "RESUMED_HELD_OPEN",
    ] = "PAUSED_PENDING_OWNER"
    created_at: str = Field(min_length=1, max_length=64)
    expires_at: str = Field(min_length=1, max_length=64)
    reminder_sent_at: str | None = Field(default=None, max_length=64)
    resumed_at: str | None = Field(default=None, max_length=64)
    trace_id: str = Field(min_length=1, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    decision: dict[str, Any] | None = None


class RubberStampMetrics(StrictModel):
    """Rubber-stamp tripwire telemetry for Gate 1 (<3s) and Gate 2 (<5s) at >98% unchanged."""

    gate_id: Literal["T08", "T18"]
    sample_count: int = Field(ge=0)
    median_review_seconds: float = Field(ge=0.0)
    unchanged_approval_ratio: float = Field(ge=0.0, le=1.0)
    tripwire_triggered: bool = False
    alert_message: str | None = None
