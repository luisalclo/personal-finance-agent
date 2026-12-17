"""U5: Period Review & Close Controller (W5 — 10% spot-check, T18, T19, T20).

Architecture & Security Invariants:
- Unit: period-review-close-controller (U5)
- Contract: W5 (`e4a3039b58171b30`) — strictly deterministic, ZERO LLMs
- Tasks:
  * 10% deterministic monthly spot-check sampling on routine categorized expenses
  * T18 (`gate2_request_input`): Durable fail-closed Gate 2 pause in `SessionStore`
    + HMAC-verified owner resume + rubber-stamp tripwire (< 5s median at > 98% unchanged).
    NEVER auto-closes on timeout!
  * T19 (`portal_GateTwoReminder_notifyOwner`): Single non-blocking 24h reminder
    (`allow_gate_two_reminder`, `guard_gate2_reminder_readonly`) leaving period OPEN.
  * T20 (`ledger_FinancialPeriod_lockClosed`): OPA-gated irreversible period close lock
    (`allow_period_close_lock`, `guard_period_close_requires_gate2`, `guard_w5_close_only_scope`)
    with zero Google Drive delete permissions.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal
from uuid import uuid4

from google.adk import Workflow
from google.adk.events.request_input import RequestInput
from google.adk.workflow import START, FunctionNode

from personal_finance_agent.guards.guards import (
    guard_gate2_reminder_readonly,
    guard_period_close_requires_gate2,
    guard_w5_close_only_scope,
)
from personal_finance_agent.schemas.finance_models import (
    Gate2PeriodClosePayload,
    ScrubbedExpenseLine,
)
from personal_finance_agent.schemas.gate_models import (
    GateTwoDecisionPayload,
    PausedGateSession,
    RubberStampMetrics,
    SignedGateCallback,
)
from personal_finance_agent.schemas.tool_models import (
    CloseReminderReceipt,
    GateTwoReminderInput,
    LockClosedPeriodInput,
    PeriodLockReceipt,
    PeriodSummaryRecord,
    RuntimeEnvelope,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import CONTRACT_HASHES, AppConfig, load_config
from personal_finance_agent.shared.gate_callbacks import GateCallbackHandler
from personal_finance_agent.shared.session_store import SessionStore
from personal_finance_agent.storage.ledger_store import quantize_mxn
from personal_finance_agent.tools.registry import ToolRegistry

UNIT_ID = "U5"
SPEC_ID = "period-review-close-controller"
CONTRACT_ID = "W5"
CONTRACT_HASH = CONTRACT_HASHES["W5"]
DEFAULT_SPOT_CHECK_RATE = 0.10


@dataclass(frozen=True)
class W5CloseResult:
    """Typed outcome emitted by U5 (`period-review-close-controller`)."""

    status: Literal["paused_gate2", "closed", "held_open", "halted_error"]
    period: str
    period_status: Literal["OPEN", "CLOSED"] = "OPEN"
    spot_check_sample: list[ScrubbedExpenseLine] = field(default_factory=list)
    gate2_payload: Gate2PeriodClosePayload | None = None
    request_input: RequestInput | None = None
    paused_session: PausedGateSession | None = None
    lock_receipt: PeriodLockReceipt | None = None
    rubber_stamp_metrics: RubberStampMetrics | None = None
    hold_reason: str | None = None
    error_reason: str | None = None


def sample_routine_spot_check(
    period: str,
    expense_rows: list[dict[str, Any]],
    *,
    sample_rate: float = DEFAULT_SPOT_CHECK_RATE,
) -> list[ScrubbedExpenseLine]:
    """Deterministically sample 10% of routine (non-owner-reviewed) expenses for Gate 2 review."""
    routine = [row for row in expense_rows if not row.get("approved_by")]
    candidates = routine if routine else list(expense_rows)
    if not candidates or sample_rate <= 0.0:
        return []

    target_count = max(1, math.ceil(len(candidates) * sample_rate))
    ranked = sorted(
        candidates,
        key=lambda r: hashlib.sha256(
            f"{period}:{r.get('transaction_hash', '')}:{r.get('merchant_scrubbed', '')}".encode()
        ).hexdigest(),
    )
    selected = ranked[:target_count]
    sample_lines: list[ScrubbedExpenseLine] = []
    for idx, row in enumerate(selected, start=1):
        tx_hash = str(row.get("transaction_hash", f"sample_{idx}"))
        amt = abs(quantize_mxn(Decimal(str(row.get("amount_mxn", "0.00")))))
        sample_lines.append(
            ScrubbedExpenseLine(
                line_id=f"spot_{tx_hash[:12]}",
                transaction_date=str(row["transaction_date"]),
                merchant_scrubbed=str(row["merchant_scrubbed"])[:200],
                amount_mxn=amt,
                currency="MXN",
            )
        )
    return sample_lines


def build_w5_workflow() -> Workflow:
    """Build the official ADK Workflow graph for U5 (`period-review-close-controller`)."""

    def gate2_request_input(summary: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T18", "gate": "Gate 2", "summary": summary or {}}

    def lock_closed_period(decision: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T20", "status": "CLOSED", "decision": decision or {}}

    def record_hold_open(decision: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "HOLD_OPEN", "status": "OPEN", "decision": decision or {}}

    n_t18 = FunctionNode(name="gate2_request_input", func=gate2_request_input, rerun_on_resume=True)
    n_t20 = FunctionNode(name="lock_closed_period", func=lock_closed_period)
    n_hold = FunctionNode(name="record_hold_open", func=record_hold_open)

    return Workflow(
        name=SPEC_ID.replace("-", "_"),
        edges=[
            (START, n_t18),
            (n_t18, n_t20),
            (n_t18, n_hold),
        ],
    )


class PeriodReviewCloseController:
    """U5 deterministic runtime: 10% spot-check -> T18 Gate 2 -> T19 reminder -> T20 lock."""

    unit_id: str = UNIT_ID
    spec_id: str = SPEC_ID
    contract_id: str = CONTRACT_ID
    contract_hash: str = CONTRACT_HASH
    has_llm: bool = False

    def __init__(
        self,
        *,
        tool_registry: ToolRegistry,
        session_store: SessionStore,
        gate_callbacks: GateCallbackHandler,
        config: AppConfig | None = None,
        audit_writer: AuditWriter | None = None,
        spot_check_rate: float = DEFAULT_SPOT_CHECK_RATE,
    ) -> None:
        self.tool_registry = tool_registry
        self.session_store = session_store
        self.gate_callbacks = gate_callbacks
        self.config = config or tool_registry.config or load_config()
        self.audit_writer = audit_writer or tool_registry.pipeline.audit_writer
        self.spot_check_rate = spot_check_rate
        self.adk_workflow: Workflow = build_w5_workflow()

    def _make_envelope(self, period: str, trace_id: str) -> RuntimeEnvelope:
        return RuntimeEnvelope(
            trace_id=trace_id,
            caller_unit="W5",
            contract_id="W5",
            contract_version_hash=CONTRACT_HASH,
            id1_on_behalf_of=self.config.owner_name,
            id2_agent_identity=self.config.agent_identity_for("W5"),
            period=period,
        )

    def open_gate2(
        self,
        period_summary: PeriodSummaryRecord,
        *,
        proposed_budget_updates_mxn: dict[str, Decimal] | None = None,
        trace_id: str | None = None,
        now: datetime | None = None,
    ) -> W5CloseResult:
        """Sample 10% routine expenses and open a durable fail-closed Gate 2 (T18) pause."""
        period = period_summary.period
        tid = trace_id or f"trace-w5-{uuid4().hex[:12]}"
        envelope = self._make_envelope(period, tid)

        self.audit_writer.write_intent(
            envelope,
            action_name="audit_w5_period_close",
            phase="phase_5_review_close",
            metadata={"unit_id": UNIT_ID, "period": period, "action": "open_gate2"},
        )

        ledger_rows = self.tool_registry.ledger_store.get_expense_rows(period)
        spot_sample = sample_routine_spot_check(
            period, ledger_rows, sample_rate=self.spot_check_rate
        )
        proposed_budgets = {
            cat: quantize_mxn(amt) for cat, amt in (proposed_budget_updates_mxn or {}).items()
        }

        gate2_payload = Gate2PeriodClosePayload(
            period=period,
            verified_summary=period_summary.summary,
            spot_check_sample=spot_sample,
            proposed_budget_updates_mxn=proposed_budgets,
            ai_brief_label="AI-generated insights",
        )

        paused_session = self.session_store.create_pause(
            session_key=period,
            gate_id="T18",
            unit_id=UNIT_ID,
            trace_id=tid,
            payload={
                "period": period,
                "gate2_payload": gate2_payload.model_dump(mode="json"),
                "spot_check_count": len(spot_sample),
            },
            now=now,
        )

        self.tool_registry.portal_store.enqueue_pending_approval(
            gate_id="T18",
            key=period,
            payload=gate2_payload.model_dump(mode="json"),
            recipient=self.config.owner_name,
        )

        req_input = RequestInput(
            payload=gate2_payload,
            message=(
                f"Gate 2 (T18) period-close approval required from {self.config.owner_name} "
                f"for period {period} (total MXN {period_summary.summary.total_expenses_mxn:.2f})."
            ),
            response_schema=GateTwoDecisionPayload,
        )

        self.audit_writer.write_outcome(
            envelope,
            action_name="audit_w5_period_close",
            phase="phase_5_review_close",
            outcome="PAUSED_GATE2_T18",
            metadata={
                "period": period,
                "spot_check_count": len(spot_sample),
                "total_expenses_mxn": str(period_summary.summary.total_expenses_mxn),
            },
        )
        return W5CloseResult(
            status="paused_gate2",
            period=period,
            period_status="OPEN",
            spot_check_sample=spot_sample,
            gate2_payload=gate2_payload,
            request_input=req_input,
            paused_session=paused_session,
        )

    def send_gate2_reminder(
        self,
        period: str,
        *,
        now: datetime | None = None,
        pending_hours_override: int | None = None,
        trace_id: str | None = None,
    ) -> CloseReminderReceipt:
        """T19: Send single non-blocking 24h Gate 2 reminder leaving period OPEN."""
        session = self.session_store.get_session(period, "T18")
        if session is None:
            raise ValueError(f"Gate 2 session not found for period={period!r}.")
        if session.status != "PAUSED_PENDING_OWNER":
            raise ValueError(f"Gate 2 session {period!r} is not pending (status={session.status}).")

        elapsed_hours = (
            pending_hours_override
            if pending_hours_override is not None
            else int(self.session_store.pending_hours(period, "T18", now=now))
        )
        owner = self.config.owner_name
        tid = trace_id or session.trace_id
        envelope = self._make_envelope(period, tid)

        res = self.tool_registry.invoke(
            "portal_GateTwoReminder_notifyOwner",
            GateTwoReminderInput(period=period, gate_id="T18"),
            envelope,
            phase="phase_5_review_close",
            guard_fn=lambda: (
                guard_w5_close_only_scope("personal-portal-mcp")
                and guard_gate2_reminder_readonly(elapsed_hours, mutates_period=False)
            ),
            guard_name="guard_gate2_reminder_readonly+guard_w5_close_only_scope",
            policy_input={
                "pending_hours": elapsed_hours,
                "recipient": owner,
                "mutates_period_status": False,
            },
            audit_metadata={"period": period, "pending_hours": elapsed_hours},
            max_retries=2,
        )
        # Never mutates period status or gate status
        self.session_store.mark_reminder_sent(period, "T18", sent_at=now)
        return res.output

    def resume_gate2(
        self,
        callback: SignedGateCallback,
        *,
        now: datetime | None = None,
    ) -> W5CloseResult:
        """Resume durable Gate 2 (T18) after HMAC + sole-owner check and run T20 if approved."""
        existing_session = self.session_store.get_session(callback.session_key, "T18")
        if existing_session is None:
            raise ValueError(f"No paused Gate 2 session found for period={callback.session_key!r}.")

        period = callback.session_key
        envelope = self._make_envelope(period, existing_session.trace_id)

        completed_session, decision, metrics = self.gate_callbacks.resume_gate2(
            callback,
            envelope=envelope,
            now=now,
        )
        self.tool_registry.portal_store.resolve_pending_approval(
            gate_id="T18",
            key=period,
            decision=completed_session.status,
        )

        # hold_open -> keep period OPEN indefinitely; never invoke T20
        if decision.decision == "hold_open":
            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_w5_period_close",
                phase="phase_5_review_close",
                outcome="HELD_OPEN",
                metadata={"period": period, "reason": (decision.reason or "")[:160]},
            )
            return W5CloseResult(
                status="held_open",
                period=period,
                period_status="OPEN",
                paused_session=completed_session,
                lock_receipt=None,
                rubber_stamp_metrics=metrics,
                hold_reason=decision.reason,
            )

        # approve_close or approve_with_budget_updates -> execute OPA-gated T20 irreversible lock
        has_valid_ts = bool(decision.decided_at and decision.decided_at.strip())
        t20_res = self.tool_registry.invoke(
            "ledger_FinancialPeriod_lockClosed",
            LockClosedPeriodInput(
                period=period,
                approved_by=decision.decided_by,
                approved_at=decision.decided_at,
                close_approved=True,
                budget_updates=decision.budget_updates,
            ),
            envelope,
            phase="phase_5_review_close",
            guard_fn=lambda: (
                guard_w5_close_only_scope("ledger-db-mcp")
                and guard_period_close_requires_gate2(
                    close_approved=True,
                    approved_by=decision.decided_by,
                    deletes_drive=False,
                )
            ),
            guard_name="guard_period_close_requires_gate2+guard_w5_close_only_scope",
            policy_input={
                "close_approved": True,
                "approved_by": decision.decided_by,
                "has_valid_gate2_timestamp": has_valid_ts,
                "deletes_drive_statements": False,
            },
            audit_metadata={
                "period": period,
                "decision": decision.decision,
                "budget_updates_count": len(decision.budget_updates),
            },
            max_retries=2,
        )
        lock_receipt: PeriodLockReceipt = t20_res.output

        self.audit_writer.write_outcome(
            envelope,
            action_name="audit_w5_period_close",
            phase="phase_5_review_close",
            outcome="PERIOD_LOCKED_CLOSED",
            metadata={
                "period": period,
                "closed_by": lock_receipt.closed_by,
                "budget_updates_applied": lock_receipt.budget_updates_applied,
                "drive_statements_untouched": lock_receipt.drive_statements_untouched,
            },
        )
        return W5CloseResult(
            status="closed",
            period=period,
            period_status="CLOSED",
            paused_session=completed_session,
            lock_receipt=lock_receipt,
            rubber_stamp_metrics=metrics,
        )
