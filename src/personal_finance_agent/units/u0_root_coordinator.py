"""U0: Personal Finance Root Coordinator (W0 — T01 + sequential W1->W5 orchestrator).

Architecture & Security Invariants:
- Unit: personal-finance-root-coordinator (U0)
- Contract: W0 (`50dc18401a9930f9`)
- STRICT X17 / DP2 INVARIANT: U0 holds ZERO LLMs (`has_llm=False`, `llm_agents=()`)
  and performs read-only Drive metadata watch (`T01`) + sequential dispatch only.
- Verified on every run via `guard_root_no_llm_readonly_watch(has_llm=False, write_attempt=False)`.
- Sequences:
  T01 (`drive_StatementArchive_watchFolder`) -> U1 (`W1`) -> U2 (`W2` + `U6 A1` + Gate 1 `T08`)
  -> U3 (`W3` parallel `WAIT_ALL`) -> U4 (`W4` + `A2` max-2 loop) -> U5 (`W5` Gate 2 `T18` + `T20`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal
from uuid import uuid4

from google.adk import Workflow
from google.adk.workflow import START, FunctionNode

from personal_finance_agent.guards.guards import guard_root_no_llm_readonly_watch
from personal_finance_agent.schemas.finance_models import AnalyticsContextInput
from personal_finance_agent.schemas.gate_models import SignedGateCallback
from personal_finance_agent.schemas.tool_models import (
    RuntimeEnvelope,
    StatementIntakeSignal,
    WatchFolderInput,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import CONTRACT_HASHES, AppConfig, load_config
from personal_finance_agent.shared.gate_callbacks import GateCallbackHandler
from personal_finance_agent.shared.model_router import ModelRouter
from personal_finance_agent.shared.session_store import SessionStore
from personal_finance_agent.tools.registry import ToolRegistry
from personal_finance_agent.units.u1_intake_scrubber import (
    StatementIntakePrivacyScrubber,
    W1IntakeResult,
)
from personal_finance_agent.units.u2_expense_entry_gate1 import (
    ExpenseEntryGate1Coordinator,
    W2EntryResult,
)
from personal_finance_agent.units.u3_ledger_memory_updater import (
    MultiPeriodLedgerMemoryUpdater,
    W3TrackingResult,
)
from personal_finance_agent.units.u4_insights_verifier import (
    SpendingInsightsPolicyVerifier,
    W4InsightsResult,
)
from personal_finance_agent.units.u5_review_close_gate2 import (
    PeriodReviewCloseController,
    W5CloseResult,
)
from personal_finance_agent.units.u6_merchant_quarantine import (
    MerchantCategorizationQuarantine,
)

UNIT_ID = "U0"
SPEC_ID = "personal-finance-root-coordinator"
CONTRACT_ID = "W0"
CONTRACT_HASH = CONTRACT_HASHES["W0"]


@dataclass(frozen=True)
class RunSummary:
    """End-to-end typed run summary emitted by U0 (`W0`) across phases 1-5."""

    status: Literal[
        "completed",
        "paused_locked_pdf",
        "duplicate_rejected",
        "paused_gate1",
        "paused_gate2",
        "held_open",
        "closed",
        "rejected",
        "escalated_insights",
        "halted_error",
    ]
    trace_id: str
    intake_id: str | None = None
    period: str | None = None
    signal: StatementIntakeSignal | None = None
    w1: W1IntakeResult | None = None
    w2: W2EntryResult | None = None
    w3: W3TrackingResult | None = None
    w4: W4InsightsResult | None = None
    w5: W5CloseResult | None = None
    error_reason: str | None = None


def build_root_workflow() -> Workflow:
    """Build the official ADK Workflow graph for U0 (`personal-finance-root-coordinator`)."""

    def detect_saved_statement(event: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T01", "event": event or {}}

    def dispatch_w1_intake(signal: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"phase": "W1", "signal": signal or {}}

    def dispatch_w2_entry(extract: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"phase": "W2", "extract": extract or {}}

    def dispatch_w3_tracking(batch: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"phase": "W3", "batch": batch or {}}

    def dispatch_w4_insights(summary: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"phase": "W4", "summary": summary or {}}

    def dispatch_w5_close(summary: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"phase": "W5", "summary": summary or {}}

    n_t01 = FunctionNode(name="detect_saved_statement", func=detect_saved_statement)
    n_w1 = FunctionNode(name="dispatch_w1_intake", func=dispatch_w1_intake)
    n_w2 = FunctionNode(name="dispatch_w2_entry", func=dispatch_w2_entry)
    n_w3 = FunctionNode(name="dispatch_w3_tracking", func=dispatch_w3_tracking)
    n_w4 = FunctionNode(name="dispatch_w4_insights", func=dispatch_w4_insights)
    n_w5 = FunctionNode(name="dispatch_w5_close", func=dispatch_w5_close)

    return Workflow(
        name=SPEC_ID.replace("-", "_"),
        edges=[
            (START, n_t01),
            (n_t01, n_w1),
            (n_w1, n_w2),
            (n_w2, n_w3),
            (n_w3, n_w4),
            (n_w4, n_w5),
        ],
    )


class PersonalFinanceRootCoordinator:
    """U0 deterministic root orchestrator (W0): holds ZERO LLMs (`X17` / `DP2`)."""

    unit_id: str = UNIT_ID
    spec_id: str = SPEC_ID
    contract_id: str = CONTRACT_ID
    contract_hash: str = CONTRACT_HASH
    has_llm: bool = False
    llm_agents: tuple[Any, ...] = ()

    def __init__(
        self,
        *,
        tool_registry: ToolRegistry,
        session_store: SessionStore,
        gate_callbacks: GateCallbackHandler,
        config: AppConfig | None = None,
        u1: StatementIntakePrivacyScrubber | None = None,
        u2: ExpenseEntryGate1Coordinator | None = None,
        u3: MultiPeriodLedgerMemoryUpdater | None = None,
        u4: SpendingInsightsPolicyVerifier | None = None,
        u5: PeriodReviewCloseController | None = None,
        u6: MerchantCategorizationQuarantine | None = None,
        model_router: ModelRouter | None = None,
        use_live_llm: bool = False,
    ) -> None:
        if not guard_root_no_llm_readonly_watch(has_llm=self.has_llm, write_attempt=False):
            raise RuntimeError("DP2/X17 violation: U0 must hold zero LLMs and zero direct writes.")

        self.tool_registry = tool_registry
        self.session_store = session_store
        self.gate_callbacks = gate_callbacks
        self.config = config or tool_registry.config or load_config()
        self.audit_writer: AuditWriter = tool_registry.pipeline.audit_writer
        self.model_router: ModelRouter = model_router or ModelRouter(self.config)

        self.u6 = u6 or MerchantCategorizationQuarantine(
            config=self.config,
            audit_writer=self.audit_writer,
            model_router=self.model_router,
            use_live_llm=use_live_llm,
        )
        self.u1 = u1 or StatementIntakePrivacyScrubber(
            tool_registry=self.tool_registry,
            config=self.config,
            audit_writer=self.audit_writer,
        )
        self.u2 = u2 or ExpenseEntryGate1Coordinator(
            tool_registry=self.tool_registry,
            session_store=self.session_store,
            gate_callbacks=self.gate_callbacks,
            u6_quarantine=self.u6,
            config=self.config,
            audit_writer=self.audit_writer,
        )
        self.u3 = u3 or MultiPeriodLedgerMemoryUpdater(
            tool_registry=self.tool_registry,
            config=self.config,
            audit_writer=self.audit_writer,
        )
        self.u4 = u4 or SpendingInsightsPolicyVerifier(
            config=self.config,
            tool_pipeline=self.tool_registry.pipeline,
            audit_writer=self.audit_writer,
            tool_registry=self.tool_registry,
            model_router=self.model_router,
            use_live_llm=use_live_llm,
        )
        self.u5 = u5 or PeriodReviewCloseController(
            tool_registry=self.tool_registry,
            session_store=self.session_store,
            gate_callbacks=self.gate_callbacks,
            config=self.config,
            audit_writer=self.audit_writer,
        )
        self.adk_workflow: Workflow = build_root_workflow()

    def _make_envelope(
        self,
        trace_id: str,
        *,
        intake_id: str | None = None,
        period: str | None = None,
    ) -> RuntimeEnvelope:
        return RuntimeEnvelope(
            trace_id=trace_id,
            caller_unit="W0",
            contract_id="W0",
            contract_version_hash=CONTRACT_HASH,
            id1_on_behalf_of=self.config.owner_name,
            id2_agent_identity=self.config.agent_identity_for("W0"),
            intake_id=intake_id,
            period=period,
        )

    def watch_folder(
        self,
        *,
        folder_id: str | None = None,
        page_token: str = "",
        trace_id: str | None = None,
    ) -> StatementIntakeSignal:
        """T01: Detect next newly saved bank statement in Google Drive folder (read-only)."""
        tid = trace_id or f"trace-w0-{uuid4().hex[:12]}"
        target_folder = folder_id or self.config.drive_folder_id
        envelope = self._make_envelope(tid)

        res = self.tool_registry.invoke(
            "drive_StatementArchive_watchFolder",
            WatchFolderInput(folder_id=target_folder, page_token=page_token),
            envelope,
            phase="phase_1_statement_collection",
            guard_fn=lambda: guard_root_no_llm_readonly_watch(
                has_llm=self.has_llm, write_attempt=False
            ),
            guard_name="guard_root_no_llm_readonly_watch",
            max_retries=2,
        )
        return res.output

    def _continue_from_w3(
        self,
        *,
        intake_id: str,
        period: str,
        w2: W2EntryResult,
        trace_id: str,
        signal: StatementIntakeSignal | None = None,
        w1: W1IntakeResult | None = None,
        open_gate2: bool = True,
        proposed_budget_updates_mxn: dict[str, Decimal] | None = None,
        now: datetime | None = None,
    ) -> RunSummary:
        env = self._make_envelope(trace_id, intake_id=intake_id, period=period)

        # Phase 3 (W3): Commit ledger -> parallel WAIT_ALL (T11->T12 || T13->T14)
        w3 = self.u3.run(
            intake_id=intake_id,
            period=period,
            approved_items=w2.approved_items,
            all_flagged_approved=True,
            subtotal_variance_mxn=w2.subtotal_variance_mxn,
            trace_id=trace_id,
        )
        if w3.status != "completed" or w3.period_summary is None:
            self.audit_writer.write_outcome(
                env,
                action_name="audit_w0_phase_transition",
                phase="phase_3_tracking",
                outcome="HALTED_W3_ERROR",
                metadata={"intake_id": intake_id, "period": period},
            )
            return RunSummary(
                status="halted_error",
                trace_id=trace_id,
                intake_id=intake_id,
                period=period,
                signal=signal,
                w1=w1,
                w2=w2,
                w3=w3,
                error_reason=w3.error_reason or "W3 tracking failed.",
            )

        # Phase 4 (W4 + A2): Bounded max-2 synthesis + T16 verification + T17 delivery
        prior_summaries = self.tool_registry.ledger_store.list_prior_summaries(period, limit=24)
        budget_targets = self.tool_registry.ledger_store.get_budget_targets(period)
        analytics_ctx = AnalyticsContextInput(
            current_summary=w3.period_summary.summary,
            prior_summaries=prior_summaries,
            budget_targets_mxn=budget_targets,
        )
        w4 = self.u4.run(
            analytics_ctx,
            trace_id=trace_id,
            intake_id=intake_id,
            deliver=True,
        )
        if w4.status == "escalated":
            self.audit_writer.write_outcome(
                env,
                action_name="audit_w0_phase_transition",
                phase="phase_4_spending_insights",
                outcome="ESCALATED_W4_INSIGHTS",
                metadata={"intake_id": intake_id, "period": period},
            )
            return RunSummary(
                status="escalated_insights",
                trace_id=trace_id,
                intake_id=intake_id,
                period=period,
                signal=signal,
                w1=w1,
                w2=w2,
                w3=w3,
                w4=w4,
                error_reason=w4.escalation_reason,
            )

        # Phase 5 (W5): Open durable Gate 2 (T18) if requested
        w5: W5CloseResult | None = None
        if open_gate2:
            w5 = self.u5.open_gate2(
                w3.period_summary,
                proposed_budget_updates_mxn=proposed_budget_updates_mxn,
                trace_id=trace_id,
                now=now,
            )
            self.audit_writer.write_outcome(
                env,
                action_name="audit_w0_phase_transition",
                phase="phase_5_review_close",
                outcome="PAUSED_GATE2_T18",
                metadata={"intake_id": intake_id, "period": period},
            )
            return RunSummary(
                status="paused_gate2",
                trace_id=trace_id,
                intake_id=intake_id,
                period=period,
                signal=signal,
                w1=w1,
                w2=w2,
                w3=w3,
                w4=w4,
                w5=w5,
            )

        self.audit_writer.write_outcome(
            env,
            action_name="audit_w0_phase_transition",
            phase="phase_4_spending_insights",
            outcome="COMPLETED_OPEN_PERIOD",
            metadata={"intake_id": intake_id, "period": period},
        )
        return RunSummary(
            status="completed",
            trace_id=trace_id,
            intake_id=intake_id,
            period=period,
            signal=signal,
            w1=w1,
            w2=w2,
            w3=w3,
            w4=w4,
            w5=None,
        )

    def run_signal(
        self,
        signal: StatementIntakeSignal,
        *,
        trace_id: str | None = None,
        open_gate2: bool = True,
        proposed_budget_updates_mxn: dict[str, Decimal] | None = None,
        now: datetime | None = None,
    ) -> RunSummary:
        """Run sequential phases W1 -> W2 -> (pause Gate 1 or W3 -> W4 -> W5 Gate 2)."""
        tid = trace_id or f"trace-w0-{uuid4().hex[:12]}"
        env = self._make_envelope(tid, intake_id=signal.intake_id, period=signal.period_hint)

        self.audit_writer.write_intent(
            env,
            action_name="audit_w0_phase_transition",
            phase="phase_0_root",
            metadata={
                "unit_id": UNIT_ID,
                "has_llm": self.has_llm,
                "intake_id": signal.intake_id,
                "file_name": signal.file_name,
            },
        )

        # Phase 1 (W1): Checksum, locked PDF pause, or PII scrub + extract
        w1 = self.u1.run(signal, trace_id=tid)
        if w1.status == "duplicate_rejected":
            self.audit_writer.write_outcome(
                env,
                action_name="audit_w0_phase_transition",
                phase="phase_1_statement_collection",
                outcome="DUPLICATE_REJECTED",
                metadata={"intake_id": signal.intake_id},
            )
            return RunSummary(
                status="duplicate_rejected",
                trace_id=tid,
                intake_id=signal.intake_id,
                signal=signal,
                w1=w1,
                error_reason=w1.error_reason,
            )
        if w1.status == "paused_locked_pdf":
            self.audit_writer.write_outcome(
                env,
                action_name="audit_w0_phase_transition",
                phase="phase_1_statement_collection",
                outcome="PAUSED_LOCKED_PDF",
                metadata={"intake_id": signal.intake_id},
            )
            return RunSummary(
                status="paused_locked_pdf",
                trace_id=tid,
                intake_id=signal.intake_id,
                signal=signal,
                w1=w1,
            )
        if w1.status != "extracted" or w1.extract is None:
            return RunSummary(
                status="halted_error",
                trace_id=tid,
                intake_id=signal.intake_id,
                signal=signal,
                w1=w1,
                error_reason=w1.error_reason or "W1 extraction halted.",
            )

        # Phase 2 (W2): Normalize, subtotal check, U6 A1, OPA flag, Gate 1 pause
        w2 = self.u2.run(w1.extract, trace_id=tid, now=now)
        if w2.status == "halted_subtotal_mismatch" or w2.status == "halted_error":
            return RunSummary(
                status="halted_error",
                trace_id=tid,
                intake_id=signal.intake_id,
                period=w1.extract.period,
                signal=signal,
                w1=w1,
                w2=w2,
                error_reason=w2.error_reason,
            )
        if w2.status == "paused_gate1":
            self.audit_writer.write_outcome(
                env,
                action_name="audit_w0_phase_transition",
                phase="phase_2_expense_entry",
                outcome="PAUSED_GATE1_T08",
                metadata={
                    "intake_id": signal.intake_id,
                    "period": w1.extract.period,
                    "flagged_count": len(w2.flagged_items),
                },
            )
            return RunSummary(
                status="paused_gate1",
                trace_id=tid,
                intake_id=signal.intake_id,
                period=w1.extract.period,
                signal=signal,
                w1=w1,
                w2=w2,
            )

        # No Gate 1 flags -> proceed directly to W3 -> W4 -> W5
        return self._continue_from_w3(
            intake_id=signal.intake_id,
            period=w1.extract.period,
            w2=w2,
            trace_id=tid,
            signal=signal,
            w1=w1,
            open_gate2=open_gate2,
            proposed_budget_updates_mxn=proposed_budget_updates_mxn,
            now=now,
        )

    def run_next_from_folder(
        self,
        *,
        folder_id: str | None = None,
        page_token: str = "",
        trace_id: str | None = None,
        open_gate2: bool = True,
        now: datetime | None = None,
    ) -> RunSummary:
        """Execute T01 folder watch and process the detected statement sequentially."""
        tid = trace_id or f"trace-w0-{uuid4().hex[:12]}"
        signal = self.watch_folder(folder_id=folder_id, page_token=page_token, trace_id=tid)
        return self.run_signal(signal, trace_id=tid, open_gate2=open_gate2, now=now)

    def resume_after_gate1(
        self,
        callback: SignedGateCallback,
        *,
        open_gate2: bool = True,
        proposed_budget_updates_mxn: dict[str, Decimal] | None = None,
        now: datetime | None = None,
    ) -> RunSummary:
        """Resume a Gate 1 (T08) paused intake and continue through W3 -> W4 -> W5."""
        w2 = self.u2.resume_gate1(callback, now=now)
        tid = w2.paused_session.trace_id if w2.paused_session else f"trace-w0-{uuid4().hex[:12]}"

        if w2.status == "rejected" or not w2.approved_items:
            return RunSummary(
                status="rejected",
                trace_id=tid,
                intake_id=w2.intake_id,
                period=w2.period,
                w2=w2,
            )

        return self._continue_from_w3(
            intake_id=w2.intake_id,
            period=w2.period,
            w2=w2,
            trace_id=tid,
            open_gate2=open_gate2,
            proposed_budget_updates_mxn=proposed_budget_updates_mxn,
            now=now,
        )

    def resume_after_gate2(
        self,
        callback: SignedGateCallback,
        *,
        now: datetime | None = None,
    ) -> RunSummary:
        """Resume a Gate 2 (T18) paused period and execute T20 lock (or hold open)."""
        w5 = self.u5.resume_gate2(callback, now=now)
        tid = w5.paused_session.trace_id if w5.paused_session else f"trace-w0-{uuid4().hex[:12]}"
        status: Literal["closed", "held_open", "halted_error"]
        if w5.status == "closed":
            status = "closed"
        elif w5.status == "held_open":
            status = "held_open"
        else:
            status = "halted_error"
        return RunSummary(
            status=status,
            trace_id=tid,
            period=w5.period,
            w5=w5,
            error_reason=w5.error_reason,
        )
