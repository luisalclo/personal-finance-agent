"""U2: Expense Entry & Gate 1 Coordinator (W2 — T05, U6 A1, T07, T08, T09).

Architecture & Security Invariants:
- Unit: expense-entry-gate1-coordinator (U2)
- Contract: W2 (`20cc348b71dda9d3`) — deterministic workflow, ZERO in-unit LLMs
- Tasks:
  * T05: Normalize expense rows, verify MXN 0.00 subtotal parity (`guard_subtotal_zero_variance`),
         exclude 3-day opposite-sign internal transfers (`DEC-05`), post refunds forward,
         read ledger history & known merchant rules.
  * T06: Invoke isolated remote-quarantine U6 (`A1` Merchant Categorizer) for unmapped items.
  * T07: Deterministic OPA flagging (`allow_routine_expense_commit`): > MXN 10,000, < 85% conf,
         anomaly, prompt-injection flag, or `go_live_gate_all_new`.
  * T08: Durable fail-closed Gate 1 pause in `SessionStore` + HMAC-verified owner resume with
         rubber-stamp tripwire (< 3s median at > 98% unchanged approvals). NEVER auto-approves.
  * T09: Single non-blocking 24h reminder (`portal_GateOneReminder_notifyOwner`, read-only).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Literal
from uuid import uuid4

from google.adk import Workflow
from google.adk.events.request_input import RequestInput
from google.adk.workflow import START, FunctionNode

from personal_finance_agent.guards.guards import (
    guard_gate1_reminder_readonly,
    guard_subtotal_zero_variance,
    guard_w2_read_only_scope,
)
from personal_finance_agent.guards.policy_engine import PolicyEngine
from personal_finance_agent.schemas.finance_models import (
    DEFAULT_ALLOWED_CATEGORIES,
    Gate1FlaggedReviewPayload,
    MerchantCategoryPrediction,
    ScrubbedExpenseLine,
    UnmappedMerchantsInput,
)
from personal_finance_agent.schemas.gate_models import (
    GateOneDecisionPayload,
    PausedGateSession,
    RubberStampMetrics,
    SignedGateCallback,
)
from personal_finance_agent.schemas.tool_models import (
    ApprovedExpenseItem,
    ExtractedTransactionRow,
    GateOneReminderInput,
    KnownMerchantRules,
    LedgerHistorySnapshot,
    NormalizedExpenseRow,
    ReadKnownMerchantRulesInput,
    ReadNormalizedHistoryInput,
    ReminderDispatchRecord,
    RuntimeEnvelope,
    ScrubbedStatementExtract,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import CONTRACT_HASHES, AppConfig, load_config
from personal_finance_agent.shared.gate_callbacks import (
    GateCallbackHandler,
    verify_gate_callback,
)
from personal_finance_agent.shared.session_store import SessionStore
from personal_finance_agent.storage.ledger_store import quantize_mxn
from personal_finance_agent.storage.memory_store import normalize_merchant_key
from personal_finance_agent.tools.registry import ToolRegistry
from personal_finance_agent.units.u6_merchant_quarantine import (
    A1QuarantineResult,
    MerchantCategorizationQuarantine,
)

UNIT_ID = "U2"
SPEC_ID = "expense-entry-gate1-coordinator"
CONTRACT_ID = "W2"
CONTRACT_HASH = CONTRACT_HASHES["W2"]
INTERNAL_TRANSFER_MAX_DAYS = 3
ANOMALY_BASELINE_MULTIPLIER = Decimal("3.0")
ANOMALY_MIN_AMOUNT_MXN = Decimal("2000.00")


@dataclass(frozen=True)
class W2EntryResult:
    """Typed outcome emitted by U2 (`expense-entry-gate1-coordinator`)."""

    status: Literal[
        "approved",
        "paused_gate1",
        "rejected",
        "halted_subtotal_mismatch",
        "halted_error",
    ]
    intake_id: str
    period: str
    routine_items: list[NormalizedExpenseRow] = field(default_factory=list)
    flagged_items: list[NormalizedExpenseRow] = field(default_factory=list)
    excluded_transfers: list[NormalizedExpenseRow] = field(default_factory=list)
    excluded_duplicates: list[NormalizedExpenseRow] = field(default_factory=list)
    approved_items: list[ApprovedExpenseItem] = field(default_factory=list)
    rejected_line_ids: list[str] = field(default_factory=list)
    a1_result: A1QuarantineResult | None = None
    gate1_payload: Gate1FlaggedReviewPayload | None = None
    request_input: RequestInput | None = None
    paused_session: PausedGateSession | None = None
    rubber_stamp_metrics: RubberStampMetrics | None = None
    subtotal_variance_mxn: Decimal = Decimal("0.00")
    error_reason: str | None = None


def _compute_transaction_hash(
    period: str,
    row: ExtractedTransactionRow,
) -> str:
    canonical = (
        f"{period}|{row.transaction_date}|{row.merchant_scrubbed.strip().upper()}|"
        f"{quantize_mxn(row.amount_mxn):.2f}|{row.line_id}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_iso_date(date_str: str) -> date:
    return date.fromisoformat(date_str)


def _detect_internal_transfers(
    rows: list[ExtractedTransactionRow],
    history: LedgerHistorySnapshot,
) -> set[str]:
    """Identify opposite-sign exact MXN pairs within 3 days (`DEC-05` / `ASM-D2`).

    Refunds (`transaction_type == "REFUND"`) are NEVER classified as internal transfers
    so they always post forward into the current OPEN month.
    """
    transfer_line_ids: set[str] = set()
    used_indices: set[int] = set()

    # 1. Intra-statement opposite-sign pairs within 3 days
    for i, row_a in enumerate(rows):
        if i in used_indices or row_a.transaction_type == "REFUND":
            continue
        amt_a = quantize_mxn(row_a.amount_mxn)
        if amt_a == Decimal("0.00"):
            continue
        date_a = _parse_iso_date(row_a.transaction_date)

        for j in range(i + 1, len(rows)):
            if j in used_indices:
                continue
            row_b = rows[j]
            if row_b.transaction_type == "REFUND":
                continue
            amt_b = quantize_mxn(row_b.amount_mxn)
            if (amt_a + amt_b) != Decimal("0.00"):
                continue
            date_b = _parse_iso_date(row_b.transaction_date)
            if abs((date_a - date_b).days) > INTERNAL_TRANSFER_MAX_DAYS:
                continue

            is_transfer_pair = (
                row_a.transaction_type == "TRANSFER"
                or row_b.transaction_type == "TRANSFER"
                or row_a.account_label != row_b.account_label
            )
            if is_transfer_pair:
                used_indices.add(i)
                used_indices.add(j)
                transfer_line_ids.add(row_a.line_id)
                transfer_line_ids.add(row_b.line_id)
                break

    # 2. Cross-statement opposite-sign transfer matching against recent ledger history (<= 3 days)
    for idx, row in enumerate(rows):
        if idx in used_indices or row.transaction_type == "REFUND":
            continue
        amt = quantize_mxn(row.amount_mxn)
        if amt == Decimal("0.00"):
            continue
        row_date = _parse_iso_date(row.transaction_date)
        for hist in history.recent_transactions:
            hist_amt = quantize_mxn(hist.amount_mxn)
            if (amt + hist_amt) != Decimal("0.00"):
                continue
            hist_date = _parse_iso_date(hist.transaction_date)
            if abs((row_date - hist_date).days) <= INTERNAL_TRANSFER_MAX_DAYS:
                if row.transaction_type == "TRANSFER":
                    transfer_line_ids.add(row.line_id)
                    break

    return transfer_line_ids


def build_w2_workflow() -> Workflow:
    """Build the official ADK Workflow graph for U2 (`expense-entry-gate1-coordinator`)."""

    def normalize_expense_rows(extract: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T05", "extract": extract or {}}

    def call_remote_a1(unmapped: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T06", "remote_unit": "U6", "unmapped": unmapped or {}}

    def check_expense_flags(batch: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T07", "batch": batch or {}}

    def gate1_request_input(flagged: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T08", "gate": "Gate 1", "flagged": flagged or {}}

    def emit_approved_batch(items: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "W2_DONE", "items": items or {}}

    n_t05 = FunctionNode(name="normalize_expense_rows", func=normalize_expense_rows)
    n_t06 = FunctionNode(name="call_remote_a1", func=call_remote_a1)
    n_t07 = FunctionNode(name="check_expense_flags", func=check_expense_flags)
    n_t08 = FunctionNode(name="gate1_request_input", func=gate1_request_input, rerun_on_resume=True)
    n_out = FunctionNode(name="emit_approved_batch", func=emit_approved_batch)

    return Workflow(
        name=SPEC_ID.replace("-", "_"),
        edges=[
            (START, n_t05),
            (n_t05, n_t06),
            (n_t05, n_t07),
            (n_t06, n_t07),
            (n_t07, n_t08),
            (n_t07, n_out),
            (n_t08, n_out),
        ],
    )


class ExpenseEntryGate1Coordinator:
    """U2 runtime orchestrator for W2 (T05 -> U6 A1 -> T07 -> T08 Gate 1 / T09 reminder)."""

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
        u6_quarantine: MerchantCategorizationQuarantine | None = None,
        policy_engine: PolicyEngine | None = None,
        config: AppConfig | None = None,
        audit_writer: AuditWriter | None = None,
        allowed_categories: tuple[str, ...] = DEFAULT_ALLOWED_CATEGORIES,
    ) -> None:
        self.tool_registry = tool_registry
        self.session_store = session_store
        self.gate_callbacks = gate_callbacks
        self.config = config or tool_registry.config or load_config()
        self.policy_engine = policy_engine or tool_registry.pipeline.policy_engine
        self.audit_writer = audit_writer or tool_registry.pipeline.audit_writer
        self.u6_quarantine = u6_quarantine or MerchantCategorizationQuarantine(
            config=self.config,
            audit_writer=self.audit_writer,
        )
        self.allowed_categories = tuple(allowed_categories)
        self.adk_workflow: Workflow = build_w2_workflow()

    def _make_envelope(
        self,
        intake_id: str,
        trace_id: str,
        period: str | None = None,
    ) -> RuntimeEnvelope:
        return RuntimeEnvelope(
            trace_id=trace_id,
            caller_unit="W2",
            contract_id="W2",
            contract_version_hash=CONTRACT_HASH,
            id1_on_behalf_of=self.config.owner_name,
            id2_agent_identity=self.config.agent_identity_for("W2"),
            intake_id=intake_id,
            period=period,
        )

    def _to_approved_item(
        self,
        row: NormalizedExpenseRow,
        *,
        category_override: str | None = None,
        approved_by: str | None = None,
    ) -> ApprovedExpenseItem:
        return ApprovedExpenseItem(
            line_id=row.line_id,
            transaction_hash=row.transaction_hash,
            transaction_date=row.transaction_date,
            merchant_scrubbed=row.merchant_scrubbed,
            merchant_key=row.merchant_key,
            category=category_override or row.category or "Other",
            amount_mxn=quantize_mxn(row.amount_mxn),
            currency=row.currency,
            approved_by=approved_by or row.approved_by,
            confidence=1.0 if approved_by else row.confidence,
            is_refund=row.is_refund,
        )

    def run(
        self,
        extract: ScrubbedStatementExtract,
        *,
        trace_id: str | None = None,
        now: datetime | None = None,
    ) -> W2EntryResult:
        """Execute T05 -> U6 A1 (T06) -> T07 -> T08 durable Gate 1 pause (if flagged)."""
        tid = trace_id or f"trace-w2-{uuid4().hex[:12]}"
        envelope = self._make_envelope(extract.intake_id, tid, period=extract.period)

        self.audit_writer.write_intent(
            envelope,
            action_name="audit_w2_entry_event",
            phase="phase_2_expense_entry",
            metadata={
                "unit_id": UNIT_ID,
                "intake_id": extract.intake_id,
                "period": extract.period,
                "row_count": len(extract.extracted_rows),
            },
        )

        # ------------------------------------------------------------------
        # T05 Stage A: Exact MXN 0.00 subtotal reconciliation (W2-B3)
        # ------------------------------------------------------------------
        line_sum = quantize_mxn(
            sum((row.amount_mxn for row in extract.extracted_rows), Decimal("0.00"))
        )
        stated_total = quantize_mxn(extract.stated_total_mxn)
        variance = quantize_mxn(line_sum - stated_total)
        if not guard_subtotal_zero_variance(line_sum, stated_total):
            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_w2_entry_event",
                phase="phase_2_expense_entry",
                outcome="HALTED_SUBTOTAL_MISMATCH",
                metadata={
                    "intake_id": extract.intake_id,
                    "line_sum_mxn": str(line_sum),
                    "stated_total_mxn": str(stated_total),
                    "variance_mxn": str(variance),
                },
            )
            return W2EntryResult(
                status="halted_subtotal_mismatch",
                intake_id=extract.intake_id,
                period=extract.period,
                subtotal_variance_mxn=variance,
                error_reason=(
                    f"W2-B3 fail-closed: line sum MXN {line_sum:.2f} != stated total "
                    f"MXN {stated_total:.2f} (variance MXN {variance:.2f})."
                ),
            )

        # ------------------------------------------------------------------
        # T05 Stage B: Read ledger history & known merchant rules (W2-B4)
        # ------------------------------------------------------------------
        history_res = self.tool_registry.invoke(
            "ledger_ExpenseHistory_readNormalized",
            ReadNormalizedHistoryInput(period=extract.period, lookback_days=90),
            envelope,
            phase="phase_2_expense_entry",
            guard_fn=lambda: guard_w2_read_only_scope("read_history"),
            guard_name="guard_w2_read_only_scope",
            max_retries=2,
        )
        history: LedgerHistorySnapshot = history_res.output
        known_hashes = set(history.known_hashes)

        merchant_keys = sorted(
            {normalize_merchant_key(row.merchant_scrubbed)[:128] for row in extract.extracted_rows}
        )
        rules_res = self.tool_registry.invoke(
            "memory_MerchantRules_readKnown",
            ReadKnownMerchantRulesInput(merchant_keys=merchant_keys),
            envelope,
            phase="phase_2_expense_entry",
            guard_fn=lambda: guard_w2_read_only_scope("read_rules"),
            guard_name="guard_w2_read_only_scope",
            max_retries=2,
        )
        known_rules: KnownMerchantRules = rules_res.output

        # ------------------------------------------------------------------
        # T05 Stage C: 3-day internal transfer exclusion & normalization
        # ------------------------------------------------------------------
        transfer_ids = _detect_internal_transfers(extract.extracted_rows, history)

        excluded_transfers: list[NormalizedExpenseRow] = []
        excluded_duplicates: list[NormalizedExpenseRow] = []
        normalized_eligible: list[NormalizedExpenseRow] = []
        new_merchant_line_ids: set[str] = set()
        unmapped_for_a1: list[ScrubbedExpenseLine] = []

        for row in extract.extracted_rows:
            mkey = normalize_merchant_key(row.merchant_scrubbed)[:128]
            tx_hash = _compute_transaction_hash(extract.period, row)
            is_transfer = row.line_id in transfer_ids
            is_dup = tx_hash in known_hashes
            is_refund = row.transaction_type == "REFUND"

            norm = NormalizedExpenseRow(
                line_id=row.line_id,
                intake_id=extract.intake_id,
                transaction_hash=tx_hash,
                period=extract.period,
                transaction_date=row.transaction_date,
                merchant_scrubbed=row.merchant_scrubbed,
                merchant_key=mkey,
                amount_mxn=quantize_mxn(row.amount_mxn),
                currency=row.currency,
                is_duplicate=is_dup,
                is_internal_transfer=is_transfer,
                is_refund=is_refund,
                is_recurring=row.is_recurring,
                injection_flagged=row.injection_flagged,
            )

            if is_transfer:
                excluded_transfers.append(norm)
                continue
            if is_dup:
                excluded_duplicates.append(norm)
                continue

            matched_rule = known_rules.matched_rules.get(mkey)
            if matched_rule is not None and not row.injection_flagged:
                norm = norm.model_copy(
                    update={
                        "category": matched_rule.category,
                        "confidence": matched_rule.confidence,
                        "rationale": "Matched confirmed merchant rule in Financial Memory Store.",
                    }
                )
            else:
                new_merchant_line_ids.add(row.line_id)
                unmapped_for_a1.append(row.to_scrubbed_expense_line())

            normalized_eligible.append(norm)

        # ------------------------------------------------------------------
        # T06: Call isolated remote A1 quarantine unit U6 for unmapped items
        # ------------------------------------------------------------------
        a1_result: A1QuarantineResult | None = None
        predictions_by_line: dict[str, MerchantCategoryPrediction] = {}
        blocked_or_invalid_ids: set[str] = set()

        if unmapped_for_a1:
            if not guard_w2_read_only_scope("call_a1"):
                raise RuntimeError("W2-B4 guard denied call_a1.")
            a1_request = UnmappedMerchantsInput(
                intake_id=extract.intake_id,
                unmapped_items=unmapped_for_a1,
                allowed_categories=list(self.allowed_categories),
            )
            a1_result = self.u6_quarantine.categorize(a1_request, trace_id=tid)
            if a1_result.output is not None:
                for pred in a1_result.output.predictions:
                    predictions_by_line[pred.line_id] = pred
            blocked_or_invalid_ids.update(a1_result.blocked_line_ids)
            if a1_result.status in {"blocked", "invalid"}:
                blocked_or_invalid_ids.update(item.line_id for item in unmapped_for_a1)

        # Merge A1 predictions into normalized rows
        categorized_rows: list[NormalizedExpenseRow] = []
        for norm in normalized_eligible:
            if norm.line_id in predictions_by_line:
                pred = predictions_by_line[norm.line_id]
                norm = norm.model_copy(
                    update={
                        "category": pred.proposed_category,
                        "confidence": pred.confidence,
                        "rationale": pred.rationale,
                    }
                )
            elif norm.line_id in blocked_or_invalid_ids or norm.category is None:
                norm = norm.model_copy(
                    update={
                        "category": "Other",
                        "confidence": 0.0,
                        "rationale": (
                            "Quarantined or uncategorized by A1; owner Gate 1 review required."
                        ),
                        "is_anomaly": True,
                    }
                )
            categorized_rows.append(norm)

        # ------------------------------------------------------------------
        # T07: Deterministic OPA flagging (`allow_routine_expense_commit`)
        # ------------------------------------------------------------------
        routine_items: list[NormalizedExpenseRow] = []
        flagged_items: list[NormalizedExpenseRow] = []

        for norm in categorized_rows:
            reasons: list[str] = []
            abs_amount = abs(norm.amount_mxn)
            is_new = norm.line_id in new_merchant_line_ids
            is_anomaly = norm.is_anomaly or norm.injection_flagged

            if norm.injection_flagged:
                reasons.append("prompt_injection_flagged")
            if norm.line_id in blocked_or_invalid_ids:
                reasons.append("a1_quarantine_or_invalid")

            # Historical baseline anomaly check (3x category average above MXN 2,000)
            baseline = history.category_baselines_mxn.get(norm.category or "")
            if (
                baseline is not None
                and baseline > Decimal("0.00")
                and abs_amount >= ANOMALY_MIN_AMOUNT_MXN
                and abs_amount > (baseline * ANOMALY_BASELINE_MULTIPLIER)
            ):
                is_anomaly = True
                reasons.append("category_baseline_anomaly")

            if abs_amount > self.config.mxn_review_threshold:
                reasons.append("amount_over_mxn_10000")
            if norm.confidence < self.config.min_category_confidence:
                reasons.append("low_confidence_below_0.85")
            if self.config.go_live_gate_all_new and is_new:
                reasons.append("go_live_gate_all_new")

            # Evaluate canonical OPA rule fail-closed
            opa_decision = self.policy_engine.evaluate(
                "allow_routine_expense_commit",
                {
                    "currency": norm.currency,
                    "amount_mxn": abs_amount,
                    "confidence": norm.confidence,
                    "is_anomaly": is_anomaly,
                    "go_live_gate_all_new": bool(self.config.go_live_gate_all_new and is_new),
                },
            )

            updated_norm = norm.model_copy(
                update={
                    "is_anomaly": is_anomaly,
                    "flag_reasons": reasons if not opa_decision.allowed else [],
                }
            )
            if opa_decision.allowed:
                routine_items.append(updated_norm)
            else:
                if not updated_norm.flag_reasons:
                    updated_norm = updated_norm.model_copy(
                        update={"flag_reasons": [opa_decision.reason or "policy_flagged"]}
                    )
                flagged_items.append(updated_norm)

        # Invariant check (T07 acceptance criterion): zero unclassified items
        assert len(routine_items) + len(flagged_items) == len(categorized_rows)

        # ------------------------------------------------------------------
        # T08: Durable Gate 1 Pause if any flagged items exist
        # ------------------------------------------------------------------
        if flagged_items:
            all_reasons = sorted({r for item in flagged_items for r in item.flag_reasons})
            gate1_payload = Gate1FlaggedReviewPayload(
                intake_id=extract.intake_id,
                flagged_items=[
                    ScrubbedExpenseLine(
                        line_id=item.line_id,
                        transaction_date=item.transaction_date,
                        merchant_scrubbed=item.merchant_scrubbed,
                        amount_mxn=abs(item.amount_mxn),
                        currency=item.currency,
                    )
                    for item in flagged_items
                ],
                ai_predictions=[
                    MerchantCategoryPrediction(
                        line_id=item.line_id,
                        proposed_category=item.category or "Other",
                        confidence=item.confidence,
                        rationale=item.rationale or "Awaiting owner review.",
                    )
                    for item in flagged_items
                ],
                flag_reasons=all_reasons,
                ai_suggestion_label="AI suggestion",
            )

            session_payload = {
                "intake_id": extract.intake_id,
                "period": extract.period,
                "stated_total_mxn": str(stated_total),
                "gate1_payload": gate1_payload.model_dump(mode="json"),
                "routine_items": [item.model_dump(mode="json") for item in routine_items],
                "flagged_items": [item.model_dump(mode="json") for item in flagged_items],
                "excluded_transfers": [item.model_dump(mode="json") for item in excluded_transfers],
            }
            paused_session = self.session_store.create_pause(
                session_key=extract.intake_id,
                gate_id="T08",
                unit_id=UNIT_ID,
                trace_id=tid,
                payload=session_payload,
                now=now,
            )

            # Enqueue owner-only pending review card in Personal Notification Portal
            self.tool_registry.portal_store.enqueue_pending_approval(
                gate_id="T08",
                key=extract.intake_id,
                payload=gate1_payload.model_dump(mode="json"),
                recipient=self.config.owner_name,
            )

            req_input = RequestInput(
                payload=gate1_payload,
                message=(
                    f"Gate 1 (T08) approval required from {self.config.owner_name} for "
                    f"{len(flagged_items)} flagged expense(s) in intake {extract.intake_id}."
                ),
                response_schema=GateOneDecisionPayload,
            )

            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_w2_entry_event",
                phase="phase_2_expense_entry",
                outcome="PAUSED_GATE1_T08",
                metadata={
                    "intake_id": extract.intake_id,
                    "routine_count": len(routine_items),
                    "flagged_count": len(flagged_items),
                    "excluded_transfer_count": len(excluded_transfers),
                },
            )
            return W2EntryResult(
                status="paused_gate1",
                intake_id=extract.intake_id,
                period=extract.period,
                routine_items=routine_items,
                flagged_items=flagged_items,
                excluded_transfers=excluded_transfers,
                excluded_duplicates=excluded_duplicates,
                a1_result=a1_result,
                gate1_payload=gate1_payload,
                request_input=req_input,
                paused_session=paused_session,
            )

        # No flagged items -> emit ApprovedExpenseItem list directly to W3
        approved = [self._to_approved_item(item) for item in routine_items]
        self.audit_writer.write_outcome(
            envelope,
            action_name="audit_w2_entry_event",
            phase="phase_2_expense_entry",
            outcome="APPROVED_ROUTINE_ONLY",
            metadata={
                "intake_id": extract.intake_id,
                "approved_count": len(approved),
                "excluded_transfer_count": len(excluded_transfers),
            },
        )
        return W2EntryResult(
            status="approved",
            intake_id=extract.intake_id,
            period=extract.period,
            routine_items=routine_items,
            flagged_items=[],
            excluded_transfers=excluded_transfers,
            excluded_duplicates=excluded_duplicates,
            approved_items=approved,
            a1_result=a1_result,
        )

    def send_gate1_reminder(
        self,
        intake_id: str,
        *,
        now: datetime | None = None,
        pending_hours_override: int | None = None,
        trace_id: str | None = None,
    ) -> ReminderDispatchRecord:
        """T09: Send single non-blocking 24h Gate 1 reminder WITHOUT mutating gate state."""
        session = self.session_store.get_session(intake_id, "T08")
        if session is None:
            raise ValueError(f"Gate 1 session not found for intake_id={intake_id!r}.")
        if session.status != "PAUSED_PENDING_OWNER":
            raise ValueError(
                f"Gate 1 session {intake_id!r} is not pending (status={session.status})."
            )

        elapsed_hours = (
            pending_hours_override
            if pending_hours_override is not None
            else int(self.session_store.pending_hours(intake_id, "T08", now=now))
        )
        flagged = session.payload.get("flagged_items", [])
        pending_count = max(1, len(flagged))
        owner = self.config.owner_name
        tid = trace_id or session.trace_id
        envelope = self._make_envelope(intake_id, tid, period=session.payload.get("period"))

        res = self.tool_registry.invoke(
            "portal_GateOneReminder_notifyOwner",
            GateOneReminderInput(intake_id=intake_id, pending_count=pending_count),
            envelope,
            phase="phase_2_expense_entry",
            guard_fn=lambda: (
                guard_w2_read_only_scope("gate1_reminder")
                and guard_gate1_reminder_readonly(elapsed_hours, mutates_gate=False)
            ),
            guard_name="guard_gate1_reminder_readonly+guard_w2_read_only_scope",
            policy_input={
                "pending_hours": elapsed_hours,
                "recipient": owner,
                "mutates_gate_state": False,
            },
            audit_metadata={"pending_hours": elapsed_hours, "pending_count": pending_count},
            max_retries=2,
        )
        # Record reminder timestamp without altering PAUSED_PENDING_OWNER status
        self.session_store.mark_reminder_sent(intake_id, "T08", sent_at=now)
        return res.output

    def resume_gate1(
        self,
        callback: SignedGateCallback,
        *,
        now: datetime | None = None,
    ) -> W2EntryResult:
        """Resume durable Gate 1 (T08) after HMAC + sole-owner verification."""
        existing_session = self.session_store.get_session(callback.session_key, "T08")
        if existing_session is None:
            raise ValueError(
                f"No paused Gate 1 session found for intake_id={callback.session_key!r}."
            )

        period = str(existing_session.payload["period"])
        envelope = self._make_envelope(
            callback.session_key, existing_session.trace_id, period=period
        )

        routine_items = [
            NormalizedExpenseRow.model_validate(item)
            for item in existing_session.payload.get("routine_items", [])
        ]
        flagged_items = [
            NormalizedExpenseRow.model_validate(item)
            for item in existing_session.payload.get("flagged_items", [])
        ]
        excluded_transfers = [
            NormalizedExpenseRow.model_validate(item)
            for item in existing_session.payload.get("excluded_transfers", [])
        ]

        # Pre-validate callback signature & domain constraints BEFORE mutating SessionStore
        # so an invalid category or missing line_id never bricks the paused Gate 1 session.
        pre_parsed = verify_gate_callback(
            callback,
            secret=self.gate_callbacks.hmac_secret,
            expected_owner=self.gate_callbacks.owner_name,
            seen_nonces=None,
            now=now,
        )
        pre_decision = GateOneDecisionPayload.model_validate(pre_parsed)
        pre_decision_map = {d.line_id: d for d in pre_decision.item_decisions}
        missing_decisions = [
            f.line_id for f in flagged_items if f.line_id not in pre_decision_map
        ]
        if missing_decisions:
            raise ValueError(
                f"Gate 1 decision missing dispositions for flagged line_ids: {missing_decisions}"
            )
        for flagged in flagged_items:
            item_dec = pre_decision_map[flagged.line_id]
            if (
                item_dec.decision == "edit_category"
                and item_dec.edited_category not in self.allowed_categories
            ):
                raise ValueError(
                    f"Edited category {item_dec.edited_category!r} is not in allowed_categories."
                )

        completed_session, decision, metrics = self.gate_callbacks.resume_gate1(
            callback,
            envelope=envelope,
            now=now,
        )
        self.tool_registry.portal_store.resolve_pending_approval(
            gate_id="T08",
            key=callback.session_key,
            decision=completed_session.status,
        )

        decision_map = {d.line_id: d for d in decision.item_decisions}

        approved: list[ApprovedExpenseItem] = [
            self._to_approved_item(item) for item in routine_items
        ]
        rejected_ids: list[str] = []

        for flagged in flagged_items:
            item_dec = decision_map[flagged.line_id]
            if item_dec.decision == "approve":
                approved.append(self._to_approved_item(flagged, approved_by=decision.decided_by))
            elif item_dec.decision == "edit_category":
                approved.append(
                    self._to_approved_item(
                        flagged,
                        category_override=item_dec.edited_category,
                        approved_by=decision.decided_by,
                    )
                )
            elif item_dec.decision == "reject":
                rejected_ids.append(flagged.line_id)

        status: Literal["approved", "rejected"] = "approved" if approved else "rejected"
        return W2EntryResult(
            status=status,
            intake_id=callback.session_key,
            period=period,
            routine_items=routine_items,
            flagged_items=flagged_items,
            excluded_transfers=excluded_transfers,
            approved_items=approved,
            rejected_line_ids=rejected_ids,
            paused_session=completed_session,
            rubber_stamp_metrics=metrics,
        )
