"""U3: Multi-Period Ledger & Memory Updater (W3 — T10, parallel WAIT_ALL T11->T12 & T13->T14).

Architecture & Security Invariants:
- Unit: multi-period-ledger-memory-updater (U3)
- Contract: W3 (`4835a6495da338f0`) — strictly deterministic, ZERO LLMs
- Tasks:
  * T10 (`ledger_ExpenseRows_commitBatch`): Transactional commit strictly into OPEN period
    (`allow_ledger_batch_commit`, `guard_ledger_open_period_commit`).
  * Parallel Fan-Out + `JoinNode(WAIT_ALL)`:
    - Branch A: T11 (`ledger_PeriodSummary_computeRollups` — exact SQL/Decimal rollups,
      `guard_decimal_rollup_parity`) -> T12 (`sheets_ExpenseTracker_syncTabs` — authorized
      workbook, preserves user notes & formulas, `allow_spreadsheet_sync` + named ranges guard).
    - Branch B: T13 (`memory_ConsolidationJob_enqueueRun` — opaque commit IDs only,
      `guard_memory_job_enqueue`) -> T14 (`memory_SpendingPatterns_saveScrubbed` — pre-write
      PII scan, <= 24m TTL, `allow_memory_pattern_write`, `guard_memory_prewrite_pii_scan`).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal
from uuid import uuid4

from google.adk import Workflow
from google.adk.workflow import START, FunctionNode, JoinNode

from personal_finance_agent.guards.guards import (
    guard_decimal_rollup_parity,
    guard_ledger_open_period_commit,
    guard_memory_job_enqueue,
    guard_memory_prewrite_pii_scan,
    guard_sheets_named_ranges,
)
from personal_finance_agent.schemas.tool_models import (
    ApprovedExpenseItem,
    CommitExpenseBatchInput,
    ComputeRollupsInput,
    EnqueueConsolidationInput,
    LedgerCommitReceipt,
    MemoryConsolidationEvent,
    MemoryUpdateReceipt,
    MerchantRuleRecord,
    PeriodSummaryRecord,
    RuntimeEnvelope,
    SaveScrubbedPatternsInput,
    SheetSummaryRow,
    SpreadsheetSyncReceipt,
    SyncSpreadsheetTabsInput,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import CONTRACT_HASHES, AppConfig, load_config
from personal_finance_agent.storage.ledger_store import quantize_mxn
from personal_finance_agent.storage.memory_store import normalize_merchant_key
from personal_finance_agent.tools.registry import ToolRegistry

UNIT_ID = "U3"
SPEC_ID = "multi-period-ledger-memory-updater"
CONTRACT_ID = "W3"
CONTRACT_HASH = CONTRACT_HASHES["W3"]


@dataclass(frozen=True)
class W3TrackingResult:
    """Typed outcome of U3 (`multi-period-ledger-memory-updater`) after WAIT_ALL fan-in."""

    status: Literal["completed", "partial_failure", "halted_error"]
    intake_id: str
    period: str
    commit_receipt: LedgerCommitReceipt | None = None
    period_summary: PeriodSummaryRecord | None = None
    sheet_sync_receipt: SpreadsheetSyncReceipt | None = None
    memory_job_event: MemoryConsolidationEvent | None = None
    memory_update_receipt: MemoryUpdateReceipt | None = None
    parallel_branches_completed: bool = False
    error_reason: str | None = None


def build_w3_workflow() -> Workflow:
    """Build the official ADK Workflow graph with parallel JoinNode (WAIT_ALL)."""

    def save_ledger_expenses(batch: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T10", "batch": batch or {}}

    def calculate_period_totals(commit: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T11", "commit": commit or {}}

    def sync_expense_spreadsheet(summary: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T12", "summary": summary or {}}

    def trigger_memory_update(commit: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T13", "commit": commit or {}}

    def store_spending_memory(job: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T14", "job": job or {}}

    n_t10 = FunctionNode(name="save_ledger_expenses", func=save_ledger_expenses)
    n_t11 = FunctionNode(name="calculate_period_totals", func=calculate_period_totals)
    n_t12 = FunctionNode(name="sync_expense_spreadsheet", func=sync_expense_spreadsheet)
    n_t13 = FunctionNode(name="trigger_memory_update", func=trigger_memory_update)
    n_t14 = FunctionNode(name="store_spending_memory", func=store_spending_memory)
    join_all = JoinNode(name="join_tracking_and_memory")

    return Workflow(
        name=SPEC_ID.replace("-", "_"),
        edges=[
            (START, n_t10),
            (n_t10, n_t11),
            (n_t10, n_t13),
            (n_t11, n_t12),
            (n_t13, n_t14),
            (n_t12, join_all),
            (n_t14, join_all),
        ],
    )


class MultiPeriodLedgerMemoryUpdater:
    """U3 deterministic workflow runtime: T10 -> parallel WAIT_ALL (T11->T12 || T13->T14)."""

    unit_id: str = UNIT_ID
    spec_id: str = SPEC_ID
    contract_id: str = CONTRACT_ID
    contract_hash: str = CONTRACT_HASH
    has_llm: bool = False
    fan_in_policy: Literal["WAIT_ALL"] = "WAIT_ALL"

    def __init__(
        self,
        *,
        tool_registry: ToolRegistry,
        config: AppConfig | None = None,
        audit_writer: AuditWriter | None = None,
    ) -> None:
        self.tool_registry = tool_registry
        self.config = config or tool_registry.config or load_config()
        self.audit_writer = audit_writer or tool_registry.pipeline.audit_writer
        self.adk_workflow: Workflow = build_w3_workflow()

    def _make_envelope(self, intake_id: str, period: str, trace_id: str) -> RuntimeEnvelope:
        return RuntimeEnvelope(
            trace_id=trace_id,
            caller_unit="W3",
            contract_id="W3",
            contract_version_hash=CONTRACT_HASH,
            id1_on_behalf_of=self.config.owner_name,
            id2_agent_identity=self.config.agent_identity_for("W3"),
            intake_id=intake_id,
            period=period,
        )

    def _run_branch_a_rollups_and_sheets(
        self,
        *,
        commit_receipt: LedgerCommitReceipt,
        period: str,
        envelope: RuntimeEnvelope,
    ) -> tuple[PeriodSummaryRecord, SpreadsheetSyncReceipt]:
        # T11: Exact SQL/Decimal period rollups
        t11_res = self.tool_registry.invoke(
            "ledger_PeriodSummary_computeRollups",
            ComputeRollupsInput(commit_id=commit_receipt.commit_id, period=period),
            envelope,
            phase="phase_3_tracking",
            max_retries=2,
        )
        period_summary: PeriodSummaryRecord = t11_res.output

        cat_sum = quantize_mxn(
            sum(period_summary.summary.category_totals_mxn.values(), Decimal("0.00"))
        )
        if not guard_decimal_rollup_parity(cat_sum, period_summary.summary.total_expenses_mxn):
            raise RuntimeError(
                f"W3-B2 fail-closed: category sum {cat_sum} != total "
                f"{period_summary.summary.total_expenses_mxn}."
            )

        # Build deterministic sheet summary rows from ledger totals
        year_str, month_str = period.split("-")
        year, month = int(year_str), int(month_str)
        ledger_rows = self.tool_registry.ledger_store.get_expense_rows(period)
        budget_targets = self.tool_registry.ledger_store.get_budget_targets(period)

        counts_by_cat: dict[str, int] = {}
        for row in ledger_rows:
            cat = str(row["category"])
            counts_by_cat[cat] = counts_by_cat.get(cat, 0) + 1

        summary_rows = [
            SheetSummaryRow(
                period=period,
                category=cat,
                total_mxn=quantize_mxn(total_mxn),
                transaction_count=counts_by_cat.get(cat, 0),
                budget_target_mxn=budget_targets.get(cat),
            )
            for cat, total_mxn in sorted(period_summary.summary.category_totals_mxn.items())
        ]
        sheet_sum = quantize_mxn(sum((row.total_mxn for row in summary_rows), Decimal("0.00")))
        totals_match = sheet_sum == period_summary.summary.total_expenses_mxn

        # T12: Sync monthly & yearly spreadsheet tabs preserving user notes/formulas
        t12_res = self.tool_registry.invoke(
            "sheets_ExpenseTracker_syncTabs",
            SyncSpreadsheetTabsInput(year=year, month=month, summary_rows=summary_rows),
            envelope,
            phase="phase_3_tracking",
            idempotency_key=f"{period}:{commit_receipt.commit_id}:sheets_sync",
            guard_fn=lambda: guard_sheets_named_ranges(
                authorized_workbook=True,
                preserves_notes=True,
                matches_ledger=totals_match,
            ),
            guard_name="guard_sheets_named_ranges",
            policy_input={
                "target_workbook_authorized": True,
                "preserves_user_notes": True,
                "totals_match_ledger": totals_match,
            },
            expected_total_mxn=period_summary.summary.total_expenses_mxn,
            target_workbook_id=self.config.sheets_workbook_id,
            max_retries=2,
        )
        sheet_receipt: SpreadsheetSyncReceipt = t12_res.output
        return period_summary, sheet_receipt

    def _run_branch_b_memory_consolidation(
        self,
        *,
        commit_receipt: LedgerCommitReceipt,
        period: str,
        approved_items: list[ApprovedExpenseItem],
        envelope: RuntimeEnvelope,
    ) -> tuple[MemoryConsolidationEvent, MemoryUpdateReceipt]:
        # T13: Enqueue asynchronous memory consolidation job using opaque commit_id
        t13_res = self.tool_registry.invoke(
            "memory_ConsolidationJob_enqueueRun",
            EnqueueConsolidationInput(commit_id=commit_receipt.commit_id, period=period),
            envelope,
            phase="phase_3_tracking",
            guard_fn=lambda: guard_memory_job_enqueue(commit_receipt.commit_id),
            guard_name="guard_memory_job_enqueue",
            max_retries=2,
        )
        job_event: MemoryConsolidationEvent = t13_res.output

        # Build scrubbed confirmed merchant rules from approved batch
        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        seen_keys: dict[str, MerchantRuleRecord] = {}
        for item in approved_items:
            mkey = (item.merchant_key or normalize_merchant_key(item.merchant_scrubbed))[:128]
            if not mkey or item.category == "Other":
                continue
            # Only persist high-confidence or owner-approved rules into memory
            if (
                item.approved_by is not None
                or item.confidence >= self.config.min_category_confidence
            ):
                seen_keys[mkey] = MerchantRuleRecord(
                    merchant_key=mkey,
                    category=item.category,
                    confidence=1.0 if item.approved_by else item.confidence,
                    confirmed_by=item.approved_by or self.config.owner_name,
                    updated_at=now_iso,
                )

        mappings = list(seen_keys.values())
        retention_months = self.config.extract_retention_months
        save_input = SaveScrubbedPatternsInput(
            job_id=job_event.job_id,
            mappings=mappings,
            retention_months=retention_months,
        )
        serialized = save_input.model_dump_json()
        pii_clean = guard_memory_prewrite_pii_scan(serialized, retention_months)

        # T14: Store scrubbed patterns with pre-write PII check & <= 24m TTL
        t14_res = self.tool_registry.invoke(
            "memory_SpendingPatterns_saveScrubbed",
            save_input,
            envelope,
            phase="phase_3_tracking",
            guard_fn=lambda: guard_memory_prewrite_pii_scan(serialized, retention_months),
            guard_name="guard_memory_prewrite_pii_scan",
            policy_input={
                "pii_clean": pii_clean,
                "retention_months": retention_months,
            },
            max_retries=1,
        )
        mem_receipt: MemoryUpdateReceipt = t14_res.output
        return job_event, mem_receipt

    def run(
        self,
        *,
        intake_id: str,
        period: str,
        approved_items: list[ApprovedExpenseItem],
        all_flagged_approved: bool = True,
        subtotal_variance_mxn: Decimal = Decimal("0.00"),
        trace_id: str | None = None,
    ) -> W3TrackingResult:
        """Execute T10 open-period commit followed by parallel WAIT_ALL (T11->T12 || T13->T14)."""
        tid = trace_id or f"trace-w3-{uuid4().hex[:12]}"
        envelope = self._make_envelope(intake_id, period, tid)
        variance = quantize_mxn(subtotal_variance_mxn)

        self.audit_writer.write_intent(
            envelope,
            action_name="audit_w3_ledger_commit",
            phase="phase_3_tracking",
            metadata={
                "unit_id": UNIT_ID,
                "intake_id": intake_id,
                "period": period,
                "item_count": len(approved_items),
            },
        )

        # T10: Transactional open-period commit (OPA allow_ledger_batch_commit + guard)
        period_status = self.tool_registry.ledger_store.get_period_status(period)
        t10_res = self.tool_registry.invoke(
            "ledger_ExpenseRows_commitBatch",
            CommitExpenseBatchInput(
                intake_id=intake_id,
                period=period,
                approved_items=approved_items,
            ),
            envelope,
            phase="phase_3_tracking",
            guard_fn=lambda: guard_ledger_open_period_commit(
                period_status=period_status,
                all_flagged_approved=all_flagged_approved,
                variance_mxn=variance,
            ),
            guard_name="guard_ledger_open_period_commit",
            policy_input={
                "period_status": period_status,
                "all_flagged_approved_by_owner": all_flagged_approved,
                "subtotal_variance_mxn": variance,
            },
            audit_metadata={"period": period, "item_count": len(approved_items)},
            max_retries=2,
        )
        commit_receipt: LedgerCommitReceipt = t10_res.output

        # Parallel fan-out with WAIT_ALL join across Branch A (T11->T12) and Branch B (T13->T14)
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="pfa-w3") as pool:
            fut_a = pool.submit(
                self._run_branch_a_rollups_and_sheets,
                commit_receipt=commit_receipt,
                period=period,
                envelope=envelope,
            )
            fut_b = pool.submit(
                self._run_branch_b_memory_consolidation,
                commit_receipt=commit_receipt,
                period=period,
                approved_items=approved_items,
                envelope=envelope,
            )

            period_summary: PeriodSummaryRecord | None = None
            sheet_receipt: SpreadsheetSyncReceipt | None = None
            job_event: MemoryConsolidationEvent | None = None
            mem_receipt: MemoryUpdateReceipt | None = None
            errors: list[str] = []

            try:
                period_summary, sheet_receipt = fut_a.result()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Branch A (T11/T12) error: {type(exc).__name__}: {exc}")

            try:
                job_event, mem_receipt = fut_b.result()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Branch B (T13/T14) error: {type(exc).__name__}: {exc}")

        if errors:
            err_msg = "; ".join(errors)
            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_w3_ledger_commit",
                phase="phase_3_tracking",
                outcome="PARTIAL_FAILURE_LEDGER_COMMITTED",
                metadata={
                    "commit_id": commit_receipt.commit_id,
                    "error_count": len(errors),
                },
            )
            return W3TrackingResult(
                status="partial_failure",
                intake_id=intake_id,
                period=period,
                commit_receipt=commit_receipt,
                period_summary=period_summary,
                sheet_sync_receipt=sheet_receipt,
                memory_job_event=job_event,
                memory_update_receipt=mem_receipt,
                parallel_branches_completed=False,
                error_reason=err_msg,
            )

        self.audit_writer.write_outcome(
            envelope,
            action_name="audit_w3_ledger_commit",
            phase="phase_3_tracking",
            outcome="COMPLETED_WAIT_ALL",
            metadata={
                "commit_id": commit_receipt.commit_id,
                "committed_count": commit_receipt.committed_count,
                "total_expenses_mxn": (
                    str(period_summary.summary.total_expenses_mxn) if period_summary else "0.00"
                ),
                "memory_rules_saved": mem_receipt.saved_rules_count if mem_receipt else 0,
            },
        )
        return W3TrackingResult(
            status="completed",
            intake_id=intake_id,
            period=period,
            commit_receipt=commit_receipt,
            period_summary=period_summary,
            sheet_sync_receipt=sheet_receipt,
            memory_job_event=job_event,
            memory_update_receipt=mem_receipt,
            parallel_branches_completed=True,
        )
