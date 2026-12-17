"""Single canonical tool registry for all 15 single-system tools (`llm_callable=False`).

Maps every exact tool name from `tool_contracts.yaml` to its declarative `ToolSpec`,
auth scope, credential type, idempotency key template, strict Pydantic input/output
models, OPA policy rule, and bound execution handler routed through `ToolPipeline`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from personal_finance_agent.guards.policy_engine import PolicyEngine
from personal_finance_agent.schemas.finance_models import StrictModel
from personal_finance_agent.schemas.tool_models import (
    BriefDeliveryReceipt,
    CloseReminderReceipt,
    CommitExpenseBatchInput,
    ComputeRollupsInput,
    DeliverInsightsBriefInput,
    EnqueueConsolidationInput,
    ExtractCleanRowsInput,
    GateOneReminderInput,
    GateTwoReminderInput,
    KnownMerchantRules,
    LedgerCommitReceipt,
    LedgerHistorySnapshot,
    LockClosedPeriodInput,
    LockedAlertInput,
    LockedFileAlert,
    MemoryConsolidationEvent,
    MemoryUpdateReceipt,
    PeriodLockReceipt,
    PeriodSummaryRecord,
    ReadKnownMerchantRulesInput,
    ReadNormalizedHistoryInput,
    ReminderDispatchRecord,
    RuntimeEnvelope,
    SaveScrubbedPatternsInput,
    ScrubbedStatementExtract,
    SpreadsheetSyncReceipt,
    StatementIntakeSignal,
    SyncSpreadsheetTabsInput,
    VerifiedStatementMeta,
    VerifyChecksumInput,
    WatchFolderInput,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import AppConfig, load_config
from personal_finance_agent.shared.tool_pipeline import (
    ToolExecutionResult,
    ToolPipeline,
    ToolSpec,
    UnauthorizedCallerError,
)
from personal_finance_agent.storage.ledger_store import (
    LedgerStoreProtocol,
    SQLiteLedgerStore,
)
from personal_finance_agent.storage.memory_store import (
    LocalMemoryStore,
    MemoryStoreProtocol,
)
from personal_finance_agent.storage.portal_store import (
    LocalPortalStore,
    PortalStoreProtocol,
)
from personal_finance_agent.storage.sheets_store import (
    LocalSheetsStore,
    SheetsStoreProtocol,
)
from personal_finance_agent.tools.drive_archive import (
    DriveArchiveAdapter,
    LocalDriveArchiveAdapter,
    drive_StatementArchive_verifyChecksum,
    drive_StatementArchive_watchFolder,
    drive_StatementPdf_extractCleanRows,
)
from personal_finance_agent.tools.finance_memory import (
    memory_ConsolidationJob_enqueueRun,
    memory_MerchantRules_readKnown,
    memory_SpendingPatterns_saveScrubbed,
)
from personal_finance_agent.tools.ledger_db import (
    ledger_ExpenseHistory_readNormalized,
    ledger_ExpenseRows_commitBatch,
    ledger_FinancialPeriod_lockClosed,
    ledger_PeriodSummary_computeRollups,
)
from personal_finance_agent.tools.personal_portal import (
    portal_GateOneReminder_notifyOwner,
    portal_GateTwoReminder_notifyOwner,
    portal_InsightsBrief_deliverReport,
    portal_LockedAlert_notifyOwner,
)
from personal_finance_agent.tools.sheets_tracker import (
    sheets_ExpenseTracker_syncTabs,
)


class UnknownToolError(KeyError):
    """Raised when an unknown tool name is requested from ToolRegistry."""


@dataclass(frozen=True)
class ToolRegistration:
    """Complete governance and execution registration for one single-system tool."""

    spec: ToolSpec
    task_ids: tuple[str, ...]
    idempotency_key: str
    auth_scope: str
    credential: str
    pii_handling: str
    policy_rule: str | None
    input_model: type[StrictModel]
    output_model: type[StrictModel]
    handler: Callable[[Any], Any]

    @property
    def name(self) -> str:
        return self.spec.name

    @property
    def allowed_callers(self) -> tuple[str, ...]:
        return self.spec.allowed_callers

    @property
    def side_effect(self) -> str:
        return self.spec.side_effect

    @property
    def llm_callable(self) -> bool:
        return self.spec.llm_callable


# Static metadata catalog matching tool_contracts.yaml 1:1 (all llm_callable=False)
TOOL_METADATA: dict[str, dict[str, Any]] = {
    "drive_StatementArchive_watchFolder": {
        "server": "drive-archive-mcp",
        "backing_system": "SRC-017",
        "task_ids": ("T01",),
        "allowed_callers": ("W0",),
        "side_effect": "none",
        "idempotency_key": "drive_file_id",
        "auth_scope": "drive.readonly on designated bank statements folder only",
        "credential": "oauth_user",
        "rate_limit_per_minute": 30,
        "pii_handling": "metadata_only_no_content",
        "policy_rule": None,
        "llm_callable": False,
        "input_model": WatchFolderInput,
        "output_model": StatementIntakeSignal,
    },
    "drive_StatementArchive_verifyChecksum": {
        "server": "drive-archive-mcp",
        "backing_system": "SRC-017",
        "task_ids": ("T02",),
        "allowed_callers": ("W1",),
        "side_effect": "none",
        "idempotency_key": "intake_id:checksum",
        "auth_scope": "drive.readonly on designated bank statements folder only",
        "credential": "oauth_user",
        "rate_limit_per_minute": 30,
        "pii_handling": "in_memory_ephemeral_zero_logging",
        "policy_rule": None,
        "llm_callable": False,
        "input_model": VerifyChecksumInput,
        "output_model": VerifiedStatementMeta,
    },
    "portal_LockedAlert_notifyOwner": {
        "server": "personal-portal-mcp",
        "backing_system": "SRC-021",
        "task_ids": ("T03",),
        "allowed_callers": ("W1",),
        "side_effect": "external_communication",
        "idempotency_key": "intake_id:locked_alert",
        "auth_scope": "portal.notify strictly to Luis Alcantara",
        "credential": "api_key",
        "rate_limit_per_minute": 10,
        "pii_handling": "filename_only_zero_account_pii",
        "policy_rule": "allow_locked_statement_alert",
        "llm_callable": False,
        "input_model": LockedAlertInput,
        "output_model": LockedFileAlert,
    },
    "drive_StatementPdf_extractCleanRows": {
        "server": "drive-archive-mcp",
        "backing_system": "SRC-017",
        "task_ids": ("T04",),
        "allowed_callers": ("W1",),
        "side_effect": "none",
        "idempotency_key": "intake_id:extract",
        "auth_scope": "drive.readonly on designated bank statements folder only",
        "credential": "oauth_user",
        "rate_limit_per_minute": 20,
        "pii_handling": "redacted_in_transit_us_only",
        "policy_rule": None,
        "llm_callable": False,
        "input_model": ExtractCleanRowsInput,
        "output_model": ScrubbedStatementExtract,
    },
    "ledger_ExpenseHistory_readNormalized": {
        "server": "ledger-db-mcp",
        "backing_system": "SRC-019",
        "task_ids": ("T05",),
        "allowed_callers": ("W2",),
        "side_effect": "none",
        "idempotency_key": "intake_id:history_read",
        "auth_scope": "ledger.read on normalized_expenses only",
        "credential": "service_account",
        "rate_limit_per_minute": 60,
        "pii_handling": "scrubbed_records_only",
        "policy_rule": None,
        "llm_callable": False,
        "input_model": ReadNormalizedHistoryInput,
        "output_model": LedgerHistorySnapshot,
    },
    "memory_MerchantRules_readKnown": {
        "server": "finance-memory-mcp",
        "backing_system": "SRC-020",
        "task_ids": ("T05",),
        "allowed_callers": ("W2",),
        "side_effect": "none",
        "idempotency_key": "intake_id:rules_read",
        "auth_scope": "memory.read on merchant_rules collection only",
        "credential": "service_account",
        "rate_limit_per_minute": 60,
        "pii_handling": "scrubbed_memory_only",
        "policy_rule": None,
        "llm_callable": False,
        "input_model": ReadKnownMerchantRulesInput,
        "output_model": KnownMerchantRules,
    },
    "portal_GateOneReminder_notifyOwner": {
        "server": "personal-portal-mcp",
        "backing_system": "SRC-021",
        "task_ids": ("T09",),
        "allowed_callers": ("W2",),
        "side_effect": "external_communication",
        "idempotency_key": "intake_id:gate1_reminder",
        "auth_scope": "portal.notify strictly to Luis Alcantara",
        "credential": "api_key",
        "rate_limit_per_minute": 10,
        "pii_handling": "gate_id_and_count_only",
        "policy_rule": "allow_gate_one_reminder",
        "llm_callable": False,
        "input_model": GateOneReminderInput,
        "output_model": ReminderDispatchRecord,
    },
    "ledger_ExpenseRows_commitBatch": {
        "server": "ledger-db-mcp",
        "backing_system": "SRC-019",
        "task_ids": ("T10",),
        "allowed_callers": ("W3",),
        "side_effect": "write_reversible",
        "idempotency_key": "intake_id:commit_batch",
        "auth_scope": "ledger.write on open-period expense rows only",
        "credential": "service_account",
        "rate_limit_per_minute": 30,
        "pii_handling": "scrubbed_records_only",
        "policy_rule": "allow_ledger_batch_commit",
        "llm_callable": False,
        "input_model": CommitExpenseBatchInput,
        "output_model": LedgerCommitReceipt,
    },
    "ledger_PeriodSummary_computeRollups": {
        "server": "ledger-db-mcp",
        "backing_system": "SRC-019",
        "task_ids": ("T11",),
        "allowed_callers": ("W3",),
        "side_effect": "write_reversible",
        "idempotency_key": "commit_id:rollups",
        "auth_scope": "ledger.write on period_summaries table only",
        "credential": "service_account",
        "rate_limit_per_minute": 30,
        "pii_handling": "aggregated_totals_only",
        "policy_rule": None,
        "llm_callable": False,
        "input_model": ComputeRollupsInput,
        "output_model": PeriodSummaryRecord,
    },
    "sheets_ExpenseTracker_syncTabs": {
        "server": "sheets-tracker-mcp",
        "backing_system": "SRC-018",
        "task_ids": ("T12",),
        "allowed_callers": ("W3",),
        "side_effect": "write_reversible",
        "idempotency_key": "period:sheets_sync",
        "auth_scope": "drive.file write strictly on designated expense spreadsheet",
        "credential": "oauth_user",
        "rate_limit_per_minute": 20,
        "pii_handling": "scrubbed_summary_rows_only",
        "policy_rule": "allow_spreadsheet_sync",
        "llm_callable": False,
        "input_model": SyncSpreadsheetTabsInput,
        "output_model": SpreadsheetSyncReceipt,
    },
    "memory_ConsolidationJob_enqueueRun": {
        "server": "finance-memory-mcp",
        "backing_system": "SRC-020",
        "task_ids": ("T13",),
        "allowed_callers": ("W3",),
        "side_effect": "none",
        "idempotency_key": "commit_id:memory_job",
        "auth_scope": "memory.enqueue on consolidation queue only",
        "credential": "service_account",
        "rate_limit_per_minute": 30,
        "pii_handling": "opaque_ids_only",
        "policy_rule": None,
        "llm_callable": False,
        "input_model": EnqueueConsolidationInput,
        "output_model": MemoryConsolidationEvent,
    },
    "memory_SpendingPatterns_saveScrubbed": {
        "server": "finance-memory-mcp",
        "backing_system": "SRC-020",
        "task_ids": ("T14",),
        "allowed_callers": ("W3",),
        "side_effect": "write_reversible",
        "idempotency_key": "job_id:memory_save",
        "auth_scope": "memory.write on scrubbed_patterns collection only",
        "credential": "service_account",
        "rate_limit_per_minute": 30,
        "pii_handling": "zero_pii_prewrite_verified_24m_ttl",
        "policy_rule": "allow_memory_pattern_write",
        "llm_callable": False,
        "input_model": SaveScrubbedPatternsInput,
        "output_model": MemoryUpdateReceipt,
    },
    "portal_InsightsBrief_deliverReport": {
        "server": "personal-portal-mcp",
        "backing_system": "SRC-021",
        "task_ids": ("T17",),
        "allowed_callers": ("W4",),
        "side_effect": "external_communication",
        "idempotency_key": "period:insights_brief",
        "auth_scope": "portal.notify strictly to Luis Alcantara",
        "credential": "api_key",
        "rate_limit_per_minute": 10,
        "pii_handling": "verified_zero_pii_advisory_only",
        "policy_rule": "allow_insights_brief_delivery",
        "llm_callable": False,
        "input_model": DeliverInsightsBriefInput,
        "output_model": BriefDeliveryReceipt,
    },
    "portal_GateTwoReminder_notifyOwner": {
        "server": "personal-portal-mcp",
        "backing_system": "SRC-021",
        "task_ids": ("T19",),
        "allowed_callers": ("W5",),
        "side_effect": "external_communication",
        "idempotency_key": "period:gate2_reminder",
        "auth_scope": "portal.notify strictly to Luis Alcantara",
        "credential": "api_key",
        "rate_limit_per_minute": 10,
        "pii_handling": "period_and_gate_id_only",
        "policy_rule": "allow_gate_two_reminder",
        "llm_callable": False,
        "input_model": GateTwoReminderInput,
        "output_model": CloseReminderReceipt,
    },
    "ledger_FinancialPeriod_lockClosed": {
        "server": "ledger-db-mcp",
        "backing_system": "SRC-019",
        "task_ids": ("T20",),
        "allowed_callers": ("W5",),
        "side_effect": "write_irreversible",
        "idempotency_key": "period:close_lock",
        "auth_scope": "ledger.close on period_status and budget_targets tables only",
        "credential": "service_account",
        "rate_limit_per_minute": 10,
        "pii_handling": "aggregated_period_control_only",
        "policy_rule": "allow_period_close_lock",
        "llm_callable": False,
        "input_model": LockClosedPeriodInput,
        "output_model": PeriodLockReceipt,
    },
}


class ToolRegistry:
    """Central governed registry of all 15 deterministic workflow tools (`llm_callable=False`)."""

    def __init__(
        self,
        *,
        drive_adapter: DriveArchiveAdapter,
        ledger_store: LedgerStoreProtocol,
        memory_store: MemoryStoreProtocol,
        portal_store: PortalStoreProtocol,
        sheets_store: SheetsStoreProtocol,
        pipeline: ToolPipeline,
        config: AppConfig | None = None,
    ) -> None:
        """Initialize the governed registry wiring all 15 single-system tools to storage adapters.

        Args:
            drive_adapter (DriveArchiveAdapter): Read-only Google Drive (or local virtual)
                statement archive adapter backing `T01`, `T02`, and `T04`.
            ledger_store (LedgerStoreProtocol): Canonical Structured Expense Ledger store
                backing `T05`, `T10`, `T11`, and `T20`.
            memory_store (MemoryStoreProtocol): Financial Memory Store backing `T05`,
                `T13`, and `T14` with pre-write PII scanning and 24-month TTL.
            portal_store (PortalStoreProtocol): Personal Notification Portal adapter
                backing owner-only notifications `T03`, `T09`, `T17`, and `T19`.
            sheets_store (SheetsStoreProtocol): Expense spreadsheet adapter backing `T12`
                while preserving custom user notes and formulas.
            pipeline (ToolPipeline): Mandatory 5-stage execution pipeline enforcing
                caller allow-list, rate limits, guards, OPA policy, write-ahead audit,
                and idempotent execution.
            config (AppConfig | None): Optional immutable application configuration;
                defaults to `load_config()`.
        """
        self.drive_adapter = drive_adapter
        self.ledger_store = ledger_store
        self.memory_store = memory_store
        self.portal_store = portal_store
        self.sheets_store = sheets_store
        self.pipeline = pipeline
        self.config = config or load_config()
        self._registrations: dict[str, ToolRegistration] = self._build_registrations()

    def _build_registrations(self) -> dict[str, ToolRegistration]:
        handlers: dict[str, Callable[[Any], Any]] = {
            "drive_StatementArchive_watchFolder": lambda req: drive_StatementArchive_watchFolder(
                req, drive_adapter=self.drive_adapter
            ),
            "drive_StatementArchive_verifyChecksum": lambda req: (
                drive_StatementArchive_verifyChecksum(
                    req, drive_adapter=self.drive_adapter, ledger_store=self.ledger_store
                )
            ),
            "portal_LockedAlert_notifyOwner": lambda req: portal_LockedAlert_notifyOwner(
                req, portal_store=self.portal_store, recipient=self.config.owner_name
            ),
            "drive_StatementPdf_extractCleanRows": lambda req: drive_StatementPdf_extractCleanRows(
                req, drive_adapter=self.drive_adapter
            ),
            "ledger_ExpenseHistory_readNormalized": lambda req: (
                ledger_ExpenseHistory_readNormalized(req, ledger_store=self.ledger_store)
            ),
            "memory_MerchantRules_readKnown": lambda req: memory_MerchantRules_readKnown(
                req, memory_store=self.memory_store
            ),
            "portal_GateOneReminder_notifyOwner": lambda req: portal_GateOneReminder_notifyOwner(
                req, portal_store=self.portal_store, recipient=self.config.owner_name
            ),
            "ledger_ExpenseRows_commitBatch": lambda req: ledger_ExpenseRows_commitBatch(
                req, ledger_store=self.ledger_store
            ),
            "ledger_PeriodSummary_computeRollups": lambda req: ledger_PeriodSummary_computeRollups(
                req, ledger_store=self.ledger_store
            ),
            "sheets_ExpenseTracker_syncTabs": lambda req: sheets_ExpenseTracker_syncTabs(
                req, sheets_store=self.sheets_store
            ),
            "memory_ConsolidationJob_enqueueRun": lambda req: memory_ConsolidationJob_enqueueRun(
                req, memory_store=self.memory_store, ledger_store=self.ledger_store
            ),
            "memory_SpendingPatterns_saveScrubbed": lambda req: (
                memory_SpendingPatterns_saveScrubbed(req, memory_store=self.memory_store)
            ),
            "portal_InsightsBrief_deliverReport": lambda req: portal_InsightsBrief_deliverReport(
                req, portal_store=self.portal_store, recipient=self.config.owner_name
            ),
            "portal_GateTwoReminder_notifyOwner": lambda req: portal_GateTwoReminder_notifyOwner(
                req, portal_store=self.portal_store, recipient=self.config.owner_name
            ),
            "ledger_FinancialPeriod_lockClosed": lambda req: ledger_FinancialPeriod_lockClosed(
                req, ledger_store=self.ledger_store
            ),
        }

        regs: dict[str, ToolRegistration] = {}
        for name, meta in TOOL_METADATA.items():
            spec = ToolSpec(
                name=name,
                server=meta["server"],
                backing_system=meta["backing_system"],
                allowed_callers=meta["allowed_callers"],
                side_effect=meta["side_effect"],
                rate_limit_per_minute=meta["rate_limit_per_minute"],
                llm_callable=False,
            )
            regs[name] = ToolRegistration(
                spec=spec,
                task_ids=meta["task_ids"],
                idempotency_key=meta["idempotency_key"],
                auth_scope=meta["auth_scope"],
                credential=meta["credential"],
                pii_handling=meta["pii_handling"],
                policy_rule=meta["policy_rule"],
                input_model=meta["input_model"],
                output_model=meta["output_model"],
                handler=handlers[name],
            )
        return regs

    @property
    def registrations(self) -> dict[str, ToolRegistration]:
        """Return a shallow copy of all 15 tool registrations keyed by exact tool name."""
        return dict(self._registrations)

    def list_tool_names(self) -> list[str]:
        """Return the ordered list of all 15 registered tool names.

        Returns:
            list[str]: Exact single-system tool identifiers matching `tool_contracts.yaml`.
        """
        return list(self._registrations.keys())

    def get(self, tool_name: str) -> ToolRegistration:
        """Retrieve the full `ToolRegistration` metadata and bound handler for `tool_name`.

        Args:
            tool_name (str): Exact registered tool identifier from `tool_contracts.yaml`
                (e.g., `"ledger_ExpenseRows_commitBatch"`).

        Returns:
            ToolRegistration: Declarative governance metadata, Pydantic I/O schemas,
                OPA policy rule name, and bound callable handler for the tool.

        Raises:
            UnknownToolError: If `tool_name` is not one of the 15 registered tools.
        """
        reg = self._registrations.get(tool_name)
        if reg is None:
            raise UnknownToolError(f"Unknown tool: {tool_name!r}")
        return reg

    def get_spec(self, tool_name: str) -> ToolSpec:
        """Retrieve the declarative `ToolSpec` governance descriptor for `tool_name`.

        Args:
            tool_name (str): Exact registered tool identifier from `tool_contracts.yaml`.

        Returns:
            ToolSpec: Frozen specification containing server, backing system,
                `allowed_callers`, `side_effect`, `rate_limit_per_minute`, and
                `llm_callable=False`.

        Raises:
            UnknownToolError: If `tool_name` is not registered.
        """
        return self.get(tool_name).spec

    def check_auth_scope(
        self,
        tool_name: str,
        caller_unit: str,
        required_scope_prefix: str | None = None,
    ) -> bool:
        """Verify caller allow-list, `llm_callable=False`, and optional least-privilege scope.

        Args:
            tool_name (str): Exact registered tool identifier to authorize against.
            caller_unit (str): Calling workflow or agent identifier (`W0`–`W5`, `A1`,
                `A2`); LLM agents `A1` and `A2` are unconditionally denied (`DP5`).
            required_scope_prefix (str | None): Optional required least-privilege scope
                prefix (e.g., `"drive.readonly"` or `"ledger.write"`) that `auth_scope`
                must start with.

        Returns:
            bool: `True` if `caller_unit` is permitted to invoke `tool_name` under the
                requested scope, `False` otherwise.

        Raises:
            UnknownToolError: If `tool_name` is not registered.
        """
        reg = self.get(tool_name)
        if reg.llm_callable or caller_unit in {"A1", "A2"}:
            return False
        if caller_unit not in reg.allowed_callers:
            return False
        if required_scope_prefix and not reg.auth_scope.startswith(required_scope_prefix):
            return False
        return True

    def build_idempotency_key(
        self,
        tool_name: str,
        payload: StrictModel,
        envelope: RuntimeEnvelope | None = None,
    ) -> str:
        """Derive a deterministic idempotency key following `tool_contracts.yaml`.

        Args:
            tool_name (str): Exact registered tool identifier whose key template is
                applied (e.g., `intake_id:commit_batch`, `commit_id:rollups`,
                `period:close_lock`).
            payload (StrictModel): Validated Pydantic input model instance for `tool_name`.
            envelope (RuntimeEnvelope | None): Optional runtime correlation envelope
                providing `intake_id` or `period` context when not carried directly in
                `payload` (e.g., `T05` history and rules lookups).

        Returns:
            str: Non-empty deterministic idempotency key string for `ToolPipeline`.
        """
        data = payload.model_dump()
        env_intake = envelope.intake_id if envelope is not None else None
        env_period = envelope.period if envelope is not None else None

        if tool_name == "drive_StatementArchive_watchFolder":
            return f"{data['folder_id']}:{data.get('page_token') or 'initial'}"
        if tool_name == "drive_StatementArchive_verifyChecksum":
            return f"{data['intake_id']}:checksum"
        if tool_name == "portal_LockedAlert_notifyOwner":
            return f"{data['intake_id']}:locked_alert"
        if tool_name == "drive_StatementPdf_extractCleanRows":
            return f"{data['intake_id']}:extract"
        if tool_name == "ledger_ExpenseHistory_readNormalized":
            prefix = env_intake or data["period"]
            return f"{prefix}:history_read"
        if tool_name == "memory_MerchantRules_readKnown":
            keys_sig = hashlib.sha256(
                ",".join(sorted(data.get("merchant_keys", []))).encode("utf-8")
            ).hexdigest()[:12]
            prefix = env_intake or keys_sig
            return f"{prefix}:rules_read"
        if tool_name == "portal_GateOneReminder_notifyOwner":
            return f"{data['intake_id']}:gate1_reminder"
        if tool_name == "ledger_ExpenseRows_commitBatch":
            return f"{data['intake_id']}:commit_batch"
        if tool_name == "ledger_PeriodSummary_computeRollups":
            return f"{data['commit_id']}:rollups"
        if tool_name == "sheets_ExpenseTracker_syncTabs":
            period = f"{int(data['year']):04d}-{int(data['month']):02d}"
            return f"{period}:sheets_sync"
        if tool_name == "memory_ConsolidationJob_enqueueRun":
            return f"{data['commit_id']}:memory_job"
        if tool_name == "memory_SpendingPatterns_saveScrubbed":
            return f"{data['job_id']}:memory_save"
        if tool_name == "portal_InsightsBrief_deliverReport":
            return f"{data['period']}:insights_brief"
        if tool_name == "portal_GateTwoReminder_notifyOwner":
            return f"{data['period']}:gate2_reminder"
        if tool_name == "ledger_FinancialPeriod_lockClosed":
            return f"{data['period']}:close_lock"
        fallback = env_intake or env_period or "default"
        return f"{fallback}:{tool_name}"

    def invoke(
        self,
        tool_name: str,
        payload: StrictModel | dict[str, Any],
        envelope: RuntimeEnvelope,
        *,
        phase: str,
        idempotency_key: str | None = None,
        guard_fn: Callable[[], bool] | None = None,
        guard_name: str = "inline_guard",
        policy_input: dict[str, Any] | None = None,
        audit_metadata: dict[str, Any] | None = None,
        max_retries: int = 0,
        expected_total_mxn: Decimal | None = None,
        target_workbook_id: str | None = None,
    ) -> ToolExecutionResult[Any]:
        """Validate inputs, enforce caller scope & OPA policy, and run `tool_name` via ToolPipeline.

        Args:
            tool_name (str): Exact registered single-system tool name from
                `tool_contracts.yaml`.
            payload (StrictModel | dict[str, Any]): Tool input payload validated strictly
                against the tool's Pydantic `input_model` (`extra="forbid"`).
            envelope (RuntimeEnvelope): Runtime correlation and identity envelope carrying
                `trace_id`, `caller_unit`, `contract_id`, `contract_version_hash`,
                `id1_on_behalf_of`, `id2_agent_identity`, and optional `intake_id`/`period`.
            phase (str): Lifecycle phase identifier (e.g., `"P1"`–`"P5"`) recorded on
                write-ahead and post-action zero-PII audit events.
            idempotency_key (str | None): Optional explicit idempotency key override;
                when omitted, derived automatically via `build_idempotency_key`.
            guard_fn (Callable[[], bool] | None): Optional Stage-1 deterministic guard
                predicate evaluated before OPA and tool execution (fail-closed on `False`
                or exception).
            guard_name (str): Human-readable identifier for `guard_fn` recorded in denial
                errors and diagnostics. Defaults to `"inline_guard"`.
            policy_input (dict[str, Any] | None): Structured input dictionary evaluated by
                the tool's bound OPA Rego rule (`reg.policy_rule`). Required for all 8
                policy-gated tools; omitting it causes OPA to deny fail-closed.
            audit_metadata (dict[str, Any] | None): Optional additional zero-PII metadata
                merged into Stage-3 intent and Stage-5 outcome audit records.
            max_retries (int): Maximum bounded retry count for transient tool errors
                before routing to `ToolPipeline.dead_letter_queue`. Defaults to `0`.
            expected_total_mxn (Decimal | None): Optional canonical ledger period total in
                MXN forwarded to `sheets_ExpenseTracker_syncTabs` (`T12`) for exact parity
                enforcement.
            target_workbook_id (str | None): Optional workbook identifier forwarded to
                `sheets_ExpenseTracker_syncTabs` (`T12`) for workbook authorization check.

        Returns:
            ToolExecutionResult[Any]: Structured execution envelope containing `tool_name`,
                `idempotency_key`, validated tool `output`, `trace_id`, `cached` replay
                flag, `policy_decision`, `intent_event`, and `outcome_event`.

        Raises:
            UnknownToolError: If `tool_name` is not registered.
            UnauthorizedCallerError: If `envelope.caller_unit` is an LLM (`A1`/`A2`) or
                outside `allowed_callers`.
            pydantic.ValidationError: If `payload` violates the tool's strict input schema.
            GuardDeniedError: If `guard_fn` returns `False` or raises.
            PolicyDeniedError: If the tool's bound OPA policy rule denies or fails closed.
            RateLimitExceededError: If the tool's per-minute rate limit is exceeded.
            AuditWriteError: If Stage-3 write-ahead audit logging fails (blocks execution).
        """
        reg = self.get(tool_name)
        if not self.check_auth_scope(tool_name, envelope.caller_unit):
            raise UnauthorizedCallerError(
                f"Caller {envelope.caller_unit!r} is unauthorized for tool {tool_name!r} "
                f"(allowed={reg.allowed_callers}, scope={reg.auth_scope!r})."
            )

        validated_input = (
            payload
            if isinstance(payload, reg.input_model)
            else reg.input_model.model_validate(payload)
        )
        effective_key = idempotency_key or self.build_idempotency_key(
            tool_name, validated_input, envelope
        )

        if tool_name == "sheets_ExpenseTracker_syncTabs" and (
            expected_total_mxn is not None or target_workbook_id is not None
        ):

            def _handler() -> Any:
                return sheets_ExpenseTracker_syncTabs(
                    validated_input,
                    sheets_store=self.sheets_store,
                    expected_total_mxn=expected_total_mxn,
                    target_workbook_id=target_workbook_id,
                )
        else:

            def _handler() -> Any:
                return reg.handler(validated_input)

        meta = {
            "auth_scope": reg.auth_scope,
            "credential": reg.credential,
            "task_ids": list(reg.task_ids),
        }
        if audit_metadata:
            meta.update(audit_metadata)

        return self.pipeline.execute(
            spec=reg.spec,
            envelope=envelope,
            phase=phase,
            idempotency_key=effective_key,
            handler=_handler,
            guard_fn=guard_fn,
            guard_name=guard_name,
            policy_rule=reg.policy_rule,
            policy_input=policy_input,
            audit_metadata=meta,
            max_retries=max_retries,
        )


def build_tool_registry(
    config: AppConfig | None = None,
    *,
    drive_adapter: DriveArchiveAdapter | None = None,
    drive_folder_dir: str | Path | None = None,
    ledger_store: LedgerStoreProtocol | None = None,
    memory_store: MemoryStoreProtocol | None = None,
    portal_store: PortalStoreProtocol | None = None,
    sheets_store: SheetsStoreProtocol | None = None,
    pipeline: ToolPipeline | None = None,
    policy_engine: PolicyEngine | None = None,
    audit_writer: AuditWriter | None = None,
    in_memory: bool = False,
) -> ToolRegistry:
    """Create a fully wired `ToolRegistry` using local deterministic defaults or custom adapters.

    Args:
        config (AppConfig | None): Optional immutable application configuration; defaults
            to `load_config()`.
        drive_adapter (DriveArchiveAdapter | None): Optional Drive archive adapter
            override; defaults to `LocalDriveArchiveAdapter` scoped to
            `config.drive_folder_id`.
        drive_folder_dir (str | Path | None): Optional local directory scanned read-only
            by the default `LocalDriveArchiveAdapter` (ignored when `drive_adapter` is
            provided).
        ledger_store (LedgerStoreProtocol | None): Optional Structured Expense Ledger
            override; defaults to `SQLiteLedgerStore` (`:memory:` if `in_memory=True`,
            else `config.ledger_db_path`).
        memory_store (MemoryStoreProtocol | None): Optional Financial Memory Store
            override; defaults to `LocalMemoryStore`.
        portal_store (PortalStoreProtocol | None): Optional Personal Notification Portal
            override; defaults to `LocalPortalStore`.
        sheets_store (SheetsStoreProtocol | None): Optional Expense Spreadsheet adapter
            override; defaults to `LocalSheetsStore` bound to `config.sheets_workbook_id`.
        pipeline (ToolPipeline | None): Optional pre-configured 5-stage `ToolPipeline`;
            defaults to one built from `policy_engine` and `audit_writer`.
        policy_engine (PolicyEngine | None): Optional OPA policy engine override (ignored
            when `pipeline` is supplied).
        audit_writer (AuditWriter | None): Optional zero-PII write-ahead `AuditWriter`
            override (ignored when `pipeline` is supplied).
        in_memory (bool): When `True`, configures default SQLite/JSONL/sheets adapters to
            run purely in memory without touching disk. Defaults to `False`.

    Returns:
        ToolRegistry: Ready-to-use governed registry exposing all 15 `llm_callable=False`
            tools and their bound backing stores.
    """
    cfg = config or load_config()
    eff_policy = policy_engine or PolicyEngine(opa_sidecar_url=cfg.opa_sidecar_url)
    eff_audit = audit_writer or AuditWriter(log_path=None if in_memory else cfg.audit_log_path)
    eff_pipeline = pipeline or ToolPipeline(policy_engine=eff_policy, audit_writer=eff_audit)

    eff_drive = drive_adapter or LocalDriveArchiveAdapter(
        folder_id=cfg.drive_folder_id,
        folder_dir=drive_folder_dir,
    )
    eff_ledger = ledger_store or SQLiteLedgerStore(":memory:" if in_memory else cfg.ledger_db_path)
    eff_memory = memory_store or LocalMemoryStore(
        ":memory:" if in_memory else (cfg.state_dir / "memory_store.sqlite3")
    )
    eff_portal = portal_store or LocalPortalStore(
        log_path=None if in_memory else (cfg.state_dir / "portal_events.jsonl")
    )
    eff_sheets = sheets_store or LocalSheetsStore(
        workbook_id=cfg.sheets_workbook_id,
        storage_dir=None if in_memory else (cfg.state_dir / "sheets"),
    )

    return ToolRegistry(
        drive_adapter=eff_drive,
        ledger_store=eff_ledger,
        memory_store=eff_memory,
        portal_store=eff_portal,
        sheets_store=eff_sheets,
        pipeline=eff_pipeline,
        config=cfg,
    )
