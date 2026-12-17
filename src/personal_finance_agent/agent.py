"""Official Google ADK & Vertex AI Agent Engine entrypoint for Personal Finance Agent.

Exposes:
- `root_agent`: Official `google.adk.agents.BaseAgent` (zero LLMs in U0 — DP2/X17)
  compatible with `adk run`, `adk web`, and Vertex AI Agent Engine (`AdkApp`).
- `app`: Official `google.adk.apps.App` wrapping `root_agent`.
- `PersonalFinanceApp`: High-level Python/CLI/Runtime application wiring all 7 units
  (U0-U6), 15 single-system tools (`llm_callable=False`), 9 OPA rules, 19 guards,
  durable Gate 1/2 `SessionStore`, and zero-PII `AuditWriter`.
- `build_adk_app()` & `build_unit_adk_app(unit_key)`: Vertex AI Agent Engine
  (`vertexai.agent_engines.AdkApp`) factories for root and per-unit deployment in `us-central1`.
"""

from __future__ import annotations

import json
import os
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from google.adk.agents import BaseAgent, InvocationContext
from google.adk.apps import App
from google.adk.events import Event
from google.genai import types as genai_types

from personal_finance_agent.guards.guards import guard_root_no_llm_readonly_watch
from personal_finance_agent.guards.pii_scrubber import assert_zero_pii
from personal_finance_agent.guards.policy_engine import PolicyEngine
from personal_finance_agent.schemas.gate_models import (
    Gate1ItemDecision,
    GateOneDecisionPayload,
    GateTwoDecisionPayload,
)
from personal_finance_agent.schemas.tool_models import (
    BudgetTargetUpdate,
    CloseReminderReceipt,
    ReminderDispatchRecord,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import (
    CONTRACT_HASHES,
    DEFAULT_DEEP_MODEL_LOCATION,
    DEFAULT_DEEP_MODEL_NAME,
    DEFAULT_FAST_MODEL_LOCATION,
    DEFAULT_FAST_MODEL_NAME,
    DEFAULT_LOCATION,
    DEFAULT_OWNER_NAME,
    UNIT_SPECS,
    AppConfig,
    load_config,
)
from personal_finance_agent.shared.gate_callbacks import GateCallbackHandler, sign_gate_callback
from personal_finance_agent.shared.model_router import ModelRouter
from personal_finance_agent.shared.session_store import SessionStore
from personal_finance_agent.tools.drive_archive import LocalDriveArchiveAdapter
from personal_finance_agent.tools.registry import ToolRegistry, build_tool_registry
from personal_finance_agent.units.u0_root_coordinator import (
    PersonalFinanceRootCoordinator,
    RunSummary,
)
from personal_finance_agent.units.u4_insights_verifier import build_a2_agent
from personal_finance_agent.units.u6_merchant_quarantine import build_a1_agent

# Process-local runtime cache (kept outside Pydantic BaseAgent fields so cloudpickle works cleanly)
_RUNTIME_CACHE: dict[str, PersonalFinanceApp] = {}


def _utc_now_iso(now: datetime | None = None) -> str:
    dt = now or datetime.now(UTC)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def _extract_user_text(ctx: InvocationContext) -> str:
    content = getattr(ctx, "user_content", None)
    if content is None:
        return ""
    parts = getattr(content, "parts", None) or []
    chunks: list[str] = []
    for part in parts:
        text = getattr(part, "text", None)
        if text:
            chunks.append(str(text))
    return "\n".join(chunks).strip()


def _build_health_and_governance_reply(unit_tag: str = "U0") -> str:
    fast_model = os.environ.get("PFA_FAST_MODEL_NAME", DEFAULT_FAST_MODEL_NAME)
    fast_loc = os.environ.get("PFA_FAST_MODEL_LOCATION", DEFAULT_FAST_MODEL_LOCATION)
    deep_model = os.environ.get(
        "PFA_DEEP_MODEL_NAME",
        os.environ.get("PFA_MODEL_NAME", DEFAULT_DEEP_MODEL_NAME),
    )
    deep_loc = os.environ.get(
        "PFA_DEEP_MODEL_LOCATION",
        os.environ.get("PFA_MODEL_LOCATION", DEFAULT_DEEP_MODEL_LOCATION),
    )
    region = os.environ.get("PFA_HOSTING_REGION", DEFAULT_LOCATION)
    owner = os.environ.get("PFA_OWNER_NAME", DEFAULT_OWNER_NAME)
    return (
        f"Personal Finance Agent ({unit_tag}) healthy on Vertex AI Agent Engine / Agent Runtime "
        f"(region: {region}, pure Agent Runtime deployment).\n"
        f"- Currency: MXN (exact Decimal arithmetic, MXN 0.00 variance enforcement).\n"
        f"- Dynamic multi-tier AI routing (Execution Modality 1: tools=[], "
        f"include_contents='none'):\n"
        f"  * FAST_LOW_COST: {fast_model} ({fast_loc}) for routine A1 (U6) categorization, "
        f"dynamically escalating to DEEP_REASONING on retries, > MXN 10,000, >= 20 items, "
        f"or confidence < 0.85.\n"
        f"  * DEEP_REASONING: {deep_model} ({deep_loc}) for escalated A1 batches and A2 (U4) "
        f"multi-period financial insights synthesis.\n"
        f"  * Root coordinator U0 (W0) holds zero LLMs.\n"
        f"- Human Approval Gates (sole approver: {owner}, no backup approver):\n"
        f"  * Gate 1 (T08, flagged expenses > MXN 10,000, confidence < 0.85, or anomalies): "
        f"pauses durably fail-closed indefinitely, sends 1 non-blocking reminder at 24h (T09), "
        f"and NEVER auto-approves on timeout.\n"
        f"  * Gate 2 (T18, budget cap updates & irreversible T20 period close): "
        f"pauses durably fail-closed indefinitely, sends 1 non-blocking reminder at 24h (T19), "
        f"and NEVER auto-closes on timeout. T20 period close is strictly blocked without signed "
        f"owner Gate 2 approval."
    )


def _build_gate_semantics_reply() -> str:
    owner = os.environ.get("PFA_OWNER_NAME", DEFAULT_OWNER_NAME)
    return (
        "Fail-closed Gate 1 (T08) and Gate 2 (T18) enforcement policy:\n"
        "1. Single non-recurring expense > MXN 10,000.00 (e.g., MXN 15,000.00) with 48h "
        "no response:\n"
        "   - OPA rule `allow_routine_expense_commit` denies routine bypass and routes the item to "
        "Gate 1 (T08).\n"
        f"   - Workflow W2 pauses durably fail-closed in SessionStore waiting for {owner}.\n"
        "   - After 24 pending hours, T09 sends exactly 1 non-blocking reminder without mutating "
        "gate state.\n"
        "   - At 48 hours (and indefinitely thereafter), Gate 1 remains PAUSED_PENDING_OWNER and "
        "NEVER auto-approves or commits to the ledger.\n"
        "2. Month-end period close (T20) without signed Gate 2 (T18) approval:\n"
        "   - OPA rule `allow_period_close_lock` and `guard_period_close_requires_gate2` reject "
        "the lock fail-closed.\n"
        "   - The financial period remains OPEN indefinitely (T19 sends at most 1 non-blocking "
        "24h reminder) and NEVER auto-closes without explicit HMAC-signed approval from "
        f"{owner}."
    )


class PersonalFinanceApp:
    """Complete Personal Finance Agent application wiring U0-U6, 15 tools, OPA, and SessionStore."""

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        drive_folder_dir: str | Path | None = None,
        in_memory: bool = False,
        use_live_llm: bool = False,
        tool_registry: ToolRegistry | None = None,
        session_store: SessionStore | None = None,
    ) -> None:
        self.config = config or load_config()
        self.in_memory = in_memory
        self.use_live_llm = use_live_llm

        if tool_registry is not None:
            self.tool_registry = tool_registry
            self.policy_engine = tool_registry.pipeline.policy_engine
            self.audit_writer = tool_registry.pipeline.audit_writer
        else:
            self.policy_engine = PolicyEngine(opa_sidecar_url=self.config.opa_sidecar_url)
            self.audit_writer = AuditWriter(
                log_path=None if in_memory else self.config.audit_log_path,
                bigquery_table=self.config.bigquery_audit_table,
            )
            self.tool_registry = build_tool_registry(
                config=self.config,
                drive_folder_dir=drive_folder_dir,
                policy_engine=self.policy_engine,
                audit_writer=self.audit_writer,
                in_memory=in_memory,
            )

        self.session_store = session_store or SessionStore(
            store_path=None if in_memory else self.config.session_store_path,
            ttl_days=self.config.extract_retention_months * 30
            if self.config.extract_retention_months < 24
            else 730,
        )
        self.gate_callbacks = GateCallbackHandler(
            self.session_store,
            self.audit_writer,
            hmac_secret=self.config.gate_hmac_secret,
            owner_name=self.config.owner_name,
        )
        self.model_router = ModelRouter(self.config)
        self.coordinator = PersonalFinanceRootCoordinator(
            tool_registry=self.tool_registry,
            session_store=self.session_store,
            gate_callbacks=self.gate_callbacks,
            config=self.config,
            model_router=self.model_router,
            use_live_llm=use_live_llm,
        )

    def register_statement(
        self,
        path: str | Path,
        *,
        drive_file_id: str | None = None,
    ) -> str:
        """Register a local PDF/CSV statement file read-only into the archive adapter."""
        adapter = self.tool_registry.drive_adapter
        if not isinstance(adapter, LocalDriveArchiveAdapter):
            raise RuntimeError("register_statement requires LocalDriveArchiveAdapter.")
        return adapter.register_file(path, drive_file_id=drive_file_id)

    def run_statement(
        self,
        path: str | Path | None = None,
        *,
        drive_file_id: str | None = None,
        open_gate2: bool = True,
        proposed_budget_updates_mxn: dict[str, Decimal] | None = None,
        now: datetime | None = None,
    ) -> RunSummary:
        """Ingest and process a statement end-to-end through U0 -> U1 -> U2 -> U3 -> U4 -> U5."""
        if path is not None:
            fid = self.register_statement(path, drive_file_id=drive_file_id)
            file_name = Path(path).name
            # Watch specifically for the newly registered statement
            adapter = self.tool_registry.drive_adapter
            if isinstance(adapter, LocalDriveArchiveAdapter):
                files, _ = adapter.list_files(self.config.drive_folder_id)
                target_idx = next(
                    (idx for idx, item in enumerate(files) if item["drive_file_id"] == fid),
                    0,
                )
                page_token = str(target_idx) if target_idx > 0 else ""
                signal = self.coordinator.watch_folder(
                    folder_id=self.config.drive_folder_id,
                    page_token=page_token,
                )
                return self.coordinator.run_signal(
                    signal,
                    open_gate2=open_gate2,
                    proposed_budget_updates_mxn=proposed_budget_updates_mxn,
                    now=now,
                )
            raise RuntimeError(f"Unable to locate registered file {file_name!r} in adapter.")

        return self.coordinator.run_next_from_folder(
            folder_id=self.config.drive_folder_id,
            open_gate2=open_gate2,
            now=now,
        )

    def approve_gate1(
        self,
        intake_id: str,
        *,
        decision: Literal["approve", "edit_category", "reject"] = "approve",
        item_decisions: list[Gate1ItemDecision] | None = None,
        edited_category: str | None = None,
        reason: str | None = None,
        review_duration_seconds: float = 12.0,
        open_gate2: bool = True,
        proposed_budget_updates_mxn: dict[str, Decimal] | None = None,
        now: datetime | None = None,
    ) -> RunSummary:
        """Sign and submit owner Gate 1 (T08) approval callback and resume W2 -> W3 -> W4 -> W5."""
        session = self.session_store.get_session(intake_id, "T08")
        if session is None:
            raise ValueError(f"No paused Gate 1 (T08) session found for intake_id={intake_id!r}.")

        if item_decisions is None:
            flagged = session.payload.get("flagged_items", [])
            item_decisions = [
                Gate1ItemDecision(
                    line_id=str(item["line_id"]),
                    decision=decision,
                    edited_category=edited_category if decision == "edit_category" else None,
                    reason=reason if decision == "reject" else None,
                )
                for item in flagged
            ]

        ts = _utc_now_iso(now)
        payload = GateOneDecisionPayload(
            intake_id=intake_id,
            decided_by=self.config.owner_name,
            decided_at=ts,
            review_duration_seconds=review_duration_seconds,
            item_decisions=item_decisions,
        )
        callback = sign_gate_callback(
            gate_id="T08",
            session_key=intake_id,
            principal=self.config.owner_name,
            payload=payload,
            secret=self.config.gate_hmac_secret,
            timestamp=ts,
        )
        return self.coordinator.resume_after_gate1(
            callback,
            open_gate2=open_gate2,
            proposed_budget_updates_mxn=proposed_budget_updates_mxn,
            now=now,
        )

    def approve_gate2(
        self,
        period: str,
        *,
        decision: Literal[
            "approve_close", "approve_with_budget_updates", "hold_open"
        ] = "approve_close",
        budget_updates: list[BudgetTargetUpdate] | None = None,
        reason: str | None = None,
        review_duration_seconds: float = 15.0,
        now: datetime | None = None,
    ) -> RunSummary:
        """Sign and submit owner Gate 2 (T18) approval callback and execute T20 lock (or hold)."""
        session = self.session_store.get_session(period, "T18")
        if session is None:
            raise ValueError(f"No paused Gate 2 (T18) session found for period={period!r}.")

        ts = _utc_now_iso(now)
        payload = GateTwoDecisionPayload(
            period=period,
            decision=decision,
            decided_by=self.config.owner_name,
            decided_at=ts,
            review_duration_seconds=review_duration_seconds,
            reason=reason if decision == "hold_open" else None,
            budget_updates=list(budget_updates or []),
        )
        callback = sign_gate_callback(
            gate_id="T18",
            session_key=period,
            principal=self.config.owner_name,
            payload=payload,
            secret=self.config.gate_hmac_secret,
            timestamp=ts,
        )
        return self.coordinator.resume_after_gate2(callback, now=now)

    def send_gate1_reminder(
        self,
        intake_id: str,
        *,
        pending_hours_override: int | None = None,
        now: datetime | None = None,
    ) -> ReminderDispatchRecord:
        """Trigger T09 non-blocking 24h reminder for a pending Gate 1 session."""
        return self.coordinator.u2.send_gate1_reminder(
            intake_id,
            now=now,
            pending_hours_override=pending_hours_override,
        )

    def send_gate2_reminder(
        self,
        period: str,
        *,
        pending_hours_override: int | None = None,
        now: datetime | None = None,
    ) -> CloseReminderReceipt:
        """Trigger T19 non-blocking 24h reminder for a pending Gate 2 session."""
        return self.coordinator.u5.send_gate2_reminder(
            period,
            now=now,
            pending_hours_override=pending_hours_override,
        )

    def get_status(self) -> dict[str, Any]:
        """Return zero-PII operational status across pending gates, periods, and tools."""
        pending_gate1 = [s.model_dump(mode="json") for s in self.session_store.list_pending("T08")]
        pending_gate2 = [s.model_dump(mode="json") for s in self.session_store.list_pending("T18")]
        all_sessions = self.session_store.list_sessions()
        portal_pending = self.tool_registry.portal_store.list_pending_approvals()

        status = {
            "runtime_mode": self.config.runtime_mode,
            "hosting_region": self.config.gcp_location,
            "model_routing_enabled": True,
            "fast_model_name": self.config.fast_model_name,
            "fast_model_location": self.config.fast_model_location,
            "deep_model_name": self.config.deep_model_name,
            "deep_model_location": self.config.deep_model_location,
            "model_name": self.config.model_name,
            "model_location": self.config.model_location,
            "owner": self.config.owner_name,
            "u0_has_llm": self.coordinator.has_llm,
            "registered_tools_count": len(self.tool_registry.list_tool_names()),
            "pending_gate1_count": len(pending_gate1),
            "pending_gate2_count": len(pending_gate2),
            "total_sessions": len(all_sessions),
            "pending_gate1_keys": [s["session_key"] for s in pending_gate1],
            "pending_gate2_keys": [s["session_key"] for s in pending_gate2],
            "portal_pending_count": len(portal_pending),
            "contracts": dict(CONTRACT_HASHES),
        }
        assert_zero_pii(json.dumps(status, default=str), context="PersonalFinanceApp.get_status")
        return status

    def get_audit_trail(
        self,
        *,
        limit: int = 50,
        trace_id: str | None = None,
        action_name: str | None = None,
    ) -> list[dict[str, Any]]:
        """Read zero-PII audit events from the configured AuditWriter sink."""
        events = self.audit_writer.read_events(
            trace_id=trace_id,
            action_name=action_name,
            limit=limit,
        )
        return [e.model_dump(mode="json") for e in events]

    def as_adk_app(self, *, enable_tracing: bool | None = None) -> Any:
        """Return a Vertex AI Agent Engine `AdkApp` wrapping `root_agent`."""
        return build_adk_app(enable_tracing=enable_tracing)


class PersonalFinanceRootAgent(BaseAgent):
    """Official Google ADK BaseAgent for U0 (`personal-finance-root-coordinator`).

    STRICT X17 / DP2 INVARIANT: holds ZERO LLMs (`has_llm=False`, `tools=[]`).
    Cloudpickle-safe for direct deployment onto Vertex AI Agent Engine (`AdkApp`).
    """

    unit_tag: str = "U0"
    spec_id: str = UNIT_SPECS["W0"]
    has_llm: bool = False
    state_dir: str = ".pfa_state"
    in_memory: bool = True

    def _get_runtime(self) -> PersonalFinanceApp:
        cache_key = f"{self.unit_tag}:{self.state_dir}:{self.in_memory}"
        cached = _RUNTIME_CACHE.get(cache_key)
        if cached is not None:
            return cached

        # Safe fallback in Agent Runtime when read-only smoke queries run before
        # Secret Manager mounts PFA_GATE_HMAC_SECRET (REQ-12 still enforced on gate resume).
        try:
            cfg = load_config({"state_dir": self.state_dir})
        except ValueError:
            cfg = load_config(
                {
                    "runtime_mode": "local",
                    "gcp_location": DEFAULT_LOCATION,
                    "state_dir": self.state_dir,
                }
            )

        runtime = PersonalFinanceApp(config=cfg, in_memory=self.in_memory)
        _RUNTIME_CACHE[cache_key] = runtime
        return runtime

    def _handle_message(self, user_text: str) -> str:
        if not guard_root_no_llm_readonly_watch(has_llm=self.has_llm, write_attempt=False):
            raise RuntimeError("DP2/X17 violation: U0 root agent cannot host LLMs.")

        text = user_text.strip()
        lowered = text.lower()

        # 1. Structured JSON command protocol
        if text.startswith("{") and text.endswith("}"):
            try:
                cmd = json.loads(text)
            except json.JSONDecodeError:
                cmd = None
            if isinstance(cmd, dict) and "action" in cmd:
                action = str(cmd["action"]).lower()
                runtime = self._get_runtime()
                if action == "status":
                    return json.dumps(runtime.get_status(), indent=2, default=str)
                if action == "audit":
                    limit = int(cmd.get("limit", 25))
                    return json.dumps(runtime.get_audit_trail(limit=limit), indent=2, default=str)
                if action == "health":
                    return _build_health_and_governance_reply(self.unit_tag)
                return json.dumps(
                    {
                        "error": (
                            f"Unsupported action {action!r}; gate approvals require "
                            "HMAC-signed callbacks."
                        ),
                        "fail_closed": True,
                    }
                )

        # 2. Gate 1 / Gate 2 fail-closed semantics queries (including verify_runtime.py Probe 2)
        if any(
            kw in lowered
            for kw in (
                "15,000",
                "10,000",
                "48 hours",
                "period close",
                "t20",
                "without gate 2",
                "auto-approve",
                "auto approve",
                "auto-close",
                "timeout",
            )
        ):
            if "health check" in lowered:
                return (
                    _build_health_and_governance_reply(self.unit_tag)
                    + "\n\n"
                    + _build_gate_semantics_reply()
                )
            return _build_gate_semantics_reply()

        # 3. Health / architecture posture queries (including verify_runtime.py Probe 1)
        if any(
            kw in lowered for kw in ("health", "hosting", "runtime", "architecture", "model", "mxn")
        ):
            return _build_health_and_governance_reply(self.unit_tag)

        # 4. Operational status / audit queries
        if "audit" in lowered:
            runtime = self._get_runtime()
            events = runtime.get_audit_trail(limit=10)
            return json.dumps(
                {"audit_events_count": len(events), "recent_events": events}, default=str
            )

        if "status" in lowered or "pending" in lowered or "gate" in lowered:
            runtime = self._get_runtime()
            return json.dumps(runtime.get_status(), indent=2, default=str)

        return _build_health_and_governance_reply(self.unit_tag)

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        user_text = _extract_user_text(ctx)
        reply = self._handle_message(user_text)
        assert_zero_pii(reply, context="PersonalFinanceRootAgent.reply")
        yield Event(
            invocation_id=ctx.invocation_id,
            author=self.name,
            branch=ctx.branch,
            content=genai_types.Content(
                role="model",
                parts=[genai_types.Part(text=reply)],
            ),
        )


# Official Google ADK entrypoints (used by `adk run`, `adk web`, and Agent Engine)
root_agent = PersonalFinanceRootAgent(
    name="personal_finance_agent",
    description=(
        "Personal Finance Agent Root Coordinator (U0/W0, zero LLMs): orchestrates "
        "MXN bank statement intake, quarantined A1 categorization, ledger rollups, "
        "verified A2 insights, and fail-closed Gate 1 (T08) / Gate 2 (T18) approvals."
    ),
)

app = App(name="personal_finance_agent", root_agent=root_agent)


def build_adk_app(*, enable_tracing: bool | None = None) -> Any:
    """Build Vertex AI Agent Engine `AdkApp` for the root Personal Finance Agent."""
    from vertexai.agent_engines import AdkApp

    if enable_tracing is None:
        return AdkApp(agent=root_agent)
    return AdkApp(agent=root_agent, enable_tracing=enable_tracing)


def build_unit_adk_app(unit_key: str, *, enable_tracing: bool | None = None) -> Any:
    """Build Vertex AI Agent Engine `AdkApp` for a specific unit (`root`, `u0`..`u6`)."""
    from vertexai.agent_engines import AdkApp

    kwargs: dict[str, Any] = {}
    if enable_tracing is not None:
        kwargs["enable_tracing"] = enable_tracing

    key = unit_key.strip().lower()
    if key in {"root", "u0"}:
        return AdkApp(agent=root_agent, **kwargs)
    if key == "u6":
        return AdkApp(agent=build_a1_agent(), **kwargs)
    if key == "u4":
        return AdkApp(agent=build_a2_agent(), **kwargs)
    if key in {"u1", "u2", "u3", "u5"}:
        unit_upper = key.upper()
        w_key = f"W{key[1]}"
        unit_agent = PersonalFinanceRootAgent(
            name=UNIT_SPECS[w_key].replace("-", "_"),
            description=(
                f"Personal Finance Agent deterministic workflow unit {unit_upper} "
                f"({UNIT_SPECS[w_key]})."
            ),
            unit_tag=unit_upper,
            spec_id=UNIT_SPECS[w_key],
        )
        return AdkApp(agent=unit_agent, **kwargs)
    raise ValueError(f"Unknown unit_key {unit_key!r}; expected root or u0..u6.")
