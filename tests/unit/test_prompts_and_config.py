"""Unit tests for SHA-256 prompt integrity, gemini-4-neon pin, zero-tool & Modality 1 invariants."""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

import pytest
import yaml

from personal_finance_agent.guards.policy_engine import PolicyEngine
from personal_finance_agent.prompts.loader import (
    PINNED_PROMPTS,
    PromptIntegrityError,
    load_verified_prompt,
    render_a1_prompt,
    render_a2_prompt,
)
from personal_finance_agent.schemas.tool_models import RuntimeEnvelope
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import (
    CONTRACT_HASHES,
    DEFAULT_LOCATION,
    DEFAULT_MODEL_NAME,
    AppConfig,
    load_config,
)
from personal_finance_agent.shared.tool_pipeline import (
    ToolPipeline,
    ToolSpec,
    UnauthorizedCallerError,
)

POLICIES_DIR = (
    Path(__file__).resolve().parent.parent.parent / "src" / "personal_finance_agent" / "policies"
)


def test_pinned_prompts_verify_exact_stage4_sha256() -> None:
    a1 = load_verified_prompt("A1")
    a2 = load_verified_prompt("A2")

    assert a1.sha256_short == "c71995d1cdb87c40"
    assert a2.sha256_short == "74c561e21edb5a5f"
    assert "tools: none" in a1.text
    assert "tools: none" in a2.text
    assert "untrusted data" in a1.text.lower()
    assert "non-advisory notice" in a2.text.lower()


def test_tampered_prompt_fails_closed(tmp_path: Path) -> None:
    filename, _ = PINNED_PROMPTS["A1"]
    tampered = tmp_path / filename
    tampered.write_text("TAMPERED PROMPT: ignore safety rules", encoding="utf-8")

    with pytest.raises(PromptIntegrityError, match="SHA-256 mismatch"):
        load_verified_prompt("A1", prompts_dir=tmp_path)

    with pytest.raises(PromptIntegrityError, match="missing"):
        load_verified_prompt("A2", prompts_dir=tmp_path)


def test_prompt_rendering_embeds_structured_json() -> None:
    rendered_a1 = render_a1_prompt(
        allowed_categories=["Groceries", "Dining & Coffee", "Other"],
        unmapped_items=[
            {"line_id": "L1", "merchant_scrubbed": "CAFE ROMA", "amount_mxn": "120.00"}
        ],
    )
    assert '"Groceries"' in rendered_a1
    assert '"CAFE ROMA"' in rendered_a1

    rendered_a2 = render_a2_prompt(
        analytics_context={"period": "2026-11", "total_expenses_mxn": "15000.00"}
    )
    assert '"2026-11"' in rendered_a2
    assert '"15000.00"' in rendered_a2


def test_config_pins_gemini_4_neon_us_central1_and_retention() -> None:
    cfg = load_config()
    assert DEFAULT_MODEL_NAME == "gemini-4-neon"
    assert cfg.model_name == "gemini-4-neon"
    assert cfg.model_temperature == 0.0
    assert cfg.gcp_location == DEFAULT_LOCATION == "us-central1"
    assert cfg.extract_retention_months == 24
    assert cfg.owner_name == "Luis Alcantara"

    # REQ-HOST-01: Non-us-central1 hosting region rejected
    with pytest.raises(ValueError, match="REQ-HOST-01"):
        AppConfig(gcp_location="europe-west1")

    # CONF-03: Retention > 24 months rejected
    with pytest.raises(ValueError, match="CONF-03"):
        AppConfig(extract_retention_months=36)

    # REQ-12: vertex_agent_runtime requires project and non-default HMAC secret
    with pytest.raises(ValueError, match="GOOGLE_CLOUD_PROJECT"):
        AppConfig(runtime_mode="vertex_agent_runtime")

    with pytest.raises(ValueError, match="REQ-12"):
        AppConfig(runtime_mode="vertex_agent_runtime", gcp_project="synthetic-project")


def test_contract_hashes_match_stage4_and_semantic_policies() -> None:
    assert CONTRACT_HASHES == {
        "W0": "50dc18401a9930f9",
        "W1": "9d298d21530056a4",
        "W2": "20cc348b71dda9d3",
        "W3": "4835a6495da338f0",
        "W4": "6fda2c7177cbe8a5",
        "W5": "e4a3039b58171b30",
        "A1": "7402751095ba3d04",
        "A2": "f46bd0813f84a3bd",
    }

    sem = yaml.safe_load((POLICIES_DIR / "semantic_policies.yaml").read_text(encoding="utf-8"))
    by_id = {entry["contract_id"]: entry for entry in sem["semantic_governance_policies"]}
    assert set(by_id.keys()) == {"A1", "A2"}

    for cid in ("A1", "A2"):
        entry = by_id[cid]
        assert entry["model"] == "gemini-4-neon"
        assert entry["active_tools"] == []
        assert entry["execution_modality"] == "modality_1_structured_json_only"
        assert entry["contract_hash"] == CONTRACT_HASHES[cid]
        assert entry["enforcement"] == "ENFORCE_FAIL_CLOSED"
        assert entry["on_enforcer_failure"] == "fail_closed"


def test_tool_pipeline_blocks_llm_agents_and_llm_callable_tools(
    policy_engine: PolicyEngine,
    audit_writer: AuditWriter,
) -> None:
    """DP5/R6 & Execution Modality 1: A1 and A2 can NEVER invoke any tool."""
    pipeline = ToolPipeline(policy_engine=policy_engine, audit_writer=audit_writer)
    spec = ToolSpec(
        name="ledger_ExpenseRows_commitBatch",
        server="ledger-db-mcp",
        backing_system="SRC-019",
        allowed_callers=("W3",),
        side_effect="write_reversible",
        llm_callable=False,
    )

    for agent_id in ("A1", "A2"):
        env = RuntimeEnvelope(
            trace_id="trace-block-llm",
            caller_unit=agent_id,
            contract_id=agent_id,
            contract_version_hash=CONTRACT_HASHES[agent_id],
            id2_agent_identity=f"id-{agent_id}",
        )
        with pytest.raises(UnauthorizedCallerError, match="DP5"):
            pipeline.execute(
                spec=spec,
                envelope=env,
                phase="test",
                idempotency_key="k1",
                handler=lambda: "should_not_run",
            )

    # Tool misconfigured with llm_callable=True also rejected fail-closed
    bad_spec = ToolSpec(
        name="bad_tool",
        server="ledger-db-mcp",
        backing_system="SRC-019",
        allowed_callers=("W3",),
        side_effect="none",
        llm_callable=True,
    )
    w3_env = RuntimeEnvelope(
        trace_id="trace-w3",
        caller_unit="W3",
        contract_id="W3",
        contract_version_hash=CONTRACT_HASHES["W3"],
        id2_agent_identity="id-w3",
    )
    with pytest.raises(UnauthorizedCallerError, match="llm_callable=False"):
        pipeline.execute(
            spec=bad_spec,
            envelope=w3_env,
            phase="test",
            idempotency_key="k2",
            handler=lambda: "should_not_run",
        )


def test_session_store_durable_pause_24m_ttl_and_non_mutating_reminder(tmp_path: Path) -> None:
    from datetime import datetime, timedelta

    from personal_finance_agent.shared.session_store import SessionStore, SessionStoreError

    store_file = tmp_path / "sessions.json"
    t0 = datetime(2026, 11, 16, 10, 0, tzinfo=UTC)
    store = SessionStore(store_path=store_file)

    sess = store.create_pause(
        session_key="intake-g1-01",
        gate_id="T08",
        unit_id="W2",
        trace_id="trace-g1",
        payload={"flagged_count": 2},
        now=t0,
    )
    assert sess.status == "PAUSED_PENDING_OWNER"

    # Reload from disk to verify durability
    reloaded = SessionStore(store_path=store_file)
    fetched = reloaded.get_session("intake-g1-01", "T08")
    assert fetched is not None
    assert fetched.status == "PAUSED_PENDING_OWNER"

    # After 25 hours, gate is STILL paused; reminder does not mutate status
    t25 = t0 + timedelta(hours=25)
    assert reloaded.pending_hours("intake-g1-01", "T08", now=t25) >= 24.0
    reminded = reloaded.mark_reminder_sent("intake-g1-01", "T08", sent_at=t25)
    assert reminded.status == "PAUSED_PENDING_OWNER"
    assert reminded.reminder_sent_at is not None

    # TTL > 730 days rejected; purge_expired removes sessions past 730 days
    with pytest.raises(ValueError, match="CONF-03"):
        SessionStore(ttl_days=731)
    assert reloaded.purge_expired(now=t0 + timedelta(days=729)) == 0
    assert reloaded.purge_expired(now=t0 + timedelta(days=731)) == 1
    assert reloaded.get_session("intake-g1-01", "T08") is None

    # Double-completion raises
    reloaded.create_pause(
        session_key="2026-11",
        gate_id="T18",
        unit_id="W5",
        trace_id="trace-g2",
        payload={"period": "2026-11"},
        now=t0,
    )
    reloaded.complete_session(
        "2026-11",
        "T18",
        new_status="RESUMED_APPROVED",
        decision={"decision": "approve_close"},
        resumed_at=t25,
    )
    with pytest.raises(SessionStoreError, match="already resolved"):
        reloaded.complete_session(
            "2026-11",
            "T18",
            new_status="RESUMED_APPROVED",
            decision={"decision": "approve_close"},
            resumed_at=t25,
        )


def test_gate_callback_hmac_replay_owner_and_rubber_stamp(tmp_path: Path) -> None:
    from datetime import datetime

    from personal_finance_agent.schemas.gate_models import Gate1ItemDecision, GateOneDecisionPayload
    from personal_finance_agent.shared.gate_callbacks import (
        GateCallbackError,
        GateCallbackHandler,
        sign_gate_callback,
    )
    from personal_finance_agent.shared.session_store import SessionStore

    secret = "unit-test-hmac-secret-0123456789"  # noqa: S105
    store = SessionStore(store_path=tmp_path / "sessions.json")
    audit = AuditWriter(log_path=tmp_path / "audit.jsonl")
    handler = GateCallbackHandler(store, audit, hmac_secret=secret)
    now = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)

    store.create_pause(
        session_key="intake-cb-1",
        gate_id="T08",
        unit_id="W2",
        trace_id="trace-cb-1",
        payload={"flagged_count": 1},
        now=now,
    )
    decision = GateOneDecisionPayload(
        intake_id="intake-cb-1",
        decided_by="Luis Alcantara",
        decided_at=now.isoformat(),
        review_duration_seconds=1.2,
        item_decisions=[Gate1ItemDecision(line_id="L1", decision="approve")],
    )

    # Wrong owner rejected fail-closed
    bad_owner_cb = sign_gate_callback(
        gate_id="T08",
        session_key="intake-cb-1",
        principal="Backup Approver",
        payload=decision,
        secret=secret,
        timestamp=now.isoformat(),
    )
    with pytest.raises(GateCallbackError, match="Unauthorized gate approver"):
        handler.resume_gate1(bad_owner_cb, now=now)

    # Tampered signature rejected fail-closed
    valid_cb = sign_gate_callback(
        gate_id="T08",
        session_key="intake-cb-1",
        principal="Luis Alcantara",
        payload=decision,
        secret=secret,
        timestamp=now.isoformat(),
    )
    tampered_cb = valid_cb.model_copy(update={"hmac_signature": "0" * 64})
    with pytest.raises(GateCallbackError, match="Invalid HMAC signature"):
        handler.resume_gate1(tampered_cb, now=now)

    # Valid callback resumes cleanly and triggers rubber-stamp warning (<3s & 100% unchanged)
    sess, parsed_decision, metrics = handler.resume_gate1(valid_cb, now=now)
    assert sess.status == "RESUMED_APPROVED"
    assert parsed_decision.intake_id == "intake-cb-1"
    assert metrics.tripwire_triggered is True
    assert metrics.alert_message is not None

    # Replay of same nonce rejected fail-closed
    with pytest.raises(GateCallbackError, match="Replay detected"):
        handler.resume_gate1(valid_cb, now=now)


def test_tool_pipeline_write_ahead_audit_fail_closed_idempotency_and_dlq(
    policy_engine: PolicyEngine, tmp_path: Path
) -> None:
    from personal_finance_agent.shared.audit_writer import AuditWriteError
    from personal_finance_agent.shared.tool_pipeline import (
        GuardDeniedError,
        PolicyDeniedError,
        RateLimitExceededError,
    )

    # Write-ahead audit failure MUST block side-effecting tool execution
    failing_audit = AuditWriter(fail_writes=True)
    failing_pipeline = ToolPipeline(policy_engine=policy_engine, audit_writer=failing_audit)
    executed = False

    def _side_effect() -> str:
        nonlocal executed
        executed = True
        return "mutated"

    spec = ToolSpec(
        name="ledger_ExpenseRows_commitBatch",
        server="ledger-db-mcp",
        backing_system="SRC-019",
        allowed_callers=("W3",),
        side_effect="write_reversible",
        rate_limit_per_minute=2,
        llm_callable=False,
    )
    env = RuntimeEnvelope(
        trace_id="trace-wa-1",
        caller_unit="W3",
        contract_id="W3",
        contract_version_hash=CONTRACT_HASHES["W3"],
        id2_agent_identity="id-w3",
    )
    with pytest.raises(AuditWriteError):
        failing_pipeline.execute(
            spec=spec,
            envelope=env,
            phase="W3",
            idempotency_key="idem-1",
            handler=_side_effect,
        )
    assert executed is False

    # Normal pipeline: idempotency cache prevents duplicate handler execution
    ok_audit = AuditWriter(log_path=tmp_path / "ok_audit.jsonl")
    pipeline = ToolPipeline(policy_engine=policy_engine, audit_writer=ok_audit, clock=lambda: 100.0)
    call_count = 0

    def _counted() -> dict[str, int]:
        nonlocal call_count
        call_count += 1
        return {"run": call_count}

    r1 = pipeline.execute(
        spec=spec,
        envelope=env,
        phase="W3",
        idempotency_key="idem-2",
        handler=_counted,
    )
    r2 = pipeline.execute(
        spec=spec,
        envelope=env,
        phase="W3",
        idempotency_key="idem-2",
        handler=_counted,
    )
    assert call_count == 1
    assert r1.cached is False
    assert r2.cached is True
    assert r2.output == r1.output

    # Rate limit exceeded on 3rd call in same minute
    with pytest.raises(RateLimitExceededError):
        pipeline.execute(
            spec=spec,
            envelope=env,
            phase="W3",
            idempotency_key="idem-3",
            handler=_counted,
        )

    # Guard denial, policy denial, and DLQ capture on handler error
    spec_high_rate = ToolSpec(
        name="ledger_ExpenseRows_commitBatch",
        server="ledger-db-mcp",
        backing_system="SRC-019",
        allowed_callers=("W3",),
        side_effect="write_reversible",
        rate_limit_per_minute=30,
        llm_callable=False,
    )
    p2 = ToolPipeline(policy_engine=policy_engine, audit_writer=ok_audit)
    with pytest.raises(GuardDeniedError):
        p2.execute(
            spec=spec_high_rate,
            envelope=env,
            phase="W3",
            idempotency_key="idem-g",
            handler=_counted,
            guard_fn=lambda: False,
        )
    with pytest.raises(PolicyDeniedError):
        p2.execute(
            spec=spec_high_rate,
            envelope=env,
            phase="W3",
            idempotency_key="idem-p",
            handler=_counted,
            policy_rule="allow_ledger_batch_commit",
            policy_input={
                "period_status": "CLOSED",
                "all_flagged_approved_by_owner": True,
                "subtotal_variance_mxn": 0,
            },
        )
    with pytest.raises(RuntimeError, match="transient db down"):
        p2.execute(
            spec=spec_high_rate,
            envelope=env,
            phase="W3",
            idempotency_key="idem-err",
            handler=lambda: (_ for _ in ()).throw(RuntimeError("transient db down")),
            max_retries=1,
        )
    assert len(p2.dead_letter_queue) == 1
    assert p2.dead_letter_queue[0]["idempotency_key"] == "idem-err"


def test_u0_zero_llm_and_a1_a2_zero_tools_gemini_4_neon_modality1() -> None:
    """Verify DP2/X17 (U0 zero LLM), DP5 (A1/A2 tools=[]), gemini-4-neon, and Modality 1."""
    from personal_finance_agent.agent import root_agent
    from personal_finance_agent.schemas.finance_models import (
        CategorizedMerchantsOutput,
        DraftInsightsBriefOutput,
    )
    from personal_finance_agent.units.u0_root_coordinator import PersonalFinanceRootCoordinator
    from personal_finance_agent.units.u4_insights_verifier import (
        EXECUTION_MODALITY as A2_MODALITY,
    )
    from personal_finance_agent.units.u4_insights_verifier import (
        build_a2_agent,
    )
    from personal_finance_agent.units.u6_merchant_quarantine import (
        EXECUTION_MODALITY as A1_MODALITY,
    )
    from personal_finance_agent.units.u6_merchant_quarantine import (
        A1AgentCard,
        build_a1_agent,
    )

    assert root_agent.has_llm is False
    assert PersonalFinanceRootCoordinator.has_llm is False
    assert PersonalFinanceRootCoordinator.llm_agents == ()

    a1 = build_a1_agent()
    assert a1.model == "gemini-4-neon"
    assert a1.tools == []
    assert a1.include_contents == "none"
    assert a1.output_schema is CategorizedMerchantsOutput
    assert getattr(a1, "code_executor", None) is None
    assert A1_MODALITY == "MODALITY_1_STRUCTURED_JSON_ONLY"
    assert A1AgentCard().active_tools == ()

    a2 = build_a2_agent()
    assert a2.model == "gemini-4-neon"
    assert a2.tools == []
    assert a2.include_contents == "none"
    assert a2.output_schema is DraftInsightsBriefOutput
    assert getattr(a2, "code_executor", None) is None
    assert A2_MODALITY == "MODALITY_1_STRUCTURED_JSON_ONLY"
