"""Policy tests covering all 19 OPA Rego test cases, fail-closed outages, and Stage 6 parity."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from personal_finance_agent.guards.policy_engine import (
    POLICY_RULES,
    PolicyEngine,
    PolicyEvaluationError,
)
from personal_finance_agent.shared.config import CONTRACT_HASHES

POLICIES_DIR = (
    Path(__file__).resolve().parent.parent.parent / "src" / "personal_finance_agent" / "policies"
)


# Exact 19 allow/deny test cases from policies/finance_governance_test.rego
OPA_19_TEST_CASES: list[tuple[str, str, dict[str, Any], bool]] = [
    # 1-2: W1 locked statement alert
    (
        "test_allow_locked_statement_alert_owner",
        "allow_locked_statement_alert",
        {
            "is_password_protected": True,
            "recipient": "Luis Alcantara",
            "contains_password_or_pii": False,
        },
        True,
    ),
    (
        "test_deny_locked_statement_alert_with_pii",
        "allow_locked_statement_alert",
        {
            "is_password_protected": True,
            "recipient": "Luis Alcantara",
            "contains_password_or_pii": True,
        },
        False,
    ),
    # 3-5: W2 routine expense commit
    (
        "test_allow_routine_expense_within_mxn_cap",
        "allow_routine_expense_commit",
        {
            "currency": "MXN",
            "amount_mxn": 2500,
            "confidence": 0.92,
            "is_anomaly": False,
            "go_live_gate_all_new": False,
        },
        True,
    ),
    (
        "test_deny_routine_expense_over_mxn_10000",
        "allow_routine_expense_commit",
        {
            "currency": "MXN",
            "amount_mxn": 12000,
            "confidence": 0.95,
            "is_anomaly": False,
            "go_live_gate_all_new": False,
        },
        False,
    ),
    (
        "test_deny_routine_expense_low_confidence",
        "allow_routine_expense_commit",
        {
            "currency": "MXN",
            "amount_mxn": 500,
            "confidence": 0.72,
            "is_anomaly": False,
            "go_live_gate_all_new": False,
        },
        False,
    ),
    # 6-7: W2 Gate 1 reminder
    (
        "test_allow_gate_one_reminder_after_24h",
        "allow_gate_one_reminder",
        {
            "pending_hours": 24,
            "recipient": "Luis Alcantara",
            "mutates_gate_state": False,
        },
        True,
    ),
    (
        "test_deny_gate_one_reminder_mutating_gate",
        "allow_gate_one_reminder",
        {
            "pending_hours": 24,
            "recipient": "Luis Alcantara",
            "mutates_gate_state": True,
        },
        False,
    ),
    # 8-9: W3 ledger batch commit
    (
        "test_allow_ledger_batch_commit_open_period",
        "allow_ledger_batch_commit",
        {
            "period_status": "OPEN",
            "all_flagged_approved_by_owner": True,
            "subtotal_variance_mxn": 0,
        },
        True,
    ),
    (
        "test_deny_ledger_batch_commit_closed_period",
        "allow_ledger_batch_commit",
        {
            "period_status": "CLOSED",
            "all_flagged_approved_by_owner": True,
            "subtotal_variance_mxn": 0,
        },
        False,
    ),
    # 10-11: W3 spreadsheet sync
    (
        "test_allow_spreadsheet_sync_valid",
        "allow_spreadsheet_sync",
        {
            "target_workbook_authorized": True,
            "preserves_user_notes": True,
            "totals_match_ledger": True,
        },
        True,
    ),
    (
        "test_deny_spreadsheet_sync_mismatch",
        "allow_spreadsheet_sync",
        {
            "target_workbook_authorized": True,
            "preserves_user_notes": True,
            "totals_match_ledger": False,
        },
        False,
    ),
    # 12-13: W3 memory pattern write
    (
        "test_allow_memory_pattern_write_clean",
        "allow_memory_pattern_write",
        {
            "pii_clean": True,
            "retention_months": 24,
        },
        True,
    ),
    (
        "test_deny_memory_pattern_write_with_pii",
        "allow_memory_pattern_write",
        {
            "pii_clean": False,
            "retention_months": 24,
        },
        False,
    ),
    # 14-15: W4 insights brief delivery
    (
        "test_allow_insights_brief_delivery_verified",
        "allow_insights_brief_delivery",
        {
            "passed_policy": True,
            "numeric_parity_verified": True,
            "prohibited_advice_detected": False,
            "pii_clean": True,
            "recipient": "Luis Alcantara",
        },
        True,
    ),
    (
        "test_deny_insights_brief_delivery_unverified",
        "allow_insights_brief_delivery",
        {
            "passed_policy": False,
            "numeric_parity_verified": True,
            "prohibited_advice_detected": True,
            "pii_clean": True,
            "recipient": "Luis Alcantara",
        },
        False,
    ),
    # 16-17: W5 Gate 2 reminder
    (
        "test_allow_gate_two_reminder_after_24h",
        "allow_gate_two_reminder",
        {
            "pending_hours": 24,
            "recipient": "Luis Alcantara",
            "mutates_period_status": False,
        },
        True,
    ),
    (
        "test_deny_gate_two_reminder_closing_period",
        "allow_gate_two_reminder",
        {
            "pending_hours": 24,
            "recipient": "Luis Alcantara",
            "mutates_period_status": True,
        },
        False,
    ),
    # 18-19: W5 period close lock
    (
        "test_allow_period_close_lock_signed",
        "allow_period_close_lock",
        {
            "close_approved": True,
            "approved_by": "Luis Alcantara",
            "has_valid_gate2_timestamp": True,
            "deletes_drive_statements": False,
        },
        True,
    ),
    (
        "test_deny_period_close_lock_without_approval",
        "allow_period_close_lock",
        {
            "close_approved": False,
            "approved_by": "Luis Alcantara",
            "has_valid_gate2_timestamp": False,
            "deletes_drive_statements": False,
        },
        False,
    ),
]


def test_policy_engine_registers_exact_9_opa_rules() -> None:
    assert len(POLICY_RULES) == 9
    assert len(OPA_19_TEST_CASES) == 19


@pytest.mark.parametrize(
    ("case_name", "rule_name", "policy_input", "expected_allowed"),
    OPA_19_TEST_CASES,
    ids=[c[0] for c in OPA_19_TEST_CASES],
)
def test_opa_19_cases_in_python_policy_engine(
    policy_engine: PolicyEngine,
    case_name: str,
    rule_name: str,
    policy_input: dict[str, Any],
    expected_allowed: bool,
) -> None:
    decision = policy_engine.evaluate(rule_name, policy_input)
    assert decision.allowed is expected_allowed, (
        f"Mismatch on {case_name}: expected {expected_allowed}, got {decision}"
    )
    assert decision.engine == "embedded_rego_mirror"


def test_opa_rules_boundary_edges(policy_engine: PolicyEngine) -> None:
    # Exact boundary MXN 10,000 and 0.85 confidence allowed when non-anomalous & post-go-live
    assert (
        policy_engine.evaluate(
            "allow_routine_expense_commit",
            {
                "currency": "MXN",
                "amount_mxn": 10000,
                "confidence": 0.85,
                "is_anomaly": False,
                "go_live_gate_all_new": False,
            },
        ).allowed
        is True
    )
    # MXN 10,000.01 denied
    assert (
        policy_engine.evaluate(
            "allow_routine_expense_commit",
            {
                "currency": "MXN",
                "amount_mxn": "10000.01",
                "confidence": 0.99,
                "is_anomaly": False,
                "go_live_gate_all_new": False,
            },
        ).allowed
        is False
    )
    # go_live_gate_all_new=True forces Gate 1 review
    assert (
        policy_engine.evaluate(
            "allow_routine_expense_commit",
            {
                "currency": "MXN",
                "amount_mxn": 100,
                "confidence": 0.99,
                "is_anomaly": False,
                "go_live_gate_all_new": True,
            },
        ).allowed
        is False
    )
    # Memory retention > 24 months denied
    assert (
        policy_engine.evaluate(
            "allow_memory_pattern_write",
            {"pii_clean": True, "retention_months": 25},
        ).allowed
        is False
    )
    # Period close deleting Drive statements denied
    assert (
        policy_engine.evaluate(
            "allow_period_close_lock",
            {
                "close_approved": True,
                "approved_by": "Luis Alcantara",
                "has_valid_gate2_timestamp": True,
                "deletes_drive_statements": True,
            },
        ).allowed
        is False
    )


def test_policy_engine_fails_closed_on_unknown_rule_and_sidecar_outage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = PolicyEngine()
    unknown = engine.evaluate("non_existent_rule", {})
    assert unknown.allowed is False
    assert unknown.engine == "embedded_fail_closed"

    with pytest.raises(PolicyEvaluationError):
        engine.evaluate("non_existent_rule", {}, raise_on_deny=True)

    # Simulate OPA sidecar connection outage -> MUST fail closed (never allow)
    sidecar_engine = PolicyEngine(
        opa_sidecar_url="http://127.0.0.1:9999/v1/data/finance/governance"
    )

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise httpx.ConnectError("simulated sidecar outage")

    monkeypatch.setattr(httpx.Client, "post", _boom)

    outage_decision = sidecar_engine.evaluate(
        "allow_locked_statement_alert",
        {
            "is_password_protected": True,
            "recipient": "Luis Alcantara",
            "contains_password_or_pii": False,
        },
    )
    assert outage_decision.allowed is False
    assert outage_decision.engine == "opa_sidecar_fail_closed"

    # Simulate malformed OPA sidecar response (non-bool result) -> MUST fail closed
    class _MalformedResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {"result": "not-a-bool"}

    monkeypatch.setattr(httpx.Client, "post", lambda *a, **kw: _MalformedResp())
    malformed = sidecar_engine.evaluate("allow_locked_statement_alert", {})
    assert malformed.allowed is False
    assert malformed.engine == "opa_sidecar_fail_closed"


def test_rego_files_present_and_optionally_verified_by_opa_cli() -> None:
    rego_file = POLICIES_DIR / "finance_governance.rego"
    rego_test_file = POLICIES_DIR / "finance_governance_test.rego"
    assert rego_file.is_file()
    assert rego_test_file.is_file()

    rego_src = rego_file.read_text(encoding="utf-8")
    for rule_name in POLICY_RULES:
        assert f"default {rule_name} := false" in rego_src

    rego_test_src = rego_test_file.read_text(encoding="utf-8")
    for case_name, _, _, _ in OPA_19_TEST_CASES:
        assert f"{case_name} if" in rego_test_src

    opa_bin = shutil.which("opa")
    if opa_bin:
        proc = subprocess.run(  # noqa: S603
            [opa_bin, "test", "-v", str(POLICIES_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"opa test failed:\n{proc.stdout}\n{proc.stderr}"
        assert "PASS: 19/19" in proc.stdout


def test_stage6_semantic_policies_fail_closed_and_contract_parity() -> None:
    """Verify Stage 6 FC-01 remediation: on_enforcer_failure=fail_closed & A1/A2 parity."""
    sem_path = POLICIES_DIR / "semantic_policies.yaml"
    assert sem_path.is_file()
    data = yaml.safe_load(sem_path.read_text(encoding="utf-8"))

    assert data["defaults"]["on_enforcer_failure"] == "fail_closed"
    assert data["defaults"]["mode"] == "enforce"
    assert data["defaults"]["cmek_required"] is True
    assert data["defaults"]["hosting_region"] == "us-central1"

    assert data["pii_redaction"]["ingress_remote_agents"]["on_enforcer_failure"] == "fail_closed"
    assert data["pii_redaction"]["egress_all_llm_agents"]["on_enforcer_failure"] == "fail_closed"
    assert data["prompt_shield"]["on_enforcer_failure"] == "fail_closed"

    entries = {e["contract_id"]: e for e in data["semantic_governance_policies"]}
    assert set(entries.keys()) == {"A1", "A2"}

    assert entries["A1"]["contract_hash"] == CONTRACT_HASHES["A1"] == "7402751095ba3d04"
    assert entries["A1"]["enforcement"] == "ENFORCE_FAIL_CLOSED"
    assert entries["A1"]["on_enforcer_failure"] == "fail_closed"
    assert entries["A1"]["active_tools"] == []

    assert entries["A2"]["contract_hash"] == CONTRACT_HASHES["A2"] == "f46bd0813f84a3bd"
    assert entries["A2"]["enforcement"] == "ENFORCE_FAIL_CLOSED"
    assert entries["A2"]["on_enforcer_failure"] == "fail_closed"
    assert entries["A2"]["active_tools"] == []
