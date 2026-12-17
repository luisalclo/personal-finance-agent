"""Deterministic Python mirror of all 9 OPA rules in finance_governance.rego.

Supports optional HTTP delegation to an OPA sidecar (PFA_OPA_SIDECAR_URL)
with strict fail-closed semantics on network error, timeout, 5xx, malformed
response, or unknown policy rule.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx

MXN_REVIEW_THRESHOLD = Decimal("10000")
MIN_CATEGORY_CONFIDENCE = 0.85
EXTRACT_RETENTION_MONTHS = 24
OWNER_NAME = "Luis Alcantara"


class PolicyEvaluationError(RuntimeError):
    """Raised fail-closed when a policy denies an action or the policy engine fails."""


@dataclass(frozen=True)
class PolicyDecision:
    """Structured result of evaluating a governance policy rule."""

    rule: str
    allowed: bool
    engine: str
    reason: str


def _as_decimal(value: Any) -> Decimal | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, Decimal):
        return value
    if isinstance(value, (int, float, str)):
        try:
            return Decimal(str(value))
        except InvalidOperation:
            return None
    return None


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float, Decimal)):
        return float(value)
    return None


def _rule_allow_locked_statement_alert(inp: dict[str, Any]) -> bool:
    return (
        inp.get("is_password_protected") is True
        and inp.get("recipient") == OWNER_NAME
        and inp.get("contains_password_or_pii") is False
    )


def _rule_allow_routine_expense_commit(inp: dict[str, Any]) -> bool:
    amount = _as_decimal(inp.get("amount_mxn"))
    confidence = _as_float(inp.get("confidence"))
    if amount is None or confidence is None:
        return False
    return (
        inp.get("currency") == "MXN"
        and amount <= MXN_REVIEW_THRESHOLD
        and confidence >= MIN_CATEGORY_CONFIDENCE
        and inp.get("is_anomaly") is False
        and inp.get("go_live_gate_all_new") is False
    )


def _rule_allow_gate_one_reminder(inp: dict[str, Any]) -> bool:
    pending_hours = _as_float(inp.get("pending_hours"))
    if pending_hours is None:
        return False
    return (
        pending_hours >= 24
        and inp.get("recipient") == OWNER_NAME
        and inp.get("mutates_gate_state") is False
    )


def _rule_allow_ledger_batch_commit(inp: dict[str, Any]) -> bool:
    variance = _as_decimal(inp.get("subtotal_variance_mxn"))
    if variance is None:
        return False
    return (
        inp.get("period_status") == "OPEN"
        and inp.get("all_flagged_approved_by_owner") is True
        and variance == Decimal("0")
    )


def _rule_allow_spreadsheet_sync(inp: dict[str, Any]) -> bool:
    return (
        inp.get("target_workbook_authorized") is True
        and inp.get("preserves_user_notes") is True
        and inp.get("totals_match_ledger") is True
    )


def _rule_allow_memory_pattern_write(inp: dict[str, Any]) -> bool:
    retention = _as_float(inp.get("retention_months"))
    if retention is None:
        return False
    return inp.get("pii_clean") is True and retention <= EXTRACT_RETENTION_MONTHS


def _rule_allow_insights_brief_delivery(inp: dict[str, Any]) -> bool:
    return (
        inp.get("passed_policy") is True
        and inp.get("numeric_parity_verified") is True
        and inp.get("prohibited_advice_detected") is False
        and inp.get("pii_clean") is True
        and inp.get("recipient") == OWNER_NAME
    )


def _rule_allow_gate_two_reminder(inp: dict[str, Any]) -> bool:
    pending_hours = _as_float(inp.get("pending_hours"))
    if pending_hours is None:
        return False
    return (
        pending_hours >= 24
        and inp.get("recipient") == OWNER_NAME
        and inp.get("mutates_period_status") is False
    )


def _rule_allow_period_close_lock(inp: dict[str, Any]) -> bool:
    return (
        inp.get("close_approved") is True
        and inp.get("approved_by") == OWNER_NAME
        and inp.get("has_valid_gate2_timestamp") is True
        and inp.get("deletes_drive_statements") is False
    )


POLICY_RULES: dict[str, Callable[[dict[str, Any]], bool]] = {
    "allow_locked_statement_alert": _rule_allow_locked_statement_alert,
    "allow_routine_expense_commit": _rule_allow_routine_expense_commit,
    "allow_gate_one_reminder": _rule_allow_gate_one_reminder,
    "allow_ledger_batch_commit": _rule_allow_ledger_batch_commit,
    "allow_spreadsheet_sync": _rule_allow_spreadsheet_sync,
    "allow_memory_pattern_write": _rule_allow_memory_pattern_write,
    "allow_insights_brief_delivery": _rule_allow_insights_brief_delivery,
    "allow_gate_two_reminder": _rule_allow_gate_two_reminder,
    "allow_period_close_lock": _rule_allow_period_close_lock,
}


def _encode_json_exact(value: Any) -> str:
    """Serialize payload to JSON preserving exact Decimal numbers (zero float conversion)."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"Non-finite Decimal cannot be serialized to JSON: {value!r}")
        return format(value, "f")
    if isinstance(value, (int, float)):
        return json.dumps(value, allow_nan=False)
    if isinstance(value, dict):
        parts: list[str] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be strings, got {type(k).__name__}")
            parts.append(f"{json.dumps(k, ensure_ascii=False)}:{_encode_json_exact(v)}")
        return "{" + ",".join(parts) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode_json_exact(item) for item in value) + "]"
    raise TypeError(f"Unsupported type for exact JSON serialization: {type(value).__name__}")


class PolicyEngine:
    """Fail-closed governance policy evaluator (embedded Rego mirror + optional OPA sidecar)."""

    def __init__(
        self,
        opa_sidecar_url: str | None = None,
        timeout_seconds: float = 3.0,
    ) -> None:
        """Initialize the fail-closed governance policy engine.

        Args:
            opa_sidecar_url: Optional base URL for an external OPA sidecar
                (e.g., `http://127.0.0.1:8181/v1/data/finance/governance`). When unset,
                uses the embedded deterministic Python mirror of `finance_governance.rego`.
            timeout_seconds: HTTP request timeout in seconds for OPA sidecar calls.
        """
        self.opa_sidecar_url = opa_sidecar_url.rstrip("/") if opa_sidecar_url else None
        self.timeout_seconds = timeout_seconds

    def evaluate(
        self,
        rule_name: str,
        policy_input: dict[str, Any],
        *,
        raise_on_deny: bool = False,
    ) -> PolicyDecision:
        """Evaluate one of the 9 governance policy rules fail-closed.

        If `opa_sidecar_url` is configured, delegates to the OPA HTTP API and fails
        closed on any network/HTTP/schema error (never falls back to allow).
        Otherwise evaluates the exact deterministic Python mirror of the 9 Rego rules.

        Args:
            rule_name: Exact Rego rule name in `POLICY_RULES` (e.g., `allow_ledger_batch_commit`).
            policy_input: Structured policy input dictionary matching the Rego rule schema.
            raise_on_deny: When True, raises `PolicyEvaluationError` if the decision is denied.

        Returns:
            PolicyDecision with boolean verdict, engine identifier, and reason string.

        Raises:
            PolicyEvaluationError: When `raise_on_deny=True` and the policy evaluates to False.
        """
        if rule_name not in POLICY_RULES:
            decision = PolicyDecision(
                rule=rule_name,
                allowed=False,
                engine="embedded_fail_closed",
                reason=f"Unknown policy rule: {rule_name!r}",
            )
            if raise_on_deny:
                raise PolicyEvaluationError(decision.reason)
            return decision

        if self.opa_sidecar_url:
            decision = self._evaluate_via_sidecar(rule_name, policy_input)
        else:
            try:
                allowed = bool(POLICY_RULES[rule_name](policy_input))
                decision = PolicyDecision(
                    rule=rule_name,
                    allowed=allowed,
                    engine="embedded_rego_mirror",
                    reason="allowed" if allowed else f"Policy {rule_name} denied input",
                )
            except Exception as exc:  # noqa: BLE001 — fail-closed on any evaluation error
                decision = PolicyDecision(
                    rule=rule_name,
                    allowed=False,
                    engine="embedded_fail_closed",
                    reason=f"Policy evaluation exception (fail-closed): {exc}",
                )

        if raise_on_deny and not decision.allowed:
            raise PolicyEvaluationError(decision.reason)
        return decision

    def _evaluate_via_sidecar(
        self, rule_name: str, policy_input: dict[str, Any]
    ) -> PolicyDecision:
        url = f"{self.opa_sidecar_url}/{rule_name}"
        try:
            body_bytes = _encode_json_exact({"input": policy_input}).encode("utf-8")
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(
                    url,
                    content=body_bytes,
                    headers={"Content-Type": "application/json"},
                )
                resp.raise_for_status()
                body = resp.json()
            result = body.get("result")
            if not isinstance(result, bool):
                return PolicyDecision(
                    rule=rule_name,
                    allowed=False,
                    engine="opa_sidecar_fail_closed",
                    reason=(
                        f"Malformed OPA sidecar response for {rule_name}: "
                        "missing boolean result"
                    ),
                )
            return PolicyDecision(
                rule=rule_name,
                allowed=result,
                engine="opa_sidecar",
                reason="allowed" if result else f"OPA sidecar denied {rule_name}",
            )
        except Exception as exc:  # noqa: BLE001 — strict fail-closed on sidecar errors
            return PolicyDecision(
                rule=rule_name,
                allowed=False,
                engine="opa_sidecar_fail_closed",
                reason=f"OPA sidecar error (fail-closed): {exc}",
            )
