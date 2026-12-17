"""HMAC-SHA256 verified callback handlers for Gate 1 (T08) and Gate 2 (T18).

Enforces:
- Constant-time HMAC-SHA256 signature verification
- Sole owner principal verification (`Luis Alcantara`)
- Nonce replay protection and clock-skew bounds
- Durable session transition in SessionStore + zero-PII audit trail
- Rubber-stamp tripwire detection (Gate 1 < 3s or Gate 2 < 5s with >98% unchanged approvals)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import UTC, datetime
from statistics import median
from typing import Any, Literal

from pydantic import BaseModel

from personal_finance_agent.schemas.gate_models import (
    GateOneDecisionPayload,
    GateTwoDecisionPayload,
    PausedGateSession,
    RubberStampMetrics,
    SignedGateCallback,
)
from personal_finance_agent.schemas.tool_models import RuntimeEnvelope
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import CONTRACT_HASHES, DEFAULT_OWNER_NAME
from personal_finance_agent.shared.session_store import SessionStore

GATE1_RUBBER_STAMP_MAX_SECONDS = 3.0
GATE2_RUBBER_STAMP_MAX_SECONDS = 5.0
RUBBER_STAMP_UNCHANGED_RATIO = 0.98


class GateCallbackError(RuntimeError):
    """Raised fail-closed when a gate callback fails authentication, replay, or schema checks."""


def _canonical_signing_message(
    gate_id: str,
    session_key: str,
    principal: str,
    timestamp: str,
    nonce: str,
    payload_json: str,
) -> bytes:
    return "\n".join(
        [gate_id, session_key, principal, timestamp, nonce, payload_json]
    ).encode("utf-8")


def sign_gate_callback(
    *,
    gate_id: Literal["T08", "T18"],
    session_key: str,
    principal: str,
    payload: BaseModel | dict[str, Any],
    secret: str,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> SignedGateCallback:
    """Create an HMAC-SHA256 signed callback envelope for Gate 1 (`T08`) or Gate 2 (`T18`).

    Args:
        gate_id: Target gate identifier (`"T08"` or `"T18"`).
        session_key: Durable session key (`intake_id` for T08, `YYYY-MM` period for T18).
        principal: Authenticated human principal name signing the decision.
        payload: Pydantic decision model or JSON-serializable dictionary.
        secret: Shared HMAC-SHA256 signing secret (injected from Secret Manager in prod).
        timestamp: Optional ISO-8601 UTC signing timestamp (defaults to current UTC time).
        nonce: Optional single-use hex nonce (defaults to 16 random bytes hex).

    Returns:
        `SignedGateCallback` carrying canonical JSON payload and 64-char hex HMAC signature.

    Raises:
        GateCallbackError: When `secret` is empty.
    """
    if not secret:
        raise GateCallbackError("HMAC secret must be non-empty.")

    if isinstance(payload, BaseModel):
        payload_json = payload.model_dump_json()
    else:
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)

    ts = timestamp or datetime.now(UTC).isoformat()
    cb_nonce = nonce or secrets.token_hex(16)
    msg = _canonical_signing_message(gate_id, session_key, principal, ts, cb_nonce, payload_json)
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    return SignedGateCallback(
        gate_id=gate_id,
        session_key=session_key,
        principal=principal,
        timestamp=ts,
        nonce=cb_nonce,
        payload_json=payload_json,
        hmac_signature=sig,
    )


def verify_gate_callback(
    callback: SignedGateCallback,
    *,
    secret: str,
    expected_owner: str = DEFAULT_OWNER_NAME,
    seen_nonces: set[str] | None = None,
    max_clock_skew_seconds: int = 3600,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify HMAC signature, sole-owner principal, timestamp freshness, and nonce uniqueness.

    Args:
        callback: Incoming `SignedGateCallback` envelope to authenticate.
        secret: Expected HMAC-SHA256 signing secret.
        expected_owner: Sole authorized approver principal (default `"Luis Alcantara"`).
        seen_nonces: Optional mutable set of consumed nonces for replay protection.
        max_clock_skew_seconds: Maximum permitted difference in seconds from `now`.
        now: Optional UTC reference timestamp for deterministic testing.

    Returns:
        Parsed JSON object dictionary from `callback.payload_json`.

    Raises:
        GateCallbackError: Fail-closed on bad principal, expired timestamp, replay nonce,
            invalid HMAC signature, or malformed JSON payload.
    """
    if not secret:
        raise GateCallbackError("Missing HMAC secret (fail-closed).")

    if callback.principal != expected_owner:
        raise GateCallbackError(
            f"Unauthorized gate approver {callback.principal!r}; "
            f"sole authorized approver is {expected_owner!r}."
        )

    try:
        cb_dt = datetime.fromisoformat(callback.timestamp)
        if cb_dt.tzinfo is None:
            cb_dt = cb_dt.replace(tzinfo=UTC)
    except ValueError as exc:
        raise GateCallbackError(f"Invalid callback timestamp: {exc}") from exc

    ref_now = now or datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)
    if abs((ref_now - cb_dt).total_seconds()) > max_clock_skew_seconds:
        raise GateCallbackError("Callback timestamp outside allowed clock-skew window.")

    if seen_nonces is not None and callback.nonce in seen_nonces:
        raise GateCallbackError(f"Replay detected: nonce {callback.nonce!r} already used.")

    msg = _canonical_signing_message(
        callback.gate_id,
        callback.session_key,
        callback.principal,
        callback.timestamp,
        callback.nonce,
        callback.payload_json,
    )
    expected_sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, callback.hmac_signature):
        raise GateCallbackError("Invalid HMAC signature on gate callback (fail-closed).")

    try:
        parsed = json.loads(callback.payload_json)
    except json.JSONDecodeError as exc:
        raise GateCallbackError(f"Malformed callback payload JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise GateCallbackError("Callback payload JSON must be an object.")

    if seen_nonces is not None:
        seen_nonces.add(callback.nonce)

    return parsed


class GateCallbackHandler:
    """Stateful handler verifying and applying Gate 1 (T08) and Gate 2 (T18) callbacks."""

    def __init__(
        self,
        session_store: SessionStore,
        audit_writer: AuditWriter,
        *,
        hmac_secret: str,
        owner_name: str = DEFAULT_OWNER_NAME,
    ) -> None:
        """Initialize the stateful HMAC-verified gate callback handler.

        Args:
            session_store: Durable `SessionStore` holding paused T08/T18 gate sessions.
            audit_writer: Zero-PII `AuditWriter` recording gate resume outcomes.
            hmac_secret: Shared HMAC-SHA256 signing secret.
            owner_name: Sole authorized human approver principal (`"Luis Alcantara"`).
        """
        self.session_store = session_store
        self.audit_writer = audit_writer
        self.hmac_secret = hmac_secret
        self.owner_name = owner_name
        self._seen_nonces: set[str] = set()
        # (duration_seconds, unchanged_approval_bool)
        self._review_history: dict[Literal["T08", "T18"], list[tuple[float, bool]]] = {
            "T08": [],
            "T18": [],
        }

    def evaluate_rubber_stamp(self, gate_id: Literal["T08", "T18"]) -> RubberStampMetrics:
        """Compute rubber-stamp tripwire metrics for Gate 1 (`<3s`) or Gate 2 (`<5s`).

        Args:
            gate_id: Gate identifier (`"T08"` or `"T18"`) to evaluate.

        Returns:
            `RubberStampMetrics` indicating sample count, median review time, unchanged ratio,
            and whether the rubber-stamp calibration tripwire fired.
        """
        samples = self._review_history[gate_id]
        if not samples:
            return RubberStampMetrics(
                gate_id=gate_id,
                sample_count=0,
                median_review_seconds=0.0,
                unchanged_approval_ratio=0.0,
                tripwire_triggered=False,
                alert_message=None,
            )

        med_sec = float(median(d for d, _ in samples))
        unchanged_ratio = sum(1 for _, unchanged in samples if unchanged) / len(samples)
        threshold = (
            GATE1_RUBBER_STAMP_MAX_SECONDS
            if gate_id == "T08"
            else GATE2_RUBBER_STAMP_MAX_SECONDS
        )
        triggered = med_sec < threshold and unchanged_ratio > RUBBER_STAMP_UNCHANGED_RATIO
        alert = (
            f"Rubber-stamp tripwire triggered on {gate_id}: median review {med_sec:.2f}s "
            f"(< {threshold:.1f}s) with {unchanged_ratio * 100:.1f}% unchanged approvals."
            if triggered
            else None
        )
        return RubberStampMetrics(
            gate_id=gate_id,
            sample_count=len(samples),
            median_review_seconds=med_sec,
            unchanged_approval_ratio=unchanged_ratio,
            tripwire_triggered=triggered,
            alert_message=alert,
        )

    def resume_gate1(
        self,
        callback: SignedGateCallback,
        *,
        envelope: RuntimeEnvelope | None = None,
        now: datetime | None = None,
    ) -> tuple[PausedGateSession, GateOneDecisionPayload, RubberStampMetrics]:
        """Verify HMAC + owner identity and resume Gate 1 (`T08`) in `SessionStore`.

        Args:
            callback: Signed callback envelope targeting gate `"T08"`.
            envelope: Optional `RuntimeEnvelope` for audit correlation.
            now: Optional UTC timestamp override for deterministic testing.

        Returns:
            Tuple of `(updated_session, validated_decision, rubber_stamp_metrics)`.

        Raises:
            GateCallbackError: On wrong gate ID, failed auth/replay, or owner mismatch.
        """
        if callback.gate_id != "T08":
            raise GateCallbackError(f"Expected gate_id 'T08', got {callback.gate_id!r}")

        parsed = verify_gate_callback(
            callback,
            secret=self.hmac_secret,
            expected_owner=self.owner_name,
            seen_nonces=self._seen_nonces,
            now=now,
        )
        decision = GateOneDecisionPayload.model_validate(parsed)
        if decision.intake_id != callback.session_key:
            raise GateCallbackError("Gate 1 decision intake_id does not match session_key.")
        if decision.decided_by != self.owner_name:
            raise GateCallbackError(
                f"Gate 1 decided_by {decision.decided_by!r} must be {self.owner_name!r}."
            )

        all_rejected = all(item.decision == "reject" for item in decision.item_decisions)
        unchanged = all(item.decision == "approve" for item in decision.item_decisions)
        new_status: Literal["RESUMED_APPROVED", "RESUMED_REJECTED"] = (
            "RESUMED_REJECTED" if all_rejected else "RESUMED_APPROVED"
        )

        session = self.session_store.complete_session(
            callback.session_key,
            "T08",
            new_status=new_status,
            decision=decision.model_dump(mode="json"),
            resumed_at=now,
        )

        self._review_history["T08"].append((decision.review_duration_seconds, unchanged))
        metrics = self.evaluate_rubber_stamp("T08")

        env = envelope or RuntimeEnvelope(
            trace_id=session.trace_id,
            caller_unit="W2",
            contract_id="W2",
            contract_version_hash=CONTRACT_HASHES["W2"],
            id1_on_behalf_of=self.owner_name,
            id2_agent_identity="expense-entry-gate1-coordinator",
            intake_id=decision.intake_id,
        )
        self.audit_writer.write_outcome(
            env,
            action_name="gate1_T08_resume",
            phase="phase_2_expense_entry",
            outcome=new_status,
            metadata={
                "intake_id": decision.intake_id,
                "item_count": len(decision.item_decisions),
                "review_duration_seconds": decision.review_duration_seconds,
                "rubber_stamp_triggered": metrics.tripwire_triggered,
            },
        )
        return session, decision, metrics

    def resume_gate2(
        self,
        callback: SignedGateCallback,
        *,
        envelope: RuntimeEnvelope | None = None,
        now: datetime | None = None,
    ) -> tuple[PausedGateSession, GateTwoDecisionPayload, RubberStampMetrics]:
        """Verify HMAC + owner identity and resume Gate 2 (`T18`) in `SessionStore`.

        Args:
            callback: Signed callback envelope targeting gate `"T18"`.
            envelope: Optional `RuntimeEnvelope` for audit correlation.
            now: Optional UTC timestamp override for deterministic testing.

        Returns:
            Tuple of `(updated_session, validated_decision, rubber_stamp_metrics)`.

        Raises:
            GateCallbackError: On wrong gate ID, failed auth/replay, or owner mismatch.
        """
        if callback.gate_id != "T18":
            raise GateCallbackError(f"Expected gate_id 'T18', got {callback.gate_id!r}")

        parsed = verify_gate_callback(
            callback,
            secret=self.hmac_secret,
            expected_owner=self.owner_name,
            seen_nonces=self._seen_nonces,
            now=now,
        )
        decision = GateTwoDecisionPayload.model_validate(parsed)
        if decision.period != callback.session_key:
            raise GateCallbackError("Gate 2 decision period does not match session_key.")
        if decision.decided_by != self.owner_name:
            raise GateCallbackError(
                f"Gate 2 decided_by {decision.decided_by!r} must be {self.owner_name!r}."
            )

        new_status: Literal["RESUMED_APPROVED", "RESUMED_HELD_OPEN"] = (
            "RESUMED_HELD_OPEN" if decision.decision == "hold_open" else "RESUMED_APPROVED"
        )
        unchanged = decision.decision == "approve_close"

        session = self.session_store.complete_session(
            callback.session_key,
            "T18",
            new_status=new_status,
            decision=decision.model_dump(mode="json"),
            resumed_at=now,
        )

        self._review_history["T18"].append((decision.review_duration_seconds, unchanged))
        metrics = self.evaluate_rubber_stamp("T18")

        env = envelope or RuntimeEnvelope(
            trace_id=session.trace_id,
            caller_unit="W5",
            contract_id="W5",
            contract_version_hash=CONTRACT_HASHES["W5"],
            id1_on_behalf_of=self.owner_name,
            id2_agent_identity="period-review-close-controller",
            period=decision.period,
        )
        self.audit_writer.write_outcome(
            env,
            action_name="gate2_T18_resume",
            phase="phase_5_review_close",
            outcome=new_status,
            metadata={
                "period": decision.period,
                "decision": decision.decision,
                "budget_updates_count": len(decision.budget_updates),
                "review_duration_seconds": decision.review_duration_seconds,
                "rubber_stamp_triggered": metrics.tripwire_triggered,
            },
        )
        return session, decision, metrics
