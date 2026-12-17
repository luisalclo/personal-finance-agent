"""Personal Notification Portal adapter (SRC-021).

Handles:
- Locked PDF alerts (`T03`, filename + intake_id only, zero passwords/PII)
- Gate 1 24h non-blocking reminders (`T09`, `gate_mutated=False`)
- Verified insights brief delivery (`T17`, strictly after `passed_policy=True`)
- Gate 2 24h non-blocking reminders (`T19`, `period_mutated=False`)
- Owner-only pending approval queue strictly for Luis Alcantara
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from personal_finance_agent.guards.guards import (
    OWNER_NAME,
    guard_a2_non_advisory_and_parity,
    guard_insights_delivery_verified,
    guard_locked_alert_recipient,
)
from personal_finance_agent.guards.pii_scrubber import assert_zero_pii, contains_pii
from personal_finance_agent.schemas.finance_models import DraftInsightsBriefOutput
from personal_finance_agent.schemas.tool_models import (
    BriefDeliveryReceipt,
    CloseReminderReceipt,
    LockedFileAlert,
    ReminderDispatchRecord,
)


class PortalDeliveryError(RuntimeError):
    """Raised fail-closed when an outbound portal notification violates policy or ownership."""


_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:password|passwd|pwd|pass)\s*[:=]\s*\S+"
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _deterministic_id(prefix: str, key: str) -> str:
    return f"{prefix}_{hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]}"


@runtime_checkable
class PortalStoreProtocol(Protocol):
    """Storage/delivery interface for Personal Notification Portal (SRC-021)."""

    def notify_locked_pdf(
        self, *, intake_id: str, file_name: str, recipient: str = OWNER_NAME
    ) -> LockedFileAlert: ...
    def notify_gate1_reminder(
        self, *, intake_id: str, pending_count: int, recipient: str = OWNER_NAME
    ) -> ReminderDispatchRecord: ...
    def deliver_insights_brief(
        self,
        *,
        period: str,
        passed_policy: bool,
        brief_payload: DraftInsightsBriefOutput,
        recipient: str = OWNER_NAME,
    ) -> BriefDeliveryReceipt: ...
    def notify_gate2_reminder(
        self, *, period: str, gate_id: Literal["T18"] = "T18", recipient: str = OWNER_NAME
    ) -> CloseReminderReceipt: ...
    def enqueue_pending_approval(
        self,
        *,
        gate_id: Literal["T08", "T18"],
        key: str,
        payload: dict[str, Any],
        recipient: str = OWNER_NAME,
    ) -> dict[str, Any]: ...
    def list_pending_approvals(
        self, gate_id: Literal["T08", "T18"] | None = None
    ) -> list[dict[str, Any]]: ...
    def resolve_pending_approval(
        self, *, gate_id: Literal["T08", "T18"], key: str, decision: str
    ) -> bool: ...


class LocalPortalStore:
    """Deterministic local/in-memory Personal Notification Portal with optional JSONL log."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._log_path = Path(log_path) if log_path is not None else None
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._locked_alerts: dict[str, LockedFileAlert] = {}
        self._gate1_reminders: dict[str, ReminderDispatchRecord] = {}
        self._gate2_reminders: dict[str, CloseReminderReceipt] = {}
        self._delivered_briefs: dict[
            str, tuple[BriefDeliveryReceipt, DraftInsightsBriefOutput]
        ] = {}
        self._pending_approvals: dict[tuple[str, str], dict[str, Any]] = {}

    def _assert_owner(self, recipient: str) -> None:
        if recipient != OWNER_NAME:
            raise PortalDeliveryError(
                f"Portal notifications are restricted strictly to {OWNER_NAME!r}; "
                f"got {recipient!r}."
            )

    def _append_log(self, event_type: str, payload: dict[str, Any]) -> None:
        serialized = json.dumps({"event_type": event_type, "payload": payload}, sort_keys=True)
        assert_zero_pii(serialized, context=f"portal.{event_type}")
        if self._log_path is not None:
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(serialized + "\n")

    def notify_locked_pdf(
        self, *, intake_id: str, file_name: str, recipient: str = OWNER_NAME
    ) -> LockedFileAlert:
        """Deliver filename-only alert for a password-protected PDF (zero passwords/PII)."""
        self._assert_owner(recipient)
        has_pii = contains_pii(file_name) or (
            _CREDENTIAL_ASSIGNMENT_RE.search(file_name) is not None
        )
        if not guard_locked_alert_recipient(recipient, has_pii):
            raise PortalDeliveryError(
                "W1-B1 violation: locked PDF alert rejected "
                "(recipient mismatch or PII/password present)."
            )

        with self._lock:
            if intake_id in self._locked_alerts:
                return self._locked_alerts[intake_id]

            alert = LockedFileAlert(
                alert_id=_deterministic_id("lck", f"{intake_id}:{file_name}"),
                intake_id=intake_id,
                file_name=file_name,
                recipient=recipient,
                status="PAUSED_LOCKED_PDF",
                sent_at=_utc_now_iso(),
            )
            self._append_log("locked_pdf_alert", alert.model_dump(mode="json"))
            self._locked_alerts[intake_id] = alert
            return alert

    def notify_gate1_reminder(
        self, *, intake_id: str, pending_count: int, recipient: str = OWNER_NAME
    ) -> ReminderDispatchRecord:
        """Send non-blocking 24h Gate 1 reminder without mutating gate state."""
        self._assert_owner(recipient)
        if pending_count < 1:
            raise PortalDeliveryError("pending_count must be >= 1 for Gate 1 reminder.")

        with self._lock:
            if intake_id in self._gate1_reminders:
                return self._gate1_reminders[intake_id]

            record = ReminderDispatchRecord(
                reminder_id=_deterministic_id("g1r", f"{intake_id}:{pending_count}"),
                intake_id=intake_id,
                gate_id="T08",
                pending_count=pending_count,
                recipient=recipient,
                sent_at=_utc_now_iso(),
                gate_mutated=False,
            )
            self._append_log("gate1_reminder", record.model_dump(mode="json"))
            self._gate1_reminders[intake_id] = record
            return record

    def deliver_insights_brief(
        self,
        *,
        period: str,
        passed_policy: bool,
        brief_payload: DraftInsightsBriefOutput,
        recipient: str = OWNER_NAME,
    ) -> BriefDeliveryReceipt:
        """Deliver policy-verified insights brief strictly to Luis Alcantara."""
        self._assert_owner(recipient)
        if not guard_insights_delivery_verified(passed_policy, recipient):
            raise PortalDeliveryError(
                "W4-B1 violation: cannot deliver unverified insights brief "
                "(passed_policy must be True)."
            )

        brief_json = brief_payload.model_dump_json()
        assert_zero_pii(brief_json, context="portal.insights_brief")
        if not guard_a2_non_advisory_and_parity(brief_json, parity_verified=passed_policy):
            raise PortalDeliveryError(
                "A2-B1 violation: prohibited regulated financial/tax/legal advice "
                "detected in brief."
            )

        with self._lock:
            if period in self._delivered_briefs:
                return self._delivered_briefs[period][0]

            receipt = BriefDeliveryReceipt(
                delivery_id=_deterministic_id("brf", f"{period}:{brief_payload.period}"),
                period=period,
                recipient=recipient,
                passed_policy=True,
                delivered_at=_utc_now_iso(),
            )
            self._append_log(
                "insights_brief_delivered",
                {
                    "receipt": receipt.model_dump(mode="json"),
                    "brief_period": brief_payload.period,
                    "recommendations_count": len(brief_payload.recommendations),
                    "anomalies_count": len(brief_payload.anomalies),
                },
            )
            self._delivered_briefs[period] = (receipt, brief_payload)
            return receipt

    def notify_gate2_reminder(
        self,
        *,
        period: str,
        gate_id: Literal["T18"] = "T18",
        recipient: str = OWNER_NAME,
    ) -> CloseReminderReceipt:
        """Send non-blocking 24h Gate 2 reminder without mutating period status."""
        self._assert_owner(recipient)

        with self._lock:
            if period in self._gate2_reminders:
                return self._gate2_reminders[period]

            receipt = CloseReminderReceipt(
                reminder_id=_deterministic_id("g2r", f"{period}:{gate_id}"),
                period=period,
                gate_id=gate_id,
                recipient=recipient,
                sent_at=_utc_now_iso(),
                period_mutated=False,
            )
            self._append_log("gate2_reminder", receipt.model_dump(mode="json"))
            self._gate2_reminders[period] = receipt
            return receipt

    def enqueue_pending_approval(
        self,
        *,
        gate_id: Literal["T08", "T18"],
        key: str,
        payload: dict[str, Any],
        recipient: str = OWNER_NAME,
    ) -> dict[str, Any]:
        """Add a Gate 1 or Gate 2 pending approval card strictly for Luis Alcantara."""
        self._assert_owner(recipient)
        serialized = json.dumps(payload, sort_keys=True, default=str)
        assert_zero_pii(serialized, context=f"portal.approval_queue.{gate_id}")

        record = {
            "gate_id": gate_id,
            "key": key,
            "recipient": recipient,
            "status": "PENDING",
            "created_at": _utc_now_iso(),
            "payload": payload,
        }
        with self._lock:
            self._pending_approvals[(gate_id, key)] = record
            self._append_log(
                "pending_approval_enqueued",
                {"gate_id": gate_id, "key": key, "recipient": recipient},
            )
        return record

    def list_pending_approvals(
        self, gate_id: Literal["T08", "T18"] | None = None
    ) -> list[dict[str, Any]]:
        """List currently pending owner approvals."""
        with self._lock:
            return [
                dict(rec)
                for (gid, _), rec in self._pending_approvals.items()
                if rec["status"] == "PENDING" and (gate_id is None or gid == gate_id)
            ]

    def resolve_pending_approval(
        self, *, gate_id: Literal["T08", "T18"], key: str, decision: str
    ) -> bool:
        """Mark a pending approval as resolved after Luis Alcantara submits a signed decision."""
        with self._lock:
            rec = self._pending_approvals.get((gate_id, key))
            if rec is None:
                return False
            rec["status"] = "RESOLVED"
            rec["decision"] = decision
            rec["resolved_at"] = _utc_now_iso()
            self._append_log(
                "pending_approval_resolved",
                {"gate_id": gate_id, "key": key, "decision": decision},
            )
            return True

    @property
    def locked_alerts(self) -> list[LockedFileAlert]:
        with self._lock:
            return list(self._locked_alerts.values())

    @property
    def gate1_reminders(self) -> list[ReminderDispatchRecord]:
        with self._lock:
            return list(self._gate1_reminders.values())

    @property
    def gate2_reminders(self) -> list[CloseReminderReceipt]:
        with self._lock:
            return list(self._gate2_reminders.values())

    @property
    def delivered_briefs(
        self,
    ) -> list[tuple[BriefDeliveryReceipt, DraftInsightsBriefOutput]]:
        with self._lock:
            return list(self._delivered_briefs.values())


class PersonalPortalHTTPAdapter(LocalPortalStore):
    """Production Personal Notification Portal HTTP/API-key adapter (SRC-021).

    Wraps the local fail-closed validation and dispatches signed HTTPS payloads
    strictly to the owner's configured portal endpoint when `base_url` and
    `api_key` (injected from Secret Manager) are configured.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        log_path: str | Path | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        if not base_url or not api_key:
            raise ValueError("base_url and api_key are required for PersonalPortalHTTPAdapter.")
        super().__init__(log_path=log_path)
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout_s = timeout_s

    def _post_event(self, endpoint: str, body: dict[str, Any]) -> None:
        import httpx

        resp = httpx.post(
            f"{self._base_url}/{endpoint.lstrip('/')}",
            json=body,
            headers={"Authorization": f"Bearer {self._api_key}"},
            timeout=self._timeout_s,
        )
        resp.raise_for_status()

    def notify_locked_pdf(
        self, *, intake_id: str, file_name: str, recipient: str = OWNER_NAME
    ) -> LockedFileAlert:
        already_sent = intake_id in self._locked_alerts
        alert = super().notify_locked_pdf(
            intake_id=intake_id, file_name=file_name, recipient=recipient
        )
        if not already_sent:
            self._post_event("/alerts/locked-pdf", alert.model_dump(mode="json"))
        return alert

    def notify_gate1_reminder(
        self, *, intake_id: str, pending_count: int, recipient: str = OWNER_NAME
    ) -> ReminderDispatchRecord:
        already_sent = intake_id in self._gate1_reminders
        record = super().notify_gate1_reminder(
            intake_id=intake_id, pending_count=pending_count, recipient=recipient
        )
        if not already_sent:
            self._post_event("/reminders/gate1", record.model_dump(mode="json"))
        return record

    def deliver_insights_brief(
        self,
        *,
        period: str,
        passed_policy: bool,
        brief_payload: DraftInsightsBriefOutput,
        recipient: str = OWNER_NAME,
    ) -> BriefDeliveryReceipt:
        already_sent = period in self._delivered_briefs
        receipt = super().deliver_insights_brief(
            period=period,
            passed_policy=passed_policy,
            brief_payload=brief_payload,
            recipient=recipient,
        )
        if not already_sent:
            self._post_event(
                "/reports/insights-brief",
                {
                    "receipt": receipt.model_dump(mode="json"),
                    "brief": brief_payload.model_dump(mode="json"),
                },
            )
        return receipt

    def notify_gate2_reminder(
        self,
        *,
        period: str,
        gate_id: Literal["T18"] = "T18",
        recipient: str = OWNER_NAME,
    ) -> CloseReminderReceipt:
        already_sent = period in self._gate2_reminders
        receipt = super().notify_gate2_reminder(period=period, gate_id=gate_id, recipient=recipient)
        if not already_sent:
            self._post_event("/reminders/gate2", receipt.model_dump(mode="json"))
        return receipt
