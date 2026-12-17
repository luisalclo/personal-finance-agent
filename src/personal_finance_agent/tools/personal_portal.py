"""Personal Notification Portal tools (personal-portal-mcp / SRC-021) — T03, T09, T17, T19.

All 4 tools have `llm_callable=False` and notify strictly Luis Alcantara (Owner):
- `portal_LockedAlert_notifyOwner` (T03, caller: W1)
- `portal_GateOneReminder_notifyOwner` (T09, caller: W2)
- `portal_InsightsBrief_deliverReport` (T17, caller: W4)
- `portal_GateTwoReminder_notifyOwner` (T19, caller: W5)
"""

from __future__ import annotations

from typing import Any

from personal_finance_agent.guards.guards import OWNER_NAME
from personal_finance_agent.schemas.tool_models import (
    BriefDeliveryReceipt,
    CloseReminderReceipt,
    DeliverInsightsBriefInput,
    GateOneReminderInput,
    GateTwoReminderInput,
    LockedAlertInput,
    LockedFileAlert,
    ReminderDispatchRecord,
)
from personal_finance_agent.storage.portal_store import PortalStoreProtocol


def portal_LockedAlert_notifyOwner(
    payload: LockedAlertInput | dict[str, Any],
    *,
    portal_store: PortalStoreProtocol,
    recipient: str = OWNER_NAME,
) -> LockedFileAlert:
    """T03: Notify Luis Alcantara of a password-protected PDF (filename + intake_id only).

    Single-system external-communication tool (`personal-portal-mcp` / `SRC-021`,
    `llm_callable=False`, allowed caller: `W1`). Emits a locked-statement pause alert
    addressed exclusively to `Luis Alcantara` carrying zero passwords or banking PII
    (`W1-B1`).

    Args:
        payload (LockedAlertInput | dict[str, Any]): Strictly validated alert request
            containing:
            - `intake_id` (str, 1..64 chars): Unique intake identifier for the paused
              statement run.
            - `file_name` (str, 1..255 chars): Statement filename only (must contain zero
              banking PII or embedded password assignments).
        portal_store (PortalStoreProtocol): Personal Notification Portal delivery adapter.
        recipient (str): Target notification recipient; must equal `"Luis Alcantara"`
            (defaults to `OWNER_NAME`) or delivery fails closed (`W1-B1`).

    Returns:
        LockedFileAlert: Idempotent alert receipt with deterministic `alert_id`,
            `intake_id`, `file_name`, `recipient="Luis Alcantara"`,
            `status="PAUSED_LOCKED_PDF"`, and UTC `sent_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `LockedAlertInput` validation.
        PortalDeliveryError: If `recipient` is not `"Luis Alcantara"` or `file_name`
            contains PII or credential assignments (`W1-B1`).
        PIIDetectedError: If post-serialization zero-PII audit logging detects PII.
    """
    req = (
        payload
        if isinstance(payload, LockedAlertInput)
        else LockedAlertInput.model_validate(payload)
    )
    return portal_store.notify_locked_pdf(
        intake_id=req.intake_id,
        file_name=req.file_name,
        recipient=recipient,
    )


def portal_GateOneReminder_notifyOwner(
    payload: GateOneReminderInput | dict[str, Any],
    *,
    portal_store: PortalStoreProtocol,
    recipient: str = OWNER_NAME,
) -> ReminderDispatchRecord:
    """T09: Send one non-blocking 24-hour reminder for Gate 1 without mutating gate state.

    Single-system external-communication tool (`personal-portal-mcp` / `SRC-021`,
    `llm_callable=False`, allowed caller: `W2`). Dispatches a single non-blocking reminder
    strictly to `Luis Alcantara` when Gate 1 (`T08`) has been pending for >= 24 hours;
    never auto-approves or modifies gate state (`W2-B2`).

    Args:
        payload (GateOneReminderInput | dict[str, Any]): Strictly validated reminder
            request containing:
            - `intake_id` (str, 1..64 chars): Intake identifier of the paused Gate 1
              session.
            - `pending_count` (int, >= 1): Number of flagged expense items awaiting owner
              disposition at Gate 1 (`T08`).
        portal_store (PortalStoreProtocol): Personal Notification Portal delivery adapter.
        recipient (str): Target recipient; must equal `"Luis Alcantara"` (defaults to
            `OWNER_NAME`).

    Returns:
        ReminderDispatchRecord: Idempotent reminder receipt containing `reminder_id`,
            `intake_id`, `gate_id="T08"`, `pending_count`, `recipient="Luis Alcantara"`,
            UTC `sent_at`, and `gate_mutated=False`.

    Raises:
        pydantic.ValidationError: If `payload` fails `GateOneReminderInput` validation.
        PortalDeliveryError: If `recipient` is not `"Luis Alcantara"` or
            `pending_count < 1`.
    """
    req = (
        payload
        if isinstance(payload, GateOneReminderInput)
        else GateOneReminderInput.model_validate(payload)
    )
    return portal_store.notify_gate1_reminder(
        intake_id=req.intake_id,
        pending_count=req.pending_count,
        recipient=recipient,
    )


def portal_InsightsBrief_deliverReport(
    payload: DeliverInsightsBriefInput | dict[str, Any],
    *,
    portal_store: PortalStoreProtocol,
    recipient: str = OWNER_NAME,
) -> BriefDeliveryReceipt:
    """T17: Deliver a policy-verified spending insights brief strictly to Luis Alcantara.

    Single-system external-communication tool (`personal-portal-mcp` / `SRC-021`,
    `llm_callable=False`, allowed caller: `W4`). Blocks delivery fail-closed unless
    `passed_policy=True` (verified by `T16` for exact `MXN 0.00` parity), zero prohibited
    regulated tax/legal/investment advice is present, zero PII survives, and `recipient`
    is strictly `"Luis Alcantara"` (`W4-B1`, `A2-B1`).

    Args:
        payload (DeliverInsightsBriefInput | dict[str, Any]): Strictly validated delivery
            request containing:
            - `period` (str, pattern `YYYY-MM`): Financial period covered by the brief.
            - `passed_policy` (bool): Deterministic `T16` policy verification flag; must
              be `True` or delivery aborts fail-closed.
            - `brief_payload` (DraftInsightsBriefOutput): Structured insights brief
              containing verified `cited_totals_mxn`, `anomalies`, non-advisory
              `recommendations` (1..10), and mandatory `non_advisory_notice`.
        portal_store (PortalStoreProtocol): Personal Notification Portal delivery adapter.
        recipient (str): Target recipient; must equal `"Luis Alcantara"` (defaults to
            `OWNER_NAME`).

    Returns:
        BriefDeliveryReceipt: Idempotent delivery receipt containing deterministic
            `delivery_id`, `period`, `recipient="Luis Alcantara"`, `passed_policy=True`,
            and UTC `delivered_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `DeliverInsightsBriefInput` validation.
        PortalDeliveryError: If `passed_policy` is `False`, `recipient` is not
            `"Luis Alcantara"`, or prohibited regulated advice is detected (`W4-B1`).
        PIIDetectedError: If any unredacted personal banking PII appears in `brief_payload`.
    """
    req = (
        payload
        if isinstance(payload, DeliverInsightsBriefInput)
        else DeliverInsightsBriefInput.model_validate(payload)
    )
    return portal_store.deliver_insights_brief(
        period=req.period,
        passed_policy=req.passed_policy,
        brief_payload=req.brief_payload,
        recipient=recipient,
    )


def portal_GateTwoReminder_notifyOwner(
    payload: GateTwoReminderInput | dict[str, Any],
    *,
    portal_store: PortalStoreProtocol,
    recipient: str = OWNER_NAME,
) -> CloseReminderReceipt:
    """T19: Send one non-blocking 24-hour reminder for Gate 2 without closing the period.

    Single-system external-communication tool (`personal-portal-mcp` / `SRC-021`,
    `llm_callable=False`, allowed caller: `W5`). Sends one non-blocking reminder strictly
    to `Luis Alcantara` when Gate 2 (`T18`) period-close review has been pending >= 24
    hours; leaves the financial period `OPEN` indefinitely (`W5-B1`).

    Args:
        payload (GateTwoReminderInput | dict[str, Any]): Strictly validated reminder
            request containing:
            - `period` (str, pattern `YYYY-MM`): Open financial period awaiting Gate 2
              close approval.
            - `gate_id` (Literal["T18"], default `"T18"`): Canonical Gate 2 identifier.
        portal_store (PortalStoreProtocol): Personal Notification Portal delivery adapter.
        recipient (str): Target recipient; must equal `"Luis Alcantara"` (defaults to
            `OWNER_NAME`).

    Returns:
        CloseReminderReceipt: Idempotent reminder receipt containing `reminder_id`,
            `period`, `gate_id="T18"`, `recipient="Luis Alcantara"`, UTC `sent_at`, and
            `period_mutated=False`.

    Raises:
        pydantic.ValidationError: If `payload` fails `GateTwoReminderInput` validation.
        PortalDeliveryError: If `recipient` is not `"Luis Alcantara"` (`W5-B1`).
    """
    req = (
        payload
        if isinstance(payload, GateTwoReminderInput)
        else GateTwoReminderInput.model_validate(payload)
    )
    return portal_store.notify_gate2_reminder(
        period=req.period,
        gate_id=req.gate_id,
        recipient=recipient,
    )
