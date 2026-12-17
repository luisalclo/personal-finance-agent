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
    """T03: Notify Luis Alcantara of a password-protected PDF (filename + intake_id only)."""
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
    """T09: Send one non-blocking 24h reminder for Gate 1 without mutating gate state."""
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
    """T17: Deliver policy-verified spending insights brief strictly to Luis Alcantara."""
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
    """T19: Send one non-blocking 24h reminder for Gate 2 without closing the period."""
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
