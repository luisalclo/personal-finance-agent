"""U1: Statement Intake & Privacy Scrubber (W1 — T02, T03, T04).

Architecture & Security Invariants:
- Unit: statement-intake-privacy-scrubber (U1)
- Contract: W1 (`9d298d21530056a4`) — strictly deterministic, ZERO LLMs
- Tasks:
  * T02 (`drive_StatementArchive_verifyChecksum`): SHA-256 fingerprint, dedup, lock check
  * T03 (`portal_LockedAlert_notifyOwner`): Pause locked PDF & notify owner (zero passwords)
  * T04 (`drive_StatementPdf_extractCleanRows`): Extract rows, PII scrub, injection screen
- Boundaries enforced: W1-B1 (`allow_locked_statement_alert`, `guard_locked_alert_recipient`),
  W1-B2 (`guard_statement_pdf_scrub_zero_pii`), W1-B3 (`guard_drive_readonly_and_dedup`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal
from uuid import uuid4

from google.adk import Workflow
from google.adk.workflow import START, FunctionNode

from personal_finance_agent.guards.guards import (
    guard_drive_readonly_and_dedup,
    guard_locked_alert_recipient,
    guard_statement_pdf_scrub_zero_pii,
)
from personal_finance_agent.schemas.tool_models import (
    ExtractCleanRowsInput,
    LockedAlertInput,
    LockedFileAlert,
    RuntimeEnvelope,
    ScrubbedStatementExtract,
    StatementIntakeSignal,
    VerifiedStatementMeta,
    VerifyChecksumInput,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import CONTRACT_HASHES, AppConfig, load_config
from personal_finance_agent.tools.registry import ToolRegistry

UNIT_ID = "U1"
SPEC_ID = "statement-intake-privacy-scrubber"
CONTRACT_ID = "W1"
CONTRACT_HASH = CONTRACT_HASHES["W1"]


@dataclass(frozen=True)
class W1IntakeResult:
    """Typed outcome emitted by U1 (`statement-intake-privacy-scrubber`)."""

    status: Literal["extracted", "paused_locked_pdf", "duplicate_rejected", "halted_error"]
    intake_id: str
    meta: VerifiedStatementMeta | None = None
    locked_alert: LockedFileAlert | None = None
    extract: ScrubbedStatementExtract | None = None
    error_reason: str | None = None


def build_w1_workflow() -> Workflow:
    """Build the official ADK Workflow graph for U1 (`statement-intake-privacy-scrubber`)."""

    def verify_archive_file(signal: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T02", "signal": signal or {}}

    def pause_locked_statement(meta: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T03", "paused_locked": True, "meta": meta or {}}

    def scrub_personal_details(meta: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"step": "T04", "scrubbed": True, "meta": meta or {}}

    n_t02 = FunctionNode(name="verify_archive_file", func=verify_archive_file)
    n_t03 = FunctionNode(name="pause_locked_statement", func=pause_locked_statement)
    n_t04 = FunctionNode(name="scrub_personal_details", func=scrub_personal_details)

    return Workflow(
        name=SPEC_ID.replace("-", "_"),
        edges=[
            (START, n_t02),
            (n_t02, n_t03),
            (n_t02, n_t04),
        ],
    )


class StatementIntakePrivacyScrubber:
    """U1 deterministic workflow runtime for T02 -> T03 (locked) | T04 (scrub & extract)."""

    unit_id: str = UNIT_ID
    spec_id: str = SPEC_ID
    contract_id: str = CONTRACT_ID
    contract_hash: str = CONTRACT_HASH
    has_llm: bool = False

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
        self.adk_workflow: Workflow = build_w1_workflow()

    def _make_envelope(
        self, intake_id: str, trace_id: str, period: str | None = None
    ) -> RuntimeEnvelope:
        return RuntimeEnvelope(
            trace_id=trace_id,
            caller_unit="W1",
            contract_id="W1",
            contract_version_hash=CONTRACT_HASH,
            id1_on_behalf_of=self.config.owner_name,
            id2_agent_identity=self.config.agent_identity_for("W1"),
            intake_id=intake_id,
            period=period,
        )

    def run(
        self,
        signal: StatementIntakeSignal,
        *,
        trace_id: str | None = None,
    ) -> W1IntakeResult:
        """Execute W1: verify checksum (T02), pause if locked (T03), or scrub & extract (T04)."""
        tid = trace_id or f"trace-w1-{uuid4().hex[:12]}"
        envelope = self._make_envelope(signal.intake_id, tid, period=signal.period_hint)

        self.audit_writer.write_intent(
            envelope,
            action_name="audit_w1_intake_event",
            phase="phase_1_statement_collection",
            metadata={
                "unit_id": UNIT_ID,
                "intake_id": signal.intake_id,
                "drive_file_id": signal.drive_file_id,
                "file_name": signal.file_name,
            },
        )

        # T02: Compute SHA-256 fingerprint, check duplicates & password lock
        t02_res = self.tool_registry.invoke(
            "drive_StatementArchive_verifyChecksum",
            VerifyChecksumInput(
                intake_id=signal.intake_id,
                drive_file_id=signal.drive_file_id,
            ),
            envelope,
            phase="phase_1_statement_collection",
            guard_fn=lambda: guard_drive_readonly_and_dedup(
                is_duplicate=False, mutates_drive=False
            ),
            guard_name="guard_drive_readonly_and_dedup",
            max_retries=2,
        )
        meta: VerifiedStatementMeta = t02_res.output

        # W1-B3: Reject duplicate statements fail-closed
        if not guard_drive_readonly_and_dedup(is_duplicate=meta.is_duplicate, mutates_drive=False):
            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_w1_intake_event",
                phase="phase_1_statement_collection",
                outcome="DUPLICATE_REJECTED",
                metadata={
                    "intake_id": signal.intake_id,
                    "file_checksum": meta.file_checksum,
                    "existing_intake_id": meta.existing_intake_id,
                },
            )
            return W1IntakeResult(
                status="duplicate_rejected",
                intake_id=signal.intake_id,
                meta=meta,
                error_reason=(
                    f"Duplicate statement rejected (SHA-256 {meta.file_checksum[:16]}... "
                    f"already processed under {meta.existing_intake_id})."
                ),
            )

        # T03: Password-protected PDF -> notify owner (filename + intake_id only) & pause cleanly
        if meta.is_password_protected:
            file_name_clean = guard_statement_pdf_scrub_zero_pii(meta.file_name)
            contains_pii_or_password = not file_name_clean
            owner = self.config.owner_name
            t03_res = self.tool_registry.invoke(
                "portal_LockedAlert_notifyOwner",
                LockedAlertInput(
                    intake_id=signal.intake_id,
                    file_name=meta.file_name,
                ),
                envelope,
                phase="phase_1_statement_collection",
                guard_fn=lambda: guard_locked_alert_recipient(owner, contains_pii_or_password),
                guard_name="guard_locked_alert_recipient",
                policy_input={
                    "is_password_protected": True,
                    "recipient": owner,
                    "contains_password_or_pii": contains_pii_or_password,
                },
                audit_metadata={"file_name": meta.file_name},
                max_retries=2,
            )
            locked_alert: LockedFileAlert = t03_res.output
            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_w1_intake_event",
                phase="phase_1_statement_collection",
                outcome="PAUSED_LOCKED_PDF",
                metadata={
                    "intake_id": signal.intake_id,
                    "alert_id": locked_alert.alert_id,
                    "password_stored": False,
                },
            )
            return W1IntakeResult(
                status="paused_locked_pdf",
                intake_id=signal.intake_id,
                meta=meta,
                locked_alert=locked_alert,
            )

        # T04: Extract transaction rows, scrub personal banking PII, screen prompt injections
        t04_res = self.tool_registry.invoke(
            "drive_StatementPdf_extractCleanRows",
            ExtractCleanRowsInput(
                intake_id=signal.intake_id,
                drive_file_id=signal.drive_file_id,
                file_checksum=meta.file_checksum,
            ),
            envelope,
            phase="phase_1_statement_collection",
            guard_fn=lambda: guard_drive_readonly_and_dedup(
                is_duplicate=False, mutates_drive=False
            ),
            guard_name="guard_drive_readonly_and_dedup",
            max_retries=1,
        )
        extract: ScrubbedStatementExtract = t04_res.output

        # W1-B2: Fail-closed post-scrub zero-PII verification
        if not guard_statement_pdf_scrub_zero_pii(extract.model_dump_json()):
            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_w1_intake_event",
                phase="phase_1_statement_collection",
                outcome="HALTED_PII_DETECTED",
                metadata={"intake_id": signal.intake_id},
            )
            return W1IntakeResult(
                status="halted_error",
                intake_id=signal.intake_id,
                meta=meta,
                error_reason="W1-B2 fail-closed: unredacted banking PII detected post-scrub.",
            )

        self.audit_writer.write_outcome(
            envelope,
            action_name="audit_w1_intake_event",
            phase="phase_1_statement_collection",
            outcome="EXTRACTED",
            metadata={
                "intake_id": signal.intake_id,
                "period": extract.period,
                "row_count": len(extract.extracted_rows),
                "redaction_count": extract.redaction_count,
                "injection_flags_count": extract.injection_flags_count,
            },
        )
        return W1IntakeResult(
            status="extracted",
            intake_id=signal.intake_id,
            meta=meta,
            extract=extract,
        )
