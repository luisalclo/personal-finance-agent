"""Zero-PII write-ahead audit log writer (JSONL local sink + BigQuery adapter).

Mirrors the BigQuery DDL `personal_finance_audit.agent_events` (730-day TTL).
Any unredacted personal banking PII or underlying sink failure raises
`AuditWriteError` fail-closed so side-effecting tool calls are blocked.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from personal_finance_agent.guards.pii_scrubber import PIIDetectedError, assert_zero_pii
from personal_finance_agent.schemas.finance_models import StrictModel
from personal_finance_agent.schemas.tool_models import RuntimeEnvelope


class AuditWriteError(RuntimeError):
    """Raised fail-closed when writing to the zero-PII audit sink fails."""


class AuditEvent(StrictModel):
    """Single immutable zero-PII audit event matching BigQuery agent_events DDL."""

    event_ts: str = Field(
        min_length=1,
        max_length=64,
        description="ISO-8601 UTC timestamp when the audit event was recorded.",
    )
    trace_id: str = Field(
        min_length=1,
        max_length=128,
        description="OpenTelemetry trace identifier correlating intent and outcome rows.",
    )
    contract_id: str = Field(
        min_length=1,
        max_length=16,
        description="Delegation contract identifier (W0-W5, A1, A2).",
    )
    contract_version_hash: str = Field(
        min_length=8,
        max_length=64,
        description="Pinned hexadecimal contract hash for the invoking unit.",
    )
    id1_on_behalf_of: str = Field(
        min_length=1,
        max_length=128,
        description="Human principal identity on whose behalf the action ran (sole owner).",
    )
    id2_agent_identity: str = Field(
        min_length=1,
        max_length=256,
        description="System-attested Agent Identity URI of the invoking unit.",
    )
    action_name: str = Field(
        min_length=1,
        max_length=128,
        description="Canonical tool, gate, or workflow action identifier.",
    )
    phase: str = Field(
        min_length=1,
        max_length=64,
        description="Lifecycle phase label (e.g., phase_1_intake through phase_5_review_close).",
    )
    outcome: str = Field(
        min_length=1,
        max_length=64,
        description=(
            "Lifecycle outcome status (INTENT, SUCCESS, IDEMPOTENT_REPLAY, ERROR_DLQ, etc.)."
        ),
    )
    metadata_json: dict[str, Any] = Field(
        default_factory=dict,
        description="Zero-PII structured metadata payload verified prior to persistence.",
    )


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class AuditWriter:
    """Write-ahead zero-PII audit sink supporting JSONL files, memory, and BigQuery."""

    def __init__(
        self,
        log_path: Path | str | None = None,
        *,
        bigquery_table: str | None = None,
        bq_inserter: Callable[[str, dict[str, Any]], None] | None = None,
        fail_writes: bool = False,
    ) -> None:
        """Initialize the zero-PII write-ahead audit writer.

        Args:
            log_path: Optional local JSONL file path for durable append-only logging.
            bigquery_table: Optional BigQuery destination table (`dataset.table`).
            bq_inserter: Optional callable `(table, row_dict) -> None` for BigQuery streaming.
            fail_writes: When True, simulates audit sink unavailability (fail-closed testing).
        """
        self.log_path = Path(log_path) if log_path is not None else None
        self.bigquery_table = bigquery_table
        self._bq_inserter = bq_inserter
        self._fail_writes = fail_writes
        self._lock = threading.Lock()
        self._events: list[AuditEvent] = []

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def write_event(self, event: AuditEvent) -> AuditEvent:
        """Validate zero-PII invariant and persist an audit event fail-closed.

        Args:
            event: Structured `AuditEvent` record to verify and persist.

        Returns:
            The persisted `AuditEvent` instance.

        Raises:
            AuditWriteError: When unredacted PII is detected or any audit sink write fails.
        """
        if self._fail_writes:
            raise AuditWriteError("Audit sink unavailable (simulated fail-closed failure).")

        serialized = json.dumps(event.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
        try:
            assert_zero_pii(serialized, context="audit_writer")
        except PIIDetectedError as exc:
            raise AuditWriteError(str(exc)) from exc

        with self._lock:
            try:
                if self.log_path is not None:
                    with self.log_path.open("a", encoding="utf-8") as fh:
                        fh.write(serialized + "\n")
                if self._bq_inserter is not None and self.bigquery_table:
                    row = event.model_dump(mode="json")
                    row["metadata_json"] = json.dumps(row["metadata_json"], ensure_ascii=False)
                    self._bq_inserter(self.bigquery_table, row)
                self._events.append(event)
            except AuditWriteError:
                raise
            except Exception as exc:  # noqa: BLE001 — fail-closed on sink failure
                raise AuditWriteError(f"Failed to persist audit event: {exc}") from exc

        return event

    def write_intent(
        self,
        envelope: RuntimeEnvelope,
        action_name: str,
        phase: str,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Write a mandatory write-ahead intent record prior to executing an action.

        Args:
            envelope: Runtime correlation and identity envelope for the calling unit.
            action_name: Canonical tool or workflow action name.
            phase: Lifecycle phase name.
            metadata: Optional zero-PII structured metadata dictionary.

        Returns:
            Persisted `AuditEvent` with `outcome="INTENT"`.

        Raises:
            AuditWriteError: When PII is detected or write-ahead persistence fails.
        """
        event = AuditEvent(
            event_ts=_utc_now_iso(),
            trace_id=envelope.trace_id,
            contract_id=envelope.contract_id,
            contract_version_hash=envelope.contract_version_hash,
            id1_on_behalf_of=envelope.id1_on_behalf_of,
            id2_agent_identity=envelope.id2_agent_identity,
            action_name=action_name,
            phase=phase,
            outcome="INTENT",
            metadata_json=dict(metadata or {}),
        )
        return self.write_event(event)

    def write_outcome(
        self,
        envelope: RuntimeEnvelope,
        action_name: str,
        phase: str,
        outcome: str,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Write a post-action outcome record correlated to the same `trace_id`.

        Args:
            envelope: Runtime correlation and identity envelope for the calling unit.
            action_name: Canonical tool or workflow action name.
            phase: Lifecycle phase name.
            outcome: Terminal action outcome label (e.g., `"SUCCESS"`, `"ERROR_DLQ"`).
            metadata: Optional zero-PII structured metadata dictionary.

        Returns:
            Persisted `AuditEvent` with the recorded `outcome`.

        Raises:
            AuditWriteError: When PII is detected or persistence fails.
        """
        event = AuditEvent(
            event_ts=_utc_now_iso(),
            trace_id=envelope.trace_id,
            contract_id=envelope.contract_id,
            contract_version_hash=envelope.contract_version_hash,
            id1_on_behalf_of=envelope.id1_on_behalf_of,
            id2_agent_identity=envelope.id2_agent_identity,
            action_name=action_name,
            phase=phase,
            outcome=outcome,
            metadata_json=dict(metadata or {}),
        )
        return self.write_event(event)

    def read_events(
        self,
        *,
        trace_id: str | None = None,
        action_name: str | None = None,
        limit: int | None = None,
    ) -> list[AuditEvent]:
        """Read recorded audit events from disk (if configured) or memory.

        Args:
            trace_id: Optional filter returning only events matching this trace ID.
            action_name: Optional filter returning only events matching this action name.
            limit: Optional maximum number of most recent matching events to return.

        Returns:
            Ordered list of matching `AuditEvent` records.
        """
        with self._lock:
            if self.log_path is not None and self.log_path.is_file():
                events: list[AuditEvent] = []
                with self.log_path.open("r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        events.append(AuditEvent.model_validate_json(line))
            else:
                events = list(self._events)

        if trace_id is not None:
            events = [e for e in events if e.trace_id == trace_id]
        if action_name is not None:
            events = [e for e in events if e.action_name == action_name]
        if limit is not None and limit >= 0:
            events = events[-limit:] if limit > 0 else []
        return events
