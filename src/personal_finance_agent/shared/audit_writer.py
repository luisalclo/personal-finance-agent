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

    event_ts: str = Field(min_length=1, max_length=64)
    trace_id: str = Field(min_length=1, max_length=128)
    contract_id: str = Field(min_length=1, max_length=16)
    contract_version_hash: str = Field(min_length=8, max_length=64)
    id1_on_behalf_of: str = Field(min_length=1, max_length=128)
    id2_agent_identity: str = Field(min_length=1, max_length=256)
    action_name: str = Field(min_length=1, max_length=128)
    phase: str = Field(min_length=1, max_length=64)
    outcome: str = Field(min_length=1, max_length=64)
    metadata_json: dict[str, Any] = Field(default_factory=dict)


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
        self.log_path = Path(log_path) if log_path is not None else None
        self.bigquery_table = bigquery_table
        self._bq_inserter = bq_inserter
        self._fail_writes = fail_writes
        self._lock = threading.Lock()
        self._events: list[AuditEvent] = []

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def write_event(self, event: AuditEvent) -> AuditEvent:
        """Validate zero-PII invariant and persist an audit event fail-closed."""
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
        """Write a mandatory write-ahead intent record prior to executing an action."""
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
        """Write a post-action outcome record correlated to the same trace_id."""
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
        """Read recorded audit events from disk (if configured) or memory."""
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
