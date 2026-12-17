"""Durable pause/resume session store for Gate 1 (T08) and Gate 2 (T18).

Sessions are keyed by `intake_id` (W0-W3 / Gate 1) or `period` (W4-W5 / Gate 2)
with a mandatory 24-month (730-day) TTL (`CONF-03`) and strict zero-PII enforcement.
Paused gates NEVER auto-approve or auto-close on timeout.
"""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from personal_finance_agent.guards.pii_scrubber import assert_zero_pii
from personal_finance_agent.schemas.gate_models import PausedGateSession

DEFAULT_TTL_DAYS = 730  # 24 months (CONF-03)


class SessionStoreError(RuntimeError):
    """Raised when a session store operation violates invariants or fails."""


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class SessionStore:
    """Durable JSON-backed (or in-memory) session store for workflow pauses & checkpoints."""

    def __init__(
        self,
        store_path: Path | str | None = None,
        *,
        ttl_days: int = DEFAULT_TTL_DAYS,
    ) -> None:
        """Initialize the durable fail-closed session store.

        Args:
            store_path: Optional JSON file path for atomic disk persistence (None = in-memory).
            ttl_days: Mandatory retention window in days (`1..730`, enforcing 24-month CONF-03 TTL).

        Raises:
            ValueError: When `ttl_days` falls outside `[1, 730]`.
        """
        if not (1 <= ttl_days <= DEFAULT_TTL_DAYS):
            raise ValueError(f"CONF-03 violation: ttl_days must be in [1, {DEFAULT_TTL_DAYS}]")
        self.store_path = Path(store_path) if store_path is not None else None
        self.ttl_days = ttl_days
        self._lock = threading.Lock()
        self._sessions: dict[str, PausedGateSession] = {}
        self._checkpoints: dict[str, dict[str, Any]] = {}

        if self.store_path is not None:
            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            if self.store_path.is_file():
                self._load_from_disk()

    def _compound_key(self, gate_id: Literal["T08", "T18"], session_key: str) -> str:
        return f"{gate_id}:{session_key}"

    def _load_from_disk(self) -> None:
        assert self.store_path is not None
        raw = json.loads(self.store_path.read_text(encoding="utf-8"))
        sessions_raw = raw.get("sessions", {})
        self._sessions = {
            k: PausedGateSession.model_validate(v) for k, v in sessions_raw.items()
        }
        self._checkpoints = dict(raw.get("checkpoints", {}))

    def _persist(self) -> None:
        if self.store_path is None:
            return
        body = {
            "sessions": {k: v.model_dump(mode="json") for k, v in self._sessions.items()},
            "checkpoints": self._checkpoints,
        }
        serialized = json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False, default=str)
        assert_zero_pii(serialized, context="session_store")
        tmp_path = self.store_path.with_suffix(self.store_path.suffix + ".tmp")
        tmp_path.write_text(serialized, encoding="utf-8")
        tmp_path.replace(self.store_path)

    def create_pause(
        self,
        *,
        session_key: str,
        gate_id: Literal["T08", "T18"],
        unit_id: str,
        trace_id: str,
        payload: dict[str, Any],
        now: datetime | None = None,
    ) -> PausedGateSession:
        """Persist a new fail-closed durable gate pause with 24-month TTL.

        Args:
            session_key: Durable key (`intake_id` for T08 Gate 1, `YYYY-MM` period for T18 Gate 2).
            gate_id: Human approval gate identifier (`"T08"` or `"T18"`).
            unit_id: Originating workflow unit identifier (`"W2"` or `"W5"`).
            trace_id: Distributed OpenTelemetry trace ID correlating the pause.
            payload: Zero-PII gate review payload and workflow resume context.
            now: Optional UTC timestamp override for deterministic testing.

        Returns:
            Newly persisted `PausedGateSession` in `PAUSED_PENDING_OWNER` state.

        Raises:
            PIIDetectedError: When unredacted banking PII is detected in `payload`.
        """
        payload_json = json.dumps(payload, ensure_ascii=False, default=str)
        assert_zero_pii(payload_json, context=f"session_store.create_pause({gate_id})")

        ts = _utc_now(now)
        expires = ts + timedelta(days=self.ttl_days)
        session = PausedGateSession(
            session_key=session_key,
            gate_id=gate_id,
            unit_id=unit_id,
            status="PAUSED_PENDING_OWNER",
            created_at=ts.isoformat(),
            expires_at=expires.isoformat(),
            trace_id=trace_id,
            payload=json.loads(payload_json),
        )
        ck = self._compound_key(gate_id, session_key)
        with self._lock:
            self._sessions[ck] = session
            self._persist()
        return session

    def get_session(
        self,
        session_key: str,
        gate_id: Literal["T08", "T18"],
    ) -> PausedGateSession | None:
        """Fetch a durable gate session by `(gate_id, session_key)`.

        Args:
            session_key: Durable session key (`intake_id` or `YYYY-MM` period).
            gate_id: Gate identifier (`"T08"` or `"T18"`).

        Returns:
            Matching `PausedGateSession` if present, otherwise `None`.
        """
        ck = self._compound_key(gate_id, session_key)
        with self._lock:
            return self._sessions.get(ck)

    def list_sessions(
        self,
        *,
        gate_id: Literal["T08", "T18"] | None = None,
        status: str | None = None,
    ) -> list[PausedGateSession]:
        """List stored gate sessions with optional `gate_id` and `status` filters.

        Args:
            gate_id: Optional gate identifier filter (`"T08"` or `"T18"`).
            status: Optional status filter (e.g., `"PAUSED_PENDING_OWNER"`).

        Returns:
            List of matching `PausedGateSession` records sorted by `created_at`.
        """
        with self._lock:
            results = list(self._sessions.values())
        if gate_id is not None:
            results = [s for s in results if s.gate_id == gate_id]
        if status is not None:
            results = [s for s in results if s.status == status]
        return sorted(results, key=lambda s: s.created_at)

    def list_pending(
        self, gate_id: Literal["T08", "T18"] | None = None
    ) -> list[PausedGateSession]:
        """List all gates currently paused awaiting Luis Alcantara's decision.

        Args:
            gate_id: Optional gate identifier filter (`"T08"` or `"T18"`).

        Returns:
            Sorted list of `PausedGateSession` records in `PAUSED_PENDING_OWNER` state.
        """
        return self.list_sessions(gate_id=gate_id, status="PAUSED_PENDING_OWNER")

    def pending_hours(
        self,
        session_key: str,
        gate_id: Literal["T08", "T18"],
        now: datetime | None = None,
    ) -> float:
        """Compute elapsed hours since a durable gate pause was created.

        Args:
            session_key: Durable session key (`intake_id` or `YYYY-MM` period).
            gate_id: Gate identifier (`"T08"` or `"T18"`).
            now: Optional UTC reference timestamp for deterministic testing.

        Returns:
            Non-negative elapsed duration in hours.

        Raises:
            SessionStoreError: When the requested gate session does not exist.
        """
        session = self.get_session(session_key, gate_id)
        if session is None:
            raise SessionStoreError(f"Gate session not found: {gate_id}:{session_key}")
        delta = _utc_now(now) - _parse_iso(session.created_at)
        return max(0.0, delta.total_seconds() / 3600.0)

    def mark_reminder_sent(
        self,
        session_key: str,
        gate_id: Literal["T08", "T18"],
        sent_at: datetime | None = None,
    ) -> PausedGateSession:
        """Record that the 24h non-blocking reminder was sent WITHOUT mutating gate status.

        Args:
            session_key: Durable session key (`intake_id` or `YYYY-MM` period).
            gate_id: Gate identifier (`"T08"` or `"T18"`).
            sent_at: Optional UTC timestamp when the reminder was dispatched.

        Returns:
            Updated `PausedGateSession` with `status` unchanged (`PAUSED_PENDING_OWNER`).

        Raises:
            SessionStoreError: When the session is missing or no longer pending.
        """
        ck = self._compound_key(gate_id, session_key)
        with self._lock:
            session = self._sessions.get(ck)
            if session is None:
                raise SessionStoreError(f"Gate session not found: {ck}")
            if session.status != "PAUSED_PENDING_OWNER":
                raise SessionStoreError(
                    f"Cannot record reminder for non-pending gate {ck} (status={session.status})"
                )
            updated = session.model_copy(
                update={"reminder_sent_at": _utc_now(sent_at).isoformat()}
            )
            self._sessions[ck] = updated
            self._persist()
            return updated

    def complete_session(
        self,
        session_key: str,
        gate_id: Literal["T08", "T18"],
        *,
        new_status: Literal["RESUMED_APPROVED", "RESUMED_REJECTED", "RESUMED_HELD_OPEN"],
        decision: dict[str, Any],
        resumed_at: datetime | None = None,
    ) -> PausedGateSession:
        """Transition a paused gate session after signed owner decision verification.

        Args:
            session_key: Durable session key (`intake_id` or `YYYY-MM` period).
            gate_id: Gate identifier (`"T08"` or `"T18"`).
            new_status: Terminal resumed status (`RESUMED_APPROVED`, `RESUMED_REJECTED`,
                or `RESUMED_HELD_OPEN`).
            decision: Zero-PII serialized owner decision dictionary.
            resumed_at: Optional UTC timestamp of gate resolution.

        Returns:
            Updated `PausedGateSession` with `decision` and `resumed_at` persisted.

        Raises:
            SessionStoreError: When the session does not exist or is already resolved.
            PIIDetectedError: When unredacted PII is detected in `decision`.
        """
        decision_json = json.dumps(decision, ensure_ascii=False, default=str)
        assert_zero_pii(decision_json, context=f"session_store.complete_session({gate_id})")

        ck = self._compound_key(gate_id, session_key)
        with self._lock:
            session = self._sessions.get(ck)
            if session is None:
                raise SessionStoreError(f"Gate session not found: {ck}")
            if session.status != "PAUSED_PENDING_OWNER":
                raise SessionStoreError(
                    f"Gate session {ck} is already resolved (status={session.status})"
                )
            updated = session.model_copy(
                update={
                    "status": new_status,
                    "resumed_at": _utc_now(resumed_at).isoformat(),
                    "decision": json.loads(decision_json),
                }
            )
            self._sessions[ck] = updated
            self._persist()
            return updated

    def purge_expired(self, now: datetime | None = None) -> int:
        """Delete sessions whose 24-month TTL (`expires_at`) has elapsed.

        Args:
            now: Optional UTC cutoff timestamp.

        Returns:
            Count of expired sessions purged.
        """
        cutoff = _utc_now(now)
        with self._lock:
            expired_keys = [
                k for k, v in self._sessions.items() if _parse_iso(v.expires_at) <= cutoff
            ]
            for k in expired_keys:
                del self._sessions[k]
            if expired_keys:
                self._persist()
        return len(expired_keys)

    def save_checkpoint(self, key: str, data: dict[str, Any]) -> None:
        """Save an auxiliary scrubbed workflow checkpoint keyed by `intake_id` or `period`.

        Args:
            key: Opaque checkpoint key.
            data: Zero-PII JSON-serializable workflow state dictionary.

        Raises:
            PIIDetectedError: When unredacted banking PII is detected in `data`.
        """
        serialized = json.dumps(data, ensure_ascii=False, default=str)
        assert_zero_pii(serialized, context=f"session_store.save_checkpoint({key})")
        with self._lock:
            self._checkpoints[key] = json.loads(serialized)
            self._persist()

    def load_checkpoint(self, key: str) -> dict[str, Any] | None:
        """Load an auxiliary workflow checkpoint if present.

        Args:
            key: Opaque checkpoint key.

        Returns:
            Shallow copy of the stored checkpoint dictionary, or `None` if absent.
        """
        with self._lock:
            cp = self._checkpoints.get(key)
            return dict(cp) if cp is not None else None
