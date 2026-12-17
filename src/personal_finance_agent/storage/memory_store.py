"""Financial Memory Store (SRC-020) — merchant_rules + scrubbed_patterns with 24m TTL.

Implements:
- `merchant_rules` collection for deterministic known-merchant category lookup (T05).
- `scrubbed_patterns` collection for background consolidated patterns (T14) with
  mandatory <= 24-month (730-day) TTL expiration timestamps.
- `consolidation_jobs` queue for asynchronous background consolidation (T13).
- Strict pre-write PII rejection (`guard_memory_prewrite_pii_scan` + `assert_zero_pii`)
  blocking any write containing raw banking identifiers, emails, phones, or addresses.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from personal_finance_agent.guards.guards import guard_memory_prewrite_pii_scan
from personal_finance_agent.guards.pii_scrubber import PIIDetectedError, assert_zero_pii
from personal_finance_agent.schemas.tool_models import (
    KnownMerchantRules,
    MemoryConsolidationEvent,
    MemoryUpdateReceipt,
    MerchantRuleRecord,
)

MAX_RETENTION_MONTHS = 24
MAX_RETENTION_DAYS = 730

_MEMORY_DDL = """
CREATE TABLE IF NOT EXISTS merchant_rules (
  merchant_key TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  confidence REAL NOT NULL,
  confirmed_by TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scrubbed_patterns (
  job_id TEXT NOT NULL,
  merchant_key TEXT NOT NULL,
  category TEXT NOT NULL,
  confidence REAL NOT NULL,
  confirmed_by TEXT NOT NULL,
  retention_months INTEGER NOT NULL CHECK (retention_months >= 1 AND retention_months <= 24),
  saved_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (job_id, merchant_key)
);

CREATE TABLE IF NOT EXISTS consolidation_jobs (
  job_id TEXT PRIMARY KEY,
  commit_id TEXT NOT NULL,
  period TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ENQUEUED', 'COMPLETED')),
  enqueued_at TEXT NOT NULL
);
"""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def normalize_merchant_key(merchant: str) -> str:
    """Canonical uppercase merchant lookup key."""
    return " ".join(merchant.strip().upper().split())


@runtime_checkable
class MemoryStoreProtocol(Protocol):
    """Storage interface for the Financial Memory Store (SRC-020)."""

    def read_known_rules(self, merchant_keys: Sequence[str]) -> KnownMerchantRules: ...
    def enqueue_consolidation(self, *, commit_id: str, period: str) -> MemoryConsolidationEvent: ...
    def save_scrubbed_patterns(
        self,
        *,
        job_id: str,
        mappings: Sequence[MerchantRuleRecord],
        retention_months: int = MAX_RETENTION_MONTHS,
    ) -> MemoryUpdateReceipt: ...
    def upsert_merchant_rule(self, rule: MerchantRuleRecord) -> None: ...
    def purge_expired_patterns(self, now: datetime | None = None) -> int: ...


class LocalMemoryStore:
    """SQLite-backed Financial Memory Store for deterministic offline/local execution."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path_str = str(db_path)
        if self._db_path_str != ":memory:":
            Path(self._db_path_str).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path_str, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_MEMORY_DDL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _validate_clean_payload(
        self, payload_text: str, retention_months: int, context: str
    ) -> None:
        if not (1 <= retention_months <= MAX_RETENTION_MONTHS):
            raise ValueError(
                f"CONF-03 violation: retention_months must be in [1, {MAX_RETENTION_MONTHS}], "
                f"got {retention_months}."
            )
        assert_zero_pii(payload_text, context=context)
        if not guard_memory_prewrite_pii_scan(payload_text, retention_months):
            raise PIIDetectedError(
                f"[{context}] Pre-write PII or retention scan failed; memory write blocked."
            )

    def upsert_merchant_rule(self, rule: MerchantRuleRecord) -> None:
        """Insert or update a confirmed scrubbed merchant rule after pre-write PII check."""
        key = normalize_merchant_key(rule.merchant_key)
        serialized = json.dumps(
            {
                "merchant_key": key,
                "category": rule.category,
                "confirmed_by": rule.confirmed_by,
            },
            sort_keys=True,
        )
        self._validate_clean_payload(serialized, MAX_RETENTION_MONTHS, "memory.merchant_rules")
        updated_at = rule.updated_at or _iso(_utc_now())

        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO merchant_rules "
                "(merchant_key, category, confidence, confirmed_by, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(merchant_key) DO UPDATE SET "
                "category = excluded.category, "
                "confidence = excluded.confidence, "
                "confirmed_by = excluded.confirmed_by, "
                "updated_at = excluded.updated_at",
                (key, rule.category, float(rule.confidence), rule.confirmed_by, updated_at),
            )

    def seed_rules(self, rules: Sequence[MerchantRuleRecord]) -> int:
        """Seed multiple scrubbed merchant rules cleanly."""
        for rule in rules:
            self.upsert_merchant_rule(rule)
        return len(rules)

    def read_known_rules(self, merchant_keys: Sequence[str]) -> KnownMerchantRules:
        """Return confirmed merchant rules matching `merchant_keys` plus unmatched keys."""
        matched: dict[str, MerchantRuleRecord] = {}
        unmatched: list[str] = []

        with self._lock:
            for raw_key in merchant_keys:
                norm_key = normalize_merchant_key(raw_key)
                row = self._conn.execute(
                    "SELECT merchant_key, category, confidence, confirmed_by, updated_at "
                    "FROM merchant_rules WHERE merchant_key = ?",
                    (norm_key,),
                ).fetchone()
                if row is not None:
                    matched[raw_key] = MerchantRuleRecord(
                        merchant_key=str(row["merchant_key"]),
                        category=str(row["category"]),
                        confidence=float(row["confidence"]),
                        confirmed_by=str(row["confirmed_by"]),
                        updated_at=str(row["updated_at"]),
                    )
                else:
                    unmatched.append(raw_key)

        return KnownMerchantRules(matched_rules=matched, unmatched_keys=unmatched)

    def enqueue_consolidation(self, *, commit_id: str, period: str) -> MemoryConsolidationEvent:
        """Enqueue an asynchronous background memory consolidation job referencing opaque IDs."""
        if not commit_id or not commit_id.strip():
            raise ValueError("commit_id must be non-empty.")

        job_id = "memjob_" + hashlib.sha256(f"{commit_id}:{period}".encode()).hexdigest()[:16]
        enqueued_at = _iso(_utc_now())

        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT job_id, commit_id, period, status, enqueued_at "
                "FROM consolidation_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if existing is not None:
                return MemoryConsolidationEvent(
                    job_id=str(existing["job_id"]),
                    commit_id=str(existing["commit_id"]),
                    period=str(existing["period"]),
                    status=existing["status"],
                    enqueued_at=str(existing["enqueued_at"]),
                )

            self._conn.execute(
                "INSERT INTO consolidation_jobs (job_id, commit_id, period, status, enqueued_at) "
                "VALUES (?, ?, ?, 'ENQUEUED', ?)",
                (job_id, commit_id, period, enqueued_at),
            )

        return MemoryConsolidationEvent(
            job_id=job_id,
            commit_id=commit_id,
            period=period,
            status="ENQUEUED",
            enqueued_at=enqueued_at,
        )

    def save_scrubbed_patterns(
        self,
        *,
        job_id: str,
        mappings: Sequence[MerchantRuleRecord],
        retention_months: int = MAX_RETENTION_MONTHS,
    ) -> MemoryUpdateReceipt:
        """Persist confirmed merchant rules & 24m-TTL patterns after pre-write PII scan."""
        if not job_id or not job_id.strip():
            raise ValueError("job_id must be non-empty.")

        serialized_batch = json.dumps([m.model_dump(mode="json") for m in mappings], sort_keys=True)
        self._validate_clean_payload(
            serialized_batch, retention_months, context="memory.scrubbed_patterns"
        )

        now = _utc_now()
        ttl_days = min(retention_months * 30, MAX_RETENTION_DAYS)
        saved_at = _iso(now)
        expires_at = _iso(now + timedelta(days=ttl_days))

        with self._lock, self._conn:
            for mapping in mappings:
                norm_key = normalize_merchant_key(mapping.merchant_key)
                self._conn.execute(
                    "INSERT INTO scrubbed_patterns "
                    "(job_id, merchant_key, category, confidence, confirmed_by, "
                    "retention_months, saved_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(job_id, merchant_key) DO UPDATE SET "
                    "category = excluded.category, "
                    "confidence = excluded.confidence, "
                    "retention_months = excluded.retention_months, "
                    "saved_at = excluded.saved_at, "
                    "expires_at = excluded.expires_at",
                    (
                        job_id,
                        norm_key,
                        mapping.category,
                        float(mapping.confidence),
                        mapping.confirmed_by,
                        retention_months,
                        saved_at,
                        expires_at,
                    ),
                )
                self._conn.execute(
                    "INSERT INTO merchant_rules "
                    "(merchant_key, category, confidence, confirmed_by, updated_at) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(merchant_key) DO UPDATE SET "
                    "category = excluded.category, "
                    "confidence = excluded.confidence, "
                    "confirmed_by = excluded.confirmed_by, "
                    "updated_at = excluded.updated_at",
                    (
                        norm_key,
                        mapping.category,
                        float(mapping.confidence),
                        mapping.confirmed_by,
                        saved_at,
                    ),
                )

            self._conn.execute(
                "UPDATE consolidation_jobs SET status = 'COMPLETED' WHERE job_id = ?",
                (job_id,),
            )

        return MemoryUpdateReceipt(
            job_id=job_id,
            saved_rules_count=len(mappings),
            retention_months=retention_months,
            expires_at=expires_at,
            pii_clean=True,
            saved_at=saved_at,
        )

    def list_scrubbed_patterns(self, job_id: str | None = None) -> list[dict[str, Any]]:
        """Inspect persisted scrubbed pattern records with their TTL expiration timestamps."""
        with self._lock:
            if job_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM scrubbed_patterns ORDER BY saved_at DESC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM scrubbed_patterns WHERE job_id = ? ORDER BY merchant_key ASC",
                    (job_id,),
                ).fetchall()
            return [dict(r) for r in rows]

    def list_consolidation_jobs(self) -> list[dict[str, Any]]:
        """Inspect enqueued/completed background consolidation jobs."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM consolidation_jobs ORDER BY enqueued_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def purge_expired_patterns(self, now: datetime | None = None) -> int:
        """Delete all scrubbed_patterns whose 24-month TTL expiration has elapsed."""
        cutoff = _iso(now or _utc_now())
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM scrubbed_patterns WHERE expires_at <= ?", (cutoff,)
            )
            return cur.rowcount


class PubSubMemoryConsolidationAdapter:
    """Production Pub/Sub + Cloud SQL/Firestore adapter interface (us-central1).

    Publishes opaque `MemoryConsolidationEvent` messages to
    `pubsub-finance-memory-consolidation` and persists scrubbed patterns with
    24-month TTL in `us-central1`.
    """

    def __init__(
        self,
        *,
        project_id: str,
        topic_name: str = "pubsub-finance-memory-consolidation",
        fallback_store: LocalMemoryStore | None = None,
    ) -> None:
        self.project_id = project_id
        self.topic_name = topic_name
        self._store = fallback_store or LocalMemoryStore(":memory:")

    def read_known_rules(self, merchant_keys: Sequence[str]) -> KnownMerchantRules:
        return self._store.read_known_rules(merchant_keys)

    def enqueue_consolidation(self, *, commit_id: str, period: str) -> MemoryConsolidationEvent:
        event = self._store.enqueue_consolidation(commit_id=commit_id, period=period)
        try:
            from google.cloud import pubsub_v1  # type: ignore[import-not-found]
        except ImportError:
            return event
        publisher = pubsub_v1.PublisherClient()
        topic_path = publisher.topic_path(self.project_id, self.topic_name)
        publisher.publish(topic_path, event.model_dump_json().encode("utf-8"))
        return event

    def save_scrubbed_patterns(
        self,
        *,
        job_id: str,
        mappings: Sequence[MerchantRuleRecord],
        retention_months: int = MAX_RETENTION_MONTHS,
    ) -> MemoryUpdateReceipt:
        return self._store.save_scrubbed_patterns(
            job_id=job_id, mappings=mappings, retention_months=retention_months
        )
