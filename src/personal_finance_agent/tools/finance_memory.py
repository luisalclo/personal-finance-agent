"""Financial Memory Store tools (finance-memory-mcp / SRC-020) — T05, T13, T14.

All 3 tools have `llm_callable=False`:
- `memory_MerchantRules_readKnown` (T05, caller: W2)
- `memory_ConsolidationJob_enqueueRun` (T13, caller: W3)
- `memory_SpendingPatterns_saveScrubbed` (T14, caller: W3)
"""

from __future__ import annotations

from typing import Any

from personal_finance_agent.guards.guards import (
    guard_memory_job_enqueue,
    guard_memory_prewrite_pii_scan,
)
from personal_finance_agent.guards.pii_scrubber import PIIDetectedError, assert_zero_pii
from personal_finance_agent.schemas.tool_models import (
    EnqueueConsolidationInput,
    KnownMerchantRules,
    MemoryConsolidationEvent,
    MemoryUpdateReceipt,
    ReadKnownMerchantRulesInput,
    SaveScrubbedPatternsInput,
)
from personal_finance_agent.storage.ledger_store import LedgerStoreProtocol
from personal_finance_agent.storage.memory_store import MemoryStoreProtocol


def memory_MerchantRules_readKnown(
    payload: ReadKnownMerchantRulesInput | dict[str, Any],
    *,
    memory_store: MemoryStoreProtocol,
) -> KnownMerchantRules:
    """T05: Read confirmed merchant-to-category rules for deterministic lookup.

    Single-system read-only tool (`finance-memory-mcp` / `SRC-020`, `llm_callable=False`,
    allowed caller: `W2`). Resolves scrubbed merchant keys against previously confirmed
    rules in the `merchant_rules` collection so only genuinely unknown merchants are
    routed to isolated remote agent `A1`.

    Args:
        payload (ReadKnownMerchantRulesInput | dict[str, Any]): Strictly validated lookup
            request containing:
            - `merchant_keys` (list[str]): Scrubbed merchant description keys to look up
              deterministically (case- and whitespace-normalized during lookup).
        memory_store (MemoryStoreProtocol): Financial Memory Store adapter scoped to
            read-only queries on `merchant_rules`.

    Returns:
        KnownMerchantRules: Lookup result mapping found input keys in `matched_rules`
            (`dict[str, MerchantRuleRecord]`) and listing remaining keys in
            `unmatched_keys`.

    Raises:
        pydantic.ValidationError: If `payload` fails `ReadKnownMerchantRulesInput`
            validation.
    """
    req = (
        payload
        if isinstance(payload, ReadKnownMerchantRulesInput)
        else ReadKnownMerchantRulesInput.model_validate(payload)
    )
    return memory_store.read_known_rules(req.merchant_keys)


def memory_ConsolidationJob_enqueueRun(
    payload: EnqueueConsolidationInput | dict[str, Any],
    *,
    memory_store: MemoryStoreProtocol,
    ledger_store: LedgerStoreProtocol | None = None,
) -> MemoryConsolidationEvent:
    """T13: Queue an asynchronous background consolidation job referencing opaque commit IDs.

    Single-system non-mutating queue tool (`finance-memory-mcp` / `SRC-020`,
    `llm_callable=False`, allowed caller: `W3`). Publishes an opaque-ID consolidation job
    without blocking `T11`/`T12` rollups and rejects uncommitted or empty `commit_id`
    values fail-closed (`W3-B5`).

    Args:
        payload (EnqueueConsolidationInput | dict[str, Any]): Strictly validated enqueue
            request containing:
            - `commit_id` (str, 1..64 chars): Opaque ledger commit identifier emitted by
              T10 (`ledger_ExpenseRows_commitBatch`).
            - `period` (str, pattern `YYYY-MM`): Financial period associated with the
              committed expense batch.
        memory_store (MemoryStoreProtocol): Financial Memory Store adapter backing the
            consolidation queue (`pubsub-finance-memory-consolidation` in production).
        ledger_store (LedgerStoreProtocol | None): Optional canonical ledger store; when
            provided, verifies `ledger_store.commit_exists(commit_id)` before enqueueing
            (`W3-B5`).

    Returns:
        MemoryConsolidationEvent: Event record containing deterministic `job_id`,
            `commit_id`, `period`, `status` (`"ENQUEUED"` or `"COMPLETED"`), and UTC
            `enqueued_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `EnqueueConsolidationInput` validation.
        ValueError: If `commit_id` is blank or has not been committed in `ledger_store`
            (`W3-B5`).
    """
    req = (
        payload
        if isinstance(payload, EnqueueConsolidationInput)
        else EnqueueConsolidationInput.model_validate(payload)
    )
    if not guard_memory_job_enqueue(req.commit_id):
        raise ValueError("W3-B5 violation: commit_id must be non-empty.")
    if ledger_store is not None and not ledger_store.commit_exists(req.commit_id):
        raise ValueError(
            f"W3-B5 violation: commit_id {req.commit_id!r} has not been committed in ledger."
        )
    return memory_store.enqueue_consolidation(commit_id=req.commit_id, period=req.period)


def memory_SpendingPatterns_saveScrubbed(
    payload: SaveScrubbedPatternsInput | dict[str, Any],
    *,
    memory_store: MemoryStoreProtocol,
) -> MemoryUpdateReceipt:
    """T14: Save confirmed merchant rules & patterns with pre-write PII check and 24m TTL.

    Single-system reversible-write tool (`finance-memory-mcp` / `SRC-020`,
    `llm_callable=False`, allowed caller: `W3`). Runs fail-closed two-stage pre-write PII
    scanning (`assert_zero_pii` + `guard_memory_prewrite_pii_scan`) and enforces a strict
    maximum 24-month (730-day) TTL expiration on all stored extracts (`W3-B4`, `CONF-03`).

    Args:
        payload (SaveScrubbedPatternsInput | dict[str, Any]): Strictly validated save
            request containing:
            - `job_id` (str, 1..64 chars): Background consolidation job identifier emitted
              by T13 (`memory_ConsolidationJob_enqueueRun`).
            - `mappings` (list[MerchantRuleRecord]): Confirmed scrubbed merchant-to-category
              mappings (`merchant_key`, `category`, `confidence`, `confirmed_by`,
              `updated_at`) to persist in `scrubbed_patterns` and `merchant_rules`.
            - `retention_months` (int, 1..24, default `24`): Extract TTL in months;
              strictly capped at 24 months / 730 days (`CONF-03`).
        memory_store (MemoryStoreProtocol): Financial Memory Store adapter enforcing
            pre-write PII checks and TTL expiration timestamps.

    Returns:
        MemoryUpdateReceipt: Persistence receipt carrying `job_id`, `saved_rules_count`,
            `retention_months`, ISO-8601 UTC `expires_at` TTL timestamp, `pii_clean=True`,
            and UTC `saved_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `SaveScrubbedPatternsInput` validation
            (including `retention_months > 24` or `< 1`).
        PIIDetectedError: If any raw banking PII is detected in the serialized payload
            (`W3-B4`).
        ValueError: If `job_id` is blank or retention constraints are violated.
    """
    req = (
        payload
        if isinstance(payload, SaveScrubbedPatternsInput)
        else SaveScrubbedPatternsInput.model_validate(payload)
    )
    serialized = req.model_dump_json()
    assert_zero_pii(serialized, context="T14.memory_SpendingPatterns_saveScrubbed")
    if not guard_memory_prewrite_pii_scan(serialized, req.retention_months):
        raise PIIDetectedError(
            "W3-B4 fail-closed: memory pattern write rejected (PII detected or retention > 24m)."
        )
    return memory_store.save_scrubbed_patterns(
        job_id=req.job_id,
        mappings=req.mappings,
        retention_months=req.retention_months,
    )
