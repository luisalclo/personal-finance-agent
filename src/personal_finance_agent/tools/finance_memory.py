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
    """T05: Read confirmed merchant-to-category rules for deterministic lookup."""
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
    """T13: Queue an asynchronous background consolidation job referencing opaque commit IDs."""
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
    """T14: Save confirmed merchant rules & patterns with pre-write PII check and 24m TTL."""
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
