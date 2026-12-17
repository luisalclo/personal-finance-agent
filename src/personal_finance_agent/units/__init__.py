"""Deployable Agent Runtime units (U0-U6) for Personal Finance Agent.

Inventory:
- U0 (`u0_root_coordinator`): PersonalFinanceRootCoordinator (W0, T01, 0 LLMs — X17)
- U1 (`u1_intake_scrubber`): StatementIntakePrivacyScrubber (W1, T02/T03/T04, 0 LLMs)
- U2 (`u2_expense_entry_gate1`): ExpenseEntryGate1Coordinator (W2, T05/T07/T08/T09, 0 LLMs)
- U3 (`u3_ledger_memory_updater`): MultiPeriodLedgerMemoryUpdater (W3, T10 + WAIT_ALL)
- U4 (`u4_insights_verifier`): SpendingInsightsPolicyVerifier (W4 + A2 gemini-4-neon, max-2)
- U5 (`u5_review_close_gate2`): PeriodReviewCloseController (W5, 10% spot-check, T18/T19/T20)
- U6 (`u6_merchant_quarantine`): MerchantCategorizationQuarantine (A1 gemini-4-neon, tools=[])
"""

from personal_finance_agent.units.u0_root_coordinator import (
    PersonalFinanceRootCoordinator,
    RunSummary,
    build_root_workflow,
)
from personal_finance_agent.units.u1_intake_scrubber import (
    StatementIntakePrivacyScrubber,
    W1IntakeResult,
    build_w1_workflow,
)
from personal_finance_agent.units.u2_expense_entry_gate1 import (
    ExpenseEntryGate1Coordinator,
    W2EntryResult,
    build_w2_workflow,
)
from personal_finance_agent.units.u3_ledger_memory_updater import (
    MultiPeriodLedgerMemoryUpdater,
    W3TrackingResult,
    build_w3_workflow,
)
from personal_finance_agent.units.u4_insights_verifier import (
    A2Backend,
    DeterministicInsightsBackend,
    SpendingInsightsPolicyVerifier,
    T16VerificationResult,
    VertexGeminiA2Backend,
    W4InsightsResult,
    build_a2_agent,
    build_w4_workflow,
    verify_draft_brief,
)
from personal_finance_agent.units.u5_review_close_gate2 import (
    PeriodReviewCloseController,
    W5CloseResult,
    build_w5_workflow,
    sample_routine_spot_check,
)
from personal_finance_agent.units.u6_merchant_quarantine import (
    A1A2AApplication,
    A1AgentCard,
    A1Backend,
    A1QuarantineResult,
    DeterministicMerchantBackend,
    MerchantCategorizationQuarantine,
    VertexGeminiA1Backend,
    build_a1_a2a_app,
    build_a1_agent,
    build_a1_app,
)

__all__ = [
    # U0
    "PersonalFinanceRootCoordinator",
    "RunSummary",
    "build_root_workflow",
    # U1
    "StatementIntakePrivacyScrubber",
    "W1IntakeResult",
    "build_w1_workflow",
    # U2
    "ExpenseEntryGate1Coordinator",
    "W2EntryResult",
    "build_w2_workflow",
    # U3
    "MultiPeriodLedgerMemoryUpdater",
    "W3TrackingResult",
    "build_w3_workflow",
    # U4
    "A2Backend",
    "DeterministicInsightsBackend",
    "VertexGeminiA2Backend",
    "SpendingInsightsPolicyVerifier",
    "T16VerificationResult",
    "W4InsightsResult",
    "build_a2_agent",
    "build_w4_workflow",
    "verify_draft_brief",
    # U5
    "PeriodReviewCloseController",
    "W5CloseResult",
    "build_w5_workflow",
    "sample_routine_spot_check",
    # U6
    "A1A2AApplication",
    "A1AgentCard",
    "A1Backend",
    "A1QuarantineResult",
    "DeterministicMerchantBackend",
    "VertexGeminiA1Backend",
    "MerchantCategorizationQuarantine",
    "build_a1_a2a_app",
    "build_a1_agent",
    "build_a1_app",
]
