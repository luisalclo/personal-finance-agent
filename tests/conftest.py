"""Shared pytest fixtures for the Personal Finance Agent test suite."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from personal_finance_agent.guards.policy_engine import PolicyEngine
from personal_finance_agent.schemas.finance_models import (
    AnalyticsContextInput,
    PeriodTotalsSummary,
    ScrubbedExpenseLine,
)
from personal_finance_agent.schemas.tool_models import RuntimeEnvelope
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import CONTRACT_HASHES, AppConfig, load_config
from personal_finance_agent.shared.gate_callbacks import GateCallbackHandler
from personal_finance_agent.shared.session_store import SessionStore
from personal_finance_agent.shared.tool_pipeline import ToolPipeline

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_HMAC_SECRET = "test-only-hmac-secret-key-for-unit-and-e2e-verification"  # noqa: S105


@pytest.fixture()
def tmp_config(tmp_path: Path) -> AppConfig:
    """Isolated AppConfig backed by temporary state paths."""
    return load_config(
        {
            "runtime_mode": "local",
            "state_dir": tmp_path / "pfa_state",
            "gate_hmac_secret": TEST_HMAC_SECRET,
            "go_live_gate_all_new": False,
        }
    )


@pytest.fixture()
def policy_engine() -> PolicyEngine:
    """Embedded fail-closed Python mirror of all 9 OPA governance rules."""
    return PolicyEngine()


@pytest.fixture()
def audit_writer(tmp_config: AppConfig) -> AuditWriter:
    """Zero-PII JSONL audit writer isolated to tmp_path."""
    return AuditWriter(log_path=tmp_config.audit_log_path)


@pytest.fixture()
def session_store(tmp_config: AppConfig) -> SessionStore:
    """Durable Gate 1 / Gate 2 session store isolated to tmp_path."""
    return SessionStore(store_path=tmp_config.session_store_path)


@pytest.fixture()
def tool_pipeline(policy_engine: PolicyEngine, audit_writer: AuditWriter) -> ToolPipeline:
    """5-stage governed tool execution pipeline."""
    return ToolPipeline(policy_engine=policy_engine, audit_writer=audit_writer)


@pytest.fixture()
def gate_callback_handler(
    session_store: SessionStore, audit_writer: AuditWriter
) -> GateCallbackHandler:
    """HMAC-verified Gate 1 / Gate 2 callback handler."""
    return GateCallbackHandler(
        session_store=session_store,
        audit_writer=audit_writer,
        hmac_secret=TEST_HMAC_SECRET,
    )


def make_envelope(
    unit: str = "W1",
    *,
    trace_id: str = "trace-test-001",
    intake_id: str | None = "intake-2026-11-001",
    period: str | None = "2026-11",
) -> RuntimeEnvelope:
    """Build a valid RuntimeEnvelope for a given contract unit."""
    return RuntimeEnvelope(
        trace_id=trace_id,
        caller_unit=unit,  # type: ignore[arg-type]
        contract_id=unit,  # type: ignore[arg-type]
        contract_version_hash=CONTRACT_HASHES[unit],
        id1_on_behalf_of="Luis Alcantara",
        id2_agent_identity=f"agent-identity-{unit.lower()}",
        intake_id=intake_id,
        period=period,
    )


@pytest.fixture()
def sample_scrubbed_lines() -> list[ScrubbedExpenseLine]:
    """Synthetic scrubbed MXN expense lines with zero PII."""
    return [
        ScrubbedExpenseLine(
            line_id="L001",
            transaction_date="2026-11-03",
            merchant_scrubbed="SUPERAMA POLANCO CDMX",
            amount_mxn=Decimal("1850.50"),
        ),
        ScrubbedExpenseLine(
            line_id="L002",
            transaction_date="2026-11-05",
            merchant_scrubbed="CAFE QUENTIN ROMA",
            amount_mxn=Decimal("245.00"),
        ),
        ScrubbedExpenseLine(
            line_id="L003",
            transaction_date="2026-11-10",
            merchant_scrubbed="AEROMEXICO BOLETO NACIONAL",
            amount_mxn=Decimal("12450.00"),
        ),
    ]


@pytest.fixture()
def sample_analytics_context() -> AnalyticsContextInput:
    """Multi-period deterministic MXN analytics context for A2 tests."""
    prior = PeriodTotalsSummary(
        period="2026-10",
        total_expenses_mxn=Decimal("18500.00"),
        category_totals_mxn={
            "Groceries": Decimal("6200.00"),
            "Dining & Coffee": Decimal("3800.00"),
            "Housing & Utilities": Decimal("6500.00"),
            "Subscriptions & Software": Decimal("2000.00"),
        },
        mom_change_pct=None,
        yoy_change_pct=None,
    )
    current = PeriodTotalsSummary(
        period="2026-11",
        total_expenses_mxn=Decimal("22400.00"),
        category_totals_mxn={
            "Groceries": Decimal("6400.00"),
            "Dining & Coffee": Decimal("6100.00"),
            "Housing & Utilities": Decimal("6500.00"),
            "Subscriptions & Software": Decimal("3400.00"),
        },
        mom_change_pct=21.08,
        yoy_change_pct=None,
    )
    return AnalyticsContextInput(
        current_summary=current,
        prior_summaries=[prior],
        budget_targets_mxn={
            "Groceries": Decimal("6500.00"),
            "Dining & Coffee": Decimal("4000.00"),
            "Housing & Utilities": Decimal("6500.00"),
            "Subscriptions & Software": Decimal("2500.00"),
        },
    )


@pytest.fixture()
def strict_model_classes() -> list[type[Any]]:
    """Return every StrictModel subclass across finance, tool, and gate schema modules."""
    import inspect

    from personal_finance_agent.schemas import finance_models, gate_models, tool_models
    from personal_finance_agent.schemas.finance_models import StrictModel

    seen: dict[str, type[Any]] = {}
    for mod in (finance_models, tool_models, gate_models):
        for _, obj in inspect.getmembers(mod, inspect.isclass):
            if issubclass(obj, StrictModel) and obj is not StrictModel:
                seen[obj.__name__] = obj
    return list(seen.values())
