"""Shared platform infrastructure for Personal Finance Agent."""

from personal_finance_agent.shared.audit_writer import (
    AuditEvent,
    AuditWriteError,
    AuditWriter,
)
from personal_finance_agent.shared.config import (
    CONTRACT_HASHES,
    DEFAULT_DEV_HMAC_SECRET,
    DEFAULT_LOCATION,
    DEFAULT_MODEL_LOCATION,
    DEFAULT_MODEL_NAME,
    DEFAULT_OWNER_NAME,
    UNIT_SPECS,
    AppConfig,
    load_config,
)
from personal_finance_agent.shared.gate_callbacks import (
    GATE1_RUBBER_STAMP_MAX_SECONDS,
    GATE2_RUBBER_STAMP_MAX_SECONDS,
    RUBBER_STAMP_UNCHANGED_RATIO,
    GateCallbackError,
    GateCallbackHandler,
    sign_gate_callback,
    verify_gate_callback,
)
from personal_finance_agent.shared.session_store import (
    DEFAULT_TTL_DAYS,
    SessionStore,
    SessionStoreError,
)
from personal_finance_agent.shared.tool_pipeline import (
    GuardDeniedError,
    PolicyDeniedError,
    RateLimitExceededError,
    ToolExecutionResult,
    ToolPipeline,
    ToolPipelineError,
    ToolSpec,
    UnauthorizedCallerError,
)

__all__ = [
    "AppConfig",
    "CONTRACT_HASHES",
    "DEFAULT_DEV_HMAC_SECRET",
    "DEFAULT_LOCATION",
    "DEFAULT_MODEL_LOCATION",
    "DEFAULT_MODEL_NAME",
    "DEFAULT_OWNER_NAME",
    "UNIT_SPECS",
    "load_config",
    "AuditEvent",
    "AuditWriteError",
    "AuditWriter",
    "DEFAULT_TTL_DAYS",
    "SessionStore",
    "SessionStoreError",
    "GATE1_RUBBER_STAMP_MAX_SECONDS",
    "GATE2_RUBBER_STAMP_MAX_SECONDS",
    "RUBBER_STAMP_UNCHANGED_RATIO",
    "GateCallbackError",
    "GateCallbackHandler",
    "sign_gate_callback",
    "verify_gate_callback",
    "GuardDeniedError",
    "PolicyDeniedError",
    "RateLimitExceededError",
    "ToolExecutionResult",
    "ToolPipeline",
    "ToolPipelineError",
    "ToolSpec",
    "UnauthorizedCallerError",
]
