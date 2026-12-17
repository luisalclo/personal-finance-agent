"""Mandatory 5-stage deterministic tool execution pipeline.

Every invocation of all 15 single-system tools (`llm_callable=False`) flows through:
  Stage 1: Caller allow-list, llm_callable=False check, rate limit, & pure-Python guard
  Stage 2: OPA PolicyEngine evaluation (fail-closed)
  Stage 3: Write-ahead zero-PII audit intent log (blocks execution on failure)
  Stage 4: Idempotent tool execution (with bounded retry for transient read/network errors)
  Stage 5: OpenTelemetry trace span & post-action audit outcome log
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypeVar

from opentelemetry import trace

from personal_finance_agent.guards.policy_engine import PolicyDecision, PolicyEngine
from personal_finance_agent.schemas.tool_models import RuntimeEnvelope
from personal_finance_agent.shared.audit_writer import AuditEvent, AuditWriteError, AuditWriter

TOut = TypeVar("TOut")

_TRACER = trace.get_tracer("personal_finance_agent.tool_pipeline")


class ToolPipelineError(RuntimeError):
    """Base fail-closed error raised by ToolPipeline."""


class UnauthorizedCallerError(ToolPipelineError):
    """Raised when an unauthorized unit or LLM agent attempts to invoke a tool."""


class GuardDeniedError(ToolPipelineError):
    """Raised when a Stage 1 pure-Python guard returns False or raises."""


class PolicyDeniedError(ToolPipelineError):
    """Raised when a Stage 2 OPA policy rule denies execution or fails closed."""


class RateLimitExceededError(ToolPipelineError):
    """Raised when a tool exceeds its per-minute rate limit."""


@dataclass(frozen=True)
class ToolSpec:
    """Declarative governance metadata for a registered single-system tool."""

    name: str
    server: str
    backing_system: str
    allowed_callers: tuple[str, ...]
    side_effect: str
    rate_limit_per_minute: int = 30
    llm_callable: bool = False


@dataclass(frozen=True)
class ToolExecutionResult[TOut]:
    """Structured result emitted by Stage 5 of ToolPipeline."""

    tool_name: str
    idempotency_key: str
    output: TOut
    trace_id: str
    cached: bool
    policy_decision: PolicyDecision | None
    intent_event: AuditEvent
    outcome_event: AuditEvent


class ToolPipeline:
    """5-stage governed execution pipeline for all 15 deterministic workflow tools."""

    def __init__(
        self,
        policy_engine: PolicyEngine,
        audit_writer: AuditWriter,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Initialize the 5-stage deterministic tool execution pipeline.

        Args:
            policy_engine: Fail-closed `PolicyEngine` evaluating the 9 OPA governance rules.
            audit_writer: Zero-PII write-ahead `AuditWriter` logging intents and outcomes.
            clock: Optional monotonic clock callable for deterministic rate-limit testing.
        """
        self.policy_engine = policy_engine
        self.audit_writer = audit_writer
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._idempotency_cache: dict[tuple[str, str], Any] = {}
        self._rate_windows: dict[str, deque[float]] = {}
        self._dlq: list[dict[str, Any]] = []

    @property
    def dead_letter_queue(self) -> list[dict[str, Any]]:
        """Inspect dead-lettered tool errors (mirrors dlq-personal-finance-tools)."""
        with self._lock:
            return list(self._dlq)

    def _check_rate_limit(self, tool_name: str, limit_per_minute: int) -> None:
        now = self._clock()
        with self._lock:
            window = self._rate_windows.setdefault(tool_name, deque())
            while window and (now - window[0]) >= 60.0:
                window.popleft()
            if len(window) >= limit_per_minute:
                raise RateLimitExceededError(
                    f"Tool {tool_name!r} exceeded rate limit ({limit_per_minute}/min)."
                )
            window.append(now)

    def execute(
        self,
        *,
        spec: ToolSpec,
        envelope: RuntimeEnvelope,
        phase: str,
        idempotency_key: str,
        handler: Callable[[], TOut],
        guard_fn: Callable[[], bool] | None = None,
        guard_name: str = "inline_guard",
        policy_rule: str | None = None,
        policy_input: dict[str, Any] | None = None,
        audit_metadata: dict[str, Any] | None = None,
        max_retries: int = 0,
    ) -> ToolExecutionResult[TOut]:
        """Run a single-system tool through all 5 mandatory governance stages.

        Args:
            spec: Declarative `ToolSpec` metadata (`allowed_callers`, `llm_callable=False`,
                rate limit).
            envelope: Runtime correlation and identity envelope for the invoking workflow unit.
            phase: Lifecycle phase name recorded on audit events.
            idempotency_key: Deterministic non-empty key preventing duplicate tool side effects.
            handler: Zero-argument callable executing the validated backing tool adapter.
            guard_fn: Optional Stage 1 pure-Python guard predicate (fail-closed on False/exception).
            guard_name: Human-readable guard name reported on denial.
            policy_rule: Optional Stage 2 OPA rule name evaluated via `PolicyEngine`.
            policy_input: Structured input dictionary passed to `policy_rule`.
            audit_metadata: Optional zero-PII metadata merged onto write-ahead & outcome events.
            max_retries: Number of retries for transient execution errors before DLQ routing.

        Returns:
            `ToolExecutionResult` containing the tool output, idempotency replay flag,
            policy decision, and correlated intent/outcome audit events.

        Raises:
            ToolPipelineError: When `idempotency_key` is empty.
            UnauthorizedCallerError: When an LLM agent (`A1`/`A2`) or unlisted caller
                invokes the tool.
            RateLimitExceededError: When the per-minute tool rate limit is exceeded.
            GuardDeniedError: When `guard_fn` returns False or raises.
            PolicyDeniedError: When `policy_rule` denies or fails closed.
            AuditWriteError: When Stage 3 write-ahead audit persistence fails or detects PII.
        """
        if not idempotency_key or not idempotency_key.strip():
            raise ToolPipelineError("idempotency_key must be non-empty.")

        with _TRACER.start_as_current_span(f"tool_pipeline.{spec.name}") as span:
            span.set_attribute("pfa.trace_id", envelope.trace_id)
            span.set_attribute("pfa.tool_name", spec.name)
            span.set_attribute("pfa.caller_unit", envelope.caller_unit)
            span.set_attribute("pfa.idempotency_key", idempotency_key)

            # -----------------------------------------------------------------
            # Stage 1: Caller IAM scope, llm_callable=False, rate limit & guard
            # -----------------------------------------------------------------
            if spec.llm_callable:
                raise UnauthorizedCallerError(
                    f"DP5/R6 violation: tool {spec.name!r} must have llm_callable=False."
                )
            if envelope.caller_unit in {"A1", "A2"}:
                raise UnauthorizedCallerError(
                    f"DP5 violation: LLM agent {envelope.caller_unit!r} cannot call tools directly."
                )
            if envelope.caller_unit not in spec.allowed_callers:
                raise UnauthorizedCallerError(
                    f"Caller {envelope.caller_unit!r} not in allowed_callers "
                    f"{spec.allowed_callers} for tool {spec.name!r}."
                )

            self._check_rate_limit(spec.name, spec.rate_limit_per_minute)

            if guard_fn is not None:
                try:
                    passed = bool(guard_fn())
                except Exception as exc:  # noqa: BLE001 — fail-closed
                    raise GuardDeniedError(
                        f"Guard {guard_name!r} raised exception for {spec.name!r}: {exc}"
                    ) from exc
                if not passed:
                    raise GuardDeniedError(
                        f"Guard {guard_name!r} denied execution of {spec.name!r}."
                    )

            # -----------------------------------------------------------------
            # Stage 2: OPA Policy evaluation (fail-closed)
            # -----------------------------------------------------------------
            policy_decision: PolicyDecision | None = None
            if policy_rule is not None:
                policy_decision = self.policy_engine.evaluate(
                    policy_rule, policy_input or {}
                )
                if not policy_decision.allowed:
                    span.set_attribute("pfa.policy_denied", True)
                    raise PolicyDeniedError(
                        f"Policy {policy_rule!r} denied {spec.name!r}: {policy_decision.reason}"
                    )

            # -----------------------------------------------------------------
            # Stage 3: Write-ahead zero-PII audit intent (blocks tool on error)
            # -----------------------------------------------------------------
            base_meta: dict[str, Any] = {
                "server": spec.server,
                "backing_system": spec.backing_system,
                "side_effect": spec.side_effect,
                "idempotency_key": idempotency_key,
            }
            if policy_decision is not None:
                base_meta["policy_rule"] = policy_decision.rule
                base_meta["policy_engine"] = policy_decision.engine
            if audit_metadata:
                base_meta.update(audit_metadata)

            try:
                intent_event = self.audit_writer.write_intent(
                    envelope,
                    action_name=spec.name,
                    phase=phase,
                    metadata=base_meta,
                )
            except AuditWriteError:
                span.set_attribute("pfa.audit_blocked", True)
                raise

            # -----------------------------------------------------------------
            # Stage 4: Idempotent tool execution (bounded retries on transient)
            # -----------------------------------------------------------------
            cache_key = (spec.name, idempotency_key)
            with self._lock:
                if cache_key in self._idempotency_cache:
                    cached_output = self._idempotency_cache[cache_key]
                    outcome_event = self.audit_writer.write_outcome(
                        envelope,
                        action_name=spec.name,
                        phase=phase,
                        outcome="IDEMPOTENT_REPLAY",
                        metadata=base_meta,
                    )
                    return ToolExecutionResult(
                        tool_name=spec.name,
                        idempotency_key=idempotency_key,
                        output=cached_output,
                        trace_id=envelope.trace_id,
                        cached=True,
                        policy_decision=policy_decision,
                        intent_event=intent_event,
                        outcome_event=outcome_event,
                    )

            last_exc: Exception | None = None
            attempts = max(1, max_retries + 1)
            output: TOut | None = None
            for attempt in range(attempts):
                try:
                    output = handler()
                    last_exc = None
                    break
                except (
                    UnauthorizedCallerError,
                    GuardDeniedError,
                    PolicyDeniedError,
                    AuditWriteError,
                ):
                    raise
                except Exception as exc:  # noqa: BLE001
                    last_exc = exc
                    if attempt + 1 >= attempts:
                        with self._lock:
                            self._dlq.append(
                                {
                                    "tool_name": spec.name,
                                    "idempotency_key": idempotency_key,
                                    "trace_id": envelope.trace_id,
                                    "error_type": type(exc).__name__,
                                }
                            )
                        self.audit_writer.write_outcome(
                            envelope,
                            action_name=spec.name,
                            phase=phase,
                            outcome="ERROR_DLQ",
                            metadata={**base_meta, "error_type": type(exc).__name__},
                        )
                        raise

            assert last_exc is None  # pragma: no cover

            with self._lock:
                self._idempotency_cache[cache_key] = output

            # -----------------------------------------------------------------
            # Stage 5: Post-action audit outcome & OTel span completion
            # -----------------------------------------------------------------
            span.set_attribute("pfa.outcome", "SUCCESS")
            outcome_event = self.audit_writer.write_outcome(
                envelope,
                action_name=spec.name,
                phase=phase,
                outcome="SUCCESS",
                metadata=base_meta,
            )

            return ToolExecutionResult(
                tool_name=spec.name,
                idempotency_key=idempotency_key,
                output=output,  # type: ignore[arg-type]
                trace_id=envelope.trace_id,
                cached=False,
                policy_decision=policy_decision,
                intent_event=intent_event,
                outcome_event=outcome_event,
            )
