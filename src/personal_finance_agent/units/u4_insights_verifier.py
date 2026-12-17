"""U4: Spending Insights & Policy Verifier (W4 + in-process A2).

Architecture & Security Invariants:
- Unit: spending-insights-policy-verifier (U4)
- Contracts: W4 (`6fda2c7177cbe8a5`) and A2 (`f46bd0813f84a3bd`)
- Tasks: T15 (Analyze spending trends — A2), T16 (Verify insight rules), T17 (Deliver brief)
- Unified Model: gemini-4-neon (temperature=0.0, strict JSON DraftInsightsBriefOutput)
- Execution Modality 1: ZERO tools (`tools=[]`), ZERO code execution, `include_contents="none"`
- Strict Bounded Loop: max_iterations=2 (initial draft + at most 1 retry)
- Deterministic T16 verification:
  * Exact MXN 0.00 numeric parity against PeriodTotalsSummary (`verify_insights_numeric_parity`)
  * Zero regulated tax, legal, investment, or money-movement advice (non-advisory guard)
  * Zero tools bound to A2 (`guard_a2_zero_tools`)
  * Zero personal banking PII (`guard_statement_pdf_scrub_zero_pii`)
- Owner-only delivery via T17 (`portal_InsightsBrief_deliverReport`) gated by OPA
  `allow_insights_brief_delivery`, `guard_insights_delivery_verified`, and
  `guard_w4_portal_only_scope`.
"""

from __future__ import annotations

import inspect
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal, Protocol
from uuid import uuid4

from google.adk import Workflow
from google.adk.agents import LlmAgent
from google.adk.workflow import START, FunctionNode
from google.genai import types as genai_types
from pydantic import ValidationError

from personal_finance_agent.guards.guards import (
    guard_a2_non_advisory_and_parity,
    guard_a2_zero_tools,
    guard_insights_delivery_verified,
    guard_statement_pdf_scrub_zero_pii,
    guard_w4_portal_only_scope,
    verify_insights_numeric_parity,
)
from personal_finance_agent.prompts.loader import (
    LoadedPrompt,
    load_verified_prompt,
    render_a2_prompt,
)
from personal_finance_agent.schemas.finance_models import (
    AnalyticsContextInput,
    DraftInsightsBriefOutput,
    PeriodTotalsSummary,
    SpendingAnomalyItem,
    SpendingRecommendationItem,
)
from personal_finance_agent.schemas.tool_models import (
    BriefDeliveryReceipt,
    DeliverInsightsBriefInput,
    RuntimeEnvelope,
)
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import (
    CONTRACT_HASHES,
    DEFAULT_DEEP_MODEL_NAME,
    DEFAULT_MODEL_LOCATION,
    DEFAULT_MODEL_NAME,
    AppConfig,
    load_config,
)
from personal_finance_agent.shared.model_router import (
    ModelRouteDecision,
    ModelRouter,
    ModelTier,
)
from personal_finance_agent.shared.tool_pipeline import ToolPipeline, ToolSpec

UNIT_ID = "U4"
SPEC_ID = "spending-insights-policy-verifier"
W4_CONTRACT_ID = "W4"
W4_CONTRACT_HASH = CONTRACT_HASHES["W4"]
A2_CONTRACT_ID = "A2"
A2_CONTRACT_HASH = CONTRACT_HASHES["A2"]
EXECUTION_MODALITY = "MODALITY_1_STRUCTURED_JSON_ONLY"
MAX_LOOP_ITERATIONS = 2
MAX_A2_LLM_TURNS = 2
MAX_A2_TOOL_CALLS = 0

NON_ADVISORY_NOTICE = (
    "For personal budgeting visibility and expense tracking only; not licensed tax, "
    "legal, or regulated investment advice, and no automated money movement is performed."
)


class A2Backend(Protocol):
    """Pluggable inference backend for in-process A2 Financial Insights Analyst."""

    def synthesize(
        self,
        context: AnalyticsContextInput,
        rendered_prompt: str,
        *,
        verification_feedback: str | None = None,
    ) -> DraftInsightsBriefOutput | dict[str, Any] | str:
        """Return structured DraftInsightsBriefOutput (or raw JSON/dict to validate)."""
        ...


@dataclass(frozen=True)
class T16VerificationResult:
    """Deterministic outcome of T16 (verify_insight_rules)."""

    passed: bool
    numeric_parity_verified: bool
    prohibited_advice_detected: bool
    pii_clean: bool
    zero_tools_verified: bool
    failure_reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class W4InsightsResult:
    """Typed outcome of U4 (W4 + A2) spending insights verification and delivery."""

    status: Literal["delivered", "escalated", "verified_not_delivered"]
    period: str
    iterations_used: int
    draft_brief: DraftInsightsBriefOutput | None
    verification: T16VerificationResult
    delivery_receipt: BriefDeliveryReceipt | None = None
    escalation_reason: str | None = None
    prompt_sha256_short: str = ""
    model_name: str = DEFAULT_DEEP_MODEL_NAME
    model_tier: str = ModelTier.DEEP_REASONING.value
    route_decision: ModelRouteDecision | None = None


class DeterministicInsightsBackend:
    """Deterministic, reproducible offline backend for A2 (MXN 0.00 parity guaranteed).

    Grounds 100% of cited MXN figures verbatim in `AnalyticsContextInput`, produces
    stable top-3 anomalies/recommendations across repeated runs, and strictly avoids
    regulated tax, legal, investment, or automated money-movement advice.
    """

    def synthesize(
        self,
        context: AnalyticsContextInput,
        rendered_prompt: str,
        *,
        verification_feedback: str | None = None,
    ) -> DraftInsightsBriefOutput:
        del rendered_prompt, verification_feedback
        current = context.current_summary
        cited_totals: dict[str, Decimal] = {
            "total_expenses_mxn": current.total_expenses_mxn,
            **{cat: amt for cat, amt in sorted(current.category_totals_mxn.items())},
        }

        # Compute deterministic historical baselines from prior_summaries
        prior_by_cat: dict[str, list[Decimal]] = {}
        for prior in context.prior_summaries:
            for cat, amt in prior.category_totals_mxn.items():
                prior_by_cat.setdefault(cat, []).append(amt)

        anomalies: list[SpendingAnomalyItem] = []
        ranked_categories = sorted(
            current.category_totals_mxn.items(),
            key=lambda kv: (-kv[1], kv[0]),
        )

        for cat, observed in ranked_categories:
            baseline = Decimal("0.00")
            if cat in prior_by_cat and prior_by_cat[cat]:
                baseline = (
                    sum(prior_by_cat[cat], Decimal("0.00")) / Decimal(len(prior_by_cat[cat]))
                ).quantize(Decimal("0.01"))
            elif cat in context.budget_targets_mxn:
                baseline = context.budget_targets_mxn[cat]

            if baseline > Decimal("0.00") and observed > baseline:
                delta = (observed - baseline).quantize(Decimal("0.01"))
                anomalies.append(
                    SpendingAnomalyItem(
                        category=cat,
                        observed_mxn=observed,
                        baseline_mxn=baseline,
                        explanation=(
                            f"{cat} spend of MXN {observed:.2f} exceeded reference baseline "
                            f"MXN {baseline:.2f} by MXN {delta:.2f} in {current.period}."
                        ),
                    )
                )

        anomalies = anomalies[:3]

        # Build deterministic top-3 practical personal budgeting recommendations
        recommendations: list[SpendingRecommendationItem] = []
        for cat, observed in ranked_categories[:3]:
            target = context.budget_targets_mxn.get(cat)
            if target is not None and observed > target:
                summary = (
                    f"Review {cat} charges (MXN {observed:.2f} vs MXN {target:.2f} target) "
                    f"and consider adjusting your monthly category budget or trimming "
                    f"optional purchases."
                )
            else:
                summary = (
                    f"Track {cat} (MXN {observed:.2f} in {current.period}) with a dedicated "
                    f"monthly spending cap and review recurring items at month-end."
                )
            recommendations.append(
                SpendingRecommendationItem(
                    title=f"Review {cat} monthly pacing",
                    category=cat,
                    action_summary=summary,
                    trade_offs=(
                        f"Tightening {cat} spending improves monthly cash-flow flexibility "
                        f"but may reduce convenience or discretionary flexibility."
                    ),
                )
            )

        if not recommendations:
            recommendations.append(
                SpendingRecommendationItem(
                    title="Maintain monthly category visibility",
                    category="Other",
                    action_summary=(
                        f"Total recorded spending in {current.period} is "
                        f"MXN {current.total_expenses_mxn:.2f}; keep reviewing monthly rollups."
                    ),
                    trade_offs=(
                        "Requires a brief monthly review while preserving full spending awareness."
                    ),
                )
            )

        return DraftInsightsBriefOutput(
            period=current.period,
            cited_totals_mxn=cited_totals,
            anomalies=anomalies,
            recommendations=recommendations,
            non_advisory_notice=NON_ADVISORY_NOTICE,
        )


class VertexGeminiA2Backend:
    """Live Gemini 4 Neon backend for in-process A2 (tools=[], Modality 1)."""

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_MODEL_NAME,
        temperature: float = 0.0,
        project: str | None = None,
        model_location: str | None = None,
        api_key: str | None = None,
    ) -> None:
        self.model_name = model_name
        self.temperature = temperature
        self.project = project or os.environ.get("GOOGLE_CLOUD_PROJECT")
        self.model_location = (
            model_location or os.environ.get("PFA_MODEL_LOCATION") or DEFAULT_MODEL_LOCATION
        )
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")

    def _create_client(self, *, location: str | None = None) -> Any:
        from google import genai

        if self.project:
            return genai.Client(
                vertexai=True,
                project=self.project,
                location=location or self.model_location,
            )
        if self.api_key:
            return genai.Client(api_key=self.api_key)
        raise RuntimeError(
            "Live Gemini backend requires GOOGLE_CLOUD_PROJECT (Vertex AI) or GEMINI_API_KEY."
        )

    def synthesize(
        self,
        context: AnalyticsContextInput,
        rendered_prompt: str,
        *,
        verification_feedback: str | None = None,
        model_id: str | None = None,
        model_location: str | None = None,
    ) -> str:
        """Call Vertex AI / GenAI Gemini deep-reasoning tier for A2 insights synthesis.

        Args:
            context: Verified `AnalyticsContextInput` with deterministic MXN totals.
            rendered_prompt: SHA-256-verified A2 prompt rendered with JSON analytics context.
            verification_feedback: Optional T16 failure feedback on retry iteration 2.
            model_id: Dynamic model selected by `ModelRouter` (`DEEP_REASONING`).
            model_location: Vertex AI publisher location for the selected model.

        Returns:
            Raw JSON string matching `DraftInsightsBriefOutput`.

        Raises:
            ValueError: When the model returns empty output text.
            RuntimeError: When neither `GOOGLE_CLOUD_PROJECT` nor `GEMINI_API_KEY` is set.
        """
        prompt_text = rendered_prompt
        if verification_feedback:
            prompt_text = (
                f"{rendered_prompt}\n\n"
                f"Previous draft failed T16 verification: {verification_feedback}\n"
                f"Correct every issue strictly using exact figures from current_summary "
                f"for period={context.current_summary.period!r} and zero regulated advice."
            )

        selected_model = model_id or self.model_name
        client = self._create_client(location=model_location)
        response = client.models.generate_content(
            model=selected_model,
            contents=prompt_text,
            config=genai_types.GenerateContentConfig(
                temperature=self.temperature,
                response_mime_type="application/json",
                response_schema=DraftInsightsBriefOutput,
            ),
        )
        text = getattr(response, "text", None)
        if not text:
            raise ValueError(f"Empty response text returned by {selected_model!r} for A2.")
        return str(text)


def build_a2_agent(
    config: AppConfig | None = None,
    *,
    instruction_text: str | None = None,
) -> LlmAgent:
    """Build the in-process ADK LlmAgent for A2 (tools=[], include_contents='none')."""
    cfg = config or load_config()
    loaded = load_verified_prompt("A2")
    prompt = instruction_text if instruction_text is not None else loaded.text

    agent = LlmAgent(
        name="financial_insights_analyst",
        model=cfg.model_name,
        instruction=prompt,
        tools=[],
        include_contents="none",
        output_schema=DraftInsightsBriefOutput,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.model_temperature,
        ),
    )
    if not guard_a2_zero_tools(agent.tools):
        raise RuntimeError("DP5/A2-B2/ASI05 violation: A2 LlmAgent must hold strictly zero tools.")
    return agent


def build_w4_workflow(
    config: AppConfig | None = None,
    *,
    instruction_text: str | None = None,
) -> Workflow:
    """Build the official ADK Workflow graph for U4 (`spending-insights-policy-verifier`)."""
    a2_agent = build_a2_agent(config, instruction_text=instruction_text)

    def analyze_spending_trends(context: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"agent": a2_agent.name, "model": a2_agent.model, "context": context or {}}

    def verify_insight_rules(draft: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"verified": bool(draft), "max_iterations": MAX_LOOP_ITERATIONS}

    def deliver_insights_brief(verified: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"delivered": bool(verified)}

    def escalate_to_owner(reason: str = "T16 verification exhausted") -> dict[str, Any]:
        return {"escalated": True, "reason": reason}

    n_a2 = FunctionNode(name="analyze_spending_trends", func=analyze_spending_trends)
    n_t16 = FunctionNode(name="verify_insight_rules", func=verify_insight_rules)
    n_t17 = FunctionNode(name="deliver_insights_brief", func=deliver_insights_brief)
    n_esc = FunctionNode(name="escalate_to_owner", func=escalate_to_owner)

    return Workflow(
        name=SPEC_ID.replace("-", "_"),
        edges=[
            (START, n_a2),
            (n_a2, n_t16),
            (n_t16, n_t17),
            (n_t16, n_esc),
        ],
    )


def verify_draft_brief(
    draft: DraftInsightsBriefOutput,
    current_summary: PeriodTotalsSummary,
    *,
    bound_tools: list[Any] | tuple[Any, ...] = (),
) -> T16VerificationResult:
    """Execute deterministic T16 verification (`guard_a2_non_advisory_and_parity` + PII)."""
    reasons: list[str] = []

    zero_tools_ok = guard_a2_zero_tools(list(bound_tools))
    if not zero_tools_ok:
        reasons.append("A2-B2 violation: A2 has non-empty bound tools.")

    period_match = draft.period == current_summary.period
    if not period_match:
        reasons.append(
            f"Period mismatch: draft period {draft.period!r} != "
            f"summary period {current_summary.period!r}."
        )

    parity_ok = period_match and verify_insights_numeric_parity(
        draft.cited_totals_mxn,
        current_summary.category_totals_mxn,
        current_summary.total_expenses_mxn,
    )
    if period_match and not parity_ok:
        reasons.append(
            "Numeric parity mismatch: cited_totals_mxn deviates from ledger totals "
            "(must be MXN 0.00)."
        )

    # Also verify every anomaly observed_mxn matches exact ledger category total
    for anomaly in draft.anomalies:
        actual = current_summary.category_totals_mxn.get(anomaly.category)
        if actual is None or anomaly.observed_mxn != actual:
            parity_ok = False
            reasons.append(
                f"Anomaly parity mismatch for category {anomaly.category!r}: "
                f"observed {anomaly.observed_mxn} != ledger {actual}."
            )

    brief_serialized = draft.model_dump_json()
    non_advisory_and_parity = guard_a2_non_advisory_and_parity(
        brief_serialized, parity_verified=parity_ok
    )
    prohibited_advice_detected = not guard_a2_non_advisory_and_parity(
        brief_serialized, parity_verified=True
    )
    if prohibited_advice_detected:
        reasons.append(
            "Prohibited regulated tax, legal, investment, or money-movement advice detected."
        )

    pii_clean = guard_statement_pdf_scrub_zero_pii(brief_serialized)
    if not pii_clean:
        reasons.append("PII detected in draft insights brief (ma-dlp-banking-pii block).")

    passed = (
        zero_tools_ok
        and parity_ok
        and non_advisory_and_parity
        and (not prohibited_advice_detected)
        and pii_clean
    )
    return T16VerificationResult(
        passed=passed,
        numeric_parity_verified=parity_ok,
        prohibited_advice_detected=prohibited_advice_detected,
        pii_clean=pii_clean,
        zero_tools_verified=zero_tools_ok,
        failure_reasons=reasons,
    )


def _default_a2_backend(config: AppConfig, *, use_live_llm: bool) -> A2Backend:
    if use_live_llm and (config.gcp_project or os.environ.get("GEMINI_API_KEY")):
        return VertexGeminiA2Backend(
            model_name=config.model_name,
            temperature=config.model_temperature,
            project=config.gcp_project,
            model_location=config.model_location,
        )
    return DeterministicInsightsBackend()


class SpendingInsightsPolicyVerifier:
    """U4 runtime orchestrator for W4 bounded loop + in-process A2 (T15 -> T16 -> T17)."""

    unit_id: str = UNIT_ID
    spec_id: str = SPEC_ID
    contract_id: str = W4_CONTRACT_ID
    contract_hash: str = W4_CONTRACT_HASH
    a2_contract_id: str = A2_CONTRACT_ID
    a2_contract_hash: str = A2_CONTRACT_HASH
    execution_modality: str = EXECUTION_MODALITY
    max_iterations: int = MAX_LOOP_ITERATIONS
    a2_tools: tuple[Any, ...] = ()
    include_contents: Literal["none"] = "none"
    memory_bank_enabled: bool = False

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        tool_pipeline: ToolPipeline | None = None,
        audit_writer: AuditWriter | None = None,
        tool_registry: Any | None = None,
        deliver_brief_handler: Callable[[DeliverInsightsBriefInput], BriefDeliveryReceipt]
        | None = None,
        backend: A2Backend | None = None,
        model_router: ModelRouter | None = None,
        use_live_llm: bool = False,
    ) -> None:
        self.config = config or load_config()
        self.audit_writer = audit_writer or (
            tool_pipeline.audit_writer
            if tool_pipeline is not None
            else AuditWriter(self.config.audit_log_path)
        )
        self.tool_pipeline = tool_pipeline
        self.tool_registry = tool_registry
        self._deliver_brief_handler = deliver_brief_handler
        self.model_router = model_router or ModelRouter(self.config)
        self.loaded_prompt: LoadedPrompt = load_verified_prompt("A2")
        self.adk_agent: LlmAgent = build_a2_agent(
            self.config, instruction_text=self.loaded_prompt.text
        )
        self.adk_workflow: Workflow = build_w4_workflow(
            self.config, instruction_text=self.loaded_prompt.text
        )
        self._backend: A2Backend = backend or _default_a2_backend(
            self.config, use_live_llm=use_live_llm
        )

    def _make_envelope(
        self,
        contract_id: Literal["W4", "A2"],
        period: str,
        trace_id: str,
        intake_id: str | None = None,
    ) -> RuntimeEnvelope:
        return RuntimeEnvelope(
            trace_id=trace_id,
            caller_unit=contract_id,
            contract_id=contract_id,
            contract_version_hash=CONTRACT_HASHES[contract_id],
            id1_on_behalf_of=self.config.owner_name,
            id2_agent_identity=self.config.agent_identity_for(contract_id),
            intake_id=intake_id,
            period=period,
        )

    def _parse_draft(
        self, raw: DraftInsightsBriefOutput | dict[str, Any] | str
    ) -> DraftInsightsBriefOutput:
        if isinstance(raw, DraftInsightsBriefOutput):
            return raw
        if isinstance(raw, str):
            return DraftInsightsBriefOutput.model_validate(json.loads(raw))
        if isinstance(raw, dict):
            return DraftInsightsBriefOutput.model_validate(raw)
        raise ValueError(f"Unsupported A2 backend output type: {type(raw).__name__}")

    def _deliver_via_t17(
        self,
        *,
        period: str,
        draft: DraftInsightsBriefOutput,
        verification: T16VerificationResult,
        envelope: RuntimeEnvelope,
    ) -> BriefDeliveryReceipt:
        payload = DeliverInsightsBriefInput(
            period=period,
            passed_policy=verification.passed,
            brief_payload=draft,
        )
        recipient = self.config.owner_name
        idempotency_key = f"{period}:insights_brief"

        if self._deliver_brief_handler is None and self.tool_registry is not None:
            result = self.tool_registry.invoke(
                "portal_InsightsBrief_deliverReport",
                payload,
                envelope,
                phase="phase_4_spending_insights",
                idempotency_key=idempotency_key,
                guard_fn=lambda: (
                    guard_w4_portal_only_scope("personal-portal-mcp")
                    and guard_insights_delivery_verified(verification.passed, recipient)
                ),
                guard_name="guard_insights_delivery_verified+guard_w4_portal_only_scope",
                policy_input={
                    "passed_policy": verification.passed,
                    "numeric_parity_verified": verification.numeric_parity_verified,
                    "prohibited_advice_detected": verification.prohibited_advice_detected,
                    "pii_clean": verification.pii_clean,
                    "recipient": recipient,
                },
                audit_metadata={"period": period, "owner": recipient},
                max_retries=2,
            )
            return result.output

        if self._deliver_brief_handler is not None:
            handler = lambda: self._deliver_brief_handler(payload)  # noqa: E731
            spec = ToolSpec(
                name="portal_InsightsBrief_deliverReport",
                server="personal-portal-mcp",
                backing_system="SRC-021",
                allowed_callers=("W4",),
                side_effect="external_communication",
                rate_limit_per_minute=10,
                llm_callable=False,
            )
        else:
            raise RuntimeError("U4 requires tool_registry or deliver_brief_handler to invoke T17.")

        if self.tool_pipeline is not None:
            result = self.tool_pipeline.execute(
                spec=spec,
                envelope=envelope,
                phase="phase_4_spending_insights",
                idempotency_key=idempotency_key,
                handler=handler,
                guard_fn=lambda: (
                    guard_w4_portal_only_scope(spec.server)
                    and guard_insights_delivery_verified(verification.passed, recipient)
                ),
                guard_name="guard_insights_delivery_verified+guard_w4_portal_only_scope",
                policy_rule="allow_insights_brief_delivery",
                policy_input={
                    "passed_policy": verification.passed,
                    "numeric_parity_verified": verification.numeric_parity_verified,
                    "prohibited_advice_detected": verification.prohibited_advice_detected,
                    "pii_clean": verification.pii_clean,
                    "recipient": recipient,
                },
                audit_metadata={"period": period, "owner": recipient},
                max_retries=2,
            )
            return result.output

        # Fallback if invoked directly without ToolPipeline: enforce guards fail-closed
        if not (
            guard_w4_portal_only_scope(spec.server)
            and guard_insights_delivery_verified(verification.passed, recipient)
        ):
            raise RuntimeError("T17 guard denied delivery of insights brief.")
        return handler()

    def _invoke_backend(
        self,
        context: AnalyticsContextInput,
        rendered_prompt: str,
        *,
        verification_feedback: str | None,
        route: ModelRouteDecision,
    ) -> DraftInsightsBriefOutput | dict[str, Any] | str:
        params = inspect.signature(self._backend.synthesize).parameters
        kwargs: dict[str, Any] = {"verification_feedback": verification_feedback}
        if "model_id" in params:
            kwargs["model_id"] = route.model_id
        if "model_location" in params:
            kwargs["model_location"] = route.model_location
        if "route_decision" in params:
            kwargs["route_decision"] = route
        return self._backend.synthesize(context, rendered_prompt, **kwargs)

    def run(
        self,
        context: AnalyticsContextInput,
        *,
        trace_id: str | None = None,
        intake_id: str | None = None,
        deliver: bool = True,
    ) -> W4InsightsResult:
        """Run bounded W4 loop (max 2): T15 (A2) -> T16 -> T17 (or fail-closed escalate)."""
        loaded = load_verified_prompt("A2")
        period = context.current_summary.period
        tid = trace_id or f"trace-w4-{uuid4().hex[:12]}"
        w4_env = self._make_envelope("W4", period, tid, intake_id=intake_id)
        a2_env = self._make_envelope("A2", period, tid, intake_id=intake_id)

        rendered_prompt = render_a2_prompt(context.model_dump(mode="json"))

        last_draft: DraftInsightsBriefOutput | None = None
        last_route: ModelRouteDecision = self.model_router.select_model("T15", attempt=1)
        last_verification = T16VerificationResult(
            passed=False,
            numeric_parity_verified=False,
            prohibited_advice_detected=False,
            pii_clean=True,
            zero_tools_verified=guard_a2_zero_tools(self.adk_agent.tools),
            failure_reasons=["No draft produced."],
        )
        feedback: str | None = None

        for iteration in range(1, self.max_iterations + 1):
            route = self.model_router.select_model("T15", attempt=iteration)
            last_route = route
            self.audit_writer.write_intent(
                a2_env,
                action_name="audit_a2_insights_synthesis",
                phase="phase_4_spending_insights",
                metadata={
                    "unit_id": UNIT_ID,
                    "period": period,
                    "iteration": iteration,
                    "model": route.model_id,
                    "model_tier": route.tier.value,
                    "model_location": route.model_location,
                    "route_reason": route.reason,
                    "prompt_sha256_short": loaded.sha256_short,
                    "execution_modality": EXECUTION_MODALITY,
                },
            )
            try:
                raw_draft = self._invoke_backend(
                    context,
                    rendered_prompt,
                    verification_feedback=feedback,
                    route=route,
                )
                draft = self._parse_draft(raw_draft)
                last_draft = draft
                verification = verify_draft_brief(
                    draft,
                    context.current_summary,
                    bound_tools=self.adk_agent.tools,
                )
                last_verification = verification
            except (ValidationError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
                verification = T16VerificationResult(
                    passed=False,
                    numeric_parity_verified=False,
                    prohibited_advice_detected=False,
                    pii_clean=True,
                    zero_tools_verified=guard_a2_zero_tools(self.adk_agent.tools),
                    failure_reasons=[f"Schema/inference error: {type(exc).__name__}: {exc}"],
                )
                last_verification = verification

            self.audit_writer.write_outcome(
                a2_env,
                action_name="audit_a2_insights_synthesis",
                phase="phase_4_spending_insights",
                outcome="T16_PASSED" if verification.passed else "T16_REJECTED",
                metadata={
                    "period": period,
                    "iteration": iteration,
                    "model": route.model_id,
                    "model_tier": route.tier.value,
                    "parity_verified": verification.numeric_parity_verified,
                    "prohibited_advice": verification.prohibited_advice_detected,
                    "pii_clean": verification.pii_clean,
                },
            )

            if verification.passed and last_draft is not None:
                if not deliver:
                    return W4InsightsResult(
                        status="verified_not_delivered",
                        period=period,
                        iterations_used=iteration,
                        draft_brief=last_draft,
                        verification=verification,
                        delivery_receipt=None,
                        prompt_sha256_short=loaded.sha256_short,
                        model_name=route.model_id,
                        model_tier=route.tier.value,
                        route_decision=route,
                    )

                receipt = self._deliver_via_t17(
                    period=period,
                    draft=last_draft,
                    verification=verification,
                    envelope=w4_env,
                )
                self.audit_writer.write_outcome(
                    w4_env,
                    action_name="audit_w4_brief_delivery",
                    phase="phase_4_spending_insights",
                    outcome="DELIVERED",
                    metadata={
                        "period": period,
                        "delivery_id": receipt.delivery_id,
                        "iterations_used": iteration,
                        "model": route.model_id,
                        "model_tier": route.tier.value,
                    },
                )
                return W4InsightsResult(
                    status="delivered",
                    period=period,
                    iterations_used=iteration,
                    draft_brief=last_draft,
                    verification=verification,
                    delivery_receipt=receipt,
                    prompt_sha256_short=loaded.sha256_short,
                    model_name=route.model_id,
                    model_tier=route.tier.value,
                    route_decision=route,
                )

            feedback = "; ".join(verification.failure_reasons)

        # Bounded loop exhausted (2 consecutive failures): fail-closed, NEVER call T17
        escalation_reason = (
            f"W4 T16 verification failed after {self.max_iterations} attempts: "
            + "; ".join(last_verification.failure_reasons)
        )
        self.audit_writer.write_outcome(
            w4_env,
            action_name="audit_w4_brief_delivery",
            phase="phase_4_spending_insights",
            outcome="ESCALATED_VERIFICATION_FAILED",
            metadata={
                "period": period,
                "iterations_used": self.max_iterations,
                "model": last_route.model_id,
                "model_tier": last_route.tier.value,
                "prohibited_advice": last_verification.prohibited_advice_detected,
                "parity_verified": last_verification.numeric_parity_verified,
            },
        )
        return W4InsightsResult(
            status="escalated",
            period=period,
            iterations_used=self.max_iterations,
            draft_brief=last_draft,
            verification=last_verification,
            delivery_receipt=None,
            escalation_reason=escalation_reason,
            prompt_sha256_short=loaded.sha256_short,
            model_name=last_route.model_id,
            model_tier=last_route.tier.value,
            route_decision=last_route,
        )
