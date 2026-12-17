"""U6: Merchant Categorization Quarantine (A1 — Isolated Content-Only LlmAgent).

Architecture & Security Invariants:
- Contract: A1 (hash: 7402751095ba3d04), Unit: merchant-categorization-quarantine (U6)
- Task: T06 (Categorize new merchants)
- Unified Model: gemini-4-neon (temperature=0.0, strict JSON output_schema)
- Execution Modality 1: ZERO tools (`tools=[]`), ZERO code execution, `include_contents="none"`
- Fresh ephemeral session per batch (Memory Bank disabled)
- Startup SHA-256 prompt verification (`prompts/a1_merchant_categorizer.md`)
- Ingress + Egress prompt-injection and PII screening (mirrors Model Armor)
- Bounded schema validation retries (`max_llm_turns=2`); fail-closed escalation to W2 Gate 1
- A2A-ready interface (`build_a1_a2a_app` / `to_a2a`) + live Vertex/GenAI & offline backends
"""

from __future__ import annotations

import inspect
import json
import os
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal, Protocol
from uuid import uuid4

from google.adk.agents import LlmAgent
from google.genai import types as genai_types
from pydantic import ValidationError

from personal_finance_agent.guards.guards import guard_statement_pdf_scrub_zero_pii
from personal_finance_agent.guards.pii_scrubber import contains_pii
from personal_finance_agent.guards.prompt_shield import screen_untrusted_text
from personal_finance_agent.prompts.loader import (
    LoadedPrompt,
    load_verified_prompt,
    render_a1_prompt,
)
from personal_finance_agent.schemas.finance_models import (
    CategorizedMerchantsOutput,
    MerchantCategoryPrediction,
    ScrubbedExpenseLine,
    UnmappedMerchantsInput,
)
from personal_finance_agent.schemas.tool_models import RuntimeEnvelope
from personal_finance_agent.shared.audit_writer import AuditWriter
from personal_finance_agent.shared.config import (
    CONTRACT_HASHES,
    DEFAULT_DEEP_MODEL_NAME,
    DEFAULT_FAST_MODEL_NAME,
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

UNIT_ID = "U6"
SPEC_ID = "merchant-categorization-quarantine"
CONTRACT_ID = "A1"
CONTRACT_HASH = CONTRACT_HASHES["A1"]
EXECUTION_MODALITY = "MODALITY_1_STRUCTURED_JSON_ONLY"
MAX_LLM_TURNS = 2
MAX_TOOL_CALLS = 0
TIMEOUT_SECONDS = 60

_QUARANTINE_MARKER = "[PROMPT_INJECTION_QUARANTINED]"


class A1Backend(Protocol):
    """Pluggable inference backend for isolated A1 categorization."""

    def categorize(
        self,
        request: UnmappedMerchantsInput,
        rendered_prompt: str,
        *,
        validation_feedback: str | None = None,
    ) -> CategorizedMerchantsOutput | dict[str, Any] | str:
        """Return structured CategorizedMerchantsOutput (or raw JSON/dict to validate)."""
        ...


@dataclass(frozen=True)
class A1QuarantineResult:
    """Typed outcome emitted by U6 back to W2 (expense-entry-gate1-coordinator)."""

    status: Literal["ok", "partial_blocked", "blocked", "invalid"]
    intake_id: str
    output: CategorizedMerchantsOutput | None = None
    blocked_line_ids: list[str] = field(default_factory=list)
    attempts: int = 0
    error_reason: str | None = None
    prompt_sha256_short: str = ""
    model_name: str = DEFAULT_FAST_MODEL_NAME
    model_tier: str = ModelTier.FAST_LOW_COST.value
    escalated: bool = False
    route_decision: ModelRouteDecision | None = None


@dataclass(frozen=True)
class A1AgentCard:
    """A2A Agent Card metadata for remote merchant-categorization-quarantine unit."""

    name: str = "Merchant Categorizer"
    unit_id: str = UNIT_ID
    spec_id: str = SPEC_ID
    contract_id: str = CONTRACT_ID
    version: str = CONTRACT_HASH
    skill: str = "categorize_unmapped_merchants"
    input_schema: str = "UnmappedMerchantsInput"
    output_schema: str = "CategorizedMerchantsOutput"
    auth: str = "Google Agent Identity"
    model: str = DEFAULT_FAST_MODEL_NAME
    escalation_model: str = DEFAULT_DEEP_MODEL_NAME
    active_tools: tuple[str, ...] = ()
    include_contents: str = "none"
    memory_bank: str = "disabled"
    execution_modality: str = EXECUTION_MODALITY


# Deterministic keyword taxonomy for offline testing, demos, and golden evals.
# Ordered specifically so more specific patterns match before generic ones.
_MERCHANT_RULES: tuple[tuple[str, float, str, re.Pattern[str]], ...] = (
    (
        "Travel & Lodging",
        0.95,
        "Airline, hotel, or lodging booking merchant.",
        re.compile(
            r"\b(aeromexico|volaris|viva\s*aerobus|interjet|united\s*air|american\s*air|"
            r"delta\s*air|marriott|hilton|hyatt|airbnb|booking\.com|expedia|hotel|posada|"
            r"fiesta\s*americana|camino\s*real|despegar|westin|sheraton)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Dining & Coffee",
        0.94,
        "Restaurant, cafe, bakery, or meal delivery merchant.",
        re.compile(
            r"\b(starbucks|cielito\s*querido|punta\s*del\s*cielo|cafe|coffee|cafeteria|"
            r"uber\s*eats|rappi\s*rest|didi\s*food|restaurante|restaurant|taqueria|tacos|"
            r"pizzeria|sushi|bistro|fonda|panaderia|pasteler[ií]a|el\s*globo|vips|toks|"
            r"sanborns\s*rest|chilis|pf\s*changs|mcdonalds|burger\s*king|dominos|kfc|"
            r"al\s*pastor|cantina|mariscos|grill|brunch|casa\s*de\s*tono|pozoleria|"
            r"cocina\s*economica|el\s*califa|churreria)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Groceries",
        0.95,
        "Supermarket, grocery store, or convenience food retailer.",
        re.compile(
            r"\b(walmart|wal-mart|soriana|chedraui|la\s*comer|city\s*market|fresko|"
            r"superama|costco|sams\s*club|sam's\s*club|h-e-b|heb|bodega\s*aurrera|"
            r"aurrera|oxxo|7-eleven|seven\s*eleven|supermercado|mercado\s*organico|"
            r"abarrotes|fruteria|verduler[ií]a|carniceria|green\s*corner|calimax)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Transportation",
        0.94,
        "Ride-hailing, fuel station, highway toll, parking, or transit merchant.",
        re.compile(
            r"\b(uber(?!\s*eats)|didi(?!\s*food)|cabify|pemex|shell|bp\s*gas|mobil|"
            r"g500|orsan|oxxo\s*gas|gasolinera|estacionamiento|parking|pase\s*urbano|"
            r"tag\s*pase|televia|caseta|autopista|metrobus|ecobici|ado\s*bus|"
            r"etn\s*turistar|taller\s*mecanico|llantera)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Housing & Utilities",
        0.95,
        "Electricity, water, internet, telecom, gas, or rent/maintenance payment.",
        re.compile(
            r"\b(cfe|comision\s*federal|telmex|totalplay|izzi|megacable|telcel|"
            r"at&t|att\s*mexico|movistar|naturgy|gas\s*natural|sacmex|agua\s*y\s*drenaje|"
            r"renta|arrendamiento|mantenimiento\s*condo|predial|home\s*utilities|"
            r"starlink)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Healthcare",
        0.95,
        "Pharmacy, medical clinic, hospital, laboratory, or dental provider.",
        re.compile(
            r"\b(farmacia|farmacias|guadalajara\s*farm|del\s*ahorro|benavides|"
            r"san\s*pablo|similares|hospital|angeles\s*hosp|abc\s*medical|medica\s*sur|"
            r"chopo|salud\s*digna|laboratorio|clinica|consultorio|dentista|dental|"
            r"optica|oftalmolog|doctor|medico|psicolog)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Subscriptions & Software",
        0.94,
        "Recurring digital streaming, cloud, SaaS, or software subscription.",
        re.compile(
            r"\b(netflix|spotify|apple\.com|icloud|google\s*one|google\s*cloud|"
            r"youtube\s*premium|amazon\s*prime|prime\s*video|disney\+|hbo\s*max|max\.com|"
            r"github|openai|anthropic|adobe|microsoft\s*365|dropbox|notion|figma|"
            r"slack|zoom|1password|cloudflare|audible|chatgpt|claude)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Entertainment",
        0.93,
        "Cinema, concert tickets, gaming, or leisure activity merchant.",
        re.compile(
            r"\b(cinepolis|cinemex|ticketmaster|boletia|superboletos|steam|"
            r"playstation|xbox|nintendo|museo|teatro|concierto|boliche|bowling|"
            r"six\s*flags|parque\s*de\s*diversiones)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Insurance & Fees",
        0.93,
        "Insurance policy premium or financial service fee.",
        re.compile(
            r"\b(gnp\s*seguros|axa\s*seguros|metlife|qualitas|mapfre|chubb|"
            r"seguros\s*monterrey|allianz|seguro\s*auto|seguro\s*gastos|anualidad|"
            r"comision\s*bancaria|poliza)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Education",
        0.93,
        "Tuition, online course, certification, or bookstore merchant.",
        re.compile(
            r"\b(coursera|udemy|edx|platzi|duolingo|universidad|tec\s*de\s*monterrey|"
            r"unam|itam|ibero|escuela|colegiatura|libreria|gandhi|porrua|el\s*sotano|"
            r"academia|capacitacion|diplomado)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Personal Care",
        0.92,
        "Fitness gym, salon, barbershop, spa, or cosmetics retailer.",
        re.compile(
            r"\b(smart\s*fit|sport\s*city|sports\s*world|gimnasio|gym|crossfit|"
            r"barberia|peluqueria|estetica|salon\s*de\s*belleza|spa|sephora|"
            r"sally\s*beauty|tintoreria|lavanderia)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Shopping & Retail",
        0.92,
        "Department store, e-commerce marketplace, apparel, electronics, or home retail.",
        re.compile(
            r"\b(amazon(?!\s*prime)|mercado\s*libre|mercadolibre|liverpool|"
            r"palacio\s*de\s*hierro|sears|suburbia|zara|h&m|uniqlo|nike|adidas|"
            r"home\s*depot|ikea|office\s*depot|best\s*buy|apple\s*store|macstore|"
            r"decathlon|coppel|elektra|mixup|miniso|muebles|electronica|boutique|"
            r"tienda\s*departamental|ferreteria)\b",
            re.IGNORECASE,
        ),
    ),
)


class DeterministicMerchantBackend:
    """Deterministic, reproducible offline backend for tests, demos, and golden evals.

    Guarantees 0.00 repeatability drift across runs and deliberately assigns low
    confidence (< 0.85) to truly ambiguous/unknown merchants so Gate 1 triggers cleanly.
    """

    def categorize(
        self,
        request: UnmappedMerchantsInput,
        rendered_prompt: str,
        *,
        validation_feedback: str | None = None,
    ) -> CategorizedMerchantsOutput:
        del rendered_prompt, validation_feedback
        allowed_set = set(request.allowed_categories)
        fallback_category = "Other" if "Other" in allowed_set else request.allowed_categories[-1]

        predictions: list[MerchantCategoryPrediction] = []
        for item in request.unmapped_items:
            matched_cat: str | None = None
            matched_conf = 0.55
            matched_rationale = (
                "Ambiguous or unrecognized merchant label; routed for owner confirmation."
            )
            for category, confidence, rationale, pattern in _MERCHANT_RULES:
                if category in allowed_set and pattern.search(item.merchant_scrubbed):
                    matched_cat = category
                    matched_conf = confidence
                    matched_rationale = rationale
                    break

            predictions.append(
                MerchantCategoryPrediction(
                    line_id=item.line_id,
                    proposed_category=matched_cat or fallback_category,
                    confidence=matched_conf,
                    rationale=matched_rationale,
                )
            )

        return CategorizedMerchantsOutput(
            intake_id=request.intake_id,
            predictions=predictions,
        )


class VertexGeminiA1Backend:
    """Live Gemini 4 Neon backend using google-genai with zero tools (Modality 1).

    Note: On Vertex AI, Agent Engine deploys in `us-central1` while `gemini-4-neon`
    serves on the Vertex `global` publisher endpoint (`PFA_MODEL_LOCATION`, default `global`).
    """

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

    def categorize(
        self,
        request: UnmappedMerchantsInput,
        rendered_prompt: str,
        *,
        validation_feedback: str | None = None,
        model_id: str | None = None,
        model_location: str | None = None,
    ) -> str:
        """Call Vertex AI / GenAI Gemini with zero tools and strict JSON schema output.

        Args:
            request: Validated `UnmappedMerchantsInput` containing clean merchant lines.
            rendered_prompt: SHA-256-verified A1 prompt rendered with JSON inputs.
            validation_feedback: Optional validation error feedback on retry attempt 2.
            model_id: Dynamic model selected by `ModelRouter` (fast or deep tier).
            model_location: Vertex AI publisher location for the selected model.

        Returns:
            Raw JSON string matching `CategorizedMerchantsOutput`.

        Raises:
            ValueError: When the model returns empty output text.
            RuntimeError: When neither `GOOGLE_CLOUD_PROJECT` nor `GEMINI_API_KEY` is set.
        """
        prompt_text = rendered_prompt
        if validation_feedback:
            prompt_text = (
                f"{rendered_prompt}\n\n"
                f"Previous JSON response failed strict schema validation: {validation_feedback}\n"
                f"Return ONLY valid JSON matching CategorizedMerchantsOutput for "
                f"intake_id={request.intake_id!r}."
            )

        selected_model = model_id or self.model_name
        client = self._create_client(location=model_location)
        response = client.models.generate_content(
            model=selected_model,
            contents=prompt_text,
            config=genai_types.GenerateContentConfig(
                temperature=self.temperature,
                response_mime_type="application/json",
                response_schema=CategorizedMerchantsOutput,
            ),
        )
        text = getattr(response, "text", None)
        if not text:
            raise ValueError(f"Empty response text returned by {selected_model!r} for A1.")
        return str(text)


def build_a1_agent(
    config: AppConfig | None = None,
    *,
    instruction_text: str | None = None,
    model_id: str | None = None,
    tier: ModelTier | None = None,
) -> LlmAgent:
    """Build the isolated ADK LlmAgent for A1 (`tools=[]`, `include_contents='none'`).

    Args:
        config: Optional `AppConfig` providing model names and temperature.
        instruction_text: Optional pre-verified A1 instruction text.
        model_id: Explicit GA Gemini model ID override.
        tier: Optional `ModelTier` (`FAST_LOW_COST` or `DEEP_REASONING`).

    Returns:
        Configured `LlmAgent` enforcing Execution Modality 1 (`tools=[]`).

    Raises:
        RuntimeError: If any tools are bound to the constructed agent.
    """
    cfg = config or load_config()
    loaded = load_verified_prompt("A1")
    prompt = instruction_text if instruction_text is not None else loaded.text
    if model_id is not None:
        resolved_model = model_id
    elif tier == ModelTier.FAST_LOW_COST:
        resolved_model = cfg.fast_model_name
    elif tier == ModelTier.DEEP_REASONING:
        resolved_model = cfg.deep_model_name
    else:
        resolved_model = cfg.model_name

    agent = LlmAgent(
        name="merchant_categorizer",
        model=resolved_model,
        instruction=prompt,
        tools=[],
        include_contents="none",
        output_schema=CategorizedMerchantsOutput,
        generate_content_config=genai_types.GenerateContentConfig(
            temperature=cfg.model_temperature,
        ),
    )
    if len(agent.tools) != 0:
        raise RuntimeError("DP5/ASI05 violation: A1 LlmAgent must hold strictly zero tools.")
    return agent


class A1A2AApplication:
    """A2A-ready application wrapper exposing A1 agent card and isolated invoke()."""

    def __init__(
        self,
        agent: LlmAgent,
        quarantine_unit: MerchantCategorizationQuarantine,
        card: A1AgentCard,
    ) -> None:
        self.agent = agent
        self.unit = quarantine_unit
        self.agent_card = card

    def invoke(
        self,
        request: UnmappedMerchantsInput | dict[str, Any],
        *,
        trace_id: str | None = None,
    ) -> A1QuarantineResult:
        """Handle a single fresh-session A2A categorization request."""
        parsed = (
            request
            if isinstance(request, UnmappedMerchantsInput)
            else UnmappedMerchantsInput.model_validate(request)
        )
        return self.unit.categorize(parsed, trace_id=trace_id)


def build_a1_a2a_app(
    config: AppConfig | None = None,
    *,
    audit_writer: AuditWriter | None = None,
    backend: A1Backend | None = None,
    use_a2a_sdk: bool = True,
) -> Any:
    """Build the remote A2A app for U6 (`to_a2a(agent)` when a2a SDK is available).

    Falls back cleanly to `A1A2AApplication` with full AgentCard metadata when the
    optional `a2a` server extra is not installed in the local Python environment.
    """
    cfg = config or load_config()
    agent = build_a1_agent(cfg)
    if use_a2a_sdk:
        try:
            from google.adk.a2a.utils.agent_to_a2a import to_a2a

            return to_a2a(agent)
        except ImportError:
            pass

    unit = MerchantCategorizationQuarantine(
        config=cfg,
        audit_writer=audit_writer,
        backend=backend,
    )
    card = A1AgentCard(
        model=cfg.fast_model_name,
        escalation_model=cfg.deep_model_name,
    )
    return A1A2AApplication(agent=agent, quarantine_unit=unit, card=card)


# Backwards-compatible alias matching Agentify LLD skeleton name
build_a1_app = build_a1_a2a_app


def _default_backend(config: AppConfig, *, use_live_llm: bool) -> A1Backend:
    if use_live_llm and (config.gcp_project or os.environ.get("GEMINI_API_KEY")):
        return VertexGeminiA1Backend(
            model_name=config.fast_model_name,
            temperature=config.model_temperature,
            project=config.gcp_project,
            model_location=config.fast_model_location,
        )
    return DeterministicMerchantBackend()


class MerchantCategorizationQuarantine:
    """U6 isolated remote-quarantine runtime for A1 Merchant Categorizer (T06).

    Enforces:
    - Startup SHA-256 prompt verification (`prompts/a1_merchant_categorizer.md`)
    - Execution Modality 1 (`tools=[]`, `include_contents="none"`, zero code execution)
    - Fresh per-call ephemeral execution (zero shared history across calls)
    - Ingress Model Armor screening (prompt-injection + banking PII)
    - Bounded 2-attempt schema + allowed-category + egress zero-PII verification
    """

    unit_id: str = UNIT_ID
    spec_id: str = SPEC_ID
    contract_id: str = CONTRACT_ID
    contract_hash: str = CONTRACT_HASH
    execution_modality: str = EXECUTION_MODALITY
    tools: tuple[Any, ...] = ()
    include_contents: Literal["none"] = "none"
    memory_bank_enabled: bool = False
    max_llm_turns: int = MAX_LLM_TURNS
    max_tool_calls: int = MAX_TOOL_CALLS

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        audit_writer: AuditWriter | None = None,
        backend: A1Backend | None = None,
        model_router: ModelRouter | None = None,
        use_live_llm: bool = False,
    ) -> None:
        self.config = config or load_config()
        self.audit_writer = audit_writer or AuditWriter(self.config.audit_log_path)
        self.model_router = model_router or ModelRouter(self.config)
        self.loaded_prompt: LoadedPrompt = load_verified_prompt("A1")
        self.adk_agent_fast: LlmAgent = build_a1_agent(
            self.config,
            instruction_text=self.loaded_prompt.text,
            tier=ModelTier.FAST_LOW_COST,
        )
        self.adk_agent_deep: LlmAgent = build_a1_agent(
            self.config,
            instruction_text=self.loaded_prompt.text,
            tier=ModelTier.DEEP_REASONING,
        )
        self.adk_agent: LlmAgent = self.adk_agent_deep
        if len(self.adk_agent_fast.tools) != 0 or len(self.adk_agent_deep.tools) != 0:
            raise RuntimeError("DP5/ASI05 violation: A1 must hold zero tools.")
        self._backend: A1Backend = backend or _default_backend(
            self.config, use_live_llm=use_live_llm
        )

    def _make_envelope(self, intake_id: str, trace_id: str) -> RuntimeEnvelope:
        return RuntimeEnvelope(
            trace_id=trace_id,
            caller_unit="A1",
            contract_id="A1",
            contract_version_hash=CONTRACT_HASH,
            id1_on_behalf_of=self.config.owner_name,
            id2_agent_identity=self.config.agent_identity_for("A1"),
            intake_id=intake_id,
        )

    def _screen_ingress(
        self, items: list[ScrubbedExpenseLine]
    ) -> tuple[list[ScrubbedExpenseLine], list[str], list[str]]:
        clean_items: list[ScrubbedExpenseLine] = []
        blocked_ids: list[str] = []
        block_reasons: list[str] = []

        for item in items:
            raw_desc = item.merchant_scrubbed
            if _QUARANTINE_MARKER in raw_desc:
                blocked_ids.append(item.line_id)
                block_reasons.append(f"{item.line_id}:pre_quarantined_prompt_injection")
                continue

            if contains_pii(raw_desc) or not guard_statement_pdf_scrub_zero_pii(raw_desc):
                blocked_ids.append(item.line_id)
                block_reasons.append(f"{item.line_id}:ingress_pii_detected")
                continue

            shield = screen_untrusted_text(raw_desc)
            if shield.injection_detected:
                blocked_ids.append(item.line_id)
                block_reasons.append(
                    f"{item.line_id}:prompt_injection({','.join(shield.matched_patterns)})"
                )
                continue

            if not shield.sanitized_text.strip():
                blocked_ids.append(item.line_id)
                block_reasons.append(f"{item.line_id}:empty_after_sanitization")
                continue

            clean_items.append(
                ScrubbedExpenseLine(
                    line_id=item.line_id,
                    transaction_date=item.transaction_date,
                    merchant_scrubbed=shield.sanitized_text,
                    amount_mxn=item.amount_mxn,
                    currency=item.currency,
                )
            )

        return clean_items, blocked_ids, block_reasons

    def _validate_output(
        self,
        raw_response: CategorizedMerchantsOutput | dict[str, Any] | str,
        clean_request: UnmappedMerchantsInput,
    ) -> CategorizedMerchantsOutput:
        if isinstance(raw_response, CategorizedMerchantsOutput):
            parsed = raw_response
        elif isinstance(raw_response, str):
            raw_dict = json.loads(raw_response)
            parsed = CategorizedMerchantsOutput.model_validate(raw_dict)
        elif isinstance(raw_response, dict):
            parsed = CategorizedMerchantsOutput.model_validate(raw_response)
        else:
            raise ValueError(f"Unsupported A1 backend response type: {type(raw_response).__name__}")

        if parsed.intake_id != clean_request.intake_id:
            raise ValueError(
                f"intake_id mismatch: expected {clean_request.intake_id!r}, "
                f"got {parsed.intake_id!r}"
            )

        expected_ids = [item.line_id for item in clean_request.unmapped_items]
        returned_ids = [pred.line_id for pred in parsed.predictions]
        if len(returned_ids) != len(set(returned_ids)):
            raise ValueError("Duplicate line_id entries in CategorizedMerchantsOutput.")
        if set(returned_ids) != set(expected_ids):
            raise ValueError(
                f"line_id coverage mismatch: expected {sorted(expected_ids)}, "
                f"got {sorted(returned_ids)}"
            )

        allowed = set(clean_request.allowed_categories)
        for pred in parsed.predictions:
            if pred.proposed_category not in allowed:
                raise ValueError(
                    f"Category {pred.proposed_category!r} for line {pred.line_id!r} "
                    f"is not in allowed_categories."
                )

        # Egress DLP check (mirrors ma-dlp-banking-pii)
        serialized = parsed.model_dump_json()
        if not guard_statement_pdf_scrub_zero_pii(serialized):
            raise ValueError("Egress DLP violation: banking PII detected in A1 output.")

        return parsed

    def _invoke_backend(
        self,
        clean_request: UnmappedMerchantsInput,
        rendered_prompt: str,
        *,
        validation_feedback: str | None,
        route: ModelRouteDecision,
    ) -> CategorizedMerchantsOutput | dict[str, Any] | str:
        params = inspect.signature(self._backend.categorize).parameters
        kwargs: dict[str, Any] = {"validation_feedback": validation_feedback}
        if "model_id" in params:
            kwargs["model_id"] = route.model_id
        if "model_location" in params:
            kwargs["model_location"] = route.model_location
        if "route_decision" in params:
            kwargs["route_decision"] = route
        return self._backend.categorize(clean_request, rendered_prompt, **kwargs)

    def categorize(
        self,
        request: UnmappedMerchantsInput,
        *,
        trace_id: str | None = None,
    ) -> A1QuarantineResult:
        """Categorize a batch of scrubbed unmapped merchants with dynamic tier routing.

        Routes routine batches to `FAST_LOW_COST` (`gemini-3.1-flash-lite`) and
        dynamically escalates to `DEEP_REASONING` (`gemini-4-neon`) on high-value
        items (`> MXN 10,000`), large batches (`>= 20` items), schema retries
        (`attempt > 1`), or low-confidence first-pass predictions (`< 0.85`).

        Args:
            request: Validated `UnmappedMerchantsInput` containing scrubbed items.
            trace_id: Optional correlation trace ID for write-ahead audit events.

        Returns:
            A1QuarantineResult carrying predictions, routing metadata, or block status.
        """
        # Re-verify prompt integrity fail-closed
        loaded = load_verified_prompt("A1")
        tid = trace_id or f"trace-a1-{uuid4().hex[:12]}"
        envelope = self._make_envelope(request.intake_id, tid)

        # Stage 1: Ingress Model Armor screening (prompt shield + DLP)
        clean_items, blocked_ids, block_reasons = self._screen_ingress(request.unmapped_items)
        max_amount_mxn = max(
            (item.amount_mxn for item in clean_items),
            default=Decimal("0.00"),
        )
        initial_route = self.model_router.select_model(
            "T06",
            attempt=1,
            item_count=len(clean_items),
            max_amount_mxn=max_amount_mxn,
        )

        self.audit_writer.write_intent(
            envelope,
            action_name="audit_a1_categorization",
            phase="phase_2_expense_entry",
            metadata={
                "unit_id": UNIT_ID,
                "model": initial_route.model_id,
                "model_tier": initial_route.tier.value,
                "model_location": initial_route.model_location,
                "escalated": initial_route.escalated,
                "route_reason": initial_route.reason,
                "prompt_sha256_short": loaded.sha256_short,
                "item_count": len(request.unmapped_items),
                "execution_modality": EXECUTION_MODALITY,
            },
        )

        if not clean_items:
            self.audit_writer.write_outcome(
                envelope,
                action_name="audit_a1_categorization",
                phase="phase_2_expense_entry",
                outcome="BLOCKED_QUARANTINE",
                metadata={
                    "blocked_count": len(blocked_ids),
                    "reason_codes": block_reasons[:10],
                    "model": initial_route.model_id,
                    "model_tier": initial_route.tier.value,
                },
            )
            return A1QuarantineResult(
                status="blocked",
                intake_id=request.intake_id,
                output=None,
                blocked_line_ids=blocked_ids,
                attempts=0,
                error_reason="All items blocked by Model Armor prompt-injection or PII screen.",
                prompt_sha256_short=loaded.sha256_short,
                model_name=initial_route.model_id,
                model_tier=initial_route.tier.value,
                escalated=initial_route.escalated,
                route_decision=initial_route,
            )

        clean_request = UnmappedMerchantsInput(
            intake_id=request.intake_id,
            unmapped_items=clean_items,
            allowed_categories=list(request.allowed_categories),
        )
        rendered_prompt = render_a1_prompt(
            allowed_categories=clean_request.allowed_categories,
            unmapped_items=[item.model_dump(mode="json") for item in clean_request.unmapped_items],
        )

        # Stage 2: Bounded inference with dynamic model escalation + strict validation (max 2 turns)
        last_error: str | None = None
        prior_confidence: float | None = None
        last_route: ModelRouteDecision = initial_route
        last_validated: CategorizedMerchantsOutput | None = None

        for attempt in range(1, self.max_llm_turns + 1):
            route = self.model_router.select_model(
                "T06",
                attempt=attempt,
                item_count=len(clean_items),
                max_amount_mxn=max_amount_mxn,
                prior_confidence=prior_confidence,
            )
            last_route = route
            try:
                raw = self._invoke_backend(
                    clean_request,
                    rendered_prompt,
                    validation_feedback=last_error,
                    route=route,
                )
                validated = self._validate_output(raw, clean_request)
                last_validated = validated
                min_conf = min(pred.confidence for pred in validated.predictions)

                # Dynamic low-confidence escalation: if fast tier produced < 0.85 confidence
                # and we have a turn remaining, escalate once to DEEP_REASONING.
                if (
                    route.tier == ModelTier.FAST_LOW_COST
                    and min_conf < self.config.min_category_confidence
                    and attempt < self.max_llm_turns
                ):
                    prior_confidence = min_conf
                    last_error = None
                    continue

                status: Literal["ok", "partial_blocked"] = (
                    "partial_blocked" if blocked_ids else "ok"
                )
                self.audit_writer.write_outcome(
                    envelope,
                    action_name="audit_a1_categorization",
                    phase="phase_2_expense_entry",
                    outcome="SUCCESS" if status == "ok" else "PARTIAL_BLOCKED",
                    metadata={
                        "attempts": attempt,
                        "categorized_count": len(validated.predictions),
                        "blocked_count": len(blocked_ids),
                        "model": route.model_id,
                        "model_tier": route.tier.value,
                        "model_location": route.model_location,
                        "escalated": route.escalated,
                        "route_reason": route.reason,
                    },
                )
                return A1QuarantineResult(
                    status=status,
                    intake_id=request.intake_id,
                    output=validated,
                    blocked_line_ids=blocked_ids,
                    attempts=attempt,
                    error_reason=(
                        "Some items quarantined by ingress Model Armor screen."
                        if blocked_ids
                        else None
                    ),
                    prompt_sha256_short=loaded.sha256_short,
                    model_name=route.model_id,
                    model_tier=route.tier.value,
                    escalated=route.escalated,
                    route_decision=route,
                )
            except (ValidationError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"

        # If attempt 1 succeeded with low confidence and attempt 2 errored, preserve fail-closed
        # behavior (or return invalid so W2 routes to Gate 1).
        del last_validated
        self.audit_writer.write_outcome(
            envelope,
            action_name="audit_a1_categorization",
            phase="phase_2_expense_entry",
            outcome="INVALID_SCHEMA_ESCALATED",
            metadata={
                "attempts": self.max_llm_turns,
                "blocked_count": len(blocked_ids),
                "model": last_route.model_id,
                "model_tier": last_route.tier.value,
                "escalated": last_route.escalated,
                "error_summary": (last_error or "validation_failed")[:200],
            },
        )
        return A1QuarantineResult(
            status="invalid",
            intake_id=request.intake_id,
            output=None,
            blocked_line_ids=blocked_ids,
            attempts=self.max_llm_turns,
            error_reason=last_error or "A1 output failed schema validation after 2 attempts.",
            prompt_sha256_short=loaded.sha256_short,
            model_name=last_route.model_id,
            model_tier=last_route.tier.value,
            escalated=last_route.escalated,
            route_decision=last_route,
        )
