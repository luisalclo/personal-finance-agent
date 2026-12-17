#!/usr/bin/env python3
"""Deploy Personal Finance Agent directly to Vertex AI Agent Engine / Agent Runtime.

Zero Cloud Run services are deployed or referenced. All 7 units (U0-U6) and the
unified ADK root application target Vertex AI Agent Engine in us-central1 with:
  - Dynamic multi-tier GA Gemini model routing (`ModelRouter`):
      * FAST_LOW_COST: gemini-3.1-flash-lite (routine A1 merchant batches)
      * DEEP_REASONING: gemini-4-neon (escalated A1 retries/high-value/large/low-conf + A2)
      * Both agents run with temperature=0.0, tools=[], include_contents="none"
  - Immutable identity_type="AGENT_IDENTITY" and agent_gateway_config="enabled"
  - Optional CMEK EncryptionSpec binding (Stage 6 FC-15)
  - Fail-closed Stage 6 FC-01 semantic policy parity verification

Usage:
  # Dry-run validation (no GCP API calls)
  python deploy/deploy_agent_runtime.py --dry-run --unit all

  # Live Argolis / GCP Agent Engine deployment (root unified AdkApp)
  python deploy/deploy_agent_runtime.py \
      --project "$GOOGLE_CLOUD_PROJECT" \
      --region us-central1 \
      --staging-bucket "gs://${GOOGLE_CLOUD_PROJECT}_us-central1_cloudbuild" \
      --unit root
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPO_ROOT / "deploy" / "agent_runtime_manifest.yaml"
SEMANTIC_POLICIES_PATH = (
    REPO_ROOT / "src" / "personal_finance_agent" / "policies" / "semantic_policies.yaml"
)

VALID_UNITS = ("root", "all", "u0", "u1", "u2", "u3", "u4", "u5", "u6")
ALLOWED_GA_MODELS = frozenset({"gemini-3.1-flash-lite", "gemini-4-neon"})
DEFAULT_FAST_MODEL = "gemini-3.1-flash-lite"
DEFAULT_DEEP_MODEL = "gemini-4-neon"
DEFAULT_REQUIREMENTS = [
    "google-adk>=1.0.0",
    "google-genai>=1.10.0",
    "google-cloud-aiplatform[agent_engines]>=1.88.0",
    "cloudpickle>=3.0.0",
    "pydantic>=2.10.0",
    "pyyaml>=6.0.2",
    "httpx>=0.27.0",
    "pypdf>=5.0.0",
    "opentelemetry-api>=1.25.0",
]


@dataclass(frozen=True)
class UnitDeploymentPlan:
    unit_key: str
    spec_id: str
    display_name: str
    description: str
    region: str
    model: str
    fast_model: str
    deep_model: str
    model_location: str
    identity_type: str
    agent_gateway_config: str
    min_instances: int
    max_instances: int
    contracts: dict[str, str]
    cmek_key: str | None
    env_vars: dict[str, str]
    requirements: list[str]
    extra_packages: list[str]


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, Any]:
    """Load and validate the Agent Runtime manifest."""
    if not path.exists():
        raise FileNotFoundError(f"Agent Runtime manifest not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Agent Runtime manifest must be a YAML mapping")
    return data


def validate_manifest_invariants(manifest: dict[str, Any]) -> list[str]:
    """Verify Agentify Stages 1-6 invariants before dry-run or live deploy."""
    errors: list[str] = []

    app = manifest.get("application", {})
    if app.get("hosting_platform") != "vertex_ai_agent_engine":
        errors.append("application.hosting_platform must be 'vertex_ai_agent_engine'")
    if app.get("cloud_run_services"):
        errors.append("application.cloud_run_services must be empty (ZERO Cloud Run policy)")
    if app.get("region") != "us-central1":
        errors.append("application.region must be pinned to 'us-central1' (REQ-HOST-01)")

    model_policy = app.get("model_policy", {})
    if model_policy.get("routing_strategy") != "dynamic_multi_tier":
        errors.append("application.model_policy.routing_strategy must be 'dynamic_multi_tier'")
    if model_policy.get("fast_low_cost_model") != DEFAULT_FAST_MODEL:
        errors.append(
            f"application.model_policy.fast_low_cost_model must be '{DEFAULT_FAST_MODEL}'"
        )
    if model_policy.get("deep_reasoning_model") != DEFAULT_DEEP_MODEL:
        errors.append(
            f"application.model_policy.deep_reasoning_model must be '{DEFAULT_DEEP_MODEL}'"
        )

    immutable = manifest.get("immutable_runtime_settings", {})
    if immutable.get("identity_type") != "AGENT_IDENTITY":
        errors.append("immutable_runtime_settings.identity_type must be 'AGENT_IDENTITY'")
    if immutable.get("agent_gateway_config") != "enabled":
        errors.append("immutable_runtime_settings.agent_gateway_config must be 'enabled'")
    if immutable.get("memory_bank") != "disabled":
        errors.append("immutable_runtime_settings.memory_bank must be 'disabled'")

    units = manifest.get("units", [])
    unit_tags = {u.get("unit_tag") for u in units}
    expected_tags = {"U0", "U1", "U2", "U3", "U4", "U5", "U6"}
    if unit_tags != expected_tags:
        errors.append(f"Expected units {sorted(expected_tags)}, found {sorted(unit_tags)}")

    for unit in units:
        tag = unit.get("unit_tag")
        if unit.get("runtime") != "vertex_ai_agent_engine":
            errors.append(f"{tag}: runtime must be 'vertex_ai_agent_engine'")
        if unit.get("identity_type") != "AGENT_IDENTITY":
            errors.append(f"{tag}: identity_type must be 'AGENT_IDENTITY'")
        if unit.get("agent_gateway_config") != "enabled":
            errors.append(f"{tag}: agent_gateway_config must be 'enabled'")
        if unit.get("memory_bank") != "disabled":
            errors.append(f"{tag}: memory_bank must be 'disabled'")
        if tag == "U0" and (unit.get("llm_agents") or unit.get("models")):
            errors.append("U0 must contain ZERO LLMs (DP2/X17)")
        for agent in unit.get("llm_agents", []):
            if agent.get("model") not in ALLOWED_GA_MODELS:
                errors.append(
                    f"{tag}/{agent.get('id')}: model {agent.get('model')!r} not in "
                    f"{sorted(ALLOWED_GA_MODELS)}"
                )
            if agent.get("id") == "A1" and not agent.get("dynamic_escalation"):
                errors.append("U6/A1 must enable dynamic_escalation to gemini-4-neon")
            if agent.get("id") == "A2" and agent.get("model") != DEFAULT_DEEP_MODEL:
                errors.append(f"U4/A2 must use DEEP_REASONING model '{DEFAULT_DEEP_MODEL}'")
            if agent.get("active_tools"):
                errors.append(f"{tag}/{agent.get('id')}: active_tools must be empty (DP5/ASI05)")
            if agent.get("include_contents") != "none":
                errors.append(f"{tag}/{agent.get('id')}: include_contents must be 'none'")
            if agent.get("enforcement") != "ENFORCE_FAIL_CLOSED":
                errors.append(f"{tag}/{agent.get('id')}: enforcement must be ENFORCE_FAIL_CLOSED")
            if agent.get("on_enforcer_failure") != "fail_closed":
                errors.append(f"{tag}/{agent.get('id')}: on_enforcer_failure must be fail_closed")

    # Cross-check Stage 6 FC-01 semantic_policies.yaml parity
    if SEMANTIC_POLICIES_PATH.exists():
        sem = yaml.safe_load(SEMANTIC_POLICIES_PATH.read_text(encoding="utf-8"))
        if sem.get("defaults", {}).get("on_enforcer_failure") != "fail_closed":
            errors.append("semantic_policies.yaml defaults.on_enforcer_failure must be fail_closed")
        sem_by_id = {
            entry["contract_id"]: entry
            for entry in sem.get("semantic_governance_policies", [])
            if isinstance(entry, dict) and "contract_id" in entry
        }
        for cid, expected_hash in (("A1", "7402751095ba3d04"), ("A2", "f46bd0813f84a3bd")):
            entry = sem_by_id.get(cid)
            if not entry:
                errors.append(f"semantic_policies.yaml missing contract {cid}")
            elif entry.get("contract_hash") != expected_hash:
                errors.append(
                    f"semantic_policies.yaml {cid} hash mismatch: "
                    f"{entry.get('contract_hash')} != {expected_hash}"
                )
            elif entry.get("enforcement") != "ENFORCE_FAIL_CLOSED":
                errors.append(
                    f"semantic_policies.yaml {cid} enforcement must be ENFORCE_FAIL_CLOSED"
                )
    else:
        errors.append(f"Missing semantic_policies.yaml at {SEMANTIC_POLICIES_PATH}")

    return errors


def build_deployment_plans(
    manifest: dict[str, Any],
    *,
    unit_selector: str,
    region: str,
    fast_model: str,
    deep_model: str,
    model_location: str,
    identity_type: str,
    cmek_key: str | None,
) -> list[UnitDeploymentPlan]:
    """Construct typed Vertex AI Agent Engine deployment plans for selected unit(s)."""
    units_by_tag = {u["unit_tag"].lower(): u for u in manifest["units"]}
    plans: list[UnitDeploymentPlan] = []

    if unit_selector == "root":
        all_contracts: dict[str, str] = {}
        for u in manifest["units"]:
            for c in u["contracts"]:
                all_contracts[c["id"]] = c["hash"]
        env_vars = {
            "PFA_RUNTIME_MODE": "vertex_agent_runtime",
            "PFA_FAST_MODEL_NAME": fast_model,
            "PFA_FAST_MODEL_LOCATION": model_location,
            "PFA_DEEP_MODEL_NAME": deep_model,
            "PFA_DEEP_MODEL_LOCATION": model_location,
            "PFA_MODEL_NAME": deep_model,
            "PFA_MODEL_LOCATION": model_location,
            "GOOGLE_GENAI_USE_VERTEXAI": "TRUE",
            "PFA_HOSTING_REGION": region,
            "PFA_AGENT_GATEWAY_CONFIG": "enabled",
            "PFA_MEMORY_BANK": "disabled",
            "PFA_OWNER_NAME": "Luis Alcantara",
            "PFA_MXN_REVIEW_THRESHOLD": "10000.00",
            "PFA_MIN_CATEGORY_CONFIDENCE": "0.85",
            "PFA_EXTRACT_RETENTION_MONTHS": "24",
            "PFA_ENFORCER_FAILURE_MODE": "fail_closed",
        }
        plans.append(
            UnitDeploymentPlan(
                unit_key="root",
                spec_id="personal-finance-agent-runtime",
                display_name="personal-finance-agent",
                description=(
                    "Personal Finance Agent (Google ADK on Vertex AI Agent Runtime, "
                    f"us-central1, dynamic multi-tier routing {fast_model} -> {deep_model}, "
                    "6 workflows W0-W5, 2 zero-tool agents A1/A2, 15 tools, 2 fail-closed "
                    "human gates T08/T18)."
                ),
                region=region,
                model=deep_model,
                fast_model=fast_model,
                deep_model=deep_model,
                model_location=model_location,
                identity_type=identity_type,
                agent_gateway_config="enabled",
                min_instances=0,
                max_instances=3,
                contracts=all_contracts,
                cmek_key=cmek_key,
                env_vars=env_vars,
                requirements=list(DEFAULT_REQUIREMENTS),
                extra_packages=["personal_finance_agent"],
            )
        )
        return plans

    selected_tags = (
        ["u0", "u1", "u2", "u3", "u4", "u5", "u6"]
        if unit_selector == "all"
        else [unit_selector]
    )

    for tag in selected_tags:
        unit = units_by_tag[tag]
        contracts = {c["id"]: c["hash"] for c in unit["contracts"]}
        env_vars = {
            "PFA_RUNTIME_MODE": "vertex_agent_runtime",
            "PFA_UNIT_TAG": unit["unit_tag"],
            "PFA_UNIT_SPEC_ID": unit["spec_id"],
            "PFA_FAST_MODEL_NAME": fast_model,
            "PFA_FAST_MODEL_LOCATION": model_location,
            "PFA_DEEP_MODEL_NAME": deep_model,
            "PFA_DEEP_MODEL_LOCATION": model_location,
            "PFA_MODEL_NAME": deep_model,
            "PFA_MODEL_LOCATION": model_location,
            "GOOGLE_GENAI_USE_VERTEXAI": "TRUE",
            "PFA_HOSTING_REGION": region,
            "PFA_AGENT_GATEWAY_CONFIG": "enabled",
            "PFA_MEMORY_BANK": "disabled",
            "PFA_ENFORCER_FAILURE_MODE": "fail_closed",
        }
        unit_models = unit.get("models") or []
        primary_model = unit_models[0] if unit_models else "none"
        plans.append(
            UnitDeploymentPlan(
                unit_key=tag,
                spec_id=unit["spec_id"],
                display_name=unit["spec_id"],
                description=(
                    f"Personal Finance Agent unit {unit['unit_tag']} ({unit['spec_id']}) "
                    f"on Vertex AI Agent Runtime ({region}, contracts={contracts})."
                ),
                region=region,
                model=primary_model,
                fast_model=fast_model if unit_models else "none",
                deep_model=deep_model if unit_models else "none",
                model_location=model_location,
                identity_type=identity_type,
                agent_gateway_config=unit["agent_gateway_config"],
                min_instances=int(unit["scaling"]["min_instances"]),
                max_instances=int(unit["scaling"]["max_instances"]),
                contracts=contracts,
                cmek_key=cmek_key,
                env_vars=env_vars,
                requirements=list(DEFAULT_REQUIREMENTS),
                extra_packages=["personal_finance_agent"],
            )
        )

    return plans


def _resolve_adk_app(unit_key: str) -> Any:
    """Resolve the ADK AdkApp or deployable agent object for Vertex AI Agent Engine."""
    from vertexai import agent_engines

    agent_module = importlib.import_module("personal_finance_agent.agent")

    if unit_key == "root":
        if hasattr(agent_module, "build_adk_app"):
            return agent_module.build_adk_app()
        if hasattr(agent_module, "root_agent"):
            return agent_engines.AdkApp(
                agent=agent_module.root_agent,
                enable_tracing=True,
            )
        raise AttributeError(
            "personal_finance_agent.agent must expose build_adk_app() or root_agent"
        )

    if hasattr(agent_module, "build_unit_adk_app"):
        return agent_module.build_unit_adk_app(unit_key)
    if hasattr(agent_module, "root_agent"):
        return agent_engines.AdkApp(
            agent=agent_module.root_agent,
            enable_tracing=True,
        )
    raise AttributeError(
        f"Unable to resolve ADK app for unit '{unit_key}' from personal_finance_agent.agent"
    )


def deploy_plan_live(
    plan: UnitDeploymentPlan,
    *,
    project: str,
    staging_bucket: str,
    update_resource_name: str | None = None,
) -> dict[str, Any]:
    """Deploy a single UnitDeploymentPlan to Vertex AI Agent Engine."""
    import vertexai
    from google.cloud.aiplatform_v1.types import encryption_spec as enc_types
    from vertexai import agent_engines

    if not staging_bucket.startswith("gs://"):
        staging_bucket = f"gs://{staging_bucket}"

    vertexai.init(
        project=project,
        location=plan.region,
        staging_bucket=staging_bucket,
    )

    adk_app = _resolve_adk_app(plan.unit_key)

    create_kwargs: dict[str, Any] = {
        "requirements": plan.requirements,
        "display_name": plan.display_name,
        "description": plan.description,
        "extra_packages": plan.extra_packages,
        "env_vars": plan.env_vars,
        "identity_type": plan.identity_type,
        "min_instances": plan.min_instances,
        "max_instances": plan.max_instances,
    }
    if plan.cmek_key:
        create_kwargs["encryption_spec"] = enc_types.EncryptionSpec(
            kms_key_name=plan.cmek_key
        )

    # tar.add() preserves relative paths into /code inside Agent Engine;
    # chdir to src/ so `personal_finance_agent/` extracts directly to /code/personal_finance_agent.
    cwd = Path.cwd()
    try:
        os.chdir(REPO_ROOT / "src")
        if update_resource_name:
            update_kwargs = {k: v for k, v in create_kwargs.items() if k != "identity_type"}
            existing = agent_engines.get(update_resource_name)
            remote_agent = existing.update(agent_engine=adk_app, **update_kwargs)
        else:
            remote_agent = agent_engines.create(agent_engine=adk_app, **create_kwargs)
    finally:
        os.chdir(cwd)

    return {
        "status": "deployed",
        "deployed_at_utc": datetime.now(UTC).isoformat(),
        "unit_key": plan.unit_key,
        "spec_id": plan.spec_id,
        "display_name": plan.display_name,
        "region": plan.region,
        "resource_name": remote_agent.resource_name,
        "identity_type": plan.identity_type,
        "agent_gateway_config": plan.agent_gateway_config,
        "model": plan.model,
        "fast_model": plan.fast_model,
        "deep_model": plan.deep_model,
        "model_location": plan.model_location,
        "cmek_bound": bool(plan.cmek_key),
        "contracts": plan.contracts,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Deploy Personal Finance Agent directly to Google Cloud Vertex AI "
            "Agent Engine / Agent Runtime (zero Cloud Run)."
        )
    )
    parser.add_argument(
        "--project",
        default=os.getenv("GOOGLE_CLOUD_PROJECT", ""),
        help="Target GCP / Argolis project ID (or set GOOGLE_CLOUD_PROJECT).",
    )
    parser.add_argument(
        "--region",
        default=os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1"),
        help="Agent Engine hosting region (default: us-central1 per REQ-HOST-01).",
    )
    parser.add_argument(
        "--allow-non-default-region",
        action="store_true",
        help="Explicitly override REQ-HOST-01 us-central1 region pin.",
    )
    parser.add_argument(
        "--fast-model",
        default=os.getenv("PFA_FAST_MODEL_NAME", DEFAULT_FAST_MODEL),
        help=f"GA fast/low-cost model for routine A1 batches (default: {DEFAULT_FAST_MODEL}).",
    )
    parser.add_argument(
        "--deep-model",
        default=os.getenv("PFA_DEEP_MODEL_NAME", DEFAULT_DEEP_MODEL),
        help=f"GA deep reasoning model for escalated A1 and A2 (default: {DEFAULT_DEEP_MODEL}).",
    )
    parser.add_argument(
        "--model-location",
        default=os.getenv("PFA_MODEL_LOCATION", "global"),
        help="Vertex AI publisher model location for GA Gemini models (default: global).",
    )
    parser.add_argument(
        "--staging-bucket",
        default=os.getenv("PFA_STAGING_BUCKET", ""),
        help="GCS staging bucket in us-central1 (gs://...) for Agent Engine packaging.",
    )
    parser.add_argument(
        "--unit",
        choices=VALID_UNITS,
        default="root",
        help="Deployment target: 'root' (unified AdkApp), 'all' (U0-U6), or u0..u6.",
    )
    parser.add_argument(
        "--identity-type",
        default="AGENT_IDENTITY",
        choices=("AGENT_IDENTITY", "SERVICE_ACCOUNT"),
        help="Immutable Agent Engine identity type (default: AGENT_IDENTITY).",
    )
    parser.add_argument(
        "--cmek-key",
        default=os.getenv("PFA_CMEK_KEY_RESOURCE", "") or None,
        help="Cloud KMS HSM crypto key resource name for CMEK binding (Stage 6 FC-15).",
    )
    parser.add_argument(
        "--require-cmek",
        action="store_true",
        help="Fail closed if --cmek-key / PFA_CMEK_KEY_RESOURCE is not provided.",
    )
    parser.add_argument(
        "--update-resource-name",
        default=None,
        help="Existing reasoningEngines resource name to update in place.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate manifest & invariants and emit deployment plan JSON without calling GCP.",
    )
    parser.add_argument(
        "--output-json",
        default=None,
        help="Optional path to write deployment receipt or dry-run plan JSON.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.region != "us-central1" and not args.allow_non_default_region:
        print(
            "ERROR: REQ-HOST-01 pins Agent Runtime hosting to 'us-central1'. "
            "Pass --allow-non-default-region to override explicitly.",
            file=sys.stderr,
        )
        return 2

    if args.require_cmek and not args.cmek_key:
        print(
            "ERROR: --require-cmek set (Stage 6 FC-15), but no --cmek-key or "
            "PFA_CMEK_KEY_RESOURCE was provided.",
            file=sys.stderr,
        )
        return 2

    manifest = load_manifest()
    errors = validate_manifest_invariants(manifest)
    if errors:
        print("ERROR: Agent Runtime manifest validation failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    plans = build_deployment_plans(
        manifest,
        unit_selector=args.unit,
        region=args.region,
        fast_model=args.fast_model,
        deep_model=args.deep_model,
        model_location=args.model_location,
        identity_type=args.identity_type,
        cmek_key=args.cmek_key,
    )

    if args.dry_run:
        payload = {
            "mode": "dry_run",
            "validated_at_utc": datetime.now(UTC).isoformat(),
            "hosting_platform": "vertex_ai_agent_engine",
            "cloud_run_services": 0,
            "region": args.region,
            "model_location": args.model_location,
            "invariants_passed": True,
            "plans": [asdict(p) for p in plans],
        }
        rendered = json.dumps(payload, indent=2)
        print(rendered)
        if args.output_json:
            Path(args.output_json).write_text(rendered + "\n", encoding="utf-8")
        return 0

    if not args.project:
        print(
            "ERROR: Live deployment requires --project or GOOGLE_CLOUD_PROJECT.",
            file=sys.stderr,
        )
        return 2

    staging_bucket = args.staging_bucket or f"gs://{args.project}_{args.region}_cloudbuild"

    receipts: list[dict[str, Any]] = []
    for plan in plans:
        receipt = deploy_plan_live(
            plan,
            project=args.project,
            staging_bucket=staging_bucket,
            update_resource_name=args.update_resource_name if len(plans) == 1 else None,
        )
        receipts.append(receipt)

    result = {
        "mode": "live",
        "hosting_platform": "vertex_ai_agent_engine",
        "cloud_run_services": 0,
        "deployments": receipts,
    }
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if args.output_json:
        Path(args.output_json).write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
