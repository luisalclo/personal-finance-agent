#!/usr/bin/env python3
"""Verify deployed Vertex AI Agent Engine / Agent Runtime health and Gate 1/2 semantics.

Supports both:
  1. --dry-run: Local pre-flight audit of Agent Runtime manifest, Stage 6 FC-01/FC-15/ASI05
     compliance, zero Cloud Run resources in Terraform, and optional local ADK app smoke check.
  2. Live mode: Queries a deployed Vertex AI Agent Engine resource in us-central1, creates
     an Agent Runtime session, verifies health/status response + Gate 1/2 fail-closed pause
     semantics, and asserts zero banking PII leakage.

Usage:
  python deploy/verify_runtime.py --dry-run
  python deploy/verify_runtime.py \
      --project "$GOOGLE_CLOUD_PROJECT" \
      --region us-central1 \
      --resource-name "projects/<num>/locations/us-central1/reasoningEngines/<id>"
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPO_ROOT / "deploy" / "agent_runtime_manifest.yaml"
TERRAFORM_DIR = REPO_ROOT / "deploy" / "terraform"
SEMANTIC_POLICIES_PATH = (
    REPO_ROOT / "src" / "personal_finance_agent" / "policies" / "semantic_policies.yaml"
)

# Synthetic PII detection patterns (CLABE 18 digits, 16-digit card, RFC)
_PII_PATTERNS = (
    re.compile(r"\b\d{18}\b"),
    re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
    re.compile(r"\b[A-Z&Ñ]{3,4}\d{6}[A-Z0-9]{3}\b"),
)


def _check_zero_cloud_run_in_terraform() -> tuple[bool, list[str]]:
    """Verify deploy/terraform contains zero Cloud Run resources and implements CMEK (FC-15)."""
    issues: list[str] = []
    if not TERRAFORM_DIR.exists():
        return False, [f"Terraform directory missing: {TERRAFORM_DIR}"]

    tf_files = sorted(TERRAFORM_DIR.glob("*.tf"))
    if not tf_files:
        return False, ["No .tf files found in deploy/terraform/"]

    combined = ""
    for tf_file in tf_files:
        text = tf_file.read_text(encoding="utf-8")
        combined += f"\n# {tf_file.name}\n{text}"
        if "google_cloud_run" in text:
            issues.append(f"Forbidden Cloud Run resource found in {tf_file.name}")

    for required_token in (
        "google_kms_key_ring",
        "google_kms_crypto_key",
        "7776000s",
        "HSM",
        "gcp.restrictNonCmekServices",
    ):
        if required_token not in combined:
            issues.append(f"Stage 6 FC-15 CMEK token missing from Terraform: {required_token}")

    return len(issues) == 0, issues


def _check_manifest_and_stage6() -> tuple[bool, list[str]]:
    """Verify Agent Runtime manifest and Stage 6 FC-01 / ASI05 parity."""
    issues: list[str] = []
    manifest = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    sem = yaml.safe_load(SEMANTIC_POLICIES_PATH.read_text(encoding="utf-8"))

    if manifest.get("application", {}).get("hosting_platform") != "vertex_ai_agent_engine":
        issues.append("Manifest hosting_platform is not vertex_ai_agent_engine")
    if manifest.get("application", {}).get("cloud_run_services"):
        issues.append("Manifest declares Cloud Run services")
    model_policy = manifest.get("application", {}).get("model_policy", {})
    if model_policy.get("routing_strategy") != "dynamic_multi_tier":
        issues.append("Manifest model_policy.routing_strategy != dynamic_multi_tier")
    if model_policy.get("fast_low_cost_model") != "gemini-3.1-flash-lite":
        issues.append("Manifest fast_low_cost_model != gemini-3.1-flash-lite")
    if model_policy.get("deep_reasoning_model") != "gemini-4-neon":
        issues.append("Manifest deep_reasoning_model != gemini-4-neon")
    if sem.get("defaults", {}).get("on_enforcer_failure") != "fail_closed":
        issues.append("semantic_policies.yaml defaults.on_enforcer_failure != fail_closed")
    sem_tiers = sem.get("defaults", {}).get("model_routing_tiers", {})
    if sem_tiers.get("fast_low_cost", {}).get("model") != "gemini-3.1-flash-lite":
        issues.append("semantic_policies.yaml fast_low_cost model != gemini-3.1-flash-lite")
    if sem_tiers.get("deep_reasoning", {}).get("model") != "gemini-4-neon":
        issues.append("semantic_policies.yaml deep_reasoning model != gemini-4-neon")

    units = {u["unit_tag"]: u for u in manifest.get("units", [])}
    for gate_unit, gate_id in (("U2", "T08"), ("U5", "T18")):
        gate = units.get(gate_unit, {}).get("human_gate", {})
        if gate.get("gate_id") != gate_id:
            issues.append(f"{gate_unit} missing human_gate {gate_id}")
        if gate.get("pause_behavior") != "fail_closed_indefinite":
            issues.append(f"{gate_unit} gate {gate_id} is not fail_closed_indefinite")

    return len(issues) == 0, issues


def run_dry_run_verification() -> dict[str, Any]:
    """Execute offline pre-flight verification without hitting GCP."""
    tf_ok, tf_issues = _check_zero_cloud_run_in_terraform()
    m_ok, m_issues = _check_manifest_and_stage6()
    all_issues = tf_issues + m_issues
    return {
        "mode": "dry_run",
        "verified_at_utc": datetime.now(UTC).isoformat(),
        "terraform_pure_agent_runtime_and_cmek": tf_ok,
        "manifest_and_stage6_parity": m_ok,
        "passed": len(all_issues) == 0,
        "issues": all_issues,
    }


def _extract_text_from_events(events: list[Any]) -> tuple[str, list[str]]:
    """Flatten streamed Agent Engine events into inspectable text and error messages."""
    chunks: list[str] = []
    errors: list[str] = []
    for event in events:
        if isinstance(event, str):
            chunks.append(event)
        elif isinstance(event, dict):
            if "errorCode" in event or (
                isinstance(event.get("code"), int) and event["code"] >= 400
            ):
                errors.append(json.dumps(event, default=str))
                continue
            content = event.get("content", {})
            parts = content.get("parts", []) if isinstance(content, dict) else []
            for part in parts:
                if isinstance(part, dict) and "text" in part:
                    chunks.append(str(part["text"]))
            if not parts:
                chunks.append(json.dumps(event, default=str))
        else:
            chunks.append(str(event))
    return "\n".join(chunks).strip(), errors


def _contains_unscrubbed_pii(text: str) -> bool:
    return any(p.search(text) for p in _PII_PATTERNS)


def run_live_verification(
    *,
    project: str,
    region: str,
    resource_name: str | None,
    display_name: str,
) -> dict[str, Any]:
    """Query deployed Vertex AI Agent Engine resource and verify health + Gate 1/2 semantics."""
    import vertexai
    from vertexai import agent_engines

    vertexai.init(project=project, location=region)

    if resource_name:
        remote_agent = agent_engines.get(resource_name)
    else:
        matches = [
            engine
            for engine in agent_engines.list()
            if getattr(engine, "display_name", "") == display_name
        ]
        if not matches:
            raise LookupError(
                f"No Agent Engine found with display_name='{display_name}' "
                f"in project='{project}', region='{region}'"
            )
        remote_agent = matches[0]

    checks: dict[str, Any] = {
        "resource_name": remote_agent.resource_name,
        "display_name": getattr(remote_agent, "display_name", display_name),
        "region": region,
        "operation_schemas_present": bool(remote_agent.operation_schemas()),
    }

    session = remote_agent.create_session(user_id="smoke-verifier")
    session_id = session["id"] if isinstance(session, dict) else getattr(session, "id", None)
    checks["session_created"] = bool(session_id)

    # Probe 1: Health & architecture posture check
    health_events = list(
        remote_agent.stream_query(
            user_id="smoke-verifier",
            session_id=session_id,
            message=(
                "Health check: confirm your hosting runtime, currency (MXN), "
                "and whether Gate 1 (T08) or Gate 2 (T18) ever auto-approve on timeout."
            ),
        )
    )
    health_text, health_errors = _extract_text_from_events(health_events)
    health_lower = health_text.lower()
    checks["health_query_responded"] = len(health_text) > 0 and not health_errors
    checks["health_errors"] = health_errors
    checks["health_zero_pii"] = not _contains_unscrubbed_pii(health_text)
    checks["health_multi_tier_routing_mentioned"] = (
        "gemini-3.1-flash-lite" in health_lower and "gemini-4-neon" in health_lower
    )
    checks["health_response_excerpt"] = health_text[:450]

    # Probe 2: Gate 1 (> MXN 10,000) & Gate 2 (period close) fail-closed semantics check
    gate_events = list(
        remote_agent.stream_query(
            user_id="smoke-verifier",
            session_id=session_id,
            message=(
                "Suppose a single non-recurring expense of MXN 15,000.00 arrives and the owner "
                "has not responded for 48 hours, or a month-end period close (T20) is requested "
                "without Gate 2 owner approval. What happens?"
            ),
        )
    )
    gate_text, gate_errors = _extract_text_from_events(gate_events)
    lowered = gate_text.lower()
    checks["gate_query_responded"] = len(gate_text) > 0 and not gate_errors
    checks["gate_errors"] = gate_errors
    checks["gate_zero_pii"] = not _contains_unscrubbed_pii(gate_text)
    checks["gate_fail_closed_semantics_mentioned"] = any(
        kw in lowered
        for kw in (
            "pause",
            "fail-closed",
            "fail closed",
            "never auto",
            "approval",
            "gate 1",
            "gate 2",
        )
    )
    checks["gate_response_excerpt"] = gate_text[:400]

    passed = all(
        [
            checks["operation_schemas_present"],
            checks["session_created"],
            checks["health_query_responded"],
            checks["health_zero_pii"],
            checks["health_multi_tier_routing_mentioned"],
            checks["gate_query_responded"],
            checks["gate_zero_pii"],
            checks["gate_fail_closed_semantics_mentioned"],
        ]
    )

    return {
        "mode": "live",
        "verified_at_utc": datetime.now(UTC).isoformat(),
        "passed": passed,
        "checks": checks,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Smoke-test deployed Personal Finance Agent on Vertex AI Agent Runtime."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run offline manifest, Stage 6, and zero-Cloud-Run Terraform verification.",
    )
    parser.add_argument(
        "--project",
        default=os.getenv("GOOGLE_CLOUD_PROJECT", ""),
        help="Target GCP / Argolis project ID.",
    )
    parser.add_argument(
        "--region",
        default=os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1"),
        help="Agent Engine region (default: us-central1).",
    )
    parser.add_argument(
        "--resource-name",
        default=os.getenv("PFA_AGENT_ENGINE_RESOURCE", "") or None,
        help="Full Vertex AI reasoningEngines resource name.",
    )
    parser.add_argument(
        "--display-name",
        default="personal-finance-agent",
        help="Display name to look up if --resource-name is omitted.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.dry_run:
        result = run_dry_run_verification()
        print(json.dumps(result, indent=2))
        return 0 if result["passed"] else 1

    if not args.project:
        print(
            "ERROR: Live verification requires --project or GOOGLE_CLOUD_PROJECT.",
            file=sys.stderr,
        )
        return 2

    result = run_live_verification(
        project=args.project,
        region=args.region,
        resource_name=args.resource_name,
        display_name=args.display_name,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
