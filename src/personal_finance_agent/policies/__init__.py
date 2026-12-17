"""Governance policy artifacts (OPA Rego rules and Stage-6-remediated semantic policies)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

POLICIES_DIR = Path(__file__).resolve().parent
REGO_POLICY_PATH = POLICIES_DIR / "finance_governance.rego"
REGO_TEST_PATH = POLICIES_DIR / "finance_governance_test.rego"
SEMANTIC_POLICIES_PATH = POLICIES_DIR / "semantic_policies.yaml"

EXPECTED_CONTRACT_HASHES: dict[str, str] = {
    "W0": "50dc18401a9930f9",
    "W1": "9d298d21530056a4",
    "W2": "20cc348b71dda9d3",
    "W3": "4835a6495da338f0",
    "W4": "6fda2c7177cbe8a5",
    "W5": "e4a3039b58171b30",
    "A1": "7402751095ba3d04",
    "A2": "f46bd0813f84a3bd",
}


def load_semantic_policies(path: Path | None = None) -> dict[str, Any]:
    """Load and parse semantic_policies.yaml."""
    target = path or SEMANTIC_POLICIES_PATH
    with target.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid semantic policies YAML in {target}")
    return data


__all__ = [
    "EXPECTED_CONTRACT_HASHES",
    "POLICIES_DIR",
    "REGO_POLICY_PATH",
    "REGO_TEST_PATH",
    "SEMANTIC_POLICIES_PATH",
    "load_semantic_policies",
]
