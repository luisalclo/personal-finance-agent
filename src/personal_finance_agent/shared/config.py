"""Application configuration for Personal Finance Agent.

Loads environment settings cleanly with zero hardcoded credentials.
Enforces us-central1 hosting region and dynamic multi-tier GA Gemini
model defaults (`gemini-3.1-flash-lite` fast tier + `gemini-4-neon` deep tier).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

DEFAULT_FAST_MODEL_NAME = "gemini-3.1-flash-lite"
DEFAULT_FAST_MODEL_LOCATION = "global"
DEFAULT_DEEP_MODEL_NAME = "gemini-4-neon"
DEFAULT_DEEP_MODEL_LOCATION = "global"

# Backwards-compatible aliases referencing the deep-reasoning GA model ceiling
DEFAULT_MODEL_NAME = DEFAULT_DEEP_MODEL_NAME
DEFAULT_MODEL_LOCATION = DEFAULT_DEEP_MODEL_LOCATION

DEFAULT_LOCATION = "us-central1"
DEFAULT_OWNER_NAME = "Luis Alcantara"
DEFAULT_DEV_HMAC_SECRET = "local-dev-only-hmac-secret-replace-in-secret-manager"  # noqa: S105

CONTRACT_HASHES: dict[str, str] = {
    "W0": "50dc18401a9930f9",
    "W1": "9d298d21530056a4",
    "W2": "20cc348b71dda9d3",
    "W3": "4835a6495da338f0",
    "W4": "6fda2c7177cbe8a5",
    "W5": "e4a3039b58171b30",
    "A1": "7402751095ba3d04",
    "A2": "f46bd0813f84a3bd",
}

UNIT_SPECS: dict[str, str] = {
    "W0": "personal-finance-root-coordinator",
    "W1": "statement-intake-privacy-scrubber",
    "W2": "expense-entry-gate1-coordinator",
    "W3": "multi-period-ledger-memory-updater",
    "W4": "spending-insights-policy-verifier",
    "W5": "period-review-close-controller",
    "A1": "merchant-categorization-quarantine",
    "A2": "spending-insights-policy-verifier",
}


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class AppConfig:
    """Immutable runtime configuration for Personal Finance Agent."""

    runtime_mode: Literal["local", "vertex_agent_runtime"] = "local"
    gcp_project: str | None = None
    gcp_location: str = DEFAULT_LOCATION
    fast_model_name: str = DEFAULT_FAST_MODEL_NAME
    fast_model_location: str = DEFAULT_FAST_MODEL_LOCATION
    deep_model_name: str = DEFAULT_DEEP_MODEL_NAME
    deep_model_location: str = DEFAULT_DEEP_MODEL_LOCATION
    model_temperature: float = 0.0
    owner_name: str = DEFAULT_OWNER_NAME
    mxn_review_threshold: Decimal = Decimal("10000.00")
    min_category_confidence: float = 0.85
    extract_retention_months: int = 24
    go_live_gate_all_new: bool = False
    state_dir: Path = field(default_factory=lambda: Path(".pfa_state"))
    ledger_db_path: Path = field(default_factory=lambda: Path(".pfa_state/ledger.sqlite3"))
    audit_log_path: Path = field(default_factory=lambda: Path(".pfa_state/audit_events.jsonl"))
    session_store_path: Path = field(default_factory=lambda: Path(".pfa_state/sessions.json"))
    gate_hmac_secret: str = DEFAULT_DEV_HMAC_SECRET
    opa_sidecar_url: str | None = None
    drive_folder_id: str = "synthetic-drive-statements-folder"
    sheets_workbook_id: str = "personal-mxn-expense-tracker"
    bigquery_audit_table: str = "personal_finance_audit.agent_events"
    cmek_key_resource: str | None = None
    a1_remote_a2a_url: str | None = None

    @property
    def model_name(self) -> str:
        """Backwards-compatible alias returning `deep_model_name` (`gemini-4-neon`)."""
        return self.deep_model_name

    @property
    def model_location(self) -> str:
        """Backwards-compatible alias returning `deep_model_location` (`global`)."""
        return self.deep_model_location

    def __post_init__(self) -> None:
        if self.gcp_location != DEFAULT_LOCATION:
            raise ValueError(
                f"REQ-HOST-01 violation: hosting region must be {DEFAULT_LOCATION!r}, "
                f"got {self.gcp_location!r}"
            )
        if not (1 <= self.extract_retention_months <= 24):
            raise ValueError(
                "CONF-03 violation: extract_retention_months must be between 1 and 24"
            )
        if self.runtime_mode == "vertex_agent_runtime":
            if not self.gcp_project:
                raise ValueError("GOOGLE_CLOUD_PROJECT is required in vertex_agent_runtime mode.")
            if (
                not self.gate_hmac_secret
                or self.gate_hmac_secret == DEFAULT_DEV_HMAC_SECRET
            ):
                raise ValueError(
                    "REQ-12 violation: PFA_GATE_HMAC_SECRET must be injected from Secret Manager "
                    "in vertex_agent_runtime mode."
                )

    def agent_identity_for(self, contract_id: str) -> str:
        """Build a deterministic system-attested Agent Identity URI for a unit.

        Args:
            contract_id: Delegation contract identifier (e.g., `"W0"`..`"W5"`, `"A1"`, `"A2"`).

        Returns:
            Canonical Agent Identity principal URI scoped to the unit and hosting region.
        """
        spec_id = UNIT_SPECS.get(contract_id, contract_id)
        project = self.gcp_project or "local-dev"
        return (
            f"principal://agents.global.local/resources/aiplatform/"
            f"projects/{project}/locations/{self.gcp_location}/reasoningEngines/{spec_id}"
        )


def load_config(overrides: dict[str, Any] | None = None) -> AppConfig:
    """Load `AppConfig` from environment variables with optional programmatic overrides.

    Args:
        overrides: Optional mapping of `AppConfig` field overrides (supports legacy
            `model_name` / `model_location` keys mapped onto `deep_model_name` /
            `deep_model_location`, and re-anchors default state sub-paths when
            `state_dir` is overridden).

    Returns:
        Validated immutable `AppConfig` instance.

    Raises:
        ValueError: When regional (`REQ-HOST-01`), retention (`CONF-03`), or secret
            (`REQ-12`) invariants are violated.
    """
    state_dir = Path(os.environ.get("PFA_STATE_DIR", ".pfa_state"))
    runtime_mode_raw = os.environ.get("PFA_RUNTIME_MODE", "local").strip().lower()
    runtime_mode: Literal["local", "vertex_agent_runtime"] = (
        "vertex_agent_runtime" if runtime_mode_raw == "vertex_agent_runtime" else "local"
    )

    deep_model_name = os.environ.get(
        "PFA_DEEP_MODEL_NAME",
        os.environ.get("PFA_MODEL_NAME", DEFAULT_DEEP_MODEL_NAME),
    )
    deep_model_location = os.environ.get(
        "PFA_DEEP_MODEL_LOCATION",
        os.environ.get("PFA_MODEL_LOCATION", DEFAULT_DEEP_MODEL_LOCATION),
    )
    fast_model_name = os.environ.get("PFA_FAST_MODEL_NAME", DEFAULT_FAST_MODEL_NAME)
    fast_model_location = os.environ.get(
        "PFA_FAST_MODEL_LOCATION", DEFAULT_FAST_MODEL_LOCATION
    )

    kwargs: dict[str, Any] = {
        "runtime_mode": runtime_mode,
        "gcp_project": os.environ.get("GOOGLE_CLOUD_PROJECT") or None,
        "gcp_location": os.environ.get("GOOGLE_CLOUD_LOCATION", DEFAULT_LOCATION),
        "fast_model_name": fast_model_name,
        "fast_model_location": fast_model_location,
        "deep_model_name": deep_model_name,
        "deep_model_location": deep_model_location,
        "model_temperature": float(os.environ.get("PFA_MODEL_TEMPERATURE", "0.0")),
        "owner_name": os.environ.get("PFA_OWNER_NAME", DEFAULT_OWNER_NAME),
        "mxn_review_threshold": Decimal(
            os.environ.get("PFA_MXN_REVIEW_THRESHOLD", "10000.00")
        ),
        "min_category_confidence": float(
            os.environ.get("PFA_MIN_CATEGORY_CONFIDENCE", "0.85")
        ),
        "extract_retention_months": int(
            os.environ.get("PFA_EXTRACT_RETENTION_MONTHS", "24")
        ),
        "go_live_gate_all_new": _parse_bool(
            os.environ.get("PFA_GO_LIVE_GATE_ALL_NEW"), default=False
        ),
        "state_dir": state_dir,
        "ledger_db_path": Path(
            os.environ.get("PFA_LEDGER_DB_PATH", str(state_dir / "ledger.sqlite3"))
        ),
        "audit_log_path": Path(
            os.environ.get("PFA_AUDIT_LOG_PATH", str(state_dir / "audit_events.jsonl"))
        ),
        "session_store_path": Path(
            os.environ.get("PFA_SESSION_STORE_PATH", str(state_dir / "sessions.json"))
        ),
        "gate_hmac_secret": os.environ.get("PFA_GATE_HMAC_SECRET", DEFAULT_DEV_HMAC_SECRET),
        "opa_sidecar_url": os.environ.get("PFA_OPA_SIDECAR_URL") or None,
        "drive_folder_id": os.environ.get(
            "PFA_DRIVE_STATEMENTS_FOLDER_ID", "synthetic-drive-statements-folder"
        ),
        "sheets_workbook_id": os.environ.get(
            "PFA_SHEETS_WORKBOOK_ID", "personal-mxn-expense-tracker"
        ),
        "bigquery_audit_table": os.environ.get(
            "PFA_BIGQUERY_AUDIT_TABLE", "personal_finance_audit.agent_events"
        ),
        "cmek_key_resource": os.environ.get("PFA_CMEK_KEY_RESOURCE") or None,
        "a1_remote_a2a_url": os.environ.get("PFA_A1_REMOTE_A2A_URL") or None,
    }

    if overrides:
        for key, value in overrides.items():
            if key == "model_name":
                kwargs["deep_model_name"] = value
            elif key == "model_location":
                kwargs["deep_model_location"] = value
            elif key in {"state_dir", "ledger_db_path", "audit_log_path", "session_store_path"}:
                kwargs[key] = Path(value) if value is not None else value
            else:
                kwargs[key] = value
        # If state_dir was overridden without explicit sub-paths, re-anchor them
        if "state_dir" in overrides:
            base = Path(overrides["state_dir"])
            if "ledger_db_path" not in overrides:
                kwargs["ledger_db_path"] = base / "ledger.sqlite3"
            if "audit_log_path" not in overrides:
                kwargs["audit_log_path"] = base / "audit_events.jsonl"
            if "session_store_path" not in overrides:
                kwargs["session_store_path"] = base / "sessions.json"

    return AppConfig(**kwargs)
