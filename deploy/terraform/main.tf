# Vertex AI Agent Engine / Agent Runtime Unit Registry (U0-U6)
# Pure Agent Runtime deployment (ZERO Cloud Run services).
# Actual ADK AdkApp deployment is driven by deploy/deploy_agent_runtime.py using
# the CMEK key, PSC network attachment, and staging bucket provisioned here.

locals {
  agent_runtime_units = {
    "personal-finance-root-coordinator" = {
      unit_tag             = "U0"
      identity_type        = "AGENT_IDENTITY" # IMMUTABLE after first deploy
      agent_gateway_config = "enabled"        # IMMUTABLE after first deploy
      memory_bank          = "disabled"
      model_id             = null # DP2/X17: zero LLMs in root unit
      execution_modality   = "deterministic_workflow"
      cmek_key_id          = google_kms_crypto_key.pfa_cmek_hsm.id
      contracts = {
        W0 = "50dc18401a9930f9"
      }
    }
    "statement-intake-privacy-scrubber" = {
      unit_tag             = "U1"
      identity_type        = "AGENT_IDENTITY"
      agent_gateway_config = "enabled"
      memory_bank          = "disabled"
      model_id             = null
      execution_modality   = "deterministic_workflow"
      cmek_key_id          = google_kms_crypto_key.pfa_cmek_hsm.id
      contracts = {
        W1 = "9d298d21530056a4"
      }
    }
    "expense-entry-gate1-coordinator" = {
      unit_tag             = "U2"
      identity_type        = "AGENT_IDENTITY"
      agent_gateway_config = "enabled"
      memory_bank          = "disabled"
      model_id             = null
      execution_modality   = "deterministic_workflow"
      cmek_key_id          = google_kms_crypto_key.pfa_cmek_hsm.id
      contracts = {
        W2 = "20cc348b71dda9d3"
      }
    }
    "multi-period-ledger-memory-updater" = {
      unit_tag             = "U3"
      identity_type        = "AGENT_IDENTITY"
      agent_gateway_config = "enabled"
      memory_bank          = "disabled"
      model_id             = null
      execution_modality   = "deterministic_workflow"
      cmek_key_id          = google_kms_crypto_key.pfa_cmek_hsm.id
      contracts = {
        W3 = "4835a6495da338f0"
      }
    }
    "spending-insights-policy-verifier" = {
      unit_tag             = "U4"
      identity_type        = "AGENT_IDENTITY"
      agent_gateway_config = "enabled"
      memory_bank          = "disabled"
      model_id             = var.a2_model_id
      execution_modality   = "modality_1_structured_json_only" # Stage 6 ASI05
      cmek_key_id          = google_kms_crypto_key.pfa_cmek_hsm.id
      contracts = {
        W4 = "6fda2c7177cbe8a5"
        A2 = "f46bd0813f84a3bd"
      }
    }
    "period-review-close-controller" = {
      unit_tag             = "U5"
      identity_type        = "AGENT_IDENTITY"
      agent_gateway_config = "enabled"
      memory_bank          = "disabled"
      model_id             = null
      execution_modality   = "deterministic_workflow"
      cmek_key_id          = google_kms_crypto_key.pfa_cmek_hsm.id
      contracts = {
        W5 = "e4a3039b58171b30"
      }
    }
    "merchant-categorization-quarantine" = {
      unit_tag             = "U6"
      identity_type        = "AGENT_IDENTITY"
      agent_gateway_config = "enabled"
      memory_bank          = "disabled"
      model_id             = var.a1_fast_model_id
      escalation_model_id  = var.a1_model_id
      dynamic_escalation   = true
      execution_modality   = "modality_1_structured_json_only" # Stage 6 ASI05
      cmek_key_id          = google_kms_crypto_key.pfa_cmek_hsm.id
      contracts = {
        A1 = "7402751095ba3d04"
      }
    }
  }
}
