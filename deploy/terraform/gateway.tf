# Agent Gateway & Model Armor Governance (us-central1)
# Stage 6 FC-01: fail_closed enforcement enabled across A1 & A2 contracts.

resource "google_network_services_agent_gateway" "personal_finance_gateway" {
  provider = google-beta
  name     = "agw-personal-finance-${var.region}"
  location = var.region

  network_config {
    egress {
      network_attachment = google_compute_network_attachment.agent_runtime_psc.id
    }
  }

  labels = {
    environment         = "prod"
    region_req          = "req-host-01"
    sgp_enabled         = tostring(var.enable_semantic_policies)
    on_enforcer_failure = "fail_closed"
  }
}

locals {
  model_armor_templates = {
    ma_prompt_shield_banking = {
      name                = "ma-prompt-shield-banking"
      mode                = "block"
      on_enforcer_failure = "fail_closed"
      attached_units = [
        "statement-intake-privacy-scrubber",
        "expense-entry-gate1-coordinator",
        "merchant-categorization-quarantine",
      ]
    }
    ma_dlp_banking_pii = {
      name                = "ma-dlp-banking-pii"
      mode                = "block"
      on_enforcer_failure = "fail_closed"
      attached_units = [
        "statement-intake-privacy-scrubber",
        "spending-insights-policy-verifier",
        "merchant-categorization-quarantine",
      ]
    }
  }
}
