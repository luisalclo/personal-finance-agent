# Per-Unit Google Agent Identity & Principal Access Boundary (PAB) Definitions
# Each Agent Runtime unit uses immutable identity_type = "AGENT_IDENTITY".

locals {
  agent_identity_principals = {
    personal-finance-root-coordinator  = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/U0"
    statement-intake-privacy-scrubber  = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/U1"
    expense-entry-gate1-coordinator    = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/U2"
    multi-period-ledger-memory-updater = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/U3"
    spending-insights-policy-verifier  = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/U4"
    period-review-close-controller     = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/U5"
    merchant-categorization-quarantine = "principal://agents.global.org-${var.org_id}.system.id.goog/resources/aiplatform/projects/${var.project_number}/locations/${var.region}/reasoningEngines/U6"
  }

  principal_access_boundaries = {
    for unit_name, principal in local.agent_identity_principals : unit_name => {
      pab_name  = "pab-${unit_name}"
      principal = principal
    }
  }
}
