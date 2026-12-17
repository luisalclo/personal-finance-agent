# Input variables for Personal Finance Agent (Vertex AI Agent Runtime, us-central1).
# Never commit personal project IDs, org IDs, or secrets into git.

variable "project_id" {
  description = "Google Cloud / Argolis project ID hosting the Personal Finance Agent."
  type        = string
}

variable "project_number" {
  description = "Google Cloud numeric project number used in Google Agent Identity and CMEK service agent principals."
  type        = string
}

variable "org_id" {
  description = "Google Cloud organization ID for Agent Identity and VPC Service Controls."
  type        = string
}

variable "region" {
  description = "Single United States hosting region (REQ-HOST-01)."
  type        = string
  default     = "us-central1"

  validation {
    condition     = var.region == "us-central1"
    error_message = "REQ-HOST-01 pins hosting strictly to us-central1 with zero cross-region export."
  }
}

variable "model_location" {
  description = "Vertex AI publisher model location for GA Gemini tiers (gemini-3.1-flash-lite & gemini-4-neon)."
  type        = string
  default     = "global"
}

variable "a1_fast_model_id" {
  description = "Pinned GA FAST_LOW_COST model for routine A1 Merchant Categorizer batches (U6)."
  type        = string
  default     = "gemini-3.1-flash-lite"
}

variable "a1_model_id" {
  description = "Pinned GA DEEP_REASONING escalation model for complex/high-value/retry A1 batches (U6)."
  type        = string
  default     = "gemini-4-neon"
}

variable "a2_model_id" {
  description = "Pinned GA DEEP_REASONING model for A2 Financial Insights Analyst (U4)."
  type        = string
  default     = "gemini-4-neon"
}

variable "enable_vpc_sc_enforce" {
  description = "Gate VPC Service Controls enforcement (dry-run across 2 synthetic cycles first)."
  type        = bool
  default     = false
}

variable "enable_semantic_policies" {
  description = "Enforce Stage 6 FC-01 fail-closed semantic governance policies on Agent Gateway."
  type        = bool
  default     = true
}

variable "enable_auth_manager" {
  description = "Gate Agent Identity Auth Manager delegated OAuth bindings until owner vaults OAuth clients."
  type        = bool
  default     = false
}

variable "enable_cmek_org_policy" {
  description = "Enforce constraints/gcp.restrictNonCmekServices Org Policy (Stage 6 FC-15)."
  type        = bool
  default     = false
}

variable "kms_rotation_period" {
  description = "Automatic Cloud HSM CMEK rotation period (90 days = 7776000s per Stage 6 FC-15)."
  type        = string
  default     = "7776000s"
}

variable "sql_tier" {
  description = "Cloud SQL PostgreSQL machine tier for the canonical Structured Expense Ledger."
  type        = string
  default     = "db-custom-2-4096"
}

variable "spanner_processing_units" {
  description = "Cloud Spanner processing units for EvalHub trajectory export store."
  type        = number
  default     = 100
}
