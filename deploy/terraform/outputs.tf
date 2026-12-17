output "vpc_id" {
  description = "Dedicated single-region VPC ID."
  value       = google_compute_network.personal_finance_vpc.id
}

output "psc_network_attachment" {
  description = "Private Service Connect attachment for Vertex AI Agent Runtime units."
  value       = google_compute_network_attachment.agent_runtime_psc.id
}

output "agent_gateway_id" {
  description = "Agent Gateway resource ID in us-central1."
  value       = google_network_services_agent_gateway.personal_finance_gateway.id
}

output "cmek_crypto_key_id" {
  description = "Cloud HSM CMEK CryptoKey ID bound across all stateful surfaces (Stage 6 FC-15)."
  value       = google_kms_crypto_key.pfa_cmek_hsm.id
}

output "audit_dataset_id" {
  description = "BigQuery 730-day zero-PII audit dataset ID."
  value       = google_bigquery_dataset.audit_dataset.dataset_id
}

output "expense_ledger_connection_name" {
  description = "Cloud SQL PostgreSQL canonical expense ledger instance connection name."
  value       = google_sql_database_instance.expense_ledger.connection_name
}

output "agent_engine_staging_bucket" {
  description = "CMEK-encrypted GCS staging bucket in us-central1 for Agent Engine deployment."
  value       = google_storage_bucket.agent_engine_staging.url
}

output "unit_contract_hashes" {
  description = "Pinned Agentify contract hashes across all 7 Agent Runtime units (U0-U6)."
  value       = { for k, v in local.agent_runtime_units : k => v.contracts }
}
