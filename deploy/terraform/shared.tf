# Stateful Data, Audit, Messaging, Staging, and Secret Stores (us-central1)
# ZERO Cloud Run services: all 15 deterministic tools execute inside Vertex AI Agent Runtime.
# Every stateful resource is bound to the Cloud HSM CMEK key (Stage 6 FC-15).

resource "google_bigquery_dataset" "audit_dataset" {
  dataset_id                  = "personal_finance_audit"
  location                    = var.region
  default_table_expiration_ms = 63072000000 # 24 months / 730 days (CONF-03)

  default_encryption_configuration {
    kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}

resource "google_bigquery_table" "agent_events" {
  dataset_id          = google_bigquery_dataset.audit_dataset.dataset_id
  table_id            = "agent_events"
  deletion_protection = true

  time_partitioning {
    type          = "DAY"
    field         = "event_ts"
    expiration_ms = 63072000000 # 730 days
  }

  encryption_configuration {
    kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
  }

  schema = jsonencode([
    { name = "event_ts", type = "TIMESTAMP", mode = "REQUIRED" },
    { name = "trace_id", type = "STRING", mode = "REQUIRED" },
    { name = "contract_id", type = "STRING", mode = "REQUIRED" },
    { name = "contract_version_hash", type = "STRING", mode = "REQUIRED" },
    { name = "id1_on_behalf_of", type = "STRING", mode = "REQUIRED" },
    { name = "id2_agent_identity", type = "STRING", mode = "REQUIRED" },
    { name = "action_name", type = "STRING", mode = "REQUIRED" },
    { name = "phase", type = "STRING", mode = "REQUIRED" },
    { name = "outcome", type = "STRING", mode = "REQUIRED" },
    { name = "metadata_json", type = "JSON", mode = "NULLABLE" },
  ])
}

resource "google_sql_database_instance" "expense_ledger" {
  name                = "sql-personal-finance-ledger-${var.region}"
  region              = var.region
  database_version    = "POSTGRES_16"
  encryption_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
  deletion_protection = true

  settings {
    tier              = var.sql_tier
    availability_type = "ZONAL"

    ip_configuration {
      ipv4_enabled                                  = false
      private_network                               = google_compute_network.personal_finance_vpc.id
      enable_private_path_for_google_cloud_services = true
      ssl_mode                                      = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7
    }
  }

  depends_on = [
    google_service_networking_connection.private_vpc_connection,
    google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter,
  ]
}

resource "google_sql_database" "expense_ledger_db" {
  name     = "structured_expense_ledger"
  instance = google_sql_database_instance.expense_ledger.name
}

resource "google_spanner_instance" "trajectory_store" {
  name             = "spanner-pfa-trajectories-${var.region}"
  config           = "regional-${var.region}"
  display_name     = "Personal Finance Agent EvalHub Trajectories"
  processing_units = var.spanner_processing_units
}

resource "google_spanner_database" "evalhub_trajectories" {
  instance                 = google_spanner_instance.trajectory_store.name
  name                     = "pfa_trajectories"
  version_retention_period = "7d"
  deletion_protection      = true

  encryption_config {
    kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}

resource "google_pubsub_topic" "async_memory_consolidation" {
  name         = "pubsub-finance-memory-consolidation"
  kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id

  message_storage_policy {
    allowed_persistence_regions = [var.region]
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}

resource "google_pubsub_topic" "tool_dead_letter_queue" {
  name         = "pubsub-finance-tool-dlq"
  kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id

  message_storage_policy {
    allowed_persistence_regions = [var.region]
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}

resource "google_secret_manager_secret" "drive_oauth_token" {
  secret_id = "pfa-drive-readonly-oauth"

  replication {
    user_managed {
      replicas {
        location = var.region
        customer_managed_encryption {
          kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
        }
      }
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}

resource "google_secret_manager_secret" "sheets_oauth_token" {
  secret_id = "pfa-sheets-tracker-oauth"

  replication {
    user_managed {
      replicas {
        location = var.region
        customer_managed_encryption {
          kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
        }
      }
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}

resource "google_secret_manager_secret" "gate_hmac_secret" {
  secret_id = "pfa-gate-hmac-secret"

  replication {
    user_managed {
      replicas {
        location = var.region
        customer_managed_encryption {
          kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
        }
      }
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}

resource "google_storage_bucket" "agent_engine_staging" {
  name                        = "${var.project_id}-pfa-agent-runtime-staging"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  encryption {
    default_kms_key_name = google_kms_crypto_key.pfa_cmek_hsm.id
  }

  versioning {
    enabled = true
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_service_agent_encrypter_decrypter]
}
