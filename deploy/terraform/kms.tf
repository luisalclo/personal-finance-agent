# Stage 6 Security Audit Finding #1 (CRITICAL — FC-15) Remediation:
# Customer-Managed Encryption Keys (Cloud KMS / Cloud HSM, 90-day rotation)
# bound to Vertex AI Agent Engine, Cloud SQL, BigQuery, Pub/Sub, Spanner,
# Secret Manager, and GCS staging bucket, plus gcp.restrictNonCmekServices policy.

resource "google_kms_key_ring" "pfa_cmek_ring" {
  name     = "kr-personal-finance-${var.region}"
  location = var.region
}

resource "google_kms_crypto_key" "pfa_cmek_hsm" {
  name            = "ck-personal-finance-hsm"
  key_ring        = google_kms_key_ring.pfa_cmek_ring.id
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = var.kms_rotation_period # 90 days (7776000s)

  version_template {
    algorithm        = "GOOGLE_SYMMETRIC_ENCRYPTION"
    protection_level = "HSM"
  }

  labels = {
    control    = "stage6-fc-15"
    region_req = "req-host-01"
  }

  lifecycle {
    prevent_destroy = true
  }
}

locals {
  cmek_service_agents = toset([
    "serviceAccount:bq-${var.project_number}@bigquery-encryption.iam.gserviceaccount.com",
    "serviceAccount:service-${var.project_number}@gcp-sa-cloud-sql.iam.gserviceaccount.com",
    "serviceAccount:service-${var.project_number}@gcp-sa-pubsub.iam.gserviceaccount.com",
    "serviceAccount:service-${var.project_number}@gcp-sa-spanner.iam.gserviceaccount.com",
    "serviceAccount:service-${var.project_number}@gcp-sa-secretmanager.iam.gserviceaccount.com",
    "serviceAccount:service-${var.project_number}@gcp-sa-aiplatform.iam.gserviceaccount.com",
    "serviceAccount:service-${var.project_number}@gs-project-accounts.iam.gserviceaccount.com",
  ])
}

resource "google_kms_crypto_key_iam_member" "cmek_service_agent_encrypter_decrypter" {
  for_each      = local.cmek_service_agents
  crypto_key_id = google_kms_crypto_key.pfa_cmek_hsm.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = each.value
}

resource "google_org_policy_policy" "restrict_non_cmek_services" {
  count  = var.enable_cmek_org_policy ? 1 : 0
  name   = "projects/${var.project_id}/policies/gcp.restrictNonCmekServices"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      values {
        denied_values = [
          "aiplatform.googleapis.com",
          "bigquery.googleapis.com",
          "sqladmin.googleapis.com",
          "pubsub.googleapis.com",
          "spanner.googleapis.com",
          "secretmanager.googleapis.com",
          "storage.googleapis.com",
        ]
      }
    }
  }
}
