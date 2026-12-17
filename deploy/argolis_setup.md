# Argolis & Google Cloud Agent Runtime Setup Guide

This guide configures a Google Cloud / Argolis project in **`us-central1`** to deploy the **Personal Finance Agent** directly onto **Vertex AI Agent Engine (Agent Runtime)** with **zero Cloud Run services**, Customer-Managed Encryption Keys (**CMEK / Cloud HSM**, Stage 6 `FC-15`), and fail-closed governance (**Stage 6 `FC-01`**).

> **Public-repo hygiene:** Never commit personal project IDs, organization IDs, billing IDs, staging bucket names, or OAuth tokens. Pass them strictly via environment variables, CLI flags, or untracked `terraform.tfvars`.

---

## 1. Prerequisites & Environment Variables

```bash
export GOOGLE_CLOUD_PROJECT="<your-argolis-project-id>"
export GOOGLE_CLOUD_LOCATION="us-central1"
export PFA_FAST_MODEL_NAME="gemini-3.1-flash-lite" # GA FAST_LOW_COST tier (routine A1 batches)
export PFA_DEEP_MODEL_NAME="gemini-4-neon"         # GA DEEP_REASONING tier (escalated A1 & A2)
export PFA_MODEL_LOCATION="global"                 # Vertex AI publisher endpoint for GA Gemini tiers
export PFA_STAGING_BUCKET="gs://${GOOGLE_CLOUD_PROJECT}_us-central1_cloudbuild"
```

Authenticate both `gcloud` and Application Default Credentials (ADC):

```bash
gcloud auth login
gcloud auth application-default login
gcloud config set project "${GOOGLE_CLOUD_PROJECT}"
gcloud auth application-default set-quota-project "${GOOGLE_CLOUD_PROJECT}"
```

---

## 2. Enable Required Google Cloud APIs

```bash
gcloud services enable \
  aiplatform.googleapis.com \
  storage.googleapis.com \
  cloudkms.googleapis.com \
  bigquery.googleapis.com \
  sqladmin.googleapis.com \
  pubsub.googleapis.com \
  spanner.googleapis.com \
  secretmanager.googleapis.com \
  compute.googleapis.com \
  dns.googleapis.com \
  networksecurity.googleapis.com \
  networkservices.googleapis.com \
  servicenetworking.googleapis.com \
  cloudtrace.googleapis.com \
  --project="${GOOGLE_CLOUD_PROJECT}"
```

Ensure a `us-central1` GCS staging bucket exists for Agent Engine packaging:

```bash
gcloud storage buckets create "${PFA_STAGING_BUCKET}" \
  --project="${GOOGLE_CLOUD_PROJECT}" \
  --location="us-central1" \
  --uniform-bucket-level-access
```

---

## 3. Argolis Organization Policy Adjustments (Sandbox / Demo Projects)

Default Argolis organization policies restrict several controls that may need project-level overrides for sandbox testing:

| Org Policy Constraint | Typical Argolis Default | Recommended Project-Level Setting |
|---|---|---|
| `constraints/iam.allowedPolicyMemberDomains` | Restricted to org domain | Keep restricted to your Argolis domain (single-owner deployment) |
| `constraints/compute.vmExternalIpAccess` | Deny all | Keep denied (Agent Runtime uses Private Service Connect + Secure Web Proxy) |
| `constraints/compute.requireShieldedVm` | Enforced | Keep enforced |
| `constraints/gcp.restrictNonCmekServices` | Not enforced by default | **Enforce in production** (`deploy/terraform/kms.tf`, Stage 6 `FC-15`) once CMEK key IAM bindings are applied |
| `constraints/storage.uniformBucketLevelAccess` | Enforced | Compatible (enabled on staging bucket) |

To inspect current org policies on your project:

```bash
gcloud org-policies list --project="${GOOGLE_CLOUD_PROJECT}"
```

---

## 4. Immutable Agent Runtime Settings (Lock Before First Apply)

Confirm these two **immutable** settings on all 7 deployable units (`U0`–`U6`) before first deployment:

1. `identity_type = "AGENT_IDENTITY"` (system-attested per-unit Google Agent Identity bound to Principal Access Boundary `pab-<spec_id>`).
2. `agent_gateway_config = "enabled"` (every tool and remote A2A call traverses Agent Gateway in `us-central1`).
3. `memory_bank = "disabled"` (prevents silent cross-run accumulation; confirmed habits persist only through `W3` `T13`→`T14` after PII checks).

---

## 5. Provision Infrastructure with Terraform (Pure Agent Runtime + CMEK)

```bash
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your project_id, project_number, and org_id (gitignored)

terraform init
terraform fmt -check -recursive
terraform validate
terraform plan -out=tfplan
terraform apply tfplan
```

Terraform provisions (with **zero Cloud Run resources**):
- **Cloud KMS / Cloud HSM CMEK (`kms.tf`, Stage 6 `FC-15`)**: `kr-personal-finance-us-central1` + `ck-personal-finance-hsm` (`HSM` protection level, 90-day automatic rotation `7776000s`), bound to BigQuery, Cloud SQL, Pub/Sub, Spanner, Secret Manager, GCS staging bucket, and `gcp.restrictNonCmekServices` policy (gated by `enable_cmek_org_policy`).
- **Network Perimeter (`network.tf`)**: Dedicated VPC (`vpc-personal-finance-us-central1`), PSC Agent Runtime subnet (`10.20.0.0/24`), Cloud SQL private services access (`10.20.1.0/24`), SWP proxy subnet (`10.20.2.0/24`), default-deny egress firewall, Private DNS to `restricted.googleapis.com`, Secure Web Proxy strictly allow-listing `www.googleapis.com`, `sheets.googleapis.com`, and `oauth2.googleapis.com`, and Cloud Armor WAF.
- **Data & Audit Plane (`shared.tf`)**: BigQuery audit dataset (`personal_finance_audit`, 730-day partition expiration, CMEK-encrypted), Cloud SQL PostgreSQL 16 ledger (`us-central1`, CMEK-encrypted), Spanner trajectory store (CMEK-encrypted), Pub/Sub topics (`pubsub-finance-memory-consolidation`, `pubsub-finance-tool-dlq`, CMEK-encrypted), and Secret Manager secrets (`pfa-drive-readonly-oauth`, `pfa-sheets-tracker-oauth`, `pfa-gate-hmac-secret`, CMEK-encrypted).
- **Agent Gateway & Model Armor (`gateway.tf`)**: `agw-personal-finance-us-central1` + `ma-prompt-shield-banking` (`mode: block`) + `ma-dlp-banking-pii` (`mode: block`).

---

## 6. Vault OAuth Secrets & Model Armor Templates

```bash
# Populate scoped Drive read-only OAuth token (statements folder only)
printf '%s' "<drive-readonly-oauth-json>" | \
  gcloud secrets versions add pfa-drive-readonly-oauth \
    --project="${GOOGLE_CLOUD_PROJECT}" --data-file=-

# Populate single-workbook Google Sheets OAuth token
printf '%s' "<sheets-tracker-oauth-json>" | \
  gcloud secrets versions add pfa-sheets-tracker-oauth \
    --project="${GOOGLE_CLOUD_PROJECT}" --data-file=-

# Populate Gate 1 / Gate 2 HMAC callback signing secret
openssl rand -hex 32 | \
  gcloud secrets versions add pfa-gate-hmac-secret \
    --project="${GOOGLE_CLOUD_PROJECT}" --data-file=-
```

---

## 7. Deploy to Vertex AI Agent Engine / Agent Runtime

First run a zero-API-call dry run to validate all 7 units and Stage 6 parity:

```bash
.venv/bin/python deploy/deploy_agent_runtime.py --dry-run --unit all
.venv/bin/python deploy/verify_runtime.py --dry-run
```

Deploy the unified `PersonalFinanceApp` (`root`) directly to Vertex AI Agent Engine in `us-central1`:

```bash
.venv/bin/python deploy/deploy_agent_runtime.py \
  --project "${GOOGLE_CLOUD_PROJECT}" \
  --region us-central1 \
  --model-location "${PFA_MODEL_LOCATION}" \
  --staging-bucket "${PFA_STAGING_BUCKET}" \
  --unit root \
  --output-json /tmp/pfa_deploy_receipt.json
```

For production with CMEK enforcement:

```bash
.venv/bin/python deploy/deploy_agent_runtime.py \
  --project "${GOOGLE_CLOUD_PROJECT}" \
  --region us-central1 \
  --model-location "${PFA_MODEL_LOCATION}" \
  --staging-bucket "${PFA_STAGING_BUCKET}" \
  --cmek-key "projects/${GOOGLE_CLOUD_PROJECT}/locations/us-central1/keyRings/kr-personal-finance-us-central1/cryptoKeys/ck-personal-finance-hsm" \
  --require-cmek \
  --unit all
```

---

## 8. Live Smoke Verification

```bash
RESOURCE_NAME=$(python3 -c "import json; print(json.load(open('/tmp/pfa_deploy_receipt.json'))['deployments'][0]['resource_name'])")

.venv/bin/python deploy/verify_runtime.py \
  --project "${GOOGLE_CLOUD_PROJECT}" \
  --region us-central1 \
  --resource-name "${RESOURCE_NAME}"
```

Verify:
- `operation_schemas_present: true`
- `session_created: true`
- `health_query_responded: true` and `health_zero_pii: true`
- `gate_fail_closed_semantics_mentioned: true` and `gate_zero_pii: true`
