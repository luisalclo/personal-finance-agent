# Personal Finance Agent

A governed, multi-agent Mexican Peso (**MXN**) personal expense tracking, reconciliation, and budgeting insights system built on **Google ADK** and deployed directly to **Google Cloud Vertex AI Agent Engine (Agent Runtime)** in `us-central1` — with **zero Cloud Run services**, **exact `Decimal` (`MXN 0.00`) arithmetic**, **zero-PII scrubbing**, **OPA Rego governance**, and **Stage 6 security remediations (`FC-15` Cloud HSM CMEK, `FC-01` fail-closed semantic policies, `ASI05` zero code execution)**.

> **Disclaimer:** This system is strictly for personal expense visibility, budgeting habits, and spending optimization. It never moves money, pays bills, cancels subscriptions, stores PDF passwords, or provides licensed tax, legal, or regulated investment advice.

---

## Why This Exists

Manually transcribing staggered monthly bank statement PDFs into spreadsheets causes recurring manual drag, category drift, broken formulas, and missed spending anomalies. The Personal Finance Agent automates intake-to-insights while keeping **all deterministic math in fixed code** and **all high-impact approvals with the sole owner**:

- **< 10 min/month** active review time (down from manual row-by-row transcription).
- **0 duplicate rows** enforced by SHA-256 file checksums and composite `(intake_id, transaction_hash)` ledger keys.
- **MXN 0.00 arithmetic parity** via Python `Decimal` and SQL `NUMERIC(14,2)` — LLMs never compute totals.
- **0 banking identifiers in logs, traces, prompts, or memory** via two-stage CLABE/RFC/card/account/email/phone/address scrubbing.
- **Indefinite fail-closed human gates** — never auto-approves flagged expenses (`> MXN 10,000` or `< 85%` confidence) and never auto-closes financial periods.

---

## Architecture Overview (Pure Vertex AI Agent Runtime)

```mermaid
flowchart LR
    Drive["Google Drive\n(Read-Only PDFs)"] --> U0["U0: W0 Root\n(0 LLMs, T01)"]
    U0 --> U1["U1: W1 Intake & Scrub\n(T02-T04, DLP/Shield)"]
    U1 --> U2["U2: W2 Expense Entry\n(T05, T07, Gate 1 T08)"]
    U2 <-->|Remote A2A| U6["U6: A1 Quarantine\nFAST: gemini-3.1-flash-lite\nESCALATE: gemini-4-neon · tools=[]"]
    U2 -->|Approved| U3["U3: W3 Parallel Updater\n(T10-T14 WAIT_ALL)"]
    U3 --> U4["U4: W4 + A2 Insights\ngemini-4-neon · tools=[]\nLoop <=2 · T15-T17"]
    U4 --> U5["U5: W5 Review & Close\n(Gate 2 T18, T20 Lock)"]
    U2 -.->|Fail-Closed Pause| Owner["Owner Approval\n(24h Reminder)"]
    U5 -.->|Fail-Closed Pause| Owner
```

See [docs/architecture.md](docs/architecture.md) for the full Agentify Stages 1–6 design, 5-stage tool pipeline, contract hashes, and Stage 6 security remediation table.

### Core Inventory

| Layer | Count | Summary |
|---|---|---|
| **AI Agents (Content-Only, `tools=[]`)** | **2** | `A1` Merchant Categorizer (`U6`, remote A2A quarantine) & `A2` Financial Insights Analyst (`U4`, bounded loop max 2) — dynamic multi-tier GA Gemini routing via `ModelRouter` (`FAST_LOW_COST`: **`gemini-3.1-flash-lite`** for routine `A1` batches with dynamic escalation to `DEEP_REASONING`: **`gemini-4-neon`** on retries, `> MXN 10,000`, `>= 20` items, or `< 0.85` confidence; `A2` routes directly to **`gemini-4-neon`**; both `temperature=0.0`, `include_contents="none"`, Execution Modality 1). |
| **Deterministic ADK Workflows** | **6** | `W0` Root (`U0`, 0 LLMs), `W1` Statement Collection (`U1`), `W2` Expense Entry & Gate 1 (`U2`), `W3` Parallel Ledger/Sheets/Memory Updater (`U3`), `W4` Insights Verifier (`U4`), `W5` Period Review & Close (`U5`). |
| **Agent Runtime Deployable Units** | **7** | `U0`–`U6` on **Vertex AI Agent Engine (`us-central1`)** with immutable `AGENT_IDENTITY`, `agent_gateway_config="enabled"`, and `memory_bank="disabled"`. **0 Cloud Run services.** |
| **Single-System Tools (`llm_callable=False`)** | **15** | 3 Drive (`drive_archive`), 4 Ledger (`ledger_db`), 1 Sheets (`sheets_tracker`), 3 Memory (`finance_memory`), 4 Portal (`personal_portal`) — executed exclusively by deterministic workflows via `ToolPipeline`. |
| **Fail-Closed Human Gates** | **2** | **Gate 1 (`T08`)** for `> MXN 10,000`, `< 85%` confidence, or anomalies (`approve` / `edit_category` / `reject`); **Gate 2 (`T18`)** for budget cap updates & irreversible period close (`T20`). |
| **Governance & Security Controls** | **9 + 19** | 9 OPA Rego v1 rules (`finance_governance.rego`, 19 unit tests) + 19 deterministic Python guards + Stage 6 `FC-15` Cloud HSM CMEK (90-day rotation) + Stage 6 `FC-01` `ENFORCE_FAIL_CLOSED` semantic policies. |

---

## Quickstart (Local Deterministic Mode)

### 1. Install

Requires **Python 3.12+**.

```bash
git clone https://github.com/luisalclo/personal-finance-agent.git
cd personal-finance-agent

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp .env.example .env
```

### 2. Run the End-to-End Synthetic Demo (`pfa`)

The repository ships with 100% synthetic Mexican Peso (`MXN`) statement fixtures (normal statement with synthetic PII to scrub, password-protected PDF, duplicate statement, prompt-injection merchant string, `> MXN 10,000` expense, 3-day internal transfer pair, and cross-month refund).

```bash
# Run complete W0 -> W5 demo with synthetic MXN fixtures
pfa demo

# Run a single synthetic statement through W0 -> W2 (pauses at Gate 1 if flagged)
pfa run-statement fixtures/statement_2026_02_normal.pdf

# Inspect paused sessions, ledger periods, and audit trail
pfa status
pfa audit

# Resume Gate 1 (T08) and Gate 2 (T18) with HMAC-signed owner decisions
pfa approve-gate1 <intake_id> --decision approve
pfa approve-gate2 2026-02 --decision approve_close
```

---

## Testing, Linting & Governance Checks

```bash
# Full pytest suite: unit, policy, integration, security, agent evals, and e2e lifecycle
pytest -v

# Static lint & security checks
ruff check src tests deploy

# OPA Rego v1 policy suite (19 allow/deny tests — requires opa CLI)
opa test -v src/personal_finance_agent/policies/

# Pure Agent Runtime deployment & Stage 6 pre-flight validation (zero GCP calls)
python deploy/deploy_agent_runtime.py --dry-run --unit all
python deploy/verify_runtime.py --dry-run

# Terraform formatting & validation (requires terraform >= 1.8)
terraform -chdir=deploy/terraform fmt -check -recursive
terraform -chdir=deploy/terraform init -backend=false
terraform -chdir=deploy/terraform validate
```

---

## Deploying to Google Cloud / Argolis (Vertex AI Agent Runtime)

This project deploys **directly to Vertex AI Agent Engine (Agent Runtime)** in `us-central1` — **no Cloud Run services are provisioned or required**.

1. Follow [deploy/argolis_setup.md](deploy/argolis_setup.md) to configure ADC authentication, enable required APIs (`aiplatform`, `storage`, `cloudkms`, `bigquery`, `sqladmin`, `pubsub`, `spanner`, `secretmanager`), and review Argolis org policies.
2. Provision the VPC/PSC/SWP perimeter, BigQuery 730-day audit sink, Cloud SQL PostgreSQL ledger, Spanner trajectory store, Secret Manager secrets, and **Cloud HSM CMEK** (`Stage 6 FC-15`) via `deploy/terraform/`.
3. Deploy the ADK `PersonalFinanceApp` directly to Vertex AI Agent Engine:

```bash
export GOOGLE_CLOUD_PROJECT="<your-gcp-project-id>"
export PFA_STAGING_BUCKET="gs://${GOOGLE_CLOUD_PROJECT}_us-central1_cloudbuild"

python deploy/deploy_agent_runtime.py \
  --project "${GOOGLE_CLOUD_PROJECT}" \
  --region us-central1 \
  --model-location global \
  --staging-bucket "${PFA_STAGING_BUCKET}" \
  --unit root \
  --output-json /tmp/pfa_deploy_receipt.json
```

4. Run live smoke verification against the deployed Agent Engine resource (health + Gate 1/2 fail-closed semantics + zero-PII check):

```bash
python deploy/verify_runtime.py \
  --project "${GOOGLE_CLOUD_PROJECT}" \
  --region us-central1 \
  --display-name personal-finance-agent
```

---

## Repository Structure

```text
personal-finance-agent/
├── .github/workflows/ci.yml              # Pytest, Ruff, OPA test, Terraform validate
├── deploy/
│   ├── agent_runtime_manifest.yaml       # U0-U6 Agent Runtime spec + Stage 6 parity
│   ├── deploy_agent_runtime.py           # Vertex AI Agent Engine deployer (--dry-run & live)
│   ├── verify_runtime.py                 # Live & dry-run runtime health + Gate 1/2 verifier
│   ├── argolis_setup.md                  # Parameterized Argolis & GCP setup runbook
│   └── terraform/                        # Pure Agent Runtime + Cloud HSM CMEK (FC-15) IaC
├── docs/
│   └── architecture.md                   # Agentify Stages 1-6 architecture & security summary
├── fixtures/                             # 100% synthetic MXN statements & generator
├── src/personal_finance_agent/
│   ├── agent.py                          # Official ADK root_agent & PersonalFinanceApp
│   ├── cli.py                            # pfa CLI (demo, run-statement, gates, status, audit)
│   ├── schemas/                          # StrictModel (extra="forbid"), Decimal MXN models
│   ├── guards/                           # 19 guards, PII scrubber, prompt shield, policy engine
│   ├── policies/                         # finance_governance.rego + Stage 6 semantic_policies.yaml
│   ├── prompts/                          # SHA-256-verified static prompts for A1 & A2
│   ├── shared/                           # Config, audit writer, session store, HMAC gates, pipeline
│   ├── storage/                          # Ledger DB (CLOSED trigger), memory, portal, sheets
│   ├── tools/                            # 15 single-system tools (llm_callable=False) + registry
│   └── units/                            # 7 deployable units (U0-U6)
└── tests/                                # unit, policy, integration, security, evals, e2e
```
