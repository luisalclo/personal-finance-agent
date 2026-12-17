# Architecture & Security Design — Personal Finance Agent

This document summarizes the implemented architecture of the **Personal Finance Agent**, aligned with **Agentify Stages 1–6** and deployed exclusively on **Google Cloud Vertex AI Agent Engine / Agent Runtime** in **`us-central1`** (**zero Cloud Run services**).

---

## 1. System Topology (Pure Vertex AI Agent Runtime)

All 6 deterministic workflows (`W0`–`W5`), both zero-tool AI agents (`A1`, `A2`), and all 15 single-system tools execute within **Vertex AI Agent Engine / Agent Runtime** (`us-central1`), fronted by **Agent Gateway**, **Model Armor**, and **Cloud Armor WAF**, and backed by **CMEK-encrypted** stateful storage.

```mermaid
flowchart TB
    Owner["Luis Alcantara (Owner)\nSole Approver"] -->|Save Statement PDF| Drive["Google Drive\n(Read-Only Folder, Indefinite Retention)"]
    Drive -->|Webhook / Poll T01| U0

    subgraph Runtime["Vertex AI Agent Engine / Agent Runtime (us-central1, AGENT_IDENTITY, Memory Bank Disabled)"]
        U0["U0: personal-finance-root-coordinator\nW0 (0 LLMs) · T01"]
        U1["U1: statement-intake-privacy-scrubber\nW1 (0 LLMs) · T02-T04\nModel Armor: Prompt Shield + DLP"]
        U2["U2: expense-entry-gate1-coordinator\nW2 (0 LLMs) · T05, T07, Gate 1 T08, T09"]
        U6["U6: merchant-categorization-quarantine\nA1 (gemini-3.1-flash-lite -> gemini-4-neon, tools=[], A2A)\nRule-of-Two Isolation · T06"]
        U3["U3: multi-period-ledger-memory-updater\nW3 (0 LLMs, Parallel WAIT_ALL) · T10-T14"]
        U4["U4: spending-insights-policy-verifier\nW4 + A2 (gemini-4-neon, tools=[])\nBounded Loop <=2 · T15-T17"]
        U5["U5: period-review-close-controller\nW5 (0 LLMs) · Gate 2 T18, T19, T20"]

        U0 --> U1 --> U2
        U2 <-->|Remote A2A + Model Armor| U6
        U2 -->|Approved Batch| U3
        U3 --> U4 --> U5
    end

    U2 -.->|Gate 1 Pause T08\n>MXN 10k / <85% / Anomaly| Owner
    U5 -.->|Gate 2 Pause T18\nBudget Cap / Period Close| Owner

    subgraph Governance["5-Stage Tool Pipeline (llm_callable=False on all 15 tools)"]
        Pipeline["1. Python Guards (19) -> 2. OPA Policy Engine (9 rules, fail-closed) ->\n3. Write-Ahead Audit -> 4. Idempotent Tool -> 5. OTel Span"]
    end

    subgraph DataPlane["CMEK-Encrypted Stateful Plane (Cloud HSM 90-day Rotation, us-central1)"]
        Ledger["Cloud SQL PostgreSQL\nStructured Expense Ledger\nNUMERIC(14,2) + CLOSED Trigger"]
        Sheets["Google Sheets\nYearly/Monthly Tabs\n(Preserves User Notes)"]
        Memory["Financial Memory Store\nScrubbed Patterns (24m TTL)"]
        Audit["BigQuery Audit Sink\npersonal_finance_audit.agent_events\n(Zero PII, 730-day Partition TTL)"]
        Portal["Personal Notification Portal\nOwner-Only Alerts & Briefs"]
    end

    Runtime --> Governance --> DataPlane
```

---

## 2. Governing Design Principles (`DP1`–`DP8`)

| Principle | Enforcement in Code & Runtime |
|---|---|
| **`DP1` Deterministic orchestration by default** | `W0`–`W5` are fixed deterministic workflows; zero LLM routers. |
| **`DP2` / `X17` Zero LLMs in root unit** | `U0` (`personal-finance-root-coordinator`) executes `W0` + `T01` only (`models: []`). |
| **`DP3` / `X19` Rule-of-Two quarantine** | `A1` runs isolated in `U6` (`merchant-categorization-quarantine`) with `tools=[]`, `include_contents="none"`, zero credentials, and fresh per-call sessions. |
| **`DP4` Hard fail-closed human gates** | Gate 1 (`T08`) and Gate 2 (`T18`) persist durable pauses in `session_store`, fire one non-blocking 24h reminder (`T09`/`T19`), and **never** auto-approve or auto-close on timeout. |
| **`DP5` Zero tools on AI agents** | Both `A1` and `A2` have `tools=[]` and `llm_callable=False` is enforced on all 15 tools inside `shared/tool_pipeline.py`. |
| **`DP6` / `X16` One tool per system & job** | All 15 tools bind strictly to one backing system (`SRC-017`–`SRC-021`) with least-privilege scope and idempotency key. |
| **`DP7` Single clear ownership** | Every automated task (`T01`–`T20`) maps 1-to-1 across `W0`–`W5`, `A1`, `A2`, and the 2 human gates. |
| **`DP8` Zero AI wrappers around deterministic steps** | All 16 `TOOL` tasks run directly in deterministic Python/SQL (`Decimal` / `NUMERIC(14,2)`), guaranteeing `MXN 0.00` arithmetic parity. |

---

## 3. Deployable Units & Pinned Contract Hashes (`U0`–`U6`)

All 7 units target **Vertex AI Agent Engine (`us-central1`)** with immutable `identity_type = "AGENT_IDENTITY"`, `agent_gateway_config = "enabled"`, and `memory_bank = "disabled"`.

| Unit | `spec_id` | Contract(s) & Hash | ADK Construct | Model | Tasks |
|---|---|---|---|---|---|
| `U0` | `personal-finance-root-coordinator` | `W0` (`50dc18401a9930f9`) | Sequential workflow | None | `T01` |
| `U1` | `statement-intake-privacy-scrubber` | `W1` (`9d298d21530056a4`) | Sequential workflow | None | `T02`, `T03`, `T04` |
| `U2` | `expense-entry-gate1-coordinator` | `W2` (`20cc348b71dda9d3`) | Sequential + `RemoteA2aAgent(A1)` + Gate 1 `T08` | None | `T05`, `T07`, `T08`, `T09` |
| `U3` | `multi-period-ledger-memory-updater` | `W3` (`4835a6495da338f0`) | Parallel `WAIT_ALL` fan-in | None | `T10`–`T14` |
| `U4` | `spending-insights-policy-verifier` | `W4` (`6fda2c7177cbe8a5`), `A2` (`f46bd0813f84a3bd`) | Bounded loop (max 2) + in-process `A2` | `gemini-4-neon` (`DEEP_REASONING`) | `T15`, `T16`, `T17` |
| `U5` | `period-review-close-controller` | `W5` (`e4a3039b58171b30`) | Sequential + Gate 2 `T18` | None | `T18`, `T19`, `T20` |
| `U6` | `merchant-categorization-quarantine` | `A1` (`7402751095ba3d04`) | Isolated `LlmAgent(tools=[])` via `to_a2a` | `gemini-3.1-flash-lite` → `gemini-4-neon` (`ModelRouter`) | `T06` |

### Dynamic Multi-Tier Model Routing (`shared/model_router.py`)

Both AI agents use deterministic, auditable multi-tier GA model routing via `ModelRouter.select_model(...)` (all model calls run with `temperature=0.0`, `tools=[]`, `include_contents="none"`, Execution Modality 1):

| Tier | GA Model (`Vertex AI global`) | Assigned Workload & Escalation Triggers |
|---|---|---|
| **`FAST_LOW_COST`** | `gemini-3.1-flash-lite` | Default for routine `A1` (`T06`) unmapped merchant categorization batches. |
| **`DEEP_REASONING`** | `gemini-4-neon` | Dynamic escalation for `A1` (`T06`) when `attempt > 1` (schema/retry recovery), `max_amount_mxn > MXN 10,000`, `item_count >= 20`, or `prior_confidence < 0.85`; direct default for all `A2` (`T15`) multi-period spending insights synthesis. |

---

## 4. Five-Stage Tool Pipeline & Governance

Every tool call traverses `src/personal_finance_agent/shared/tool_pipeline.py`:

1. **Caller, Scope, Rate & Guard Check**: Rejects any call originating from `A1`/`A2`, enforces `llm_callable=False`, checks caller allow-list, rate limits, and runs the pure-Python guard (`guards/guards.py`).
2. **OPA Policy Evaluation (`guards/policy_engine.py` / `policies/finance_governance.rego`)**: Evaluates the relevant rule among all 9 Rego rules (`allow_locked_statement_alert`, `allow_routine_expense_commit`, `allow_gate_one_reminder`, `allow_ledger_batch_commit`, `allow_spreadsheet_sync`, `allow_memory_pattern_write`, `allow_insights_brief_delivery`, `allow_gate_two_reminder`, `allow_period_close_lock`). Fails closed on policy denial or sidecar outage.
3. **Write-Ahead Zero-PII Audit**: Persists pre-call intent to `AuditWriter` (JSONL / BigQuery `personal_finance_audit.agent_events`). Any audit write error blocks tool execution fail-closed; PII scan rejects any banking identifier before write.
4. **Idempotent Execution**: Executes the single-system tool carrying its deterministic idempotency key (e.g., `intake_id:commit_batch`, `period:close_lock`).
5. **Outcome & Telemetry**: Logs post-execution outcome and trace metadata.

---

## 5. Stage 6 Security Audit Remediation Status

The independent Stage 6 security review audited 21 delegator→delegatee delegation contracts (`99%` initial control coverage, `0/16` CRIs triggered) and identified **2 pre-provisioning findings** plus **1 confirmation item**. All three are remediated in this repository:

| Audit Item | Severity | Control Ref | Remediation Implemented |
|---|---|---|---|
| **Finding #1** | **CRITICAL** | `FC-15` (`DELEGATION-5`) | Added `deploy/terraform/kms.tf` (`google_kms_key_ring` + `google_kms_crypto_key` with **Cloud HSM** protection and **90-day rotation `7776000s`**) bound across BigQuery, Cloud SQL, Pub/Sub, Spanner, Secret Manager, GCS staging bucket, and Vertex AI Agent Engine (`encryption_spec`), plus `constraints/gcp.restrictNonCmekServices` Org Policy. |
| **Finding #2** | **HIGH** | `FC-01` (`ALL-DELEGATIONS`) | Updated `src/personal_finance_agent/policies/semantic_policies.yaml` and `deploy/agent_runtime_manifest.yaml` with `on_enforcer_failure: fail_closed` and explicit `ENFORCE_FAIL_CLOSED` entries with matching contract hashes for `A1` (`7402751095ba3d04`) and `A2` (`f46bd0813f84a3bd`). |
| **Threat Confirmation** | **Confirm** | `ASI05` (`DELEGATION-3.1`, `3.2`) | Explicitly enforced **Execution Modality 1** (structured JSON output only; zero code execution, shell, or SQL tools; `tools=[]` verified in code, manifest, Terraform, and security tests). |

---

## 6. Privacy Firebreak & Data Lifecycle

- **Original Drive PDFs**: Strictly read-only (`drive.readonly`); retained indefinitely and never modified or deleted by the agent.
- **Pre-Persistence Scrubbing (`T04`)**: Two-stage regex/DLP redactor (`guards/pii_scrubber.py`) strips Mexican CLABE (18 digits), RFC, CURP, 16-digit card numbers, bank account numbers, emails, phone numbers, and street addresses before any LLM call, session write, memory write, or audit log entry.
- **Prompt Injection Defense (`REQ-10`)**: Untrusted merchant strings are sanitized by `guards/prompt_shield.py`, guarded by `ma-prompt-shield-banking`, and processed solely inside quarantined `A1` (`U6`, `tools=[]`).
- **Closed-Period Immutability (`T20` / `DEC-05`)**: Database triggers reject `INSERT`, `UPDATE`, and `DELETE` against `CLOSED` periods in `financial_periods`; subsequent refunds always post forward into the active `OPEN` period.
- **Retention**: Scrubbed extracts, paused sessions, memory patterns, and BigQuery audit logs enforce a maximum **24-month (`730-day`) TTL**.
