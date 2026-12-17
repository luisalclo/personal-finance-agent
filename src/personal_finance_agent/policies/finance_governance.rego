package finance.governance

import rego.v1

# Confirmed Stage 1/3 constants (source: stage1_discovery_spec.yaml DEC-03, CONF-03)
mxn_review_threshold := 10000
min_category_confidence := 0.85
extract_retention_months := 24
owner_name := "Luis Alcantara"

# W1: Allow locked-statement alert strictly to owner with filename only (no raw passwords/PII)
default allow_locked_statement_alert := false

allow_locked_statement_alert if {
	input.is_password_protected == true
	input.recipient == owner_name
	input.contains_password_or_pii == false
}

# W2: Allow routine expense commit without Gate 1 only when below MXN 10,000, >= 85% confidence, non-anomalous, and post-calibration
default allow_routine_expense_commit := false

allow_routine_expense_commit if {
	input.currency == "MXN"
	input.amount_mxn <= mxn_review_threshold
	input.confidence >= min_category_confidence
	input.is_anomaly == false
	input.go_live_gate_all_new == false
}

# W2: Allow Gate 1 reminder strictly after 24h to owner without modifying gate state
default allow_gate_one_reminder := false

allow_gate_one_reminder if {
	input.pending_hours >= 24
	input.recipient == owner_name
	input.mutates_gate_state == false
}

# W3: Allow ledger batch commit only into open periods with Gate 1 approval for flagged rows
default allow_ledger_batch_commit := false

allow_ledger_batch_commit if {
	input.period_status == "OPEN"
	input.all_flagged_approved_by_owner == true
	input.subtotal_variance_mxn == 0
}

# W3: Allow spreadsheet sync strictly to designated personal workbook with zero formula overwrite
default allow_spreadsheet_sync := false

allow_spreadsheet_sync if {
	input.target_workbook_authorized == true
	input.preserves_user_notes == true
	input.totals_match_ledger == true
}

# W3: Allow memory pattern write only when pre-write PII scan is clean and extract retention is 24 months
default allow_memory_pattern_write := false

allow_memory_pattern_write if {
	input.pii_clean == true
	input.retention_months <= extract_retention_months
}

# W4: Allow insights brief delivery strictly to owner after deterministic parity, non-advisory, and PII checks pass
default allow_insights_brief_delivery := false

allow_insights_brief_delivery if {
	input.passed_policy == true
	input.numeric_parity_verified == true
	input.prohibited_advice_detected == false
	input.pii_clean == true
	input.recipient == owner_name
}

# W5: Allow Gate 2 reminder strictly after 24h to owner without closing period
default allow_gate_two_reminder := false

allow_gate_two_reminder if {
	input.pending_hours >= 24
	input.recipient == owner_name
	input.mutates_period_status == false
}

# W5: Allow irreversible period close lock strictly after Gate 2 approval signed by Luis Alcantara
default allow_period_close_lock := false

allow_period_close_lock if {
	input.close_approved == true
	input.approved_by == owner_name
	input.has_valid_gate2_timestamp == true
	input.deletes_drive_statements == false
}
