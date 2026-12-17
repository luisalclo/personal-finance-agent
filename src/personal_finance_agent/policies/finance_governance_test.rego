package finance.governance

import rego.v1

# W1 locked statement alert tests
test_allow_locked_statement_alert_owner if {
	allow_locked_statement_alert with input as {
		"is_password_protected": true,
		"recipient": "Luis Alcantara",
		"contains_password_or_pii": false,
	}
}

test_deny_locked_statement_alert_with_pii if {
	not allow_locked_statement_alert with input as {
		"is_password_protected": true,
		"recipient": "Luis Alcantara",
		"contains_password_or_pii": true,
	}
}

# W2 routine expense commit tests
test_allow_routine_expense_within_mxn_cap if {
	allow_routine_expense_commit with input as {
		"currency": "MXN",
		"amount_mxn": 2500,
		"confidence": 0.92,
		"is_anomaly": false,
		"go_live_gate_all_new": false,
	}
}

test_deny_routine_expense_over_mxn_10000 if {
	not allow_routine_expense_commit with input as {
		"currency": "MXN",
		"amount_mxn": 12000,
		"confidence": 0.95,
		"is_anomaly": false,
		"go_live_gate_all_new": false,
	}
}

test_deny_routine_expense_low_confidence if {
	not allow_routine_expense_commit with input as {
		"currency": "MXN",
		"amount_mxn": 500,
		"confidence": 0.72,
		"is_anomaly": false,
		"go_live_gate_all_new": false,
	}
}

# W2 Gate 1 reminder tests
test_allow_gate_one_reminder_after_24h if {
	allow_gate_one_reminder with input as {
		"pending_hours": 24,
		"recipient": "Luis Alcantara",
		"mutates_gate_state": false,
	}
}

test_deny_gate_one_reminder_mutating_gate if {
	not allow_gate_one_reminder with input as {
		"pending_hours": 24,
		"recipient": "Luis Alcantara",
		"mutates_gate_state": true,
	}
}

# W3 ledger batch commit tests
test_allow_ledger_batch_commit_open_period if {
	allow_ledger_batch_commit with input as {
		"period_status": "OPEN",
		"all_flagged_approved_by_owner": true,
		"subtotal_variance_mxn": 0,
	}
}

test_deny_ledger_batch_commit_closed_period if {
	not allow_ledger_batch_commit with input as {
		"period_status": "CLOSED",
		"all_flagged_approved_by_owner": true,
		"subtotal_variance_mxn": 0,
	}
}

# W3 spreadsheet sync tests
test_allow_spreadsheet_sync_valid if {
	allow_spreadsheet_sync with input as {
		"target_workbook_authorized": true,
		"preserves_user_notes": true,
		"totals_match_ledger": true,
	}
}

test_deny_spreadsheet_sync_mismatch if {
	not allow_spreadsheet_sync with input as {
		"target_workbook_authorized": true,
		"preserves_user_notes": true,
		"totals_match_ledger": false,
	}
}

# W3 memory pattern write tests
test_allow_memory_pattern_write_clean if {
	allow_memory_pattern_write with input as {
		"pii_clean": true,
		"retention_months": 24,
	}
}

test_deny_memory_pattern_write_with_pii if {
	not allow_memory_pattern_write with input as {
		"pii_clean": false,
		"retention_months": 24,
	}
}

# W4 insights brief delivery tests
test_allow_insights_brief_delivery_verified if {
	allow_insights_brief_delivery with input as {
		"passed_policy": true,
		"numeric_parity_verified": true,
		"prohibited_advice_detected": false,
		"pii_clean": true,
		"recipient": "Luis Alcantara",
	}
}

test_deny_insights_brief_delivery_unverified if {
	not allow_insights_brief_delivery with input as {
		"passed_policy": false,
		"numeric_parity_verified": true,
		"prohibited_advice_detected": true,
		"pii_clean": true,
		"recipient": "Luis Alcantara",
	}
}

# W5 Gate 2 reminder tests
test_allow_gate_two_reminder_after_24h if {
	allow_gate_two_reminder with input as {
		"pending_hours": 24,
		"recipient": "Luis Alcantara",
		"mutates_period_status": false,
	}
}

test_deny_gate_two_reminder_closing_period if {
	not allow_gate_two_reminder with input as {
		"pending_hours": 24,
		"recipient": "Luis Alcantara",
		"mutates_period_status": true,
	}
}

# W5 period close lock tests
test_allow_period_close_lock_signed if {
	allow_period_close_lock with input as {
		"close_approved": true,
		"approved_by": "Luis Alcantara",
		"has_valid_gate2_timestamp": true,
		"deletes_drive_statements": false,
	}
}

test_deny_period_close_lock_without_approval if {
	not allow_period_close_lock with input as {
		"close_approved": false,
		"approved_by": "Luis Alcantara",
		"has_valid_gate2_timestamp": false,
		"deletes_drive_statements": false,
	}
}
