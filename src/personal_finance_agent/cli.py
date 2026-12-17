"""Command-line interface (`pfa`) for Personal Finance Agent.

Commands:
  pfa demo             End-to-end synthetic MXN lifecycle demonstration (W0->W5, Gates 1 & 2)
  pfa run-statement    Process a bank statement PDF/CSV through W0->W5
  pfa approve-gate1    Sign & submit owner Gate 1 (T08) approval to resume W2->W5
  pfa approve-gate2    Sign & submit owner Gate 2 (T18) approval to lock period (T20) or hold open
  pfa status           Display pending gates, active runtime posture, and contracts
  pfa audit            Display zero-PII write-ahead audit trail events
"""

from __future__ import annotations

import argparse
import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

from personal_finance_agent.agent import PersonalFinanceApp
from personal_finance_agent.schemas.tool_models import BudgetTargetUpdate
from personal_finance_agent.shared.config import load_config


def _json_default(value: Any) -> Any:
    if isinstance(value, Decimal):
        return f"{value:.2f}"
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return str(value)


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=_json_default))


def _default_fixtures_dir() -> Path:
    # Works both from repo checkout and editable install
    return Path(__file__).resolve().parents[2] / "fixtures"


def _build_app(args: argparse.Namespace) -> PersonalFinanceApp:
    overrides: dict[str, Any] = {}
    if getattr(args, "state_dir", None):
        overrides["state_dir"] = Path(args.state_dir)
    if getattr(args, "go_live_gate_all_new", False):
        overrides["go_live_gate_all_new"] = True
    cfg = load_config(overrides or None)
    return PersonalFinanceApp(
        config=cfg,
        in_memory=bool(getattr(args, "in_memory", False)),
        use_live_llm=bool(getattr(args, "live_llm", False)),
    )


def _cmd_demo(args: argparse.Namespace) -> int:
    """Run full synthetic MXN lifecycle demo across normal, locked, high-value, and close."""
    fixtures_dir = Path(args.fixtures_dir) if args.fixtures_dir else _default_fixtures_dir()
    if not fixtures_dir.is_dir():
        print(f"Fixtures directory not found: {fixtures_dir}", file=sys.stderr)
        return 2

    app = _build_app(args)
    results: dict[str, Any] = {"fixtures_dir": str(fixtures_dir), "steps": []}

    # Step 1: Baseline January statement (commits cleanly -> opens Gate 2 -> close 2026-01)
    jan_pdf = fixtures_dir / "statement_2026_01_baseline.pdf"
    if jan_pdf.is_file():
        jan_run = app.run_statement(jan_pdf, open_gate2=True)
        if jan_run.status == "paused_gate1" and jan_run.intake_id:
            jan_run = app.approve_gate1(jan_run.intake_id, decision="approve", open_gate2=True)
        jan_close = app.approve_gate2("2026-01", decision="approve_close")
        results["steps"].append(
            {
                "step": "1_january_baseline_and_close",
                "file": jan_pdf.name,
                "ingest_status": jan_run.status,
                "a1_model": (
                    jan_run.w2.a1_result.model_name if jan_run.w2 and jan_run.w2.a1_result else None
                ),
                "a1_model_tier": (
                    jan_run.w2.a1_result.model_tier if jan_run.w2 and jan_run.w2.a1_result else None
                ),
                "a1_escalated": (
                    jan_run.w2.a1_result.escalated if jan_run.w2 and jan_run.w2.a1_result else False
                ),
                "a2_model": jan_run.w4.model_name if jan_run.w4 else None,
                "a2_model_tier": jan_run.w4.model_tier if jan_run.w4 else None,
                "close_status": jan_close.status,
                "period_status": jan_close.w5.period_status if jan_close.w5 else "UNKNOWN",
            }
        )

    # Step 2: Locked PDF pauses cleanly with zero password storage
    locked_pdf = fixtures_dir / "statement_2026_02_locked.pdf"
    if locked_pdf.is_file():
        locked_run = app.run_statement(locked_pdf, open_gate2=False)
        results["steps"].append(
            {
                "step": "2_password_protected_pdf_pause",
                "file": locked_pdf.name,
                "status": locked_run.status,
                "alert_recipient": (
                    locked_run.w1.locked_alert.recipient
                    if locked_run.w1 and locked_run.w1.locked_alert
                    else None
                ),
            }
        )

    # Step 3: High-value (> MXN 10,000) statement -> durable Gate 1 pause -> reminder -> approve
    high_pdf = fixtures_dir / "statement_2026_02_high_value.pdf"
    if high_pdf.is_file():
        hv_run = app.run_statement(high_pdf, open_gate2=True)
        step_info: dict[str, Any] = {
            "step": "3_high_value_gate1_pause_and_resume",
            "file": high_pdf.name,
            "initial_status": hv_run.status,
            "intake_id": hv_run.intake_id,
            "flagged_count": len(hv_run.w2.flagged_items) if hv_run.w2 else 0,
            "a1_model": (
                hv_run.w2.a1_result.model_name if hv_run.w2 and hv_run.w2.a1_result else None
            ),
            "a1_model_tier": (
                hv_run.w2.a1_result.model_tier if hv_run.w2 and hv_run.w2.a1_result else None
            ),
            "a1_escalated": (
                hv_run.w2.a1_result.escalated if hv_run.w2 and hv_run.w2.a1_result else False
            ),
        }
        if hv_run.status == "paused_gate1" and hv_run.intake_id:
            reminder = app.send_gate1_reminder(hv_run.intake_id, pending_hours_override=24)
            step_info["reminder_sent_at"] = reminder.sent_at
            step_info["reminder_mutated_gate"] = reminder.gate_mutated
            resumed = app.approve_gate1(hv_run.intake_id, decision="approve", open_gate2=True)
            step_info["resumed_status"] = resumed.status
            if resumed.w3 and resumed.w3.period_summary:
                step_info["period_total_mxn"] = str(
                    resumed.w3.period_summary.summary.total_expenses_mxn
                )
            if resumed.w4 and resumed.w4.delivery_receipt:
                step_info["insights_delivery_id"] = resumed.w4.delivery_receipt.delivery_id
        results["steps"].append(step_info)

    # Step 4: Gate 2 review & close for 2026-02 with approved budget update
    if app.session_store.get_session("2026-02", "T18") is not None:
        g2_rem = app.send_gate2_reminder("2026-02", pending_hours_override=24)
        close_res = app.approve_gate2(
            "2026-02",
            decision="approve_with_budget_updates",
            budget_updates=[
                BudgetTargetUpdate(
                    category="Groceries",
                    target_mxn=Decimal("4500.00"),
                    effective_period="2026-03",
                )
            ],
        )
        results["steps"].append(
            {
                "step": "4_february_gate2_reminder_and_close",
                "reminder_period_mutated": g2_rem.period_mutated,
                "close_status": close_res.status,
                "period_status": close_res.w5.period_status if close_res.w5 else "UNKNOWN",
            }
        )

    results["final_status"] = app.get_status()
    results["audit_events_count"] = len(app.get_audit_trail(limit=500))
    _print_json(results)
    return 0


def _cmd_run_statement(args: argparse.Namespace) -> int:
    app = _build_app(args)
    summary = app.run_statement(
        args.file,
        open_gate2=not args.no_gate2,
    )
    _print_json(
        {
            "status": summary.status,
            "trace_id": summary.trace_id,
            "intake_id": summary.intake_id,
            "period": summary.period,
            "flagged_count": len(summary.w2.flagged_items) if summary.w2 else 0,
            "excluded_transfers": len(summary.w2.excluded_transfers) if summary.w2 else 0,
            "committed_count": (
                summary.w3.commit_receipt.committed_count
                if summary.w3 and summary.w3.commit_receipt
                else 0
            ),
            "period_total_mxn": (
                summary.w3.period_summary.summary.total_expenses_mxn
                if summary.w3 and summary.w3.period_summary
                else None
            ),
            "insights_status": summary.w4.status if summary.w4 else None,
            "gate2_status": summary.w5.status if summary.w5 else None,
            "error_reason": summary.error_reason,
        }
    )
    return 0 if summary.status != "halted_error" else 1


def _cmd_approve_gate1(args: argparse.Namespace) -> int:
    app = _build_app(args)
    summary = app.approve_gate1(
        args.intake_id,
        decision=args.decision,
        edited_category=args.category,
        reason=args.reason,
        review_duration_seconds=args.review_seconds,
        open_gate2=not args.no_gate2,
    )
    _print_json(
        {
            "status": summary.status,
            "trace_id": summary.trace_id,
            "intake_id": summary.intake_id,
            "period": summary.period,
            "approved_count": len(summary.w2.approved_items) if summary.w2 else 0,
            "rejected_line_ids": summary.w2.rejected_line_ids if summary.w2 else [],
            "period_total_mxn": (
                summary.w3.period_summary.summary.total_expenses_mxn
                if summary.w3 and summary.w3.period_summary
                else None
            ),
            "insights_status": summary.w4.status if summary.w4 else None,
            "gate2_status": summary.w5.status if summary.w5 else None,
            "rubber_stamp": (
                summary.w2.rubber_stamp_metrics.model_dump(mode="json")
                if summary.w2 and summary.w2.rubber_stamp_metrics
                else None
            ),
        }
    )
    return 0


def _cmd_approve_gate2(args: argparse.Namespace) -> int:
    app = _build_app(args)
    budget_updates: list[BudgetTargetUpdate] = []
    for raw_update in args.budget or []:
        # Format: "Category=Amount" (e.g. "Groceries=4500.00")
        if "=" not in raw_update:
            print(
                f"Invalid --budget format {raw_update!r}; expected 'Category=Amount'.",
                file=sys.stderr,
            )
            return 2
        cat, amt_str = raw_update.split("=", 1)
        budget_updates.append(
            BudgetTargetUpdate(
                category=cat.strip(),
                target_mxn=Decimal(amt_str.strip()),
                effective_period=args.effective_period or args.period,
            )
        )

    summary = app.approve_gate2(
        args.period,
        decision=args.decision,
        budget_updates=budget_updates,
        reason=args.reason,
        review_duration_seconds=args.review_seconds,
    )
    _print_json(
        {
            "status": summary.status,
            "trace_id": summary.trace_id,
            "period": summary.period,
            "period_status": summary.w5.period_status if summary.w5 else None,
            "lock_receipt": (
                summary.w5.lock_receipt.model_dump(mode="json")
                if summary.w5 and summary.w5.lock_receipt
                else None
            ),
            "hold_reason": summary.w5.hold_reason if summary.w5 else None,
            "rubber_stamp": (
                summary.w5.rubber_stamp_metrics.model_dump(mode="json")
                if summary.w5 and summary.w5.rubber_stamp_metrics
                else None
            ),
        }
    )
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    app = _build_app(args)
    _print_json(app.get_status())
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    app = _build_app(args)
    events = app.get_audit_trail(limit=args.limit, trace_id=args.trace_id)
    _print_json({"count": len(events), "events": events})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pfa",
        description=(
            "Personal Finance Agent CLI — governed MXN bank statement intake, "
            "categorization, ledger reconciliation, insights, and Gate 1/2 approvals."
        ),
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help="Directory for local SQLite ledger, sessions, and zero-PII JSONL audit log.",
    )
    parser.add_argument(
        "--live-llm",
        action="store_true",
        help="Use live Gemini 4 Neon via Vertex AI / GenAI instead of offline backend.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # pfa demo
    p_demo = sub.add_parser("demo", help="Run end-to-end synthetic MXN lifecycle demonstration.")
    p_demo.add_argument(
        "--fixtures-dir", default=None, help="Path to synthetic fixtures directory."
    )
    p_demo.add_argument("--in-memory", action="store_true", help="Run entirely in memory.")
    p_demo.set_defaults(func=_cmd_demo)

    # pfa run-statement
    p_run = sub.add_parser("run-statement", help="Process a bank statement PDF or CSV file.")
    p_run.add_argument("file", help="Path to bank statement PDF or CSV file.")
    p_run.add_argument(
        "--no-gate2",
        action="store_true",
        help="Leave period open without opening Gate 2 close review yet.",
    )
    p_run.add_argument(
        "--go-live-gate-all-new",
        action="store_true",
        help="Route all new merchants to Gate 1 (supervised pilot mode).",
    )
    p_run.set_defaults(func=_cmd_run_statement)

    # pfa approve-gate1
    p_g1 = sub.add_parser(
        "approve-gate1", help="Approve, edit, or reject paused Gate 1 (T08) items."
    )
    p_g1.add_argument("intake_id", help="Paused Gate 1 intake_id.")
    p_g1.add_argument(
        "--decision",
        choices=("approve", "edit_category", "reject"),
        default="approve",
    )
    p_g1.add_argument(
        "--category", default=None, help="New category when --decision=edit_category."
    )
    p_g1.add_argument(
        "--reason", default=None, help="Required written reason when --decision=reject."
    )
    p_g1.add_argument("--review-seconds", type=float, default=12.0, help="Owner review duration.")
    p_g1.add_argument("--no-gate2", action="store_true", help="Do not open Gate 2 after resuming.")
    p_g1.set_defaults(func=_cmd_approve_gate1)

    # pfa approve-gate2
    p_g2 = sub.add_parser("approve-gate2", help="Approve period close (T20) or hold period open.")
    p_g2.add_argument("period", help="Financial period YYYY-MM.")
    p_g2.add_argument(
        "--decision",
        choices=("approve_close", "approve_with_budget_updates", "hold_open"),
        default="approve_close",
    )
    p_g2.add_argument(
        "--budget",
        action="append",
        help="Budget cap update 'Category=Amount' (repeatable; for approve_with_budget_updates).",
    )
    p_g2.add_argument(
        "--effective-period", default=None, help="Effective period YYYY-MM for budgets."
    )
    p_g2.add_argument("--reason", default=None, help="Required reason when --decision=hold_open.")
    p_g2.add_argument("--review-seconds", type=float, default=15.0, help="Owner review duration.")
    p_g2.set_defaults(func=_cmd_approve_gate2)

    # pfa status
    p_status = sub.add_parser("status", help="Show pending gates and runtime posture.")
    p_status.set_defaults(func=_cmd_status)

    # pfa audit
    p_audit = sub.add_parser("audit", help="Display zero-PII write-ahead audit events.")
    p_audit.add_argument("--limit", type=int, default=50, help="Maximum audit events to display.")
    p_audit.add_argument("--trace-id", default=None, help="Filter by trace_id.")
    p_audit.set_defaults(func=_cmd_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"error": type(exc).__name__, "message": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
