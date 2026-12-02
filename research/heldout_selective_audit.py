"""Frozen policy adapter plus explicit post-freeze timing-coverage clarification.

Production evaluation requires the complete, dual-approved held-out cohort.
Synthetic controls use a separate entry point and cannot produce production claims.
"""

import argparse
import json
from pathlib import Path
import sys

from jsonschema import ValidationError

import audit_records as legacy
import audit_v02 as v02
import heldout_agreement as agreement
import heldout_consensus as consensus
import review_stopwatch as stopwatch
import selective_audit_spec as frozen


ROOT = agreement.ROOT
PREREGISTRATION = "research/SELECTIVE_AUDIT_PREREGISTRATION.json"
TIMING_POLICY = "research/HELDOUT_TIMING_COVERAGE_POLICY.json"
INCOMPLETE_FINALIZATION = ("agy", "sha256:5797ea3080c86212e32f5359a75ddf6bea1112852fb9e80279f798be5b3737fd")
PROVIDER_GAP = ("agy", "sha256:249ff772b91e8b76be3c7dff2b703bf6310e8e01c58c3145529e85db8a3c8ddd")


def timing_policy(ctx):
    rows = []
    for run_id in sorted(ctx.members):
        reviewers = {}
        for who in sorted(ctx.annotations):
            ref = ctx.annotations[who][run_id]["timing_record_ref"]
            timer = stopwatch.read_json_unique(agreement.verify_ref(ref, ctx.root))
            stopwatch.verify_timing_record(timer, cohort_path=agreement.COHORT, root=ctx.root)
            if timer["reviewer_id"] != who or timer["run_id"] != run_id:
                raise ValueError("Timing policy source reviewer/run mismatch")
            incomplete = (who, run_id) == INCOMPLETE_FINALIZATION
            reviewers[who] = {
                "timing_ref": ref, "elapsed_monotonic_ns": timer["elapsed_monotonic_ns"],
                "coverage": "interval_only_post_stop_finalization_unmeasured" if incomplete else "measured_session_interval_proxy",
                "provider_interruption_included": (who, run_id) == PROVIDER_GAP,
                "full_finalization_coverage_declared": not incomplete,
                "active_effort_certified": False,
            }
        lower_ns = sum(row["elapsed_monotonic_ns"] for row in reviewers.values())
        known = all(row["full_finalization_coverage_declared"] for row in reviewers.values())
        rows.append({"run_id": run_id, "reviewers": reviewers,
                     "annotation_session_proxy_lower_ns": lower_ns,
                     "annotation_session_proxy_upper_ns": lower_ns if known else None,
                     "cost_normalization_available": known})
    return {
        "record_type": "heldout_timing_coverage_policy_v1", "revision": "integration-clarification-v1",
        "phase": "post_freeze_after_annotation_before_policy_evaluation",
        "cohort_ref": agreement.file_ref(ctx.path, ctx.root),
        "source_seals": [{k: m[k] for k in ("path", "sha256", "bundle_sha256")} for _, m in sorted(ctx.bundle_inputs.items())],
        "deviation_evidence_ref": agreement.file_ref("research/REVIEW_27_EVIDENCE.json", ctx.root),
        "estimand": "Sum of both independent annotation-session wall intervals per run; excludes adjudication, development and peer-review work, and does not measure human active effort.",
        "clarification_notice": "Reviewer aggregation and coverage handling are integration clarifications made after labels were visible; proxy-second summaries are exploratory, not a newly preregistered cost-benefit test.",
        "missing_cost_rule": "Keep every run and fixed ranking. Preserve measured interval as a lower bound, upper bound unknown; do not impute, drop, substitute a different reviewer, subtract interruption estimates, or emit a normalized value for affected prefixes.",
        "provider_gap_rule": "Retain the entire unadjusted interval, including the provider gap; never interpret as active effort.",
        "normalization_rule": "Only a fully covered selected prefix may have an exploratory resolved-outcome-per-session-proxy-second summary; no fixed-second budget or random-baseline cost-saving comparison is inferred.",
        "self_checksums_are_attestation": False, "n_declared_runs": len(rows),
        "n_runs_with_unidentified_finalization_cost": sum(not row["cost_normalization_available"] for row in rows),
        "run_costs": rows,
    }


def _frozen_preregistration(ctx, supplied=None):
    ref = next(ref for ref in ctx.freeze["files"] if ref["path"] == PREREGISTRATION)
    saved = stopwatch.read_json_unique(agreement.verify_ref(ref, ctx.root))
    if supplied is not None and supplied != saved:
        raise ValueError("Preregistration must exactly match the published frozen artifact")
    return saved


def _cost_prefixes(preregistration, records, policy, n_total):
    decisions = {rec["decision"]["run_id"]: rec["decision"] for rec in records}
    costs = {row["run_id"]: row for row in policy["run_costs"]}
    curves = {}
    for name, ranking in preregistration["heldout_cohort_16"]["rankings"].items():
        curves[name] = {}
        for budget in preregistration["budgets_heldout_16"]:
            selected = [row["run_id"] for row in ranking[:budget]]
            lower_ns = sum(costs[rid]["annotation_session_proxy_lower_ns"] for rid in selected)
            incomplete = [rid for rid in selected if not costs[rid]["cost_normalization_available"]]
            resolved = sum(decisions[rid]["task_outcome"] != "unknown" for rid in selected)
            seconds = lower_ns / 1e9
            curves[name][str(budget)] = {
                "selected_run_ids": selected, "n_selected": budget, "resolved_outcomes": resolved,
                "interval_width_reduction": resolved / n_total,
                "annotation_session_proxy_seconds_lower": seconds,
                "annotation_session_proxy_seconds_upper": None if incomplete else seconds,
                "unidentified_cost_run_ids": incomplete,
                "cost_normalization_available": not incomplete,
                "resolved_outcomes_per_proxy_second": None if incomplete or seconds <= 0 else resolved / seconds,
            }
    return curves


def _evaluate(records, ctx, *, synthetic_control, preregistration=None):
    if ctx.synthetic_control is not synthetic_control:
        raise ValueError("Synthetic-control/production context mismatch")
    consensus.validate_records(records, ctx, require_complete_cohort=True)
    prereg = _frozen_preregistration(ctx, preregistration)
    # Reuse the frozen evaluator and its full production verification, rankings,
    # targets, count budgets, exact expectations and seeded MC unchanged.
    result = frozen.evaluate_preregistered_policies(prereg, records, root=ctx.root)
    if synthetic_control:
        result["production_consensus_verified"] = False
        result["evaluation_scope"] = "synthetic_control_full_validation_path_not_empirical_consensus"
    policy = timing_policy(ctx)
    saved_policy = stopwatch.read_json_unique(legacy.local_path(ctx.root, TIMING_POLICY))
    if policy != saved_policy:
        raise ValueError("Timing coverage policy does not reproduce from sealed sources")
    return {
        "record_type": "instrumentation_control" if synthetic_control else "heldout_selective_audit_evaluation_v1",
        "synthetic_control": synthetic_control,
        "production_consensus_verified": not synthetic_control,
        "frozen_count_budget_evaluation": result,
        "timing_policy_ref": agreement.file_ref(TIMING_POLICY, ctx.root),
        "exploratory_annotation_session_proxy_prefixes": _cost_prefixes(prereg, records, policy, len(ctx.members)),
        "claims_boundary": "Finite diagnostic-exposed AI-adjudicated cohort, not calibrated gold or scaffold comparison. Count-budget definitions are frozen; proxy-cost interpretation is a post-freeze clarification. No human-effort or full-audit-cost-saving claim.",
    }


def evaluate(records, ctx, *, preregistration=None):
    return _evaluate(records, ctx, synthetic_control=False, preregistration=preregistration)


def evaluate_synthetic_control(records, ctx, *, preregistration=None):
    """Explicit ephemeral-fixture harness exercising the full validation path."""
    return _evaluate(records, ctx, synthetic_control=True, preregistration=preregistration)


def readiness(ctx):
    if ctx.synthetic_control:
        raise ValueError("Readiness describes production inputs only")
    prereg = _frozen_preregistration(ctx)
    frozen._validate_preregistration_rankings(prereg, "heldout_cohort_16")
    if stopwatch.read_json_unique(legacy.local_path(ctx.root, TIMING_POLICY)) != timing_policy(ctx):
        raise ValueError("Timing coverage policy does not reproduce from sealed sources")
    return {
        "record_type": "heldout_consensus_integration_readiness_v1", "task_id": 31, "status": "in_review",
        "cohort_ref": agreement.file_ref(ctx.path, ctx.root),
        "preregistration_ref": agreement.file_ref(PREREGISTRATION, ctx.root),
        "timing_policy_ref": agreement.file_ref(TIMING_POLICY, ctx.root),
        "inputs_verified": {"frozen_files": len(ctx.freeze["files"]), "sealed_annotations": 32, "stopped_timers": 32},
        "consensus_state_without_supplied_records": consensus.aggregate([], ctx),
        "production_evaluation_performed": False,
        "notice": "No production proposal, decision or approval is generated by readiness. Real consensus from Task #30 still needs exact-payload reviews from both reviewers before evaluation.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("timing-policy")
    sub.add_parser("readiness")
    pending = sub.add_parser("pending")
    pending.add_argument("--proposal", required=True)
    for name in ("validate", "summary", "evaluate"):
        command = sub.add_parser(name)
        command.add_argument("files", nargs="+" if name == "evaluate" else "*")
    args = parser.parse_args(argv)
    try:
        ctx = consensus.Context(args.root)
        if args.command == "timing-policy":
            out = timing_policy(ctx)
        elif args.command == "readiness":
            out = readiness(ctx)
        elif args.command == "pending":
            out = consensus.pending_from_proposal(args.proposal, ctx)
        else:
            records = v02.read_records([legacy.local_path(ctx.root, p) for p in args.files])
            if args.command == "validate":
                consensus.validate_records(records, ctx)
                out = {"validated_records": len(records), "n_complete": sum(r["adjudication_status"] == "complete" for r in records)}
            elif args.command == "summary":
                out = consensus.aggregate(records, ctx)
            else:
                out = evaluate(records, ctx)
    except (ValueError, OSError, KeyError, TypeError, ValidationError) as exc:
        parser.exit(2, f"Held-out consensus integration rejected: {exc}\n")
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
