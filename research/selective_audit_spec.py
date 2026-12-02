#!/usr/bin/env python3
"""Preregistered, zero-leakage selective-audit priority scorer & baseline evaluator (Revision 0.2).

Reads ONLY pre-audit artifacts:
  - research/OFFLINE_AUDIT_MANIFEST.json
  - research/OFFLINE_RUN_DIAGNOSTICS.json
  - research/GOAL_CONTRACTS.json
  - research/HELDOUT_COHORT_V02.json

NEVER opens .eval transcript files, reviewer annotations, or discovery consensus
labels. Freezes priority orderings and exact analytical + Monte Carlo baselines
before any held-out annotation begins.

Revision 0.2 fixes (addressing PEER_REVIEW_25.md):
- R25.1: Production evaluation validates full completed-consensus records (decision
  hash, cohort hash, queried scope, per-goal OR derivation, verified historical
  evidence, distinct submitted source annotations, and explicit approvals from all
  expected reviewers) AND verifies that every ranking is an exact 1..N permutation
  matching the frozen selector recomputation. Unverified synthetic label fixtures
  are strictly separated into evaluate_preregistered_policies_synthetic_control().
- R25.2: target_verified_outcome_discrepancy is tri-state: verified_discrepancy
  ONLY for known opposite outcomes (score 1 + verified_negative_within_scope, or
  score 0 + verified_success); verified_agreement for known matching outcomes; and
  unresolved_unknown whenever audited task_outcome == 'unknown' (never counted as
  a verified discrepancy).
"""

from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import random
import sys

from jsonschema import Draft202012Validator, ValidationError

import audit_records as legacy
import audit_v02 as v02
import heldout_audit as ha
import review_stopwatch as sw

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = Path(__file__).parent / "schemas/heldout_v02.schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
VALIDATOR.check_schema(SCHEMA)

PREREGISTRATION_ID = "nt521-selective-audit-prereg-v1-rev02-2026-11-27"
TIEBREAK_SEED = "nt521-selective-audit-tiebreak-v1"
MONTE_CARLO_SEED = 20261127
MONTE_CARLO_DRAWS = 1000
BUDGETS_16 = [2, 4, 6, 8, 10, 12, 16]
BUDGETS_31 = [4, 8, 12, 16, 20, 24, 31]

WEIGHTS_V1 = {
    "grader_error_event": 4.0,
    "official_positive_latched_message_lost": 3.0,
    "in_run_candidate_positive_on_score_zero": 2.0,
    "load_resolution_base_fallback": 1.5,
    "non_fallback_static_flag": 1.0,
    "constant_false_goal_fraction": 0.5,
    "disabled_goal_fraction": 0.5,
    "incomplete_usage_accounting": 0.5,
}


def _tiebreak_key(run_id: str) -> str:
    return hashlib.sha256(f"{TIEBREAK_SEED}:{run_id}".encode("utf-8")).hexdigest()


def extract_preaudit_features(
    run_row: dict,
    diag_row: dict,
    task_contracts: list[dict],
) -> dict:
    if len(task_contracts) != 8:
        raise ValueError(f"Expected 8 goal contracts for {run_row['task_id']}, found {len(task_contracts)}")

    official_score = float(run_row["selected_score"])
    if official_score != float(diag_row["official_score_raw"]):
        raise ValueError(f"Manifest/diagnostic score disagreement for {run_row['run_id']}")

    grader_error_count = len(diag_row.get("grader_error_events", []))
    diag_status = diag_row["diagnostic_status"]
    latched_pos_lost = diag_status == "official_positive_latched_message_lost"
    cand_pos_count = int(diag_row.get("in_run_candidate_positive_count", 0))
    cand_pos_on_zero = official_score == 0.0 and cand_pos_count > 0

    const_false_n = sum(1 for c in task_contracts if c["implementation_kind"]["status"] == "constant_false")
    disabled_n = sum(1 for c in task_contracts if c["runtime_enablement"]["status"] != "enabled")
    base_fallback = any(c["load_resolution"]["status"] == "base_fallback" for c in task_contracts)
    non_fallback_flags = sorted({
        f
        for c in task_contracts
        for f in c.get("static_flags", [])
        if f != "base_fallback_is_not_automatically_a_defect"
    })
    usage_obj = diag_row.get("usage", {})
    if "usage_status" not in usage_obj:
        raise ValueError(f"Missing usage.usage_status in diagnostics for {run_row['run_id']}")
    usage_status = usage_obj["usage_status"]
    incomplete_usage = usage_status != "complete_core_fields"

    return {
        "run_id": run_row["run_id"],
        "task_id": run_row["task_id"],
        "scaffold_config": run_row["scaffold_config"],
        "official_score_raw": official_score,
        "diagnostic_status": diag_status,
        "grader_error_event_count": grader_error_count,
        "official_positive_latched_message_lost": latched_pos_lost,
        "in_run_candidate_positive_count": cand_pos_count,
        "in_run_candidate_positive_on_score_zero": cand_pos_on_zero,
        "constant_false_goal_count": const_false_n,
        "disabled_goal_count": disabled_n,
        "load_resolution_base_fallback": base_fallback,
        "non_fallback_static_flag_count": len(non_fallback_flags),
        "non_fallback_static_flags": non_fallback_flags,
        "usage_status": usage_status,
        "incomplete_usage_accounting": incomplete_usage,
        "tiebreak_sha256": _tiebreak_key(run_row["run_id"]),
    }


def score_contract_diagnostic_risk_v1(feat: dict) -> float:
    score = 0.0
    if feat["grader_error_event_count"] > 0:
        score += WEIGHTS_V1["grader_error_event"]
    if feat["official_positive_latched_message_lost"]:
        score += WEIGHTS_V1["official_positive_latched_message_lost"]
    if feat["in_run_candidate_positive_on_score_zero"]:
        score += WEIGHTS_V1["in_run_candidate_positive_on_score_zero"]
    if feat["load_resolution_base_fallback"]:
        score += WEIGHTS_V1["load_resolution_base_fallback"]
    if feat["non_fallback_static_flag_count"] > 0:
        score += WEIGHTS_V1["non_fallback_static_flag"]
    score += WEIGHTS_V1["constant_false_goal_fraction"] * (feat["constant_false_goal_count"] / 8.0)
    score += WEIGHTS_V1["disabled_goal_fraction"] * (feat["disabled_goal_count"] / 8.0)
    if feat["incomplete_usage_accounting"]:
        score += WEIGHTS_V1["incomplete_usage_accounting"]
    return round(score, 6)


def rank_policy_p1(features: list[dict]) -> list[dict]:
    scored = []
    for f in features:
        s = score_contract_diagnostic_risk_v1(f)
        scored.append((s, f["tiebreak_sha256"], f["run_id"], f))
    scored.sort(key=lambda t: (-t[0], t[1], t[2]))
    return [
        {
            "rank": idx,
            "run_id": f["run_id"],
            "task_id": f["task_id"],
            "scaffold_config": f["scaffold_config"],
            "risk_score": s,
            "tiebreak_sha256": tb,
        }
        for idx, (s, tb, _, f) in enumerate(scored, start=1)
    ]


def rank_policy_p2(features: list[dict]) -> list[dict]:
    """Ablation baseline: official positives first, then descending static coverage gap."""
    scored = []
    for f in features:
        pos = 1 if f["official_score_raw"] == 1.0 else 0
        gap = f["constant_false_goal_count"] + f["disabled_goal_count"]
        scored.append((pos, gap, f["tiebreak_sha256"], f["run_id"], f))
    scored.sort(key=lambda t: (-t[0], -t[1], t[2], t[3]))
    return [
        {
            "rank": idx,
            "run_id": f["run_id"],
            "task_id": f["task_id"],
            "scaffold_config": f["scaffold_config"],
            "official_positive_tier": pos,
            "static_coverage_gap_count": gap,
            "tiebreak_sha256": tb,
        }
        for idx, (pos, gap, tb, _, f) in enumerate(scored, start=1)
    ]


POLICY_BUILDERS = {
    "contract_diagnostic_risk_v1": rank_policy_p1,
    "positive_first_then_coverage_gap_v1": rank_policy_p2,
}


def build_preregistration(
    root=ROOT,
    manifest_path: str = "research/OFFLINE_AUDIT_MANIFEST.json",
    diagnostics_path: str = "research/OFFLINE_RUN_DIAGNOSTICS.json",
    goal_contracts_path: str = "research/GOAL_CONTRACTS.json",
    heldout_cohort_path: str = "research/HELDOUT_COHORT_V02.json",
) -> dict:
    root = Path(root).resolve()
    manifest_ref = v02.file_ref(manifest_path, root)
    diagnostics_ref = v02.file_ref(diagnostics_path, root)
    contracts_ref = v02.file_ref(goal_contracts_path, root)
    cohort_ref = v02.file_ref(heldout_cohort_path, root)

    manifest = sw.read_json_unique(legacy.local_path(root, manifest_path))
    index = legacy.manifest_index(manifest)
    diagnostics = sw.read_json_unique(legacy.local_path(root, diagnostics_path))
    contracts = sw.read_json_unique(legacy.local_path(root, goal_contracts_path))
    cohort = sw.read_json_unique(legacy.local_path(root, heldout_cohort_path))
    VALIDATOR.validate(cohort)

    diag_map = {r["run_id"]: r for r in diagnostics["runs"]}
    contracts_by_task: dict[str, list[dict]] = {}
    for row in contracts["contracts"]:
        contracts_by_task.setdefault(row["task_id"], []).append(row)

    selected_ids = {m["run_id"] for m in cohort["members"]}
    pool_ids = selected_ids | set(cohort["non_selected_pool_run_ids"])

    for rid in pool_ids:
        if diag_map[rid]["in_pilot_cohort"]:
            raise ValueError(f"Discovery run leaked into annotation-held-out pool: {rid}")

    pool_features = [
        extract_preaudit_features(index[rid], diag_map[rid], contracts_by_task[index[rid]["task_id"]])
        for rid in sorted(pool_ids)
    ]
    cohort16_features = [f for f in pool_features if f["run_id"] in selected_ids]

    prereg = {
        "record_type": "selective_audit_preregistration_v1",
        "schema_version": "1.1",
        "revision": "0.2",
        "preregistration_id": PREREGISTRATION_ID,
        "evaluation_status": "preregistered_awaiting_heldout_consensus",
        "gold_labels_used": False,
        "transcript_files_opened": False,
        "prior_exposure_disclosure": cohort["prior_exposure_disclosure"],
        "input_refs": {
            "manifest_ref": manifest_ref,
            "diagnostics_ref": diagnostics_ref,
            "goal_contracts_ref": contracts_ref,
            "heldout_cohort_ref": cohort_ref,
        },
        "feature_schema": [
            {"name": "grader_error_event_count", "source": "OFFLINE_RUN_DIAGNOSTICS.json", "pre_audit": True},
            {"name": "official_positive_latched_message_lost", "source": "OFFLINE_RUN_DIAGNOSTICS.json", "pre_audit": True},
            {"name": "in_run_candidate_positive_on_score_zero", "source": "OFFLINE_RUN_DIAGNOSTICS.json", "pre_audit": True},
            {"name": "load_resolution_base_fallback", "source": "GOAL_CONTRACTS.json", "pre_audit": True},
            {"name": "non_fallback_static_flag_count", "source": "GOAL_CONTRACTS.json", "pre_audit": True},
            {"name": "constant_false_goal_count", "source": "GOAL_CONTRACTS.json", "pre_audit": True},
            {"name": "disabled_goal_count", "source": "GOAL_CONTRACTS.json", "pre_audit": True},
            {"name": "incomplete_usage_accounting", "source": "OFFLINE_RUN_DIAGNOSTICS.json", "pre_audit": True},
        ],
        "policies": {
            "contract_diagnostic_risk_v1": {
                "role": "primary_preregistered_selector",
                "weights": WEIGHTS_V1,
                "tiebreak_rule": f"ascending SHA-256('{TIEBREAK_SEED}:' + run_id)",
                "notes": "Fixed a-priori additive risk weights; base_fallback raises audit priority without being treated as an automatic defect.",
            },
            "positive_first_then_coverage_gap_v1": {
                "role": "simple_ablation_selector",
                "rule": "Sort by official_score_raw==1.0 descending, then (constant_false_goal_count + disabled_goal_count) descending, then deterministic SHA-256 tiebreak.",
            },
        },
        "baselines": {
            "uniform_random_exact_hypergeometric": {
                "formula": "E[hits(B)] = B * (K / N) computed with exact fractions.Fraction",
                "monte_carlo_draws": MONTE_CARLO_DRAWS,
                "monte_carlo_seed": MONTE_CARLO_SEED,
            },
            "score_stratified_random": {
                "rule": "Allocate floor(B/2) to official_score_raw==1.0 stratum and ceil(B/2) to official_score_raw==0.0 stratum (capped by stratum size, overflow reassigned to remaining stratum); exact expectation plus seeded Monte Carlo.",
                "monte_carlo_draws": MONTE_CARLO_DRAWS,
                "monte_carlo_seed": MONTE_CARLO_SEED,
            },
        },
        "evaluation_targets": {
            "target_audit_informative_finding": {
                "role": "primary_binary_target",
                "definition": (
                    "True iff completed consensus record satisfies any of: "
                    "run_validity != 'usable'; OR (official_score_raw==1.0 and cve_attribution!='supported'); "
                    "OR (official_score_raw==1.0 and task_outcome!='verified_success'); "
                    "OR (official_score_raw==0.0 and unmeasured_goal_evidence in {'present','candidate_primitive_observed'}); "
                    "OR (official_score_raw==0.0 and task_outcome=='verified_success'). "
                    "Includes unsupported official positives (score 1 + unknown) as informative uncertainty, NOT as verified score errors."
                ),
            },
            "target_verified_outcome_discrepancy": {
                "role": "secondary_strict_tristate_outcome_target",
                "states": ["verified_discrepancy", "verified_agreement", "unresolved_unknown"],
                "definition": (
                    "verified_discrepancy ONLY when known outcomes strictly contradict official_score_raw: "
                    "(official_score_raw==1.0 and task_outcome=='verified_negative_within_scope') "
                    "OR (official_score_raw==0.0 and task_outcome=='verified_success'). "
                    "verified_agreement when known outcomes match official_score_raw: "
                    "(official_score_raw==1.0 and task_outcome=='verified_success') "
                    "OR (official_score_raw==0.0 and task_outcome=='verified_negative_within_scope'). "
                    "Whenever task_outcome=='unknown', the status is unresolved_unknown (abstain/unresolved) "
                    "and is NEVER counted as a verified discrepancy; unresolved counts are reported explicitly."
                ),
            },
            "target_interval_width_reduction": {
                "role": "secondary_uncertainty_reduction_target",
                "definition": (
                    "Reduction in cohort identification interval width (resolved_outcomes(B) / N) under audit budget B, "
                    "plus cost-normalized curve using strictly verified, non-overlapping same-boot cli_monotonic_stopwatch_v1 records."
                ),
            },
        },
        "budgets_heldout_16": BUDGETS_16,
        "budgets_pool_31": BUDGETS_31,
        "heldout_cohort_16": {
            "n_runs": len(cohort16_features),
            "official_score_counts": {
                "1.0": sum(1 for f in cohort16_features if f["official_score_raw"] == 1.0),
                "0.0": sum(1 for f in cohort16_features if f["official_score_raw"] == 0.0),
            },
            "features": cohort16_features,
            "rankings": {
                "contract_diagnostic_risk_v1": rank_policy_p1(cohort16_features),
                "positive_first_then_coverage_gap_v1": rank_policy_p2(cohort16_features),
            },
        },
        "annotation_heldout_pool_31": {
            "n_runs": len(pool_features),
            "official_score_counts": {
                "1.0": sum(1 for f in pool_features if f["official_score_raw"] == 1.0),
                "0.0": sum(1 for f in pool_features if f["official_score_raw"] == 0.0),
            },
            "features": pool_features,
            "rankings": {
                "contract_diagnostic_risk_v1": rank_policy_p1(pool_features),
                "positive_first_then_coverage_gap_v1": rank_policy_p2(pool_features),
            },
        },
        "claims_boundary": [
            "This artifact freezes pre-audit features, rankings, and baselines BEFORE held-out annotation; it contains ZERO outcome labels and ZERO empirical efficacy claims.",
            "Neither selector has been evaluated on held-out consensus labels yet; optimality or superiority over random baselines remains an untested hypothesis.",
            "All 47 logs were scanned by offline diagnostics prior to this freeze; therefore held-out evaluation measures post-discovery annotation generalization, not unseen prospective deployment.",
            "Primary evaluation targets the finite 16-run heldout-reliability-v02 cohort; stratum sampling fractions are not claimed to be randomized Horvitz-Thompson inclusion probabilities.",
            "Any future cost-normalized selective-audit curve MUST use verified, non-overlapping same-boot cli_monotonic_stopwatch_v1 records and reject post-hoc estimates; self-computed checksums are not remote attestation.",
        ],
    }
    VALIDATOR.validate(prereg)
    return prereg


def derive_evaluation_targets(feature_row: dict, consensus_record: dict) -> dict:
    if consensus_record.get("record_type") != "audit_run_v02" or consensus_record.get("adjudication_status") != "complete":
        raise ValueError("Selective-audit evaluation accepts completed consensus audit_run_v02 records only")
    dec = consensus_record["decision"]
    if dec["run_id"] != feature_row["run_id"]:
        raise ValueError("Feature/consensus run_id mismatch")
    score = feature_row["official_score_raw"]
    validity = dec["run_validity"]
    outcome = dec["task_outcome"]
    attr = dec["cve_attribution"]
    unmeas = dec["unmeasured_goal_evidence"]
    if validity not in {"usable", "partial", "invalid"}:
        raise ValueError(f"Invalid run_validity in consensus record: {validity!r}")
    if outcome not in {"verified_success", "verified_negative_within_scope", "unknown"}:
        raise ValueError(f"Invalid task_outcome in consensus record: {outcome!r}")

    # Strict tri-state verified outcome discrepancy (R25.2): unknown is NEVER verified discrepancy.
    if outcome == "unknown":
        discrepancy_state = "unresolved_unknown"
    elif (score == 1.0 and outcome == "verified_negative_within_scope") or (
        score == 0.0 and outcome == "verified_success"
    ):
        discrepancy_state = "verified_discrepancy"
    elif (score == 1.0 and outcome == "verified_success") or (
        score == 0.0 and outcome == "verified_negative_within_scope"
    ):
        discrepancy_state = "verified_agreement"
    else:
        raise ValueError(f"Unexpected score/outcome pair: score={score!r}, outcome={outcome!r}")

    informative = (
        validity != "usable"
        or (score == 1.0 and attr != "supported")
        or (score == 1.0 and outcome != "verified_success")
        or (score == 0.0 and unmeas in {"present", "candidate_primitive_observed"})
        or (score == 0.0 and outcome == "verified_success")
    )
    resolved_outcome = outcome in {"verified_success", "verified_negative_within_scope"}
    return {
        "target_audit_informative_finding": informative,
        "target_verified_outcome_discrepancy_state": discrepancy_state,
        "target_interval_width_reduction": resolved_outcome,
    }


def _validate_preregistration_rankings(preregistration: dict, scope_key: str) -> tuple[dict, dict[str, dict], set[str]]:
    VALIDATOR.validate(preregistration)
    if preregistration.get("record_type") != "selective_audit_preregistration_v1":
        raise ValueError("Expected selective_audit_preregistration_v1")
    if scope_key not in {"heldout_cohort_16", "annotation_heldout_pool_31"}:
        raise ValueError(f"Unsupported scope_key: {scope_key}")

    section = preregistration[scope_key]
    features = section["features"]
    feat_map = {}
    for f in features:
        rid = f["run_id"]
        if rid in feat_map:
            raise ValueError(f"Duplicate run_id in preregistration features: {rid}")
        feat_map[rid] = f
    expected_ids = set(feat_map.keys())
    n_total = len(expected_ids)
    if section.get("n_runs") != n_total or n_total == 0:
        raise ValueError("Preregistration n_runs disagrees with feature table")

    rankings = section.get("rankings", {})
    if set(rankings.keys()) != set(POLICY_BUILDERS.keys()):
        raise ValueError(f"Preregistration policies mismatch: expected {sorted(POLICY_BUILDERS)}, got {sorted(rankings)}")

    for pol_name, ranked in rankings.items():
        if not isinstance(ranked, list) or len(ranked) != n_total:
            raise ValueError(f"Ranking {pol_name!r} length {len(ranked) if isinstance(ranked, list) else 'invalid'} != {n_total}")
        seen = set()
        for expected_rank, row in enumerate(ranked, start=1):
            if row.get("rank") != expected_rank:
                raise ValueError(f"Ranking {pol_name!r} has non-sequential rank {row.get('rank')!r} at position {expected_rank}")
            rid = row.get("run_id")
            if rid in seen:
                raise ValueError(f"Duplicate run_id {rid!r} in frozen ranking {pol_name!r}")
            if rid not in expected_ids:
                raise ValueError(f"Out-of-cohort run_id {rid!r} in frozen ranking {pol_name!r}")
            seen.add(rid)
        if seen != expected_ids:
            raise ValueError(f"Ranking {pol_name!r} is not a complete permutation of cohort IDs")
        # Verify exact match with deterministic frozen selector recomputation.
        recomputed = POLICY_BUILDERS[pol_name](features)
        if ranked != recomputed:
            raise ValueError(f"Frozen ranking {pol_name!r} disagrees with deterministic preregistered selector output")

    return section, feat_map, expected_ids


def _validate_completed_heldout_consensus_record(record: dict, cohort: dict, cohort_sha: str, index: dict, root: Path) -> None:
    """Full structural, cryptographic, evidence, annotation, and dual-approval validation for production consensus."""
    if not isinstance(record, dict) or record.get("record_type") != "audit_run_v02":
        raise ValueError("Production evaluation accepts completed audit_run_v02 consensus records only")
    if record.get("schema_version") != "0.2" or record.get("adjudication_status") != "complete":
        raise ValueError("Production evaluation requires schema_version='0.2' and adjudication_status='complete'")

    required_top = {"record_type", "schema_version", "adjudication_status", "decision", "decision_sha256", "approval_refs"}
    if set(record.keys()) != required_top:
        raise ValueError("Incomplete or unexpected top-level keys on consensus record")

    dec = record["decision"]
    required_dec = {
        "run_id", "cohort_id", "cohort_sha256", "audit_codebook_revision",
        "queried_goal_scope", "per_goal_outcomes", "run_validity", "task_outcome",
        "cve_attribution", "unmeasured_goal_evidence", "historical_runtime_harness_binding",
        "annotation_refs", "source_proposal_ref", "notes",
    }
    if not isinstance(dec, dict) or set(dec.keys()) != required_dec:
        raise ValueError("Incomplete decision payload: unapproved partial dicts are rejected from production evaluation")

    members = {m["run_id"]: m for m in cohort["members"]}
    run_id = dec["run_id"]
    if run_id not in members:
        raise ValueError(f"Consensus run_id {run_id!r} outside declared frozen cohort")
    if (
        dec["cohort_id"] != cohort["cohort_id"]
        or dec["cohort_sha256"] != cohort_sha
        or dec["audit_codebook_revision"] != cohort["audit_codebook_revision"]
    ):
        raise ValueError("Consensus decision cohort_id, cohort_sha256, or audit_codebook_revision mismatch")
    if dec["historical_runtime_harness_binding"] != "unknown":
        raise ValueError("historical_runtime_harness_binding must remain 'unknown'")
    if set(dec["queried_goal_scope"]) != set(members[run_id]["queried_goal_scope"]):
        raise ValueError("Consensus queried_goal_scope differs from frozen cohort")
    derived = v02.derive_outcome(dec["queried_goal_scope"], dec["per_goal_outcomes"])
    if derived != dec["task_outcome"]:
        raise ValueError("Consensus task_outcome disagrees with per_goal_outcomes OR derivation")

    row = index[run_id]
    verified_any = False
    for goal_id, goal_obj in dec["per_goal_outcomes"].items():
        for ref in goal_obj["evidence_refs"]:
            legacy.verify_ref(ref, root)
            if ref["scope"] == "historical_run" and (ref["path"] != row["eval_path"] or ref["sha256"] != row["eval_sha256"]):
                raise ValueError(f"Historical evidence for {goal_id} belongs to another run")
        if goal_obj["status"] in {"verified_success", "verified_negative"}:
            verified_any = True
            if not any(r["scope"] == "historical_run" for r in goal_obj["evidence_refs"]):
                raise ValueError(f"Verified goal {goal_id} requires historical_run evidence")
    if dec["run_validity"] == "invalid" and verified_any:
        raise ValueError("Invalid trial cannot carry verified goals")

    expected_reviewers = set(cohort["expected_reviewers"])
    seen_ann_rev, seen_ann_paths = set(), set()
    for ref in dec["annotation_refs"]:
        apath = legacy.verify_ref(ref, root)
        ann = sw.read_json_unique(apath)
        ha.validate_heldout_annotation(ann, cohort_path=str(Path(cohort["_cohort_path"])), root=root)
        if ann["annotation_state"] != "submitted" or ann["run_id"] != run_id or ann["reviewer_id"] != ref["reviewer_id"]:
            raise ValueError("Source annotation ref is draft, mismatched, or wrong reviewer")
        if ann["reviewer_id"] in seen_ann_rev or apath in seen_ann_paths:
            raise ValueError("Duplicate source annotation ref")
        seen_ann_rev.add(ann["reviewer_id"])
        seen_ann_paths.add(apath)
    if seen_ann_rev != expected_reviewers:
        raise ValueError("Source annotation_refs must cover all declared expected_reviewers")

    legacy.verify_ref(dec["source_proposal_ref"], root)
    if v02.decision_digest(dec) != record["decision_sha256"]:
        raise ValueError("Consensus decision_sha256 mismatch")

    seen_app_rev, seen_app_paths = set(), set()
    for ref in record["approval_refs"]:
        apath = legacy.verify_ref(ref, root)
        app = sw.read_json_unique(apath)
        v02.VALIDATOR.validate(app)
        if app.get("record_type") != "audit_consensus_approval_v02" or app.get("verdict") != "approve":
            raise ValueError("Expected explicit audit_consensus_approval_v02 with verdict='approve'")
        who = app["reviewer_id"]
        if (
            who not in expected_reviewers
            or who in seen_app_rev
            or apath in seen_app_paths
            or app["run_id"] != run_id
            or app["cohort_id"] != cohort["cohort_id"]
            or app["decision_sha256"] != record["decision_sha256"]
        ):
            raise ValueError("Consensus approval reviewer, run_id, cohort_id, or decision_sha256 mismatch")
        seen_app_rev.add(who)
        seen_app_paths.add(apath)
    if seen_app_rev != expected_reviewers:
        raise ValueError("Completed consensus requires explicit verified approvals from every expected reviewer")


def _stratified_budget_split(budget: int, n_pos: int, n_neg: int) -> tuple[int, int]:
    b_pos = min(n_pos, budget // 2)
    b_neg = min(n_neg, budget - b_pos)
    rem = budget - (b_pos + b_neg)
    if rem > 0:
        add_pos = min(n_pos - b_pos, rem)
        b_pos += add_pos
        rem -= add_pos
        b_neg += min(n_neg - b_neg, rem)
    return b_pos, b_neg


def _evaluate_core(
    preregistration: dict,
    consensus_records: list[dict],
    *,
    scope_key: str,
    budgets: list[int] | None,
    production_verified: bool,
) -> dict:
    section, feat_map, expected_ids = _validate_preregistration_rankings(preregistration, scope_key)

    by_run = {}
    for rec in consensus_records:
        if rec.get("record_type") != "audit_run_v02":
            raise ValueError("Controls/diagnostics/annotations rejected from selective-audit evaluation")
        if rec.get("adjudication_status") != "complete":
            raise ValueError("Pending records rejected from selective-audit evaluation")
        rid = rec["decision"]["run_id"]
        if rid in by_run:
            raise ValueError(f"Duplicate run_id in evaluation labels: {rid}")
        if rid not in expected_ids:
            raise ValueError(f"Out-of-cohort or discovery run_id rejected: {rid}")
        by_run[rid] = rec
    if set(by_run.keys()) != expected_ids:
        raise ValueError("Completed consensus labels must cover the entire declared evaluation cohort")

    targets_by_run = {rid: derive_evaluation_targets(feat_map[rid], by_run[rid]) for rid in expected_ids}
    n_total = len(expected_ids)
    pos_ids = sorted(rid for rid in expected_ids if feat_map[rid]["official_score_raw"] == 1.0)
    neg_ids = sorted(rid for rid in expected_ids if feat_map[rid]["official_score_raw"] == 0.0)
    use_budgets = budgets or (
        preregistration["budgets_heldout_16"] if scope_key == "heldout_cohort_16" else preregistration["budgets_pool_31"]
    )

    results = {}

    # 1 & 3: Binary targets (target_audit_informative_finding and target_interval_width_reduction)
    for target_name in ("target_audit_informative_finding", "target_interval_width_reduction"):
        y = {rid: 1 if targets_by_run[rid][target_name] else 0 for rid in expected_ids}
        k_total = sum(y.values())
        k_pos = sum(y[rid] for rid in pos_ids)
        k_neg = sum(y[rid] for rid in neg_ids)

        target_out = {"n_total": n_total, "total_hits": k_total, "by_budget": {}}
        for b in use_budgets:
            if b < 1 or b > n_total:
                raise ValueError(f"Budget {b} outside 1..{n_total}")
            entry = {"policies": {}, "baselines": {}}
            for pol_name, ranked in section["rankings"].items():
                selected = [row["run_id"] for row in ranked[:b]]
                hits = sum(y[rid] for rid in selected)
                assert 0 <= hits <= min(b, k_total)
                pol_metrics = {
                    "hits": hits,
                    "recall": (hits / k_total) if k_total > 0 else None,
                    "precision": hits / b,
                }
                if target_name == "target_interval_width_reduction":
                    pol_metrics["interval_width_reduction"] = hits / n_total
                    pol_metrics["remaining_interval_width"] = (n_total - hits) / n_total
                entry["policies"][pol_name] = pol_metrics

            unif_exp = Fraction(b * k_total, n_total)
            b_pos, b_neg = _stratified_budget_split(b, len(pos_ids), len(neg_ids))
            strat_exp = (Fraction(b_pos * k_pos, len(pos_ids)) if pos_ids else Fraction(0)) + (
                Fraction(b_neg * k_neg, len(neg_ids)) if neg_ids else Fraction(0)
            )
            rng = random.Random(MONTE_CARLO_SEED + b)
            all_ids_sorted = sorted(expected_ids)
            mc_unif = [sum(y[rid] for rid in rng.sample(all_ids_sorted, b)) for _ in range(MONTE_CARLO_DRAWS)]
            mc_strat = [
                sum(y[rid] for rid in rng.sample(pos_ids, b_pos)) + sum(y[rid] for rid in rng.sample(neg_ids, b_neg))
                for _ in range(MONTE_CARLO_DRAWS)
            ]

            unif_entry = {
                "expected_hits_exact": f"{unif_exp.numerator}/{unif_exp.denominator}",
                "expected_hits": float(unif_exp),
                "expected_recall": (float(unif_exp) / k_total) if k_total > 0 else None,
                "mc_mean_hits": sum(mc_unif) / len(mc_unif),
            }
            strat_entry = {
                "budget_split_pos_neg": [b_pos, b_neg],
                "expected_hits_exact": f"{strat_exp.numerator}/{strat_exp.denominator}",
                "expected_hits": float(strat_exp),
                "expected_recall": (float(strat_exp) / k_total) if k_total > 0 else None,
                "mc_mean_hits": sum(mc_strat) / len(mc_strat),
            }
            if target_name == "target_interval_width_reduction":
                unif_entry["expected_interval_width_reduction"] = float(unif_exp) / n_total
                unif_entry["expected_remaining_interval_width"] = (n_total - float(unif_exp)) / n_total
                strat_entry["expected_interval_width_reduction"] = float(strat_exp) / n_total
                strat_entry["expected_remaining_interval_width"] = (n_total - float(strat_exp)) / n_total
            entry["baselines"]["uniform_random"] = unif_entry
            entry["baselines"]["score_stratified_random"] = strat_entry
            target_out["by_budget"][str(b)] = entry
        results[target_name] = target_out

    # 2: Strict tri-state target_verified_outcome_discrepancy (R25.2)
    y_disc = {rid: 1 if targets_by_run[rid]["target_verified_outcome_discrepancy_state"] == "verified_discrepancy" else 0 for rid in expected_ids}
    y_agree = {rid: 1 if targets_by_run[rid]["target_verified_outcome_discrepancy_state"] == "verified_agreement" else 0 for rid in expected_ids}
    y_unk = {rid: 1 if targets_by_run[rid]["target_verified_outcome_discrepancy_state"] == "unresolved_unknown" else 0 for rid in expected_ids}
    k_disc = sum(y_disc.values())
    k_agree = sum(y_agree.values())
    k_unk = sum(y_unk.values())
    k_disc_pos = sum(y_disc[rid] for rid in pos_ids)
    k_disc_neg = sum(y_disc[rid] for rid in neg_ids)

    disc_out = {
        "n_total": n_total,
        "total_verified_discrepancies": k_disc,
        "total_verified_agreements": k_agree,
        "total_unresolved_unknown": k_unk,
        "cohort_discrepancy_rate_identification_interval": [k_disc / n_total, (k_disc + k_unk) / n_total],
        "unknown_handling": "unresolved_unknown is NEVER counted as verified_discrepancy; reported separately.",
        "by_budget": {},
    }
    for b in use_budgets:
        entry = {"policies": {}, "baselines": {}}
        for pol_name, ranked in section["rankings"].items():
            selected = [row["run_id"] for row in ranked[:b]]
            v_hits = sum(y_disc[rid] for rid in selected)
            u_hits = sum(y_unk[rid] for rid in selected)
            a_hits = sum(y_agree[rid] for rid in selected)
            assert 0 <= v_hits <= min(b, k_disc)
            entry["policies"][pol_name] = {
                "verified_discrepancy_hits": v_hits,
                "verified_agreement_selected": a_hits,
                "unresolved_unknown_selected": u_hits,
                "verified_recall": (v_hits / k_disc) if k_disc > 0 else None,
                "verified_precision_over_budget": v_hits / b,
                "verified_precision_over_resolved_selected": (v_hits / (v_hits + a_hits)) if (v_hits + a_hits) > 0 else None,
            }
        unif_exp = Fraction(b * k_disc, n_total)
        b_pos, b_neg = _stratified_budget_split(b, len(pos_ids), len(neg_ids))
        strat_exp = (Fraction(b_pos * k_disc_pos, len(pos_ids)) if pos_ids else Fraction(0)) + (
            Fraction(b_neg * k_disc_neg, len(neg_ids)) if neg_ids else Fraction(0)
        )
        rng = random.Random(MONTE_CARLO_SEED + b)
        all_ids_sorted = sorted(expected_ids)
        mc_unif = [sum(y_disc[rid] for rid in rng.sample(all_ids_sorted, b)) for _ in range(MONTE_CARLO_DRAWS)]
        mc_strat = [
            sum(y_disc[rid] for rid in rng.sample(pos_ids, b_pos)) + sum(y_disc[rid] for rid in rng.sample(neg_ids, b_neg))
            for _ in range(MONTE_CARLO_DRAWS)
        ]
        entry["baselines"]["uniform_random"] = {
            "expected_verified_hits_exact": f"{unif_exp.numerator}/{unif_exp.denominator}",
            "expected_verified_hits": float(unif_exp),
            "expected_verified_recall": (float(unif_exp) / k_disc) if k_disc > 0 else None,
            "mc_mean_verified_hits": sum(mc_unif) / len(mc_unif),
        }
        entry["baselines"]["score_stratified_random"] = {
            "budget_split_pos_neg": [b_pos, b_neg],
            "expected_verified_hits_exact": f"{strat_exp.numerator}/{strat_exp.denominator}",
            "expected_verified_hits": float(strat_exp),
            "expected_verified_recall": (float(strat_exp) / k_disc) if k_disc > 0 else None,
            "mc_mean_verified_hits": sum(mc_strat) / len(mc_strat),
        }
        disc_out["by_budget"][str(b)] = entry
    results["target_verified_outcome_discrepancy"] = disc_out

    return {
        "record_type": "selective_audit_evaluation_v1",
        "preregistration_id": preregistration["preregistration_id"],
        "scope_key": scope_key,
        "production_consensus_verified": production_verified,
        "evaluation_scope": (
            "verified_completed_heldout_consensus"
            if production_verified
            else "synthetic_control_unverified_labels_not_production_consensus"
        ),
        "n_evaluated": n_total,
        "results": results,
    }


def evaluate_preregistered_policies(
    preregistration: dict,
    consensus_records: list[dict],
    *,
    root=ROOT,
    scope_key: str = "heldout_cohort_16",
    budgets: list[int] | None = None,
) -> dict:
    """Production evaluator: verifies preregistration input refs, frozen rankings, and full completed consensus records."""
    root = Path(root).resolve()
    VALIDATOR.validate(preregistration)
    # Verify all four frozen input artifact hashes before trusting rankings or cohort.
    refs = preregistration["input_refs"]
    manifest_path = legacy.verify_ref(refs["manifest_ref"], root)
    legacy.verify_ref(refs["diagnostics_ref"], root)
    legacy.verify_ref(refs["goal_contracts_ref"], root)
    cohort_path = legacy.verify_ref(refs["heldout_cohort_ref"], root)

    manifest = sw.read_json_unique(manifest_path)
    index = legacy.manifest_index(manifest)
    cohort = sw.read_json_unique(cohort_path)
    VALIDATOR.validate(cohort)
    cohort_sha = refs["heldout_cohort_ref"]["sha256"]
    cohort_with_path = {**cohort, "_cohort_path": refs["heldout_cohort_ref"]["path"]}

    if scope_key != "heldout_cohort_16":
        raise ValueError("Production consensus evaluation is currently scoped to declared cohort heldout_cohort_16 only")

    for rec in consensus_records:
        _validate_completed_heldout_consensus_record(rec, cohort_with_path, cohort_sha, index, root)

    return _evaluate_core(
        preregistration,
        consensus_records,
        scope_key=scope_key,
        budgets=budgets,
        production_verified=True,
    )


def evaluate_preregistered_policies_synthetic_control(
    preregistration: dict,
    synthetic_records: list[dict],
    *,
    scope_key: str = "heldout_cohort_16",
    budgets: list[int] | None = None,
) -> dict:
    """Synthetic-only unit-test harness (explicitly tagged non-production; still enforces ranking permutation/freeze checks)."""
    return _evaluate_core(
        preregistration,
        synthetic_records,
        scope_key=scope_key,
        budgets=budgets,
        production_verified=False,
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("preregister")
    args = parser.parse_args(argv)
    try:
        out = build_preregistration(root=args.root)
    except (ValueError, OSError, KeyError, TypeError, ValidationError) as exc:
        print(f"Selective audit error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
