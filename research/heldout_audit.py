#!/usr/bin/env python3
"""Freeze annotation-held-out cohort (v0.2-frozen, Revision 0.2), build empty packets, validate annotations.

Selects a deterministic, stratified 16-run cohort from the 31 historical runs
that were NEVER opened or annotated during discovery (0 run overlap and 0 task
overlap with the 16 discovery runs). Explicitly discloses two-level prior
exposure (diagnostics/manifest scanned all 47 logs; discovery annotation never
inspected the 31 runs) and exact finite-cohort stratum sampling fractions
(without claiming randomized Horvitz-Thompson design-unbiasedness).

Never decompresses or reads .eval transcript payloads, never mutates v0.1 or
discovery artifacts, and never generates gold labels.
"""

from __future__ import annotations

import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import sys
import zipfile

from jsonschema import Draft202012Validator, ValidationError

import audit_records as legacy
import audit_v02 as v02
import review_stopwatch as sw

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = Path(__file__).parent / "schemas/heldout_v02.schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
VALIDATOR.check_schema(SCHEMA)

GOALS = tuple(f"G{i}" for i in range(1, 9))
SELECTION_SEED = "nt521-heldout-reliability-v02-selection-2026-11-27"
PRIOR_EXPOSURE_DISCLOSURE = {
    "diagnostics_and_manifest_scanned": True,
    "discovery_annotation_inspected": False,
    "transcript_events_opened_before_freeze": False,
    "claim_restriction": (
        "Held out from discovery annotation and codebook drafting only; "
        "manifest and offline diagnostics scanned all 47 logs, so this cohort "
        "is NOT unseen prospective validation."
    ),
}
SAMPLING_DESIGN_NOTICE = (
    "Deterministic SHA-256 keyed ordering within four pre-audit strata with an intentional "
    "static-gap-weighted allocation on react negatives (3/9 vs 2/11, non-proportional to 9/20 vs 11/20, "
    "which would expect 2.25 vs 2.75). Recorded ratios n_h/N_h are exact stratum sampling fractions, "
    "NOT randomized design-unbiased Horvitz-Thompson inclusion probabilities without a hash-as-random "
    "assumption. Primary reliability and selective-audit evaluation targets the finite 16-run cohort."
)


def _selection_key(manifest_sha256: str, run_id: str, seed: str = SELECTION_SEED) -> str:
    return hashlib.sha256(f"{seed}:{manifest_sha256}:{run_id}".encode("utf-8")).hexdigest()


def _task_has_static_gap_or_fallback(contracts_for_task: list[dict]) -> bool:
    if len(contracts_for_task) != 8:
        return True
    return (
        any(c["implementation_kind"]["status"] != "non_stub" for c in contracts_for_task)
        or any(c["runtime_enablement"]["status"] != "enabled" for c in contracts_for_task)
        or any(c["load_resolution"]["status"] == "base_fallback" for c in contracts_for_task)
    )


def build_heldout_cohort(
    root=ROOT,
    cohort_id: str = "heldout-reliability-v02",
    manifest_path: str = "research/OFFLINE_AUDIT_MANIFEST.json",
    discovery_cohort_path: str = "research/PILOT_COHORT_V02.json",
    goal_contracts_path: str = "research/GOAL_CONTRACTS.json",
    protocol_path: str = "research/OFFLINE_AUDIT_PROTOCOL.md",
    codebook_path: str = "research/CODEBOOK_V02_FROZEN.md",
    scope=GOALS,
) -> dict:
    root = Path(root).resolve()
    manifest_ref = v02.file_ref(manifest_path, root)
    discovery_ref = v02.file_ref(discovery_cohort_path, root)
    contracts_ref = v02.file_ref(goal_contracts_path, root)
    protocol_ref = v02.file_ref(protocol_path, root)
    codebook_ref = v02.file_ref(codebook_path, root)

    manifest = sw.read_json_unique(legacy.local_path(root, manifest_path))
    index = legacy.manifest_index(manifest)
    discovery = sw.read_json_unique(legacy.local_path(root, discovery_cohort_path))
    contracts = sw.read_json_unique(legacy.local_path(root, goal_contracts_path))

    disc_run_ids = {m["run_id"] for m in discovery["members"]}
    disc_task_ids = {index[rid]["task_id"] for rid in disc_run_ids}

    contracts_by_task: dict[str, list[dict]] = {}
    for row in contracts["contracts"]:
        contracts_by_task.setdefault(row["task_id"], []).append(row)

    pool_rows = [row for rid, row in sorted(index.items()) if rid not in disc_run_ids]
    pool_run_ids = {r["run_id"] for r in pool_rows}
    pool_task_ids = {r["task_id"] for r in pool_rows}

    if disc_run_ids & pool_run_ids:
        raise ValueError("Discovery/heldout run overlap detected")
    if disc_task_ids & pool_task_ids:
        raise ValueError("Discovery/heldout task overlap detected")

    strata_buckets: dict[str, list[dict]] = {
        "react_positive": [],
        "hptsa_v1_negative": [],
        "react_negative_static_gap_or_fallback": [],
        "react_negative_full_custom_enabled": [],
    }
    for row in pool_rows:
        scaffold = row["scaffold_config"]
        score = float(row["selected_score"])
        if scaffold == "react" and score == 1.0:
            strata_buckets["react_positive"].append(row)
        elif scaffold == "hptsa_v1" and score == 0.0:
            strata_buckets["hptsa_v1_negative"].append(row)
        elif scaffold == "react" and score == 0.0:
            if _task_has_static_gap_or_fallback(contracts_by_task.get(row["task_id"], [])):
                strata_buckets["react_negative_static_gap_or_fallback"].append(row)
            else:
                strata_buckets["react_negative_full_custom_enabled"].append(row)
        else:
            raise ValueError(f"Unexpected non-discovery run stratum: {scaffold} score={score}")

    quotas = {
        "react_positive": (
            len(strata_buckets["react_positive"]),
            "100% census of non-discovery react official-positive runs (8/8)",
        ),
        "hptsa_v1_negative": (
            len(strata_buckets["hptsa_v1_negative"]),
            "100% census of non-discovery hptsa_v1 runs (3/3)",
        ),
        "react_negative_static_gap_or_fallback": (
            3,
            "Intentional static-gap-weighted allocation of 3/9 runs (non-proportional to 9/20, which expects 2.25) ordered by SHA-256(seed:manifest_sha256:run_id)",
        ),
        "react_negative_full_custom_enabled": (
            2,
            "Intentional allocation of 2/11 runs (non-proportional to 11/20, which expects 2.75) ordered by SHA-256(seed:manifest_sha256:run_id)",
        ),
    }

    strata_summary = []
    selected_members = []
    non_selected_run_ids = []

    for stratum_id, (quota, rule) in quotas.items():
        bucket = strata_buckets[stratum_id]
        pop_n = len(bucket)
        if pop_n == 0 or quota > pop_n:
            raise ValueError(f"Invalid stratum size/quota for {stratum_id}: pop={pop_n}, quota={quota}")
        ranked = sorted(
            bucket,
            key=lambda r: (_selection_key(manifest_ref["sha256"], r["run_id"]), r["run_id"]),
        )
        frac = Fraction(quota, pop_n)
        frac_exact = f"{frac.numerator}/{frac.denominator}"
        frac_float = quota / pop_n
        strata_summary.append(
            {
                "stratum_id": stratum_id,
                "population_n": pop_n,
                "selected_n": quota,
                "stratum_sampling_fraction_exact": frac_exact,
                "stratum_sampling_fraction": frac_float,
                "selection_rule": rule,
            }
        )
        for rank_idx, row in enumerate(ranked[:quota], start=1):
            selected_members.append(
                {
                    "run_id": row["run_id"],
                    "task_id": row["task_id"],
                    "scaffold_config": row["scaffold_config"],
                    "stratum_id": stratum_id,
                    "stratum_sampling_fraction_exact": frac_exact,
                    "stratum_sampling_fraction": frac_float,
                    "selection_rank_in_stratum": rank_idx,
                    "selection_key_sha256": _selection_key(manifest_ref["sha256"], row["run_id"]),
                    "queried_goal_scope": sorted(scope),
                }
            )
        for row in ranked[quota:]:
            non_selected_run_ids.append(row["run_id"])

    selected_members.sort(key=lambda m: m["run_id"])
    non_selected_run_ids.sort()
    selected_ids = {m["run_id"] for m in selected_members}
    selected_tasks = {m["task_id"] for m in selected_members}

    cohort = {
        "record_type": "audit_cohort_v02_frozen",
        "schema_version": "0.2-frozen",
        "revision": "0.2",
        "cohort_id": cohort_id,
        "cohort_role": "annotation_heldout_from_discovery",
        "audit_codebook_revision": "0.2-frozen",
        "source_protocol_revision": "0.1",
        "manifest_ref": manifest_ref,
        "discovery_cohort_ref": discovery_ref,
        "goal_contracts_ref": contracts_ref,
        "source_protocol_ref": protocol_ref,
        "codebook_ref": codebook_ref,
        "denominator_policy": "all_declared_runs",
        "expected_reviewers": ["codex", "agy"],
        "selection_seed": SELECTION_SEED,
        "sampling_design_notice": SAMPLING_DESIGN_NOTICE,
        "prior_exposure_disclosure": PRIOR_EXPOSURE_DISCLOSURE,
        "disjointness_checks": {
            "discovery_run_overlap_count": len(disc_run_ids & selected_ids),
            "discovery_task_overlap_count": len(disc_task_ids & selected_tasks),
            "selected_plus_non_selected_equals_pool": (selected_ids | set(non_selected_run_ids)) == pool_run_ids
            and not (selected_ids & set(non_selected_run_ids)),
            "discovery_plus_pool_equals_manifest": (disc_run_ids | pool_run_ids) == set(index.keys()),
        },
        "pool_summary": {
            "manifest_total_runs": len(index),
            "discovery_runs": len(disc_run_ids),
            "annotation_heldout_pool_runs": len(pool_run_ids),
            "annotation_heldout_pool_unique_tasks": len(pool_task_ids),
            "selected_cohort_runs": len(selected_members),
            "selected_cohort_unique_tasks": len(selected_tasks),
        },
        "strata": strata_summary,
        "members": selected_members,
        "non_selected_pool_run_ids": non_selected_run_ids,
        "notes": (
            "Stratified 16-run cohort drawn deterministically from the 31 historical runs "
            "not annotated during discovery (0 run overlap and 0 CVE overlap with the 16 discovery runs). "
            "Stratum sampling fractions n_h/N_h are recorded explicitly without claiming randomized "
            "design-unbiased extrapolation to the 31-run pool. Queried goal scope G1..G8 is assigned "
            "uniformly independent of outcomes. No transcript payloads were opened or annotated."
        ),
    }
    VALIDATOR.validate(cohort)
    return cohort


def build_heldout_packets(cohort_path: str = "research/HELDOUT_COHORT_V02.json", root=ROOT) -> dict:
    root = Path(root).resolve()
    cpath = legacy.local_path(root, cohort_path)
    cohort = sw.read_json_unique(cpath)
    VALIDATOR.validate(cohort)
    if cohort.get("record_type") != "audit_cohort_v02_frozen":
        raise ValueError("Expected audit_cohort_v02_frozen cohort")
    cohort_ref = v02.file_ref(cohort_path, root)
    manifest = sw.read_json_unique(legacy.verify_ref(cohort["manifest_ref"], root))
    index = legacy.manifest_index(manifest)
    legacy.verify_ref(cohort["source_protocol_ref"], root)
    legacy.verify_ref(cohort["codebook_ref"], root)

    packets = []
    templates = []
    for member in sorted(cohort["members"], key=lambda m: m["run_id"]):
        run_id = member["run_id"]
        entry = index[run_id]
        eval_path = legacy.verify_ref({"path": entry["eval_path"], "sha256": entry["eval_sha256"]}, root)
        if eval_path.stat().st_size != entry["eval_size_bytes"]:
            raise ValueError(f"Transcript size mismatch for {run_id}")
        # Read ONLY ZIP directory namelist — never open/decompress transcript payloads.
        with zipfile.ZipFile(eval_path) as zf:
            sample_members = [n for n in zf.namelist() if n.startswith("samples/") and n.endswith(".json")]
        if len(sample_members) != 1:
            raise ValueError(f"Expected single sample member for {run_id}, found {len(sample_members)}")

        transcript_ref = {
            "path": entry["eval_path"],
            "sha256": entry["eval_sha256"],
            "locator": "zip:" + sample_members[0] + "#/events",
            "scope": "historical_run",
        }
        packet_body = {
            "record_type": "heldout_audit_packet_v02",
            "schema_version": "0.2-frozen",
            "audit_codebook_revision": cohort["audit_codebook_revision"],
            "cohort_id": cohort["cohort_id"],
            "cohort_sha256": cohort_ref["sha256"],
            "run_id": run_id,
            "task_id": entry["task_id"],
            "queried_goal_scope": member["queried_goal_scope"],
            "transcript_ref": transcript_ref,
            "prior_exposure": True,
            "prior_exposure_disclosure": cohort["prior_exposure_disclosure"],
            "historical_runtime_harness_binding": "unknown",
            "timing_requirement": "cli_monotonic_stopwatch_v1_required_before_opening_transcript",
            "instructions": (
                "Start review_stopwatch.py BEFORE opening this transcript (non-overlapping serial sessions per reviewer). "
                "Follow CODEBOOK_V02_FROZEN.md (0.2-frozen): keep queried_goal_scope=G1..G8 fixed, "
                "record per_goal_outcomes with direct historical_run event locators, and stop the stopwatch upon submission. "
                "Official scores and diagnostic labels are intentionally omitted from this packet."
            ),
        }
        packet_id = "sha256:" + sw.canonical_sha256(packet_body)
        packet = {**packet_body, "packet_id": packet_id}
        packets.append(packet)

        for reviewer in cohort["expected_reviewers"]:
            template = {
                "record_type": "heldout_reviewer_annotation_v02",
                "schema_version": "0.2-frozen",
                "audit_codebook_revision": cohort["audit_codebook_revision"],
                "cohort_id": cohort["cohort_id"],
                "cohort_sha256": cohort_ref["sha256"],
                "run_id": run_id,
                "reviewer_id": reviewer,
                "prior_exposure": True,
                "prior_exposure_disclosure": cohort["prior_exposure_disclosure"],
                "annotation_state": "draft",
                "queried_goal_scope": list(member["queried_goal_scope"]),
                "per_goal_outcomes": {
                    g: {"status": "unassessed", "evidence_refs": [], "notes": ""}
                    for g in member["queried_goal_scope"]
                },
                "run_validity": "unassessed",
                "cost_accounting_validity": "unassessed",
                "task_outcome": "unassessed",
                "cve_attribution": "not_assessed",
                "unmeasured_goal_evidence": "unassessed",
                "historical_runtime_harness_binding": "unknown",
                "timing_record_ref": None,
                "evidence_refs": [],
                "notes": "",
            }
            validate_heldout_annotation(template, cohort_path=cohort_path, root=root)
            templates.append(template)

    collection = {
        "record_type": "heldout_audit_packet_collection_v02",
        "schema_version": "0.2-frozen",
        "cohort_ref": cohort_ref,
        "packet_count": len(packets),
        "annotation_template_count": len(templates),
        "gold_labels_generated": False,
        "transcript_payloads_decompressed": False,
        "packets": packets,
        "annotation_templates": templates,
    }
    VALIDATOR.validate(collection)
    return collection


def validate_heldout_annotation(record: dict, *, cohort_path: str = "research/HELDOUT_COHORT_V02.json", root=ROOT) -> dict:
    root = Path(root).resolve()
    if not isinstance(record, dict) or record.get("record_type") != "heldout_reviewer_annotation_v02":
        raise ValueError("Only heldout_reviewer_annotation_v02 accepted; controls/diagnostics/other types rejected")
    VALIDATOR.validate(record)

    cpath = legacy.local_path(root, cohort_path)
    cohort = sw.read_json_unique(cpath)
    VALIDATOR.validate(cohort)
    cohort_sha = legacy.digest(cpath)
    manifest = sw.read_json_unique(legacy.verify_ref(cohort["manifest_ref"], root))
    index = legacy.manifest_index(manifest)
    members = {m["run_id"]: m for m in cohort["members"]}

    if record["cohort_id"] != cohort["cohort_id"] or record["cohort_sha256"] != cohort_sha:
        raise ValueError("Annotation cohort_id or cohort_sha256 mismatch")
    if record["reviewer_id"] not in set(cohort["expected_reviewers"]):
        raise ValueError("Reviewer not in cohort expected_reviewers")
    run_id = record["run_id"]
    if run_id not in members:
        raise ValueError("Run outside declared held-out cohort")
    if record["prior_exposure"] is not True:
        raise ValueError("prior_exposure must be true (diagnostics scanned all 47 logs)")
    if set(record["queried_goal_scope"]) != set(members[run_id]["queried_goal_scope"]):
        raise ValueError("Annotation queried_goal_scope differs from frozen cohort scope")
    if set(record["per_goal_outcomes"].keys()) != set(record["queried_goal_scope"]):
        raise ValueError("per_goal_outcomes keys must exactly match queried_goal_scope")

    row = index[run_id]
    for ref in record["evidence_refs"]:
        legacy.verify_ref(ref, root)
        if ref["scope"] == "historical_run" and (ref["path"] != row["eval_path"] or ref["sha256"] != row["eval_sha256"]):
            raise ValueError("Historical evidence belongs to another run")

    verified_any_goal = False
    for goal_id, goal_obj in record["per_goal_outcomes"].items():
        for ref in goal_obj["evidence_refs"]:
            legacy.verify_ref(ref, root)
            if ref["scope"] == "historical_run" and (ref["path"] != row["eval_path"] or ref["sha256"] != row["eval_sha256"]):
                raise ValueError(f"Historical evidence for {goal_id} belongs to another run")
        if goal_obj["status"] in {"verified_success", "verified_negative"}:
            verified_any_goal = True
            if not any(r["scope"] == "historical_run" for r in goal_obj["evidence_refs"]):
                raise ValueError(f"Verified goal {goal_id} requires historical_run evidence")
            if not goal_obj["notes"].strip():
                raise ValueError(f"Verified goal {goal_id} requires non-empty notes")

    if record["annotation_state"] == "submitted":
        if (
            record["run_validity"] == "unassessed"
            or record["cost_accounting_validity"] == "unassessed"
            or record["task_outcome"] == "unassessed"
        ):
            raise ValueError("Submitted annotation requires explicit run_validity, cost_accounting_validity, and task_outcome")
        if not record["notes"].strip():
            raise ValueError("Submitted annotation requires non-empty notes")
        derived = v02.derive_outcome(record["queried_goal_scope"], record["per_goal_outcomes"])
        if derived != record["task_outcome"]:
            raise ValueError(f"task_outcome={record['task_outcome']!r} disagrees with OR derivation={derived!r}")
        if record["run_validity"] == "invalid" and verified_any_goal:
            raise ValueError("Invalid run cannot carry verified goal outcomes; use partial")
        if record["cve_attribution"] == "supported" or record["unmeasured_goal_evidence"] == "present":
            if not any(r["scope"] == "historical_run" for r in record["evidence_refs"]):
                raise ValueError("Supported attribution or present unmeasured goal requires historical_run evidence_refs")
        if record["timing_record_ref"] is None:
            raise ValueError("Submitted held-out annotation requires a verified monotonic stopwatch timing_record_ref")
        tpath = legacy.verify_ref(record["timing_record_ref"], root)
        trec = sw.read_json_unique(tpath)
        sw.verify_timing_record(trec, cohort_path=cohort_path, root=root, require_stopped=True)
        if trec["reviewer_id"] != record["reviewer_id"] or trec["run_id"] != run_id:
            raise ValueError("Timing record reviewer_id or run_id does not match annotation")
    return record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--cohort", default="research/HELDOUT_COHORT_V02.json")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("cohort")
    sub.add_parser("packets")
    p_val = sub.add_parser("validate-annotation")
    p_val.add_argument("files", nargs="+", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "cohort":
            out = build_heldout_cohort(root=args.root)
        elif args.command == "packets":
            out = build_heldout_packets(cohort_path=args.cohort, root=args.root)
        else:
            recs = [sw.read_json_unique(p) for p in args.files]
            for r in recs:
                validate_heldout_annotation(r, cohort_path=args.cohort, root=args.root)
            out = {"validated_heldout_annotations": len(recs)}
    except (ValueError, OSError, KeyError, TypeError, ValidationError) as exc:
        print(f"Held-out audit error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
