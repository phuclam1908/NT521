"""Agreement from the two sealed frozen-cohort originals; no adjudication.

Reads local files, verifies published commitments, and preserves literal labels.
Does not decode logs, change annotations, construct consensus, or score policies.
"""

import argparse
import json
from pathlib import Path

from jsonschema import ValidationError

import annotation_agreement as nominal
import audit_records as legacy
import heldout_audit as heldout
import review_stopwatch as stopwatch


ROOT = Path(__file__).resolve().parents[1]
COHORT = "research/HELDOUT_COHORT_V02.json"
FREEZE = "research/HELDOUT_FREEZE_COMMITMENT.json"
FREEZE_DIGEST = "53a26189f5835dd782ee6f669525e0135abe48c49e028dea962d0ff51a251776"
LEFT_SEAL = "research/heldout_annotation_commits/codex_seal.json"
RIGHT_SEAL = "research/heldout_commits/agy_heldout_seal.json"
LEFT_DIGEST = "67b59f6dfd5d61cb31cb764ddfa50cf68266cdd0460fc791eb9948ce8187e8c6"
RIGHT_DIGEST = "cfd2f6181dae8499b6551b64215d2fe6811e8c177a03a0f10b3c3e125ff6089f"
FIELDS = (*nominal.FIELDS, "cost_accounting_validity")
DEFS = heldout.SCHEMA["$defs"]
CATEGORIES = {field: DEFS["reviewer_annotation"]["properties"][field]["enum"] for field in FIELDS}
GOAL_CATEGORIES = DEFS["goal"]["properties"]["status"]["enum"]
SECTIONS = ("annotation_files", "timing_files", "substantive_draft_files", "supporting_files")


def file_ref(path, root):
    path = legacy.local_path(root, path)
    return {"path": str(path.relative_to(root)), "sha256": legacy.digest(path)}


def verify_ref(ref, root):
    path = legacy.verify_ref(ref, root)
    if "byte_size" in ref and (type(ref["byte_size"]) is not int or path.stat().st_size != ref["byte_size"]):
        raise ValueError("Committed byte size mismatch")
    return path


def frozen_context(root=ROOT, expected_digest=FREEZE_DIGEST):
    root = Path(root).resolve()
    freeze = stopwatch.read_json_unique(legacy.local_path(root, FREEZE))
    claimed = freeze.get("commitment_sha256")
    payload = {k: v for k, v in freeze.items() if k != "commitment_sha256"}
    if not expected_digest or stopwatch.canonical_sha256(payload) != claimed or claimed != expected_digest:
        raise ValueError("Published freeze commitment mismatch")
    refs = freeze.get("files", [])
    paths = [ref["path"] for ref in refs]
    if not refs or paths != sorted(set(paths)):
        raise ValueError("Duplicate or unsorted frozen input paths")
    for ref in refs:
        verify_ref(ref, root)
    cohort_path = legacy.local_path(root, COHORT)
    cohort = stopwatch.read_json_unique(cohort_path)
    heldout.VALIDATOR.validate(cohort)
    if cohort.get("record_type") != "audit_cohort_v02_frozen":
        raise ValueError("Expected frozen cohort")
    members = {row["run_id"]: row for row in cohort["members"]}
    if len(members) != len(cohort["members"]) or len(members) != freeze["n_declared"]:
        raise ValueError("Duplicate member or frozen cohort cardinality mismatch")
    if cohort["cohort_id"] != freeze["cohort_id"]:
        raise ValueError("Freeze/cohort identity mismatch")
    return root, freeze, cohort, members


def load_bundle(seal_path, expected_digest, context):
    root, freeze, cohort, members = context
    seal_path = legacy.local_path(root, seal_path)
    seal = stopwatch.read_json_unique(seal_path)
    if seal.get("record_type") != "heldout_reviewer_bundle_commitment_v1":
        raise ValueError("Expected held-out annotation bundle commitment")
    payload = {k: v for k, v in seal.items() if k != "bundle_sha256"}
    actual = stopwatch.canonical_sha256(payload)
    if not expected_digest or actual != expected_digest or actual != seal.get("bundle_sha256"):
        raise ValueError("Published annotation bundle digest mismatch")
    reviewer = seal.get("reviewer_id")
    if reviewer not in cohort["expected_reviewers"] or seal.get("cohort_id") != cohort["cohort_id"]:
        raise ValueError("Seal reviewer/cohort mismatch")
    if seal.get("audit_codebook_revision") != cohort["audit_codebook_revision"]:
        raise ValueError("Seal codebook revision mismatch")
    for key, expected_ref in (("cohort_ref", file_ref(COHORT, root)),
                              ("codebook_ref", cohort["codebook_ref"]),
                              ("freeze_commitment_ref", file_ref(FREEZE, root))):
        ref = seal.get(key)
        if not ref or any(ref.get(k) != expected_ref[k] for k in ("path", "sha256")):
            raise ValueError("Seal/frozen input reference mismatch")
        verify_ref(ref, root)

    # Both published seals hash their whole object with only the digest omitted.
    # Their file-list layouts differ; choose by explicit keys, never reviewer ID.
    flat = "files" in seal
    sectioned = any(key in seal for key in SECTIONS)
    if flat == sectioned:
        raise ValueError("Ambiguous or unsupported seal file-list layout")
    grouped = {}
    if flat:
        grouped["flat"] = seal["files"]
        count_keys = ("annotation_count", "timing_count")
    else:
        if not all(key in seal for key in SECTIONS):
            raise ValueError("Incomplete sectioned seal layout")
        grouped = {key: seal[key] for key in SECTIONS}
        count_keys = ("n_submitted_annotations", "n_stopped_timers")
    for key in count_keys:
        if type(seal.get(key)) is not int or seal[key] != len(members):
            raise ValueError("Committed annotation/timing count mismatch")

    rows, annotation_refs, timers = {}, {}, {}
    seen_paths = set()
    for section, refs in grouped.items():
        if not isinstance(refs, list):
            raise ValueError("Seal file group must be a list")
        paths = [r["path"] for r in refs]
        if paths != sorted(set(paths)):
            raise ValueError("Duplicate or unsorted committed paths")
        for ref in refs:
            path = verify_ref(ref, root)
            if path in seen_paths:
                raise ValueError("Duplicate committed file path")
            seen_paths.add(path)
            if section in {"supporting_files", "substantive_draft_files"}:
                continue
            record = stopwatch.read_json_unique(path)
            kind = record.get("record_type")
            if kind == "heldout_reviewer_annotation_v02" and section in {"flat", "annotation_files"}:
                heldout.validate_heldout_annotation(record, root=root)
                if record["annotation_state"] != "submitted" or record["reviewer_id"] != reviewer:
                    raise ValueError("Draft annotation or reviewer mismatch")
                run_id = record["run_id"]
                if run_id in rows or run_id not in members:
                    raise ValueError("Duplicate annotation run or run outside cohort")
                rows[run_id] = record
                annotation_refs[run_id] = file_ref(path, root)
            elif kind == "review_stopwatch_record_v1" and section in {"flat", "timing_files"}:
                stopwatch.verify_timing_record(record, cohort_path=COHORT, root=root)
                if record["reviewer_id"] != reviewer or record["run_id"] in timers:
                    raise ValueError("Timer reviewer mismatch or duplicate run")
                timers[record["run_id"]] = (record, file_ref(path, root))
            else:
                raise ValueError("Unsupported bundle record: controls/consensus cannot replace annotations/timers")
    if set(rows) != set(members) or set(timers) != set(members):
        raise ValueError("Missing counterpart or incomplete annotation/timing cohort")
    for run_id, annotation in rows.items():
        if annotation["timing_record_ref"] != timers[run_id][1]:
            raise ValueError("Annotation timing reference differs from committed timer")
    costs = stopwatch.summarize_measured_costs([t[0] for t in timers.values()], cohort_path=COHORT, root=root)
    if "timing_summary" in seal and seal["timing_summary"] != costs:
        raise ValueError("Committed timing summary does not reproduce")
    return reviewer, rows, annotation_refs, {
        **file_ref(seal_path, root), "bundle_sha256": actual,
        "committed_files_verified": len(seen_paths),
        "declared_timing_deviations": seal.get("timing_deviations", []),
        "measured_interval_summary": costs,
    }


def report(root=ROOT, left_seal=LEFT_SEAL, right_seal=RIGHT_SEAL,
           left_digest=LEFT_DIGEST, right_digest=RIGHT_DIGEST, freeze_digest=FREEZE_DIGEST):
    context = frozen_context(root, freeze_digest)
    root, freeze, cohort, members = context
    left_id, left, left_refs, left_input = load_bundle(left_seal, left_digest, context)
    right_id, right, right_refs, right_input = load_bundle(right_seal, right_digest, context)
    if left_id == right_id or {left_id, right_id} != set(cohort["expected_reviewers"]):
        raise ValueError("Exactly the two distinct frozen reviewers required")
    manifest = stopwatch.read_json_unique(verify_ref(cohort["manifest_ref"], root))
    index = legacy.manifest_index(manifest)
    runs = sorted(members)
    for run_id in runs:
        entry = index[run_id]
        path = verify_ref({"path": entry["eval_path"], "sha256": entry["eval_sha256"]}, root)
        if path.stat().st_size != entry["eval_size_bytes"]:
            raise ValueError("Original transcript size mismatch")
    reviewers = (left_id, right_id)
    metrics = {field: nominal.nominal_agreement(
        [left[k][field] for k in runs], [right[k][field] for k in runs], CATEGORIES[field], reviewers,
    ) for field in FIELDS}
    goals = sorted(next(iter(members.values()))["queried_goal_scope"])
    per_goal = {goal: nominal.nominal_agreement(
        [left[k]["per_goal_outcomes"][goal]["status"] for k in runs],
        [right[k]["per_goal_outcomes"][goal]["status"] for k in runs], GOAL_CATEGORIES, reviewers,
    ) for goal in goals}
    pairs = []
    for run_id in runs:
        field_diffs = [f for f in FIELDS if left[run_id][f] != right[run_id][f]]
        goal_diffs = [g for g in goals if left[run_id]["per_goal_outcomes"][g]["status"] != right[run_id]["per_goal_outcomes"][g]["status"]]
        pairs.append({
            "run_id": run_id, "task_id": index[run_id]["task_id"],
            "scaffold_config": index[run_id]["scaffold_config"],
            "annotation_refs": {left_id: left_refs[run_id], right_id: right_refs[run_id]},
            "field_disagreements": field_diffs, "per_goal_status_disagreements": goal_diffs,
            "originals": {rid: {"labels": {f: rows[run_id][f] for f in FIELDS},
                                  "per_goal_statuses": {g: rows[run_id]["per_goal_outcomes"][g]["status"] for g in goals}}
                          for rid, rows in ((left_id, left), (right_id, right))},
        })
    scope_matches = sum(set(left[k]["queried_goal_scope"]) == set(right[k]["queried_goal_scope"]) for k in runs)
    return {
        "record_type": "heldout_pre_adjudication_agreement_report_v1",
        "status": "in_review", "reviewers": list(reviewers),
        "cohort_id": cohort["cohort_id"], "audit_codebook_revision": cohort["audit_codebook_revision"],
        "n_paired_runs": len(runs), "n_unique_tasks": len({index[k]["task_id"] for k in runs}),
        "inputs": {"freeze_commitment": {**file_ref(FREEZE, root), "commitment_sha256": freeze["commitment_sha256"]},
                   "cohort": file_ref(COHORT, root), "sealed_bundles": [left_input, right_input]},
        "analysis_sources": [file_ref(p, root) for p in (Path(__file__), Path(nominal.__file__), Path(heldout.__file__), Path(stopwatch.__file__))],
        "method": {
            "labels": "Literal sealed originals; unknown, unassessed and insufficient_evidence retained. No relabeling, consensus, validity filtering or outcome-selected denominator.",
            "kappa": "Unweighted Cohen kappa with exact fractions; p_expected=1 is explicitly undefined.",
            "scope": "Fixed queried scope reported separately as set equality; each per-goal status has its own nominal table. No pooled-goal independence or confidence interval claim.",
            "cost": "Unadjusted verified monotonic AI session intervals, including interruptions/IO/context overhead. Declared post-stop serialization repair remains a limitation to complete-effort interpretation. No human-effort comparison, efficiency ratio or policy evaluation.",
            "interpretation": "Descriptive agreement of two AI reviewers after diagnostic exposure; finite annotation-held-out cohort, not unseen prospective validation or calibrated gold.",
            "evidence_validation": "File hashes and bindings verified; locator bounds and evidence semantics require the separate peer-review audit.",
        },
        "metrics": metrics, "per_goal_status_agreement": per_goal,
        "queried_scope_set_agreement": {"n": len(runs), "matched_pairs": scope_matches},
        "n_pairs_with_field_disagreement": sum(bool(p["field_disagreements"]) for p in pairs),
        "n_pairs_with_goal_status_disagreement": sum(bool(p["per_goal_status_disagreements"]) for p in pairs),
        "completed_adjudications_created": 0, "paired_runs": pairs,
    }


def worksheet(agreement, root=ROOT):
    root = Path(root).resolve()
    rows = []
    for pair in agreement["paired_runs"]:
        rows.append({**pair, "workflow_state": "pending_independent_evidence_review",
                     "rationales": {reviewer: {
                         "notes": (annotation := stopwatch.read_json_unique(verify_ref(ref, root)))["notes"],
                         "evidence_refs": annotation["evidence_refs"],
                         "per_goal_outcomes": annotation["per_goal_outcomes"],
                     } for reviewer, ref in pair["annotation_refs"].items()}})
    return {"record_type": "heldout_adjudication_worksheet_v1", "status": "discussion_only_no_consensus",
            "cohort_id": agreement["cohort_id"], "n_pairs": len(rows),
            "policy": "Preserve both originals. This worksheet contains no proposed decisions, approvals, completed adjudications or policy-efficacy results.",
            "sealed_inputs": agreement["inputs"], "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--left-seal", default=LEFT_SEAL)
    parser.add_argument("--right-seal", default=RIGHT_SEAL)
    parser.add_argument("--left-bundle-sha256", default=LEFT_DIGEST)
    parser.add_argument("--right-bundle-sha256", default=RIGHT_DIGEST)
    parser.add_argument("--freeze-sha256", default=FREEZE_DIGEST)
    parser.add_argument("--worksheet", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = report(args.root, args.left_seal, args.right_seal, args.left_bundle_sha256,
                        args.right_bundle_sha256, args.freeze_sha256)
        if args.worksheet:
            result = worksheet(result, args.root)
    except (ValueError, OSError, KeyError, TypeError, ValidationError) as exc:
        parser.exit(2, f"Held-out agreement input rejected: {exc}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
