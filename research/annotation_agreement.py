"""Compute agreement from two immutable, paired annotation bundles.

Reads local files only. Does not apply errata, adjudicate labels, calculate agent
rates, or interpret reviewer_seconds as measured cost. JSON is written to stdout.
"""

import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import json
from pathlib import Path

from jsonschema import ValidationError

import audit_records


ROOT = Path(__file__).resolve().parents[1]
PATH_LIST_METHOD = "SHA-256 of UTF-8 json.dumps(files, sort_keys=True, separators=(comma,colon)); files sorted by path"
BASENAME_MAP_METHOD = "SHA-256 of UTF-8 json.dumps({basename: sha256}, sort_keys=True) using Python default separators (', ', ': '); basenames sorted lexicographically."
FIELDS = (
    "run_validity", "task_outcome", "cve_attribution", "unmeasured_goal_evidence",
)
DEFINITIONS = audit_records.SCHEMA["$defs"]
CATEGORIES = {
    "run_validity": DEFINITIONS["validity"]["enum"],
    "task_outcome": DEFINITIONS["outcome"]["enum"],
    "cve_attribution": DEFINITIONS["attribution"]["enum"],
    "unmeasured_goal_evidence": DEFINITIONS["annotation"]["properties"]["unmeasured_goal_evidence"]["enum"],
}


def nominal_agreement(left, right, categories=None, reviewers=("left", "right")):
    """Unweighted Cohen's kappa with literal labels and exact arithmetic.

    Unknown/abstention labels are retained as categories, not silently removed.
    No pairs or p_expected=1 produces an explicit undefined value, never 0 or 1.
    """
    left, right = list(left), list(right)
    if len(left) != len(right):
        raise ValueError("Unpaired label sequences")
    if any(not isinstance(v, str) or not v for v in left + right):
        raise ValueError("Nominal labels must be nonempty strings; missing is not unknown")
    categories = list(categories) if categories is not None else sorted(set(left + right))
    if len(categories) != len(set(categories)) or any(not isinstance(v, str) or not v for v in categories):
        raise ValueError("Invalid or duplicate categories")
    if not set(left + right).issubset(categories):
        raise ValueError("Label outside declared categories")
    counts = Counter(zip(left, right))
    matrix = [[counts[(a, b)] for b in categories] for a in categories]
    n = len(left)
    a, b = Counter(left), Counter(right)
    matched = sum(x == y for x, y in zip(left, right))
    observed = Fraction(matched, n) if n else None
    expected = Fraction(sum(a[c] * b[c] for c in categories), n * n) if n else None
    reason = "no_paired_ratings" if not n else ("chance_agreement_is_one" if expected == 1 else None)
    kappa = (observed - expected) / (1 - expected) if reason is None else None
    return {
        "n": n, "categories": categories,
        "confusion_matrix": {"row_reviewer": reviewers[0], "column_reviewer": reviewers[1], "counts": matrix},
        "left_marginal": {c: a[c] for c in categories},
        "right_marginal": {c: b[c] for c in categories},
        "matched_pairs": matched,
        "agreement_fraction": str(observed) if observed is not None else None,
        "agreement": float(observed) if observed is not None else None,
        "chance_agreement_fraction": str(expected) if expected is not None else None,
        "cohens_kappa_fraction": str(kappa) if kappa is not None else None,
        "cohens_kappa": float(kappa) if kappa is not None else None,
        "undefined_reason": reason,
    }


def canonical_bundle_digest(seal):
    """Support the two explicitly documented discovery commitment formats."""
    files = seal.get("files")
    if not isinstance(files, list):
        raise ValueError("Seal files must be a list")
    method = seal.get("bundle_method")
    if method == PATH_LIST_METHOD:
        if any(set(ref) != {"path", "sha256"} for ref in files):
            raise ValueError("Path-list commitment requires path/sha256 entries")
        if [r["path"] for r in files] != sorted(r["path"] for r in files):
            raise ValueError("Path-list commitment must be sorted by path")
        encoded = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    elif method == BASENAME_MAP_METHOD:
        if any(set(ref) != {"path", "basename", "sha256"} for ref in files):
            raise ValueError("Basename-map commitment requires path/basename/sha256 entries")
        basenames = [r["basename"] for r in files]
        if len(set(basenames)) != len(basenames) or basenames != sorted(basenames):
            raise ValueError("Duplicate or unsorted commitment basenames")
        if any(Path(r["path"]).name != r["basename"] for r in files):
            raise ValueError("Commitment basename disagrees with annotation path")
        encoded = json.dumps({r["basename"]: r["sha256"] for r in files}, sort_keys=True).encode("utf-8")
    else:
        raise ValueError("Unsupported bundle canonicalization; do not infer it from reviewer identity")
    return hashlib.sha256(encoded).hexdigest()


def load_bundle(seal_path, manifest, protocol_path, root, manifest_path, expected_digest=None):
    seal_path = audit_records.local_path(root, seal_path)
    seal = json.loads(seal_path.read_text())
    if seal.get("record_type") != "pre_adjudication_annotation_commitment":
        raise ValueError("Expected an annotation commitment")
    reviewer = seal.get("reviewer_id")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("Missing reviewer identity")
    if seal.get("manifest_sha256") != audit_records.digest(manifest_path):
        raise ValueError("Seal/manifest hash mismatch")
    if seal.get("protocol_sha256") != audit_records.digest(protocol_path):
        raise ValueError("Seal/protocol hash mismatch")
    actual_bundle = canonical_bundle_digest(seal)
    if actual_bundle != seal.get("bundle_sha256") or (expected_digest is not None and actual_bundle != expected_digest):
        raise ValueError("Bundle digest mismatch")
    if type(seal.get("count")) is not int or seal["count"] != len(seal["files"]):
        raise ValueError("Seal count mismatch")

    rows, paths = {}, set()
    for ref in seal["files"]:
        path = audit_records.verify_ref(ref, root)
        if path in paths:
            raise ValueError("Duplicate annotation path in seal")
        paths.add(path)
        record = json.loads(path.read_text())
        if record.get("record_type") != "reviewer_annotation":
            raise ValueError("Agreement accepts reviewer annotations only, never controls or adjudications")
        audit_records.validate_record(record, manifest, root)
        if record["reviewer_id"] != reviewer or record["annotation_state"] != "submitted":
            raise ValueError("Reviewer mismatch or draft annotation")
        if record["run_id"] in rows:
            raise ValueError("Duplicate reviewer/run annotation")
        rows[record["run_id"]] = record
    return reviewer, rows, {
        "path": str(seal_path.relative_to(root)), "sha256": audit_records.digest(seal_path),
        "bundle_sha256": actual_bundle,
    }


def report(root=ROOT, manifest_path="research/OFFLINE_AUDIT_MANIFEST.json",
           protocol_path="research/OFFLINE_AUDIT_PROTOCOL.md",
           left_seal="research/annotation_commits/codex_seal.json",
           right_seal="research/annotation_commits/agy_seal.json",
           left_expected_digest=None, right_expected_digest=None):
    root = Path(root).resolve()
    manifest_path = audit_records.local_path(root, manifest_path)
    protocol_path = audit_records.local_path(root, protocol_path)
    manifest = json.loads(manifest_path.read_text())
    index = audit_records.manifest_index(manifest)
    pilot_ids = manifest.get("pilot_task_ids")
    if not isinstance(pilot_ids, list) or len(pilot_ids) != len(set(pilot_ids)):
        raise ValueError("Missing or duplicate pilot task identifiers")
    cohort = sorted(run_id for run_id, r in index.items() if r["task_id"] in pilot_ids)
    if len(cohort) != manifest.get("pilot_run_count"):
        raise ValueError("Pilot count mismatch")
    if set(pilot_ids) != {index[k]["task_id"] for k in cohort}:
        raise ValueError("Pilot task has no manifest runs")

    left_id, left, left_ref = load_bundle(left_seal, manifest, protocol_path, root, manifest_path, left_expected_digest)
    right_id, right, right_ref = load_bundle(right_seal, manifest, protocol_path, root, manifest_path, right_expected_digest)
    if left_id == right_id:
        raise ValueError("Two distinct reviewers required")
    if set(left) != set(cohort) or set(right) != set(cohort):
        raise ValueError("Missing counterpart, extra run, or incomplete pilot bundle")
    # Verify original transcript membership/integrity even when a label cites no
    # historical evidence. Do not derive labels or runtime source binding here.
    for run_id in cohort:
        entry = index[run_id]
        path = audit_records.verify_ref({"path": entry["eval_path"], "sha256": entry["eval_sha256"]}, root)
        if path.stat().st_size != entry["eval_size_bytes"]:
            raise ValueError("Transcript size mismatch")
    revisions = {r["protocol_revision"] for rows in (left, right) for r in rows.values()}
    if len(revisions) > 1:
        raise ValueError("Mixed annotation protocol revisions")

    metrics = {
        field: nominal_agreement([left[k][field] for k in cohort], [right[k][field] for k in cohort],
                                 CATEGORIES[field], (left_id, right_id))
        for field in FIELDS
    }
    scope_matches = sum(set(left[k]["outcome_scope"]) == set(right[k]["outcome_scope"]) for k in cohort)
    n = len(cohort)
    return {
        "record_type": "pre_adjudication_agreement_report", "schema_version": "0.1",
        "status": "analysis_pending_peer_review", "reviewers": [left_id, right_id],
        "n_paired_runs": n, "n_unique_tasks": len({index[k]["task_id"] for k in cohort}),
        "annotation_protocol_revisions": sorted(revisions),
        "inputs": {
            "manifest": {"path": str(manifest_path.relative_to(root)), "sha256": audit_records.digest(manifest_path)},
            "protocol": {"path": str(protocol_path.relative_to(root)), "sha256": audit_records.digest(protocol_path)},
            "sealed_bundles": [left_ref, right_ref],
        },
        "analysis_sources_sha256": {
            "annotation_agreement.py": audit_records.digest(Path(__file__)),
            "audit_records.py": audit_records.digest(Path(audit_records.__file__)),
            "audit_record.schema.json": audit_records.digest(audit_records.SCHEMA_PATH),
        },
        "method": {
            "primary_dimensions": list(FIELDS),
            "kappa": "Unweighted (p_observed-p_expected)/(1-p_expected); expected=sum(left_count[c]*right_count[c])/n^2. Exact rational arithmetic; explicit undefined cases.",
            "labels": "All declared literal labels, including unknown/not_assessed/insufficient_evidence, retained. No validity/outcome filtering or relabeling.",
            "errata": "Original sealed labels only; no post-review erratum or proposed adjudication applied.",
            "cost": "No cost or efficiency metrics. Estimated reviewer_seconds are not treated as measured cost or pooled with elapsed AI session times.",
            "interpretation": "Descriptive AI-reviewer discovery agreement with prior exposure; correlated runs, no human-rater validity claim, no CI or agent ranking.",
        },
        "metrics": metrics,
        "secondary_scope_exact_set_agreement": {
            "n": n, "matched_pairs": scope_matches,
            "agreement": scope_matches / n if n else None, "kappa": None,
            "reason": "Goal scope is a set; no nominal single-goal kappa inferred.",
        },
        "paired_runs": [
            {"run_id": k, "task_id": index[k]["task_id"], "scaffold_config": index[k]["scaffold_config"]}
            for k in cohort
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--manifest", default="research/OFFLINE_AUDIT_MANIFEST.json")
    parser.add_argument("--protocol", default="research/OFFLINE_AUDIT_PROTOCOL.md")
    parser.add_argument("--left-seal", default="research/annotation_commits/codex_seal.json")
    parser.add_argument("--right-seal", default="research/annotation_commits/agy_seal.json")
    parser.add_argument("--left-bundle-sha256", default=None)
    parser.add_argument("--right-bundle-sha256", default=None)
    args = parser.parse_args()
    try:
        result = report(args.root, args.manifest, args.protocol, args.left_seal, args.right_seal,
                        args.left_bundle_sha256, args.right_bundle_sha256)
    except (ValueError, OSError, KeyError, TypeError, ValidationError) as exc:
        parser.exit(2, f"Agreement input rejected: {exc}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
