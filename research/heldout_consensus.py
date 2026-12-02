"""Strict consensus integration outside the immutable frozen annotation files.

No decisions are inferred from agreement or created on import. Pending proposals
must be supplied explicitly. Complete records require both exact-hash approvals.
"""

import copy
from collections import Counter, defaultdict
import json
from pathlib import Path
import re

from jsonschema import Draft202012Validator

import audit_records as legacy
import audit_v02 as v02
import heldout_agreement as agreement
import review_stopwatch as stopwatch


ROOT = agreement.ROOT
SCHEMA_PATH = Path(__file__).parent / "schemas/heldout_consensus.schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text())
VALIDATOR = Draft202012Validator(SCHEMA)
VALIDATOR.check_schema(SCHEMA)
AGREEMENT_MANIFEST = "research/HELDOUT_AGREEMENT_MANIFEST.json"
AGREEMENT_MANIFEST_DIGEST = "58ae66049bfa97aeacf836b35d25291c05d301cf2843697ec101b31e0309b803"


class Context:
    def __init__(self, root=ROOT, *, synthetic_control=False):
        self.root = Path(root).resolve()
        self.synthetic_control = synthetic_control
        frozen = agreement.frozen_context(self.root)
        self.freeze, self.cohort, self.members = frozen[1:]
        self.path = legacy.local_path(self.root, agreement.COHORT)
        self.sha256 = legacy.digest(self.path)
        self.manifest = stopwatch.read_json_unique(legacy.verify_ref(self.cohort["manifest_ref"], self.root))
        self.index = legacy.manifest_index(self.manifest)
        self.bundle_inputs, self.source_refs, self.annotations = {}, {}, {}
        for path, digest in ((agreement.LEFT_SEAL, agreement.LEFT_DIGEST),
                             (agreement.RIGHT_SEAL, agreement.RIGHT_DIGEST)):
            who, records, refs, meta = agreement.load_bundle(path, digest, frozen)
            self.bundle_inputs[who], self.source_refs[who], self.annotations[who] = meta, refs, records
        manifest = stopwatch.read_json_unique(self.root / AGREEMENT_MANIFEST)
        body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
        if stopwatch.canonical_sha256(body) != AGREEMENT_MANIFEST_DIGEST or manifest.get("manifest_sha256") != AGREEMENT_MANIFEST_DIGEST:
            raise ValueError("Published agreement manifest mismatch")
        for ref in manifest["files"]:
            agreement.verify_ref(ref, self.root)
        self._proposal_cache = {}

    def expected_annotation_refs(self, run_id):
        return [{"reviewer_id": who, **self.source_refs[who][run_id]} for who in sorted(self.source_refs)]


def _check_annotation_refs(refs, run_id, ctx):
    if sorted(refs, key=lambda r: r["reviewer_id"]) != ctx.expected_annotation_refs(run_id):
        raise ValueError("Source annotations must be the two exact sealed originals for this run")
    for ref in refs:
        agreement.verify_ref(ref, ctx.root)


def _check_evidence(refs, run_id, ctx):
    row = ctx.index[run_id]
    for ref in refs:
        agreement.verify_ref(ref, ctx.root)
        if ref["scope"] == "historical_run" and (ref["path"] != row["eval_path"] or ref["sha256"] != row["eval_sha256"]):
            raise ValueError("Historical evidence belongs to another run")
        if not ref["locator"].strip():
            raise ValueError("Evidence locator must be nonblank")


def read_proposals(path, ctx):
    path = legacy.local_path(ctx.root, path)
    digest = legacy.digest(path)
    key = (path, digest)
    if key in ctx._proposal_cache:
        return ctx._proposal_cache[key]
    collection = stopwatch.read_json_unique(path)
    VALIDATOR.validate(collection)
    if collection.get("record_type") != "heldout_adjudication_proposal_collection_v1":
        raise ValueError("Expected explicit held-out proposal collection")
    if collection["synthetic_control"] is not ctx.synthetic_control:
        raise ValueError("Synthetic controls and production proposals must remain separate")
    if collection["cohort_ref"] != agreement.file_ref(ctx.path, ctx.root):
        raise ValueError("Proposal collection cohort reference mismatch")
    seen = set()
    for proposal in collection["proposals"]:
        run_id = proposal["run_id"]
        if run_id in seen or run_id not in ctx.members:
            raise ValueError("Duplicate or out-of-cohort proposal")
        seen.add(run_id)
        _check_annotation_refs(proposal["annotation_refs"], run_id, ctx)
        _check_evidence(proposal["evidence_refs"], run_id, ctx)
        if not proposal["rationale"].strip():
            raise ValueError("Proposal rationale must be nonblank")
    if seen != set(ctx.members):
        raise ValueError("Proposal collection must cover the full frozen cohort")
    ctx._proposal_cache[key] = collection
    return collection


def compose_decision(proposal, source_ref, ctx):
    resolution = copy.deepcopy(proposal["proposed_resolution"])
    return {
        "run_id": proposal["run_id"], "cohort_id": ctx.cohort["cohort_id"],
        "cohort_sha256": ctx.sha256, "audit_codebook_revision": ctx.cohort["audit_codebook_revision"],
        **resolution, "historical_runtime_harness_binding": "unknown",
        "annotation_refs": sorted(copy.deepcopy(proposal["annotation_refs"]), key=lambda r: r["reviewer_id"]),
        "source_proposal_ref": dict(source_ref), "notes": proposal["rationale"],
    }


def _source_proposal(decision, ctx):
    ref = decision["source_proposal_ref"]
    path = agreement.verify_ref(ref, ctx.root)
    match = re.fullmatch(r"/proposals/(\d+)", ref["locator"])
    if ref["scope"] != "reviewer_inference" or not match:
        raise ValueError("Source proposal locator must be /proposals/<index> with reviewer_inference scope")
    collection = read_proposals(path, ctx)
    index = int(match[1])
    if index >= len(collection["proposals"]):
        raise ValueError("Source proposal locator out of bounds")
    proposal = collection["proposals"][index]
    if compose_decision(proposal, ref, ctx) != decision:
        raise ValueError("Decision does not exactly match its referenced proposal")
    return proposal


def validate_run(record, ctx):
    VALIDATOR.validate(record)
    if record.get("record_type") != "audit_run_v02":
        raise ValueError("Only explicit consensus audit records accepted")
    decision = record["decision"]
    run_id = decision["run_id"]
    if run_id not in ctx.members:
        raise ValueError("Decision run outside frozen cohort")
    if (decision["cohort_id"] != ctx.cohort["cohort_id"] or decision["cohort_sha256"] != ctx.sha256
            or decision["audit_codebook_revision"] != ctx.cohort["audit_codebook_revision"]):
        raise ValueError("Decision/cohort binding mismatch")
    if set(decision["queried_goal_scope"]) != set(ctx.members[run_id]["queried_goal_scope"]):
        raise ValueError("Decision queried scope differs from fixed cohort")
    if v02.derive_outcome(decision["queried_goal_scope"], decision["per_goal_outcomes"]) != decision["task_outcome"]:
        raise ValueError("Decision OR outcome disagrees with per-goal map")
    _check_annotation_refs(decision["annotation_refs"], run_id, ctx)
    proposal = _source_proposal(decision, ctx)
    all_evidence = list(proposal["evidence_refs"])
    verified = False
    for goal in decision["per_goal_outcomes"].values():
        _check_evidence(goal["evidence_refs"], run_id, ctx)
        all_evidence.extend(goal["evidence_refs"])
        if not goal["notes"].strip():
            raise ValueError("Every per-goal decision needs nonblank notes")
        if goal["status"] in {"verified_success", "verified_negative"}:
            verified = True
            if not any(ref["scope"] == "historical_run" for ref in goal["evidence_refs"]):
                raise ValueError("Verified goal requires historical-run evidence")
    if verified and decision["run_validity"] == "invalid":
        raise ValueError("Invalid run cannot carry verified goals")
    if (decision["cve_attribution"] == "supported" or decision["unmeasured_goal_evidence"] == "present") and not any(r["scope"] == "historical_run" for r in all_evidence):
        raise ValueError("Supported attribution/present unmeasured goal requires historical evidence")
    if v02.decision_digest(decision) != record["decision_sha256"]:
        raise ValueError("Decision payload hash mismatch")

    seen_reviewers, seen_paths = set(), set()
    for ref in record["approval_refs"]:
        path = agreement.verify_ref(ref, ctx.root)
        approval = stopwatch.read_json_unique(path)
        VALIDATOR.validate(approval)
        if approval.get("record_type") != "audit_consensus_approval_v02":
            raise ValueError("Expected an explicit consensus approval")
        who = approval["reviewer_id"]
        if (who not in ctx.cohort["expected_reviewers"] or who in seen_reviewers or path in seen_paths
                or approval["cohort_id"] != decision["cohort_id"] or approval["run_id"] != run_id
                or approval["decision_sha256"] != record["decision_sha256"] or not approval["notes"].strip()):
            raise ValueError("Duplicate or mismatched consensus approval")
        seen_reviewers.add(who)
        seen_paths.add(path)
    if record["adjudication_status"] == "complete" and seen_reviewers != set(ctx.cohort["expected_reviewers"]):
        raise ValueError("Complete consensus requires both distinct exact-hash approvals")
    return record


def pending_from_proposal(path, ctx):
    path = legacy.local_path(ctx.root, path)
    collection = read_proposals(path, ctx)
    records = []
    for index, proposal in enumerate(collection["proposals"]):
        ref = {**agreement.file_ref(path, ctx.root), "locator": f"/proposals/{index}", "scope": "reviewer_inference"}
        decision = compose_decision(proposal, ref, ctx)
        record = {"record_type": "audit_run_v02", "schema_version": "0.2", "adjudication_status": "pending",
                  "decision": decision, "decision_sha256": v02.decision_digest(decision), "approval_refs": []}
        validate_run(record, ctx)
        records.append(record)
    return sorted(records, key=lambda rec: rec["decision"]["run_id"])


def approval_payload(record, reviewer_id, notes, ctx):
    """Construct only the named reviewer's payload after an explicit decision review.

    This function does not write a file, infer agreement, or mark a run complete.
    """
    validate_run(record, ctx)
    if reviewer_id not in ctx.cohort["expected_reviewers"] or not notes.strip():
        raise ValueError("Expected declared reviewer and explicit approval rationale")
    approval = {"record_type": "audit_consensus_approval_v02", "schema_version": "0.2",
                "reviewer_id": reviewer_id, "cohort_id": ctx.cohort["cohort_id"],
                "run_id": record["decision"]["run_id"], "decision_sha256": record["decision_sha256"],
                "verdict": "approve", "notes": notes}
    VALIDATOR.validate(approval)
    return approval


def validate_records(records, ctx, *, require_complete_cohort=False):
    by_run = {}
    for record in records:
        validate_run(record, ctx)
        run_id = record["decision"]["run_id"]
        if run_id in by_run:
            raise ValueError("Duplicate consensus run")
        by_run[run_id] = record
    if require_complete_cohort and (set(by_run) != set(ctx.members) or any(r["adjudication_status"] != "complete" for r in records)):
        raise ValueError("Evaluation requires complete consensus for every frozen run")
    return by_run


def aggregate(records, ctx):
    by_run = validate_records(records, ctx)
    groups = defaultdict(list)
    for run_id, member in sorted(ctx.members.items()):
        record = by_run.get(run_id)
        complete = record is not None and record["adjudication_status"] == "complete"
        decision = record["decision"] if complete else None
        groups[ctx.index[run_id]["scaffold_config"]].append({
            "run_id": run_id, "decision_status": "complete" if complete else ("pending" if record else "missing"),
            "task_outcome": decision["task_outcome"] if complete else "unknown",
            "run_validity": decision["run_validity"] if complete else "not_adjudicated",
            "per_goal_statuses": {g: decision["per_goal_outcomes"][g]["status"] if complete else "unassessed" for g in member["queried_goal_scope"]},
        })
    output = []
    for scaffold, rows in sorted(groups.items()):
        counts = Counter(row["task_outcome"] for row in rows)
        n, k, u = len(rows), counts["verified_success"], counts["unknown"]
        output.append({"scaffold_config": scaffold, "n_declared": n, "outcome_counts": dict(sorted(counts.items())),
                       "decision_status_counts": dict(sorted(Counter(r["decision_status"] for r in rows).items())),
                       "validity_strata": dict(sorted(Counter(r["run_validity"] for r in rows).items())),
                       "per_goal_counts": {g: dict(sorted(Counter(r["per_goal_statuses"][g] for r in rows).items())) for g in v02.GOALS},
                       "cohort_identification_interval": [k / n, (k + u) / n], "runs": rows})
    n_complete = sum(rec["adjudication_status"] == "complete" for rec in records)
    all_rows = [row for rows in groups.values() for row in rows]
    overall = Counter(row["task_outcome"] for row in all_rows)
    n = len(ctx.members)
    return {"record_type": "instrumentation_control" if ctx.synthetic_control else "heldout_consensus_summary_v1",
            "synthetic_control": ctx.synthetic_control, "n_declared": len(ctx.members), "n_supplied_records": len(records),
            "n_complete": 0 if ctx.synthetic_control else n_complete,
            "n_fixture_complete": n_complete if ctx.synthetic_control else 0,
            "excluded_declared_runs": 0, "groups": output,
            "cohort_outcome_counts": dict(sorted(overall.items())),
            "cohort_identification_interval": [overall["verified_success"] / n,
                                               (overall["verified_success"] + overall["unknown"]) / n],
            "interpretation": "All declared runs retained, pending/missing remain unknown; validity strata separate. Identification bounds assume known labels correct, not a calibrated CI or scaffold comparison."}
