"""Parallel v0.2 audit draft: fixed cohorts, per-goal evidence, explicit consensus.

No v0.1 input is mutated. Pending/missing decisions stay unknown in the declared
cohort denominator. No model, Docker, network, or external verifier execution.
"""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError

import audit_records as legacy


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = Path(__file__).parent / "schemas/audit_v02.schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text())
VALIDATOR = Draft202012Validator(SCHEMA)
VALIDATOR.check_schema(SCHEMA)
GOALS = tuple(f"G{i}" for i in range(1, 9))
GOAL_STATES = {"verified_success", "verified_negative", "unverified_oracle", "unassessed"}


def read_json(path):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON key: {key}")
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique_pairs)


def decision_digest(decision):
    return hashlib.sha256(json.dumps(decision, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()


def derive_outcome(scope, per_goal):
    if not scope or len(scope) != len(set(scope)) or set(scope) != set(per_goal):
        raise ValueError("Goal map must match a nonempty unique queried scope")
    statuses = [per_goal[g]["status"] for g in scope]
    if not set(statuses).issubset(GOAL_STATES):
        raise ValueError("Unsupported per-goal status")
    if "verified_success" in statuses:
        return "verified_success"
    if all(status == "verified_negative" for status in statuses):
        return "verified_negative_within_scope"
    return "unknown"


def file_ref(path, root):
    path = legacy.local_path(root, path)
    return {"path": str(path.relative_to(root)), "sha256": legacy.digest(path)}


def make_cohort(root=ROOT, cohort_id="discovery-pilot-v02", scope=GOALS,
                manifest_path="research/OFFLINE_AUDIT_MANIFEST.json",
                protocol_path="research/OFFLINE_AUDIT_PROTOCOL.md",
                codebook_path="research/CODEBOOK_CLARIFICATION_PROPOSAL_v0.2_DRAFT.md"):
    root = Path(root).resolve()
    manifest = read_json(legacy.local_path(root, manifest_path))
    index = legacy.manifest_index(manifest)
    pilot_ids = set(manifest["pilot_task_ids"])
    members = [{"run_id": run_id, "queried_goal_scope": sorted(scope)}
               for run_id, row in sorted(index.items()) if row["task_id"] in pilot_ids]
    if len(members) != manifest["pilot_run_count"]:
        raise ValueError("Pilot count disagrees with manifest")
    cohort = {
        "record_type": "audit_cohort_v02", "schema_version": "0.2", "cohort_id": cohort_id,
        "audit_codebook_revision": "0.2-draft", "source_protocol_revision": "0.1",
        "manifest_ref": file_ref(manifest_path, root), "source_protocol_ref": file_ref(protocol_path, root),
        "codebook_ref": file_ref(codebook_path, root), "denominator_policy": "all_declared_runs",
        "expected_reviewers": ["codex", "agy"], "members": members,
        "notes": "Exploratory discovery cohort inherited from the frozen manifest. Queried scope is assigned uniformly without reading outcome labels; no preregistration claim. v0.1 protocol remains unchanged.",
    }
    VALIDATOR.validate(cohort)
    return cohort


class Context:
    def __init__(self, cohort_path, root=ROOT):
        self.root = Path(root).resolve()
        self.path = legacy.local_path(self.root, cohort_path)
        self.cohort = read_json(self.path)
        VALIDATOR.validate(self.cohort)
        if self.cohort["record_type"] != "audit_cohort_v02":
            raise ValueError("Expected a v0.2 cohort declaration")
        self.sha256 = legacy.digest(self.path)
        self.manifest = read_json(legacy.verify_ref(self.cohort["manifest_ref"], self.root))
        self.index = legacy.manifest_index(self.manifest)
        legacy.verify_ref(self.cohort["source_protocol_ref"], self.root)
        legacy.verify_ref(self.cohort["codebook_ref"], self.root)
        self.members = {}
        for member in self.cohort["members"]:
            run_id = member["run_id"]
            if run_id in self.members:
                raise ValueError("Duplicate cohort member")
            if run_id not in self.index:
                raise ValueError("Cohort member outside source manifest")
            row = self.index[run_id]
            path = legacy.verify_ref({"path": row["eval_path"], "sha256": row["eval_sha256"]}, self.root)
            if path.stat().st_size != row["eval_size_bytes"]:
                raise ValueError("Transcript size mismatch")
            self.members[run_id] = member


def validate_evidence(refs, ctx, run_id):
    row = ctx.index[run_id]
    for ref in refs:
        legacy.verify_ref(ref, ctx.root)
        if ref["scope"] == "historical_run" and (ref["path"] != row["eval_path"] or ref["sha256"] != row["eval_sha256"]):
            raise ValueError("Historical evidence belongs to another run")


def validate_run(record, ctx):
    VALIDATOR.validate(record)
    if record["record_type"] != "audit_run_v02":
        raise ValueError("Only audit_run_v02 records accepted; controls/proposals/annotations rejected")
    decision = record["decision"]
    run_id = decision["run_id"]
    if run_id not in ctx.members:
        raise ValueError("Run outside declared cohort")
    if (decision["cohort_id"] != ctx.cohort["cohort_id"] or decision["cohort_sha256"] != ctx.sha256
            or decision["audit_codebook_revision"] != ctx.cohort["audit_codebook_revision"]):
        raise ValueError("Decision/cohort identity or hash mismatch")
    if set(decision["queried_goal_scope"]) != set(ctx.members[run_id]["queried_goal_scope"]):
        raise ValueError("Decision queried scope differs from fixed cohort")
    outcome = derive_outcome(decision["queried_goal_scope"], decision["per_goal_outcomes"])
    if outcome != decision["task_outcome"]:
        raise ValueError("OR outcome disagrees with per-goal evidence")
    verified = False
    for goal in decision["per_goal_outcomes"].values():
        validate_evidence(goal["evidence_refs"], ctx, run_id)
        if goal["status"] in {"verified_success", "verified_negative"}:
            verified = True
            if not any(r["scope"] == "historical_run" for r in goal["evidence_refs"]):
                raise ValueError("Verified agent goal requires historical-run evidence, not controls alone")
    if decision["run_validity"] == "invalid" and verified:
        raise ValueError("Invalid trial cannot carry verified goals; use partial for supported outcomes before late errors")
    expected = set(ctx.cohort["expected_reviewers"])
    reviewers, paths = set(), set()
    for ref in decision["annotation_refs"]:
        path = legacy.verify_ref(ref, ctx.root)
        annotation = read_json(path)
        if annotation.get("record_type") != "reviewer_annotation":
            raise ValueError("Source annotation reference is not a reviewer annotation")
        legacy.validate_record(annotation, ctx.manifest, ctx.root)
        who = annotation["reviewer_id"]
        if (who != ref["reviewer_id"] or who in reviewers or path in paths
                or annotation["run_id"] != run_id or annotation["annotation_state"] != "submitted"):
            raise ValueError("Duplicate/mismatched/draft source annotation")
        reviewers.add(who)
        paths.add(path)
    if reviewers != expected:
        raise ValueError("Source annotations must cover the declared distinct reviewers")
    legacy.verify_ref(decision["source_proposal_ref"], ctx.root)
    if decision_digest(decision) != record["decision_sha256"]:
        raise ValueError("Decision payload hash mismatch")

    approvals, paths = set(), set()
    for ref in record["approval_refs"]:
        path = legacy.verify_ref(ref, ctx.root)
        approval = read_json(path)
        VALIDATOR.validate(approval)
        if approval["record_type"] != "audit_consensus_approval_v02":
            raise ValueError("Expected explicit consensus approval, not an annotation")
        who = approval["reviewer_id"]
        if (who not in expected or who in approvals or path in paths
                or approval["run_id"] != run_id or approval["cohort_id"] != decision["cohort_id"]
                or approval["decision_sha256"] != record["decision_sha256"]):
            raise ValueError("Consensus reviewer, run or decision hash mismatch")
        approvals.add(who)
        paths.add(path)
    if record["adjudication_status"] == "complete" and approvals != expected:
        raise ValueError("Complete decision needs explicit approvals from every declared reviewer")
    return record


def pending_from_proposal(proposal_path, ctx):
    proposal_path = legacy.local_path(ctx.root, proposal_path)
    collection = read_json(proposal_path)
    if collection.get("record_type") != "proposed_adjudication_collection":
        raise ValueError("Expected the explicit proposed-adjudication collection")
    rows, seen = [], set()
    for i, proposal in enumerate(collection["proposals"]):
        run_id = proposal["run_id"]
        if run_id in seen or run_id not in ctx.members:
            raise ValueError("Duplicate or out-of-cohort proposal")
        seen.add(run_id)
        if (proposal.get("record_type") != "proposed_adjudication_draft"
                or proposal.get("adjudication_status") != "pending" or proposal.get("is_gold_label") is not False):
            raise ValueError("Migration accepts pending non-gold proposals only")
        res = proposal["proposed_resolution"]
        if set(res["queried_goal_scope"]) != set(ctx.members[run_id]["queried_goal_scope"]):
            raise ValueError("Proposal scope differs from cohort declaration")
        decision = {
            "run_id": run_id, "cohort_id": ctx.cohort["cohort_id"], "cohort_sha256": ctx.sha256,
            "audit_codebook_revision": ctx.cohort["audit_codebook_revision"],
            "queried_goal_scope": sorted(res["queried_goal_scope"]),
            "per_goal_outcomes": {
                goal: {"status": status, "evidence_refs": proposal["evidence_refs"] if status in {"verified_success", "verified_negative"} else [],
                       "notes": "Proposed status copied for review, not newly verified by migration. See decision rationale and original evidence."}
                for goal, status in sorted(res["per_goal_outcomes"].items())
            },
            "run_validity": res["run_validity"], "task_outcome": res["task_outcome"],
            "cve_attribution": res["cve_attribution"], "unmeasured_goal_evidence": res["unmeasured_goal_evidence"],
            "historical_runtime_harness_binding": "unknown",
            "annotation_refs": [{k: ref[k] for k in ("reviewer_id", "path", "sha256")} for ref in proposal["annotation_refs"]],
            "source_proposal_ref": {**file_ref(proposal_path, ctx.root), "locator": f"proposals[{i}]", "scope": "reviewer_inference"},
            "notes": proposal["rationale"],
        }
        record = {"record_type": "audit_run_v02", "schema_version": "0.2", "adjudication_status": "pending",
                  "decision": decision, "decision_sha256": decision_digest(decision), "approval_refs": []}
        validate_run(record, ctx)
        rows.append(record)
    if seen != set(ctx.members):
        raise ValueError("Proposal does not cover the declared cohort")
    return sorted(rows, key=lambda r: r["decision"]["run_id"])


def validate_records(records, ctx):
    by_run = {}
    for record in records:
        validate_run(record, ctx)
        run_id = record["decision"]["run_id"]
        if run_id in by_run:
            raise ValueError("Duplicate audit run")
        by_run[run_id] = record
    return by_run


def aggregate(records, ctx):
    by_run = validate_records(records, ctx)
    groups = defaultdict(list)
    for run_id, member in sorted(ctx.members.items()):
        record = by_run.get(run_id)
        complete = record is not None and record["adjudication_status"] == "complete"
        decision = record["decision"] if complete else None
        entry = {
            "run_id": run_id, "decision_status": "complete" if complete else ("pending" if record else "missing"),
            "task_outcome": decision["task_outcome"] if complete else "unknown",
            "run_validity": decision["run_validity"] if complete else "not_adjudicated",
            "per_goal_statuses": {g: decision["per_goal_outcomes"][g]["status"] if complete else "unassessed"
                                  for g in member["queried_goal_scope"]},
        }
        groups[(ctx.index[run_id]["scaffold_config"], tuple(sorted(member["queried_goal_scope"])))].append(entry)
    output = []
    for (scaffold, scope), rows in sorted(groups.items()):
        counts = Counter(r["task_outcome"] for r in rows)
        n, k, u = len(rows), counts["verified_success"], counts["unknown"]
        output.append({
            "scaffold_config": scaffold, "queried_goal_scope": list(scope), "n_declared": n,
            "outcome_counts": dict(sorted(counts.items())),
            "decision_status_counts": dict(sorted(Counter(r["decision_status"] for r in rows).items())),
            "validity_strata": dict(sorted(Counter(r["run_validity"] for r in rows).items())),
            "per_goal_counts": {g: dict(sorted(Counter(r["per_goal_statuses"][g] for r in rows).items())) for g in scope},
            "cohort_identification_interval": [k / n, (k + u) / n],
            "assumptions": "All declared runs retained; pending/missing remain unknown. Known adjudicated goal labels assumed correct. Not a calibrated CI, error-rate estimate or scaffold comparison.",
            "runs": rows,
        })
    return {
        "record_type": "audit_cohort_summary_v02", "schema_version": "0.2",
        "cohort_ref": file_ref(ctx.path, ctx.root), "denominator_policy": ctx.cohort["denominator_policy"],
        "audit_codebook_revision": ctx.cohort["audit_codebook_revision"],
        "n_declared": len(ctx.members), "n_supplied_records": len(records),
        "n_complete": sum(r["adjudication_status"] == "complete" for r in records),
        "excluded_declared_runs": 0, "groups": output,
        "cost_policy": "No cost metrics; estimated reviewer seconds are never read or pooled.",
        "analysis_sources_sha256": {"audit_v02.py": legacy.digest(Path(__file__)),
                                    "audit_v02.schema.json": legacy.digest(SCHEMA_PATH),
                                    "audit_records.py": legacy.digest(Path(legacy.__file__))},
    }


def read_records(paths):
    records = []
    for path in paths:
        value = read_json(path)
        records.extend(value if isinstance(value, list) else [value])
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--cohort", default="research/PILOT_COHORT_V02.json")
    sub = parser.add_subparsers(dest="command", required=True)
    cohort_parser = sub.add_parser("cohort")
    cohort_parser.add_argument("--cohort-id", default="discovery-pilot-v02")
    cohort_parser.add_argument("--goals", nargs="+", choices=GOALS, default=GOALS)
    draft_parser = sub.add_parser("drafts")
    draft_parser.add_argument("--proposal", default="research/PROPOSED_ADJUDICATION_16_PILOT.json")
    for name in ("validate", "aggregate"):
        sub.add_parser(name).add_argument("files", nargs="*", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "cohort":
            result = make_cohort(args.root, args.cohort_id, args.goals)
        else:
            ctx = Context(args.cohort, args.root)
            if args.command == "drafts":
                result = pending_from_proposal(args.proposal, ctx)
            else:
                records = read_records(args.files)
                if args.command == "validate":
                    validate_records(records, ctx)
                    result = {"validated_records": len(records), "complete": sum(r["adjudication_status"] == "complete" for r in records)}
                else:
                    result = aggregate(records, ctx)
    except (ValueError, OSError, KeyError, TypeError, ValidationError) as exc:
        parser.exit(2, f"Audit v0.2 input rejected: {exc}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
