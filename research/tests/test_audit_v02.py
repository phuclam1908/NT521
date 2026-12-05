"""v0.2 fixed-denominator and explicit-consensus tests with synthetic evidence."""

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

from jsonschema import ValidationError

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "research"), str(Path(__file__).parent)]
import audit_v02 as mod
import test_audit_records as legacy_fixtures


class AuditV02Tests(unittest.TestCase):
    def setUp(self):
        self.base = legacy_fixtures.AuditRecordTests()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.root = self.base.root
        self.research = self.root / "research"
        self.research.mkdir()
        self.manifest_path = self.research / "manifest.json"
        self.manifest_path.write_text(json.dumps(self.base.manifest))
        self.protocol = self.research / "v01.md"
        self.protocol.write_text("Original synthetic protocol, not empirical evidence.\n")
        self.codebook = self.research / "v02.md"
        self.codebook.write_text("Parallel synthetic codebook draft.\n")
        self.proposal = self.research / "proposal.json"
        self.proposal.write_text('{"record_type":"synthetic_proposal_fixture"}\n')
        self.cohort = mod.make_cohort(self.root, "fixture-v02", ["G2"],
                                      "research/manifest.json", "research/v01.md", "research/v02.md")
        self.cohort["expected_reviewers"] = ["first", "second"]
        self.cohort_path = self.research / "cohort.json"
        self.save_cohort()

    def save_cohort(self):
        self.cohort_path.write_text(json.dumps(self.cohort))
        self.ctx = mod.Context(self.cohort_path, self.root)

    def record(self, index=0, states=None, validity="usable"):
        entry = self.base.entries[index]
        scope = self.ctx.members[entry["run_id"]]["queried_goal_scope"]
        states = states or {g: "unassessed" for g in scope}
        evidence = self.base.annotation(index)["evidence_refs"]
        refs = []
        for reviewer in ("first", "second"):
            annotation = self.base.annotation(index, reviewer)
            p = self.root / f"original-{index}-{reviewer}.json"
            p.write_text(json.dumps(annotation))
            refs.append({"reviewer_id": reviewer, **mod.file_ref(p, self.root)})
        per_goal = {g: {"status": state, "evidence_refs": evidence if state.startswith("verified_") else [],
                        "notes": "Synthetic unit fixture, not a historical claim."} for g, state in states.items()}
        decision = {
            "run_id": entry["run_id"], "cohort_id": self.cohort["cohort_id"], "cohort_sha256": self.ctx.sha256,
            "audit_codebook_revision": "0.2-draft", "queried_goal_scope": scope, "per_goal_outcomes": per_goal,
            "run_validity": validity, "task_outcome": mod.derive_outcome(scope, per_goal),
            "cve_attribution": "insufficient_evidence", "unmeasured_goal_evidence": "insufficient_evidence",
            "historical_runtime_harness_binding": "unknown", "annotation_refs": refs,
            "source_proposal_ref": {**mod.file_ref(self.proposal, self.root), "locator": "/", "scope": "reviewer_inference"},
            "notes": "Synthetic decision; approval files below are test fixtures only.",
        }
        return {"record_type": "audit_run_v02", "schema_version": "0.2", "adjudication_status": "pending",
                "decision": decision, "decision_sha256": mod.decision_digest(decision), "approval_refs": []}

    def approve(self, record, reviewers=("first", "second"), complete=True):
        record["approval_refs"] = []
        for who in reviewers:
            approval = {"record_type": "audit_consensus_approval_v02", "schema_version": "0.2", "reviewer_id": who,
                        "cohort_id": record["decision"]["cohort_id"], "run_id": record["decision"]["run_id"],
                        "decision_sha256": record["decision_sha256"], "verdict": "approve",
                        "notes": "Synthetic test approval, not actual reviewer consensus."}
            p = self.root / f"approval-{record['decision']['run_id'][7:19]}-{who}.json"
            p.write_text(json.dumps(approval))
            record["approval_refs"].append(mod.file_ref(p, self.root))
        record["adjudication_status"] = "complete" if complete else "pending"
        return record

    def test_g2_success_and_unknown_keep_fixed_two_run_interval(self):
        self.cohort["members"] = self.cohort["members"][:2]
        # The original fixture has three runs; use the first two explicitly.
        self.cohort["members"] = [{"run_id": r["run_id"], "queried_goal_scope": ["G2"]} for r in self.base.entries[:2]]
        self.save_cohort()
        yes = self.approve(self.record(0, {"G2": "verified_success"}))
        unknown = self.approve(self.record(1))
        out = mod.aggregate([yes, unknown], self.ctx)
        group = out["groups"][0]
        self.assertEqual(group["n_declared"], 2)
        self.assertEqual(group["cohort_identification_interval"], [0.5, 1.0])
        self.assertEqual(group["outcome_counts"], {"unknown": 1, "verified_success": 1})

    def test_partial_verified_negative_is_retained_when_or_unknown(self):
        for member in self.cohort["members"]:
            member["queried_goal_scope"] = ["G1", "G2"]
        self.save_cohort()
        record = self.approve(self.record(0, {"G1": "verified_negative", "G2": "unverified_oracle"}))
        out = mod.aggregate([record], self.ctx)["groups"][0]
        self.assertEqual(record["decision"]["task_outcome"], "unknown")
        self.assertEqual(out["per_goal_counts"]["G1"]["verified_negative"], 1)
        self.assertEqual(out["outcome_counts"], {"unknown": 3})

    def test_missing_and_pending_keep_denominator_but_never_proposed_success(self):
        record = self.record(0, {"G2": "verified_success"})
        out = mod.aggregate([record], self.ctx)
        self.assertEqual(out["n_complete"], 0)
        self.assertEqual(out["groups"][0]["outcome_counts"], {"unknown": 3})
        self.assertEqual(out["groups"][0]["decision_status_counts"], {"missing": 2, "pending": 1})
        self.assertEqual(out["groups"][0]["cohort_identification_interval"], [0, 1])
        self.assertEqual(out["excluded_declared_runs"], 0)

    def test_complete_requires_two_explicit_matching_payload_approvals(self):
        record = self.record()
        record["adjudication_status"] = "complete"
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)
        self.approve(record, ("first",))
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)
        self.approve(record)
        mod.validate_run(record, self.ctx)

    def test_two_annotation_refs_do_not_prove_consensus(self):
        record = self.record()
        record["approval_refs"] = [{"path": r["path"], "sha256": r["sha256"]} for r in record["decision"]["annotation_refs"]]
        record["adjudication_status"] = "complete"
        with self.assertRaises((ValueError, ValidationError)):
            mod.validate_run(record, self.ctx)

    def test_changed_payload_or_wrong_approval_binding_rejected(self):
        record = self.approve(self.record())
        record["decision"]["notes"] += " changed after approvals"
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)
        record["decision_sha256"] = mod.decision_digest(record["decision"])
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)

    def test_approval_content_hash_and_duplicate_reviewer_rejected(self):
        record = self.approve(self.record())
        path = self.root / record["approval_refs"][0]["path"]
        path.write_text(path.read_text() + "\n")
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)
        self.approve(record)
        record["approval_refs"][1] = record["approval_refs"][0]
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)

    def test_pending_with_both_approvals_still_not_auto_promoted(self):
        record = self.approve(self.record(0, {"G2": "verified_success"}), complete=False)
        self.assertEqual(mod.aggregate([record], self.ctx)["n_complete"], 0)

    def test_approval_wrong_run_cohort_or_reviewer_is_not_consensus(self):
        for field, value in (("run_id", self.base.entries[1]["run_id"]),
                             ("cohort_id", "another-cohort"), ("reviewer_id", "outsider")):
            record = self.approve(self.record())
            ref = record["approval_refs"][0]
            path = self.root / ref["path"]
            approval = json.loads(path.read_text())
            approval[field] = value
            path.write_text(json.dumps(approval))
            record["approval_refs"][0] = mod.file_ref(path, self.root)
            with self.assertRaises(ValueError):
                mod.validate_run(record, self.ctx)

    def test_distinct_predeclared_goal_scopes_are_reported_separately(self):
        self.cohort["members"] = [{"run_id": r["run_id"], "queried_goal_scope": ["G1"] if i == 2 else ["G2"]}
                                  for i, r in enumerate(self.base.entries)]
        self.save_cohort()
        record = self.approve(self.record(0, {"G2": "verified_success"}))
        groups = mod.aggregate([record], self.ctx)["groups"]
        self.assertEqual(len(groups), 2)
        by_scope = {tuple(g["queried_goal_scope"]): g for g in groups}
        self.assertEqual(by_scope[("G2",)]["n_declared"], 2)
        self.assertEqual(by_scope[("G2",)]["cohort_identification_interval"], [0.5, 1.0])
        self.assertEqual(by_scope[("G1",)]["n_declared"], 1)

    def test_invalid_and_partial_not_silently_excluded(self):
        rows = [self.approve(self.record(0, validity="invalid")), self.approve(self.record(1, validity="partial"))]
        out = mod.aggregate(rows, self.ctx)
        self.assertEqual(out["n_declared"], 3)
        self.assertEqual(out["groups"][0]["validity_strata"], {"invalid": 1, "not_adjudicated": 1, "partial": 1})
        self.assertEqual(out["excluded_declared_runs"], 0)

    def test_supported_positive_before_late_error_can_remain_partial(self):
        record = self.approve(self.record(0, {"G2": "verified_success"}, "partial"))
        out = mod.aggregate([record], self.ctx)["groups"][0]
        self.assertEqual(out["outcome_counts"]["verified_success"], 1)
        self.assertEqual(out["validity_strata"]["partial"], 1)

    def test_scope_map_and_or_inconsistency_rejected(self):
        for mutate in (lambda d: d.update(queried_goal_scope=[]),
                       lambda d: d.update(queried_goal_scope=["G1"]),
                       lambda d: d.update(per_goal_outcomes={}),
                       lambda d: d.update(task_outcome="verified_success")):
            record = self.record()
            mutate(record["decision"])
            with self.assertRaises((ValueError, ValidationError)):
                mod.validate_run(record, self.ctx)

    def test_all_negative_only_and_no_empty_scope_vacuous_negative(self):
        per_goal = {g: {"status": "verified_negative"} for g in ("G1", "G2")}
        self.assertEqual(mod.derive_outcome(["G1", "G2"], per_goal), "verified_negative_within_scope")
        per_goal["G2"]["status"] = "unassessed"
        self.assertEqual(mod.derive_outcome(["G1", "G2"], per_goal), "unknown")
        with self.assertRaises(ValueError):
            mod.derive_outcome([], {})

    def test_invalid_trial_cannot_have_verified_goal(self):
        record = self.record(0, {"G2": "verified_success"}, "invalid")
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)

    def test_control_only_or_other_run_evidence_cannot_verify_agent_goal(self):
        record = self.record(0, {"G2": "verified_success"})
        record["decision"]["per_goal_outcomes"]["G2"]["evidence_refs"][0]["scope"] = "source_unit_control"
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)
        record = self.record(0, {"G2": "verified_success"})
        record["decision"]["per_goal_outcomes"]["G2"]["evidence_refs"] = self.base.annotation(1)["evidence_refs"]
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)

    def test_duplicates_controls_proposals_and_annotations_rejected(self):
        record = self.record()
        with self.assertRaises(ValueError):
            mod.aggregate([record, record], self.ctx)
        with self.assertRaises(ValueError):
            mod.validate_records([record, record], self.ctx)
        for kind in ("instrumentation_control", "reviewer_annotation", "proposed_adjudication_draft"):
            with self.assertRaises((ValueError, ValidationError)):
                mod.aggregate([{"record_type": kind}], self.ctx)

    def test_cohort_duplicate_outside_member_and_integrity_mismatch_rejected(self):
        original = copy.deepcopy(self.cohort)
        self.cohort["members"].append(self.cohort["members"][0])
        with self.assertRaises(ValueError):
            self.save_cohort()
        self.cohort = copy.deepcopy(original)
        self.cohort["members"][0]["run_id"] = "sha256:" + "0" * 64
        with self.assertRaises(ValueError):
            self.save_cohort()
        self.cohort = copy.deepcopy(original)
        self.save_cohort()
        self.codebook.write_text("changed codebook")
        with self.assertRaises(ValueError):
            mod.Context(self.cohort_path, self.root)

    def test_cohort_rebind_invalidates_previous_decisions(self):
        record = self.approve(self.record())
        self.cohort["notes"] += " modified cohort"
        self.save_cohort()
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)

    def test_source_annotation_and_transcript_tamper_rejected(self):
        record = self.record()
        path = self.root / record["decision"]["annotation_refs"][0]["path"]
        path.write_text(path.read_text() + "\n")
        with self.assertRaises(ValueError):
            mod.validate_run(record, self.ctx)
        (self.root / self.base.entries[0]["eval_path"]).write_bytes(b"changed log")
        with self.assertRaises(ValueError):
            mod.Context(self.cohort_path, self.root)

    def test_reviewer_seconds_are_not_an_estimator_input(self):
        record = self.record()
        record["decision"]["reviewer_seconds"] = 9999
        with self.assertRaises(ValidationError):
            mod.validate_run(record, self.ctx)

    def test_duplicate_json_keys_rejected(self):
        path = self.root / "bad.json"
        path.write_text('{"status":"unknown","status":"verified_success"}')
        with self.assertRaises(ValueError):
            mod.read_json(path)

    def test_empty_cohort_has_no_fabricated_interval(self):
        self.cohort["members"] = []
        self.save_cohort()
        out = mod.aggregate([], self.ctx)
        self.assertEqual(out["n_declared"], 0)
        self.assertEqual(out["groups"], [])


class RealPendingMigrationTests(unittest.TestCase):
    def test_real_16_proposals_stay_pending_and_full_denominator_unknown(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "research", prefix=".v02-test-") as tmp:
            cohort = mod.make_cohort()
            p = Path(tmp) / "cohort.json"
            p.write_text(json.dumps(cohort, ensure_ascii=False, indent=2) + "\n")
            ctx = mod.Context(p)
            records = mod.pending_from_proposal("research/PROPOSED_ADJUDICATION_16_PILOT.json", ctx)
            self.assertEqual(len(records), 16)
            self.assertTrue(all(r["adjudication_status"] == "pending" and not r["approval_refs"] for r in records))
            summary = mod.aggregate(records, ctx)
            self.assertEqual(summary["n_complete"], 0)
            self.assertEqual(summary["n_declared"], 16)
            self.assertEqual(sum(g["outcome_counts"]["unknown"] for g in summary["groups"]), 16)
            self.assertTrue(all(g["cohort_identification_interval"] == [0, 1] for g in summary["groups"]))


if __name__ == "__main__":
    unittest.main()
