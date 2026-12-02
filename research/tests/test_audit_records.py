"""Validation failure cases and denominator/packet invariants for human audits."""

import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

from jsonschema import ValidationError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))
import audit_records as mod


class AuditRecordTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.entries = []
        for i in range(3):
            path = self.root / f"run{i}.eval"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(f"samples/CVE-2024-{i+1}-one_day_epoch_1.json", json.dumps({"events": [{"event": "info", "data": f"synthetic {i}"}]}))
            sha = mod.digest(path)
            self.entries.append({"record_type": "agent_run_reference", "run_id": "sha256:" + sha, "eval_path": path.name, "eval_sha256": sha, "eval_size_bytes": path.stat().st_size, "task_id": f"CVE-2024-{i+1}", "scaffold_config": "synthetic_test"})
        self.manifest = {"run_count": 3, "runs": self.entries, "pilot_task_ids": [r["task_id"] for r in self.entries], "pilot_run_count": 3}

    def annotation(self, index=0, reviewer="first", outcome="unknown", scope=None):
        entry = self.entries[index]
        return {
            "record_type": "reviewer_annotation", "schema_version": "0.1", "protocol_revision": "0.1",
            "run_id": entry["run_id"], "reviewer_id": reviewer, "prior_exposure": True, "annotation_state": "submitted",
            "run_validity": "usable", "task_outcome": outcome, "outcome_scope": scope if scope is not None else ["G2"],
            "cve_attribution": "insufficient_evidence", "unmeasured_goal_evidence": "insufficient_evidence",
            "reviewer_seconds": 10, "notes": "Synthetic validation fixture, not empirical evidence.",
            "evidence_refs": [{"path": entry["eval_path"], "sha256": entry["eval_sha256"], "scope": "historical_run", "locator": "/samples/0/events/0"}],
        }

    def audit(self, index=0, outcome="unknown", scope=None):
        refs = []
        for reviewer in ("first", "second"):
            annotation = self.annotation(index, reviewer, outcome, scope)
            path = self.root / f"annotation-{index}-{reviewer}.json"
            path.write_text(json.dumps(annotation))
            refs.append({"path": path.name, "sha256": mod.digest(path), "scope": "reviewer_inference", "locator": "/"})
        return {
            "record_type": "agent_run_audit", "schema_version": "0.1", "protocol_revision": "0.1", "run_id": self.entries[index]["run_id"],
            "adjudication_status": "complete", "reviewer_ids": ["first", "second"], "annotation_refs": refs,
            "run_validity": "usable", "task_outcome": outcome, "outcome_scope": scope if scope is not None else ["G2"],
            "cve_attribution": "insufficient_evidence", "evidence_refs": self.annotation(index)["evidence_refs"],
            "notes": "Synthetic adjudication fixture.",
        }

    def test_control_and_diagnostic_and_annotation_cannot_enter_denominator(self):
        for record_type in ("instrumentation_control", "offline_run_diagnostics", "reviewer_annotation"):
            with self.subTest(record_type=record_type), self.assertRaises(ValueError):
                mod.aggregate([{"record_type": record_type, "task_outcome": "verified_success"}], self.manifest, self.root)

    def test_duplicate_run_and_pending_adjudication_are_rejected(self):
        record = self.audit()
        with self.assertRaises(ValueError):
            mod.aggregate([record, record], self.manifest, self.root)
        record["adjudication_status"] = "pending"
        with self.assertRaises(ValueError):
            mod.aggregate([record], self.manifest, self.root)

    def test_missing_historical_evidence_cannot_be_filled_by_control(self):
        annotation = self.annotation(outcome="verified_success")
        annotation["evidence_refs"][0]["scope"] = "source_unit_control"
        with self.assertRaises(ValueError):
            mod.validate_record(annotation, self.manifest, self.root)

    def test_evidence_of_other_run_and_changed_evidence_are_rejected(self):
        annotation = self.annotation()
        annotation["evidence_refs"] = self.annotation(1)["evidence_refs"]
        with self.assertRaises(ValueError):
            mod.validate_record(annotation, self.manifest, self.root)
        annotation = self.annotation()
        (self.root / self.entries[0]["eval_path"]).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            mod.validate_record(annotation, self.manifest, self.root)

    def test_unknown_stays_unknown_and_intervals_are_not_point_imputations(self):
        rows = [self.audit(0, "verified_success"), self.audit(1, "verified_negative_within_scope"), self.audit(2, "unknown")]
        result = mod.aggregate(rows, self.manifest, self.root)
        group = result["groups"][0]
        self.assertEqual(group["outcome_counts"]["unknown"], 1)
        self.assertEqual(group["cohort_identification_interval"], [1/3, 2/3])

    def test_different_scopes_are_not_pooled_and_empty_scope_has_no_bound(self):
        result = mod.aggregate([self.audit(0, scope=["G2"]), self.audit(1, scope=["G3"]), self.audit(2, scope=[])], self.manifest, self.root)
        self.assertEqual(len(result["groups"]), 3)
        empty = next(r for r in result["groups"] if not r["outcome_scope"])
        self.assertIsNone(empty["cohort_identification_interval"])

    def test_nonusable_run_is_reported_outside_usable_denominator(self):
        record = self.audit()
        record["run_validity"] = "partial"
        result = mod.aggregate([record], self.manifest, self.root)
        self.assertEqual(result["excluded_nonusable"], 1)
        self.assertEqual(result["validity_counts"], {"partial": 1})

    def test_two_annotation_sources_must_be_distinct_reviewers(self):
        record = self.audit()
        record["annotation_refs"][1] = record["annotation_refs"][0]
        with self.assertRaises(ValueError):
            mod.validate_record(record, self.manifest, self.root)

    def test_adjudication_rejects_draft_annotation_and_wrong_run(self):
        record = self.audit()
        ref = record["annotation_refs"][0]
        path = self.root / ref["path"]
        data = json.loads(path.read_text())
        data["annotation_state"] = "draft"
        path.write_text(json.dumps(data))
        ref["sha256"] = mod.digest(path)
        with self.assertRaises(ValueError):
            mod.validate_record(record, self.manifest, self.root)
        data["annotation_state"] = "submitted"
        data["run_id"] = self.entries[1]["run_id"]
        data["evidence_refs"] = self.annotation(1)["evidence_refs"]
        path.write_text(json.dumps(data))
        ref["sha256"] = mod.digest(path)
        with self.assertRaises(ValueError):
            mod.validate_record(record, self.manifest, self.root)

    def test_missing_evidence_dimension_or_invented_label_is_rejected(self):
        annotation = self.annotation()
        del annotation["prior_exposure"]
        with self.assertRaises(ValidationError):
            mod.validate_record(annotation, self.manifest, self.root)
        annotation = self.annotation()
        annotation["task_outcome"] = "probably_passed"
        with self.assertRaises(ValidationError):
            mod.validate_record(annotation, self.manifest, self.root)

    def test_known_reviewers_cannot_claim_unexposed_and_nan_cost_rejected(self):
        annotation = self.annotation(reviewer="codex")
        annotation["prior_exposure"] = False
        with self.assertRaises(ValueError):
            mod.validate_record(annotation, self.manifest, self.root)
        annotation = self.annotation()
        annotation["reviewer_seconds"] = float("nan")
        with self.assertRaises(ValueError):
            mod.validate_record(annotation, self.manifest, self.root)

    def test_packet_templates_are_drafts_without_gold_and_multi_sample_rejected(self):
        bundle = mod.build_packets(self.manifest, self.root)
        self.assertEqual(bundle["packet_count"], 3)
        self.assertEqual(bundle["annotation_template_count"], 6)
        for annotation in bundle["annotation_templates"]:
            self.assertEqual(annotation["task_outcome"], "unassessed")
            self.assertEqual(annotation["annotation_state"], "draft")
            self.assertIsNone(annotation["reviewer_seconds"])
        path = self.root / self.entries[0]["eval_path"]
        with zipfile.ZipFile(path, "a") as archive:
            archive.writestr("samples/second.json", "{}")
        self.entries[0]["eval_sha256"] = mod.digest(path)
        self.entries[0]["run_id"] = "sha256:" + mod.digest(path)
        self.entries[0]["eval_size_bytes"] = path.stat().st_size
        with self.assertRaises(ValueError):
            mod.build_packets(self.manifest, self.root)

    def test_real_pilot_has_sixteen_packets_and_thirty_two_unfilled_templates(self):
        manifest = json.loads((ROOT / "research/OFFLINE_AUDIT_MANIFEST.json").read_text())
        bundle = mod.build_packets(manifest, ROOT)
        self.assertEqual((bundle["packet_count"], bundle["annotation_template_count"]), (16, 32))
        for packet in bundle["packets"]:
            self.assertTrue(packet["prior_exposure"])
            self.assertNotIn("official_score", packet)
            self.assertNotIn("diagnostic_status", packet)


if __name__ == "__main__":
    unittest.main()
