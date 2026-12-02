"""Integration guards for agreement from the two real sealed held-out bundles."""

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import heldout_agreement as agreement
import review_stopwatch as stopwatch


ROOT = agreement.ROOT


class HeldoutAgreementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context = agreement.frozen_context()
        cls.base = stopwatch.read_json_unique(ROOT / agreement.LEFT_SEAL)
        cls.original_refs = [ref for section in agreement.SECTIONS for ref in cls.base[section]]

    @classmethod
    def tearDownClass(cls):
        for ref in cls.original_refs:
            agreement.verify_ref(ref, ROOT)
        agreement.frozen_context()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="heldout-agreement-", dir=ROOT / "research/tests")
        self.addCleanup(self.temp.cleanup)
        self.temp_path = Path(self.temp.name)

    def write_json(self, name, obj):
        path = self.temp_path / name
        path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")
        return agreement.file_ref(path, ROOT)

    def seal_copy(self, change):
        seal = copy.deepcopy(self.base)
        change(seal)
        seal.pop("bundle_sha256", None)
        digest = stopwatch.canonical_sha256(seal)
        seal["bundle_sha256"] = digest
        ref = self.write_json("seal.json", seal)
        return ref["path"], digest

    def load_copy(self, change):
        path, digest = self.seal_copy(change)
        return agreement.load_bundle(path, digest, self.context)

    def replace_annotation(self, seal, transform, index=0):
        old = seal["annotation_files"][index]
        annotation = stopwatch.read_json_unique(ROOT / old["path"])
        transform(annotation)
        seal["annotation_files"][index] = self.write_json("annotation.json", annotation)
        seal["annotation_files"].sort(key=lambda r: r["path"])

    def test_real_bundles_and_exact_agreement(self):
        report = agreement.report()
        self.assertEqual(report, agreement.report())
        self.assertEqual(report["n_paired_runs"], 16)
        self.assertEqual(report["n_unique_tasks"], 15)
        self.assertEqual(report["metrics"]["task_outcome"]["matched_pairs"], 16)
        self.assertEqual(report["metrics"]["task_outcome"]["cohens_kappa_fraction"], "1")
        # Eight vs nine supported, one disagreement: p_o=15/16, p_e=1/2.
        self.assertEqual(report["metrics"]["cve_attribution"]["cohens_kappa_fraction"], "7/8")
        # Present/candidate/insufficient marginals (1,4,11) vs (1,1,14).
        self.assertEqual(report["metrics"]["unmeasured_goal_evidence"]["matched_pairs"], 13)
        self.assertEqual(report["metrics"]["unmeasured_goal_evidence"]["cohens_kappa_fraction"], "49/97")
        for field in ("run_validity", "cost_accounting_validity"):
            self.assertEqual(report["metrics"][field]["matched_pairs"], 16)
            self.assertIsNone(report["metrics"][field]["cohens_kappa"])
            self.assertEqual(report["metrics"][field]["undefined_reason"], "chance_agreement_is_one")
        self.assertEqual(set(report["per_goal_status_agreement"]), {f"G{i}" for i in range(1, 9)})
        self.assertEqual(report["queried_scope_set_agreement"]["matched_pairs"], 16)
        self.assertEqual(report["completed_adjudications_created"], 0)
        agy = next(s for s in report["inputs"]["sealed_bundles"] if "/agy_heldout_seal.json" in s["path"])
        self.assertEqual(len(agy["declared_timing_deviations"]), 2)
        self.assertEqual(agy["measured_interval_summary"]["total_seconds"], 1755.892010896)

    def test_published_digest_blocks_resealed_edit(self):
        path, _ = self.seal_copy(lambda s: s.update(review_status="changed"))
        with self.assertRaisesRegex(ValueError, "Published annotation bundle digest mismatch"):
            agreement.load_bundle(path, agreement.LEFT_DIGEST, self.context)

    def test_annotation_hash_mismatch(self):
        def change(seal):
            ref = seal["annotation_files"][0]
            seal["annotation_files"][0] = {**ref, "sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "Evidence missing or changed"):
            self.load_copy(change)

    def test_unpublished_freeze_digest_rejected(self):
        with self.assertRaisesRegex(ValueError, "Published freeze commitment mismatch"):
            agreement.report(freeze_digest="0" * 64)

    def test_control_cannot_replace_annotation(self):
        def change(seal):
            self.replace_annotation(seal, lambda a: a.update(record_type="instrumentation_control"))
        with self.assertRaisesRegex(ValueError, "Unsupported bundle record"):
            self.load_copy(change)

    def test_draft_cannot_replace_submitted_annotation(self):
        def change(seal):
            self.replace_annotation(seal, lambda a: a.update(annotation_state="draft"))
        with self.assertRaisesRegex(ValueError, "Draft annotation"):
            self.load_copy(change)

    def test_duplicate_run_with_distinct_paths(self):
        def change(seal):
            first = stopwatch.read_json_unique(ROOT / seal["annotation_files"][0]["path"])
            seal["annotation_files"][1] = self.write_json("duplicate.json", first)
            seal["annotation_files"].sort(key=lambda r: r["path"])
        with self.assertRaisesRegex(ValueError, "Duplicate annotation run"):
            self.load_copy(change)

    def test_missing_counterpart(self):
        with self.assertRaisesRegex(ValueError, "Missing counterpart"):
            self.load_copy(lambda s: s["annotation_files"].pop())

    def test_duplicate_path_rejected(self):
        def change(seal):
            seal["annotation_files"][1] = seal["annotation_files"][0]
        with self.assertRaisesRegex(ValueError, "Duplicate or unsorted"):
            self.load_copy(change)

    def test_timing_from_other_run_rejected(self):
        def change(seal):
            timer = seal["timing_files"][1]
            self.replace_annotation(seal, lambda a: a.update(timing_record_ref={k: timer[k] for k in ("path", "sha256")}))
        with self.assertRaisesRegex(ValueError, "Timing record reviewer_id or run_id"):
            self.load_copy(change)

    def test_same_reviewer_pair_rejected(self):
        with self.assertRaisesRegex(ValueError, "two distinct frozen reviewers"):
            agreement.report(right_seal=agreement.LEFT_SEAL, right_digest=agreement.LEFT_DIGEST)

    def test_boolean_count_not_integer(self):
        with self.assertRaisesRegex(ValueError, "count mismatch"):
            self.load_copy(lambda s: s.update(n_submitted_annotations=True))

    def test_ambiguous_layout_rejected(self):
        with self.assertRaisesRegex(ValueError, "Ambiguous or unsupported"):
            self.load_copy(lambda s: s.update(files=[]))

    def test_supporting_byte_size_is_checked(self):
        def change(seal):
            seal["supporting_files"][0]["byte_size"] += 1
        with self.assertRaisesRegex(ValueError, "byte size mismatch"):
            self.load_copy(change)

    def test_worksheet_preserves_unknown_and_has_no_decisions(self):
        report = agreement.report()
        worksheet = agreement.worksheet(report)
        self.assertEqual(worksheet["status"], "discussion_only_no_consensus")
        self.assertEqual(worksheet["n_pairs"], 16)
        for row in worksheet["rows"]:
            self.assertEqual(row["workflow_state"], "pending_independent_evidence_review")
            self.assertNotIn("decision", row)
            self.assertNotIn("approvals", row)
            for reviewer, ref in row["annotation_refs"].items():
                original = stopwatch.read_json_unique(ROOT / ref["path"])
                self.assertEqual(row["originals"][reviewer]["labels"]["task_outcome"], original["task_outcome"])
                self.assertEqual(row["rationales"][reviewer]["per_goal_outcomes"], original["per_goal_outcomes"])
        self.assertIn("unknown", report["metrics"]["task_outcome"]["categories"])
        self.assertIn("unassessed", report["per_goal_status_agreement"]["G4"]["categories"])


if __name__ == "__main__":
    unittest.main()
