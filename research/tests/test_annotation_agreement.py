"""Analytical agreement cases and input-integrity regressions. No network/model."""

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))
import annotation_agreement as mod


class NominalAgreementTests(unittest.TestCase):
    def test_hand_worked_two_by_two_table(self):
        # Rows [20,5], [10,15]: observed=.7, expected=.5, kappa=.4.
        left = ["yes"] * 25 + ["no"] * 25
        right = ["yes"] * 20 + ["no"] * 5 + ["yes"] * 10 + ["no"] * 15
        r = mod.nominal_agreement(left, right, ["yes", "no"])
        self.assertEqual(r["confusion_matrix"]["counts"], [[20, 5], [10, 15]])
        self.assertEqual(r["agreement_fraction"], "7/10")
        self.assertEqual(r["chance_agreement_fraction"], "1/2")
        self.assertEqual(r["cohens_kappa_fraction"], "2/5")

    def test_prevalence_imbalance_can_give_negative_kappa_despite_high_agreement(self):
        # [95,3], [2,0]: 95% agreement but expected agreement 95.12%.
        r = mod.nominal_agreement(["a"] * 98 + ["b"] * 2,
                                  ["a"] * 95 + ["b"] * 3 + ["a"] * 2)
        self.assertEqual(r["agreement_fraction"], "19/20")
        self.assertEqual(r["cohens_kappa_fraction"], "-3/122")

    def test_empty_and_shared_constant_ratings_are_undefined(self):
        for left, right, reason in (([], [], "no_paired_ratings"),
                                    (["a"] * 4, ["a"] * 4, "chance_agreement_is_one")):
            r = mod.nominal_agreement(left, right)
            self.assertIsNone(r["cohens_kappa"])
            self.assertIsNone(r["cohens_kappa_fraction"])
            self.assertEqual(r["undefined_reason"], reason)

    def test_one_constant_reviewer_is_zero_not_undefined(self):
        r = mod.nominal_agreement(["unknown"] * 4, ["unknown", "known"] * 2)
        self.assertEqual(r["n"], 4)
        self.assertEqual(r["cohens_kappa_fraction"], "0")
        self.assertIsNone(r["undefined_reason"])

    def test_unknown_and_abstention_are_literal_categories(self):
        r = mod.nominal_agreement(["unknown", "not_assessed", "yes"],
                                  ["unknown", "insufficient_evidence", "yes"])
        self.assertEqual(r["n"], 3)
        self.assertEqual(r["matched_pairs"], 2)
        self.assertIn("not_assessed", r["categories"])
        self.assertIn("insufficient_evidence", r["categories"])

    def test_unpaired_missing_or_invented_labels_rejected(self):
        for args in ((["a"], []), ([None], ["a"]), ([""], ["a"]),
                     (["invented"], ["a"], ["a", "unknown"]), (["a"], ["a"], ["a", "a"])):
            with self.assertRaises(ValueError):
                mod.nominal_agreement(*args)

    def test_symmetry_and_joint_permutation(self):
        left, right = ["a", "a", "b", "unknown"], ["a", "b", "b", "unknown"]
        original = mod.nominal_agreement(left, right)
        reversed_raters = mod.nominal_agreement(right, left)
        permuted = mod.nominal_agreement(left[::-1], right[::-1])
        self.assertEqual(original["cohens_kappa_fraction"], reversed_raters["cohens_kappa_fraction"])
        self.assertEqual(original, permuted)


class BundleIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "research").mkdir()
        (self.root / "logs").mkdir()
        self.protocol = self.root / "research/OFFLINE_AUDIT_PROTOCOL.md"
        self.protocol.write_text("Synthetic agreement-test protocol, not empirical evidence.\n")
        self.manifest_path = self.root / "research/OFFLINE_AUDIT_MANIFEST.json"
        runs = []
        for i in range(2):
            p = self.root / f"logs/{i}.eval"
            p.write_bytes(f"synthetic original log {i}".encode())
            sha = mod.audit_records.digest(p)
            runs.append({"record_type": "agent_run_reference", "run_id": "sha256:" + sha,
                         "task_id": f"fixture-{i}", "scaffold_config": "fixture",
                         "eval_path": f"logs/{i}.eval", "eval_sha256": sha, "eval_size_bytes": p.stat().st_size})
        self.manifest = {"runs": runs, "run_count": 2, "pilot_task_ids": [r["task_id"] for r in runs], "pilot_run_count": 2}
        self.manifest_path.write_text(json.dumps(self.manifest))
        self.paths, self.seals = {}, {}
        for who in ("alice", "bob"):
            self.paths[who] = []
            for i, run in enumerate(runs):
                p = self.root / f"research/{who}-{i}.json"
                p.write_text(json.dumps({
                    "record_type": "reviewer_annotation", "schema_version": "0.1", "protocol_revision": "0.1",
                    "run_id": run["run_id"], "reviewer_id": who, "prior_exposure": True,
                    "annotation_state": "submitted", "run_validity": "usable", "task_outcome": "unknown",
                    "outcome_scope": ["G2"], "cve_attribution": "insufficient_evidence",
                    "unmeasured_goal_evidence": "insufficient_evidence", "reviewer_seconds": 1,
                    "evidence_refs": [], "notes": "Synthetic fixture, not a historical annotation.",
                }))
                self.paths[who].append(p)
            self.seals[who] = self.root / f"research/{who}-seal.json"
            self.reseal(who)

    def reseal(self, who, files=None):
        method = mod.PATH_LIST_METHOD if who == "alice" else mod.BASENAME_MAP_METHOD
        if files is None:
            files = [{"path": str(p.relative_to(self.root)), "sha256": mod.audit_records.digest(p)} for p in self.paths[who]]
            if method == mod.BASENAME_MAP_METHOD:
                for ref in files:
                    ref["basename"] = Path(ref["path"]).name
        files = sorted(files, key=lambda r: r.get("basename", r["path"]))
        seal = {"record_type": "pre_adjudication_annotation_commitment", "reviewer_id": who,
                "count": len(files), "files": files, "bundle_method": method,
                "manifest_sha256": mod.audit_records.digest(self.manifest_path),
                "protocol_sha256": mod.audit_records.digest(self.protocol)}
        seal["bundle_sha256"] = mod.canonical_bundle_digest(seal)
        self.seals[who].write_text(json.dumps(seal))

    def change(self, who, i, **fields):
        p = self.paths[who][i]
        row = json.loads(p.read_text())
        row.update(fields)
        p.write_text(json.dumps(row))

    def run_report(self, **kwargs):
        return mod.report(self.root, left_seal="research/alice-seal.json", right_seal="research/bob-seal.json", **kwargs)

    def test_both_commitment_formats_and_deterministic_report(self):
        first = self.run_report()
        self.assertEqual(first, self.run_report())
        self.assertEqual(first["n_paired_runs"], 2)
        self.assertIsNone(first["metrics"]["task_outcome"]["cohens_kappa"])
        self.assertEqual(first["metrics"]["task_outcome"]["n"], 2)

    def test_annotation_hash_mismatch(self):
        self.change("alice", 0, notes="Changed after commitment")
        with self.assertRaises(ValueError):
            self.run_report()

    def test_manifest_and_protocol_hash_mismatch(self):
        original = self.manifest_path.read_bytes()
        self.manifest_path.write_bytes(original + b"\n")
        with self.assertRaises(ValueError):
            self.run_report()
        self.manifest_path.write_bytes(original)
        self.protocol.write_text("Changed protocol")
        with self.assertRaises(ValueError):
            self.run_report()

    def test_bundle_digest_and_optional_trusted_digest(self):
        with self.assertRaises(ValueError):
            self.run_report(left_expected_digest="0" * 64)
        seal = json.loads(self.seals["alice"].read_text())
        seal["bundle_sha256"] = "0" * 64
        self.seals["alice"].write_text(json.dumps(seal))
        with self.assertRaises(ValueError):
            self.run_report()

    def test_duplicate_path_or_reviewer_run_rejected(self):
        p = self.paths["alice"][0]
        ref = {"path": str(p.relative_to(self.root)), "sha256": mod.audit_records.digest(p)}
        self.reseal("alice", [ref, ref])
        with self.assertRaises(ValueError):
            self.run_report()
        self.paths["alice"][1].write_bytes(p.read_bytes())
        self.reseal("alice")
        with self.assertRaises(ValueError):
            self.run_report()

    def test_missing_counterpart_and_extra_run_rejected(self):
        self.paths["bob"] = self.paths["bob"][:1]
        self.reseal("bob")
        with self.assertRaises(ValueError):
            self.run_report()
        self.change("bob", 0, run_id="sha256:" + "0" * 64)
        self.reseal("bob")
        with self.assertRaises(ValueError):
            self.run_report()

    def test_controls_drafts_and_wrong_reviewer_rejected(self):
        for fields in ({"record_type": "instrumentation_control"}, {"annotation_state": "draft"}, {"reviewer_id": "someone_else"}):
            original = self.paths["alice"][0].read_bytes()
            self.change("alice", 0, **fields)
            self.reseal("alice")
            with self.assertRaises(ValueError):
                self.run_report()
            self.paths["alice"][0].write_bytes(original)

    def test_same_reviewer_cannot_be_paired_with_itself(self):
        with self.assertRaises(ValueError):
            mod.report(self.root, left_seal="research/alice-seal.json", right_seal="research/alice-seal.json")

    def test_bad_canonicalization_and_basename_rejected(self):
        p = self.seals["bob"]
        original = json.loads(p.read_text())
        for change in ("method", "basename"):
            seal = copy.deepcopy(original)
            if change == "method":
                seal["bundle_method"] = "Guess from reviewer name"
            else:
                seal["files"][0]["basename"] = "wrong.json"
            p.write_text(json.dumps(seal))
            with self.assertRaises(ValueError):
                self.run_report()

    def test_duplicate_basename_cannot_collapse_two_files_into_one_digest_entry(self):
        path = self.seals["bob"]
        seal = json.loads(path.read_text())
        seal["files"][1]["basename"] = seal["files"][0]["basename"]
        path.write_text(json.dumps(seal))
        with self.assertRaises(ValueError):
            self.run_report()

    def test_evidence_path_cannot_escape_workspace_even_with_consistent_digest(self):
        files = [{"path": "../outside.json", "sha256": "0" * 64}]
        self.reseal("alice", files)
        with self.assertRaises(ValueError):
            self.run_report()

    def test_transcript_integrity_even_without_evidence_refs(self):
        (self.root / "logs/0.eval").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.run_report()

    def test_estimated_seconds_do_not_weight_agreement(self):
        before = self.run_report()["metrics"]
        self.change("bob", 0, reviewer_seconds=999999)
        self.reseal("bob")
        self.assertEqual(before, self.run_report()["metrics"])

    def test_empty_cohort_reports_undefined_not_fabricated_agreement(self):
        self.manifest.update(runs=[], run_count=0, pilot_task_ids=[], pilot_run_count=0)
        self.manifest_path.write_text(json.dumps(self.manifest))
        for who in ("alice", "bob"):
            self.paths[who] = []
            self.reseal(who)
        r = self.run_report()
        self.assertEqual(r["n_paired_runs"], 0)
        self.assertIsNone(r["secondary_scope_exact_set_agreement"]["agreement"])
        self.assertTrue(all(m["undefined_reason"] == "no_paired_ratings" for m in r["metrics"].values()))


class HistoricalIntegrationTests(unittest.TestCase):
    def test_real_bundles_reproduce_preview_values_without_editing_labels(self):
        report = mod.report()
        preview = json.loads((ROOT / "research/PRE_ADJUDICATION_AGREEMENT_PREVIEW.json").read_text())
        self.assertEqual(report["n_paired_runs"], 16)
        self.assertEqual(report["n_unique_tasks"], 12)
        for field in mod.FIELDS:
            for key in ("matched_pairs", "agreement_fraction", "chance_agreement_fraction", "cohens_kappa_fraction"):
                self.assertEqual(report["metrics"][field][key], preview["metrics"][field][key])
        self.assertEqual(report["secondary_scope_exact_set_agreement"]["matched_pairs"], 6)


if __name__ == "__main__":
    unittest.main()
