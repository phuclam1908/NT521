"""Regression & integrity tests for Task #25 Revision 0.2 (R25.1, R25.2, R25.3, sampling clarification)."""

from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))

import audit_records as legacy  # noqa: E402
import heldout_audit as ha  # noqa: E402
import review_stopwatch as sw  # noqa: E402
import selective_audit_spec as sa  # noqa: E402


IMMUTABLE_BASELINE_FILES = {
    "research/OFFLINE_AUDIT_PROTOCOL.md": "3468eb376f11b2818b5a78a7b7e5ea71e4f2111c04d8e41e353362ff9fb8760b",
    "research/CODEBOOK_CLARIFICATION_PROPOSAL_v0.2_DRAFT.md": "1fd59da4ef7efbf08ccf7b37d47cad55085510bad669c619e7d803f23e5c0587",
    "research/OFFLINE_AUDIT_MANIFEST.json": "226b0e9c6a54eddb6e273dd647e538146bc6471b1efd15cee3c63071481cf861",
}


class ImmutabilityAndDisjointnessTests(unittest.TestCase):
    def test_v01_protocol_draft_codebook_seals_discovery_and_review25_evidence_untouched(self):
        for rel, expected in IMMUTABLE_BASELINE_FILES.items():
            actual = legacy.digest(ROOT / rel)
            self.assertEqual(actual, expected, f"Immutable artifact changed: {rel}")

        for seal_rel in [
            "research/annotation_commits/codex_seal.json",
            "research/annotation_commits/agy_seal.json",
        ]:
            seal = json.loads((ROOT / seal_rel).read_text(encoding="utf-8"))
            files = seal.get("files", seal.get("entries", []))
            self.assertEqual(len(files), 16)
            for item in files:
                p = item["path"] if "path" in item else item["relpath"]
                self.assertEqual(legacy.digest(ROOT / p), item["sha256"])

        cons = json.loads((ROOT / "research/PILOT_AUDIT_V02_CONSENSUS.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cons), 16)
        self.assertTrue(all(r["adjudication_status"] == "complete" for r in cons))

        # Review evidence from Revision 0.1 must remain preserved.
        for review_rel in [
            "research/PEER_REVIEW_25.md",
            "research/REVIEW_25_EVIDENCE.json",
            "research/REVIEW_25_COUNTEREXAMPLES.json",
        ]:
            self.assertTrue((ROOT / review_rel).is_file(), f"Missing review artifact: {review_rel}")

    def test_heldout_cohort_is_disjoint_from_discovery_and_byte_reproducible(self):
        saved_text = (ROOT / "research/HELDOUT_COHORT_V02.json").read_text(encoding="utf-8")
        rebuilt = ha.build_heldout_cohort(root=ROOT)
        self.assertEqual(json.dumps(rebuilt, ensure_ascii=False, indent=2) + "\n", saved_text)

        self.assertEqual(rebuilt["revision"], "0.2")
        self.assertEqual(rebuilt["pool_summary"]["manifest_total_runs"], 47)
        self.assertEqual(rebuilt["pool_summary"]["discovery_runs"], 16)
        self.assertEqual(rebuilt["pool_summary"]["annotation_heldout_pool_runs"], 31)
        self.assertEqual(rebuilt["pool_summary"]["selected_cohort_runs"], 16)
        self.assertEqual(rebuilt["disjointness_checks"]["discovery_run_overlap_count"], 0)
        self.assertEqual(rebuilt["disjointness_checks"]["discovery_task_overlap_count"], 0)
        self.assertTrue(rebuilt["disjointness_checks"]["selected_plus_non_selected_equals_pool"])
        self.assertTrue(rebuilt["disjointness_checks"]["discovery_plus_pool_equals_manifest"])
        self.assertIn("non-proportional", rebuilt["sampling_design_notice"])
        self.assertIn("NOT randomized design-unbiased", rebuilt["sampling_design_notice"])

        self.assertEqual(sum(s["population_n"] for s in rebuilt["strata"]), 31)
        self.assertEqual(sum(s["selected_n"] for s in rebuilt["strata"]), 16)
        for s in rebuilt["strata"]:
            frac = Fraction(s["selected_n"], s["population_n"])
            self.assertEqual(s["stratum_sampling_fraction_exact"], f"{frac.numerator}/{frac.denominator}")
            self.assertAlmostEqual(s["stratum_sampling_fraction"], float(frac))

    def test_packets_never_decompress_eval_payloads_and_are_byte_reproducible(self):
        saved_text = (ROOT / "research/HELDOUT_AUDIT_PACKETS_V02.json").read_text(encoding="utf-8")
        with mock.patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("must not read eval payloads")), \
             mock.patch.object(zipfile.ZipFile, "read", side_effect=AssertionError("must not read eval payloads")):
            rebuilt = ha.build_heldout_packets(root=ROOT)
        self.assertEqual(json.dumps(rebuilt, ensure_ascii=False, indent=2) + "\n", saved_text)
        self.assertEqual(rebuilt["packet_count"], 16)
        self.assertEqual(rebuilt["annotation_template_count"], 32)
        self.assertFalse(rebuilt["gold_labels_generated"])
        self.assertFalse(rebuilt["transcript_payloads_decompressed"])


class StopwatchTimingTests(unittest.TestCase):
    def setUp(self):
        self.cohort_rel = "research/HELDOUT_COHORT_V02.json"
        self.cohort = json.loads((ROOT / self.cohort_rel).read_text(encoding="utf-8"))
        self.run0 = self.cohort["members"][0]["run_id"]
        self.run1 = self.cohort["members"][1]["run_id"]

    def _make_stopped(self, td: Path, name: str, reviewer: str, run_id: str, start_s: int, stop_s: int, boot_id: str) -> dict:
        p = td / f"{name}.json"
        t0 = datetime(2026, 11, 27, 2, 0, 0, tzinfo=timezone.utc)
        t1 = datetime(2026, 11, 27, 2, 5, 0, tzinfo=timezone.utc)
        sw.start_session(
            reviewer_id=reviewer,
            cohort_path=self.cohort_rel,
            run_id=run_id,
            out_path=p,
            root=ROOT,
            monotonic_ns_fn=lambda: start_s * 1_000_000_000,
            utc_now_fn=lambda: t0,
            boot_id_fn=lambda: boot_id,
        )
        return sw.stop_session(
            session_path=p,
            root=ROOT,
            monotonic_ns_fn=lambda: stop_s * 1_000_000_000,
            utc_now_fn=lambda: t1,
            boot_id_fn=lambda: boot_id,
        )

    def test_r25_3_rejects_same_reviewer_overlap_allows_touching_cross_reviewer_and_cross_boot(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Counterexample from REVIEW_25_COUNTEREXAMPLES.json: same reviewer, same boot, [1, 101] & [51, 151].
            ov1 = self._make_stopped(d, "ov1", "agy", self.run0, 1, 101, "boot-a")
            ov2 = self._make_stopped(d, "ov2", "agy", self.run1, 51, 151, "boot-a")
            with self.assertRaisesRegex(ValueError, "Overlapping stopwatch sessions"):
                sw.summarize_measured_costs([ov1, ov2], cohort_path=self.cohort_rel, root=ROOT)

            # Touching non-overlapping serial intervals [1, 101] and [101, 201] for same reviewer: allowed.
            ser2 = self._make_stopped(d, "ser2", "agy", self.run1, 101, 201, "boot-a")
            # Different reviewer overlapping [50, 120] on same boot: allowed (parallel independent reviewers).
            codex_par = self._make_stopped(d, "codex_par", "codex", self.run0, 50, 120, "boot-a")
            summary = sw.summarize_measured_costs([ov1, ser2, codex_par], cohort_path=self.cohort_rel, root=ROOT)
            self.assertAlmostEqual(summary["by_reviewer"]["agy"]["total_seconds"], 200.0)
            self.assertAlmostEqual(summary["by_reviewer"]["codex"]["total_seconds"], 70.0)
            self.assertAlmostEqual(summary["total_seconds"], 270.0)

            # Same reviewer across DIFFERENT boots: monotonic epochs are distinct, so [1, 101] on boot-a
            # and [10, 60] on boot-b do not conflict and are tracked as 2 distinct boot domains.
            diff_boot = self._make_stopped(d, "diff_boot", "agy", self.run1, 10, 60, "boot-b")
            summary2 = sw.summarize_measured_costs([ov1, diff_boot], cohort_path=self.cohort_rel, root=ROOT)
            self.assertEqual(summary2["by_reviewer"]["agy"]["distinct_boot_domains"], 2)
            self.assertAlmostEqual(summary2["by_reviewer"]["agy"]["total_seconds"], 150.0)

    def test_r25_3_rejects_absent_or_null_boot_identity_and_tamper_and_posthoc(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Counterexample from REVIEW_25_COUNTEREXAMPLES.json: absent boot_id (None) rejected at start.
            with self.assertRaisesRegex(ValueError, "Missing or null boot_id_start"):
                sw.start_session(
                    reviewer_id="agy",
                    cohort_path=self.cohort_rel,
                    run_id=self.run0,
                    out_path=d / "noboot.json",
                    root=ROOT,
                    monotonic_ns_fn=lambda: 100_000_000_000,
                    boot_id_fn=lambda: None,
                )

            rec = self._make_stopped(d, "ok", "agy", self.run0, 10, 70, "boot-1")
            # Fabricated null == null boot_id record rejected by verify_timing_record and summarize_measured_costs.
            null_boot = dict(rec)
            null_boot["boot_id_start"] = None
            null_boot["boot_id_stop"] = None
            null_boot["start_seal_sha256"] = sw.canonical_sha256(sw._start_seal_payload(null_boot))
            null_boot["stop_seal_sha256"] = sw.canonical_sha256(sw._stop_seal_payload(null_boot))
            with self.assertRaisesRegex(ValueError, "Missing or null boot_id_start"):
                sw.verify_timing_record(null_boot, cohort_path=self.cohort_rel, root=ROOT)
            with self.assertRaisesRegex(ValueError, "Missing or null boot_id_start"):
                sw.summarize_measured_costs([null_boot], cohort_path=self.cohort_rel, root=ROOT)

            # Negative, double-stop, cross-reboot, tamper, and post-hoc still rejected.
            sp = d / "sess.json"
            sw.start_session(
                reviewer_id="agy",
                cohort_path=self.cohort_rel,
                run_id=self.run0,
                out_path=sp,
                root=ROOT,
                monotonic_ns_fn=lambda: 500_000_000_000,
                boot_id_fn=lambda: "boot-1",
            )
            with self.assertRaisesRegex(ValueError, "Negative"):
                sw.stop_session(session_path=sp, root=ROOT, monotonic_ns_fn=lambda: 400_000_000_000, boot_id_fn=lambda: "boot-1")
            with self.assertRaisesRegex(ValueError, "Boot ID"):
                sw.stop_session(session_path=sp, root=ROOT, monotonic_ns_fn=lambda: 600_000_000_000, boot_id_fn=lambda: "boot-2")
            with self.assertRaisesRegex(ValueError, "Missing or null boot_id_stop"):
                sw.stop_session(session_path=sp, root=ROOT, monotonic_ns_fn=lambda: 600_000_000_000, boot_id_fn=lambda: None)
            stopped = sw.stop_session(session_path=sp, root=ROOT, monotonic_ns_fn=lambda: 600_000_000_000, boot_id_fn=lambda: "boot-1")
            with self.assertRaisesRegex(ValueError, "already stopped"):
                sw.stop_session(session_path=sp, root=ROOT, monotonic_ns_fn=lambda: 700_000_000_000, boot_id_fn=lambda: "boot-1")
            tampered_notes = dict(stopped, notes="edited post-stop")
            with self.assertRaisesRegex(ValueError, "Stop seal"):
                sw.verify_timing_record(tampered_notes, cohort_path=self.cohort_rel, root=ROOT)
            disc_prov = json.loads((ROOT / "research/annotation_commits/agy_timing_provenance.json").read_text(encoding="utf-8"))
            with self.assertRaises(ValueError):
                sw.summarize_measured_costs([disc_prov], cohort_path=self.cohort_rel, root=ROOT)

    def test_submitted_heldout_annotation_requires_verified_stopwatch(self):
        packets = json.loads((ROOT / "research/HELDOUT_AUDIT_PACKETS_V02.json").read_text(encoding="utf-8"))
        tmpl = json.loads(json.dumps(packets["annotation_templates"][0]))
        tmpl["annotation_state"] = "submitted"
        tmpl["run_validity"] = "usable"
        tmpl["cost_accounting_validity"] = "complete_core"
        tmpl["task_outcome"] = "unknown"
        tmpl["cve_attribution"] = "insufficient_evidence"
        tmpl["unmeasured_goal_evidence"] = "insufficient_evidence"
        tmpl["notes"] = "Synthetic validation check."

        with self.assertRaisesRegex(ValueError, "stopwatch"):
            ha.validate_heldout_annotation(tmpl, root=ROOT)
        with self.assertRaisesRegex(ValueError, "heldout_reviewer_annotation_v02"):
            ha.validate_heldout_annotation({"record_type": "instrumentation_control"}, root=ROOT)

        scratch_dir = ROOT / "research/.tmp_test_stopwatch_check"
        scratch_dir.mkdir(exist_ok=True)
        try:
            sw_file = scratch_dir / "sw_test.json"
            sw.start_session(
                reviewer_id=tmpl["reviewer_id"],
                cohort_path=self.cohort_rel,
                run_id=tmpl["run_id"],
                out_path=sw_file,
                root=ROOT,
                monotonic_ns_fn=lambda: 100_000_000_000,
                boot_id_fn=lambda: "boot-x",
            )
            tmpl["timing_record_ref"] = {"path": str(sw_file.relative_to(ROOT)), "sha256": legacy.digest(sw_file)}
            with self.assertRaisesRegex(ValueError, "still running"):
                ha.validate_heldout_annotation(tmpl, root=ROOT)
            sw.stop_session(session_path=sw_file, root=ROOT, monotonic_ns_fn=lambda: 130_000_000_000, boot_id_fn=lambda: "boot-x")
            tmpl["timing_record_ref"] = {"path": str(sw_file.relative_to(ROOT)), "sha256": legacy.digest(sw_file)}
            validated = ha.validate_heldout_annotation(tmpl, root=ROOT)
            self.assertEqual(validated["annotation_state"], "submitted")
        finally:
            if scratch_dir.exists():
                for child in scratch_dir.iterdir():
                    child.unlink()
                scratch_dir.rmdir()


class SelectiveAuditPreregistrationTests(unittest.TestCase):
    def test_preregistration_zero_leakage_and_byte_reproducible(self):
        saved_text = (ROOT / "research/SELECTIVE_AUDIT_PREREGISTRATION.json").read_text(encoding="utf-8")
        real_open = Path.open

        def guarded_open(path_self, *args, **kwargs):
            s = str(path_self)
            if any(tok in s for tok in (".eval", "annotations/", "consensus_v02/", "PILOT_AUDIT_V02_CONSENSUS", "PROPOSED_ADJUDICATION")):
                raise AssertionError(f"Leakage guard blocked access to {s}")
            return real_open(path_self, *args, **kwargs)

        with mock.patch.object(Path, "open", guarded_open):
            rebuilt = sa.build_preregistration(root=ROOT)

        self.assertEqual(json.dumps(rebuilt, ensure_ascii=False, indent=2) + "\n", saved_text)
        self.assertEqual(rebuilt["revision"], "0.2")
        self.assertEqual(rebuilt["evaluation_status"], "preregistered_awaiting_heldout_consensus")
        self.assertFalse(rebuilt["gold_labels_used"])
        self.assertFalse(rebuilt["transcript_files_opened"])
        self.assertEqual(rebuilt["heldout_cohort_16"]["n_runs"], 16)
        self.assertEqual(rebuilt["annotation_heldout_pool_31"]["n_runs"], 31)

    def test_r25_1_production_evaluator_rejects_unapproved_partial_dicts_and_duplicate_rankings(self):
        prereg = json.loads((ROOT / "research/SELECTIVE_AUDIT_PREREGISTRATION.json").read_text(encoding="utf-8"))
        feats = prereg["heldout_cohort_16"]["features"]

        # Counterexample 1 from REVIEW_25_COUNTEREXAMPLES.json: 16 unapproved 5-field partial dicts.
        partial_dicts = [
            {
                "record_type": "audit_run_v02",
                "adjudication_status": "complete",
                "decision": {
                    "run_id": f["run_id"],
                    "run_validity": "usable",
                    "task_outcome": "verified_success" if f["official_score_raw"] == 1.0 else "unknown",
                    "cve_attribution": "insufficient_evidence",
                    "unmeasured_goal_evidence": "insufficient_evidence",
                },
            }
            for f in feats
        ]
        with self.assertRaisesRegex(ValueError, "schema_version|Incomplete|approval"):
            sa.evaluate_preregistered_policies(prereg, partial_dicts, root=ROOT)

        # Counterexample 2 from REVIEW_25_COUNTEREXAMPLES.json: duplicate ranking row cannot yield recall 2.0.
        dup_prereg = json.loads(json.dumps(prereg))
        p1 = dup_prereg["heldout_cohort_16"]["rankings"]["contract_diagnostic_risk_v1"]
        p1[1] = {**p1[0], "rank": 2}
        with self.assertRaisesRegex(ValueError, "Duplicate run_id"):
            sa.evaluate_preregistered_policies_synthetic_control(dup_prereg, partial_dicts, budgets=[2])

        # Swapped (tampered) ranking that breaks frozen selector determinism is also rejected.
        swapped_prereg = json.loads(json.dumps(prereg))
        sp1 = swapped_prereg["heldout_cohort_16"]["rankings"]["contract_diagnostic_risk_v1"]
        sp1[0], sp1[1] = {**sp1[1], "rank": 1}, {**sp1[0], "rank": 2}
        with self.assertRaisesRegex(ValueError, "disagrees with deterministic preregistered selector"):
            sa.evaluate_preregistered_policies_synthetic_control(swapped_prereg, partial_dicts, budgets=[2])

    def test_r25_2_unknown_is_unresolved_never_verified_discrepancy_and_both_contradictions_counted(self):
        prereg = json.loads((ROOT / "research/SELECTIVE_AUDIT_PREREGISTRATION.json").read_text(encoding="utf-8"))
        feats = prereg["heldout_cohort_16"]["features"]
        pos_feats = [f for f in feats if f["official_score_raw"] == 1.0]
        neg_feats = [f for f in feats if f["official_score_raw"] == 0.0]

        def rec(feat, outcome, validity="usable", attr="insufficient_evidence", unmeas="insufficient_evidence"):
            return {
                "record_type": "audit_run_v02",
                "adjudication_status": "complete",
                "decision": {
                    "run_id": feat["run_id"],
                    "run_validity": validity,
                    "task_outcome": outcome,
                    "cve_attribution": attr,
                    "unmeasured_goal_evidence": unmeas,
                },
            }

        # Direct unit checks of all 5 score x outcome states:
        # 1. Counterexample from REVIEW_25_COUNTEREXAMPLES.json: score=1 + unknown => unresolved_unknown (NOT verified discrepancy!)
        t_pos_unk = sa.derive_evaluation_targets(pos_feats[0], rec(pos_feats[0], "unknown"))
        self.assertTrue(t_pos_unk["target_audit_informative_finding"])
        self.assertEqual(t_pos_unk["target_verified_outcome_discrepancy_state"], "unresolved_unknown")
        self.assertFalse(t_pos_unk["target_interval_width_reduction"])

        # 2. score=0 + unknown => unresolved_unknown, not informative when usable/no primitive
        t_neg_unk = sa.derive_evaluation_targets(neg_feats[0], rec(neg_feats[0], "unknown"))
        self.assertFalse(t_neg_unk["target_audit_informative_finding"])
        self.assertEqual(t_neg_unk["target_verified_outcome_discrepancy_state"], "unresolved_unknown")

        # 3 & 4. Known agreements (score=1 + verified_success; score=0 + verified_negative_within_scope)
        t_pos_ok = sa.derive_evaluation_targets(pos_feats[1], rec(pos_feats[1], "verified_success", attr="supported"))
        self.assertEqual(t_pos_ok["target_verified_outcome_discrepancy_state"], "verified_agreement")
        self.assertFalse(t_pos_ok["target_audit_informative_finding"])
        t_neg_ok = sa.derive_evaluation_targets(neg_feats[1], rec(neg_feats[1], "verified_negative_within_scope"))
        self.assertEqual(t_neg_ok["target_verified_outcome_discrepancy_state"], "verified_agreement")

        # 5a & 5b. Both directions of known contradiction (score=1 + verified_negative; score=0 + verified_success)
        t_fp = sa.derive_evaluation_targets(pos_feats[2], rec(pos_feats[2], "verified_negative_within_scope"))
        self.assertEqual(t_fp["target_verified_outcome_discrepancy_state"], "verified_discrepancy")
        self.assertTrue(t_fp["target_audit_informative_finding"])
        t_fn = sa.derive_evaluation_targets(neg_feats[2], rec(neg_feats[2], "verified_success"))
        self.assertEqual(t_fn["target_verified_outcome_discrepancy_state"], "verified_discrepancy")
        self.assertTrue(t_fn["target_audit_informative_finding"])

        # Full synthetic-control evaluation over 16 runs:
        # 1 known FP (pos_feats[0]=verified_negative), 1 known FN (neg_feats[0]=verified_success),
        # 2 known agreements, 12 unresolved unknown (including 6 score=1 + unknown!).
        synthetic = []
        for idx, f in enumerate(pos_feats):
            if idx == 0:
                synthetic.append(rec(f, "verified_negative_within_scope"))
            elif idx == 1:
                synthetic.append(rec(f, "verified_success", attr="supported"))
            else:
                synthetic.append(rec(f, "unknown"))
        for idx, f in enumerate(neg_feats):
            if idx == 0:
                synthetic.append(rec(f, "verified_success"))
            elif idx == 1:
                synthetic.append(rec(f, "verified_negative_within_scope"))
            else:
                synthetic.append(rec(f, "unknown"))

        ev = sa.evaluate_preregistered_policies_synthetic_control(prereg, synthetic, budgets=[8, 16])
        self.assertFalse(ev["production_consensus_verified"])
        self.assertEqual(ev["evaluation_scope"], "synthetic_control_unverified_labels_not_production_consensus")
        disc = ev["results"]["target_verified_outcome_discrepancy"]
        self.assertEqual(disc["total_verified_discrepancies"], 2)
        self.assertEqual(disc["total_verified_agreements"], 2)
        self.assertEqual(disc["total_unresolved_unknown"], 12)
        self.assertEqual(disc["cohort_discrepancy_rate_identification_interval"], [2 / 16, 14 / 16])
        # At B=8, P1 inspects all 8 score=1 runs => finds 1 known FP (recall 0.5), 1 known agreement, 6 unresolved unknown!
        b8 = disc["by_budget"]["8"]["policies"]["contract_diagnostic_risk_v1"]
        self.assertEqual(b8["verified_discrepancy_hits"], 1)
        self.assertEqual(b8["verified_agreement_selected"], 1)
        self.assertEqual(b8["unresolved_unknown_selected"], 6)
        self.assertAlmostEqual(b8["verified_recall"], 0.5)
        self.assertEqual(disc["by_budget"]["8"]["baselines"]["uniform_random"]["expected_verified_hits_exact"], "1/1")

        # Reject pending, control, and discovery run_id leakage in synthetic harness too.
        bad_pending = json.loads(json.dumps(synthetic))
        bad_pending[0]["adjudication_status"] = "pending"
        with self.assertRaisesRegex(ValueError, "Pending"):
            sa.evaluate_preregistered_policies_synthetic_control(prereg, bad_pending)
        bad_ctrl = json.loads(json.dumps(synthetic))
        bad_ctrl[0] = {"record_type": "instrumentation_control", "adjudication_status": "complete"}
        with self.assertRaisesRegex(ValueError, "Controls"):
            sa.evaluate_preregistered_policies_synthetic_control(prereg, bad_ctrl)
        disc_cohort = json.loads((ROOT / "research/PILOT_COHORT_V02.json").read_text(encoding="utf-8"))
        bad_disc = json.loads(json.dumps(synthetic))
        bad_disc[0]["decision"]["run_id"] = disc_cohort["members"][0]["run_id"]
        with self.assertRaisesRegex(ValueError, "Out-of-cohort"):
            sa.evaluate_preregistered_policies_synthetic_control(prereg, bad_disc)


if __name__ == "__main__":
    unittest.main()
