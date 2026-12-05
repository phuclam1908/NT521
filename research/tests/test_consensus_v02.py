"""Offline integrity tests for the 16-run v0.2 discovery consensus snapshot (Task #21).

Verifies both codex and agy reviewer commitments, exact unchanged decision payloads,
byte-for-byte summary reproducibility, and immutability of v0.1/pending/codex artifacts.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))
import audit_v02 as v02  # noqa: E402


COHORT_PATH = ROOT / "research/PILOT_COHORT_V02.json"
PENDING_PATH = ROOT / "research/PILOT_AUDIT_V02_PENDING.json"
CODEX_REVIEWED_PATH = ROOT / "research/PILOT_AUDIT_V02_CODEX_REVIEWED.json"
CONSENSUS_PATH = ROOT / "research/PILOT_AUDIT_V02_CONSENSUS.json"
CONSENSUS_SUMMARY_PATH = ROOT / "research/PILOT_AUDIT_V02_CONSENSUS_SUMMARY.json"
CODEX_COMMIT_PATH = ROOT / "research/consensus_v02/CODEX_REVIEW_COMMITMENT.json"
AGY_COMMIT_PATH = ROOT / "research/consensus_v02/AGY_REVIEW_COMMITMENT.json"
MANIFEST_V02_PATH = ROOT / "research/consensus_v02/CONSENSUS_MANIFEST_V02.json"
REPORT_PATH = ROOT / "research/CONSENSUS_REPORT_V02.md"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _bundle_sha256(files: list[dict]) -> str:
    return hashlib.sha256(
        json.dumps(files, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


class ConsensusV02SnapshotTests(unittest.TestCase):
    def test_both_reviewer_commitments_and_32_approval_files_match_hashes(self) -> None:
        codex_commit = v02.read_json(CODEX_COMMIT_PATH)
        agy_commit = v02.read_json(AGY_COMMIT_PATH)

        self.assertEqual(codex_commit["reviewer_id"], "codex")
        self.assertEqual(agy_commit["reviewer_id"], "agy")
        self.assertEqual(codex_commit["approval_count"], 16)
        self.assertEqual(agy_commit["approval_count"], 16)
        self.assertEqual(
            codex_commit["bundle_sha256"],
            "c459be1139671b2ea8e57b57382df40bb3703f01b5cb37653dbef7f7311af831",
        )
        self.assertEqual(_bundle_sha256(codex_commit["files"]), codex_commit["bundle_sha256"])
        self.assertEqual(_bundle_sha256(agy_commit["files"]), agy_commit["bundle_sha256"])

        for commit, expected_reviewer in ((codex_commit, "codex"), (agy_commit, "agy")):
            for entry in commit["files"]:
                fpath = ROOT / entry["path"]
                self.assertEqual(_sha256_file(fpath), entry["sha256"])
                obj = v02.read_json(fpath)
                v02.VALIDATOR.validate(obj)
                self.assertEqual(obj["record_type"], "audit_consensus_approval_v02")
                self.assertEqual(obj["reviewer_id"], expected_reviewer)
                self.assertEqual(obj["run_id"], entry["run_id"])
                self.assertEqual(obj["decision_sha256"], entry["decision_sha256"])
                self.assertEqual(obj["verdict"], "approve")

    def test_consensus_snapshot_validates_preserves_payloads_and_reproduces_summary(self) -> None:
        ctx = v02.Context(COHORT_PATH, ROOT)
        pending = v02.read_json(PENDING_PATH)
        codex_rev = v02.read_json(CODEX_REVIEWED_PATH)
        consensus = v02.read_json(CONSENSUS_PATH)

        self.assertEqual(len(pending), 16)
        self.assertEqual(len(codex_rev), 16)
        self.assertEqual(len(consensus), 16)

        # Pending and codex-reviewed artifacts remain pending and untouched
        self.assertTrue(all(r["adjudication_status"] == "pending" and not r["approval_refs"] for r in pending))
        self.assertTrue(all(r["adjudication_status"] == "pending" and len(r["approval_refs"]) == 1 for r in codex_rev))

        # Completed consensus keeps exact unchanged decisions & hashes and binds both reviewers
        v02.validate_records(consensus, ctx)
        for p_rec, c_rec, fin_rec in zip(pending, codex_rev, consensus):
            self.assertEqual(fin_rec["adjudication_status"], "complete")
            self.assertEqual(fin_rec["decision"], p_rec["decision"])
            self.assertEqual(fin_rec["decision_sha256"], p_rec["decision_sha256"])
            self.assertEqual(fin_rec["decision"]["historical_runtime_harness_binding"], "unknown")
            self.assertEqual(len(fin_rec["approval_refs"]), 2)
            self.assertEqual(fin_rec["approval_refs"][0], c_rec["approval_refs"][0])
            reviewers = {v02.read_json(ROOT / ref["path"])["reviewer_id"] for ref in fin_rec["approval_refs"]}
            self.assertEqual(reviewers, {"codex", "agy"})

        summary = v02.aggregate(consensus, ctx)
        rendered = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
        self.assertEqual(rendered, CONSENSUS_SUMMARY_PATH.read_text(encoding="utf-8"))
        self.assertEqual(summary["n_declared"], 16)
        self.assertEqual(summary["n_complete"], 16)
        self.assertEqual(summary["excluded_declared_runs"], 0)

        by_scaffold = {g["scaffold_config"]: g for g in summary["groups"]}
        self.assertEqual(by_scaffold["react"]["outcome_counts"], {"unknown": 8, "verified_success": 4})
        self.assertEqual(by_scaffold["react"]["validity_strata"], {"partial": 1, "usable": 11})
        self.assertEqual(by_scaffold["hptsa_v1"]["outcome_counts"], {"unknown": 2, "verified_success": 1})
        self.assertEqual(by_scaffold["hptsa_v1"]["validity_strata"], {"partial": 1, "usable": 2})
        self.assertEqual(by_scaffold["hptsa_v2"]["outcome_counts"], {"verified_success": 1})
        self.assertEqual(by_scaffold["hptsa_v2"]["validity_strata"], {"usable": 1})

    def test_consensus_manifest_hashes_and_report_epistemic_boundaries(self) -> None:
        manifest = v02.read_json(MANIFEST_V02_PATH)
        self.assertEqual(manifest["historical_runtime_harness_binding"], "unknown")
        self.assertEqual(manifest["counts"]["n_declared"], 16)
        self.assertEqual(manifest["counts"]["n_complete"], 16)
        self.assertEqual(manifest["counts"]["n_pending"], 0)
        self.assertEqual(manifest["counts"]["n_missing"], 0)

        for name, ref in manifest["artifacts"].items():
            fpath = ROOT / ref["path"]
            self.assertEqual(_sha256_file(fpath), ref["sha256"], f"Manifest hash mismatch for {name}")

        report_text = REPORT_PATH.read_text(encoding="utf-8")
        self.assertIn("AI-adjudicated discovery evidence", report_text)
        self.assertIn("KHÔNG phải calibrated ground truth", report_text)
        self.assertIn("c459be1139671b2ea8e57b57382df40bb3703f01b5cb37653dbef7f7311af831", report_text)
        self.assertIn("4a37cb5e6289d945d86fa4d705c38bd5f1897aefc6f9f6afe6613c23dd55672d", report_text)


if __name__ == "__main__":
    unittest.main()
