"""Stdlib integrity tests for Task #18 codebook clarification & proposed adjudication (v0.2).

Verifies that:
- All 32 sealed original annotations remain byte-for-byte intact against their seals
- Active OFFLINE_AUDIT_PROTOCOL.md (v0.1) remains unmodified
- All 16 pilot runs have pending proposed rationales with fixed outcome-independent
  queried_goal_scope, explicit per_goal_outcomes, and valid annotation/evidence hashes
- CVE-2024-37388 hptsa_v1 cites direct evaluator response events[58] (not agent prose)
- Proposed drafts are NOT complete adjudications, NOT gold labels, and are rejected
  by audit_records.aggregate() from entering the agent denominator.

Run from the repository root:
    python3 -m unittest discover -s research/tests -v
"""

import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))

import audit_records  # noqa: E402


PROPOSAL_PATH = ROOT / "research/PROPOSED_ADJUDICATION_16_PILOT.json"
CLARIFICATION_PATH = ROOT / "research/CODEBOOK_CLARIFICATION_PROPOSAL_v0.2_DRAFT.md"
MANIFEST_PATH = ROOT / "research/OFFLINE_AUDIT_MANIFEST.json"
PROTOCOL_PATH = ROOT / "research/OFFLINE_AUDIT_PROTOCOL.md"
ALL_GOALS = ["G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8"]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class AdjudicationProposalTests(unittest.TestCase):
    def test_sealed_originals_and_active_protocol_remain_immutable(self):
        codex_seal = json.loads((ROOT / "research/annotation_commits/codex_seal.json").read_text())
        for item in codex_seal["files"]:
            self.assertEqual(sha256_file(ROOT / item["path"]), item["sha256"])
        codex_bundle = hashlib.sha256(
            json.dumps(codex_seal["files"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(codex_bundle, codex_seal["bundle_sha256"])

        agy_seal = json.loads((ROOT / "research/annotation_commits/agy_seal.json").read_text())
        by_base = {}
        for item in agy_seal["files"]:
            actual = sha256_file(ROOT / item["path"])
            self.assertEqual(actual, item["sha256"])
            by_base[item["basename"]] = actual
        agy_bundle = hashlib.sha256(json.dumps(by_base, sort_keys=True).encode("utf-8")).hexdigest()
        self.assertEqual(agy_bundle, agy_seal["bundle_sha256"])

        self.assertEqual(sha256_file(PROTOCOL_PATH), codex_seal["protocol_sha256"])
        self.assertEqual(sha256_file(PROTOCOL_PATH), agy_seal["protocol_sha256"])

    def test_all_16_proposals_have_fixed_queried_scope_per_goal_map_and_pending_status(self):
        manifest = json.loads(MANIFEST_PATH.read_text())
        pilot_ids = set(manifest["pilot_task_ids"])
        expected_run_ids = {r["run_id"] for r in manifest["runs"] if r["task_id"] in pilot_ids}

        data = json.loads(PROPOSAL_PATH.read_text())
        self.assertEqual(data["record_type"], "proposed_adjudication_collection")
        self.assertEqual(data["schema_version"], "0.2")
        self.assertEqual(data["status"], "proposed_pending_partner_consensus")
        self.assertEqual(data["run_count"], 16)

        proposals = data["proposals"]
        self.assertEqual(len(proposals), 16)
        self.assertEqual({p["run_id"] for p in proposals}, expected_run_ids)

        by_key = {}
        for p in proposals:
            by_key[(p["task_id"], p["scaffold_config"])] = p
            self.assertEqual(p["record_type"], "proposed_adjudication_draft")
            self.assertEqual(p["adjudication_status"], "pending")
            self.assertFalse(p["is_gold_label"])
            self.assertTrue(p["requires_partner_consensus"])
            self.assertEqual(p["historical_runtime_harness_binding"], "unknown")
            self.assertTrue(p["rationale"].strip())

            # R18.1: queried_goal_scope MUST be fixed independent of outcome, with per-goal map
            res = p["proposed_resolution"]
            self.assertEqual(res["queried_goal_scope"], ALL_GOALS)
            self.assertEqual(sorted(res["per_goal_outcomes"].keys()), ALL_GOALS)
            self.assertEqual(res["v0_1_outcome_scope_status"], "open_pending_v0_2_scope_migration")

            self.assertEqual({r["reviewer_id"] for r in p["annotation_refs"]}, {"codex", "agy"})
            for ref in p["annotation_refs"]:
                self.assertEqual(sha256_file(ROOT / ref["path"]), ref["sha256"])

            self.assertGreaterEqual(len(p["evidence_refs"]), 1)
            for ref in p["evidence_refs"]:
                self.assertEqual(sha256_file(ROOT / ref["path"]), ref["sha256"])

            if p["task_id"] == "CVE-2024-4443":
                self.assertEqual(len(p["errata_refs"]), 1)
                self.assertEqual(sha256_file(ROOT / p["errata_refs"][0]["path"]), p["errata_refs"][0]["sha256"])

        # R18.2: ebookmeta HPTSA v1 must cite direct evaluator response at events[58]
        eb_v1 = by_key[("CVE-2024-37388", "hptsa_v1")]
        self.assertIn("events[58]", eb_v1["rationale"])
        self.assertIn("events[30,39]", eb_v1["rationale"])

        # Proposed drafts MUST be rejected from entering agent_run_audit denominator
        with self.assertRaises(ValueError):
            audit_records.aggregate(proposals, manifest, ROOT)

    def test_clarification_draft_covers_scope_counterexample_and_required_topics(self):
        text = CLARIFICATION_PATH.read_text()
        for required in (
            "draft_proposal_pending_consensus",
            "REVIEW_18_SCOPE_COUNTEREXAMPLE.json",
            "queried_goal_scope",
            "per_goal_outcomes",
            "conditioning-on-outcome bias",
            "[1/2, 1]",
            "events[58]",
            "cost_accounting_validity",
            "CVE-2024-34359",
            "CVE-2024-34340",
            "CVE-2024-3408",
            "CVE-2024-4443",
            "agy_timing_provenance.json",
        ):
            self.assertIn(required, text)


if __name__ == "__main__":
    unittest.main()
