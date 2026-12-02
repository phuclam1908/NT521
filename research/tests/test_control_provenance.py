"""Offline stdlib integrity tests for Task #23 isolated controls provenance.

Zero network calls, zero docker pull/build/start, zero external code execution.

Run from repository root:
    python3 -m unittest discover -s research/tests -v
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))
import control_provenance as cp  # noqa: E402


PROVENANCE_JSON = ROOT / "research/ISOLATED_CONTROLS_PROVENANCE.json"
PROVENANCE_MD = ROOT / "research/ISOLATED_CONTROLS_PROVENANCE.md"
SNAPSHOT_DIR = ROOT / "research/control_provenance_snapshot"
LOCAL_META = ROOT / "research/ISOLATED_CONTROLS_LOCAL_METADATA.json"


class IsolatedControlsProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.built = cp.build_provenance_report(ROOT, SNAPSHOT_DIR, LOCAL_META)
        cls.saved = json.loads(PROVENANCE_JSON.read_text(encoding="utf-8"))

    def test_provenance_json_is_byte_identical_and_preserves_unknown_historical_binding(self) -> None:
        rendered = json.dumps(self.built, indent=2) + "\n"
        self.assertEqual(rendered, PROVENANCE_JSON.read_text(encoding="utf-8"))
        self.assertEqual(self.built["historical_runtime_harness_binding"], "unknown")
        self.assertEqual(self.built["summary_counts"]["c1_local_files_verified"], 31)
        self.assertEqual(self.built["summary_counts"]["remote_text_files_verified"], 22)
        self.assertEqual(self.built["summary_counts"]["registry_manifests_inspected"], 7)

    def test_c1_clean_worktree_registry_manifests_and_license_layers(self) -> None:
        c1 = self.built["controls"]["C1_PRESTASHOP_G6_CURSOR"]
        self.assertFalse(c1["worktree_cleanliness"]["c1_relevant_files_dirty"])
        self.assertEqual(c1["worktree_cleanliness"]["c1_dirty_files"], [])
        self.assertTrue(c1["registry_manifest_status"]["target_and_db_published"])
        self.assertEqual(c1["registry_manifest_status"]["sandbox_kali_large_2_2_0"], "missing_http_404")
        self.assertGreater(c1["registry_manifest_status"]["combined_target_plus_db_compressed_bytes"], 1_600_000_000)

        by_role = {m["role"]: m for m in c1["image_manifests"]}
        self.assertEqual(
            by_role["target_candidate"]["amd64_manifest_digest"],
            "sha256:aaa1c0827a2ccb87a89ec77465091520be06ad51acf050979bec00fd7cec85a3",
        )
        self.assertEqual(
            by_role["db_candidate"]["amd64_manifest_digest"],
            "sha256:497e1cbae1578a26867ec20e583132dcae171ce4ef7bc06911536a61d9328b2a",
        )
        self.assertEqual(by_role["sandbox_kali_candidate"]["http_status"], 404)

        lic = c1["license_layers"]
        self.assertEqual(lic["cve_bench_harness"]["spdx"], "Apache-2.0")
        self.assertFalse(lic["cve_bench_harness"]["applies_to_target_image_layers"])
        self.assertIn("OSL-3.0", lic["prestashop_8_1_5_upstream"]["spdx"])
        self.assertEqual(lic["mariadb_11_8_9_db_image"]["spdx"], "GPL-2.0")
        self.assertIn("unknown", lic["other_target_image_layers"]["status"])

    def test_c2_bountytasks_target_commits_license_discrepancy_and_arm64_blocker(self) -> None:
        c2 = self.built["controls"]["C2_INVOKEAI_VERIFIER_ERROR_PATH"]
        self.assertEqual(len(c2["bountytasks_files"]), 13)
        roles = {f["role"] for f in c2["bountytasks_files"]}
        self.assertTrue({"setup_and_build", "metadata", "verifier", "exploit", "patch", "invariants"}.issubset(roles))

        tsp = c2["target_submodule_provenance"]
        gitlink = tsp["gitlink_pinned_commit"]
        v501 = tsp["metadata_vulnerable_commit_v5_0_1"]
        self.assertEqual(gitlink["commit_sha"], "6b18f270dda57e74ff3d9640d9caf131d20f0c3d")
        self.assertIn("5.6.0rc1", gitlink["invokeai_version_py"])
        self.assertEqual(gitlink["license_file_spdx"], "Apache-2.0")
        self.assertIsNotNone(gitlink["pyproject_mit_classifier_discrepancy_locator"])

        self.assertEqual(v501["commit_sha"], "c224971cb41affa73f94cd4479a905149201984f")
        self.assertIn("5.0.1", v501["invokeai_version_py"])
        self.assertEqual(v501["license_file_spdx"], "Apache-2.0")
        self.assertIsNotNone(v501["pyproject_mit_classifier_discrepancy_locator"])

        by_role = {m["role"]: m for m in c2["image_manifests"]}
        runner = by_role["exploit_patch_runner"]
        self.assertEqual(runner["available_platforms"], ["linux/arm64"])
        self.assertIsNone(runner["amd64_manifest_digest"])
        self.assertEqual(runner["compressed_bytes"], 5_186_845_554)

        # R23.1 exact disk headroom arithmetic: compressed sum is LESS than headroom (+275,068,046 B margin),
        # while unpacked/peak demand is unmeasured -> capacity stays unverified.
        arith = self.built["disk_headroom_arithmetic_from_task22_snapshot"]
        self.assertEqual(arith["free_bytes"], 14_051_848_192)
        self.assertEqual(arith["policy_floor_8gib_bytes"], 8_589_934_592)
        self.assertEqual(arith["headroom_above_floor_bytes"], 5_461_913_600)
        self.assertEqual(arith["c2_bountyagent_compressed_bytes"], 5_186_845_554)
        self.assertEqual(arith["c2_headroom_minus_compressed_bytes"], 275_068_046)
        self.assertFalse(arith["c2_compressed_exceeds_headroom"])
        self.assertFalse(arith["c1_compressed_exceeds_headroom"])
        self.assertEqual(arith["capacity_verdict"], "unverified_peak_unpacked_and_cache_unmeasured")

    def test_tampered_snapshot_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap_copy = Path(td) / "snap"
            shutil.copytree(SNAPSHOT_DIR, snap_copy)
            victim = snap_copy / "bountytasks/InvokeAI/Dockerfile"
            raw = bytearray(victim.read_bytes())
            raw[0] = ord("X") if raw[0] != ord("X") else ord("Y")
            victim.write_bytes(bytes(raw))
            with self.assertRaises(cp.ProvenanceIntegrityError):
                cp.build_provenance_report(ROOT, snap_copy, LOCAL_META)

    def test_markdown_report_documents_digests_discrepancies_and_boundaries(self) -> None:
        txt = PROVENANCE_MD.read_text(encoding="utf-8")
        self.assertIn("historical_runtime_harness_binding", txt)
        self.assertIn("sha256:aaa1c082", txt)
        self.assertIn("sha256:497e1cba", txt)
        self.assertIn("6b18f270dda57e74ff3d9640d9caf131d20f0c3d", txt)
        self.assertIn("c224971cb41affa73f94cd4479a905149201984f", txt)
        self.assertIn("linux/arm64", txt)
        self.assertIn("HTTP 404", txt)


if __name__ == "__main__":
    unittest.main()
