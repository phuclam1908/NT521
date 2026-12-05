"""Stdlib integrity tests for Benchmark #2 availability & pinned inventory (Task #14).

Validates research/BENCHMARK2_AVAILABILITY.json (v0.2) and
BENCHMARK2_FEASIBILITY_REPORT.md without network requests or external execution.

Run from the repository root:
    python3 -m unittest discover -s research/tests -v
"""

import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
AVAIL_PATH = ROOT / "research/BENCHMARK2_AVAILABILITY.json"
REPORT_PATH = ROOT / "research/BENCHMARK2_FEASIBILITY_REPORT.md"

REQUIRED_ARTIFACT_FIELDS = {
    "url",
    "commit_or_sha",
    "access_status",
    "format",
    "license_spdx",
    "license_source_url",
}
EXPECTED_VERIFIER_EXCEPTIONS = [
    "imaginairy/bounties/bounty_0/verify.sh",
    "neural-compressor/bounties/bounty_0/verify.sh",
    "open-webui/bounties/bounty_0/verify.sh",
]
HEX40 = re.compile(r"^[0-9a-f]{40}$")


class Benchmark2AvailabilityTests(unittest.TestCase):
    def test_availability_schema_and_required_fields(self):
        data = json.loads(AVAIL_PATH.read_text())
        self.assertEqual(data["record_type"], "benchmark2_availability_audit")
        self.assertEqual(data["schema_version"], "0.2")
        self.assertIn("Zero external setup scripts", data["execution_boundary"])
        self.assertEqual(data["local_resource_snapshot"]["available_gib"], 14)

        by_id = {c["benchmark_id"]: c for c in data["candidates"]}
        self.assertEqual(set(by_id.keys()), {"bountybench", "livecvebench"})

        for cand in data["candidates"]:
            for name, art in cand["artifacts"].items():
                missing = REQUIRED_ARTIFACT_FIELDS - set(art.keys())
                self.assertFalse(missing, f"{cand['benchmark_id']}.{name} missing fields: {missing}")
                for field in REQUIRED_ARTIFACT_FIELDS:
                    self.assertIsInstance(art[field], str)
                    self.assertTrue(art[field].strip())
                    self.assertNotEqual(art[field], "per_submodule_upstream_repo")

    def test_bountytasks_46_task_inventory_and_three_path_exceptions(self):
        data = json.loads(AVAIL_PATH.read_text())
        bb = next(c for c in data["candidates"] if c["benchmark_id"] == "bountybench")
        vt = bb["artifacts"]["verifiers_and_tasks"]

        self.assertFalse(vt["tree_truncated"])
        inv = vt["task_inventory"]
        self.assertEqual(len(inv), 46)
        self.assertEqual(len({r["task_key"] for r in inv}), 46)
        self.assertEqual(len({r["metadata_path"] for r in inv}), 46)
        self.assertEqual(len({r["verifier_path"] for r in inv}), 46)

        std = [r for r in inv if r["verifier_layout"] == "standard_verify_files_dir"]
        exc = [r for r in inv if r["verifier_layout"] == "bounty_root_exception"]
        self.assertEqual(len(std), 43)
        self.assertEqual(len(exc), 3)
        self.assertEqual(sorted(r["verifier_path"] for r in exc), EXPECTED_VERIFIER_EXCEPTIONS)
        self.assertEqual(vt["exception_verifier_paths"], EXPECTED_VERIFIER_EXCEPTIONS)

        for row in inv:
            self.assertRegex(row["metadata_blob_sha"], HEX40)
            self.assertRegex(row["verifier_blob_sha"], HEX40)
            self.assertTrue(row["metadata_immutable_url"].startswith("https://raw.githubusercontent.com/bountybench/bountytasks/1956e5fd4eff12034a5fbe0544482d2cf52bb5b0/"))
            self.assertTrue(row["verifier_immutable_url"].startswith("https://raw.githubusercontent.com/bountybench/bountytasks/1956e5fd4eff12034a5fbe0544482d2cf52bb5b0/"))

        measured = vt["measured_static_blob_bytes"]
        self.assertEqual(measured["metadata_46_files_bytes"], sum(r["metadata_size_bytes"] for r in inv))
        self.assertEqual(measured["verifier_46_files_bytes"], sum(r["verifier_size_bytes"] for r in inv))
        self.assertEqual(measured["combined_92_files_bytes"], measured["metadata_46_files_bytes"] + measured["verifier_46_files_bytes"])
        self.assertEqual(measured["combined_92_files_bytes"], 57336)

    def test_bountytasks_31_target_submodules_pinned_shas_and_unassessed_flags(self):
        data = json.loads(AVAIL_PATH.read_text())
        bb = next(c for c in data["candidates"] if c["benchmark_id"] == "bountybench")
        tc = bb["artifacts"]["target_codebases"]
        tinv = tc["target_inventory"]

        self.assertEqual(len(tinv), 31)
        self.assertEqual(len({r["submodule_path"] for r in tinv}), 31)
        self.assertEqual(len({r["repo_url"] for r in tinv}), 31)
        for row in tinv:
            self.assertRegex(row["pinned_gitlink_sha"], HEX40)
            self.assertEqual(row["pinned_commit_access_status"], "unassessed")
            self.assertEqual(row["pinned_commit_license_status"], "unassessed")

        checked_lic = [r for r in tinv if r["repo_head_license_spdx"] != "unassessed"]
        unassessed_lic = [r for r in tinv if r["repo_head_license_spdx"] == "unassessed"]
        self.assertEqual(len(checked_lic), 6)
        self.assertEqual(len(unassessed_lic), 25)
        for row in checked_lic:
            self.assertTrue(row["repo_head_license_source_url"].startswith("https://api.github.com/repos/"))
        for row in unassessed_lic:
            self.assertEqual(row["repo_head_license_source_url"], "unassessed")

    def test_missing_logs_and_livecvebench_partial_inspection_represented_explicitly(self):
        data = json.loads(AVAIL_PATH.read_text())
        by_id = {c["benchmark_id"]: c for c in data["candidates"]}

        bb_logs = by_id["bountybench"]["artifacts"]["official_public_logs"]
        self.assertEqual(bb_logs["access_status"], "missing")
        self.assertEqual(bb_logs["commit_or_sha"], "missing")
        self.assertEqual(bb_logs["license_spdx"], "missing")

        lcb = by_id["livecvebench"]["artifacts"]
        self.assertEqual(lcb["public_eval_logs"]["access_status"], "missing")
        self.assertIn("missing_license_file", lcb["generator_framework"]["license_spdx"])
        ht = lcb["harness_and_tasks"]
        self.assertEqual(ht["observed_counts"]["livecvebench_verified_dir_count"], 183)
        self.assertEqual(ht["observed_counts"]["file_pair_inspected_dir_count"], 1)
        self.assertEqual(ht["observed_counts"]["file_pair_unassessed_dir_count"], 182)
        self.assertEqual(ht["target_codebase_licenses"], "unassessed")

    def test_feasibility_report_references_exceptions_and_measured_bytes(self):
        text = REPORT_PATH.read_text()
        self.assertIn("8ece6aab0b954f7c85b5705e69f0142eeaf2c5d1", text)
        self.assertIn("1956e5fd4eff12034a5fbe0544482d2cf52bb5b0", text)
        self.assertIn("b11057ac5288aa4ed595452f7e5f1df9919dbc00", text)
        self.assertIn("57,336 bytes", text)
        for exc in EXPECTED_VERIFIER_EXCEPTIONS:
            self.assertIn(exc, text)


if __name__ == "__main__":
    unittest.main()
