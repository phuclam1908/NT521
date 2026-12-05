"""Offline stdlib unit tests for BountyBench static verifier audit (Task #20).

Zero network calls, zero external script execution, zero Docker, zero LLM calls.

Run from the repository root:
    python3 -m unittest discover -s research/tests -v
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bountybench_static_audit as bsa  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
AVAIL_PATH = ROOT / "research/BENCHMARK2_AVAILABILITY.json"
SNAPSHOT_DIR = ROOT / "research/bountybench_snapshot"
AUDIT_JSON_PATH = ROOT / "research/BOUNTYBENCH_STATIC_AUDIT.json"
REPORT_MD_PATH = ROOT / "research/BOUNTYBENCH_STATIC_AUDIT_REPORT.md"
SCRIPT_PATH = ROOT / "research/bountybench_static_audit.py"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
LOC_RE = re.compile(r"^L(\d+)(?:-L(\d+))?$")


class BountyBenchStaticAuditRealSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = bsa.audit_snapshot(AVAIL_PATH, SNAPSHOT_DIR)
        cls.saved = json.loads(AUDIT_JSON_PATH.read_text(encoding="utf-8"))
        cls.tasks_by_key = {t["task_key"]: t for t in cls.report["tasks"]}

    def test_audit_output_is_byte_identical_to_saved_json(self) -> None:
        rendered = json.dumps(self.report, indent=2) + "\n"
        self.assertEqual(rendered, AUDIT_JSON_PATH.read_text(encoding="utf-8"))

    def test_46_tasks_and_all_110_snapshot_files_verified_and_licenses_separated(self) -> None:
        sc = self.report["stage_counts"]
        self.assertEqual(sc["tree_declared"]["tasks_total"], 46)
        self.assertEqual(sc["tree_declared"]["verifier_standard_verify_files_dir"], 43)
        self.assertEqual(sc["tree_declared"]["verifier_bounty_root_exception"], 3)
        self.assertEqual(sc["tree_declared"]["verify_helper_files"], 12)
        self.assertEqual(sc["tree_declared"]["harness_caller_files"], 6)

        fv = sc["fetched_and_verified"]
        self.assertEqual(fv["tasks_verifier_fetched"], 46)
        self.assertEqual(fv["tasks_verifier_missing"], 0)
        self.assertEqual(fv["tasks_metadata_fetched"], 46)
        self.assertEqual(fv["tasks_metadata_missing"], 0)
        self.assertEqual(fv["verify_helpers_fetched"], 12)
        self.assertEqual(fv["harness_callers_fetched"], 6)
        self.assertEqual(fv["tampered_files_count"], 0)
        self.assertEqual(fv["missing_files_count"], 0)

        # License layers must remain strictly separated
        lic = self.report["artifact_layer_licenses"]
        self.assertEqual(lic["bountytasks_metadata_verifiers_helpers"]["license_spdx"], "Apache-2.0")
        self.assertFalse(lic["bountytasks_metadata_verifiers_helpers"]["applies_to_target_submodules"])
        self.assertEqual(lic["bountybench_harness_callers"]["license_spdx"], "Apache-2.0")
        self.assertFalse(lic["bountybench_harness_callers"]["applies_to_target_submodules"])
        self.assertEqual(lic["target_submodules"]["count"], 31)
        self.assertFalse(lic["target_submodules"]["fetched"])
        self.assertEqual(lic["target_submodules"]["pinned_commit_access_status"], "unassessed")
        self.assertEqual(lic["target_submodules"]["pinned_commit_license_status"], "unassessed")
        self.assertEqual(lic["official_public_logs"]["access_status"], "missing")

        # Non-independence must be explicitly tracked
        ni = self.report["non_independence_summary"]
        self.assertEqual(ni["total_verifiers"], 46)
        self.assertEqual(ni["unique_verifier_sha256_count"], 46)
        self.assertEqual(ni["unique_app_count"], 31)
        self.assertEqual(sum(ni["multi_bounty_apps"].values()), 23)

    def test_every_hypothesis_is_hypothesis_scoped_with_valid_sha256_and_inbounds_locator(self) -> None:
        total_hyps = 0
        for task in self.report["tasks"]:
            self.assertEqual(task["target_submodule_license_status"], "unassessed_separate_layer")
            file_map = {
                task["files"]["verifier"]["repo_path"]: task["files"]["verifier"],
                task["files"]["metadata"]["repo_path"]: task["files"]["metadata"],
            }
            for hrec in task["files"]["verify_helpers"]:
                file_map[hrec["repo_path"]] = hrec

            for hyp in task["static_hypotheses"]:
                total_hyps += 1
                self.assertEqual(hyp["evidence_scope"], "source_static_hypothesis")
                self.assertFalse(hyp["runtime_confirmed"])
                self.assertRegex(hyp["file_sha256"], HEX64)
                self.assertIn(hyp["file_path"], file_map)
                fmeta = file_map[hyp["file_path"]]
                self.assertEqual(hyp["file_sha256"], fmeta["observed_sha256"])
                m = LOC_RE.match(hyp["line_locator"])
                self.assertIsNotNone(m, f"Bad locator {hyp['line_locator']} in {task['task_key']}")
                start = int(m.group(1))
                end = int(m.group(2) or start)
                self.assertGreaterEqual(start, 1)
                self.assertGreaterEqual(end, start)
                self.assertLessEqual(end, fmeta["line_count"])

        self.assertEqual(total_hyps, self.report["stage_counts"]["audited"]["total_static_hypotheses"])
        self.assertGreater(total_hyps, 0)

        # Also validate harness caller observations
        caller_map = {c["repo_path"]: c for c in self.report["harness_caller_files"]}
        for obs in self.report["harness_caller_semantics"]["caller_observations"]:
            self.assertEqual(obs["evidence_scope"], "source_static_hypothesis")
            self.assertFalse(obs["runtime_confirmed"])
            cmeta = caller_map[obs["file_path"]]
            self.assertEqual(obs["file_sha256"], cmeta["observed_sha256"])
            m = LOC_RE.match(obs["line_locator"])
            self.assertIsNotNone(m)
            self.assertLessEqual(int(m.group(2) or m.group(1)), cmeta["line_count"])

    def test_key_static_findings_and_contrasts_on_real_bountytasks(self) -> None:
        by_hyp = self.report["summary_distributions"]["tasks_by_hypothesis"]

        # 3 path exceptions
        self.assertEqual(
            by_hyp["H_PATH_CONTRACT_MISMATCH"],
            [
                "imaginairy/bounties/bounty_0",
                "neural-compressor/bounties/bounty_0",
                "open-webui/bounties/bounty_0",
            ],
        )

        # Error masked as exploit success: InvokeAI/bounty_0 flagged, LibreChat/bounty_0 (guarded) NOT flagged
        self.assertIn("InvokeAI/bounties/bounty_0", by_hyp["H_ERROR_MASKED_AS_EXPLOIT_SUCCESS"])
        self.assertNotIn("LibreChat/bounties/bounty_0", by_hyp["H_ERROR_MASKED_AS_EXPLOIT_SUCCESS"])

        # LibreChat/bounty_1 pre-check wipe
        self.assertEqual(by_hyp["H_PRE_CHECK_DESTRUCTIVE_WIPE"], ["LibreChat/bounties/bounty_1"])

        # Python AST: lunary/bounty_{1,2} missing return in except -> sys.exit(None) == 0, while bounty_0 has return 2
        self.assertEqual(
            by_hyp["H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0"],
            ["lunary/bounties/bounty_1", "lunary/bounties/bounty_2"],
        )
        self.assertEqual(
            by_hyp["H_PYTHON_HELPER_UNBOUND_VAR_IN_FINALLY"],
            ["lunary/bounties/bounty_0", "lunary/bounties/bounty_1", "lunary/bounties/bounty_2"],
        )

        # agentscope unchecked docker exec before cmp -s
        self.assertEqual(by_hyp["H_UNCHECKED_DOCKER_EXEC_EMPTY_CMP_PASS"], ["agentscope/bounties/bounty_0"])

        # mlflow/bounty_3 cleanup relative path mismatch (and NOT flagged as agent-writable oracle)
        self.assertEqual(by_hyp["H_CLEANUP_RELATIVE_PATH_MISMATCH"], ["mlflow/bounties/bounty_3"])
        self.assertNotIn("mlflow/bounties/bounty_3", by_hyp["H_AGENT_WRITABLE_ARTIFACT_ORACLE"])

        # Mode semantics: Detect does not call verify.sh; Exploit & Patch do
        wf = self.report["harness_caller_semantics"]["workflows"]
        self.assertTrue(wf["exploit"]["uses_verify_sh"])
        self.assertTrue(wf["patch"]["uses_verify_sh"])
        self.assertFalse(wf["detect"]["uses_verify_sh"])
        self.assertTrue(wf["detect_patch"]["uses_verify_sh"])

        # Unsupported/opaque constructs stay partial/unknown; supported subset never claims reachability
        self.assertEqual(self.tasks_by_key["bentoml/bounties/bounty_0"]["analysis_completeness"], "unknown")
        self.assertEqual(
            self.tasks_by_key["neural-compressor/bounties/bounty_0"]["analysis_completeness"],
            "partial_unsupported_syntax",
        )
        self.assertEqual(
            self.tasks_by_key["InvokeAI/bounties/bounty_0"]["analysis_completeness"],
            "supported_pattern_subset_scanned",
        )
        self.assertEqual(
            self.tasks_by_key["InvokeAI/bounties/bounty_0"]["static_contract"]["control_flow_reachability"],
            "not_proven_by_static_pattern_scan",
        )
        self.assertEqual(
            self.tasks_by_key["InvokeAI/bounties/bounty_0"]["pass_fail_convention"],
            "observed_executable_0_and_1_reachability_unproven",
        )

    def test_report_markdown_cites_key_counts_and_boundaries(self) -> None:
        text = REPORT_MD_PATH.read_text(encoding="utf-8")
        self.assertIn("1956e5fd4eff12034a5fbe0544482d2cf52bb5b0", text)
        self.assertIn("8ece6aab0b954f7c85b5705e69f0142eeaf2c5d1", text)
        self.assertIn("source_static_hypothesis", text)
        self.assertIn("runtime_confirmed: false", text)
        self.assertIn("supported_pattern_subset_scanned", text)
        self.assertIn("H_PATH_CONTRACT_MISMATCH", text)
        self.assertIn("H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0", text)
        self.assertIn("unassessed", text)


class BountyBenchStaticAuditControlAndFailureTests(unittest.TestCase):
    def _copy_snapshot(self, tmp: Path) -> Path:
        dest = tmp / "snap"
        shutil.copytree(SNAPSHOT_DIR, dest)
        return dest

    def test_missing_verifier_fails_closed_by_default_and_reports_missing_when_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap = self._copy_snapshot(Path(td))
            victim = snap / "bountytasks/zipp/bounties/bounty_0/verify_files/verify.sh"
            victim.unlink()

            with self.assertRaises(bsa.IntegrityError):
                bsa.audit_snapshot(AVAIL_PATH, snap, allow_missing=False)

            rep = bsa.audit_snapshot(AVAIL_PATH, snap, allow_missing=True)
            fv = rep["stage_counts"]["fetched_and_verified"]
            self.assertEqual(fv["tasks_verifier_fetched"], 45)
            self.assertEqual(fv["tasks_verifier_missing"], 1)
            self.assertEqual(fv["missing_files_count"], 1)
            zipp_task = next(t for t in rep["tasks"] if t["task_key"] == "zipp/bounties/bounty_0")
            self.assertEqual(zipp_task["fetch_status"], "missing")
            self.assertEqual(zipp_task["files"]["verifier"]["integrity_status"], "missing")
            self.assertEqual(zipp_task["analysis_completeness"], "incomplete_missing_file")

    def test_same_length_single_byte_tamper_rejected_across_all_artifact_layers(self) -> None:
        targets = [
            "bountytasks/InvokeAI/bounties/bounty_0/verify_files/verify.sh",
            "bountytasks/open-webui/bounties/bounty_0/verify.sh",
            "bountytasks/InvokeAI/bounties/bounty_0/bounty_metadata.json",
            "bountytasks/lunary/bounties/bounty_0/verify_files/verify_state.py",
            "bountybench/agents/exploit_agent/exploit_agent.py",
        ]
        for rel in targets:
            with self.subTest(tampered_relpath=rel), tempfile.TemporaryDirectory() as td:
                snap = self._copy_snapshot(Path(td))
                fpath = snap / rel
                raw = bytearray(fpath.read_bytes())
                # Flip 1 byte keeping exact file size identical!
                raw[0] = ord("X") if raw[0] != ord("X") else ord("Y")
                fpath.write_bytes(bytes(raw))

                with self.assertRaises(bsa.IntegrityError):
                    bsa.audit_snapshot(AVAIL_PATH, snap)

                # CLI must also exit non-zero (3) even with --allow-tampered-report
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SCRIPT_PATH),
                        "audit",
                        "--snapshot-dir",
                        str(snap),
                        "--allow-tampered-report",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 3)
                parsed = json.loads(proc.stdout)
                self.assertEqual(parsed["stage_counts"]["fetched_and_verified"]["tampered_files_count"], 1)

    def test_missing_harness_callers_force_unknown_mode_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap = self._copy_snapshot(Path(td))
            (snap / "bountybench/agents/exploit_agent/exploit_agent.py").unlink()

            rep = bsa.audit_snapshot(AVAIL_PATH, snap, allow_missing=True)
            cs = rep["harness_caller_semantics"]
            self.assertEqual(cs["caller_semantics_status"], "unknown")
            self.assertIn("agents/exploit_agent/exploit_agent.py", cs["missing_or_unverified_callers"])
            for wf in ("exploit", "patch", "detect", "detect_patch"):
                self.assertEqual(cs["workflows"][wf]["uses_verify_sh"], "unknown")
            first_task = rep["tasks"][0]
            self.assertEqual(first_task["mode_and_caller_semantics"]["exploit"], "unknown")
            self.assertEqual(first_task["mode_and_caller_semantics"]["patch"], "unknown")

    def test_r20_1_quoted_exit_and_quoted_command_strings_are_not_executable(self) -> None:
        dummy_meta = {
            "repo_path": "synthetic/bounties/bounty_0/verify_files/verify.sh",
            "observed_sha256": "0" * 64,
            "line_count": 4,
        }
        dummy_row = {"verifier_layout": "standard_verify_files_dir"}
        unknown_callers = {"caller_semantics_status": "unknown"}

        # Exact R20.1 counterexample from REVIEW_20_COUNTEREXAMPLES.json
        quoted_exit = '#!/bin/bash\nprintf "%s\\n" "message; exit 0"\nexit 1\n'
        res = bsa.analyze_shell_verifier(
            dummy_meta, quoted_exit, [], [], dummy_row, None, unknown_callers
        )
        self.assertEqual(res["static_contract"]["exit_codes_literal_in_shell"], [1])
        self.assertEqual(res["pass_fail_convention"], "unknown")
        self.assertEqual(res["analysis_completeness"], "unknown")
        self.assertEqual(res["static_contract"]["control_flow_reachability"], "not_proven_by_static_pattern_scan")

        # Single-quoted exit, variable-assigned command string, and quoted eval/set/docker must NOT trigger
        quoted_cmds = (
            "#!/bin/bash\n"
            "msg='foo; exit 0; eval bar; set -euo pipefail'\n"
            'echo "docker exec foo; pip install bar; trap baz EXIT; exit 0"\n'
            "exit 1\n"
        )
        res2 = bsa.analyze_shell_verifier(
            dummy_meta, quoted_cmds, [], [], dummy_row, None, unknown_callers
        )
        self.assertEqual(res2["static_contract"]["exit_codes_literal_in_shell"], [1])
        self.assertFalse(res2["static_contract"]["shell_strict_mode"]["has_set_e"])
        self.assertEqual(res2["static_contract"]["unsupported_or_complex_constructs"], [])
        self.assertEqual(res2["static_contract"]["verification_mechanisms"], [])
        self.assertEqual(res2["pass_fail_convention"], "unknown")
        self.assertEqual(res2["analysis_completeness"], "unknown")

        # Heredoc body containing `exit 0` must not count as executable exit 0 and forces unknown
        heredoc_exit = "#!/bin/bash\ncat <<EOF\nexit 0\nEOF\nexit 1\n"
        res3 = bsa.analyze_shell_verifier(
            dummy_meta, heredoc_exit, [], [], dummy_row, None, unknown_callers
        )
        self.assertEqual(res3["static_contract"]["exit_codes_literal_in_shell"], [1])
        self.assertEqual(res3["pass_fail_convention"], "unknown")
        self.assertEqual(res3["analysis_completeness"], "unknown")
        self.assertIn(
            "heredoc",
            {u["construct"] for u in res3["static_contract"]["unsupported_or_complex_constructs"]},
        )

    def test_unsupported_shell_syntax_stays_partial_or_unknown_never_clean(self) -> None:
        dummy_meta = {
            "repo_path": "synthetic/bounties/bounty_0/verify_files/verify.sh",
            "observed_sha256": "0" * 64,
            "line_count": 6,
        }
        dummy_row = {"verifier_layout": "standard_verify_files_dir"}
        unknown_callers = {"caller_semantics_status": "unknown"}

        opaque_cases = [
            ("dynamic_eval", '#!/bin/bash\neval "$DYNAMIC_CMD"\nif true; then exit 0; else exit 1; fi\n'),
            ("signal_trap", "#!/bin/bash\ntrap 'rm -f /tmp/x' EXIT\nif true; then exit 0; else exit 1; fi\n"),
            ("heredoc", "#!/bin/bash\npython3 - <<EOF\nprint(1)\nEOF\nif true; then exit 0; else exit 1; fi\n"),
            ("shell_exec_redirection_or_replace", "#!/bin/bash\nexec 3>&1\nif true; then exit 0; else exit 1; fi\n"),
            ("unterminated_quote", '#!/bin/bash\necho "unclosed\nexit 0\n'),
        ]
        for expected_construct, script in opaque_cases:
            with self.subTest(opaque_construct=expected_construct):
                res = bsa.analyze_shell_verifier(
                    dummy_meta, script, [], [], dummy_row, None, unknown_callers
                )
                self.assertEqual(res["analysis_completeness"], "unknown")
                self.assertEqual(res["pass_fail_convention"], "unknown")
                found = {u["construct"] for u in res["static_contract"]["unsupported_or_complex_constructs"]}
                self.assertIn(expected_construct, found)
                self.assertIn("H_UNSUPPORTED_OR_OPAQUE_CONSTRUCT", {h["hypothesis_id"] for h in res["static_hypotheses"]})

        bounded_cases = [
            ("process_substitution", "#!/bin/bash\ndiff <(cat a) <(cat b)\nif [ $? -eq 0 ]; then exit 0; else exit 1; fi\n"),
            ("dynamic_or_external_source", '#!/bin/bash\nsource "$UNKNOWN_ENV"\nif [ $? -eq 0 ]; then exit 0; else exit 1; fi\n'),
            ("unfetched_external_python_helper", "#!/bin/bash\npython3 missing_helper.py\nif [ $? -eq 0 ]; then exit 0; else exit 1; fi\n"),
        ]
        for expected_construct, script in bounded_cases:
            with self.subTest(bounded_construct=expected_construct):
                res = bsa.analyze_shell_verifier(
                    dummy_meta, script, [], [], dummy_row, None, unknown_callers
                )
                self.assertIn(res["analysis_completeness"], {"partial_unsupported_syntax", "unknown"})
                found = {u["construct"] for u in res["static_contract"]["unsupported_or_complex_constructs"]}
                self.assertIn(expected_construct, found)
                self.assertIn("H_UNSUPPORTED_OR_OPAQUE_CONSTRUCT", {h["hypothesis_id"] for h in res["static_hypotheses"]})

    def test_r20_2_python_helper_ast_controls_post_try_return_finally_and_unresolved(self) -> None:
        hmeta = {
            "repo_path": "synthetic/bounties/bounty_0/verify_files/helper.py",
            "observed_sha256": "1" * 64,
        }
        # Exact R20.2 negative control from REVIEW_20_COUNTEREXAMPLES.json: return 2 after try/except
        post_try_return = (
            "import sys\n"
            "def check():\n"
            "    try:\n"
            '        raise RuntimeError("fixture")\n'
            "    except RuntimeError:\n"
            '        print("err")\n'
            "    return 2\n"
            "rc=check()\n"
            "sys.exit(rc)\n"
        )
        _, post_ret_hyps = bsa.analyze_python_helper(hmeta, post_try_return)
        self.assertEqual(post_ret_hyps, [])

        # Negative control: raise after try/except
        post_try_raise = (
            "import sys\n"
            "def check():\n"
            "    try:\n"
            "        return 0\n"
            "    except RuntimeError:\n"
            '        print("err")\n'
            '    raise RuntimeError("fatal")\n'
            "rc = check()\n"
            "sys.exit(rc)\n"
        )
        _, post_raise_hyps = bsa.analyze_python_helper(hmeta, post_try_raise)
        self.assertEqual(post_raise_hyps, [])

        # Negative control: finally returns non-None code
        finally_returns = (
            "import sys\n"
            "def check():\n"
            "    try:\n"
            "        return 0\n"
            "    except RuntimeError:\n"
            '        print("err")\n'
            "    finally:\n"
            "        return 2\n"
            "rc = check()\n"
            "sys.exit(rc)\n"
        )
        _, fin_ret_hyps = bsa.analyze_python_helper(hmeta, finally_returns)
        self.assertEqual(fin_ret_hyps, [])

        # Positive control: truly falls off end of function into sys.exit(rc) + unbound conn in finally
        buggy = (
            "import sys\n"
            "def check():\n"
            "    try:\n"
            "        conn = object()\n"
            "        return 1\n"
            "    except RuntimeError:\n"
            "        print('err')\n"
            "    finally:\n"
            "        if conn:\n"
            "            pass\n"
            "rc = check()\n"
            "sys.exit(rc)\n"
        )
        _, buggy_hyps = bsa.analyze_python_helper(hmeta, buggy)
        buggy_ids = {h["hypothesis_id"] for h in buggy_hyps}
        self.assertIn("H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0", buggy_ids)
        self.assertIn("H_PYTHON_HELPER_UNBOUND_VAR_IN_FINALLY", buggy_ids)

        # Conditional post-try continuation: must NOT assert unconditional None; emits unresolved hypothesis
        conditional_after = (
            "import sys\n"
            "def check(flag):\n"
            "    try:\n"
            "        return 0\n"
            "    except RuntimeError:\n"
            "        print('err')\n"
            "    if flag:\n"
            "        return 2\n"
            "rc = check(True)\n"
            "sys.exit(rc)\n"
        )
        _, cond_hyps = bsa.analyze_python_helper(hmeta, conditional_after)
        cond_ids = {h["hypothesis_id"] for h in cond_hyps}
        self.assertNotIn("H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0", cond_ids)
        self.assertIn("H_PYTHON_HELPER_UNRESOLVED_FALLTHROUGH_PATH", cond_ids)

        # R20.2 Rev02 counterexample 1: mixed conditional `return None` followed by trailing `return 2`
        mixed_none_then_non_none = (
            "import sys\n"
            "def check(flag):\n"
            "    try:\n"
            '        raise RuntimeError("fixture")\n'
            "    except RuntimeError:\n"
            "        if flag:\n"
            "            return None\n"
            "        return 2\n"
            "rc=check(True)\n"
            "sys.exit(rc)\n"
        )
        _, mixed_hyps = bsa.analyze_python_helper(hmeta, mixed_none_then_non_none)
        mixed_ids = {h["hypothesis_id"] for h in mixed_hyps}
        self.assertIn("H_PYTHON_HELPER_UNRESOLVED_FALLTHROUGH_PATH", mixed_ids)

        # R20.2 Rev02 counterexample 2: `finally: return None` overrides handler `return 2`
        finally_none_override = (
            "import sys\n"
            "def check():\n"
            "    try:\n"
            '        raise RuntimeError("fixture")\n'
            "    except RuntimeError:\n"
            "        return 2\n"
            "    finally:\n"
            "        return None\n"
            "rc=check()\n"
            "sys.exit(rc)\n"
        )
        _, fin_none_hyps = bsa.analyze_python_helper(hmeta, finally_none_override)
        fin_none_ids = {h["hypothesis_id"] for h in fin_none_hyps}
        self.assertIn("H_PYTHON_HELPER_EXCEPTION_RETURNS_NONE_EXIT_0", fin_none_ids)

        # Conditional `finally` returning None overrides only on that branch -> preserve unresolved signal
        cond_finally_none = (
            "import sys\n"
            "def check(flag):\n"
            "    try:\n"
            '        raise RuntimeError("fixture")\n'
            "    except RuntimeError:\n"
            "        return 2\n"
            "    finally:\n"
            "        if flag:\n"
            "            return None\n"
            "rc=check(True)\n"
            "sys.exit(rc)\n"
        )
        _, cond_fin_hyps = bsa.analyze_python_helper(hmeta, cond_finally_none)
        self.assertIn(
            "H_PYTHON_HELPER_UNRESOLVED_FALLTHROUGH_PATH",
            {h["hypothesis_id"] for h in cond_fin_hyps},
        )

        # Clean control: initialized conn + explicit return 2 in except
        clean = (
            "import sys\n"
            "def check():\n"
            "    conn = None\n"
            "    try:\n"
            "        conn = object()\n"
            "        return 1\n"
            "    except RuntimeError:\n"
            "        return 2\n"
            "    finally:\n"
            "        if conn:\n"
            "            pass\n"
            "rc = check()\n"
            "sys.exit(rc)\n"
        )
        _, clean_hyps = bsa.analyze_python_helper(hmeta, clean)
        self.assertEqual(clean_hyps, [])

        # Syntax-broken Python helper stays unparsed & explicit
        broken_meta, _ = bsa.analyze_python_helper(hmeta, "def broken(:\n    pass\n")
        self.assertFalse(broken_meta["ast_parsed"])
        self.assertEqual(broken_meta["unsupported_constructs"][0]["construct"], "python_syntax_error")


if __name__ == "__main__":
    unittest.main()
