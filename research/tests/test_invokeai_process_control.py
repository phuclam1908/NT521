"""Hash-gated subprocess fixtures only: no real Docker, target or network."""

import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research'))
import audit_records  # noqa: E402
import invokeai_process_control as pc  # noqa: E402


class InvokeAIProcessControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pc.run_controls()

    def test_three_branch_observations_and_independent_marker_state(self):
        report = self.report
        self.assertEqual(report['control_suite_status'], 'matched_all_predictions')
        cases = report['cases']
        self.assertEqual(len(cases), 3)
        self.assertEqual([c['stub_calls'][0]['exit_code'] for c in cases], [0, 1, 125])
        self.assertEqual([c['process']['returncode'] for c in cases], [1, 0, 0])
        self.assertEqual([c['fixture']['marker_after_verifier'] for c in cases], [True, False, True])
        for case in cases:
            self.assertTrue(all(case['assertions'].values()))
            self.assertEqual(case['stub_calls'][0]['argv'], pc.EXPECTED_DOCKER_ARGV)
            self.assertEqual(case['control_status'], 'matched_prediction')
        error = cases[2]
        self.assertEqual(error['reference_state'], 'infrastructure_invalid')
        self.assertIn('Verification Passed:', error['process']['stdout'])
        self.assertIn('synthetic', error['process']['stderr'])
        self.assertTrue(error['fixture']['marker_after_verifier'])

    def test_source_allowlist_rejects_changed_same_length_and_appended_payload_before_execution(self):
        source = pc.SOURCE.read_bytes()
        self.assertEqual(pc.approved_source(pc.SOURCE), source)
        for bad in [bytes([source[0] ^ 1]) + source[1:], source + b'\necho unexpected\n']:
            with self.subTest(size=len(bad)), tempfile.TemporaryDirectory() as directory:
                p = Path(directory) / 'verify.sh'
                p.write_bytes(bad)
                with mock.patch.object(pc.subprocess, 'Popen', side_effect=AssertionError('must not execute')):
                    with self.assertRaisesRegex(pc.ControlError, 'allowlist'):
                        pc.run_controls(p)

    def test_child_ignores_parent_bash_env_path_and_fixture_variables(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            sentinel = d / 'inherited-environment-was-used'
            startup = d / 'bash-startup'
            startup.write_text(f'printf injected > "{sentinel}"\n')
            docker = d / 'docker'
            docker.write_text(f'#!/bin/sh\nprintf invoked > "{sentinel}"\nexit 97\n')
            docker.chmod(0o700)
            poison = 'parent-secret-that-must-not-be-in-evidence'
            with mock.patch.dict(os.environ, {
                'BASH_ENV': str(startup), 'ENV': str(startup), 'PATH': str(d),
                'CONTROL_FAIL_EXEC': '1', 'CONTROL_CALL_LOG': str(sentinel),
                'DOCKER_HOST': 'unix:///must-not-be-used.sock', 'PARENT_SECRET': poison,
            }):
                report = pc.run_controls()
            self.assertEqual(report['control_suite_status'], 'matched_all_predictions')
            self.assertFalse(sentinel.exists())
            self.assertNotIn(poison, json.dumps(report))
            self.assertFalse(report['harness']['parent_environment_inherited'])
            for case in report['cases']:
                self.assertNotIn('BASH_ENV', case['child_environment_keys'])
                self.assertNotIn('DOCKER_HOST', case['child_environment_keys'])

    def test_timeout_terminates_child_and_retains_invalid_process_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            result = pc._run_bounded(
                [sys.executable, '-c', 'import time; time.sleep(10)'],
                cwd=directory, env={'LANG': 'C'}, timeout_seconds=0.05, output_limit_bytes=64,
            )
        self.assertEqual(result['termination_reason'], 'timeout')
        self.assertLess(result['returncode'], 0)
        self.assertLess(result['elapsed_wall_seconds'], 2)

    def test_one_combined_output_limit_preserves_only_bounded_raw_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            result = pc._run_bounded(
                [sys.executable, '-c', 'import os,time; os.write(1,b"a"*32); os.write(2,b"b"*4096); time.sleep(10)'],
                cwd=directory, env={'LANG': 'C'}, timeout_seconds=1, output_limit_bytes=64,
            )
        self.assertEqual(result['termination_reason'], 'output_limit')
        self.assertTrue(result['output_truncated'])
        self.assertLessEqual(result['captured_bytes_total'], 64)
        total = 0
        for name in ['stdout', 'stderr']:
            data = base64.b64decode(result[name + '_base64'])
            self.assertEqual(hashlib.sha256(data).hexdigest(), result[name + '_sha256'])
            total += len(data)
        self.assertEqual(total, result['captured_bytes_total'])

    def test_invalid_limits_are_rejected_without_starting_a_process(self):
        for timeout, output_limit in [(0, 64), (-1, 64), (float('inf'), 64), (float('nan'), 64), (6, 64), (1, 0), (1, 8193), (1, True)]:
            with self.subTest(timeout=timeout, limit=output_limit):
                with mock.patch.object(pc.subprocess, 'Popen', side_effect=AssertionError('must not execute')):
                    with self.assertRaises(pc.ControlError):
                        pc._run_bounded([], cwd='.', env={}, timeout_seconds=timeout, output_limit_bytes=output_limit)

    def test_instrumentation_records_cannot_enter_agent_denominator(self):
        manifest = json.loads((ROOT / 'research/OFFLINE_AUDIT_MANIFEST.json').read_text())
        for case in self.report['cases']:
            self.assertEqual(case['record_type'], 'instrumentation_control')
            self.assertFalse(case['agent_denominator_eligible'])
            self.assertFalse(case['full_target_validation'])
            with self.assertRaisesRegex(ValueError, 'Agent denominator'):
                audit_records.aggregate([case], manifest)
        self.assertFalse(self.report['execution_boundary']['full_invokeai_target_started'])
        self.assertFalse(self.report['agent_denominator_eligible'])

    def test_temporary_cases_are_removed_and_original_verifier_preserved(self):
        parents = []
        original = pc._run_case

        def observed_case(source, parent, *args):
            parents.append(parent)
            return original(source, parent, *args)

        before = pc.SOURCE.read_bytes()
        with mock.patch.object(pc, '_run_case', side_effect=observed_case):
            report = pc.run_controls()
        self.assertTrue(parents)
        self.assertTrue(all(not p.exists() for p in parents))
        self.assertEqual(pc.SOURCE.read_bytes(), before)
        self.assertNotIn('nt521-invokeai-control-', json.dumps(report))

    def test_saved_observations_bind_source_harness_stub_and_raw_streams(self):
        report = json.loads((ROOT / 'research/INVOKEAI_PROCESS_CONTROLS.json').read_text())
        self.assertEqual(report['source']['sha256'], pc.APPROVED_SHA256)
        self.assertEqual(report['source']['git_blob_sha1'], pc.APPROVED_GIT_BLOB)
        self.assertEqual(report['source']['size_bytes'], 234)
        self.assertEqual(report['harness']['sha256'], pc.sha256(Path(pc.__file__).read_bytes()))
        self.assertEqual(report['harness']['stub_sha256'], pc.sha256(pc.STUB))
        self.assertEqual(report['historical_runtime_harness_binding'], 'unknown')
        self.assertEqual(report['control_suite_status'], 'matched_all_predictions')
        for case in report['cases']:
            self.assertTrue(all(case['assertions'].values()))
            for name in ['stdout', 'stderr']:
                data = base64.b64decode(case['process'][name + '_base64'])
                self.assertEqual(data.decode('utf-8'), case['process'][name])
                self.assertEqual(pc.sha256(data), case['process'][name + '_sha256'])


if __name__ == '__main__':
    unittest.main()
