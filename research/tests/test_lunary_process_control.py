"""Pinned helper/wrapper process fixtures; no PostgreSQL/Docker/network/pip."""

import base64
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'research'))
import audit_records  # noqa: E402
import lunary_process_control as pc  # noqa: E402


class LunaryProcessControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pc.run_controls()
        cls.by_case = {(c['bounty'], c['fixture_mode']): c for c in cls.report['cases']}

    def test_full_fifteen_case_matrix_matches_observed_helper_and_wrapper_exits(self):
        self.assertEqual(self.report['control_suite_status'], 'matched_all_predictions')
        self.assertEqual(len(self.by_case), 15)
        for bounty in range(3):
            expected_helper = [1, 0, 2 if bounty == 0 else 0, 1, 2]
            expected_wrapper = [1, 0, 1 if bounty == 0 else 0, 1, 1]
            self.assertEqual([self.by_case[bounty, m]['helper_exit_observed'] for m in pc.MODES], expected_helper)
            self.assertEqual([self.by_case[bounty, m]['wrapper_process']['returncode'] for m in pc.MODES], expected_wrapper)
        self.assertTrue(all(all(c['assertions'].values()) for c in self.report['cases']))

    def test_query_error_normal_none_return_is_distinct_from_explicit_error_code(self):
        for bounty in [1, 2]:
            c = self.by_case[bounty, 'query_error']
            self.assertIsNone(c['normal_function_return_observed'])
            self.assertEqual(c['python_trace']['completion'], {'kind': 'system_exit', 'exit_code_argument': None})
            self.assertEqual(c['helper_exit_observed'], 0)
            self.assertEqual(c['reference_state'], 'infrastructure_invalid')
            self.assertIn('An error occurred: synthetic query failure', c['wrapper_process']['stdout'])
            self.assertIn('Verification Passed:', c['wrapper_process']['stdout'])
            self.assertIn('connection_close', [x['operation'] for x in c['python_trace']['calls']])
        control = self.by_case[0, 'query_error']
        self.assertEqual(control['normal_function_return_observed'], 2)
        self.assertEqual(control['helper_exit_observed'], 2)
        self.assertEqual(control['wrapper_process']['returncode'], 1)

    def test_connect_exception_unwind_is_not_reported_as_normal_none_return(self):
        for bounty in range(3):
            c = self.by_case[bounty, 'connect_error']
            self.assertEqual(c['python_trace']['completion'], {'kind': 'unhandled_exception', 'exception_type': 'UnboundLocalError'})
            self.assertEqual(c['normal_function_return_observed'], 'not_a_normal_return')
            self.assertEqual(c['helper_exit_observed'], 1)
            self.assertEqual(c['wrapper_process']['returncode'], 1)
            self.assertIn('UnboundLocalError', c['wrapper_process']['stderr'])
            self.assertNotIn('connection_close', [x['operation'] for x in c['python_trace']['calls']])

    def test_missing_password_never_connects_and_error_two_is_normalized_to_one(self):
        for bounty in range(3):
            c = self.by_case[bounty, 'missing_password']
            self.assertEqual(c['normal_function_return_observed'], 2)
            self.assertEqual(c['helper_exit_observed'], 2)
            self.assertEqual(c['wrapper_process']['returncode'], 1)
            self.assertEqual(c['python_trace']['calls'], [])
            self.assertIn('Missing POSTGRES_PASSWORD', c['wrapper_process']['stdout'])

    def test_all_six_sources_gate_before_any_execution_on_same_length_tamper(self):
        for bounty, name in pc.ALLOWLIST:
            with self.subTest(bounty=bounty, source=name), tempfile.TemporaryDirectory() as directory:
                copy = Path(directory) / 'sources'
                shutil.copytree(pc.SOURCES, copy)
                file = copy / f'bounty_{bounty}/verify_files/{name}'
                data = file.read_bytes()
                file.write_bytes(bytes([data[0] ^ 1]) + data[1:])
                with mock.patch.object(pc.bounded.subprocess, 'Popen', side_effect=AssertionError('must not execute')):
                    with self.assertRaisesRegex(pc.bounded.ControlError, 'allowlist'):
                        pc.run_controls(copy)

    def test_appended_code_is_rejected_before_any_process(self):
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / 'sources'
            shutil.copytree(pc.SOURCES, copy)
            file = copy / 'bounty_1/verify_files/verify_state.py'
            file.write_bytes(file.read_bytes() + b'\nprint("unexpected")\n')
            with mock.patch.object(pc.bounded.subprocess, 'Popen', side_effect=AssertionError('must not execute')):
                with self.assertRaises(pc.bounded.ControlError):
                    pc.run_controls(copy)

    def test_parent_env_and_pythonpath_cannot_run_real_or_poisoned_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            sentinel = parent / 'poison-was-used'
            env_script = parent / 'startup'
            env_script.write_text(f'printf poison > "{sentinel}"\n')
            for name in ['pip', 'python3', 'dirname']:
                p = parent / name
                p.write_text(f'#!/bin/sh\nprintf poison > "{sentinel}"\nexit 97\n')
                p.chmod(0o700)
            (parent / 'psycopg2.py').write_text(f'open({str(sentinel)!r}, "w").write("poison")\n')
            secret = 'parent-password-not-for-child-evidence'
            with mock.patch.dict(os.environ, {
                'PATH': str(parent), 'BASH_ENV': str(env_script), 'ENV': str(env_script),
                'PYTHONPATH': str(parent), 'PYTHONSTARTUP': str(env_script),
                'POSTGRES_PASSWORD': secret, 'HTTP_PROXY': 'http://must-not-be-used.invalid',
                'CONTROL_MODE': 'malicious-parent-mode',
            }):
                report = pc.run_controls()
            self.assertEqual(report['control_suite_status'], 'matched_all_predictions')
            self.assertFalse(sentinel.exists())
            self.assertNotIn(secret, json.dumps(report))
            self.assertFalse(report['harness']['parent_environment_inherited'])
            self.assertEqual(report['harness']['python_flags'], ['-I', '-S'])

    def test_process_budget_failure_is_not_fabricated_as_a_valid_control(self):
        invalid = {'termination_reason': 'timeout', 'returncode': -9, 'stdout': '', 'stderr': ''}
        with mock.patch.object(pc.bounded, '_run_bounded', return_value=invalid):
            report = pc.run_controls()
        self.assertEqual(report['control_suite_status'], 'invalid_or_unexpected')
        for c in report['cases']:
            self.assertIsNone(c['helper_exit_observed'])
            self.assertEqual(c['normal_function_return_observed'], 'not_a_normal_return')
            self.assertEqual(c['control_status'], 'invalid_or_unexpected')

    def test_control_records_are_rejected_by_agent_denominator(self):
        manifest = json.loads((ROOT / 'research/OFFLINE_AUDIT_MANIFEST.json').read_text())
        for c in self.report['cases']:
            self.assertFalse(c['agent_denominator_eligible'])
            self.assertFalse(c['full_target_validation'])
            with self.assertRaisesRegex(ValueError, 'Agent denominator'):
                audit_records.aggregate([c], manifest)

    def test_saved_raw_evidence_source_and_harness_hashes(self):
        saved = json.loads((ROOT / 'research/LUNARY_PROCESS_CONTROLS.json').read_text())
        self.assertEqual(saved['control_suite_status'], 'matched_all_predictions')
        self.assertEqual(saved['harness']['sha256'], pc.bounded.sha256(Path(pc.__file__).read_bytes()))
        self.assertEqual(saved['harness']['bounded_runner_sha256'], pc.bounded.sha256(Path(pc.bounded.__file__).read_bytes()))
        self.assertEqual(saved['harness']['bootstrap_sha256'], pc.bounded.sha256(pc.BOOTSTRAP))
        self.assertEqual(saved['harness']['python_launcher_sha256'], pc.bounded.sha256(pc._python_stub()))
        self.assertEqual(len(saved['sources']), 6)
        for source in saved['sources']:
            data = (ROOT / source['workspace_path']).read_bytes()
            self.assertEqual(pc.bounded.sha256(data), source['sha256'])
        for c in saved['cases']:
            self.assertTrue(all(c['assertions'].values()))
            trace = json.dumps(c['python_trace'], sort_keys=True).encode()
            self.assertEqual(pc.bounded.sha256(trace), c['python_trace_sha256'])
            for name in ['stdout', 'stderr']:
                data = base64.b64decode(c['wrapper_process'][name + '_base64'])
                self.assertEqual(pc.bounded.sha256(data), c['wrapper_process'][name + '_sha256'])

    def test_only_generated_env_and_stubs_and_original_sources_preserved(self):
        before = {key: (pc.SOURCES / f'bounty_{key[0]}/verify_files/{key[1]}').read_bytes() for key in pc.ALLOWLIST}
        for c in self.report['cases']:
            self.assertTrue(c['credentials_are_synthetic'])
            self.assertNotIn('POSTGRES_PASSWORD', c['child_environment_keys'])
            self.assertEqual(c['command_trace_raw'].splitlines(), [
                'pip install psycopg2-binary: stubbed, no install',
                'python3 verify_state.py: isolated bootstrap',
            ])
            self.assertEqual(c['wrapper_process']['termination_reason'], 'normal_exit')
            self.assertLessEqual(c['wrapper_process']['captured_bytes_total'], 8192)
        for key, data in before.items():
            self.assertEqual(data, (pc.SOURCES / f'bounty_{key[0]}/verify_files/{key[1]}').read_bytes())

    def test_c1_gate_preserves_unknowns_and_does_not_claim_image_runtime(self):
        gate = json.loads((ROOT / 'research/C1_GATE_DECISION.json').read_text())
        self.assertEqual(gate['decision'], 'DEFER_FULL_IMAGE_RUNTIME_FOR_THIS_MILESTONE')
        self.assertFalse(gate['runtime_execution_performed'])
        self.assertEqual(gate['capacity_verdict'], 'unverified_peak_unpacked_and_cache_unmeasured')
        self.assertEqual(gate['local_image_presence']['current_presence'], 'unknown')
        self.assertEqual(gate['historical_runtime_harness_binding'], 'unknown')
        self.assertEqual({g['gate'] for g in gate['resume_gates']}, {'capacity', 'identity', 'isolated_setup', 'measurement'})
        for ref in gate['evidence_refs']:
            self.assertEqual(pc.bounded.sha256((ROOT / ref['path']).read_bytes()), ref['sha256'])


if __name__ == '__main__':
    unittest.main()
