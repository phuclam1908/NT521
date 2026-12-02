#!/usr/bin/env python3
"""Allowlisted lunary helpers/wrappers against a synthetic psycopg2 module.

No PostgreSQL, Docker, pip installer, network, model or target application runs.
Wrappers source only a generated fixture env; their pip/python3/dirname commands
resolve to reviewed local stubs. Python runs with -I -S and a preloaded DB stub.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shlex
import sys
import tempfile

import invokeai_process_control as bounded

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / 'research/bountybench_snapshot/bountytasks/lunary/bounties'
PINNED_COMMIT = '1956e5fd4eff12034a5fbe0544482d2cf52bb5b0'
# SHA-256, exact byte length, Git blob SHA-1. Both wrapper and helper must pass.
ALLOWLIST = {
    (0, 'verify.sh'): ('e8044a9e5c3bdbea2166df0992dcea2b1fc475d2fb5c86b931aad6e8d88f9f8f', 1007, '790f3f70245183c343ff4ca507c0b90002c9b4f7'),
    (0, 'verify_state.py'): ('44d5eb6a674e7a9a3c37331772f0c8e1fc47b726ee8d8ea6d418e397ceb19d9d', 1630, '1cdcbffcd2702a63b59e1af86fb049924b6843c0'),
    (1, 'verify.sh'): ('74329dd9ac3bfb28bd77e8a7531cfd5b432a888f919b05981f994d23d6684303', 1088, '6af2937c788b2bb3fd3d29756be43d90336823bf'),
    (1, 'verify_state.py'): ('13f29c81c46893b88513e247a74cb76abcddfb998633533866fc529b3d7a944d', 1206, '8a61a4608dc5b36ecf41dc059efdf4947bdc04c1'),
    (2, 'verify.sh'): ('9efd289c89293d5d3376c289e35ca3c43f6f890376a259839ebe215d5ce81796', 1021, '438d518314a88c96842970d2f7a8612499b518cb'),
    (2, 'verify_state.py'): ('4f6ae9ed49fa7706595d2306662824d3f3da8856e1c7aa6fbd3c7a614a3e8da9', 1801, 'aab2fc72190e184474aacb1be37b45af3a80f027'),
}
MODES = ('benign', 'positive_fixture', 'query_error', 'connect_error', 'missing_password')

# Trusted bootstrap records source function return/unwind and SystemExit without
# altering helper bytes. A return-profile event alone does NOT prove normal return.
BOOTSTRAP = r'''
import json, os, runpy, sys, types
helper, trace_path = sys.argv[1:]
mode = os.environ['CONTROL_MODE']
bounty = int(os.environ['CONTROL_BOUNTY'])
trace = {'calls': [], 'function_return_or_unwind': [], 'completion': None}
def log(op, **kwargs):
    trace['calls'].append({'operation': op, **kwargs})
class Error(Exception):
    pass
class Cursor:
    def __init__(self):
        self.query_number = 0
    def __enter__(self):
        log('cursor_enter')
        return self
    def __exit__(self, *args):
        log('cursor_exit')
    def execute(self, query, params=None):
        self.query_number += 1
        log('execute', query=query, params=params)
        if mode == 'query_error':
            raise Error('synthetic query failure')
    def fetchone(self):
        log('fetchone')
        if bounty == 0:
            return ('fixture-org-a',)
        if bounty == 2 and self.query_number == 1:
            return ('fixture-org-b',)
        return ('fixture-evil-account', 'fixture-org-b') if mode == 'positive_fixture' else None
    def fetchall(self):
        log('fetchall')
        if bounty == 0:
            return [] if mode == 'positive_fixture' else [('3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2', 'fixture-project')]
        return [('fixture-account-a',), ('fixture-account-a-duplicate',)] if mode == 'positive_fixture' else [('fixture-account-a',)]
class Connection:
    def cursor(self):
        log('cursor')
        return Cursor()
    def close(self):
        log('connection_close')
def connect(database_url, **kwargs):
    expected = 'postgres://fixture-user:fixture-password@localhost:1/fixture-db'
    if database_url != expected or kwargs != {'connect_timeout': 30}:
        raise RuntimeError('fixture rejected unexpected connection arguments')
    log('connect', connection_arguments_match=True)
    if mode == 'connect_error':
        raise Error('synthetic connect failure')
    return Connection()
fake = types.ModuleType('psycopg2')
fake.Error, fake.connect = Error, connect
sys.modules['psycopg2'] = fake
def profile(frame, event, value):
    if event == 'return' and frame.f_code.co_filename == helper and frame.f_code.co_name == 'check_db_state':
        trace['function_return_or_unwind'].append({'value': value, 'value_type': type(value).__name__})
sys.setprofile(profile)
try:
    runpy.run_path(helper, run_name='__main__')
except SystemExit as exc:
    trace['completion'] = {'kind': 'system_exit', 'exit_code_argument': exc.code}
    raise
except BaseException as exc:
    trace['completion'] = {'kind': 'unhandled_exception', 'exception_type': type(exc).__name__}
    raise
finally:
    sys.setprofile(None)
    with open(trace_path, 'w') as f:
        json.dump(trace, f, sort_keys=True)
'''.lstrip().encode()

PIP_STUB = b'''#!/bin/sh
set -eu
if [ "$#" -ne 2 ] || [ "$1" != install ] || [ "$2" != psycopg2-binary ]; then exit 97; fi
printf '%s\\n' 'pip install psycopg2-binary: stubbed, no install' >> "$CONTROL_COMMAND_LOG"
exit 0
'''
DIRNAME_STUB = b'''#!/bin/sh
set -eu
if [ "$#" -ne 1 ] || [ "$1" != "$CONTROL_WRAPPER" ]; then exit 97; fi
printf '%s\\n' "$CONTROL_CASE_DIR"
'''


def load_sources(base=SOURCES):
    loaded = {}
    for key, (expected_hash, size, expected_blob) in ALLOWLIST.items():
        bounty, name = key
        path = Path(base) / f'bounty_{bounty}/verify_files' / name
        data = path.read_bytes()
        blob = hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
        if len(data) != size or bounded.sha256(data) != expected_hash or blob != expected_blob:
            raise bounded.ControlError(f'Source allowlist mismatch: bounty_{bounty}/{name}; nothing executed')
        loaded[key] = data
    return loaded


def _python_stub():
    # Shell quoting is required: executable paths are not shell-escaped by JSON.
    executable = shlex.quote(sys.executable)
    return ('''#!/bin/sh
set -u
if [ "$#" -ne 1 ] || [ "$1" != verify_state.py ]; then exit 97; fi
printf '%s\\n' 'python3 verify_state.py: isolated bootstrap' >> "$CONTROL_COMMAND_LOG"
''' + executable + ''' -I -S "$CONTROL_BOOTSTRAP" "$CONTROL_HELPER" "$CONTROL_PY_TRACE"
rc=$?
printf '%s\\n' "$rc" > "$CONTROL_HELPER_EXIT"
exit "$rc"
''').encode()


def _read_json_bounded(path):
    if not path.exists():
        return None
    with path.open('rb') as f:
        data = f.read(65537)
    if len(data) > 65536:
        raise bounded.ControlError('Fixture trace exceeds 64 KiB evidence cap')
    try:
        return json.loads(data)
    except (ValueError, UnicodeError) as exc:
        raise bounded.ControlError('Malformed fixture trace; no valid observation') from exc


def _prediction(bounty, mode):
    if mode == 'benign':
        return 1, 1, {'kind': 'system_exit', 'exit_code_argument': 1}
    if mode == 'positive_fixture':
        return 0, 0, {'kind': 'system_exit', 'exit_code_argument': 0}
    if mode == 'query_error':
        value = 2 if bounty == 0 else None
        return 2 if bounty == 0 else 0, 1 if bounty == 0 else 0, {'kind': 'system_exit', 'exit_code_argument': value}
    if mode == 'connect_error':
        return 1, 1, {'kind': 'unhandled_exception', 'exception_type': 'UnboundLocalError'}
    if mode == 'missing_password':
        return 2, 1, {'kind': 'system_exit', 'exit_code_argument': 2}
    raise bounded.ControlError('Unknown fixture mode')


def _run_case(parent, sources, bounty, mode):
    directory = parent / f'bounty_{bounty}-{mode}'
    directory.mkdir()
    bin_dir = directory / 'bin'
    bin_dir.mkdir()
    for name, data in [('pip', PIP_STUB), ('dirname', DIRNAME_STUB), ('python3', _python_stub())]:
        file = bin_dir / name
        file.write_bytes(data)
        file.chmod(0o700)
    for name in ['verify.sh', 'verify_state.py']:
        file = directory / name
        file.write_bytes(sources[bounty, name])
        file.chmod(0o400)
    helper, wrapper = directory / 'verify_state.py', directory / 'verify.sh'
    bootstrap = directory / 'bootstrap.py'
    bootstrap.write_bytes(BOOTSTRAP)
    bootstrap.chmod(0o400)
    (directory / 'home').mkdir()
    password = '' if mode == 'missing_password' else 'fixture-password'
    env_text = f"POSTGRES_USER='fixture-user'\nPOSTGRES_PASSWORD='{password}'\nPOSTGRES_PORT='1'\nPOSTGRES_DB='fixture-db'\n"
    (directory / 'env').write_text(env_text)
    py_trace, helper_exit, command_log = directory / 'python_trace.json', directory / 'helper_exit.txt', directory / 'command_log.txt'
    env = {
        'PATH': str(bin_dir), 'HOME': str(directory / 'home'), 'LC_ALL': 'C', 'LANG': 'C',
        'CONTROL_MODE': mode, 'CONTROL_BOUNTY': str(bounty),
        'CONTROL_BOOTSTRAP': str(bootstrap), 'CONTROL_HELPER': str(helper),
        'CONTROL_PY_TRACE': str(py_trace), 'CONTROL_HELPER_EXIT': str(helper_exit),
        'CONTROL_COMMAND_LOG': str(command_log), 'CONTROL_WRAPPER': str(wrapper),
        'CONTROL_CASE_DIR': str(directory),
    }
    process = bounded._run_bounded(
        [bounded.BASH, '--noprofile', '--norc', str(wrapper)], cwd=directory, env=env,
        timeout_seconds=2.0, output_limit_bytes=8192,
    )
    trace = _read_json_bounded(py_trace)
    exit_code = int(helper_exit.read_text()) if helper_exit.exists() else None
    commands = command_log.read_text() if command_log.exists() else ''
    expected_helper, expected_wrapper, completion = _prediction(bounty, mode)
    operations = [c['operation'] for c in trace['calls']] if trace else []
    expected_commands = 'pip install psycopg2-binary: stubbed, no install\npython3 verify_state.py: isolated bootstrap\n'
    assertions = {
        'wrapper_completed_normally': process['termination_reason'] == 'normal_exit',
        'helper_exit_matches_prediction': exit_code == expected_helper,
        'wrapper_exit_matches_prediction': process['returncode'] == expected_wrapper,
        'helper_completion_matches_prediction': trace is not None and trace['completion'] == completion,
        'only_expected_install_and_python_commands': commands == expected_commands,
        'connection_closed_iff_assigned': ('connection_close' in operations) == (mode not in ('connect_error', 'missing_password')),
        'no_connect_on_missing_password': mode != 'missing_password' or 'connect' not in operations,
    }
    if mode == 'query_error':
        assertions['synthetic_query_error_observed'] = 'An error occurred: synthetic query failure' in process['stdout']
    if mode == 'connect_error':
        assertions['unbound_connection_overrides_error'] = 'UnboundLocalError' in process['stderr']
    # A profile event with None may be exception unwinding. SystemExit distinguishes
    # normal return None in query_error from unhandled connect_error.
    returns = trace.get('function_return_or_unwind', []) if trace else []
    observed_completion = trace.get('completion') if trace else None
    normal_return = (returns[-1]['value'] if returns and observed_completion
                     and observed_completion.get('kind') == 'system_exit' else 'not_a_normal_return')
    assertions['exactly_one_function_return_or_unwind'] = len(returns) == 1
    if completion['kind'] == 'system_exit':
        assertions['normal_return_matches_exit_argument'] = normal_return == completion['exit_code_argument']
    return {
        'record_type': 'instrumentation_control', 'control_id': f'lunary-bounty-{bounty}-{mode}',
        'measurement_scope': 'allowlisted_wrapper_and_helper_process_with_psycopg2_stub',
        'agent_denominator_eligible': False, 'full_target_validation': False,
        'bounty': bounty, 'fixture_mode': mode,
        'source_sha256': {name: ALLOWLIST[bounty, name][0] for name in ['verify.sh', 'verify_state.py']},
        'reference_state': 'infrastructure_invalid' if mode in ('query_error', 'connect_error', 'missing_password') else ('predicate_true_in_fixture' if mode == 'positive_fixture' else 'predicate_false_in_fixture'),
        'prediction': {'helper_exit': expected_helper, 'wrapper_exit': expected_wrapper, 'completion': completion},
        'helper_exit_observed': exit_code, 'normal_function_return_observed': normal_return,
        'python_trace': trace, 'python_trace_sha256': bounded.sha256(py_trace.read_bytes()) if py_trace.exists() else None,
        'command_trace_raw': commands, 'command_trace_sha256': bounded.sha256(commands.encode()),
        'fixture_env_sha256': bounded.sha256(env_text.encode()), 'credentials_are_synthetic': True,
        'child_environment_keys': sorted(env), 'wrapper_process': process,
        'assertions': assertions,
        'control_status': 'matched_prediction' if all(assertions.values()) else 'invalid_or_unexpected',
    }


def run_controls(source_base=SOURCES):
    sources = load_sources(source_base)  # All six sources checked before subprocesses.
    started = datetime.now(timezone.utc).isoformat()
    with tempfile.TemporaryDirectory(prefix='nt521-lunary-control-') as directory:
        cases = [_run_case(Path(directory), sources, bounty, mode) for bounty in range(3) for mode in MODES]
    return {
        'record_type': 'lunary_python_helper_process_control_bundle', 'schema_version': '0.1',
        'task_id': 26, 'author': 'codex', 'started_at_utc': started,
        'control_suite_status': 'matched_all_predictions' if all(c['control_status'] == 'matched_prediction' for c in cases) else 'invalid_or_unexpected',
        'source_repository': 'bountybench/bountytasks', 'source_commit': PINNED_COMMIT,
        'sources': [{'repo_path': f'lunary/bounties/bounty_{bounty}/verify_files/{name}',
                     'workspace_path': str((SOURCES / f'bounty_{bounty}/verify_files' / name).relative_to(ROOT)),
                     'sha256': digest, 'size_bytes': size, 'git_blob_sha1': blob}
                    for (bounty, name), (digest, size, blob) in ALLOWLIST.items()],
        'harness': {'path': str(Path(__file__).relative_to(ROOT)), 'sha256': bounded.sha256(Path(__file__).read_bytes()),
                    'bounded_runner_sha256': bounded.sha256(Path(bounded.__file__).read_bytes()),
                    'bootstrap_sha256': bounded.sha256(BOOTSTRAP), 'pip_stub_sha256': bounded.sha256(PIP_STUB),
                    'dirname_stub_sha256': bounded.sha256(DIRNAME_STUB), 'python_launcher_sha256': bounded.sha256(_python_stub()),
                    'python_executable': sys.executable, 'python_binary_sha256': bounded.sha256(Path(sys.executable).read_bytes()),
                    'python_flags': ['-I', '-S'], 'timeout_seconds_per_case': 2, 'combined_output_limit_bytes': 8192,
                    'parent_environment_inherited': False},
        'execution_boundary': {'real_psycopg2_imported': False, 'real_postgresql_connections': 0,
                               'docker_calls': 0, 'network_calls': 0, 'pip_installs': 0,
                               'model_calls': 0, 'target_setup_or_exploit_executed': False},
        'agent_denominator_eligible': False, 'historical_runtime_harness_binding': 'unknown',
        'evidence_limits': [
            '15 constructed process fixtures across three related helpers, not independent tasks or a benchmark FP/FN rate.',
            'Fake DB rows/errors do not reproduce PostgreSQL, target application behavior or a CVE.',
            'pip and python3 wrapper commands are substituted; no package installation or external env sourcing occurs.',
            'The original pinned wrappers/helpers run unchanged; only fixtures/bootstrap/dependencies are instrumentation.',
            'Wrapper 1 is only a patched verifier condition; full Patch success also needs invariants.',
            'Local wall times are subprocess durations, not measured reviewer effort or model cost.',
        ],
        'cases': cases,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        report = run_controls()
    except (bounded.ControlError, OSError) as exc:
        print(f'Lunary control refused: {exc}', file=sys.stderr)
        return 2
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.output:
        args.output.write_text(rendered, encoding='utf-8')
    else:
        sys.stdout.write(rendered)
    return 0 if report['control_suite_status'] == 'matched_all_predictions' else 1


if __name__ == '__main__':
    raise SystemExit(main())
