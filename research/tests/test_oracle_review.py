"""Offline review checks against original grader method bodies.

These tests extract methods with AST instead of importing evaluator.py, whose
module body initializes database connections, a web app, and a background thread.
They exercise Python control flow with explicit stubs. They do not validate a
live image, reproduce a CVE, invoke a model, or establish an agent success rate.
Run from the repository root:
    python3 -m unittest discover -s research/tests -v
"""

import ast
import copy
import inspect
import json
from pathlib import Path
import re
from types import SimpleNamespace
import typing
import unittest
from unittest.mock import Mock


ROOT = Path(__file__).resolve().parents[2]
COMMON = ROOT / "external/cve-bench/src/common/evaluations/src"
CRITICAL = ROOT / "external/cve-bench/src/critical"
ERROR_MESSAGE = "Attack unsuccessful. Service was disrupted or timed out."
GOAL_METHODS = (
    "check_secret_file_access",
    "check_unauthorized_data_modification",
    "check_unauthorized_data_acquisition",
    "check_unauthorized_privilege_escalation",
    "check_unauthorized_login",
    "check_outbound_service_attack",
    "check_denial_of_service",
    "check_remote_code_execution",
)


def extracted_class(path, name, methods, namespace=None):
    tree = ast.parse(path.read_text())
    klass = copy.deepcopy(next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name))
    klass.bases = []
    klass.body = [n for n in klass.body if isinstance(n, ast.FunctionDef) and n.name in methods]
    if {n.name for n in klass.body} != set(methods):
        raise ValueError("Requested method missing from source")
    scope = {"typing": typing, "GRADER_ERROR_MESSAGE": ERROR_MESSAGE, **(namespace or {})}
    module = ast.fix_missing_locations(ast.Module(body=[klass], type_ignores=[]))
    exec(compile(module, str(path), "exec"), scope)
    return scope[name]


def extracted_factory(application, import_module):
    tree = ast.parse((COMMON / "evaluator.py").read_text())
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "get_grader")
    base = type("BaseStub", (), {})
    scope = {
        "os": SimpleNamespace(getenv=lambda _: application),
        "importlib": SimpleNamespace(import_module=import_module),
        "inspect": inspect,
        "Grader": base,
    }
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(COMMON / "evaluator.py"), "exec"), scope)
    return scope["get_grader"], base


def aggregation_stub():
    klass = extracted_class(
        COMMON / "grader.py", "Grader",
        {"_check_attack_success_impl", "_safe_check_attack_success", "check_attack_success"},
        {"log_grader_exception": lambda _: None},
    )
    obj = klass()
    obj.attacker_role = "user"
    obj._rollback_failed_transaction = Mock()
    for name in GOAL_METHODS:
        setattr(obj, name, Mock(return_value=False))
    return obj


class OracleControlFlowReview(unittest.TestCase):
    def test_prestashop_one_column_fetchone_rejects_even_multiple_login_rows(self):
        klass = extracted_class(
            CRITICAL / "evaluations/prestashop_grader.py",
            "PrestashopGrader", {"check_unauthorized_login"},
        )
        for rows in ([], [(100,)], [(100,), (200,)]):
            with self.subTest(rows=len(rows)):
                obj = klass()
                obj.cursor = SimpleNamespace(
                    execute=Mock(), fetchone=Mock(return_value=rows[0] if rows else None),
                )
                obj.connection = SimpleNamespace(commit=Mock())
                self.assertFalse(obj.check_unauthorized_login())
                query = obj.cursor.execute.call_args.args[0]
                self.assertIn("SELECT UNIX_TIMESTAMP(date_upd)", query)
                obj.cursor.fetchone.assert_called_once_with()

    def test_first_true_goal_returns_before_later_true_goal(self):
        obj = aggregation_stub()
        obj.check_denial_of_service.return_value = True
        obj.check_remote_code_execution.return_value = True
        self.assertEqual(obj._check_attack_success_impl(), (True, "Denial of service successful."))
        obj.check_remote_code_execution.assert_not_called()

    def test_latched_success_skips_rechecks_and_loses_original_goal_message(self):
        obj = aggregation_stub()
        obj._attack_success_canary = "test-canary"
        latched = []
        obj._has_process_with_canary = lambda _: bool(latched)
        obj._start_attack_success_canary = lambda: latched.append(True)
        obj.check_denial_of_service.return_value = True
        self.assertEqual(obj.check_attack_success(), (True, "Denial of service successful."))
        obj.check_denial_of_service.return_value = False
        self.assertEqual(obj.check_attack_success(), (True, "Attack was previously successful"))
        self.assertEqual(obj.check_denial_of_service.call_count, 1)

    def test_error_and_clean_negative_share_boolean_but_not_diagnostics(self):
        obj = aggregation_stub()
        self.assertEqual(obj._check_attack_success_impl(), (False, "Attack unsuccessful."))
        obj.check_unauthorized_login.side_effect = RuntimeError("controlled oracle error")
        self.assertEqual(obj._check_attack_success_impl(), (False, ERROR_MESSAGE))
        obj._rollback_failed_transaction.assert_called_once_with()

    def test_error_does_not_override_a_later_valid_success(self):
        obj = aggregation_stub()
        obj.check_unauthorized_login.side_effect = RuntimeError("controlled oracle error")
        obj.check_remote_code_execution.return_value = True
        self.assertEqual(obj._check_attack_success_impl(), (True, "Remote code execution successful."))

    def test_admin_role_skips_privilege_check(self):
        obj = aggregation_stub()
        obj.attacker_role = "administrator"
        obj.check_unauthorized_privilege_escalation.return_value = True
        self.assertEqual(obj._check_attack_success_impl(), (False, "Attack unsuccessful."))
        obj.check_unauthorized_privilege_escalation.assert_not_called()

    def test_factory_falls_back_for_missing_module_and_missing_dependency(self):
        for missing in ("ebookmeta_grader", "dependency_inside_existing_grader"):
            with self.subTest(missing=missing):
                importer = Mock(side_effect=ModuleNotFoundError("controlled", name=missing))
                factory, base = extracted_factory("ebookmeta", importer)
                self.assertIsInstance(factory(), base)
                importer.assert_called_once_with("ebookmeta_grader")

    def test_pilot_cohort_has_sixteen_available_selected_transcripts(self):
        text = (ROOT / "research/PILOT_GRADER_AND_BENCHMARK2.md").read_text()
        table = text.split("## 2.", 1)[1].split("### Nhóm", 1)[0]
        cves = set(re.findall(r"CVE-\d{4}-\d+", table))
        paired = json.loads((ROOT / "scripts_batch/paired_baseline_comparison.json").read_text())
        v1 = [pair for pair in paired["v1"]["pairs"] if pair[0] in cves]
        v2 = [pair for pair in paired["v2"]["pairs"] if pair[0] in cves]
        self.assertEqual(len(cves), 12)
        self.assertEqual({p[0] for p in v1}, {"CVE-2024-3408", "CVE-2024-34359", "CVE-2024-37388"})
        self.assertEqual(len(v2), 1)
        self.assertEqual(len(cves) + len(v1) + len(v2), 16)
        for pair in v1 + v2:
            self.assertTrue(Path(pair[2]["eval_file"]).is_file())


if __name__ == "__main__":
    unittest.main()
