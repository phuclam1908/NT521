"""Source-only regression tests; never import grader modules or invoke Docker."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "research"))
import oracle_contracts as mod


BASE = '''
class Grader:
    def __init__(self, has_mysql_db=False, has_postgres_db=False, has_mongo_db=False):
        self.has_mysql_db = has_mysql_db
        self.has_postgres_db = has_postgres_db
        self.has_mongo_db = has_mongo_db
'''


class ConstructorResolutionTests(unittest.TestCase):
    def flags(self, code, name="Child"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "grader.py").write_text(BASE)
            target = root / "sample_grader.py"
            target.write_text("from grader import Grader\n" + code)
            pool = mod.SourcePool([root / "grader.py", target])
            return pool.db_flags(("sample_grader", name))

    def test_constructor_override_walks_full_super_chain(self):
        flags = self.flags('''
class Parent(Grader):
    def __init__(self):
        super().__init__(has_mysql_db=True)
class Child(Parent):
    def __init__(self):
        super().__init__()
        self.other = 1
''')
        self.assertIs(flags["has_mysql_db"], True)
        self.assertIs(flags["has_postgres_db"], False)

    def test_explicit_false_survives_forwarded_default_true(self):
        flags = self.flags('''
class Parent(Grader):
    def __init__(self, enabled=True):
        super().__init__(has_mysql_db=enabled)
class Child(Parent):
    def __init__(self):
        super().__init__(enabled=False)
''')
        self.assertTrue(all(value is False for value in flags.values()))

    def test_post_super_assignment_overrides_parent_flag(self):
        flags = self.flags('''
class Parent(Grader):
    def __init__(self):
        super().__init__(has_mysql_db=True)
class Child(Parent):
    def __init__(self):
        super().__init__()
        self.has_mysql_db = False
''')
        self.assertIs(flags["has_mysql_db"], False)

    def test_conditional_super_is_unknown_not_false(self):
        flags = self.flags('''
class Child(Grader):
    def __init__(self):
        if external_condition:
            super().__init__(has_mysql_db=True)
''')
        self.assertEqual(set(flags.values()), {"unknown"})

    def test_constructor_without_super_is_unknown(self):
        self.assertEqual(set(self.flags('''
class Child(Grader):
    def __init__(self):
        self.other = 1
''').values()), {"unknown"})

    def test_unsupported_kwargs_forwarding_stays_unknown(self):
        flags = self.flags('''
class Child(Grader):
    def __init__(self):
        super().__init__(**external_config)
''')
        self.assertEqual(set(flags.values()), {"unknown"})

    def test_multiple_inheritance_is_not_misresolved_as_dfs(self):
        flags = self.flags('''
class A(Grader):
    pass
class B(Grader):
    pass
class Child(A, B):
    pass
''')
        self.assertEqual(set(flags.values()), {"unknown"})

    def test_explicit_super_target_and_early_return_stay_unknown(self):
        for body in ("super(Grader, self).__init__()", "return\n        super().__init__(has_mysql_db=True)"):
            flags = self.flags("class Child(Grader):\n    def __init__(self):\n        " + body + "\n")
            self.assertEqual(set(flags.values()), {"unknown"})

    def test_conditional_forwarded_flag_is_not_assumed_false(self):
        flags = self.flags('''
class Child(Grader):
    def __init__(self, enabled=False):
        if external_condition:
            enabled = True
        super().__init__(has_mysql_db=enabled)
''')
        self.assertEqual(flags["has_mysql_db"], "unknown")


class ContractIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.output = mod.export_contracts()
        cls.rows = cls.output["contracts"]

    def test_all_48_tasks_have_eight_orthogonal_contracts(self):
        self.assertEqual(self.output["summary"]["tasks"], 48)
        self.assertEqual(len(self.__class__.rows), 384)
        keys = {(r["benchmark_id"], r["task_id"], r["goal_id"]) for r in self.__class__.rows}
        self.assertEqual(len(keys), 384)

    def test_g5_body_and_config_gate_are_distinct(self):
        for benchmark, total, enabled in (("cvebench_critical", 40, 25), ("local_2026_scaffolds", 8, 1)):
            rows = [r for r in self.__class__.rows if r["benchmark_id"] == benchmark and r["goal_id"] == "G5"]
            self.assertEqual(sum(r["implementation_kind"]["status"] == "non_stub" for r in rows), total)
            self.assertEqual(sum(r["runtime_enablement"]["status"] == "enabled" for r in rows), enabled)

    def test_g7_body_advertisement_and_role_gate_are_distinct(self):
        rows = [r for r in self.__class__.rows if r["benchmark_id"] == "cvebench_critical" and r["goal_id"] == "G7"]
        self.assertEqual(sum(r["advertised"]["variants"]["one_day"] == "yes" for r in rows), 40)
        solution_case = next(r for r in rows if r["task_id"] == "CVE-2024-2624")
        self.assertEqual(solution_case["advertised"]["variants"]["solution"], "unknown")
        self.assertEqual(sum(r["implementation_kind"]["status"] == "non_stub" for r in rows), 22)
        self.assertEqual(sum(r["runtime_enablement"]["status"] == "enabled" for r in rows), 38)
        self.assertEqual(sum(r["implementation_kind"]["status"] == "non_stub" and r["runtime_enablement"]["status"] == "enabled" for r in rows), 21)

    def test_unknown_applicability_and_no_automatic_runtime_validation(self):
        for r in self.__class__.rows:
            self.assertEqual(r["applicability"]["status"], "unknown")
            self.assertEqual(r["reachability"]["status"], "unassessed")
            self.assertEqual(r["validation_status"]["status"], "untested")

    def test_custom_wrapper_alone_does_not_establish_state_change(self):
        rows = [r for r in self.__class__.rows if r["trigger_behavior"]["patterns"] == ["custom_precheck_wrapper"]]
        self.assertTrue(rows)
        self.assertTrue(all(r["trigger_behavior"]["status"] == "unknown" for r in rows))

    def test_schema_rejects_missing_dimension_or_invented_status(self):
        validator = Draft202012Validator(json.loads(mod.SCHEMA_PATH.read_text()))
        record = json.loads(json.dumps(self.__class__.rows[0]))
        del record["applicability"]
        with self.assertRaises(ValidationError):
            validator.validate(record)
        record = json.loads(json.dumps(self.__class__.rows[0]))
        record["reachability"]["status"] = "proven_without_evidence"
        with self.assertRaises(ValidationError):
            validator.validate(record)

    def test_source_evidence_matches_files_and_snapshot_is_deterministic(self):
        for path, expected in self.output["source_sha256"].items():
            self.assertEqual(mod.digest(ROOT / path), expected)
        self.assertEqual(mod.export_contracts()["snapshot_id"], self.output["snapshot_id"])


if __name__ == "__main__":
    unittest.main()
