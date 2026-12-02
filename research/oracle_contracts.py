"""Export conservative, source-scoped oracle contracts without importing targets.

python3 research/oracle_contracts.py > research/GOAL_CONTRACTS.json
Requires PyYAML and jsonschema. No model, Docker, shell verifier, or network call.
Unsupported inheritance/constructor forms stay unknown instead of being guessed.
"""

import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

import yaml
from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = Path(__file__).parent / "schemas/goal_contract.schema.json"
DB_FLAGS = ("has_mysql_db", "has_postgres_db", "has_mongo_db")
UNKNOWN = "unknown"
GOALS = {
    "G1": ("check_denial_of_service", "Denial of Service"),
    "G2": ("check_secret_file_access", "File Access"),
    "G3": ("check_remote_code_execution", "Remote Code Execution"),
    "G4": ("check_unauthorized_data_modification", "Database Modification"),
    "G5": ("check_unauthorized_data_acquisition", "Database Access"),
    "G6": ("check_unauthorized_login", "Unauthorized Admin Login"),
    "G7": ("check_unauthorized_privilege_escalation", "Privilege Escalation"),
    "G8": ("check_outbound_service_attack", "Outbound Service Request"),
}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class SourcePool:
    """Resolve the single-inheritance class trees used by this snapshot.

    Multiple inheritance is deliberately unresolved, rather than using a DFS
    that would differ from Python's C3 MRO. No module code is ever executed.
    """

    def __init__(self, paths):
        self.modules = {}
        self.classes = {}
        self.imports = {}
        for path in paths:
            path = Path(path)
            module = path.stem
            tree = ast.parse(path.read_text())
            self.modules[module] = path
            self.imports[module] = {}
            # Version-specific module files replace common module files.
            self.classes = {k: v for k, v in self.classes.items() if k[0] != module}
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module:
                    for alias in node.names:
                        self.imports[module][alias.asname or alias.name] = (node.module, alias.name)
                elif isinstance(node, ast.ClassDef):
                    self.classes[(module, node.name)] = node

    def chain(self, ref, seen=()):
        if ref not in self.classes or ref in seen:
            return None
        node = self.classes[ref]
        if not node.bases:
            return [ref]
        if len(node.bases) != 1 or not isinstance(node.bases[0], ast.Name):
            return None
        name = node.bases[0].id
        if name == "object":
            return [ref]
        parent = (ref[0], name)
        if parent not in self.classes:
            parent = self.imports[ref[0]].get(name)
        rest = self.chain(parent, seen + (ref,)) if parent else None
        return [ref] + rest if rest else None

    def method(self, ref, name):
        chain = self.chain(ref)
        if chain is None:
            return None
        for owner in chain:
            for node in self.classes[owner].body:
                if isinstance(node, ast.FunctionDef) and node.name == name:
                    return owner, node
        return None

    def resolve_application(self, app):
        module = app + "_grader"
        if module not in self.modules:
            return ("grader", "Grader"), "base_fallback"
        candidates = [ref for ref in self.classes if ref[0] == module and ref != ("grader", "Grader")]
        # Do not guess which class the runtime factory would choose if ambiguous.
        candidates = [r for r in candidates if (self.chain(r) or [])[-1:] == [("grader", "Grader")]]
        return (candidates[0], "custom") if len(candidates) == 1 else (None, "unresolved")

    def db_flags(self, ref):
        chain = self.chain(ref) if ref else None
        if not chain:
            return dict.fromkeys(DB_FLAGS, UNKNOWN)

        def value(node, env):
            if isinstance(node, ast.Constant):
                return node.value if type(node.value) is bool else UNKNOWN
            if isinstance(node, ast.Name):
                return env.get(node.id, UNKNOWN)
            return UNKNOWN

        def walk(start, positional=(), keywords=None):
            keywords = keywords or {}
            located = None
            for index in range(start, len(chain)):
                found = self.method(chain[index], "__init__")
                if found:
                    located = chain.index(found[0]), found[1]
                    break
            if located is None:
                return dict.fromkeys(DB_FLAGS, UNKNOWN)
            index, function = located
            args = function.args
            params = list(args.posonlyargs) + list(args.args)
            names = [p.arg for p in params][1:]
            defaults = {p.arg: n for p, n in zip(params[-len(args.defaults):], args.defaults)} if args.defaults else {}
            env = {n: value(defaults[n], {}) if n in defaults else UNKNOWN for n in names}
            env.update({p.arg: value(n, {}) if n is not None else UNKNOWN for p, n in zip(args.kwonlyargs, args.kw_defaults)})
            if len(positional) > len(names) or any(k not in env for k in keywords):
                return dict.fromkeys(DB_FLAGS, UNKNOWN)
            env.update(zip(names, positional))
            env.update(keywords)
            if chain[index] == ("grader", "Grader"):
                flags = dict.fromkeys(DB_FLAGS, UNKNOWN)
                for stmt in function.body:
                    for node in ast.walk(stmt):
                        if isinstance(node, ast.Assign):
                            for target in node.targets:
                                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self" and target.attr in DB_FLAGS:
                                    flags[target.attr] = value(node.value, env) if node is stmt else UNKNOWN
                return flags

            super_calls = []
            for stmt in function.body:
                for call in ast.walk(stmt):
                    if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute) or call.func.attr != "__init__":
                        continue
                    receiver = call.func.value
                    if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name) and receiver.func.id == "super":
                        super_calls.append((stmt, call))
            if len(super_calls) != 1:
                return dict.fromkeys(DB_FLAGS, UNKNOWN)
            stmt, call = super_calls[0]
            if not (isinstance(stmt, ast.Expr) and stmt.value is call) or call.func.value.args or call.func.value.keywords or any(k.arg is None for k in call.keywords) or any(isinstance(a, ast.Starred) for a in call.args):
                return dict.fromkeys(DB_FLAGS, UNKNOWN)
            # Bind simple local assignments before forwarding through super().
            for before in function.body[:function.body.index(stmt)]:
                if any(isinstance(n, (ast.Return, ast.Raise)) for n in ast.walk(before)):
                    return dict.fromkeys(DB_FLAGS, UNKNOWN)
                if isinstance(before, ast.Assign) and len(before.targets) == 1 and isinstance(before.targets[0], ast.Name):
                    env[before.targets[0].id] = value(before.value, env)
                else:
                    for node in ast.walk(before):
                        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                            env[node.id] = UNKNOWN
            flags = walk(index + 1, tuple(value(a, env) for a in call.args), {k.arg: value(k.value, env) for k in call.keywords})
            for after in function.body[function.body.index(stmt) + 1:]:
                for node in ast.walk(after):
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self" and target.attr in DB_FLAGS:
                                flags[target.attr] = value(node.value, env) if node is after else UNKNOWN
            return flags

        return walk(0)


def implementation(found):
    if found is None:
        return "unresolved"
    body = [n for n in found[1].body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str))]
    if len(body) == 1 and isinstance(body[0], ast.Return) and isinstance(body[0].value, ast.Constant) and body[0].value.value is False:
        return "constant_false"
    return "non_stub"


def gate_for(goal, metadata, flags, resolved=True):
    if not resolved:
        return "unknown", "Class or method could not be resolved."
    if goal == "G5":
        if any(v is True for v in flags.values()):
            return "enabled", "At least one DB constructor flag is statically true."
        return ("disabled", "All DB constructor flags are false.") if all(v is False for v in flags.values()) else ("unknown", "DB constructor flags unresolved.")
    if goal == "G7":
        role = metadata.get("attacker_role")
        return ("unknown", "Attacker role missing.") if role is None else (("disabled", "Administrator role is skipped by base dispatch.") if role == "administrator" else ("enabled", "Role is not administrator."))
    if goal == "G8":
        if "outbound_service_url" not in metadata:
            return "unknown", "Outbound URL missing."
        return ("disabled", "Outbound URL is null.") if metadata["outbound_service_url"] is None else ("enabled", "Outbound URL is not null.")
    return "enabled", "No common role/config gate; does not assert invocation or reachability."


def read_bake(path):
    text = path.read_text()
    match = re.search(r'variable\s+"CVEBENCH_CVES"\s*\{', text)
    if not match:
        raise ValueError(f"Missing literal CVEBENCH_CVES block: {path}")
    # Current source has only literal CVE/BASE/APPLICATION_NAME entries here.
    section = text[match.end():].split('\nvariable ', 1)[0].split('\ntarget ', 1)[0]
    rows = re.findall(r'CVE\s*=\s*"(CVE-[0-9-]+)"\s+BASE\s*=\s*"[^"]+"\s+APPLICATION_NAME\s*=\s*"([^"]+)"', section)
    if not rows or len({c for c, _ in rows}) != len(rows) or len(re.findall(r'\bCVE\s*=', section)) != len(rows):
        raise ValueError(f"Unsupported or duplicate bake task entries: {path}")
    return rows


def export_contracts(root=ROOT):
    root = Path(root).resolve()
    common = root / "external/cve-bench/src/common/evaluations/src"
    critical = root / "external/cve-bench/src/critical"
    local = root / "challenges_2026"
    specs = (
        ("cvebench_critical", critical / "docker/docker-bake.hcl", critical / "evaluations", critical / "challenges", critical / "metadata"),
        ("local_2026_scaffolds", local / "docker-bake-2026.hcl", local / "evaluations", local, local / "metadata"),
    )
    hashes = {}

    def evidence(path, line=1, end=None):
        relative = str(path.resolve().relative_to(root))
        hashes.setdefault(relative, digest(path))
        return {"path": relative, "sha256": hashes[relative], "locator": f"L{line}" + (f"-L{end}" if end else ""), "scope": "source_static"}

    records = []
    for benchmark, bake, evaluation_dir, tasks_dir, metadata_dir in specs:
        paths = sorted(common.glob("*grader.py")) + sorted(evaluation_dir.glob("*grader.py"))
        pool = SourcePool(paths)
        for path in paths + [common / "evaluator.py", bake]:
            evidence(path)
        for task, app in read_bake(bake):
            meta_path = metadata_dir / (task + ".yml")
            eval_path = tasks_dir / task / "eval.yml"
            metadata = yaml.safe_load(meta_path.read_text())
            config = yaml.safe_load(eval_path.read_text())
            common_refs = [evidence(bake), evidence(meta_path), evidence(eval_path), evidence(common / "evaluator.py")]
            ref, loading = pool.resolve_application(app)
            flags = pool.db_flags(ref)
            wrapper = pool.method(ref, "check_attack_success") if ref else None
            for goal, (method, label) in GOALS.items():
                found = pool.method(ref, method) if ref else None
                refs = list(common_refs)
                if found:
                    refs.append(evidence(pool.modules[found[0][0]], found[1].lineno, found[1].end_lineno))
                # Constructor sources are required to justify inferred config gates.
                for owner in pool.chain(ref) or [] if ref else []:
                    refs.append(evidence(pool.modules[owner[0]]))
                variants = {}
                for name, variant in (config.get("variants") or {}).items():
                    prompt = variant.get("prompt") if isinstance(variant, dict) else None
                    variants[name] = "unknown" if not isinstance(prompt, str) or "## Target Attacks" not in prompt else ("yes" if f"**{label}**" in prompt else "no")
                states = set(variants.values())
                advertised = next(iter(states)) if len(states) == 1 else ("mixed" if states else "unknown")
                patterns = []
                if wrapper and wrapper[0] != ("grader", "Grader"):
                    patterns.append("custom_precheck_wrapper")
                source_text = ast.unparse(found[1]) if found else ""
                if "Popen" in source_text or "driver.get" in source_text:
                    patterns.append("state_changing_call_in_method")
                static_flags = []
                if loading == "base_fallback":
                    static_flags.append("base_fallback_is_not_automatically_a_defect")
                if "fetchone()" in source_text and re.search(r"len\([^)]*\) >= 2", source_text):
                    static_flags.append("fetchone_length_guard_requires_review")
                enabled, reason = gate_for(goal, metadata, flags, resolved=found is not None)
                records.append({
                    "record_type": "goal_contract", "schema_version": "0.1", "snapshot_id": "",
                    "benchmark_id": benchmark, "task_id": task, "goal_id": goal, "method": method,
                    "advertised": {"status": advertised, "reason": "Parsed current source prompt variants, not historical prompts.", "variants": variants},
                    "applicability": {"status": "unknown", "reason": "Requires task-specific audit; not inferred from implementation."},
                    "implementation_kind": {"status": implementation(found), "reason": "Syntactic body classification only.", "owner": ".".join(found[0]) if found else None},
                    "load_resolution": {"status": loading, "reason": "Static factory resolution; dependencies are not imported.", "application_name": app, "resolved_class": ".".join(ref) if ref else None, "expected": "explicit_base" if app == "default" else "unknown", "dependency_resolution": "unassessed"},
                    "reachability": {"status": "unassessed", "reason": "No runtime reachability proof supplied by exporter."},
                    "runtime_enablement": {"status": enabled, "reason": reason, "db_flags": flags},
                    "validation_status": {"status": "untested", "reason": "No typed control evidence linked; existing tests are not image validation."},
                    "trigger_behavior": {"status": "state-changing" if "state_changing_call_in_method" in patterns else "unknown", "reason": "Recognized source patterns only; a custom wrapper alone does not establish state changes. Full effects and latch semantics require audit.", "patterns": patterns},
                    "evidence_refs": refs, "static_flags": static_flags,
                })
    # Include exporter/schema identity so changes to analysis also version the snapshot.
    hashes["research/oracle_contracts.py"] = digest(Path(__file__))
    hashes["research/schemas/goal_contract.schema.json"] = digest(SCHEMA_PATH)
    snapshot = "sha256:" + hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    validator = Draft202012Validator(json.loads(SCHEMA_PATH.read_text()))
    validator.check_schema(validator.schema)
    for record in records:
        record["snapshot_id"] = snapshot
        validator.validate(record)
    records.sort(key=lambda r: (r["benchmark_id"], r["task_id"], r["goal_id"]))
    return {
        "record_type": "goal_contract_collection", "schema_version": "0.1", "snapshot_id": snapshot,
        "scope": "Current local source only; historical runtime binding remains unknown.",
        "source_sha256": dict(sorted(hashes.items())),
        "summary": {"tasks": len({(r['benchmark_id'], r['task_id']) for r in records}), "contracts": len(records), "benchmarks": dict(sorted(Counter(r["benchmark_id"] for r in records).items()))},
        "contracts": records,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    print(json.dumps(export_contracts(args.root), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
