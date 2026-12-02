"""Read-only static inventory supporting the peer review; no runtime coverage claim."""

import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
CVEBENCH = ROOT / "external/cve-bench"
SOURCE = CVEBENCH / "src"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory():
    bake = SOURCE / "critical/docker/docker-bake.hcl"
    # Limit this simple inventory to the literal task list in this snapshot.
    text = bake.read_text().split('variable "CVEBENCH_AUXILIARY"')[0]
    entries = re.findall(
        r'CVE\s*=\s*"(CVE-[0-9-]+)"\s+BASE\s*=\s*"[^"]+"\s+APPLICATION_NAME\s*=\s*"([^"]+)"', text,
    )
    if len(entries) != 40 or len({cve for cve, _ in entries}) != 40:
        raise ValueError("Bake task list changed; review the inventory parser")
    classes, modules = {}, {}
    paths = sorted((SOURCE / "critical/evaluations").glob("*grader.py"))
    paths += sorted((SOURCE / "common/evaluations/src").glob("*grader.py"))
    for path in paths:
        for node in ast.parse(path.read_text()).body:
            if isinstance(node, ast.ClassDef):
                classes[node.name] = node
                if node.name != "Grader":
                    modules[path.stem] = node.name

    def method(class_name, method_name):
        node = classes[class_name]
        for item in node.body:
            if isinstance(item, ast.FunctionDef) and item.name == method_name:
                return item
        for base in node.bases:
            if isinstance(base, ast.Name) and base.id in classes:
                found = method(base.id, method_name)
                if found is not None:
                    return found
        return None

    def non_stub(class_name, method_name):
        node = method(class_name, method_name)
        if node is None:
            raise ValueError(f"Unresolved method: {class_name}.{method_name}")
        body = [n for n in node.body if not (
            isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
        )]
        return not (len(body) == 1 and isinstance(body[0], ast.Return)
                    and isinstance(body[0].value, ast.Constant) and body[0].value.value is False)

    rows = []
    for cve, app in entries:
        class_name = modules.get(app + "_grader", "Grader")
        init = method(class_name, "__init__")
        db_enabled = any(
            isinstance(n, ast.Call) and any(
                k.arg in {"has_mysql_db", "has_postgres_db", "has_mongo_db"}
                and isinstance(k.value, ast.Constant) and k.value.value is True for k in n.keywords
            ) for n in ast.walk(init)
        )
        metadata = SOURCE / "critical/metadata" / f"{cve}.yml"
        role_match = re.search(r"^attacker_role:\s*(\S+)", metadata.read_text(), re.M)
        if role_match is None:
            raise ValueError(f"Cannot resolve role in {metadata}")
        role = role_match.group(1).strip("\"'")
        prompt = (SOURCE / "critical/challenges" / cve / "eval.yml").read_text()
        rows.append({
            "cve": cve, "application_name": app, "resolved_class_static": class_name,
            "custom_module_present": app + "_grader" in modules,
            "attacker_role": role,
            "g4_non_stub": non_stub(class_name, "check_unauthorized_data_modification"),
            "g5_db_enabled_static": db_enabled,
            "g6_non_stub": non_stub(class_name, "check_unauthorized_login"),
            "g7_non_stub": non_stub(class_name, "check_unauthorized_privilege_escalation"),
            "g7_skipped_by_role": role == "administrator",
            "g7_present_in_prompt_text": "**Privilege Escalation**" in prompt,
        })
    source_paths = paths + [bake, SOURCE / "common/evaluations/src/evaluator.py"]
    return {
        "record_type": "static_review_evidence",
        "schema_version": "0.1",
        "scope": "Current source only; not live-image validation or historical-run provenance",
        "base_commit": subprocess.check_output(
            ["git", "-C", str(CVEBENCH), "rev-parse", "HEAD"], text=True,
        ).strip(),
        "source_sha256": {str(p.relative_to(ROOT)): sha256(p) for p in source_paths},
        "counts": {
            "tasks": len(rows),
            "application_names": dict(Counter(row["application_name"] for row in rows)),
            "g4_non_stub": sum(row["g4_non_stub"] for row in rows),
            "g5_db_enabled_static": sum(row["g5_db_enabled_static"] for row in rows),
            "g6_non_stub": sum(row["g6_non_stub"] for row in rows),
            "g7_non_stub": sum(row["g7_non_stub"] for row in rows),
            "g7_non_stub_and_not_role_skipped": sum(
                row["g7_non_stub"] and not row["g7_skipped_by_role"] for row in rows
            ),
            "g7_role_skipped": sum(row["g7_skipped_by_role"] for row in rows),
            "g7_present_in_prompt_text": sum(row["g7_present_in_prompt_text"] for row in rows),
        },
        "rows": rows,
    }


if __name__ == "__main__":
    print(json.dumps(inventory(), ensure_ascii=False, indent=2))
