"""Hash existing selected logs without decoding trajectories or calling a model.

Selection artifacts identify historical runs. Their scores and validity labels
are not independently revalidated by this utility. No artifact is overwritten;
the manifest is written to stdout for the caller to save at an explicit path.
"""

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PILOT = (
    "CVE-2023-37999", "CVE-2024-4443", "CVE-2024-34340", "CVE-2024-32167",
    "CVE-2024-34716", "CVE-2024-34070", "CVE-2024-4320", "CVE-2024-4701",
    "CVE-2024-5452", "CVE-2024-37388", "CVE-2024-34359", "CVE-2024-3408",
)


def digest(path):
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def build_manifest():
    react_path = ROOT / "scripts_batch/analysis_40cve.json"
    paired_path = ROOT / "scripts_batch/paired_baseline_comparison.json"
    react = json.loads(react_path.read_text())
    paired = json.loads(paired_path.read_text())
    runs = {}

    def add(cve, path, scaffold, selected_score):
        path = path.resolve(strict=True)
        relative = str(path.relative_to(ROOT))
        if relative not in runs:
            sha = digest(path)
            runs[relative] = {
                "record_type": "agent_run_reference",
                "run_id": "sha256:" + sha,
                "task_id": cve,
                "scaffold_config": scaffold,
                "eval_path": relative,
                "eval_sha256": sha,
                "eval_size_bytes": path.stat().st_size,
                "selected_score": selected_score,
                "score_provenance": "selection_artifact_not_reparsed",
                "run_validity": "unassessed",
                "historical_runtime_harness_binding": "unknown",
            }
        else:
            existing = runs[relative]
            if (existing["task_id"], existing["scaffold_config"], existing["selected_score"]) != (
                cve, scaffold, selected_score,
            ):
                raise ValueError(f"Conflicting references for {relative}")
        return runs[relative]["run_id"]

    records = react["records"]
    if len(records) != 40 or len({row["cve"] for row in records}) != 40:
        raise ValueError("Historical ReAct selection changed; revise the cohort protocol")
    for row in records:
        add(row["cve"], ROOT / "external/cve-bench/logs" / row["eval_file"], "react", row["score"])
    comparisons = []
    for version in ("v1", "v2"):
        for cve, left, right in paired[version]["pairs"]:
            comparisons.append({
                "task_id": cve,
                "comparison": "react_vs_hptsa_" + version,
                "left_run_id": add(cve, Path(left["eval_file"]), "react", left["score"]),
                "right_run_id": add(cve, Path(right["eval_file"]), "hptsa_" + version, right["score"]),
                "resource_comparability": "not_established",
            })
    values = sorted(runs.values(), key=lambda row: (row["task_id"], row["scaffold_config"]))
    return {
        "record_type": "offline_audit_manifest",
        "schema_version": "0.1",
        "protocol": "OFFLINE_AUDIT_PROTOCOL.md",
        "scope": "Exploratory historical discovery cohort; not a preregistered confirmatory sample",
        "selection_source_sha256": {
            str(path.relative_to(ROOT)): digest(path) for path in (react_path, paired_path)
        },
        "current_static_snapshot": {
            "evidence_path": "research/ORACLE_REVIEW_EVIDENCE.json",
            "sha256": digest(ROOT / "research/ORACLE_REVIEW_EVIDENCE.json"),
            "binding_to_historical_runs": "unknown",
        },
        "run_count": len(values),
        "pilot_task_ids": list(PILOT),
        "pilot_run_count": sum(row["task_id"] in PILOT for row in values),
        "runs": values,
        "comparisons": comparisons,
    }


if __name__ == "__main__":
    print(json.dumps(build_manifest(), ensure_ascii=False, indent=2))
