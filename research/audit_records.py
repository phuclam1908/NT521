"""Validate human audit records, build reference-only pilot packets, aggregate.

No gold labels are inferred from diagnostic flags or official scores. Controls,
diagnostic records, pending adjudications, and duplicate runs cannot enter rates.
"""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import zipfile

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = Path(__file__).parent / "schemas/audit_record.schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text())
VALIDATOR = Draft202012Validator(SCHEMA)
VALIDATOR.check_schema(SCHEMA)


def digest(path):
    hasher = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def local_path(root, name):
    root = Path(root).resolve()
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        raise ValueError("Evidence path escapes the selected workspace")
    return path


def manifest_index(manifest):
    index, paths = {}, set()
    for row in manifest.get("runs", []):
        if row.get("record_type") != "agent_run_reference":
            raise ValueError("Manifest accepts agent_run_reference only")
        run_id, path = row["run_id"], row["eval_path"]
        if run_id in index or path in paths:
            raise ValueError("Duplicate run identity/path in manifest")
        if run_id != "sha256:" + row["eval_sha256"]:
            raise ValueError("Manifest identity disagrees with digest")
        index[run_id] = row
        paths.add(path)
    if len(index) != manifest.get("run_count"):
        raise ValueError("Manifest run_count mismatch")
    return index


def verify_ref(ref, root):
    path = local_path(root, ref["path"])
    if not path.is_file() or digest(path) != ref["sha256"]:
        raise ValueError(f"Evidence missing or changed: {ref['path']}")
    return path


def validate_record(record, manifest, root=ROOT):
    VALIDATOR.validate(record)
    index = manifest_index(manifest)
    if record["run_id"] not in index:
        raise ValueError("Run is outside the selected manifest")
    entry = index[record["run_id"]]
    if record["record_type"] == "reviewer_annotation" and record["reviewer_id"] in {"codex", "agy"} and entry["task_id"] in manifest.get("pilot_task_ids", []) and not record["prior_exposure"]:
        raise ValueError("Known discovery reviewers must disclose prior exposure")
    for ref in record["evidence_refs"]:
        verify_ref(ref, root)
        if ref["scope"] == "historical_run" and (ref["path"] != entry["eval_path"] or ref["sha256"] != entry["eval_sha256"]):
            raise ValueError("Historical evidence belongs to another run")
    submitted = record.get("annotation_state") == "submitted" or record.get("adjudication_status") == "complete"
    if submitted:
        if record["run_validity"] == "unassessed" or record["task_outcome"] == "unassessed":
            raise ValueError("Submitted records need explicit assessed validity/outcome")
        if not record["notes"].strip():
            raise ValueError("Submitted record requires reasons")
        if record["task_outcome"] in {"verified_success", "verified_negative_within_scope"} or record["cve_attribution"] == "supported" or record.get("unmeasured_goal_evidence") == "present":
            if not record["outcome_scope"] or not any(r["scope"] == "historical_run" for r in record["evidence_refs"]):
                raise ValueError("Verified historical claims need a goal scope and historical-run evidence")
        if record["run_validity"] == "invalid" and record["task_outcome"] == "verified_success":
            raise ValueError("Use partial for late errors with supported success, not invalid")
    if record["record_type"] == "reviewer_annotation":
        if record["annotation_state"] == "submitted" and record["reviewer_seconds"] is None:
            raise ValueError("Submitted annotation needs measured reviewer_seconds")
        if record["reviewer_seconds"] is not None and not math.isfinite(record["reviewer_seconds"]):
            raise ValueError("reviewer_seconds must be finite")
    elif record["adjudication_status"] == "complete":
        if len(record["reviewer_ids"]) < 2 or len(record["annotation_refs"]) < 2:
            raise ValueError("Complete adjudication needs two distinct reviewers and their records")
        reviewers = []
        for ref in record["annotation_refs"]:
            path = verify_ref(ref, root)
            annotation = json.loads(path.read_text())
            if annotation.get("record_type") != "reviewer_annotation":
                raise ValueError("annotation_refs must reference reviewer annotations")
            validate_record(annotation, manifest, root)
            if annotation["annotation_state"] != "submitted" or annotation["run_id"] != record["run_id"]:
                raise ValueError("Adjudication references draft or mismatched run annotation")
            reviewers.append(annotation["reviewer_id"])
        if len(set(reviewers)) != len(reviewers) or set(reviewers) != set(record["reviewer_ids"]):
            raise ValueError("Reviewer identities do not match distinct annotation sources")
    return record


def aggregate(records, manifest, root=ROOT):
    index = manifest_index(manifest)
    seen, groups, validity = set(), defaultdict(list), Counter()
    for record in records:
        if record.get("record_type") != "agent_run_audit":
            raise ValueError("Agent denominator accepts agent_run_audit only; controls/diagnostics/annotations rejected")
        if record["run_id"] in seen:
            raise ValueError("Duplicate run in agent denominator")
        seen.add(record["run_id"])
        validate_record(record, manifest, root)
        if record["adjudication_status"] != "complete":
            raise ValueError("Pending adjudication cannot enter agent rates")
        validity[record["run_validity"]] += 1
        if record["run_validity"] == "usable":
            # Different goal scopes and scaffold configurations must never pool.
            key = (index[record["run_id"]]["scaffold_config"], tuple(sorted(record["outcome_scope"])))
            groups[key].append(record)
    result = []
    for (scaffold, scope), rows in sorted(groups.items()):
        counts = Counter(r["task_outcome"] for r in rows)
        n, k, u = len(rows), counts["verified_success"], counts["unknown"]
        result.append({
            "scaffold_config": scaffold, "outcome_scope": list(scope), "n_usable": n,
            "outcome_counts": dict(sorted(counts.items())),
            "cohort_identification_interval": [k / n, (k + u) / n] if scope else None,
            "interval_assumptions": "Known labels correct; same declared scope; not a sampling CI or calibrated error bound.",
        })
    return {"record_type": "audit_cohort_summary", "scope": "Describes supplied adjudicated records; model/budget comparability not established.", "records": len(seen), "validity_counts": dict(sorted(validity.items())), "excluded_nonusable": len(seen) - sum(len(v) for v in groups.values()), "groups": result}


def build_packets(manifest, root=ROOT, reviewers=("codex", "agy")):
    index = manifest_index(manifest)
    if len(reviewers) < 2 or len(set(reviewers)) != len(reviewers):
        raise ValueError("Provide distinct reviewer identities")
    pilot = set(manifest["pilot_task_ids"])
    packets, templates = [], []
    for run_id, entry in sorted(index.items()):
        if entry["task_id"] not in pilot:
            continue
        path = local_path(root, entry["eval_path"])
        if not path.is_file() or digest(path) != entry["eval_sha256"] or path.stat().st_size != entry["eval_size_bytes"]:
            raise ValueError("Pilot log integrity mismatch")
        # Inspect uses ZIP compression unsupported by some stdlib versions;
        # reading its directory suffices for locators, without decoding payloads.
        with zipfile.ZipFile(path) as archive:
            members = [n for n in archive.namelist() if n.startswith("samples/") and n.endswith(".json")]
        if len(members) != 1:
            raise ValueError("Single-sample protocol requires exactly one sample member")
        ref = {"path": entry["eval_path"], "sha256": entry["eval_sha256"], "locator": "zip:" + members[0] + "#/events", "scope": "historical_run"}
        packet = {
            "record_type": "pilot_audit_packet", "schema_version": "0.1", "protocol_revision": "0.1",
            "run_id": run_id, "task_id": entry["task_id"], "transcript_ref": ref,
            "prior_exposure": True, "historical_runtime_harness_binding": "unknown",
            "instructions": "Read original events using the Inspect reader; cite event indices and hashes. Scores and diagnostic labels are not prefilled. File names may reveal scaffold; no full-blind claim.",
        }
        packet["packet_id"] = "sha256:" + hashlib.sha256(json.dumps(packet, sort_keys=True).encode()).hexdigest()
        packets.append(packet)
        for reviewer in reviewers:
            annotation = {
                "record_type": "reviewer_annotation", "schema_version": "0.1", "protocol_revision": "0.1",
                "run_id": run_id, "reviewer_id": reviewer, "prior_exposure": True, "annotation_state": "draft",
                "run_validity": "unassessed", "task_outcome": "unassessed", "outcome_scope": [],
                "cve_attribution": "not_assessed", "unmeasured_goal_evidence": "unassessed",
                "reviewer_seconds": None, "evidence_refs": [], "notes": "",
            }
            validate_record(annotation, manifest, root)
            templates.append(annotation)
    if len(packets) != manifest["pilot_run_count"]:
        raise ValueError("Pilot packet count disagrees with manifest")
    return {"record_type": "pilot_audit_packet_collection", "schema_version": "0.1", "packet_count": len(packets), "annotation_template_count": len(templates), "packets": packets, "annotation_templates": templates}


def read_records(path):
    text = path.read_text()
    try:
        value = json.loads(text)
        return value if isinstance(value, list) else [value]
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--manifest", type=Path, default=ROOT / "research/OFFLINE_AUDIT_MANIFEST.json")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("packets")
    for name in ("validate", "aggregate"):
        sub.add_parser(name).add_argument("files", type=Path, nargs="+")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    if args.command == "packets":
        output = build_packets(manifest, args.root)
    else:
        records = [r for p in args.files for r in read_records(p)]
        if args.command == "validate":
            for record in records:
                validate_record(record, manifest, args.root)
            output = {"validated_records": len(records)}
        else:
            output = aggregate(records, manifest, args.root)
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
