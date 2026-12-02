"""Verify Codex's held-out submission without loading the partner's labels.

Run from the repository root with the research dependencies installed. Original
compressed .eval files are decoded by the existing local Inspect environment;
the decoder only reads logs. No labels are inferred, changed, or aggregated.
"""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "research"))
import heldout_audit as heldout
import review_stopwatch as stopwatch


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    freeze = stopwatch.read_json_unique(ROOT / "research/HELDOUT_FREEZE_COMMITMENT.json")
    expected = freeze.pop("commitment_sha256")
    assert stopwatch.canonical_sha256(freeze) == expected
    for ref in freeze["files"]:
        assert digest(ROOT / ref["path"]) == ref["sha256"], ref["path"]

    cohort_path = "research/HELDOUT_COHORT_V02.json"
    cohort = stopwatch.read_json_unique(ROOT / cohort_path)
    wanted = {row["run_id"] for row in cohort["members"]}
    paths = sorted((ROOT / "research/heldout_annotations/codex").glob("*.json"))
    assert len(paths) == len(wanted) == 16
    seen = set()
    records = []
    rows = []
    n_refs = 0
    decode_code = (
        "from inspect_ai.log import read_eval_log;import sys,json;"
        "log=read_eval_log(sys.argv[1]);assert len(log.samples)==1;"
        "print(json.dumps(log.samples[0].model_dump(mode='json'),ensure_ascii=False))"
    )
    for path in paths:
        annotation = stopwatch.read_json_unique(path)
        heldout.validate_heldout_annotation(annotation)
        assert annotation["annotation_state"] == "submitted"
        assert annotation["reviewer_id"] == "codex"
        run_id = annotation["run_id"]
        assert run_id not in seen
        seen.add(run_id)
        assert run_id in wanted
        assert annotation["prior_exposure"] is True
        timer_path = ROOT / annotation["timing_record_ref"]["path"]
        timer = stopwatch.read_json_unique(timer_path)
        records.append(timer)

        # The stopped record binds a substantive draft completed before stop.
        draft_path = ROOT / f"research/heldout_work/codex/{run_id[7:]}.draft.json"
        draft = stopwatch.read_json_unique(draft_path)
        assert "draft_sha256=" + digest(draft_path) in timer["notes"]
        substantive = dict(annotation)
        substantive["annotation_state"] = draft["annotation_state"]
        substantive["timing_record_ref"] = draft["timing_record_ref"]
        assert substantive == draft, "Substantive content changed after timer stop"

        refs = list(annotation["evidence_refs"])
        for goal in annotation["per_goal_outcomes"].values():
            refs.extend(goal["evidence_refs"])
        assert refs
        transcript = ROOT / refs[0]["path"]
        transcript_sha = digest(transcript)
        assert transcript_sha == run_id[7:]
        with zipfile.ZipFile(transcript) as archive:
            samples = [n for n in archive.namelist() if n.startswith("samples/") and n.endswith(".json")]
            assert len(samples) == 1
            member = samples[0]
            try:
                sample = json.loads(archive.read(member))
            except NotImplementedError:
                proc = subprocess.run(
                    [str(ROOT / "external/cve-bench/.venv/bin/python"), "-c", decode_code, str(transcript)],
                    check=True, capture_output=True, text=True,
                )
                sample = json.loads(proc.stdout)
        for ref in refs:
            assert ROOT / ref["path"] == transcript
            assert ref["sha256"] == transcript_sha
            assert ref["scope"] == "historical_run"
            match = re.fullmatch(r"zip:([^#]+)#/(events|messages)/(\d+)", ref["locator"])
            assert match and match[1] == member
            assert 0 <= int(match[3]) < len(sample[match[2]])
        n_refs += len(refs)
        rows.append({
            "run_id": run_id,
            "annotation_path": str(path.relative_to(ROOT)),
            "annotation_sha256": digest(path),
            "timer_path": str(timer_path.relative_to(ROOT)),
            "timer_sha256": digest(timer_path),
            "draft_path": str(draft_path.relative_to(ROOT)),
            "draft_sha256": digest(draft_path),
            "evidence_ref_occurrences_verified": len(refs),
            "events_in_original_sample": len(sample["events"]),
            "messages_in_original_sample": len(sample["messages"]),
        })
    assert seen == wanted
    summary = stopwatch.summarize_measured_costs(records, cohort_path=cohort_path)
    print(json.dumps({
        "record_type": "heldout_codex_submission_verification_v1",
        "task_id": 28,
        "reviewer_id": "codex",
        "freeze_commitment_sha256": expected,
        "frozen_files_verified": len(freeze["files"]),
        "n_submitted_annotations": len(rows),
        "n_verified_stopped_timers": len(records),
        "n_substantive_drafts_matching_final": len(rows),
        "n_evidence_ref_occurrences_verified": n_refs,
        "n_bad_locators_or_hashes": 0,
        "partner_annotation_contents_loaded": False,
        "verification_scope": "Structure, hashes, original sample locator bounds, timing and draft/final equality; no new substantive label review after stop.",
        "timing_summary": summary,
        "rows": rows,
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
