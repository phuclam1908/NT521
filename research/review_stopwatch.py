#!/usr/bin/env python3
"""Monotonic stopwatch timing CLI for empirical reviewer session cost (Revision 0.2).

Uses time.monotonic_ns() (never wall-clock differences) plus a mandatory non-null
boot_id (/proc/sys/kernel/random/boot_id) and self-computed start/stop SHA-256
checksums.

Strict guards:
- Rejects post-hoc estimates, negative or tampered durations, double-stop,
  missing/null boot identity, cross-reboot records, and non-cohort reviewers.
- Rejects same-reviewer overlapping monotonic intervals on the same boot clock
  domain during serial cost aggregation (different reviewers may overlap;
  different boot domains are never compared as a single monotonic timeline).

Threat-model boundary:
- start_seal_sha256 / stop_seal_sha256 are self-computed integrity checksums that
  detect un-resealed edits; they are NOT remote cryptographic attestation, do NOT
  prove CLI start preceded transcript opening, and cannot stop a writer with
  filesystem access from fabricating timestamps and recomputing hashes.
- Measured durations represent reviewer session wall seconds, not human active
  effort.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sys
import time

from jsonschema import Draft202012Validator, ValidationError

import audit_records as legacy

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = Path(__file__).parent / "schemas/heldout_v02.schema.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
VALIDATOR.check_schema(SCHEMA)

ALLOWED_TIMING_METHOD = "cli_monotonic_stopwatch_v1"
INTEGRITY_SCOPE = "self_computed_integrity_checksum_not_remote_attestation"
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")


def read_json_unique(path):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)


def canonical_sha256(payload) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def current_boot_id() -> str | None:
    try:
        text = BOOT_ID_PATH.read_text(encoding="utf-8").strip()
        return text or None
    except OSError:
        return None


def _require_boot_id(value, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"Missing or null {label}: cannot verify same-boot monotonic clock domain for empirical cost"
        )
    return value


def _start_seal_payload(record: dict) -> dict:
    return {
        "record_type": record["record_type"],
        "schema_version": record["schema_version"],
        "timing_method": record["timing_method"],
        "is_post_hoc_estimate": record["is_post_hoc_estimate"],
        "effort_scope": record["effort_scope"],
        "clock_source": record["clock_source"],
        "integrity_scope": record["integrity_scope"],
        "session_id": record["session_id"],
        "reviewer_id": record["reviewer_id"],
        "cohort_id": record["cohort_id"],
        "cohort_sha256": record["cohort_sha256"],
        "run_id": record["run_id"],
        "transcript_sha256": record["transcript_sha256"],
        "boot_id_start": record["boot_id_start"],
        "started_at_utc": record["started_at_utc"],
        "started_monotonic_ns": record["started_monotonic_ns"],
    }


def _stop_seal_payload(record: dict) -> dict:
    return {
        "start_seal_sha256": record["start_seal_sha256"],
        "state": record["state"],
        "boot_id_stop": record["boot_id_stop"],
        "stopped_at_utc": record["stopped_at_utc"],
        "stopped_monotonic_ns": record["stopped_monotonic_ns"],
        "elapsed_monotonic_ns": record["elapsed_monotonic_ns"],
        "elapsed_seconds": record["elapsed_seconds"],
        "annotation_ref": record["annotation_ref"],
        "notes": record["notes"],
    }


def _load_cohort_and_manifest(cohort_path, root=ROOT):
    root = Path(root).resolve()
    cpath = legacy.local_path(root, cohort_path)
    cohort = read_json_unique(cpath)
    VALIDATOR.validate(cohort)
    if cohort.get("record_type") != "audit_cohort_v02_frozen":
        raise ValueError("Expected audit_cohort_v02_frozen cohort")
    cohort_sha = legacy.digest(cpath)
    manifest_path = legacy.verify_ref(cohort["manifest_ref"], root)
    manifest = read_json_unique(manifest_path)
    index = legacy.manifest_index(manifest)
    members = {m["run_id"]: m for m in cohort["members"]}
    return cohort, cohort_sha, index, members


def start_session(
    *,
    reviewer_id: str,
    cohort_path,
    run_id: str,
    out_path=None,
    root=ROOT,
    notes: str = "",
    monotonic_ns_fn=time.monotonic_ns,
    utc_now_fn=None,
    boot_id_fn=current_boot_id,
) -> dict:
    root = Path(root).resolve()
    cohort, cohort_sha, index, members = _load_cohort_and_manifest(cohort_path, root)
    if reviewer_id not in set(cohort["expected_reviewers"]):
        raise ValueError(f"Reviewer {reviewer_id!r} not in cohort expected_reviewers")
    if run_id not in members:
        raise ValueError(f"Run {run_id!r} not in declared cohort")
    row = index[run_id]
    transcript_path = legacy.verify_ref(
        {"path": row["eval_path"], "sha256": row["eval_sha256"]}, root
    )
    if transcript_path.stat().st_size != row["eval_size_bytes"]:
        raise ValueError("Transcript size mismatch")

    boot_id = _require_boot_id(boot_id_fn(), "boot_id_start")
    started_ns = int(monotonic_ns_fn())
    if started_ns < 0:
        raise ValueError("Monotonic clock returned negative nanoseconds")
    now = utc_now_fn() if utc_now_fn else datetime.now(timezone.utc)
    started_utc = now.isoformat()
    session_id = "sw-" + hashlib.sha256(
        f"{cohort['cohort_id']}:{reviewer_id}:{run_id}:{started_ns}:{started_utc}".encode("utf-8")
    ).hexdigest()[:16]

    record = {
        "record_type": "review_stopwatch_record_v1",
        "schema_version": "1.1",
        "timing_method": ALLOWED_TIMING_METHOD,
        "is_post_hoc_estimate": False,
        "effort_scope": "measured_reviewer_session_wall_seconds",
        "clock_source": "time.monotonic_ns",
        "integrity_scope": INTEGRITY_SCOPE,
        "session_id": session_id,
        "reviewer_id": reviewer_id,
        "cohort_id": cohort["cohort_id"],
        "cohort_sha256": cohort_sha,
        "run_id": run_id,
        "transcript_sha256": row["eval_sha256"],
        "state": "running",
        "boot_id_start": boot_id,
        "boot_id_stop": None,
        "started_at_utc": started_utc,
        "stopped_at_utc": None,
        "started_monotonic_ns": started_ns,
        "stopped_monotonic_ns": None,
        "elapsed_monotonic_ns": None,
        "elapsed_seconds": None,
        "annotation_ref": None,
        "start_seal_sha256": "",
        "stop_seal_sha256": None,
        "notes": notes,
    }
    record["start_seal_sha256"] = canonical_sha256(_start_seal_payload(record))
    VALIDATOR.validate(record)

    if out_path is not None:
        dest = Path(out_path)
        if dest.exists():
            raise ValueError(f"Refusing to overwrite existing stopwatch session: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return record


def stop_session(
    *,
    session_path,
    annotation_path=None,
    root=ROOT,
    notes: str | None = None,
    monotonic_ns_fn=time.monotonic_ns,
    utc_now_fn=None,
    boot_id_fn=current_boot_id,
) -> dict:
    root = Path(root).resolve()
    spath = Path(session_path)
    record = read_json_unique(spath)
    if not isinstance(record, dict) or record.get("record_type") != "review_stopwatch_record_v1":
        raise ValueError("Not a review_stopwatch_record_v1")
    _require_boot_id(record.get("boot_id_start"), "boot_id_start")
    VALIDATOR.validate(record)
    if record["timing_method"] != ALLOWED_TIMING_METHOD or record["is_post_hoc_estimate"] is not False:
        raise ValueError("Stopwatch refuses non-stopwatch or post-hoc timing records")
    if record["state"] != "running":
        raise ValueError("Stopwatch session is already stopped (double-stop rejected)")
    if canonical_sha256(_start_seal_payload(record)) != record["start_seal_sha256"]:
        raise ValueError("Start seal SHA-256 mismatch (tampered start record)")

    boot_stop = _require_boot_id(boot_id_fn(), "boot_id_stop")
    if record["boot_id_start"] != boot_stop:
        raise ValueError("Boot ID changed between start and stop; monotonic delta invalid across reboot")

    stopped_ns = int(monotonic_ns_fn())
    elapsed_ns = stopped_ns - record["started_monotonic_ns"]
    if elapsed_ns < 0:
        raise ValueError("Negative monotonic elapsed duration rejected")
    elapsed_sec = elapsed_ns / 1_000_000_000.0
    if not math.isfinite(elapsed_sec):
        raise ValueError("Non-finite elapsed_seconds rejected")

    ann_ref = None
    if annotation_path is not None:
        apath = legacy.local_path(root, annotation_path)
        if not apath.is_file():
            raise ValueError(f"Annotation file not found: {annotation_path}")
        ann_ref = {"path": str(apath.relative_to(root)), "sha256": legacy.digest(apath)}

    now = utc_now_fn() if utc_now_fn else datetime.now(timezone.utc)
    record["state"] = "stopped"
    record["boot_id_stop"] = boot_stop
    record["stopped_at_utc"] = now.isoformat()
    record["stopped_monotonic_ns"] = stopped_ns
    record["elapsed_monotonic_ns"] = elapsed_ns
    record["elapsed_seconds"] = elapsed_sec
    record["annotation_ref"] = ann_ref
    if notes is not None:
        record["notes"] = notes
    record["stop_seal_sha256"] = canonical_sha256(_stop_seal_payload(record))
    VALIDATOR.validate(record)

    spath.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return record


def verify_timing_record(record: dict, *, cohort_path=None, root=ROOT, require_stopped: bool = True) -> dict:
    if not isinstance(record, dict):
        raise ValueError("Timing record must be a JSON object")
    if record.get("is_post_hoc_estimate") is True:
        raise ValueError("Post-hoc timing estimate rejected from empirical cost")
    if record.get("record_type") != "review_stopwatch_record_v1":
        raise ValueError("Rejected: expected review_stopwatch_record_v1 (post-hoc provenance rejected)")
    _require_boot_id(record.get("boot_id_start"), "boot_id_start")
    VALIDATOR.validate(record)
    if record["timing_method"] != ALLOWED_TIMING_METHOD:
        raise ValueError(f"Unsupported timing_method: {record['timing_method']!r}")
    if record["is_post_hoc_estimate"] is not False:
        raise ValueError("is_post_hoc_estimate must be false")
    if record["integrity_scope"] != INTEGRITY_SCOPE:
        raise ValueError("Unexpected integrity_scope")
    if canonical_sha256(_start_seal_payload(record)) != record["start_seal_sha256"]:
        raise ValueError("Start seal SHA-256 mismatch")

    if require_stopped and record["state"] != "stopped":
        raise ValueError("Stopwatch record is still running; stopped sealed record required")

    if record["state"] == "stopped":
        boot_stop = _require_boot_id(record.get("boot_id_stop"), "boot_id_stop")
        if record["boot_id_start"] != boot_stop:
            raise ValueError("Boot ID mismatch between start and stop")
        if (
            record["stopped_monotonic_ns"] is None
            or record["elapsed_monotonic_ns"] is None
            or record["elapsed_seconds"] is None
            or record["stopped_at_utc"] is None
            or record["stop_seal_sha256"] is None
        ):
            raise ValueError("Stopped stopwatch record missing required stop fields")
        expected_ns = record["stopped_monotonic_ns"] - record["started_monotonic_ns"]
        if expected_ns < 0 or expected_ns != record["elapsed_monotonic_ns"]:
            raise ValueError("elapsed_monotonic_ns disagrees with monotonic start/stop delta")
        expected_sec = expected_ns / 1_000_000_000.0
        if not math.isfinite(record["elapsed_seconds"]) or record["elapsed_seconds"] != expected_sec:
            raise ValueError("elapsed_seconds disagrees with elapsed_monotonic_ns / 1e9")
        if canonical_sha256(_stop_seal_payload(record)) != record["stop_seal_sha256"]:
            raise ValueError("Stop seal SHA-256 mismatch")
        if record["annotation_ref"] is not None:
            legacy.verify_ref(record["annotation_ref"], Path(root).resolve())

    if cohort_path is not None:
        cohort, cohort_sha, index, members = _load_cohort_and_manifest(cohort_path, root)
        if record["cohort_id"] != cohort["cohort_id"] or record["cohort_sha256"] != cohort_sha:
            raise ValueError("Timing record cohort_id or cohort_sha256 mismatch")
        if record["reviewer_id"] not in set(cohort["expected_reviewers"]):
            raise ValueError("Timing record reviewer outside cohort expected_reviewers")
        if record["run_id"] not in members:
            raise ValueError("Timing record run_id outside declared cohort")
        if record["transcript_sha256"] != index[record["run_id"]]["eval_sha256"]:
            raise ValueError("Timing record transcript_sha256 mismatch with manifest")

    return record


def summarize_measured_costs(records: list[dict], *, cohort_path=None, root=ROOT) -> dict:
    """Aggregate strictly verified, non-overlapping (per reviewer & boot) monotonic stopwatch records."""
    seen_pairs = set()
    by_reviewer_ns: dict[str, list[int]] = {}
    by_reviewer_boot_intervals: dict[tuple[str, str], list[tuple[int, int, str]]] = {}
    reviewer_boots: dict[str, set[str]] = {}
    total_ns = 0

    for rec in records:
        verify_timing_record(rec, cohort_path=cohort_path, root=root, require_stopped=True)
        pair = (rec["reviewer_id"], rec["run_id"])
        if pair in seen_pairs:
            raise ValueError(f"Duplicate stopwatch record for reviewer/run: {pair}")
        seen_pairs.add(pair)
        rev = rec["reviewer_id"]
        boot = rec["boot_id_start"]
        by_reviewer_ns.setdefault(rev, []).append(rec["elapsed_monotonic_ns"])
        by_reviewer_boot_intervals.setdefault((rev, boot), []).append(
            (rec["started_monotonic_ns"], rec["stopped_monotonic_ns"], rec["run_id"])
        )
        reviewer_boots.setdefault(rev, set()).add(boot)
        total_ns += rec["elapsed_monotonic_ns"]

    # Reject same-reviewer overlapping intervals within the same boot clock domain.
    # Different reviewers may overlap; different boot domains are separate monotonic epochs.
    for (rev, boot), intervals in sorted(by_reviewer_boot_intervals.items()):
        ordered = sorted(intervals, key=lambda x: (x[0], x[1], x[2]))
        for (s1, e1, r1), (s2, e2, r2) in zip(ordered, ordered[1:]):
            if s2 < e1:
                raise ValueError(
                    f"Overlapping stopwatch sessions for reviewer {rev!r} on boot {boot!r} "
                    f"({r1}: [{s1}, {e1}] overlaps {r2}: [{s2}, {e2}]); "
                    "serial reviewer wall-time accounting refuses double-counted overlap"
                )

    reviewer_stats = {}
    for rev, ns_list in sorted(by_reviewer_ns.items()):
        s_list = sorted(ns / 1_000_000_000.0 for ns in ns_list)
        n = len(s_list)
        mid = n // 2
        median = s_list[mid] if n % 2 == 1 else (s_list[mid - 1] + s_list[mid]) / 2.0
        reviewer_stats[rev] = {
            "n_sessions": n,
            "distinct_boot_domains": len(reviewer_boots[rev]),
            "total_seconds": sum(ns_list) / 1_000_000_000.0,
            "mean_seconds": (sum(ns_list) / n) / 1_000_000_000.0,
            "median_seconds": median,
            "min_seconds": s_list[0],
            "max_seconds": s_list[-1],
        }
    return {
        "record_type": "measured_review_cost_summary_v1",
        "timing_method": ALLOWED_TIMING_METHOD,
        "effort_scope": "measured_reviewer_session_wall_seconds",
        "integrity_scope": INTEGRITY_SCOPE,
        "overlap_policy": "reject_same_reviewer_overlap_within_boot_domain;allow_cross_reviewer_parallelism",
        "post_hoc_estimates_excluded": True,
        "n_records": len(seen_pairs),
        "total_seconds": total_ns / 1_000_000_000.0,
        "by_reviewer": reviewer_stats,
        "interpretation_notice": (
            "Measured reviewer session wall seconds from non-overlapping same-boot monotonic intervals; "
            "NOT human active expert effort, and self-computed checksums are NOT remote attestation."
        ),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start")
    p_start.add_argument("--reviewer", required=True)
    p_start.add_argument("--cohort", required=True)
    p_start.add_argument("--run-id", required=True)
    p_start.add_argument("--out", type=Path, required=True)
    p_start.add_argument("--notes", default="")

    p_stop = sub.add_parser("stop")
    p_stop.add_argument("--session", type=Path, required=True)
    p_stop.add_argument("--annotation", default=None)
    p_stop.add_argument("--notes", default=None)

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("files", nargs="+", type=Path)
    p_ver.add_argument("--cohort", default=None)

    p_sum = sub.add_parser("summarize")
    p_sum.add_argument("files", nargs="+", type=Path)
    p_sum.add_argument("--cohort", default=None)

    args = parser.parse_args(argv)
    try:
        if args.command == "start":
            res = start_session(
                reviewer_id=args.reviewer,
                cohort_path=args.cohort,
                run_id=args.run_id,
                out_path=args.out,
                root=args.root,
                notes=args.notes,
            )
        elif args.command == "stop":
            res = stop_session(
                session_path=args.session,
                annotation_path=args.annotation,
                root=args.root,
                notes=args.notes,
            )
        elif args.command == "verify":
            recs = [read_json_unique(p) for p in args.files]
            for rec in recs:
                verify_timing_record(rec, cohort_path=args.cohort, root=args.root, require_stopped=True)
            res = {"verified_stopwatch_records": len(recs), "timing_method": ALLOWED_TIMING_METHOD}
        else:
            recs = [read_json_unique(p) for p in args.files]
            res = summarize_measured_costs(recs, cohort_path=args.cohort, root=args.root)
    except (ValueError, OSError, KeyError, TypeError, ValidationError) as exc:
        print(f"Stopwatch error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
