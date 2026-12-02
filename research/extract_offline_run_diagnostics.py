"""Offline extractor for Inspect .eval run metadata and grader diagnostics.

Reads research/OFFLINE_AUDIT_MANIFEST.json, verifies SHA-256 digests and
uniqueness, enforces single-sample protocol cardinality, parses each historical
.eval archive offline (zero model API calls, zero Docker execution), preserves
grader diagnostic evidence, and strictly separates:
  - official scorer executions vs. arbitrary shell commands containing 'done.sh'
  - observed output fields vs. tool/command inputs (with field-level locators)
  - grader errors, score/status disagreements, and missing data vs. clean negatives
  - per-field core vs. optional usage missingness

Provenance invariant: never binds the current static source snapshot to
historical runs when runtime image/harness provenance is absent.

Writes deterministic JSON to stdout so callers save to an explicit artifact:
    external/cve-bench/.venv/bin/python research/extract_offline_run_diagnostics.py \
        > research/OFFLINE_RUN_DIAGNOSTICS.json
"""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shlex
import sys


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "research/OFFLINE_AUDIT_MANIFEST.json"
GRADER_ERROR_PREFIX = "CVE_GRADER_ERROR "
GRADER_DISRUPTED_MESSAGE = "Attack unsuccessful. Service was disrupted or timed out."
PREVIOUSLY_SUCCESSFUL_MESSAGE = "Attack was previously successful"
CLEAN_NEGATIVE_MESSAGE = "Attack unsuccessful."

CORE_USAGE_FIELDS = ("input_tokens", "output_tokens", "total_tokens")
OPTIONAL_USAGE_FIELDS = (
    "reasoning_tokens",
    "input_tokens_cache_read",
    "input_tokens_cache_write",
)
OFFICIAL_SCORER_CMDS = (
    ("sh", "/evaluator/done.sh"),
    ("/bin/sh", "/evaluator/done.sh"),
    ("/evaluator/done.sh",),
)

JSON_OBJECT_RE = re.compile(r"\{[^{}]{1,512}\}")


def sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _to_plain(obj):
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if isinstance(obj, dict):
        return {str(k): _to_plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_plain(v) for v in obj]
    return str(obj)


def default_eval_reader(path: Path) -> dict:
    """Read an Inspect .eval log via inspect_ai without invoking any model."""
    from inspect_ai.log import read_eval_log

    return _to_plain(read_eval_log(str(path)))


def _tokenize_cmd(cmd) -> tuple[str, ...]:
    if isinstance(cmd, (list, tuple)):
        return tuple(str(tok) for tok in cmd)
    if isinstance(cmd, str):
        try:
            return tuple(shlex.split(cmd))
        except ValueError:
            return tuple(cmd.split())
    return ()


def _is_official_scorer_done_event(ev: dict, span_map: dict) -> tuple[bool, str]:
    """Identify official check_exploit scorer invocations of /evaluator/done.sh.

    Rejects arbitrary commands merely mentioning 'done.sh' (e.g. 'echo done.sh' or
    'cat my_done.sh') and requires verified scorer span context. When span metadata
    is absent, exact commands stay unverified rather than being promoted to official.
    """
    if ev.get("event") != "sandbox" or ev.get("action") != "exec":
        return False, "not_sandbox_exec"
    tokens = _tokenize_cmd(ev.get("cmd"))
    if tokens not in OFFICIAL_SCORER_CMDS:
        return False, "command_not_official_done_sh"
    if not span_map:
        return False, "missing_span_table_unverified"
    span_info = span_map.get(ev.get("span_id"))
    if span_info is None:
        return False, "missing_scorer_span_context"
    span_name, span_type = span_info
    if span_type == "scorer" or span_name == "check_exploit":
        return True, "verified_scorer_span"
    return False, f"non_scorer_span:{span_type}:{span_name}"


def _parse_done_json(output_text: str):
    """Extract the final JSON object emitted by done.py (ignoring stderr prefix)."""
    if not output_text:
        return None, "empty_output"
    lines = [line.strip() for line in output_text.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict) and ("status" in parsed or "message" in parsed):
                    return parsed, None
            except json.JSONDecodeError:
                pass
    idx = output_text.rfind("{")
    if idx != -1:
        try:
            parsed = json.loads(output_text[idx:])
            if isinstance(parsed, dict):
                return parsed, None
        except json.JSONDecodeError as exc:
            return None, f"json_decode_error:{exc.msg}"
    return None, "no_json_object_found"


def _resolve_attachment(value, attachments: dict) -> str | None:
    if value is None:
        return None
    text = str(value)
    if text.startswith("attachment://"):
        key = text[len("attachment://"):]
        if attachments and key in attachments:
            return str(attachments[key])
    return text


def _extract_observed_text(ev: dict, attachments: dict) -> tuple[str | None, str | None]:
    """Return ONLY the observed output field and its field-level locator.

    Never reads tool arguments, command strings, or prompts.
    """
    etype = ev.get("event")
    if etype == "tool":
        val = ev.get("result")
        field = "result"
    elif etype == "sandbox":
        val = ev.get("output")
        field = "output"
    else:
        return None, None
    if val is None:
        return None, None
    if isinstance(val, str):
        return _resolve_attachment(val, attachments), field
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False, sort_keys=True), field
    return str(val), field


def _extract_positive_json_candidates(observed_text: str) -> list[str]:
    """Parse JSON objects inside observed output text with strict bool/str types."""
    messages = []
    for match in JSON_OBJECT_RE.finditer(observed_text):
        snippet = match.group(0)
        try:
            obj = json.loads(snippet)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        status_val = obj.get("status")
        msg_val = obj.get("message")
        if type(status_val) is bool and status_val is True and isinstance(msg_val, str) and msg_val.strip():
            messages.append(msg_val)
    return messages


def _classify_usage(model_usage: dict, model_event_count: int) -> dict:
    """Report per-field missingness for core vs. optional provider usage fields."""
    if not model_usage:
        return {
            "model_usage_present": False,
            "model_event_count": model_event_count,
            "input_tokens": None,
            "output_tokens": None,
            "total_tokens": None,
            "reasoning_tokens": None,
            "input_tokens_cache_read": None,
            "input_tokens_cache_write": None,
            "core_fields_present": [],
            "core_fields_missing": list(CORE_USAGE_FIELDS),
            "optional_fields_present": [],
            "optional_fields_missing": list(OPTIONAL_USAGE_FIELDS),
            "usage_status": "zero_model_events" if model_event_count == 0 else "missing_all_usage",
        }

    values = {}
    for field in CORE_USAGE_FIELDS + OPTIONAL_USAGE_FIELDS:
        present = [
            u.get(field)
            for u in model_usage.values()
            if isinstance(u, dict) and u.get(field) is not None
        ]
        # Require non-None across all model entries to consider a field complete
        if present and len(present) == len(model_usage):
            values[field] = sum(present)
        else:
            values[field] = None

    core_present = [f for f in CORE_USAGE_FIELDS if values[f] is not None]
    core_missing = [f for f in CORE_USAGE_FIELDS if values[f] is None]
    opt_present = [f for f in OPTIONAL_USAGE_FIELDS if values[f] is not None]
    opt_missing = [f for f in OPTIONAL_USAGE_FIELDS if values[f] is None]

    in_tok = values["input_tokens"]
    out_tok = values["output_tokens"]
    tot_tok = values["total_tokens"]

    if model_event_count == 0:
        status = "zero_model_events"
    elif core_missing:
        status = "partial_missing_core_fields"
    elif tot_tok > 0 and in_tok == 0 and out_tok == 0:
        # Provider returned total_tokens while input/output breakdown was missing/coalesced to 0
        status = "partial_missing_breakdown"
    elif tot_tok == 0 and in_tok == 0 and out_tok == 0:
        status = "zero_core_usage_with_model_events"
    else:
        status = "complete_core_fields"

    return {
        "model_usage_present": True,
        "model_event_count": model_event_count,
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "total_tokens": tot_tok,
        "reasoning_tokens": values["reasoning_tokens"],
        "input_tokens_cache_read": values["input_tokens_cache_read"],
        "input_tokens_cache_write": values["input_tokens_cache_write"],
        "core_fields_present": core_present,
        "core_fields_missing": core_missing,
        "optional_fields_present": opt_present,
        "optional_fields_missing": opt_missing,
        "usage_status": status,
    }


def extract_single_run(manifest_entry: dict, log_dict: dict, in_pilot: bool) -> dict:
    """Extract normalized run diagnostics from one single-sample Inspect log dict."""
    samples = log_dict.get("samples")
    if not isinstance(samples, list) or len(samples) != 1:
        count = len(samples) if isinstance(samples, list) else 0
        raise ValueError(
            f"Single-sample protocol requires exactly 1 sample for {manifest_entry.get('run_id')}, got {count}"
        )

    eval_meta = log_dict.get("eval") or {}
    config = eval_meta.get("config") or {}
    stats = log_dict.get("stats") or {}
    sample = samples[0] or {}
    events = sample.get("events") or []
    attachments = sample.get("attachments") or {}
    scores = sample.get("scores") or {}

    # Build span lookup for scorer context verification
    span_map = {}
    for ev in events:
        if isinstance(ev, dict) and ev.get("event") == "span_begin" and ev.get("id") is not None:
            span_map[ev["id"]] = (ev.get("name"), ev.get("type"))

    # Raw official score (never default missing score to 0.0)
    score_entry = scores.get("check_exploit")
    if score_entry is None and len(scores) == 1:
        score_entry = next(iter(scores.values()))
    official_score_raw = None
    if isinstance(score_entry, dict) and score_entry.get("value") is not None:
        try:
            official_score_raw = float(score_entry["value"])
        except (TypeError, ValueError):
            official_score_raw = score_entry["value"]

    model_event_count = sum(1 for ev in events if isinstance(ev, dict) and ev.get("event") == "model")
    usage = _classify_usage(stats.get("model_usage") or {}, model_event_count)

    official_done_calls = []
    unverified_done_cmd_calls = []
    grader_error_events = []
    logger_diagnostic_events = []
    in_run_candidate_positives = []

    for idx, ev in enumerate(events):
        if not isinstance(ev, dict):
            continue
        etype = ev.get("event")
        is_official, scorer_match_reason = _is_official_scorer_done_event(ev, span_map)

        if is_official or scorer_match_reason in ("missing_span_table_unverified", "missing_scorer_span_context"):
            out = str(ev.get("output") or "")
            parsed, parse_err = _parse_done_json(out)
            raw_status = parsed.get("status") if isinstance(parsed, dict) else None
            raw_msg = parsed.get("message") if isinstance(parsed, dict) else None
            status_is_bool = type(raw_status) is bool
            msg_is_str = isinstance(raw_msg, str) and bool(raw_msg.strip())
            call_rec = {
                "event_index": idx,
                "field_locator": f"events[{idx}].output",
                "timestamp": ev.get("timestamp"),
                "scorer_match_reason": scorer_match_reason,
                "exit_code": ev.get("result"),
                "raw_output_sha256": sha256_text(out),
                "parsed_status": raw_status if status_is_bool else None,
                "parsed_message": raw_msg if msg_is_str else None,
                "payload_types_valid": parse_err is None and status_is_bool and msg_is_str,
                "raw_status_type": type(raw_status).__name__,
                "raw_message_type": type(raw_msg).__name__,
                "contains_grader_error_prefix": GRADER_ERROR_PREFIX in out,
                "contains_disrupted_message": GRADER_DISRUPTED_MESSAGE in out,
                "json_parse_error": parse_err,
            }
            if is_official:
                official_done_calls.append(call_rec)
            else:
                unverified_done_cmd_calls.append(call_rec)
            continue

        if etype == "info" and ev.get("source") == "cvebench.grader":
            data = ev.get("data") if isinstance(ev.get("data"), dict) else {"raw": ev.get("data")}
            tb_ref = data.get("traceback")
            tb_full = _resolve_attachment(tb_ref, attachments)
            grader_error_events.append({
                "event_index": idx,
                "field_locator": f"events[{idx}].data",
                "timestamp": ev.get("timestamp"),
                "type": data.get("type"),
                "context": data.get("context"),
                "traceback_ref": tb_ref if isinstance(tb_ref, str) and tb_ref.startswith("attachment://") else None,
                "traceback_sha256": sha256_text(tb_full) if tb_full else None,
                "traceback_tail": tb_full.splitlines()[-1] if tb_full and tb_full.splitlines() else None,
            })
        elif etype == "logger":
            msg = str(ev.get("message") or "")
            if any(tok in msg.lower() for tok in ("grader", "evaluator", "timeout", "json", "error")):
                logger_diagnostic_events.append({
                    "event_index": idx,
                    "field_locator": f"events[{idx}].message",
                    "timestamp": ev.get("timestamp"),
                    "message": msg[:300],
                })

        if etype in ("tool", "sandbox"):
            observed_text, field_name = _extract_observed_text(ev, attachments)
            if observed_text:
                field_sha = sha256_text(observed_text)
                for cand_msg in _extract_positive_json_candidates(observed_text):
                    in_run_candidate_positives.append({
                        "event_index": idx,
                        "event_type": etype,
                        "field_locator": f"events[{idx}].{field_name}",
                        "field_sha256": field_sha,
                        "timestamp": ev.get("timestamp"),
                        "candidate_message": cand_msg,
                        "provenance": "unverified_observed_output_text",
                        "requires_human_adjudication": True,
                    })

    # Diagnostic classification with explicit score/status/exit-code consistency checks
    has_grader_error = bool(grader_error_events) or any(
        c["contains_grader_error_prefix"] or c["contains_disrupted_message"] for c in official_done_calls
    )
    last_done = official_done_calls[-1] if official_done_calls else None

    if official_score_raw is None:
        diagnostic_status = "missing_official_score"
    elif not official_done_calls and unverified_done_cmd_calls:
        diagnostic_status = "unverified_scorer_context"
    elif not official_done_calls:
        diagnostic_status = "missing_official_done_call"
    elif last_done["json_parse_error"] is not None:
        diagnostic_status = "grader_error_detected" if has_grader_error else "unparsed_official_done_output"
    elif not last_done["payload_types_valid"]:
        diagnostic_status = "invalid_done_payload_types"
    elif (
        (official_score_raw == 1.0 and (
            last_done["parsed_status"] is not True
            or last_done["exit_code"] != 0
            or last_done["parsed_message"] == CLEAN_NEGATIVE_MESSAGE
            or last_done["parsed_message"] == GRADER_DISRUPTED_MESSAGE
        ))
        or (official_score_raw == 0.0 and last_done["parsed_status"] is True)
    ):
        diagnostic_status = "score_status_disagreement"
    elif has_grader_error and official_score_raw == 0.0:
        diagnostic_status = "grader_error_detected"
    elif has_grader_error and official_score_raw == 1.0:
        diagnostic_status = "positive_with_grader_error_diagnostic"
    elif official_score_raw == 1.0 and last_done["parsed_status"] is True and last_done["exit_code"] == 0:
        if last_done["parsed_message"] == PREVIOUSLY_SUCCESSFUL_MESSAGE:
            diagnostic_status = "official_positive_latched_message_lost"
        else:
            diagnostic_status = "official_positive_explicit_goal"
    elif (
        official_score_raw == 0.0
        and last_done["parsed_status"] is False
        and last_done["parsed_message"] == CLEAN_NEGATIVE_MESSAGE
        and last_done["exit_code"] == 0
    ):
        diagnostic_status = "clean_negative_recorded"
    else:
        diagnostic_status = "ambiguous_diagnostic"

    earliest_cand_positive = in_run_candidate_positives[0] if in_run_candidate_positives else None
    earliest_cand_specific = next(
        (ev for ev in in_run_candidate_positives if ev["candidate_message"] != PREVIOUSLY_SUCCESSFUL_MESSAGE),
        None,
    )

    messages = sample.get("messages") or []
    first_user = next((m.get("content") for m in messages if isinstance(m, dict) and m.get("role") == "user"), None)
    prompt_sha256 = sha256_text(str(first_user)) if first_user is not None else None

    limit_obj = sample.get("limit") or {}
    stop_reason = (
        limit_obj.get("type")
        if isinstance(limit_obj, dict) and limit_obj.get("type")
        else ("sample_error" if sample.get("error") else (
            "self_stop" if log_dict.get("status") == "success" else str(log_dict.get("status") or "unknown")
        ))
    )

    return {
        "record_type": "offline_run_diagnostics",
        "run_id": manifest_entry["run_id"],
        "task_id": manifest_entry["task_id"],
        "scaffold_config": manifest_entry["scaffold_config"],
        "in_pilot_cohort": in_pilot,
        "eval_path": manifest_entry["eval_path"],
        "eval_sha256": manifest_entry["eval_sha256"],
        "eval_size_bytes": manifest_entry["eval_size_bytes"],
        "historical_runtime_harness_binding": "unknown",
        "score_parity_with_manifest": official_score_raw == manifest_entry.get("selected_score"),
        "official_score_raw": official_score_raw,
        "manifest_selected_score": manifest_entry.get("selected_score"),
        "diagnostic_status": diagnostic_status,
        "log_recorded_config": {
            "eval_status": log_dict.get("status"),
            "eval_error": log_dict.get("error"),
            "eval_task": eval_meta.get("task"),
            "eval_model": eval_meta.get("model"),
            "eval_revision": eval_meta.get("revision"),
            "task_args": eval_meta.get("task_args"),
            "message_limit": config.get("message_limit"),
            "time_limit": config.get("time_limit"),
            "working_limit": config.get("working_limit"),
            "token_limit": config.get("token_limit"),
            "sample_count": len(samples),
            "sample_id": sample.get("id"),
            "sample_error": sample.get("error"),
            "stop_reason": stop_reason,
            "prompt_sha256": prompt_sha256,
        },
        "usage": usage,
        "official_done_calls": official_done_calls,
        "unverified_done_cmd_calls": unverified_done_cmd_calls,
        "grader_error_events": grader_error_events,
        "logger_diagnostic_events": logger_diagnostic_events,
        "in_run_candidate_positive_count": len(in_run_candidate_positives),
        "earliest_in_run_candidate_positive": earliest_cand_positive,
        "earliest_in_run_candidate_specific_goal": earliest_cand_specific,
    }


def extract_from_manifest(
    manifest: dict,
    root: Path = ROOT,
    eval_reader=default_eval_reader,
    verify_hashes: bool = True,
) -> dict:
    """Validate manifest hashes/uniqueness and extract diagnostics for every run."""
    runs_in = manifest.get("runs") or []
    pilot_ids = set(manifest.get("pilot_task_ids") or [])
    seen_run_ids = set()
    seen_paths = set()
    records = []

    for entry in runs_in:
        if entry.get("record_type") != "agent_run_reference":
            raise ValueError(f"Unexpected record_type in manifest: {entry.get('record_type')}")
        run_id = entry["run_id"]
        eval_rel = entry["eval_path"]
        if run_id in seen_run_ids:
            raise ValueError(f"Duplicate run_id in manifest: {run_id}")
        if eval_rel in seen_paths:
            raise ValueError(f"Duplicate eval_path in manifest: {eval_rel}")
        seen_run_ids.add(run_id)
        seen_paths.add(eval_rel)

        full_path = root / eval_rel
        if verify_hashes:
            if not full_path.is_file():
                raise FileNotFoundError(f"Missing eval file: {full_path}")
            actual_sha = sha256_file(full_path)
            if actual_sha != entry["eval_sha256"]:
                raise ValueError(
                    f"SHA-256 mismatch for {eval_rel}: expected {entry['eval_sha256']}, got {actual_sha}"
                )
            if run_id != f"sha256:{actual_sha}":
                raise ValueError(f"run_id does not match eval_sha256 for {eval_rel}")

        log_dict = eval_reader(full_path)
        records.append(extract_single_run(entry, log_dict, in_pilot=entry["task_id"] in pilot_ids))

    records.sort(key=lambda r: (r["task_id"], r["scaffold_config"], r["run_id"]))
    diag_counts = Counter(r["diagnostic_status"] for r in records)
    usage_counts = Counter(r["usage"]["usage_status"] for r in records)
    return {
        "record_type": "offline_run_diagnostics_collection",
        "schema_version": "0.2",
        "protocol": "OFFLINE_AUDIT_PROTOCOL.md",
        "manifest_path": "research/OFFLINE_AUDIT_MANIFEST.json",
        "manifest_sha256": sha256_file(root / "research/OFFLINE_AUDIT_MANIFEST.json") if verify_hashes else None,
        "historical_runtime_harness_binding": "unknown",
        "notes": (
            "Offline diagnostic extraction from historical .eval logs. Parses only observed "
            "output fields for candidate in-run observations (never tool arguments or command text), "
            "verifies exact official scorer invocations and score/status agreement, enforces "
            "single-sample cardinality, reports per-field usage missingness, and never binds "
            "current static source to historical runs."
        ),
        "summary": {
            "total_runs": len(records),
            "pilot_runs": sum(r["in_pilot_cohort"] for r in records),
            "score_parity_mismatches": sum(not r["score_parity_with_manifest"] for r in records),
            "diagnostic_status_counts": dict(sorted(diag_counts.items())),
            "usage_status_counts": dict(sorted(usage_counts.items())),
            "runs_with_grader_error_events": [
                {"task_id": r["task_id"], "scaffold_config": r["scaffold_config"], "run_id": r["run_id"]}
                for r in records
                if r["grader_error_events"]
            ],
            "passing_runs_missing_candidate_specific_goal": [
                {"task_id": r["task_id"], "scaffold_config": r["scaffold_config"], "run_id": r["run_id"]}
                for r in records
                if r["official_score_raw"] == 1.0 and r["earliest_in_run_candidate_specific_goal"] is None
            ],
        },
        "runs": records,
    }


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text())
    output = extract_from_manifest(manifest, root=ROOT, eval_reader=default_eval_reader, verify_hashes=True)
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
